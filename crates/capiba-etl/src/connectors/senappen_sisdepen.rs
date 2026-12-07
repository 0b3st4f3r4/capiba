#![forbid(unsafe_code)]

//! SENAPPEN / MJSP SISDEPEN connector: Prison capacity and custodial population aggregated by
//! establishment seat municipality (`ibge7`).
//!
//! Mandatory semantics (Phase 7B §1.7B.3):
//! - Seat municipality != detainee municipality of origin (never attribute prison totals causally to local residents).
//! - Physical prison cells (`Cela física`) are strictly separated from house arrest / electronic monitoring (`Domiciliar`).
//! - Municipalities without any active prison facility are marked `inapplicable` in provenance (never zero-filled).
//! - Strictly outside `s_vital_ppm`, `s_epi_ppm`, and `s_gov_ppm`.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use serde::Serialize;

use crate::common::checked_scale_metric_x10000;
use crate::common::csv::{decode_latin1_or_utf8, detect_csv_delimiter, digits_only, parse_delimited_line};
use crate::common::hash::{hash_multiple_files, sha256_file};
use crate::common::http::{build_http_client, source_cache_dir, stream_download_to_cache};

pub const SISDEPEN_2024_S2_URL: &str = "https://www.gov.br/senappen/pt-br/servicos/sisdepen/bases-de-dados/2024/17o-ciclo-base-de-dados-2024-2-semestre.csv/@@download/file";
pub const SISDEPEN_2025_S2_URL: &str = "https://www.gov.br/senappen/pt-br/servicos/sisdepen/bases-de-dados/2025/19o-ciclo-base-de-dados-2025-2-semestre.csv/@@download/file";

const SRC_SISDEPEN_CODE: &str = "senappen_sisdepen_custodia";
const SRC_SISDEPEN_NAME: &str =
    "SENAPPEN / MJSP — SISDEPEN (Capacidade e Custódia por Município-Sede)";

const INDICATOR_UPSERT_SQL: &str = "INSERT INTO territory_indicators (
        territory_id, metric_key, metric_value_x10000, unit, reference_year,
        source_name, source_url, is_provisional, reference_period, updated_at
     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9)
     ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
        metric_value_x10000 = EXCLUDED.metric_value_x10000,
        unit = EXCLUDED.unit,
        source_url = EXCLUDED.source_url,
        is_provisional = 0,
        reference_period = EXCLUDED.reference_period,
        updated_at = EXCLUDED.updated_at";

struct SisdepenCycleSpec {
    year: i64,
    reference_period: &'static str,
    url: &'static str,
    cache_filename: &'static str,
}

const DEFAULT_SISDEPEN_CYCLES: &[SisdepenCycleSpec] = &[
    SisdepenCycleSpec {
        year: 2024,
        reference_period: "2024-S2",
        url: SISDEPEN_2024_S2_URL,
        cache_filename: "sisdepen_2024_s2.csv",
    },
    SisdepenCycleSpec {
        year: 2025,
        reference_period: "2025-S2",
        url: SISDEPEN_2025_S2_URL,
        cache_filename: "sisdepen_2025_s2.csv",
    },
];

/// Municipality-seat custodial aggregate across active facilities in one SISDEPEN cycle.
#[derive(Debug, Clone, Default)]
pub struct SisdepenMunAggregate {
    pub physical_unit_count: f64,
    pub physical_capacity: f64,
    pub deactivated_slots: f64,
    pub physical_population: f64,
    pub physical_provisional_detainees: f64,
    pub domiciliary_population: f64,
}

/// Summary of parsed SISDEPEN rows for one cycle.
#[derive(Debug, Clone, Default)]
pub struct SisdepenParseSummary {
    pub by_ibge7: BTreeMap<String, SisdepenMunAggregate>,
    pub rows_read: usize,
    pub skipped_inactive_or_unmapped: usize,
}

/// Per-cycle ingestion metrics returned inside [`SenappenSisdepenSyncReport`].
#[derive(Debug, Clone, Serialize)]
pub struct SisdepenCycleReport {
    pub year: i64,
    pub reference_period: String,
    pub rows_read: usize,
    pub seat_municipalities_ingested: usize,
    pub non_seat_municipalities_inapplicable: usize,
    pub indicators_upserted: usize,
}

/// Overall report emitted by [`sync_senappen_sisdepen_db`].
#[derive(Debug, Clone, Serialize)]
pub struct SenappenSisdepenSyncReport {
    pub status: String,
    pub payload_sha256: Option<String>,
    pub cycles: Vec<SisdepenCycleReport>,
    pub total_indicators_upserted: usize,
}

struct SisdepenColMap {
    tipo_col: usize,
    situacao_col: Option<usize>,
    ibge_col: usize,
    cap_masc_col: usize,
    cap_fem_col: usize,
    deactivated_col: Option<usize>,
    prov_col: usize,
    pop_total_col: usize,
}

fn parse_sisdepen_number(raw: &str) -> Option<f64> {
    let cleaned = raw.replace('\u{00a0}', "");
    let s = cleaned.trim();
    if s.is_empty() || s == "-" || s.eq_ignore_ascii_case("na") || s.eq_ignore_ascii_case("n/a") {
        return None;
    }
    let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let norm = if compact.contains('.') && compact.contains(',') {
        let last_dot = compact.rfind('.')?;
        let last_comma = compact.rfind(',')?;
        if last_comma > last_dot {
            compact.replace('.', "").replace(',', ".")
        } else {
            compact.replace(',', "")
        }
    } else if compact.contains(',') {
        compact.replace(',', ".")
    } else {
        compact
    };
    norm.parse::<f64>().ok().filter(|v| v.is_finite() && *v >= 0.0)
}

fn parse_sisdepen_ibge7(raw: &str) -> Option<String> {
    let head = raw.trim().split('.').next().unwrap_or(raw);
    let d = digits_only(head);
    (d.len() == 7).then_some(d)
}

fn locate_sisdepen_columns(header: &[String]) -> Option<SisdepenColMap> {
    // Note: normalize_pt_ascii strips '.' and '|', so "1.3 Capacidade" -> "13 capacidade"
    // and "4.1 População prisional | Total" -> "41 populacao prisional total".
    let norm: Vec<String> = header.iter().map(|h| normalize_pt_ascii(h)).collect();
    let tipo_col = norm
        .iter()
        .position(|h| h == "tipo do estabelecimento" || h.contains("tipo do estabelecimento"))?;
    let situacao_col = norm
        .iter()
        .position(|h| h == "situacao do estabelecimento");
    let ibge_col = norm
        .iter()
        .position(|h| h == "codigo ibge" || (h.contains("codigo") && h.contains("ibge")))?;
    let cap_masc_col = norm.iter().position(|h| {
        h.contains("13 capacidade")
            && h.contains("masculino")
            && h.contains("total")
            && !h.contains("desativad")
            && !h.contains("provis")
            && !h.contains("fechado")
            && !h.contains("semiaberto")
            && !h.contains("aberto")
            && !h.contains("rdd")
            && !h.contains("medida")
            && !h.contains("outro")
    })?;
    let cap_fem_col = norm.iter().position(|h| {
        h.contains("13 capacidade")
            && h.contains("feminino")
            && h.contains("total")
            && !h.contains("desativad")
            && !h.contains("provis")
            && !h.contains("fechado")
            && !h.contains("semiaberto")
            && !h.contains("aberto")
            && !h.contains("rdd")
            && !h.contains("medida")
            && !h.contains("outro")
    })?;
    let deactivated_col = norm
        .iter()
        .position(|h| h.contains("total de vagas desativadas"));
    let prov_col = norm.iter().position(|h| {
        h.contains("41 populacao prisional")
            && h.contains("presos provisorios")
            && h.contains("total")
    })?;
    let pop_total_col = norm
        .iter()
        .position(|h| h == "41 populacao prisional total")?;

    Some(SisdepenColMap {
        tipo_col,
        situacao_col,
        ibge_col,
        cap_masc_col,
        cap_fem_col,
        deactivated_col,
        prov_col,
        pop_total_col,
    })
}

/// Streams and parses a SISDEPEN semiannual CSV reader into municipal seat aggregates.
pub fn parse_sisdepen_csv_reader<R: std::io::Read>(reader: R) -> StoreResult<SisdepenParseSummary> {
    use std::io::BufRead;

    let mut br = BufReader::with_capacity(64 * 1024, reader);
    let mut raw_buf = Vec::new();

    let header_line = loop {
        raw_buf.clear();
        let n = br
            .read_until(b'\n', &mut raw_buf)
            .map_err(|e| StoreError::BadRequest(format!("Failed reading SISDEPEN CSV: {e}")))?;
        if n == 0 {
            return Ok(SisdepenParseSummary::default());
        }
        let decoded = decode_latin1_or_utf8(&raw_buf);
        let trimmed = decoded.trim_matches(['\r', '\n', '\u{feff}']).trim();
        if !trimmed.is_empty() {
            break decoded.trim_matches(['\r', '\n', '\u{feff}']).to_owned();
        }
    };

    let delim = detect_csv_delimiter(&header_line);
    let header_cols = parse_delimited_line(&header_line, delim);
    let Some(cols) = locate_sisdepen_columns(&header_cols) else {
        return Err(StoreError::BadRequest(String::from(
            "SISDEPEN CSV missing required capacity/population/IBGE headers",
        )));
    };

    let mut summary = SisdepenParseSummary::default();
    loop {
        raw_buf.clear();
        let n = br
            .read_until(b'\n', &mut raw_buf)
            .map_err(|e| StoreError::BadRequest(format!("Failed streaming SISDEPEN row: {e}")))?;
        if n == 0 {
            break;
        }
        let line = decode_latin1_or_utf8(&raw_buf);
        let trimmed = line.trim_matches(['\r', '\n']);
        if trimmed.trim().is_empty() {
            continue;
        }
        summary.rows_read += 1;
        let fields = parse_delimited_line(trimmed, delim);

        if let Some(sit_col) = cols.situacao_col {
            let sit = normalize_pt_ascii(fields.get(sit_col).map(String::as_str).unwrap_or(""));
            if !sit.is_empty() && sit != "ativo" {
                summary.skipped_inactive_or_unmapped += 1;
                continue;
            }
        }

        let Some(ibge7) = fields
            .get(cols.ibge_col)
            .and_then(|s| parse_sisdepen_ibge7(s))
        else {
            summary.skipped_inactive_or_unmapped += 1;
            continue;
        };

        let unit_type =
            normalize_pt_ascii(fields.get(cols.tipo_col).map(String::as_str).unwrap_or(""));
        let pop_total = fields
            .get(cols.pop_total_col)
            .and_then(|s| parse_sisdepen_number(s))
            .unwrap_or(0.0);

        let agg = summary.by_ibge7.entry(ibge7).or_default();
        if unit_type.contains("domiciliar") {
            // Electronic monitoring / house arrest kept strictly separate from physical cell occupancy.
            agg.domiciliary_population += pop_total;
        } else {
            let cap_m = fields
                .get(cols.cap_masc_col)
                .and_then(|s| parse_sisdepen_number(s))
                .unwrap_or(0.0);
            let cap_f = fields
                .get(cols.cap_fem_col)
                .and_then(|s| parse_sisdepen_number(s))
                .unwrap_or(0.0);
            let deact = cols
                .deactivated_col
                .and_then(|c| fields.get(c))
                .and_then(|s| parse_sisdepen_number(s))
                .unwrap_or(0.0);
            let prov = fields
                .get(cols.prov_col)
                .and_then(|s| parse_sisdepen_number(s))
                .unwrap_or(0.0);

            agg.physical_unit_count += 1.0;
            agg.physical_capacity += cap_m + cap_f;
            agg.deactivated_slots += deact;
            agg.physical_population += pop_total;
            agg.physical_provisional_detainees += prov;
        }
    }

    Ok(summary)
}

fn load_municipality_map(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
) -> StoreResult<HashMap<String, String>> {
    let norm_uf = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| format!("br-{}", u.to_ascii_lowercase()));
    let rows = if let Some(ref parent_id) = norm_uf {
        db.query_rows(
            "SELECT id, ibge_code FROM territories WHERE level = 'municipality' AND parent_id = ?1 AND ibge_code IS NOT NULL",
            &[SqlParam::from(parent_id)],
        )?
    } else {
        db.query_rows(
            "SELECT id, ibge_code FROM territories WHERE level = 'municipality' AND ibge_code IS NOT NULL",
            &[],
        )?
    };
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let tid = row.get_string(0).ok()?;
            let ibge = digits_only(&row.get_string(1).ok()?);
            (ibge.len() == 7).then_some((ibge, tid))
        })
        .collect())
}

fn persist_sisdepen_cycle_db(
    db: &CivicSqlDb,
    municipality_by_ibge: &HashMap<String, String>,
    spec: &SisdepenCycleSpec,
    parsed: &SisdepenParseSummary,
    file_sha256: &str,
    now: &str,
) -> StoreResult<SisdepenCycleReport> {
    let mut seat_ingested = 0_usize;
    let mut non_seat_inapplicable = 0_usize;
    let mut upserted = 0_usize;

    db.in_transaction(|tx| {
        for (ibge, tid) in municipality_by_ibge {
            if let Some(agg) = parsed.by_ibge7.get(ibge) {
                let occ_pct = (agg.physical_capacity > 0.0)
                    .then(|| (agg.physical_population / agg.physical_capacity) * 100.0);
                let prov_pct = (agg.physical_population > 0.0).then(|| {
                    (agg.physical_provisional_detainees / agg.physical_population) * 100.0
                });
                let deficit = (agg.physical_capacity > 0.0)
                    .then(|| (agg.physical_population - agg.physical_capacity).max(0.0));

                let mut local_count = 0_i64;
                for (key, val_opt, unit) in [
                    (
                        "sisdepen_unidades_cela_fisica_sede",
                        Some(agg.physical_unit_count),
                        "count",
                    ),
                    (
                        "sisdepen_vagas_capacidade_sede",
                        Some(agg.physical_capacity),
                        "count",
                    ),
                    (
                        "sisdepen_vagas_desativadas_sede",
                        Some(agg.deactivated_slots),
                        "count",
                    ),
                    (
                        "sisdepen_populacao_cela_fisica_sede",
                        Some(agg.physical_population),
                        "count",
                    ),
                    (
                        "sisdepen_presos_provisorios_cela_fisica_sede",
                        Some(agg.physical_provisional_detainees),
                        "count",
                    ),
                    (
                        "sisdepen_populacao_domiciliar_sede",
                        Some(agg.domiciliary_population),
                        "count",
                    ),
                    ("sisdepen_taxa_ocupacao_fisica_pct_sede", occ_pct, "percent"),
                    ("sisdepen_presos_provisorios_pct_sede", prov_pct, "percent"),
                    ("sisdepen_deficit_vagas_fisicas_sede", deficit, "count"),
                ] {
                    if let Some(val) = val_opt
                        && let Some(scaled) = checked_scale_metric_x10000(val)
                    {
                        tx.execute(
                            INDICATOR_UPSERT_SQL,
                            &[
                                SqlParam::from(tid),
                                SqlParam::from(key),
                                SqlParam::Int(scaled),
                                SqlParam::from(unit),
                                SqlParam::Int(spec.year),
                                SqlParam::from(SRC_SISDEPEN_NAME),
                                SqlParam::from(spec.url),
                                SqlParam::from(spec.reference_period),
                                SqlParam::from(now),
                            ],
                        )?;
                        local_count += 1;
                        upserted += 1;
                    }
                }
                seat_ingested += 1;
                let meta = ProvenanceMeta {
                    source_total_records: Some(local_count),
                    is_truncated: false,
                    reference_period: Some(spec.reference_period),
                    is_provisional: false,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    SRC_SISDEPEN_CODE,
                    SRC_SISDEPEN_NAME,
                    "ingested",
                    Some(spec.year),
                    local_count,
                    Some(spec.url),
                    Some(file_sha256),
                    "Municipality-seat of prison facility (not detainee municipality of origin); physical cells strictly separated from electronic/domiciliary monitoring; outside s_vital_ppm.",
                    now,
                    &meta,
                )?;
            } else {
                non_seat_inapplicable += 1;
                let meta = ProvenanceMeta {
                    source_total_records: Some(0),
                    is_truncated: false,
                    reference_period: Some(spec.reference_period),
                    is_provisional: false,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    SRC_SISDEPEN_CODE,
                    SRC_SISDEPEN_NAME,
                    "inapplicable",
                    Some(spec.year),
                    0,
                    Some(spec.url),
                    Some(file_sha256),
                    "Municipality hosts no active prison unit in SISDEPEN (Inapplicable, never zero-filled or conflated with detainee origin).",
                    now,
                    &meta,
                )?;
            }
        }
        Ok(())
    })?;

    Ok(SisdepenCycleReport {
        year: spec.year,
        reference_period: String::from(spec.reference_period),
        rows_read: parsed.rows_read,
        seat_municipalities_ingested: seat_ingested,
        non_seat_municipalities_inapplicable: non_seat_inapplicable,
        indicators_upserted: upserted,
    })
}

fn is_valid_sisdepen_csv(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.len() > 10_000)
}

async fn ensure_cached_csv(
    client: &reqwest::Client,
    dest_path: &Path,
    url: &str,
    online: bool,
) -> StoreResult<Option<PathBuf>> {
    if is_valid_sisdepen_csv(dest_path) {
        return Ok(Some(dest_path.to_path_buf()));
    }
    if !online {
        return Ok(None);
    }
    stream_download_to_cache(client, &[url], dest_path)
        .await
        .map_err(|e| {
            StoreError::BadRequest(format!("Failed to download SENAPPEN SISDEPEN CSV {url}: {e}"))
        })?;
    Ok(is_valid_sisdepen_csv(dest_path).then(|| dest_path.to_path_buf()))
}

/// Synchronizes SENAPPEN SISDEPEN semiannual prison capacity and custody datasets by seat `ibge7`.
pub async fn sync_senappen_sisdepen_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    uf_filter: Option<&str>,
    years: &[i64],
    online: bool,
) -> StoreResult<SenappenSisdepenSyncReport> {
    let municipality_by_ibge = load_municipality_map(db, uf_filter)?;
    let cache_dir = source_cache_dir(raw_dir, "senappen_sisdepen");
    let client =
        build_http_client(180).map_err(|e| StoreError::BadRequest(e.to_string()))?;

    let specs: Vec<&SisdepenCycleSpec> = DEFAULT_SISDEPEN_CYCLES
        .iter()
        .filter(|s| years.is_empty() || years.contains(&s.year))
        .collect();

    let mut used_paths = Vec::new();
    let mut cycles = Vec::new();
    let mut total_indicators = 0_usize;
    let now = utc_now_iso();

    for spec in specs {
        let dest = cache_dir.join(spec.cache_filename);
        let Some(path) = ensure_cached_csv(&client, &dest, spec.url, online).await? else {
            continue;
        };
        let file = File::open(&path).map_err(|e| {
            StoreError::BadRequest(format!("Failed opening SISDEPEN file {}: {e}", path.display()))
        })?;
        let parsed = parse_sisdepen_csv_reader(file)?;
        let sha = sha256_file(&path)?;
        used_paths.push(path);

        let rep = persist_sisdepen_cycle_db(
            db,
            &municipality_by_ibge,
            spec,
            &parsed,
            &sha,
            &now,
        )?;
        total_indicators += rep.indicators_upserted;
        cycles.push(rep);
    }

    let combined_sha = if used_paths.is_empty() {
        None
    } else {
        Some(hash_multiple_files(&used_paths)?)
    };

    Ok(SenappenSisdepenSyncReport {
        status: String::from(if total_indicators > 0 {
            "ingested"
        } else {
            "source_unavailable"
        }),
        payload_sha256: combined_sha,
        cycles,
        total_indicators_upserted: total_indicators,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use capiba_store::db::{init_schema, open_connection};
    use std::io::Cursor;

    fn seed_test_db() -> CivicSqlDb {
        let conn = open_connection(Path::new(":memory:")).expect("mem db");
        init_schema(&conn).expect("schema");
        let now = utc_now_iso();
        conn.execute_batch(&format!(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, '{now}'),
             ('br-ac', 'br', 'state', 'AC', '12', '{now}'),
             ('br-ac-brasileia', 'br-ac', 'municipality', 'Brasileia', '1200104', '{now}'),
             ('br-ac-xapuri', 'br-ac', 'municipality', 'Xapuri', '1200708', '{now}');"
        ))
        .unwrap();
        CivicSqlDb::from_sqlite_connection(conn)
    }

    #[test]
    fn separates_physical_cells_from_domiciliary_monitoring_and_preserves_inapplicable() {
        let csv = concat!(
            "ciclo;Ano;Tipo do Estabelecimento;Situação do Estabelecimento;Código IBGE;1.3 Capacidade do estabelecimento | Masculino | Total;1.3 Capacidade do estabelecimento | Feminino | Total;1.3 Capacidade do estabelecimento | Celas interditadas/ desativadas e respectivas vagas | Total de vagas desativadas;4.1 População prisional | Presos provisórios (sem condenação) | Total;4.1 População prisional | Total\n",
            "19;2025;Cela física;Ativo;1200104.0;80;20;5;40;150\n",
            "19;2025;Domiciliar com monitoramento eletrônico;Ativo;1200104.0;0;0;0;0;300\n",
            "19;2025;Cela física;Desativado;1200708.0;10;0;0;0;12\n",
        );

        let parsed = parse_sisdepen_csv_reader(Cursor::new(csv.as_bytes())).expect("parse");
        assert_eq!(parsed.rows_read, 3);
        assert_eq!(parsed.skipped_inactive_or_unmapped, 1);
        assert_eq!(parsed.by_ibge7.len(), 1);

        let bras = &parsed.by_ibge7["1200104"];
        assert_eq!(bras.physical_unit_count, 1.0);
        assert_eq!(bras.physical_capacity, 100.0);
        assert_eq!(bras.physical_population, 150.0);
        assert_eq!(bras.physical_provisional_detainees, 40.0);
        assert_eq!(bras.domiciliary_population, 300.0);

        let db = seed_test_db();
        let muns = load_municipality_map(&db, None).unwrap();
        let rep = persist_sisdepen_cycle_db(
            &db,
            &muns,
            &DEFAULT_SISDEPEN_CYCLES[1],
            &parsed,
            "sha1",
            "2026-12-07T00:00:00Z",
        )
        .unwrap();
        assert_eq!(rep.seat_municipalities_ingested, 1);
        assert_eq!(rep.non_seat_municipalities_inapplicable, 1);
        assert_eq!(rep.indicators_upserted, 9);

        // Occupancy rate MUST be 150 / 100 = 150%, NOT (150 + 300) / 100 = 450%!
        let occ = db
            .query_rows(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE metric_key = 'sisdepen_taxa_ocupacao_fisica_pct_sede'",
                &[],
            )
            .unwrap()[0]
            .get_i64(0)
            .unwrap();
        assert_eq!(occ, 1_500_000);

        let xapuri_status = db
            .query_rows(
                "SELECT status FROM territory_data_provenance WHERE territory_id = 'br-ac-xapuri' AND source_code = 'senappen_sisdepen_custodia'",
                &[],
            )
            .unwrap()[0]
            .get_string(0)
            .unwrap();
        assert_eq!(xapuri_status, "inapplicable");
    }
}
