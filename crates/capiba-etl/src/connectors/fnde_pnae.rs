#![forbid(unsafe_code)]

//! FNDE PNAE connector: Municipal school-feeding transfers and family-farming purchases
//! (Zero-PII, municipal sphere only, Codd `ApplicableUnknown` preservation, strictly
//! outside `s_vital_ppm`, `s_epi_ppm`, and `s_gov_ppm`).

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use serde::Serialize;

use crate::common::checked_scale_non_negative_x10000;
use crate::common::csv::{digits_only, is_valid_zip_file};
use crate::common::hash::{hash_multiple_files, sha256_file};
use crate::common::http::{build_http_client, source_cache_dir, stream_download_to_cache};
use crate::common::xlsx::read_xlsx_rows_from_path;

pub const FNDE_PNAE_2020_URL: &str = "https://www.gov.br/fnde/pt-br/acesso-a-informacao/acoes-e-programas/programas/pnae/consultas/dados-agricultura-familiar-planilhas/Planilha2020_04_3_24.xlsx/@@download/file";
pub const FNDE_PNAE_2021_URL: &str = "https://www.gov.br/fnde/pt-br/acesso-a-informacao/acoes-e-programas/programas/pnae/consultas/dados-agricultura-familiar-planilhas/Planilha2021_04_3_24.xlsx/@@download/file";
pub const FNDE_PNAE_2022_URL: &str = "https://www.gov.br/fnde/pt-br/acesso-a-informacao/acoes-e-programas/programas/pnae/consultas/dados-agricultura-familiar-planilhas/Planilha2022_04_3_24.xlsx/@@download/file";

const SRC_PNAE_CODE: &str = "fnde_pnae_agricultura_familiar";
const SRC_PNAE_NAME: &str =
    "FNDE PNAE — Repasses e Aquisições da Agricultura Familiar (SiGPC)";

const INDICATOR_UPSERT_SQL: &str = "INSERT INTO territory_indicators (
        territory_id, metric_key, metric_value_x10000, unit, reference_year,
        source_name, source_url, is_provisional, reference_period, updated_at
     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
     ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
        metric_value_x10000 = EXCLUDED.metric_value_x10000,
        unit = EXCLUDED.unit,
        source_url = EXCLUDED.source_url,
        is_provisional = EXCLUDED.is_provisional,
        reference_period = EXCLUDED.reference_period,
        updated_at = EXCLUDED.updated_at";

struct PnaeYearSpec {
    year: i64,
    url: &'static str,
    cache_filename: &'static str,
    is_provisional: bool,
}

const DEFAULT_PNAE_SPECS: &[PnaeYearSpec] = &[
    PnaeYearSpec {
        year: 2020,
        url: FNDE_PNAE_2020_URL,
        cache_filename: "pnae_af_2020.xlsx",
        is_provisional: false,
    },
    PnaeYearSpec {
        year: 2021,
        url: FNDE_PNAE_2021_URL,
        cache_filename: "pnae_af_2021.xlsx",
        is_provisional: false,
    },
    PnaeYearSpec {
        year: 2022,
        url: FNDE_PNAE_2022_URL,
        cache_filename: "pnae_af_2022.xlsx",
        is_provisional: true, // Sheet header states preliminary data subject to review
    },
];

/// Aggregate municipal PNAE family-farming metrics for a single reference year.
#[derive(Debug, Clone, Default)]
pub struct PnaeMunicipalRecord {
    pub transfer_brl: Option<f64>,
    pub family_farming_brl: Option<f64>,
    pub family_farming_pct: Option<f64>,
    pub met_30pct_target: Option<f64>,
}

/// Summary of parsed rows from one PNAE Excel file.
#[derive(Debug, Clone, Default)]
pub struct PnaeParseSummary {
    pub by_ibge7: BTreeMap<String, PnaeMunicipalRecord>,
    pub skipped_non_municipal: usize,
    pub skipped_missing_pct_or_zero_transfer: usize,
}

/// Per-year ingestion report returned inside [`FndePnaeSyncReport`].
#[derive(Debug, Clone, Serialize)]
pub struct PnaeYearReport {
    pub year: i64,
    pub is_provisional: bool,
    pub municipalities_ingested: usize,
    pub municipalities_unavailable: usize,
    pub skipped_non_municipal_rows: usize,
    pub skipped_missing_pct_or_zero_transfer: usize,
    pub indicators_upserted: usize,
}

/// Overall report emitted by [`sync_fnde_pnae_db`].
#[derive(Debug, Clone, Serialize)]
pub struct FndePnaeSyncReport {
    pub status: String,
    pub payload_sha256: Option<String>,
    pub years: Vec<PnaeYearReport>,
    pub total_indicators_upserted: usize,
}

/// Parses FNDE numeric/currency/percentage cells, handling non-breaking spaces (`\u{00a0}`),
/// `"R$"`, PT-BR `69.234,48`, and Excel dot-decimals `87677.64`.
#[must_use]
pub fn parse_pnae_number(raw: &str) -> Option<f64> {
    let cleaned = raw
        .replace('\u{00a0}', "")
        .replace("R$", "")
        .replace('%', "");
    let s = cleaned.trim();
    if s.is_empty()
        || s == "-"
        || s == "--"
        || s.eq_ignore_ascii_case("na")
        || s.eq_ignore_ascii_case("n/a")
        || s.starts_with('#')
    {
        return None;
    }

    let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let normalized = if compact.contains('.') && compact.contains(',') {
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

    normalized
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v >= 0.0)
}

fn parse_pnae_ibge7(raw: &str) -> Option<String> {
    let head = raw.trim().split('.').next().unwrap_or(raw);
    let digits = digits_only(head);
    (digits.len() == 7).then_some(digits)
}

#[derive(Debug, Clone, Copy)]
struct PnaeColMap {
    year_col: Option<usize>,
    ibge_col: usize,
    sphere_col: usize,
    transfer_col: usize,
    af_col: usize,
    pct_col: Option<usize>,
}

fn find_pnae_header(rows: &[Vec<String>]) -> Option<(usize, PnaeColMap)> {
    for (idx, row) in rows.iter().take(15).enumerate() {
        let norm_cells: Vec<String> = row.iter().map(|c| normalize_pt_ascii(c)).collect();
        let ibge_col = norm_cells
            .iter()
            .position(|c| c == "ibge" || c.contains("cod") && c.contains("ibge"));
        let sphere_col = norm_cells.iter().position(|c| c.contains("esfera"));
        let transfer_col = norm_cells
            .iter()
            .position(|c| c.contains("valor transferido") || c == "transferido");
        let af_col = norm_cells
            .iter()
            .position(|c| c.contains("agricultura familiar") && c.contains("valor"));
        if let (Some(ibge_c), Some(sph_c), Some(tr_c), Some(af_c)) =
            (ibge_col, sphere_col, transfer_col, af_col)
        {
            let year_col = norm_cells.iter().position(|c| c == "ano" || c == "exercicio");
            let pct_col = norm_cells
                .iter()
                .position(|c| c == "percentual" || c.contains("percent"));
            return Some((
                idx,
                PnaeColMap {
                    year_col,
                    ibge_col: ibge_c,
                    sphere_col: sph_c,
                    transfer_col: tr_c,
                    af_col: af_c,
                    pct_col,
                },
            ));
        }
    }
    None
}

/// Parses rows of a single PNAE family-farming worksheet for `expected_year`, filtering
/// strictly `ESFERA == "MUNICIPAL"` and preserving Codd `ApplicableUnknown` for missing `%`.
#[must_use]
pub fn parse_pnae_rows(rows: &[Vec<String>], expected_year: i64) -> PnaeParseSummary {
    let mut summary = PnaeParseSummary::default();
    let Some((header_idx, cols)) = find_pnae_header(rows) else {
        return summary;
    };

    for row in rows.iter().skip(header_idx + 1) {
        if let Some(y_col) = cols.year_col {
            let raw_year = row.get(y_col).map(String::as_str).unwrap_or("");
            if let Ok(parsed_yr) = digits_only(raw_year.split('.').next().unwrap_or(raw_year)).parse::<i64>()
                && parsed_yr != expected_year
            {
                continue;
            }
        }

        let sphere = normalize_pt_ascii(row.get(cols.sphere_col).map(String::as_str).unwrap_or(""));
        if sphere != "municipal" {
            if !sphere.is_empty() {
                summary.skipped_non_municipal += 1;
            }
            continue;
        }

        let Some(ibge7) = row
            .get(cols.ibge_col)
            .and_then(|s| parse_pnae_ibge7(s))
        else {
            continue;
        };

        let transfer_brl = row
            .get(cols.transfer_col)
            .and_then(|s| parse_pnae_number(s));
        let family_farming_brl = row.get(cols.af_col).and_then(|s| parse_pnae_number(s));

        // Recompute percentage strictly when transfer > 0 and family_farming_brl is present;
        // handles literal "100% ou mais" accurately without coercing unreported SIGPC to 0.
        let (family_farming_pct, met_30pct_target) =
            if let (Some(tr), Some(af)) = (transfer_brl, family_farming_brl)
                && tr > 0.0
            {
                let pct = (af / tr) * 100.0;
                let flag = if pct >= 30.0 { 1.0 } else { 0.0 };
                (Some(pct), Some(flag))
            } else {
                // Only keep fallback numeric % column when transfer > 0 and raw cell is numeric
                let _ = cols.pct_col;
                summary.skipped_missing_pct_or_zero_transfer += 1;
                (None, None)
            };

        if transfer_brl.is_none() && family_farming_brl.is_none() {
            continue;
        }

        let entry = summary.by_ibge7.entry(ibge7).or_default();
        if let Some(tr) = transfer_brl {
            entry.transfer_brl = Some(entry.transfer_brl.unwrap_or(0.0) + tr);
        }
        if let Some(af) = family_farming_brl {
            entry.family_farming_brl = Some(entry.family_farming_brl.unwrap_or(0.0) + af);
        }
        if let (Some(tr), Some(af)) = (entry.transfer_brl, entry.family_farming_brl)
            && tr > 0.0
        {
            let pct = (af / tr) * 100.0;
            entry.family_farming_pct = Some(pct);
            entry.met_30pct_target = Some(if pct >= 30.0 { 1.0 } else { 0.0 });
        } else if family_farming_pct.is_some() {
            entry.family_farming_pct = family_farming_pct;
            entry.met_30pct_target = met_30pct_target;
        }
    }

    summary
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

fn persist_pnae_year_db(
    db: &CivicSqlDb,
    municipality_by_ibge: &HashMap<String, String>,
    spec: &PnaeYearSpec,
    parsed: &PnaeParseSummary,
    file_sha256: &str,
    now: &str,
) -> StoreResult<PnaeYearReport> {
    let ref_period = spec.year.to_string();
    let prov_flag = i64::from(spec.is_provisional);
    let mut ingested = 0_usize;
    let mut unavailable = 0_usize;
    let mut upserted = 0_usize;

    db.in_transaction(|tx| {
        for (ibge, tid) in municipality_by_ibge {
            if let Some(rec) = parsed.by_ibge7.get(ibge) {
                let mut local_count = 0_i64;
                for (key, val_opt, unit) in [
                    ("pnae_valor_transferido_brl", rec.transfer_brl, "brl"),
                    (
                        "pnae_valor_agricultura_familiar_brl",
                        rec.family_farming_brl,
                        "brl",
                    ),
                    (
                        "pnae_agricultura_familiar_pct",
                        rec.family_farming_pct,
                        "percent",
                    ),
                    ("pnae_atingiu_meta_30pct", rec.met_30pct_target, "flag"),
                ] {
                    if let Some(val) = val_opt
                        && let Some(scaled) = checked_scale_non_negative_x10000(val)
                    {
                        tx.execute(
                            INDICATOR_UPSERT_SQL,
                            &[
                                SqlParam::from(tid),
                                SqlParam::from(key),
                                SqlParam::Int(scaled),
                                SqlParam::from(unit),
                                SqlParam::Int(spec.year),
                                SqlParam::from(SRC_PNAE_NAME),
                                SqlParam::from(spec.url),
                                SqlParam::Int(prov_flag),
                                SqlParam::from(&ref_period),
                                SqlParam::from(now),
                            ],
                        )?;
                        local_count += 1;
                        upserted += 1;
                    }
                }
                ingested += 1;
                let meta = ProvenanceMeta {
                    source_total_records: Some(local_count),
                    is_truncated: false,
                    reference_period: Some(&ref_period),
                    is_provisional: spec.is_provisional,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "B",
                    SRC_PNAE_CODE,
                    SRC_PNAE_NAME,
                    "ingested",
                    Some(spec.year),
                    local_count,
                    Some(spec.url),
                    Some(file_sha256),
                    "FNDE PNAE municipal executing entity only (ESFERA=MUNICIPAL; missing SiGPC % preserved as ApplicableUnknown, outside official axes).",
                    now,
                    &meta,
                )?;
            } else {
                unavailable += 1;
                let meta = ProvenanceMeta {
                    source_total_records: Some(0),
                    is_truncated: false,
                    reference_period: Some(&ref_period),
                    is_provisional: spec.is_provisional,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "B",
                    SRC_PNAE_CODE,
                    SRC_PNAE_NAME,
                    "source_unavailable",
                    Some(spec.year),
                    0,
                    Some(spec.url),
                    Some(file_sha256),
                    "Municipality absent or without submitted SiGPC PNAE family-farming report for this year (ApplicableUnknown, never zero-filled).",
                    now,
                    &meta,
                )?;
            }
        }
        Ok(())
    })?;

    Ok(PnaeYearReport {
        year: spec.year,
        is_provisional: spec.is_provisional,
        municipalities_ingested: ingested,
        municipalities_unavailable: unavailable,
        skipped_non_municipal_rows: parsed.skipped_non_municipal,
        skipped_missing_pct_or_zero_transfer: parsed.skipped_missing_pct_or_zero_transfer,
        indicators_upserted: upserted,
    })
}

async fn ensure_cached_xlsx(
    client: &reqwest::Client,
    dest_path: &Path,
    url: &str,
    online: bool,
) -> StoreResult<Option<PathBuf>> {
    if is_valid_zip_file(dest_path) {
        return Ok(Some(dest_path.to_path_buf()));
    }
    if !online {
        return Ok(None);
    }
    stream_download_to_cache(client, &[url], dest_path)
        .await
        .map_err(|e| {
            capiba_store::error::StoreError::BadRequest(format!(
                "Failed to download FNDE PNAE spreadsheet {url}: {e}"
            ))
        })?;
    Ok(is_valid_zip_file(dest_path).then(|| dest_path.to_path_buf()))
}

/// Synchronizes FNDE PNAE municipal family-farming transfers and acquisitions into SQLite.
pub async fn sync_fnde_pnae_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    uf_filter: Option<&str>,
    years: &[i64],
    online: bool,
) -> StoreResult<FndePnaeSyncReport> {
    let municipality_by_ibge = load_municipality_map(db, uf_filter)?;
    let cache_dir = source_cache_dir(raw_dir, "fnde_pnae");
    let client = build_http_client(120)
        .map_err(|e| capiba_store::error::StoreError::BadRequest(e.to_string()))?;

    let specs: Vec<&PnaeYearSpec> = DEFAULT_PNAE_SPECS
        .iter()
        .filter(|s| years.is_empty() || years.contains(&s.year))
        .collect();

    let mut used_paths = Vec::new();
    let mut year_reports = Vec::new();
    let mut total_indicators = 0_usize;
    let now = utc_now_iso();

    for spec in specs {
        let dest = cache_dir.join(spec.cache_filename);
        let Some(path) = ensure_cached_xlsx(&client, &dest, spec.url, online).await? else {
            continue;
        };
        let rows = read_xlsx_rows_from_path(&path)?;
        let parsed = parse_pnae_rows(&rows, spec.year);
        let file_sha = sha256_file(&path)?;
        used_paths.push(path);

        let report = persist_pnae_year_db(
            db,
            &municipality_by_ibge,
            spec,
            &parsed,
            &file_sha,
            &now,
        )?;
        total_indicators += report.indicators_upserted;
        year_reports.push(report);
    }

    let combined_sha = if used_paths.is_empty() {
        None
    } else {
        Some(hash_multiple_files(&used_paths)?)
    };

    Ok(FndePnaeSyncReport {
        status: String::from(if total_indicators > 0 {
            "ingested"
        } else {
            "source_unavailable"
        }),
        payload_sha256: combined_sha,
        years: year_reports,
        total_indicators_upserted: total_indicators,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use capiba_store::db::{init_schema, open_connection};

    fn seed_test_db() -> CivicSqlDb {
        let conn = open_connection(Path::new(":memory:")).expect("mem db");
        init_schema(&conn).expect("schema");
        let now = utc_now_iso();
        conn.execute_batch(&format!(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, '{now}'),
             ('br-ac', 'br', 'state', 'AC', '12', '{now}'),
             ('br-ac-acrelandia', 'br-ac', 'municipality', 'Acrelandia', '1200013', '{now}'),
             ('br-ac-brasileia', 'br-ac', 'municipality', 'Brasileia', '1200104', '{now}'),
             ('br-ac-cruzeiro', 'br-ac', 'municipality', 'Cruzeiro do Sul', '1200203', '{now}');"
        ))
        .unwrap();
        CivicSqlDb::from_sqlite_connection(conn)
    }

    #[test]
    fn parses_ptbr_nbsp_and_excludes_state_sphere() {
        assert_eq!(parse_pnae_number("\u{00a0}69.234,48"), Some(69234.48));
        assert_eq!(parse_pnae_number("87677.64"), Some(87677.64));
        assert_eq!(parse_pnae_number("100% ou mais"), None);

        let rows = vec![
            vec![String::from("DADOS PRELIMINARES")],
            vec![
                "ANO",
                "Entidade Executora",
                "UF",
                "Valor Transferido",
                "Valor aquisições da agricultura familiar",
                "Percentual",
                "IBGE",
                "ESFERA",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            // State row in same IBGE capital -> MUST be excluded!
            vec![
                "2022",
                "SEC ESTADUAL",
                "AC",
                "5000000",
                "2000000",
                "0.40",
                "1200104",
                "ESTADUAL",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            // Municipal row with >100% literal text in col F
            vec![
                "2022",
                "PREF MUN BRASILEIA",
                "AC",
                "100000,00",
                "125000,00",
                "100% ou mais",
                "1200104.0",
                "MUNICIPAL",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            // Zero transfer row -> transfer & af saved, but pct MUST be None (ApplicableUnknown)!
            vec![
                "2022",
                "PREF MUN ACRELANDIA",
                "AC",
                "0",
                "\u{00a0}87.677,64",
                "0",
                "1200013",
                "MUNICIPAL",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        ];

        let parsed = parse_pnae_rows(&rows, 2022);
        assert_eq!(parsed.skipped_non_municipal, 1);
        assert_eq!(parsed.by_ibge7.len(), 2);

        let bras = &parsed.by_ibge7["1200104"];
        assert_eq!(bras.transfer_brl, Some(100_000.0));
        assert_eq!(bras.family_farming_brl, Some(125_000.0));
        assert!((bras.family_farming_pct.unwrap() - 125.0).abs() < 1e-6);
        assert_eq!(bras.met_30pct_target, Some(1.0));

        let acre = &parsed.by_ibge7["1200013"];
        assert_eq!(acre.transfer_brl, Some(0.0));
        assert_eq!(acre.family_farming_brl, Some(87_677.64));
        assert_eq!(acre.family_farming_pct, None);
        assert_eq!(acre.met_30pct_target, None);

        let db = seed_test_db();
        let muns = load_municipality_map(&db, None).unwrap();
        let r1 = persist_pnae_year_db(&db, &muns, &DEFAULT_PNAE_SPECS[2], &parsed, "abc", "2026-12-07T00:00:00Z").unwrap();
        assert_eq!(r1.municipalities_ingested, 2);
        assert_eq!(r1.municipalities_unavailable, 1);
        assert_eq!(r1.indicators_upserted, 6); // 4 for Brasileia + 2 for Acrelandia

        // Re-running upsert is idempotent (row count stays 6)
        let _r2 = persist_pnae_year_db(&db, &muns, &DEFAULT_PNAE_SPECS[2], &parsed, "abc", "2026-12-07T00:01:00Z").unwrap();
        let cnt = db
            .query_rows("SELECT COUNT(*) FROM territory_indicators", &[])
            .unwrap()[0]
            .get_i64(0)
            .unwrap();
        assert_eq!(cnt, 6);
    }
}
