//! Conectores Oficiais do Eixo F — Ouvidorias Fala.BR e-Ouv (CGU) e Querido Diário (OKBR).
//!
//! Política Zero-PII & Zero Dado Sintético:
//! - Fala.BR e-Ouv (`manifestacoes-ouvidoria.zip`): streaming linha-a-linha em RAM, filtrando
//!   `esfera == "Municipal"`, descartando imediatamente qualquer campo demográfico/assunto/texto
//!   e persistindo exclusivamente agregações numéricas por município/ano em `territory_indicators`
//!   + `territory_data_provenance`.
//! - Querido Diário (`https://api.queridodiario.org.br/cities`): valida URLs de publicação
//!   exclusivamente via [`crate::connectors::channels::is_official_brazilian_domain`], grava
//!   cobertura de diários oficiais municipais e atualiza canais oficiais validados sem sobrescrever
//!   chaves de runtime em `authority_units.official_channels_json`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_lakehouse::bronze::{BronzeObjectRef, LocalFsBronzeCas};
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use chrono::{Datelike, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::csv::{
    decode_cp1252_line, detect_csv_delimiter, digits_only, is_valid_zip_file,
    normalize_header_key, parse_br_float, parse_delimited_line,
};
use crate::common::hash::{sha256_file, sha256_hex};
use crate::common::http::{
    build_http_client, get_bytes_with_retry, source_cache_dir, stream_download_to_cache,
};
use crate::common::provenance::{OfficialFetchOutcome, record_outcome_provenance_with_meta_db};
use crate::common::{checked_scale_metric_x10000, merge_json_objects};
use crate::connectors::channels::is_official_brazilian_domain;

pub const FALABR_OUVIDORIA_ZIP_URL: &str =
    "https://dadosabertos-download.cgu.gov.br/e-Ouv/manifestacoes-ouvidoria.zip";
pub const FALABR_LAI_BASE_URL: &str =
    "https://dadosabertos-download.cgu.gov.br/FalaBR/Arquivos_FalaBR_Filtrado";
pub const DEFAULT_FALABR_LAI_YEARS: &[i64] = &[2025, 2026];
pub const QUERIDO_DIARIO_CITIES_URL: &str = "https://api.queridodiario.org.br/cities";
pub const QUERIDO_DIARIO_GAZETTES_URL: &str = "https://api.queridodiario.org.br/gazettes";
pub const MAX_GAZETTES_PER_MUN: usize = 5;
pub const MAX_BYTES_PER_ITEM: usize = 65_536;

const INDICATOR_UPSERT_SQL: &str = "INSERT INTO territory_indicators (
        territory_id, metric_key, metric_value_x10000, unit, reference_year,
        source_name, source_url, is_provisional, reference_period, updated_at
     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
     ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
        metric_value_x10000 = EXCLUDED.metric_value_x10000,
        source_url = EXCLUDED.source_url,
        is_provisional = EXCLUDED.is_provisional,
        reference_period = EXCLUDED.reference_period,
        updated_at = EXCLUDED.updated_at";

#[derive(Debug, Default, Clone)]
pub(crate) struct FalabrMunYearAgg {
    pub total: usize,
    pub resolved: usize,
    pub archived_without_response: usize,
    pub delayed: usize,
    pub sum_resolution_days: f64,
    pub count_resolution_days: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FalabrOuvidoriasReport {
    pub status: String,
    pub source_url: String,
    pub cache_path: Option<String>,
    pub payload_sha256: Option<String>,
    pub csv_files_read: usize,
    pub rows_read: usize,
    pub municipal_rows_matched: usize,
    pub municipalities_updated: usize,
    pub indicators_upserted: usize,
    pub years_covered: Vec<i64>,
    #[serde(default)]
    pub unattributed_municipal_rows: usize,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub(crate) struct QueridoDiarioCity {
    pub ibge7: String,
    pub level: u8,
    pub total_urls: usize,
    pub official_urls: Vec<String>,
    pub availability_date: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueridoDiarioSyncReport {
    pub status: String,
    pub source_url: String,
    pub cache_path: Option<String>,
    pub payload_sha256: Option<String>,
    pub cities_parsed: usize,
    pub municipalities_updated: usize,
    pub municipalities_with_official_domain: usize,
    pub official_channels_merged: usize,
    pub indicators_upserted: usize,
    pub detail: String,
}

fn extract_year_from_date_or_name(raw_date: &str, fallback_year: Option<i64>) -> Option<i64> {
    let trimmed = raw_date.trim();
    if trimmed.len() >= 10 {
        // dd/mm/yyyy
        if let Some(yr_part) = trimmed.get(6..10)
            && yr_part.bytes().all(|b| b.is_ascii_digit())
            && let Ok(yr) = yr_part.parse::<i64>()
            && (2000..=2100).contains(&yr)
        {
            return Some(yr);
        }
        // yyyy-mm-dd
        if let Some(yr_part) = trimmed.get(0..4)
            && yr_part.bytes().all(|b| b.is_ascii_digit())
            && let Ok(yr) = yr_part.parse::<i64>()
            && (2000..=2100).contains(&yr)
        {
            return Some(yr);
        }
    }
    fallback_year
}

fn extract_year_from_filename(name: &str) -> Option<i64> {
    for w in name.as_bytes().windows(4) {
        if w.iter().all(u8::is_ascii_digit)
            && let Ok(s) = std::str::from_utf8(w)
            && let Ok(yr) = s.parse::<i64>()
            && (2010..=2050).contains(&yr)
        {
            return Some(yr);
        }
    }
    None
}

fn is_falabr_resolved_status(raw_status: &str, valid_dias_resolucao: Option<f64>) -> bool {
    let norm = normalize_pt_ascii(raw_status);
    if norm.contains("concluid") || norm.contains("atendid") {
        return true;
    }
    if norm.contains("arquivad") {
        return valid_dias_resolucao.is_some();
    }
    false
}

/// Faz parsing streaming de um CSV do Fala.BR e-Ouv em RAM, filtrando `esfera == Municipal`,
/// descartando todos os campos nominais/demográficos/assunto e agregando por `((mun_norm, uf), year)`.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn stream_parse_falabr_csv<R: BufRead>(
    reader: &mut R,
    fallback_year: Option<i64>,
    uf_filter: Option<&str>,
    years_filter: &[i64],
    agg: &mut BTreeMap<((String, String), i64), FalabrMunYearAgg>,
) -> StoreResult<(usize, usize)> {
    stream_parse_falabr_csv_with_adherence(
        reader,
        fallback_year,
        uf_filter,
        years_filter,
        agg,
        None,
    )
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn stream_parse_falabr_csv_with_adherence<R: BufRead>(
    reader: &mut R,
    fallback_year: Option<i64>,
    uf_filter: Option<&str>,
    years_filter: &[i64],
    agg: &mut BTreeMap<((String, String), i64), FalabrMunYearAgg>,
    adherent_muns: Option<&mut BTreeSet<(String, String)>>,
) -> StoreResult<(usize, usize)> {
    stream_parse_falabr_csv_with_adherence_and_unattributed(
        reader,
        fallback_year,
        uf_filter,
        years_filter,
        agg,
        adherent_muns,
        None,
    )
}

pub(crate) fn stream_parse_falabr_csv_with_adherence_and_unattributed<R: BufRead>(
    reader: &mut R,
    fallback_year: Option<i64>,
    uf_filter: Option<&str>,
    years_filter: &[i64],
    agg: &mut BTreeMap<((String, String), i64), FalabrMunYearAgg>,
    mut adherent_muns: Option<&mut BTreeSet<(String, String)>>,
    mut unattributed_municipal_rows: Option<&mut usize>,
) -> StoreResult<(usize, usize)> {
    let mut buf = Vec::with_capacity(4096);
    if reader
        .read_until(b'\n', &mut buf)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao ler cabeçalho Fala.BR: {e}")))?
        == 0
    {
        return Ok((0, 0));
    }

    let header_line = decode_cp1252_line(&buf);
    let delim = detect_csv_delimiter(&header_line);
    let headers: HashMap<String, usize> = parse_delimited_line(&header_line, delim)
        .into_iter()
        .enumerate()
        .map(|(i, h)| (normalize_header_key(&h), i))
        .collect();

    let find_col = |candidates: &[&str]| -> Option<usize> {
        candidates.iter().find_map(|c| headers.get(*c).copied())
    };

    let i_esfera = find_col(&["esfera"]);
    let i_data_reg = find_col(&["data_registro", "data_de_registro"]);
    let i_mun_org = find_col(&["municipio_do_orgao", "municipio_orgao"]);
    let i_uf_org = find_col(&["uf_do_orgao", "uf_orgao"]);
    let i_dias_res = find_col(&["dias_para_resolucao", "tempo_resolucao"]);
    let i_dias_atraso = find_col(&["dias_de_atraso"]);
    let i_situacao = find_col(&["situacao"]);

    let Some(i_esfera) = i_esfera else {
        return Ok((0, 0));
    };

    let mut rows_read = 0_usize;
    let mut municipal_rows = 0_usize;

    loop {
        buf.clear();
        let n = reader
            .read_until(b'\n', &mut buf)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao ler linha Fala.BR: {e}")))?;
        if n == 0 {
            break;
        }
        let line = decode_cp1252_line(&buf);
        if line.trim().is_empty() {
            continue;
        }
        rows_read += 1;

        let cols = parse_delimited_line(&line, delim);
        let get = |idx: Option<usize>| idx.and_then(|i| cols.get(i)).map(|s| s.trim());

        let esfera = get(Some(i_esfera)).unwrap_or("");
        if !esfera.eq_ignore_ascii_case("municipal") {
            continue;
        }

        // Exige município/UF válidos do órgão municipal destinatário (Zero-PII e sem
        // fallback para `municipio_manifestacao` do cidadão, evitando falso-aderente em T1).
        let (mun_raw, uf_raw) = match (get(i_mun_org), get(i_uf_org)) {
            (Some(m), Some(u))
                if !m.is_empty()
                    && !m.eq_ignore_ascii_case("nao informado")
                    && !m.eq_ignore_ascii_case("não informado")
                    && u.len() == 2
                    && !u.eq_ignore_ascii_case("NI") =>
            {
                (m, u)
            }
            _ => {
                if let Some(ref mut cnt) = unattributed_municipal_rows {
                    **cnt += 1;
                }
                continue;
            }
        };

        let uf_upper = uf_raw.to_ascii_uppercase();
        if let Some(uf_req) = uf_filter
            && uf_upper != uf_req
        {
            continue;
        }
        let mun_norm = normalize_pt_ascii(mun_raw);
        if mun_norm.is_empty() {
            continue;
        }
        if let Some(ref mut adh) = adherent_muns {
            adh.insert((mun_norm.clone(), uf_upper.clone()));
        }

        let Some(year) = extract_year_from_date_or_name(
            get(i_data_reg).unwrap_or(""),
            fallback_year,
        ) else {
            continue;
        };
        if !years_filter.is_empty() && !years_filter.contains(&year) {
            continue;
        }

        municipal_rows += 1;
        let entry = agg.entry(((mun_norm, uf_upper), year)).or_default();
        entry.total += 1;

        let valid_dias_res = get(i_dias_res).and_then(parse_br_float).filter(|d| *d >= 0.0);
        if let Some(sit) = get(i_situacao) {
            if is_falabr_resolved_status(sit, valid_dias_res) {
                entry.resolved += 1;
            } else if normalize_pt_ascii(sit).contains("arquivad") {
                entry.archived_without_response += 1;
            }
        }
        if let Some(d) = valid_dias_res {
            entry.sum_resolution_days += d;
            entry.count_resolution_days += 1;
        }
        if let Some(delay) = get(i_dias_atraso).and_then(parse_br_float)
            && delay > 0.0
        {
            entry.delayed += 1;
        }
    }

    Ok((rows_read, municipal_rows))
}

fn load_mun_lookup_by_name_uf_scoped(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
) -> StoreResult<HashMap<(String, String), String>> {
    let uf_parent = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| format!("br-{}", u.to_ascii_lowercase()));
    let rows = if let Some(ref pid) = uf_parent {
        db.query_rows(
            "SELECT id, name, parent_id FROM territories WHERE level = 'municipality' AND parent_id = ?1",
            &[SqlParam::from(pid)],
        )?
    } else {
        db.query_rows(
            "SELECT id, name, parent_id FROM territories WHERE level = 'municipality'",
            &[],
        )?
    };
    let mut map = HashMap::with_capacity(rows.len() * 2);
    for r in rows {
        let tid = r.get_string(0)?;
        let name = r.get_string(1)?;
        let parent_id = r.get_opt_string(2)?.unwrap_or_default();
        let uf_from_parent = parent_id
            .strip_prefix("br-")
            .unwrap_or("")
            .to_ascii_uppercase();
        if uf_from_parent.len() == 2 {
            map.insert((normalize_pt_ascii(&name), uf_from_parent), tid.clone());
        }
    }
    Ok(map)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn persist_falabr_aggregations_db(
    db: &CivicSqlDb,
    agg: &BTreeMap<((String, String), i64), FalabrMunYearAgg>,
    payload_sha256: &str,
    source_url: &str,
) -> StoreResult<(usize, usize, Vec<i64>)> {
    persist_falabr_aggregations_with_scope_db(
        db,
        agg,
        &BTreeSet::new(),
        None,
        &[],
        !agg.is_empty(),
        payload_sha256,
        source_url,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn persist_falabr_aggregations_with_scope_db(
    db: &CivicSqlDb,
    agg: &BTreeMap<((String, String), i64), FalabrMunYearAgg>,
    adherent_muns: &BTreeSet<(String, String)>,
    uf_filter: Option<&str>,
    years_filter: &[i64],
    has_source_data: bool,
    payload_sha256: &str,
    source_url: &str,
) -> StoreResult<(usize, usize, Vec<i64>)> {
    let mun_by_name_uf = load_mun_lookup_by_name_uf_scoped(db, uf_filter)?;
    let current_yr = i64::from(Utc::now().year());
    let max_year = agg
        .keys()
        .map(|(_, yr)| *yr)
        .max()
        .or_else(|| years_filter.iter().copied().max())
        .unwrap_or(current_yr);
    let now = utc_now_iso();
    let src_name = "CGU / Fala.BR e-Ouv (Dados Abertos)";

    let db_adherent_tids: HashSet<String> = {
        let mut set = HashSet::new();
        for r in db.query_rows(
            "SELECT DISTINCT at.territory_id
             FROM authority_territories at
             JOIN authority_units au ON au.id = at.authority_unit_id
             WHERE au.scope_level = 'municipal'
               AND lower(COALESCE(au.official_channels_json, '')) LIKE '%falabr.cgu.gov.br%'",
            &[],
        )? {
            if let Ok(tid) = r.get_string(0) {
                set.insert(tid);
            }
        }
        for r in db.query_rows(
            "SELECT territory_id FROM territory_data_provenance
             WHERE source_code = 'falabr_cgu_ouvidorias'
               AND status IN ('ingested', 'measured_zero')",
            &[],
        )? {
            if let Ok(tid) = r.get_string(0) {
                set.insert(tid);
            }
        }
        set
    };

    let mut matched_by_tid: BTreeMap<String, Vec<(i64, &FalabrMunYearAgg)>> = BTreeMap::new();
    let mut years_set = BTreeSet::new();
    let mut adherent_tids: HashSet<String> = db_adherent_tids;

    for (mun_norm, uf) in adherent_muns {
        if let Some(tid) = mun_by_name_uf.get(&(mun_norm.clone(), uf.clone())) {
            adherent_tids.insert(tid.clone());
        }
    }

    for (((mun_norm, uf), yr), stats) in agg {
        if let Some(tid) = mun_by_name_uf.get(&(mun_norm.clone(), uf.clone())) {
            adherent_tids.insert(tid.clone());
            matched_by_tid
                .entry(tid.clone())
                .or_default()
                .push((*yr, stats));
            years_set.insert(*yr);
        }
    }

    let mut indicators_upserted = 0_usize;
    let mut muns_updated = 0_usize;

    db.in_transaction(|tx| {
        for (tid, series) in &matched_by_tid {
            muns_updated += 1;
            let mut total_all_years = 0_i64;
            let mut latest_yr = 0_i64;
            let mut has_provisional = false;

            for (yr, stats) in series {
                latest_yr = latest_yr.max(*yr);
                total_all_years = total_all_years.saturating_add(stats.total as i64);
                let is_prov = *yr >= max_year && max_year >= current_yr;
                has_provisional |= is_prov;
                let ref_period = yr.to_string();

                let open_or_censored = stats.total.saturating_sub(stats.resolved);
                let (resolution_rate_pct, censorship_rate_pct) = if stats.total > 0 {
                    (
                        (stats.resolved as f64 / stats.total as f64) * 100.0,
                        (open_or_censored as f64 / stats.total as f64) * 100.0,
                    )
                } else {
                    (0.0, 0.0)
                };

                let mut metrics = vec![
                    ("falabr_manifestacoes_total", stats.total as f64, "manifestacoes"),
                    ("falabr_manifestacoes_concluidas", stats.resolved as f64, "manifestacoes"),
                    ("falabr_manifestacoes_abertas", open_or_censored as f64, "manifestacoes"),
                    ("falabr_taxa_resolucao_pct", resolution_rate_pct, "%"),
                    ("falabr_taxa_censura_pct", censorship_rate_pct, "%"),
                    ("falabr_manifestacoes_atrasadas", stats.delayed as f64, "manifestacoes"),
                ];
                if stats.count_resolution_days > 0 {
                    let avg_days = stats.sum_resolution_days / (stats.count_resolution_days as f64);
                    metrics.push(("falabr_tempo_medio_resposta_dias", avg_days, "dias"));
                }

                for (key, val, unit) in metrics {
                    let Some(scaled) = checked_scale_metric_x10000(val) else {
                        continue;
                    };
                    tx.execute(
                        INDICATOR_UPSERT_SQL,
                        &[
                            SqlParam::from(tid),
                            SqlParam::from(key),
                            SqlParam::Int(scaled),
                            SqlParam::from(unit),
                            SqlParam::Int(*yr),
                            SqlParam::from(src_name),
                            SqlParam::from(source_url),
                            SqlParam::Int(i64::from(is_prov)),
                            SqlParam::from(&ref_period),
                            SqlParam::from(&now),
                        ],
                    )?;
                    indicators_upserted += 1;
                }
            }

            let prov_period = latest_yr.to_string();
            let meta = ProvenanceMeta {
                source_total_records: Some(total_all_years),
                is_truncated: false,
                reference_period: Some(&prov_period),
                is_provisional: has_provisional,
                budget_basis: None,
            };
            let outcome: OfficialFetchOutcome<i64> = OfficialFetchOutcome::Ingested {
                items: total_all_years,
                reference_year: Some(latest_yr),
                source_url: source_url.to_owned(),
                payload_sha256: payload_sha256.to_owned(),
                detail: format!(
                    "{total_all_years} manifestações municipais agregadas em {} ano(s) (Zero-PII).",
                    series.len()
                ),
            };
            record_outcome_provenance_with_meta_db(
                tx,
                tid,
                "F",
                "falabr_cgu_ouvidorias",
                "CGU / Fala.BR e-Ouv — Manifestações Municipais Agregadas (Zero-PII)",
                &outcome,
                |&cnt| cnt,
                &now,
                &meta,
            )?;
        }

        if has_source_data {
            let mut absent_tids: Vec<String> = mun_by_name_uf
                .values()
                .filter(|tid| !matched_by_tid.contains_key(*tid))
                .cloned()
                .collect();
            absent_tids.sort();
            absent_tids.dedup();
            let prov_period = max_year.to_string();
            let absent_meta = ProvenanceMeta {
                source_total_records: Some(0),
                is_truncated: false,
                reference_period: Some(&prov_period),
                is_provisional: false,
                budget_basis: None,
            };
            for tid in absent_tids {
                let outcome: OfficialFetchOutcome<i64> = if adherent_tids.contains(&tid) {
                    OfficialFetchOutcome::MeasuredZero {
                        reference_year: Some(max_year),
                        source_url: source_url.to_owned(),
                        payload_sha256: payload_sha256.to_owned(),
                        detail: format!(
                            "Município aderente ao Fala.BR e-Ouv com 0 manifestações no recorte {prov_period} (zero medido)."
                        ),
                    }
                } else {
                    OfficialFetchOutcome::Inapplicable {
                        reference_year: Some(max_year),
                        source_url: source_url.to_owned(),
                        payload_sha256: payload_sha256.to_owned(),
                        detail: String::from(
                            "Município sem adesão ou órgão municipal registrado no dump nacional Fala.BR e-Ouv (ouvidoria própria / não aderente — inaplicável).",
                        ),
                    }
                };
                record_outcome_provenance_with_meta_db(
                    tx,
                    &tid,
                    "F",
                    "falabr_cgu_ouvidorias",
                    "CGU / Fala.BR e-Ouv — Manifestações Municipais Agregadas (Zero-PII)",
                    &outcome,
                    |&cnt| cnt,
                    &now,
                    &absent_meta,
                )?;
            }
        }
        Ok(())
    })?;

    Ok((muns_updated, indicators_upserted, years_set.into_iter().collect()))
}

/// Sincroniza agregados municipais anuais do Fala.BR e-Ouv (CGU, Zero-PII).
/// Prioriza cache local `data/raw/falabr/manifestacoes-ouvidoria.zip`.
pub async fn sync_falabr_ouvidorias_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    online: bool,
    uf_filter: Option<&str>,
    years_filter: &[i64],
) -> StoreResult<FalabrOuvidoriasReport> {
    db.init_schema()?;
    let norm_uf = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase);
    let cache_dir = source_cache_dir(raw_dir, "falabr");
    let zip_path = cache_dir.join("manifestacoes-ouvidoria.zip");

    let payload_sha256 = if is_valid_zip_file(&zip_path) {
        sha256_file(&zip_path)
            .map_err(|e| StoreError::BadRequest(format!("Erro SHA-256 Fala.BR: {e}")))?
    } else if online {
        let client = build_http_client(120)
            .map_err(|e| StoreError::BadRequest(format!("Erro cliente HTTP Fala.BR: {e}")))?;
        match stream_download_to_cache(&client, &[FALABR_OUVIDORIA_ZIP_URL], &zip_path).await {
            Ok((_url, sha)) => sha,
            Err(err) => {
                return Ok(FalabrOuvidoriasReport {
                    status: String::from("source_unavailable"),
                    source_url: String::from(FALABR_OUVIDORIA_ZIP_URL),
                    cache_path: None,
                    payload_sha256: None,
                    csv_files_read: 0,
                    rows_read: 0,
                    municipal_rows_matched: 0,
                    municipalities_updated: 0,
                    indicators_upserted: 0,
                    years_covered: Vec::new(),
                    unattributed_municipal_rows: 0,
                    detail: format!("Falha ao baixar Fala.BR e-Ouv: {err}"),
                });
            }
        }
    } else {
        return Ok(FalabrOuvidoriasReport {
            status: String::from("source_unavailable"),
            source_url: String::from(FALABR_OUVIDORIA_ZIP_URL),
            cache_path: None,
            payload_sha256: None,
            csv_files_read: 0,
            rows_read: 0,
            municipal_rows_matched: 0,
            municipalities_updated: 0,
            indicators_upserted: 0,
            years_covered: Vec::new(),
            unattributed_municipal_rows: 0,
            detail: format!(
                "Cache Fala.BR ausente em {} e modo offline ativo.",
                zip_path.display()
            ),
        });
    };

    let file = File::open(&zip_path)
        .map_err(|e| StoreError::BadRequest(format!("Falha ao abrir {}: {e}", zip_path.display())))?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| StoreError::BadRequest(format!("ZIP Fala.BR inválido: {e}")))?;

    let mut csv_files_read = 0_usize;
    let mut total_rows = 0_usize;
    let mut total_mun_rows = 0_usize;
    let mut total_unattributed_municipal_rows = 0_usize;
    let mut agg: BTreeMap<((String, String), i64), FalabrMunYearAgg> = BTreeMap::new();
    let mut adherent_muns: BTreeSet<(String, String)> = BTreeSet::new();

    for idx in 0..archive.len() {
        let entry = archive
            .by_index(idx)
            .map_err(|e| StoreError::BadRequest(format!("Erro entrada ZIP Fala.BR: {e}")))?;
        let name = entry
            .name()
            .map_err(|e| StoreError::BadRequest(format!("Nome de entrada ZIP Fala.BR inválido: {e}")))?
            .into_owned();
        if !name.to_ascii_lowercase().ends_with(".csv") {
            continue;
        }
        let fallback_yr = extract_year_from_filename(&name);
        let mut reader = BufReader::with_capacity(64 * 1024, entry);
        let (rows, mun_rows) = stream_parse_falabr_csv_with_adherence_and_unattributed(
            &mut reader,
            fallback_yr,
            norm_uf.as_deref(),
            years_filter,
            &mut agg,
            Some(&mut adherent_muns),
            Some(&mut total_unattributed_municipal_rows),
        )?;
        csv_files_read += 1;
        total_rows += rows;
        total_mun_rows += mun_rows;
    }

    let (muns_updated, indicators_upserted, years_covered) =
        persist_falabr_aggregations_with_scope_db(
            db,
            &agg,
            &adherent_muns,
            norm_uf.as_deref(),
            years_filter,
            csv_files_read > 0 && total_rows > 0,
            &payload_sha256,
            FALABR_OUVIDORIA_ZIP_URL,
        )?;

    // Registra auditoria nacional explícita com unattributed_municipal_rows em provenance.
    if total_rows > 0 {
        let now = utc_now_iso();
        let ref_yr = years_covered.iter().copied().max().unwrap_or_else(|| i64::from(Utc::now().year()));
        let yr_str = ref_yr.to_string();
        let meta = ProvenanceMeta {
            source_total_records: Some(total_rows as i64),
            is_truncated: false,
            reference_period: Some(&yr_str),
            is_provisional: ref_yr >= i64::from(Utc::now().year()),
            budget_basis: None,
        };
        let _ = db.in_transaction(|tx| {
            upsert_data_provenance_with_meta_db(
                tx,
                "br",
                "F",
                "falabr_cgu_ouvidorias",
                "CGU / Fala.BR e-Ouv — Manifestações Municipais Agregadas (Zero-PII)",
                "ingested",
                Some(ref_yr),
                total_mun_rows as i64,
                Some(FALABR_OUVIDORIA_ZIP_URL),
                Some(&payload_sha256),
                &format!(
                    "Streaming Zero-PII: municipal_rows={total_mun_rows}, unattributed_municipal_rows={total_unattributed_municipal_rows}, muns_updated={muns_updated}."
                ),
                &now,
                &meta,
            )
        });
    }

    Ok(FalabrOuvidoriasReport {
        status: String::from("ingested"),
        source_url: String::from(FALABR_OUVIDORIA_ZIP_URL),
        cache_path: Some(zip_path.display().to_string()),
        payload_sha256: Some(payload_sha256),
        csv_files_read,
        rows_read: total_rows,
        municipal_rows_matched: total_mun_rows,
        municipalities_updated: muns_updated,
        indicators_upserted,
        years_covered,
        unattributed_municipal_rows: total_unattributed_municipal_rows,
        detail: format!(
            "Fala.BR e-Ouv processado em streaming Zero-PII: {total_mun_rows} registros municipais em {muns_updated} municípios (unattributed_municipal_rows={total_unattributed_municipal_rows})."
        ),
    })
}

/// Faz parsing de `GET https://api.queridodiario.org.br/cities`, filtrando URLs pelo
/// validador estrito [`is_official_brazilian_domain`].
pub(crate) fn parse_querido_diario_cities(raw_bytes: &[u8]) -> Result<Vec<QueridoDiarioCity>, String> {
    let val: Value =
        serde_json::from_slice(raw_bytes).map_err(|e| format!("JSON Querido Diário inválido: {e}"))?;
    let items = val
        .get("cities")
        .and_then(Value::as_array)
        .or_else(|| val.as_array())
        .ok_or_else(|| String::from("Campo 'cities' ausente na resposta do Querido Diário."))?;

    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let ibge7 = digits_only(
            item.get("territory_id")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        if ibge7.len() != 7 {
            continue;
        }
        let level = match item.get("level") {
            Some(Value::String(s)) => s.trim().parse::<u8>().unwrap_or(0),
            Some(Value::Number(n)) => n.as_u64().unwrap_or(0).min(255) as u8,
            _ => 0,
        };
        let urls: Vec<String> = item
            .get("publication_urls")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        let total_urls = urls.len();
        let official_urls: Vec<String> = urls
            .into_iter()
            .filter(|u| is_official_brazilian_domain(u))
            .collect();
        let availability_date = item
            .get("availability_date")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        out.push(QueridoDiarioCity {
            ibge7,
            level,
            total_urls,
            official_urls,
            availability_date,
        });
    }
    Ok(out)
}

pub(crate) fn persist_querido_diario_db(
    db: &CivicSqlDb,
    cities: &[QueridoDiarioCity],
    payload_sha256: &str,
    uf_filter: Option<&str>,
) -> StoreResult<(usize, usize, usize, usize)> {
    let norm_uf = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase);
    let uf_parent = norm_uf.as_deref().map(|u| format!("br-{}", u.to_lowercase()));

    let mun_rows = if let Some(ref pid) = uf_parent {
        db.query_rows(
            "SELECT ibge_code, id FROM territories WHERE level = 'municipality' AND ibge_code IS NOT NULL AND parent_id = ?1",
            &[SqlParam::from(pid)],
        )?
    } else {
        db.query_rows(
            "SELECT ibge_code, id FROM territories WHERE level = 'municipality' AND ibge_code IS NOT NULL",
            &[],
        )?
    };
    let mun_by_ibge: HashMap<String, String> = mun_rows
        .into_iter()
        .filter_map(|r| Some((r.get_string(0).ok()?, r.get_string(1).ok()?)))
        .collect();

    // Mapeia autoridade executiva municipal (`executive_head`) para enriquecer official_channels_json.
    let auth_rows = db.query_rows(
        "SELECT at.territory_id, au.id, au.official_channels_json
         FROM authority_territories at
         JOIN authority_units au ON au.id = at.authority_unit_id
         WHERE au.scope_level = 'municipal' AND au.unit_kind = 'executive_head'",
        &[],
    )?;
    let mut exec_auth_by_tid: HashMap<String, (String, String)> = HashMap::new();
    for r in auth_rows {
        if let (Ok(tid), Ok(aid), Ok(ch)) = (r.get_string(0), r.get_string(1), r.get_string(2)) {
            exec_auth_by_tid.entry(tid).or_insert((aid, ch));
        }
    }

    let now = utc_now_iso();
    let current_year = now
        .get(..4)
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(2026);
    let src_name = "Querido Diário / Open Knowledge Brasil";

    let mut muns_updated = 0_usize;
    let mut with_official_domain = 0_usize;
    let mut official_channels_merged = 0_usize;
    let mut indicators_upserted = 0_usize;

    db.in_transaction(|tx| {
        for city in cities {
            let Some(tid) = mun_by_ibge.get(&city.ibge7) else {
                continue;
            };
            muns_updated += 1;

            let ref_year = city
                .availability_date
                .as_deref()
                .and_then(|d| d.get(..4))
                .and_then(|y| y.parse::<i64>().ok())
                .filter(|&y| (2000..=2100).contains(&y))
                .unwrap_or(current_year);
            let ref_year_str = ref_year.to_string();

            let metrics = [
                ("querido_diario_nivel_cobertura", f64::from(city.level), "nivel"),
                (
                    "querido_diario_urls_oficiais_qtd",
                    city.official_urls.len() as f64,
                    "canais",
                ),
                (
                    "querido_diario_urls_total_qtd",
                    city.total_urls as f64,
                    "canais",
                ),
            ];
            for (key, val, unit) in metrics {
                let Some(scaled) = checked_scale_metric_x10000(val) else {
                    continue;
                };
                tx.execute(
                    INDICATOR_UPSERT_SQL,
                    &[
                        SqlParam::from(tid),
                        SqlParam::from(key),
                        SqlParam::Int(scaled),
                        SqlParam::from(unit),
                        SqlParam::Int(ref_year),
                        SqlParam::from(src_name),
                        SqlParam::from(QUERIDO_DIARIO_CITIES_URL),
                        SqlParam::Int(0),
                        SqlParam::from(&ref_year_str),
                        SqlParam::from(&now),
                    ],
                )?;
                indicators_upserted += 1;
            }

            let meta = ProvenanceMeta {
                source_total_records: Some(city.total_urls as i64),
                is_truncated: false,
                reference_period: city.availability_date.as_deref().or(Some(&ref_year_str)),
                is_provisional: false,
                budget_basis: None,
            };

            let qd_status = if city.level > 0 || city.total_urls > 0 {
                "ingested"
            } else {
                "connector_pending"
            };
            upsert_data_provenance_with_meta_db(
                tx,
                tid,
                "F",
                "querido_diario_municipios",
                "Querido Diário (OKBR) — Cobertura de Diários Oficiais Municipais",
                qd_status,
                Some(ref_year),
                city.official_urls.len() as i64,
                Some(QUERIDO_DIARIO_CITIES_URL),
                Some(payload_sha256),
                &format!(
                    "Nível {} no Querido Diário; {} URL(s) oficial(is) validada(s) de {} total.",
                    city.level,
                    city.official_urls.len(),
                    city.total_urls
                ),
                &now,
                &meta,
            )?;

            if !city.official_urls.is_empty() {
                with_official_domain += 1;
                if let Some((auth_id, existing_ch)) = exec_auth_by_tid.get(tid) {
                    let overlay = json!({
                        "diario_oficial_url": city.official_urls[0],
                        "diario_oficial_urls_oficiais": city.official_urls,
                        "diario_oficial_dominio_validado": true,
                        "querido_diario_verified_at": now,
                    })
                    .to_string();
                    let merged = merge_json_objects(existing_ch, &overlay);
                    let changed = tx.execute(
                        "UPDATE authority_units SET official_channels_json = ?1 WHERE id = ?2",
                        &[SqlParam::from(merged), SqlParam::from(auth_id)],
                    )?;
                    if changed > 0 {
                        official_channels_merged += 1;
                    }
                }

                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "F",
                    "canais_institucionais_verificados",
                    "Canais Oficiais Validados (.gov.br / .leg.br / .mp.br / .jus.br)",
                    "ingested",
                    Some(ref_year),
                    city.official_urls.len() as i64,
                    Some(city.official_urls[0].as_str()),
                    Some(payload_sha256),
                    &format!(
                        "{} URL(s) de diário oficial validadas por domínio oficial brasileiro via Querido Diário.",
                        city.official_urls.len()
                    ),
                    &now,
                    &meta,
                )?;
            }
        }
        Ok(())
    })?;

    Ok((
        muns_updated,
        with_official_domain,
        official_channels_merged,
        indicators_upserted,
    ))
}

/// Sincroniza cobertura de diários oficiais municipais do Querido Diário (`api.queridodiario.org.br/cities`),
/// validando domínios oficiais via [`is_official_brazilian_domain`].
pub async fn sync_querido_diario_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    online: bool,
    uf_filter: Option<&str>,
) -> StoreResult<QueridoDiarioSyncReport> {
    db.init_schema()?;
    let cache_dir = source_cache_dir(raw_dir, "querido_diario");
    let cache_path = cache_dir.join("cities.json");

    let (raw_bytes, payload_sha256) = if cache_path.is_file()
        && let Ok(bytes) = std::fs::read(&cache_path)
        && !bytes.is_empty()
        && serde_json::from_slice::<Value>(&bytes).is_ok()
    {
        let sha = sha256_hex(&bytes);
        (bytes, sha)
    } else if online {
        let client = build_http_client(90).map_err(|e| {
            StoreError::BadRequest(format!("Erro cliente HTTP Querido Diário: {e}"))
        })?;
        match get_bytes_with_retry(&client, QUERIDO_DIARIO_CITIES_URL, &[], 2).await {
            Ok((status, bytes)) if (200..300).contains(&status) && !bytes.is_empty() => {
                if serde_json::from_slice::<Value>(&bytes).is_err() {
                    return Ok(QueridoDiarioSyncReport {
                        status: String::from("source_unavailable"),
                        source_url: String::from(QUERIDO_DIARIO_CITIES_URL),
                        cache_path: None,
                        payload_sha256: None,
                        cities_parsed: 0,
                        municipalities_updated: 0,
                        municipalities_with_official_domain: 0,
                        official_channels_merged: 0,
                        indicators_upserted: 0,
                        detail: String::from("Resposta do Querido Diário não é JSON válido."),
                    });
                }
                let _ = std::fs::create_dir_all(&cache_dir);
                let tmp = cache_path.with_extension("json.part");
                if std::fs::write(&tmp, &bytes).is_ok() {
                    let _ = std::fs::rename(&tmp, &cache_path);
                }
                let sha = sha256_hex(&bytes);
                (bytes, sha)
            }
            Ok((status, _)) => {
                return Ok(QueridoDiarioSyncReport {
                    status: String::from("source_unavailable"),
                    source_url: String::from(QUERIDO_DIARIO_CITIES_URL),
                    cache_path: None,
                    payload_sha256: None,
                    cities_parsed: 0,
                    municipalities_updated: 0,
                    municipalities_with_official_domain: 0,
                    official_channels_merged: 0,
                    indicators_upserted: 0,
                    detail: format!("Querido Diário retornou HTTP {status}."),
                });
            }
            Err(err) => {
                return Ok(QueridoDiarioSyncReport {
                    status: String::from("source_unavailable"),
                    source_url: String::from(QUERIDO_DIARIO_CITIES_URL),
                    cache_path: None,
                    payload_sha256: None,
                    cities_parsed: 0,
                    municipalities_updated: 0,
                    municipalities_with_official_domain: 0,
                    official_channels_merged: 0,
                    indicators_upserted: 0,
                    detail: format!("Querido Diário indisponível: {err}"),
                });
            }
        }
    } else {
        return Ok(QueridoDiarioSyncReport {
            status: String::from("source_unavailable"),
            source_url: String::from(QUERIDO_DIARIO_CITIES_URL),
            cache_path: None,
            payload_sha256: None,
            cities_parsed: 0,
            municipalities_updated: 0,
            municipalities_with_official_domain: 0,
            official_channels_merged: 0,
            indicators_upserted: 0,
            detail: format!(
                "Cache Querido Diário ausente em {} e modo offline ativo.",
                cache_path.display()
            ),
        });
    };

    let cities = parse_querido_diario_cities(&raw_bytes).map_err(StoreError::BadRequest)?;
    let (muns_updated, with_official_domain, official_channels_merged, indicators_upserted) =
        persist_querido_diario_db(db, &cities, &payload_sha256, uf_filter)?;

    Ok(QueridoDiarioSyncReport {
        status: String::from("ingested"),
        source_url: String::from(QUERIDO_DIARIO_CITIES_URL),
        cache_path: cache_path.is_file().then(|| cache_path.display().to_string()),
        payload_sha256: Some(payload_sha256),
        cities_parsed: cities.len(),
        municipalities_updated: muns_updated,
        municipalities_with_official_domain: with_official_domain,
        official_channels_merged,
        indicators_upserted,
        detail: format!(
            "{muns_updated} municípios atualizados ({with_official_domain} com domínio oficial validado)."
        ),
    })
}

#[derive(Debug, Default, Clone)]
pub(crate) struct FalabrLaiAgg {
    pub total: usize,
    pub attended: usize,
    pub sigilo_denials: usize,
    pub open: usize,
    pub over_30d: usize,
    pub sum_response_days: f64,
    pub count_response_days: usize,
    pub response_days_samples: Vec<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FalabrLaiSyncReport {
    pub status: String,
    pub source_urls: Vec<String>,
    pub cache_paths: Vec<String>,
    pub payload_sha256: Option<String>,
    pub csv_files_read: usize,
    pub rows_read: usize,
    pub municipal_rows_matched: usize,
    pub federal_rows_matched: usize,
    pub territories_updated: usize,
    pub indicators_upserted: usize,
    pub years_covered: Vec<i64>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QdGazettesSyncReport {
    pub status: String,
    pub source_url: String,
    pub municipalities_checked: usize,
    pub municipalities_ingested: usize,
    pub municipalities_measured_zero: usize,
    pub municipalities_unavailable: usize,
    pub bronze_objects_stored: usize,
    pub bronze_bytes_stored: u64,
    pub detail: String,
}

enum TextEncoding {
    Undecided,
    Utf16Le,
    Utf8OrCp1252,
}

fn decode_cp1252_byte(b: u8) -> char {
    const CP1252_EXTRA: [char; 32] = [
        '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}',
        '\u{2021}', '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}',
        '\u{017D}', '\u{008F}', '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}',
        '\u{2022}', '\u{2013}', '\u{2014}', '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}',
        '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
    ];
    if (0x80..=0x9F).contains(&b) {
        CP1252_EXTRA[(b - 0x80) as usize]
    } else {
        b as char
    }
}

/// Leitor CSV streaming compatível com UTF-16LE (BOM `\xFF\xFE`, padrão CGU Fala.BR LAI)
/// e UTF-8/CP1252, preservando `\r`/`\n` e sequências multi-byte entre fronteiras de leitura,
/// respeitando quebras de linha dentro de campos entre aspas sem carregar o CSV inteiro em RAM.
struct StreamingCsvRecordReader<R: Read> {
    reader: R,
    encoding: TextEncoding,
    pending_bytes: Vec<u8>,
    char_buf: Vec<char>,
    char_pos: usize,
    eof: bool,
    delim: Option<char>,
}

impl<R: Read> StreamingCsvRecordReader<R> {
    fn new(reader: R) -> Self {
        Self {
            reader,
            encoding: TextEncoding::Undecided,
            pending_bytes: Vec::new(),
            char_buf: Vec::new(),
            char_pos: 0,
            eof: false,
            delim: None,
        }
    }

    fn push_filtered_str(&mut self, s: &str) {
        for c in s.chars() {
            if c != '\u{FEFF}' && c != '\0' {
                self.char_buf.push(c);
            }
        }
    }

    fn decode_utf8_or_cp1252_chunk(&mut self, data: &[u8], at_eof: bool) {
        let mut pos = 0_usize;
        while pos < data.len() {
            match std::str::from_utf8(&data[pos..]) {
                Ok(valid) => {
                    self.push_filtered_str(valid);
                    pos = data.len();
                }
                Err(err) => {
                    let valid_end = pos + err.valid_up_to();
                    if valid_end > pos
                        && let Ok(valid) = std::str::from_utf8(&data[pos..valid_end])
                    {
                        self.push_filtered_str(valid);
                    }
                    match err.error_len() {
                        None if !at_eof => {
                            // Sequência UTF-8 incompleta no fim do chunk; preserva para a próxima leitura.
                            self.pending_bytes.extend_from_slice(&data[valid_end..]);
                            break;
                        }
                        Some(bad_len) => {
                            for &b in &data[valid_end..valid_end + bad_len] {
                                let c = decode_cp1252_byte(b);
                                if c != '\0' {
                                    self.char_buf.push(c);
                                }
                            }
                            pos = valid_end + bad_len;
                        }
                        None => {
                            for &b in &data[valid_end..] {
                                let c = decode_cp1252_byte(b);
                                if c != '\0' {
                                    self.char_buf.push(c);
                                }
                            }
                            break;
                        }
                    }
                }
            }
        }
    }

    fn refill_chars(&mut self) -> StoreResult<bool> {
        self.char_buf.clear();
        self.char_pos = 0;

        let mut combined = std::mem::take(&mut self.pending_bytes);
        let mut raw = [0_u8; 64 * 1024];
        loop {
            let n = self.reader.read(&mut raw).map_err(|e| {
                StoreError::BadRequest(format!("Erro ao ler stream CSV Fala.BR LAI: {e}"))
            })?;
            if n == 0 {
                self.eof = true;
                break;
            }
            combined.extend_from_slice(&raw[..n]);
            // Aguarda ao menos 4 bytes antes de decidir UTF-16LE vs UTF-8/CP1252.
            if !matches!(self.encoding, TextEncoding::Undecided) || combined.len() >= 4 {
                break;
            }
        }

        if combined.is_empty() {
            return Ok(false);
        }

        let mut slice = combined.as_slice();
        if matches!(self.encoding, TextEncoding::Undecided) {
            if slice.len() >= 2 && slice[0] == 0xFF && slice[1] == 0xFE {
                self.encoding = TextEncoding::Utf16Le;
                slice = &slice[2..];
            } else if slice.len() >= 4 && slice[1] == 0 && slice[3] == 0 {
                self.encoding = TextEncoding::Utf16Le;
            } else {
                self.encoding = TextEncoding::Utf8OrCp1252;
                if slice.starts_with(&[0xEF, 0xBB, 0xBF]) {
                    slice = &slice[3..];
                }
            }
        }

        match self.encoding {
            TextEncoding::Utf16Le => {
                let even_len = (slice.len() / 2) * 2;
                if !self.eof && even_len < slice.len() {
                    self.pending_bytes.extend_from_slice(&slice[even_len..]);
                }
                let (pairs, _) = slice[..even_len].as_chunks::<2>();
                let units = pairs.iter().map(|c| u16::from_le_bytes(*c));
                for ch in char::decode_utf16(units) {
                    let c = ch.unwrap_or('\u{FFFD}');
                    if c != '\u{FEFF}' && c != '\0' {
                        self.char_buf.push(c);
                    }
                }
            }
            TextEncoding::Utf8OrCp1252 | TextEncoding::Undecided => {
                self.decode_utf8_or_cp1252_chunk(slice, self.eof);
            }
        }
        Ok(!self.char_buf.is_empty() || !self.eof)
    }

    fn next_char(&mut self) -> StoreResult<Option<char>> {
        while self.char_pos >= self.char_buf.len() {
            if self.eof || !self.refill_chars()? {
                return Ok(None);
            }
        }
        let c = self.char_buf[self.char_pos];
        self.char_pos += 1;
        Ok(Some(c))
    }

    fn peek_char(&mut self) -> StoreResult<Option<char>> {
        while self.char_pos >= self.char_buf.len() {
            if self.eof || !self.refill_chars()? {
                return Ok(None);
            }
        }
        Ok(Some(self.char_buf[self.char_pos]))
    }

    fn next_record(&mut self) -> StoreResult<Option<Vec<String>>> {
        let mut fields = Vec::new();
        let mut cur = String::new();
        let mut in_quotes = false;
        let mut any_char = false;

        loop {
            let Some(ch) = self.next_char()? else {
                if !any_char {
                    return Ok(None);
                }
                fields.push(cur);
                return Ok(Some(fields));
            };
            any_char = true;

            if in_quotes {
                if ch == '"' {
                    if self.peek_char()? == Some('"') {
                        let _ = self.next_char()?;
                        cur.push('"');
                    } else {
                        in_quotes = false;
                    }
                } else {
                    cur.push(ch);
                }
                continue;
            }

            if ch == '"' && cur.is_empty() {
                in_quotes = true;
                continue;
            }
            if ch == '\r' {
                if self.peek_char()? == Some('\n') {
                    let _ = self.next_char()?;
                }
                if fields.is_empty() && cur.trim().is_empty() {
                    any_char = false;
                    cur.clear();
                    continue;
                }
                fields.push(cur);
                return Ok(Some(fields));
            }
            if ch == '\n' {
                if fields.is_empty() && cur.trim().is_empty() {
                    any_char = false;
                    cur.clear();
                    continue;
                }
                fields.push(cur);
                return Ok(Some(fields));
            }
            if let Some(d) = self.delim {
                if ch == d {
                    fields.push(std::mem::take(&mut cur));
                    continue;
                }
            } else if ch == ';' || ch == ',' {
                self.delim = Some(ch);
                fields.push(std::mem::take(&mut cur));
                continue;
            }
            cur.push(ch);
        }
    }
}

fn parse_lai_date(raw: &str) -> Option<NaiveDate> {
    let s = raw.trim();
    if s.len() < 10 {
        return None;
    }
    NaiveDate::parse_from_str(&s[..10], "%d/%m/%Y")
        .or_else(|_| NaiveDate::parse_from_str(&s[..10], "%Y-%m-%d"))
        .ok()
}

fn is_lai_attended(decisao: &str, situacao: &str, has_decisao_col: bool) -> bool {
    let dec_norm = normalize_pt_ascii(decisao);
    if !dec_norm.is_empty() {
        return dec_norm.contains("concedid");
    }
    if !has_decisao_col {
        let sit_norm = normalize_pt_ascii(situacao);
        return sit_norm.contains("concluid") || sit_norm.contains("atendid");
    }
    false
}

fn is_lai_sigilo_denial(decisao: &str, especificacao: &str) -> bool {
    let dec_norm = normalize_pt_ascii(decisao);
    let esp_norm = normalize_pt_ascii(especificacao);
    if dec_norm.contains("sigil") {
        return true;
    }
    let is_denial_or_partial =
        dec_norm.contains("negad") || dec_norm.contains("parcialmente concedid");
    let mentions_sigilo = esp_norm.contains("sigil")
        || esp_norm.contains("classificad")
        || esp_norm.contains("artigos 23 e 24")
        || esp_norm.contains("art 23")
        || esp_norm.contains("art 24")
        || esp_norm.contains("dados pessoais")
        || esp_norm.contains("restric");
    is_denial_or_partial && mentions_sigilo
}

/// Faz parsing streaming (Zero-PII) de CSV `Pedidos_csv_{year}.csv` do Fala.BR e-SIC (LAI).
/// Descarta imediatamente `ResumoSolicitacao`, `DetalhamentoSolicitacao`, `Resposta`,
/// `DetalhamentoDecisao`, `MotivoNegativaAcesso`, `IdSolicitante`, `AssuntoPedido`, `SubAssuntoPedido` e `Tag`.
pub(crate) fn stream_parse_falabr_lai_csv<R: Read>(
    reader: R,
    fallback_year: Option<i64>,
    uf_filter: Option<&str>,
    years_filter: &[i64],
    mun_agg: &mut BTreeMap<((String, String), i64), FalabrLaiAgg>,
    br_agg: &mut BTreeMap<i64, FalabrLaiAgg>,
    mut adherent_muns: Option<&mut BTreeSet<(String, String)>>,
) -> StoreResult<(usize, usize, usize)> {
    let mut csv_reader = StreamingCsvRecordReader::new(reader);
    let Some(header_cols) = csv_reader.next_record()? else {
        return Ok((0, 0, 0));
    };
    let headers: HashMap<String, usize> = header_cols
        .into_iter()
        .enumerate()
        .map(|(i, h)| (normalize_header_key(&h), i))
        .collect();

    let find_col = |candidates: &[&str]| -> Option<usize> {
        candidates.iter().find_map(|c| headers.get(*c).copied())
    };
    let i_esfera = find_col(&["esfera"]);
    let i_mun_org = find_col(&[
        "municipio_do_orgao",
        "municipiodoorgao",
        "municipio_orgao",
        "municipioorgao",
        "municipio",
    ]);
    let i_uf_org = find_col(&["uf_do_orgao", "ufdoorgao", "uf_orgao", "uforgao", "uf"]);
    let i_situacao = find_col(&["situacao"]);
    let i_data_reg = find_col(&["data_registro", "dataregistro", "data_de_registro"]);
    let i_data_resp = find_col(&["data_resposta", "dataresposta", "data_da_resposta"]);
    let i_dias_res = find_col(&[
        "dias_para_resolucao",
        "diaspararesolucao",
        "tempo_resolucao",
        "tempo_resposta_dias",
    ]);
    let i_decisao = find_col(&["decisao"]);
    let i_espec_decisao = find_col(&[
        "especificacao_decisao",
        "especificacaodecisao",
        "especificacao_da_decisao",
    ]);

    if i_esfera.is_none() && i_decisao.is_none() && i_situacao.is_none() {
        return Ok((0, 0, 0));
    }

    let mut rows_read = 0_usize;
    let mut municipal_rows = 0_usize;
    let mut federal_rows = 0_usize;

    while let Some(cols) = csv_reader.next_record()? {
        if cols.is_empty() {
            continue;
        }
        rows_read += 1;

        let get = |idx: Option<usize>| idx.and_then(|i| cols.get(i)).map(|s| s.trim());
        let esfera = get(i_esfera).unwrap_or("");
        let decisao = get(i_decisao).unwrap_or("");
        let especificacao = get(i_espec_decisao).unwrap_or("");
        let situacao = get(i_situacao).unwrap_or("");
        let reg_str = get(i_data_reg).unwrap_or("");
        let resp_str = get(i_data_resp).unwrap_or("");

        let response_days = get(i_dias_res)
            .and_then(parse_br_float)
            .filter(|d| *d >= 0.0)
            .or_else(|| {
                let d_reg = parse_lai_date(reg_str)?;
                let d_resp = parse_lai_date(resp_str)?;
                let diff = (d_resp - d_reg).num_days();
                (diff >= 0).then_some(diff as f64)
            });

        let attended = is_lai_attended(decisao, situacao, i_decisao.is_some());
        let sigilo = is_lai_sigilo_denial(decisao, especificacao);
        let open = is_lai_open(decisao, situacao, attended, sigilo, resp_str, response_days);

        let Some(year) = extract_year_from_date_or_name(reg_str, fallback_year) else {
            continue;
        };

        if esfera.eq_ignore_ascii_case("municipal") {
            let (Some(m_raw), Some(u_raw)) = (get(i_mun_org), get(i_uf_org)) else {
                continue;
            };
            if m_raw.is_empty()
                || m_raw.eq_ignore_ascii_case("nao informado")
                || m_raw.eq_ignore_ascii_case("não informado")
                || u_raw.len() != 2
                || u_raw.eq_ignore_ascii_case("NI")
            {
                continue;
            }
            let uf_upper = u_raw.to_ascii_uppercase();
            if let Some(uf_req) = uf_filter
                && uf_upper != uf_req
            {
                continue;
            }
            let mun_norm = normalize_pt_ascii(m_raw);
            if mun_norm.is_empty() {
                continue;
            }
            if let Some(ref mut adh) = adherent_muns {
                adh.insert((mun_norm.clone(), uf_upper.clone()));
            }
            if !years_filter.is_empty() && !years_filter.contains(&year) {
                continue;
            }
            municipal_rows += 1;
            let e = mun_agg.entry(((mun_norm, uf_upper), year)).or_default();
            e.total += 1;
            if attended {
                e.attended += 1;
            }
            if sigilo {
                e.sigilo_denials += 1;
            }
            if open {
                e.open += 1;
            }
            if let Some(d) = response_days {
                e.sum_response_days += d;
                e.count_response_days += 1;
                if d > 30.0 {
                    e.over_30d += 1;
                }
                e.response_days_samples.push(d);
            }
        } else {
            if !years_filter.is_empty() && !years_filter.contains(&year) {
                continue;
            }
            federal_rows += 1;
            let e = br_agg.entry(year).or_default();
            e.total += 1;
            if attended {
                e.attended += 1;
            }
            if sigilo {
                e.sigilo_denials += 1;
            }
            if open {
                e.open += 1;
            }
            if let Some(d) = response_days {
                e.sum_response_days += d;
                e.count_response_days += 1;
                if d > 30.0 {
                    e.over_30d += 1;
                }
                e.response_days_samples.push(d);
            }
        }
    }

    Ok((rows_read, municipal_rows, federal_rows))
}

const FALABR_LAI_SOURCE_NAME: &str = "CGU / Fala.BR e-SIC (LAI Dados Abertos)";

fn is_lai_open(
    decisao: &str,
    situacao: &str,
    attended: bool,
    sigilo: bool,
    resp_str: &str,
    response_days: Option<f64>,
) -> bool {
    if attended || sigilo {
        return false;
    }
    let sit_norm = normalize_pt_ascii(situacao);
    if sit_norm.contains("abert")
        || sit_norm.contains("tramit")
        || sit_norm.contains("analis")
        || sit_norm.contains("aguard")
        || sit_norm.contains("prorrog")
        || sit_norm.contains("andament")
        || sit_norm.contains("cadastrad")
    {
        return true;
    }
    let dec_norm = normalize_pt_ascii(decisao);
    dec_norm.is_empty()
        && resp_str.trim().is_empty()
        && response_days.is_none()
        && !sit_norm.contains("concluid")
        && !sit_norm.contains("respondid")
        && !sit_norm.contains("encerrad")
        && !sit_norm.contains("arquivad")
}

fn lai_p90_response_days(samples: &[f64]) -> Option<f64> {
    if samples.len() < 10 {
        return None;
    }
    let mut vals: Vec<f64> = samples.iter().copied().filter(|v| v.is_finite() && *v >= 0.0).collect();
    if vals.len() < 10 {
        return None;
    }
    vals.sort_by(|a, b| a.total_cmp(b));
    let idx = ((0.90 * (vals.len() as f64)).ceil() as usize)
        .saturating_sub(1)
        .min(vals.len() - 1);
    vals.get(idx).copied()
}

fn upsert_lai_metrics_for_territory_db(
    tx: &impl capiba_store::sql_db::SqlExec,
    tid: &str,
    year: i64,
    stats: &FalabrLaiAgg,
    source_url: &str,
    is_prov: bool,
    now: &str,
) -> StoreResult<usize> {
    let ref_period = year.to_string();
    let (taxa_atend, neg_sigilo, taxa_censura) = if stats.total > 0 {
        let responded = stats.total.saturating_sub(stats.open);
        let denom = (responded + stats.open) as f64;
        (
            (stats.attended as f64 / stats.total as f64) * 100.0,
            (stats.sigilo_denials as f64 / stats.total as f64) * 100.0,
            if denom > 0.0 {
                (stats.open as f64 / denom) * 100.0
            } else {
                0.0
            },
        )
    } else {
        (0.0, 0.0, 0.0)
    };
    let mut metrics = vec![
        ("lai_pedidos_total", stats.total as f64, "pedidos"),
        ("lai_taxa_atendimento_pct", taxa_atend, "%"),
        ("lai_negativas_sigilo_pct", neg_sigilo, "%"),
        ("lai_pedidos_abertos", stats.open as f64, "pedidos"),
        ("lai_taxa_censura_pct", taxa_censura, "%"),
        ("lai_pedidos_acima_30d", stats.over_30d as f64, "pedidos"),
    ];
    if stats.count_response_days > 0 {
        metrics.push((
            "lai_tempo_medio_resposta_dias",
            stats.sum_response_days / (stats.count_response_days as f64),
            "dias",
        ));
    }
    if let Some(p90) = lai_p90_response_days(&stats.response_days_samples) {
        metrics.push(("lai_tempo_p90_resposta_dias", p90, "dias"));
    }

    let mut upserted = 0_usize;
    for (key, val, unit) in metrics {
        let Some(scaled) = checked_scale_metric_x10000(val) else {
            continue;
        };
        tx.execute(
            INDICATOR_UPSERT_SQL,
            &[
                SqlParam::from(tid),
                SqlParam::from(key),
                SqlParam::Int(scaled),
                SqlParam::from(unit),
                SqlParam::Int(year),
                SqlParam::from(FALABR_LAI_SOURCE_NAME),
                SqlParam::from(source_url),
                SqlParam::Int(i64::from(is_prov)),
                SqlParam::from(&ref_period),
                SqlParam::from(now),
            ],
        )?;
        upserted += 1;
    }
    Ok(upserted)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn persist_falabr_lai_db(
    db: &CivicSqlDb,
    mun_agg: &BTreeMap<((String, String), i64), FalabrLaiAgg>,
    br_agg: &BTreeMap<i64, FalabrLaiAgg>,
    adherent_muns: &BTreeSet<(String, String)>,
    uf_filter: Option<&str>,
    years_filter: &[i64],
    has_source_data: bool,
    payload_sha256: &str,
    source_url: &str,
) -> StoreResult<(usize, usize, Vec<i64>)> {
    let mun_by_name_uf = load_mun_lookup_by_name_uf_scoped(db, uf_filter)?;
    let has_br = db
        .query_opt("SELECT 1 FROM territories WHERE id = 'br' LIMIT 1", &[])?
        .is_some();
    let current_yr = i64::from(Utc::now().year());
    let max_year = mun_agg
        .keys()
        .map(|(_, yr)| *yr)
        .chain(br_agg.keys().copied())
        .max()
        .or_else(|| years_filter.iter().copied().max())
        .unwrap_or(current_yr);
    let now = utc_now_iso();
    let prov_src_name = "CGU / Fala.BR e-SIC — Pedidos LAI Agregados (Zero-PII)";

    let db_adherent_tids: HashSet<String> = {
        let mut set = HashSet::new();
        for r in db.query_rows(
            "SELECT DISTINCT at.territory_id
             FROM authority_territories at
             JOIN authority_units au ON au.id = at.authority_unit_id
             WHERE au.scope_level = 'municipal'
               AND lower(COALESCE(au.official_channels_json, '')) LIKE '%falabr.cgu.gov.br%'",
            &[],
        )? {
            if let Ok(tid) = r.get_string(0) {
                set.insert(tid);
            }
        }
        for r in db.query_rows(
            "SELECT territory_id FROM territory_data_provenance
             WHERE source_code = 'falabr_cgu_lai'
               AND status IN ('ingested', 'measured_zero')",
            &[],
        )? {
            if let Ok(tid) = r.get_string(0) {
                set.insert(tid);
            }
        }
        set
    };

    let mut matched_by_tid: BTreeMap<String, Vec<(i64, &FalabrLaiAgg)>> = BTreeMap::new();
    let mut years_set = BTreeSet::new();
    let mut adherent_tids: HashSet<String> = db_adherent_tids;

    for (mun_norm, uf) in adherent_muns {
        if let Some(tid) = mun_by_name_uf.get(&(mun_norm.clone(), uf.clone())) {
            adherent_tids.insert(tid.clone());
        }
    }
    for (((mun_norm, uf), yr), stats) in mun_agg {
        if let Some(tid) = mun_by_name_uf.get(&(mun_norm.clone(), uf.clone())) {
            adherent_tids.insert(tid.clone());
            matched_by_tid
                .entry(tid.clone())
                .or_default()
                .push((*yr, stats));
            years_set.insert(*yr);
        }
    }

    let mut indicators_upserted = 0_usize;
    let mut territories_updated = 0_usize;

    db.in_transaction(|tx| {
        if !matched_by_tid.is_empty() {
            for (tid, series) in &matched_by_tid {
                territories_updated += 1;
                let mut total_all_years = 0_i64;
                let mut latest_yr = 0_i64;
                let mut has_provisional = false;
                for (yr, stats) in series {
                    latest_yr = latest_yr.max(*yr);
                    total_all_years = total_all_years.saturating_add(stats.total as i64);
                    let is_prov = *yr >= max_year && max_year >= current_yr;
                    has_provisional |= is_prov;
                    indicators_upserted += upsert_lai_metrics_for_territory_db(
                        tx, tid, *yr, stats, source_url, is_prov, &now,
                    )?;
                }
                let prov_period = latest_yr.to_string();
                let meta = ProvenanceMeta {
                    source_total_records: Some(total_all_years),
                    is_truncated: false,
                    reference_period: Some(&prov_period),
                    is_provisional: has_provisional,
                    budget_basis: None,
                };
                let outcome: OfficialFetchOutcome<i64> = OfficialFetchOutcome::Ingested {
                    items: total_all_years,
                    reference_year: Some(latest_yr),
                    source_url: source_url.to_owned(),
                    payload_sha256: payload_sha256.to_owned(),
                    detail: format!(
                        "{total_all_years} pedidos LAI municipais agregados em {} ano(s) (Zero-PII).",
                        series.len()
                    ),
                };
                record_outcome_provenance_with_meta_db(
                    tx,
                    tid,
                    "F",
                    "falabr_cgu_lai",
                    prov_src_name,
                    &outcome,
                    |&cnt| cnt,
                    &now,
                    &meta,
                )?;
            }

            if has_source_data {
                let mut absent_tids: Vec<String> = mun_by_name_uf
                    .values()
                    .filter(|tid| !matched_by_tid.contains_key(*tid))
                    .cloned()
                    .collect();
                absent_tids.sort();
                absent_tids.dedup();
                let prov_period = max_year.to_string();
                let absent_meta = ProvenanceMeta {
                    source_total_records: Some(0),
                    is_truncated: false,
                    reference_period: Some(&prov_period),
                    is_provisional: false,
                    budget_basis: None,
                };
                for tid in absent_tids {
                    let outcome: OfficialFetchOutcome<i64> = if adherent_tids.contains(&tid) {
                        OfficialFetchOutcome::MeasuredZero {
                            reference_year: Some(max_year),
                            source_url: source_url.to_owned(),
                            payload_sha256: payload_sha256.to_owned(),
                            detail: format!(
                                "Município aderente ao Fala.BR e-SIC com 0 pedidos LAI no recorte {prov_period} (zero medido)."
                            ),
                        }
                    } else {
                        OfficialFetchOutcome::Inapplicable {
                            reference_year: Some(max_year),
                            source_url: source_url.to_owned(),
                            payload_sha256: payload_sha256.to_owned(),
                            detail: String::from(
                                "Município sem adesão ou órgão municipal registrado no dump Fala.BR e-SIC (e-SIC próprio / não aderente — inaplicável).",
                            ),
                        }
                    };
                    record_outcome_provenance_with_meta_db(
                        tx,
                        &tid,
                        "F",
                        "falabr_cgu_lai",
                        prov_src_name,
                        &outcome,
                        |&cnt| cnt,
                        &now,
                        &absent_meta,
                    )?;
                }
            }
        }

        // Se o dump filtrado CGU LAI for federal-only (sem linhas municipais), agrega honestamente em `"br"`
        // SEM fabricar linhas municipais nem marcar municípios com falso measured_zero.
        if !br_agg.is_empty() && has_br {
            territories_updated += 1;
            let mut total_br = 0_i64;
            let mut latest_yr = 0_i64;
            let mut has_provisional = false;
            for (yr, stats) in br_agg {
                years_set.insert(*yr);
                latest_yr = latest_yr.max(*yr);
                total_br = total_br.saturating_add(stats.total as i64);
                let is_prov = *yr >= max_year && max_year >= current_yr;
                has_provisional |= is_prov;
                indicators_upserted += upsert_lai_metrics_for_territory_db(
                    tx, "br", *yr, stats, source_url, is_prov, &now,
                )?;
            }
            let prov_period = latest_yr.to_string();
            let meta = ProvenanceMeta {
                source_total_records: Some(total_br),
                is_truncated: false,
                reference_period: Some(&prov_period),
                is_provisional: has_provisional,
                budget_basis: None,
            };
            let outcome: OfficialFetchOutcome<i64> = OfficialFetchOutcome::Ingested {
                items: total_br,
                reference_year: Some(latest_yr),
                source_url: source_url.to_owned(),
                payload_sha256: payload_sha256.to_owned(),
                detail: format!(
                    "{total_br} pedidos LAI federais agregados em 'br' em {} ano(s) (Zero-PII; sem linhas municipais fabricadas).",
                    br_agg.len()
                ),
            };
            record_outcome_provenance_with_meta_db(
                tx,
                "br",
                "F",
                "falabr_cgu_lai",
                prov_src_name,
                &outcome,
                |&cnt| cnt,
                &now,
                &meta,
            )?;
        }

        Ok(())
    })?;

    Ok((
        territories_updated,
        indicators_upserted,
        years_set.into_iter().collect(),
    ))
}

async fn sync_falabr_lai_with_raw_dir_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    uf_filter: Option<&str>,
    years_filter: &[i64],
    online: bool,
) -> StoreResult<FalabrLaiSyncReport> {
    db.init_schema()?;
    let norm_uf = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase);
    let target_years: Vec<i64> = if years_filter.is_empty() {
        DEFAULT_FALABR_LAI_YEARS.to_vec()
    } else {
        years_filter.to_vec()
    };
    let cache_dir = source_cache_dir(raw_dir, "falabr_lai");

    let client = if online {
        Some(
            build_http_client(180).map_err(|e| {
                StoreError::BadRequest(format!("Erro cliente HTTP Fala.BR LAI: {e}"))
            })?,
        )
    } else {
        None
    };

    let mut source_urls = Vec::new();
    let mut cache_paths = Vec::new();
    let mut zip_shas = Vec::new();
    let mut csv_files_read = 0_usize;
    let mut total_rows = 0_usize;
    let mut total_mun_rows = 0_usize;
    let mut total_fed_rows = 0_usize;
    let mut mun_agg: BTreeMap<((String, String), i64), FalabrLaiAgg> = BTreeMap::new();
    let mut br_agg: BTreeMap<i64, FalabrLaiAgg> = BTreeMap::new();
    let mut adherent_muns: BTreeSet<(String, String)> = BTreeSet::new();

    for &yr in &target_years {
        let url = format!("{FALABR_LAI_BASE_URL}/Arquivos_csv_{yr}.zip");
        let zip_path = cache_dir.join(format!("Arquivos_csv_{yr}.zip"));
        let sha_opt = if is_valid_zip_file(&zip_path) {
            Some(
                sha256_file(&zip_path)
                    .map_err(|e| StoreError::BadRequest(format!("Erro SHA-256 Fala.BR LAI: {e}")))?,
            )
        } else if let Some(ref c) = client {
            stream_download_to_cache(c, &[url.as_str()], &zip_path)
                .await
                .ok()
                .map(|(_, sha)| sha)
        } else {
            None
        };

        let Some(sha) = sha_opt else {
            continue;
        };
        source_urls.push(url);
        cache_paths.push(zip_path.display().to_string());
        zip_shas.push(sha);

        let file = File::open(&zip_path).map_err(|e| {
            StoreError::BadRequest(format!("Falha ao abrir {}: {e}", zip_path.display()))
        })?;
        let mut archive = zip::ZipArchive::new(file)
            .map_err(|e| StoreError::BadRequest(format!("ZIP Fala.BR LAI inválido: {e}")))?;

        for idx in 0..archive.len() {
            let entry = archive.by_index(idx).map_err(|e| {
                StoreError::BadRequest(format!("Erro entrada ZIP Fala.BR LAI: {e}"))
            })?;
            let entry_name = entry
                .name()
                .map_err(|e| StoreError::BadRequest(format!("Nome de entrada ZIP Fala.BR LAI inválido: {e}")))?
                .into_owned();
            let name_low = entry_name.to_ascii_lowercase();
            // Lê exclusivamente `*_Pedidos_csv_*.csv`, ignorando `Solicitantes*` (demográficos),
            // `PedidosLinkArquivo*` e `Recursos*`.
            if !name_low.ends_with(".csv")
                || !name_low.contains("pedidos")
                || name_low.contains("solicitante")
                || name_low.contains("linkarquivo")
                || name_low.contains("recurso")
            {
                continue;
            }
            let fallback_yr = extract_year_from_filename(&entry_name).or(Some(yr));
            let reader = BufReader::with_capacity(64 * 1024, entry);
            let (rows, mun_rows, fed_rows) = stream_parse_falabr_lai_csv(
                reader,
                fallback_yr,
                norm_uf.as_deref(),
                &target_years,
                &mut mun_agg,
                &mut br_agg,
                Some(&mut adherent_muns),
            )?;
            csv_files_read += 1;
            total_rows += rows;
            total_mun_rows += mun_rows;
            total_fed_rows += fed_rows;
        }
    }

    if source_urls.is_empty() {
        return Ok(FalabrLaiSyncReport {
            status: String::from("source_unavailable"),
            source_urls: target_years
                .iter()
                .map(|yr| format!("{FALABR_LAI_BASE_URL}/Arquivos_csv_{yr}.zip"))
                .collect(),
            cache_paths: Vec::new(),
            payload_sha256: None,
            csv_files_read: 0,
            rows_read: 0,
            municipal_rows_matched: 0,
            federal_rows_matched: 0,
            territories_updated: 0,
            indicators_upserted: 0,
            years_covered: Vec::new(),
            detail: format!(
                "Arquivos_csv_*.zip ausentes em {} e modo offline ou download indisponível.",
                cache_dir.display()
            ),
        });
    }

    let combined_sha = sha256_hex(zip_shas.join(":").as_bytes());
    let primary_url = source_urls[0].clone();
    let (territories_updated, indicators_upserted, years_covered) = persist_falabr_lai_db(
        db,
        &mun_agg,
        &br_agg,
        &adherent_muns,
        norm_uf.as_deref(),
        &target_years,
        csv_files_read > 0 && total_rows > 0,
        &combined_sha,
        &primary_url,
    )?;

    Ok(FalabrLaiSyncReport {
        status: String::from("ingested"),
        source_urls,
        cache_paths,
        payload_sha256: Some(combined_sha),
        csv_files_read,
        rows_read: total_rows,
        municipal_rows_matched: total_mun_rows,
        federal_rows_matched: total_fed_rows,
        territories_updated,
        indicators_upserted,
        years_covered,
        detail: format!(
            "Fala.BR e-SIC LAI processado em streaming Zero-PII: {total_mun_rows} linhas municipais, {total_fed_rows} linhas federais em {territories_updated} território(s)."
        ),
    })
}

/// Sincroniza agregados anuais do CGU Fala.BR e-SIC (Pedidos LAI, Zero-PII) a partir de
/// `Arquivos_csv_{year}.zip` (padrão `[2025, 2026]`, cache em `data/raw/falabr_lai/`).
pub async fn sync_falabr_lai_db(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
    years_filter: &[i64],
    online: bool,
) -> StoreResult<FalabrLaiSyncReport> {
    sync_falabr_lai_with_raw_dir_db(db, Path::new("data/raw"), uf_filter, years_filter, online)
        .await
}

#[derive(Debug, Clone)]
pub(crate) struct QdGazettesArchiveResult {
    pub total_gazettes: i64,
    pub latest_date: Option<String>,
    pub refs: Vec<BronzeObjectRef>,
}

fn serialize_capped_gazette_item(item: &Value, ibge7: &str) -> Result<Vec<u8>, String> {
    let date = item.get("date").and_then(Value::as_str).unwrap_or("");
    let scraped_at = item.get("scraped_at").and_then(Value::as_str);
    let edition = item.get("edition").and_then(Value::as_str);
    let is_extra = item.get("is_extra_edition").and_then(Value::as_bool);
    let url = item.get("url").and_then(Value::as_str);
    let txt_url = item.get("txt_url").and_then(Value::as_str);
    let raw_excerpts: Vec<&str> = item
        .get("excerpts")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();

    let build_bytes = |excerpts: &[&str], truncated: bool| -> Result<Vec<u8>, String> {
        let doc = json!({
            "territory_id": item.get("territory_id").and_then(Value::as_str).unwrap_or(ibge7),
            "date": date,
            "scraped_at": scraped_at,
            "edition": edition,
            "is_extra_edition": is_extra,
            "url": url,
            "txt_url": txt_url,
            "excerpts": excerpts,
            "excerpts_truncated": truncated,
        });
        serde_json::to_vec(&doc).map_err(|e| format!("Falha ao serializar gazette: {e}"))
    };

    let full = build_bytes(&raw_excerpts, false)?;
    if full.len() <= MAX_BYTES_PER_ITEM {
        return Ok(full);
    }

    // Corta excerpts progressivamente para respeitar estritamente `MAX_BYTES_PER_ITEM`.
    let mut kept: Vec<&str> = Vec::new();
    for ex in &raw_excerpts {
        kept.push(ex);
        if build_bytes(&kept, true)?.len() > MAX_BYTES_PER_ITEM {
            kept.pop();
            let overhead = build_bytes(&kept, true)?.len();
            let avail = MAX_BYTES_PER_ITEM.saturating_sub(overhead + 32);
            if avail > 0 {
                let mut cut = avail.min(ex.len());
                while cut > 0 && !ex.is_char_boundary(cut) {
                    cut -= 1;
                }
                if cut > 0 {
                    let prefix = &ex[..cut];
                    kept.push(prefix);
                    let candidate = build_bytes(&kept, true)?;
                    if candidate.len() <= MAX_BYTES_PER_ITEM {
                        return Ok(candidate);
                    }
                    kept.pop();
                }
            }
            break;
        }
    }

    let capped = build_bytes(&kept, true)?;
    if capped.len() <= MAX_BYTES_PER_ITEM {
        return Ok(capped);
    }
    let minimal = build_bytes(&[], true)?;
    if minimal.len() <= MAX_BYTES_PER_ITEM {
        Ok(minimal)
    } else {
        Ok(minimal[..MAX_BYTES_PER_ITEM].to_vec())
    }
}

/// Arquiva seletivamente até `MAX_GAZETTES_PER_MUN` edições do endpoint `/gazettes`
/// em `LocalFsBronzeCas` com teto estrito de `MAX_BYTES_PER_ITEM` bytes por item.
pub(crate) fn archive_querido_diario_gazettes_to_bronze(
    cas: &LocalFsBronzeCas,
    ibge7: &str,
    raw_bytes: &[u8],
) -> Result<QdGazettesArchiveResult, String> {
    let val: Value = serde_json::from_slice(raw_bytes)
        .map_err(|e| format!("JSON inválido de Querido Diário /gazettes: {e}"))?;
    let total_gazettes = val
        .get("total_gazettes")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let gazettes = val
        .get("gazettes")
        .and_then(Value::as_array)
        .ok_or_else(|| String::from("Campo 'gazettes' ausente na resposta Querido Diário."))?;

    let mut refs = Vec::new();
    let mut latest_date: Option<String> = None;

    for item in gazettes.iter().take(MAX_GAZETTES_PER_MUN) {
        if let Some(d) = item
            .get("date")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && latest_date.as_deref().is_none_or(|cur| d > cur)
        {
            latest_date = Some(d.to_owned());
        }
        let item_bytes = serialize_capped_gazette_item(item, ibge7)?;
        let obj_ref = cas
            .put_immutable_sync("F", "querido_diario_gazettes", &item_bytes)
            .map_err(|e| format!("Falha Bronze CAS Querido Diário: {e}"))?;
        refs.push(obj_ref);
    }

    Ok(QdGazettesArchiveResult {
        total_gazettes: total_gazettes.max(refs.len() as i64),
        latest_date,
        refs,
    })
}

fn select_querido_diario_gazette_targets(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
    limit: usize,
) -> StoreResult<Vec<(String, String)>> {
    let uf_parent = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| format!("br-{}", u.to_ascii_lowercase()));

    let rows = if let Some(ref pid) = uf_parent {
        db.query_rows(
            "SELECT DISTINCT t.id, t.ibge_code
             FROM territories t
             JOIN territory_data_provenance p ON p.territory_id = t.id
             WHERE t.level = 'municipality'
               AND t.ibge_code IS NOT NULL
               AND length(t.ibge_code) = 7
               AND t.parent_id = ?1
               AND p.source_code = 'querido_diario_municipios'
               AND p.status = 'ingested'
             ORDER BY t.id ASC",
            &[SqlParam::from(pid)],
        )?
    } else {
        db.query_rows(
            "SELECT DISTINCT t.id, t.ibge_code
             FROM territories t
             JOIN territory_data_provenance p ON p.territory_id = t.id
             WHERE t.level = 'municipality'
               AND t.ibge_code IS NOT NULL
               AND length(t.ibge_code) = 7
               AND p.source_code = 'querido_diario_municipios'
               AND p.status = 'ingested'
             ORDER BY t.id ASC",
            &[],
        )?
    };
    let mut targets: Vec<(String, String)> = rows
        .into_iter()
        .map(|r| Ok((r.get_string(0)?, r.get_string(1)?)))
        .collect::<StoreResult<Vec<_>>>()?;
    if limit > 0 {
        targets.truncate(limit);
    }
    Ok(targets)
}

/// Arquiva snapshots seletivos de `/gazettes` do Querido Diário em `LocalFsBronzeCas`
/// (`<lakehouse_dir>/bronze/F/querido_diario_gazettes/`) para municípios aderentes
/// (`querido_diario_municipios` `status='ingested'`), com tetos `MAX_GAZETTES_PER_MUN=5`
/// e `MAX_BYTES_PER_ITEM=65536`, gravando proveniência em `territory_data_provenance`.
pub async fn sync_querido_diario_gazettes_db(
    db: &CivicSqlDb,
    lakehouse_dir: &Path,
    uf_filter: Option<&str>,
    limit: usize,
    online: bool,
) -> StoreResult<QdGazettesSyncReport> {
    db.init_schema()?;
    let targets = select_querido_diario_gazette_targets(db, uf_filter, limit)?;
    let total_checked = targets.len();
    if targets.is_empty() {
        return Ok(QdGazettesSyncReport {
            status: String::from("measured_zero"),
            source_url: String::from(QUERIDO_DIARIO_GAZETTES_URL),
            municipalities_checked: 0,
            municipalities_ingested: 0,
            municipalities_measured_zero: 0,
            municipalities_unavailable: 0,
            bronze_objects_stored: 0,
            bronze_bytes_stored: 0,
            detail: String::from(
                "Nenhum município aderente em querido_diario_municipios (status='ingested').",
            ),
        });
    }

    if !online {
        let now = utc_now_iso();
        db.in_transaction(|tx| {
            let meta = ProvenanceMeta {
                source_total_records: None,
                is_truncated: false,
                reference_period: None,
                is_provisional: false,
                budget_basis: None,
            };
            for (tid, ibge7) in &targets {
                let url = format!(
                    "{QUERIDO_DIARIO_GAZETTES_URL}?territory_ids={ibge7}&size={MAX_GAZETTES_PER_MUN}"
                );
                let outcome: OfficialFetchOutcome<i64> = OfficialFetchOutcome::SourceUnavailable {
                    source_url: url,
                    detail: String::from("Modo offline ativo para Querido Diário /gazettes."),
                };
                record_outcome_provenance_with_meta_db(
                    tx,
                    tid,
                    "F",
                    "querido_diario_gazettes",
                    "Querido Diário (OKBR) — Snapshots Bronze CAS (/gazettes)",
                    &outcome,
                    |&cnt| cnt,
                    &now,
                    &meta,
                )?;
            }
            Ok(())
        })?;
        return Ok(QdGazettesSyncReport {
            status: String::from("source_unavailable"),
            source_url: String::from(QUERIDO_DIARIO_GAZETTES_URL),
            municipalities_checked: total_checked,
            municipalities_ingested: 0,
            municipalities_measured_zero: 0,
            municipalities_unavailable: total_checked,
            bronze_objects_stored: 0,
            bronze_bytes_stored: 0,
            detail: format!(
                "Modo offline: {total_checked} município(s) marcados como source_unavailable para querido_diario_gazettes."
            ),
        });
    }

    let client = build_http_client(45).map_err(|e| {
        StoreError::BadRequest(format!("Erro cliente HTTP Querido Diário /gazettes: {e}"))
    })?;
    let cas = LocalFsBronzeCas::new(lakehouse_dir.to_path_buf());

    let mut ingested = 0_usize;
    let mut measured_zero = 0_usize;
    let mut unavailable = 0_usize;
    let mut bronze_objects_stored = 0_usize;
    let mut bronze_bytes_stored = 0_u64;

    type QdOutcomeEntry = (String, OfficialFetchOutcome<i64>, Option<i64>, bool, Option<String>);
    let mut outcomes: Vec<QdOutcomeEntry> = Vec::with_capacity(targets.len());

    for (tid, ibge7) in targets {
        let url = format!(
            "{QUERIDO_DIARIO_GAZETTES_URL}?territory_ids={ibge7}&size={MAX_GAZETTES_PER_MUN}"
        );
        match get_bytes_with_retry(&client, &url, &[], 2).await {
            Ok((status, bytes)) if (200..300).contains(&status) => {
                let raw_sha = sha256_hex(&bytes);
                match archive_querido_diario_gazettes_to_bronze(&cas, &ibge7, &bytes) {
                    Ok(arch) if !arch.refs.is_empty() => {
                        ingested += 1;
                        let n_obj = arch.refs.len();
                        let n_bytes: u64 = arch.refs.iter().map(|r| r.byte_len).sum();
                        bronze_objects_stored += n_obj;
                        bronze_bytes_stored += n_bytes;
                        let ref_yr = arch
                            .latest_date
                            .as_deref()
                            .and_then(|d| d.get(..4))
                            .and_then(|y| y.parse::<i64>().ok())
                            .filter(|&y| (2000..=2100).contains(&y));
                        let is_trunc = arch.total_gazettes > n_obj as i64;
                        let outcome = OfficialFetchOutcome::Ingested {
                            items: n_obj as i64,
                            reference_year: ref_yr,
                            source_url: url,
                            payload_sha256: raw_sha,
                            detail: format!(
                                "{n_obj} diário(s) arquivado(s) em Bronze CAS SHA-256 ({n_bytes} B; total API={}).",
                                arch.total_gazettes
                            ),
                        };
                        outcomes.push((
                            tid,
                            outcome,
                            Some(arch.total_gazettes),
                            is_trunc,
                            arch.latest_date,
                        ));
                    }
                    Ok(arch) => {
                        measured_zero += 1;
                        let outcome = OfficialFetchOutcome::MeasuredZero {
                            reference_year: None,
                            source_url: url,
                            payload_sha256: raw_sha,
                            detail: format!(
                                "Querido Diário /gazettes retornou 0 edições para {ibge7} (total={}).",
                                arch.total_gazettes
                            ),
                        };
                        outcomes.push((tid, outcome, Some(0), false, None));
                    }
                    Err(err) => {
                        unavailable += 1;
                        let outcome = OfficialFetchOutcome::SourceUnavailable {
                            source_url: url,
                            detail: err,
                        };
                        outcomes.push((tid, outcome, None, false, None));
                    }
                }
            }
            Ok((status, _)) => {
                unavailable += 1;
                let outcome = OfficialFetchOutcome::SourceUnavailable {
                    source_url: url,
                    detail: format!("Querido Diário /gazettes retornou HTTP {status}."),
                };
                outcomes.push((tid, outcome, None, false, None));
            }
            Err(err) => {
                unavailable += 1;
                let outcome = OfficialFetchOutcome::SourceUnavailable {
                    source_url: url,
                    detail: format!("Querido Diário /gazettes indisponível: {err}"),
                };
                outcomes.push((tid, outcome, None, false, None));
            }
        }
    }

    let now = utc_now_iso();
    db.in_transaction(|tx| {
        for (tid, outcome, src_total, is_trunc, ref_period) in &outcomes {
            let meta = ProvenanceMeta {
                source_total_records: *src_total,
                is_truncated: *is_trunc,
                reference_period: ref_period.as_deref(),
                is_provisional: false,
                budget_basis: None,
            };
            record_outcome_provenance_with_meta_db(
                tx,
                tid,
                "F",
                "querido_diario_gazettes",
                "Querido Diário (OKBR) — Snapshots Bronze CAS (/gazettes)",
                outcome,
                |&cnt| cnt,
                &now,
                &meta,
            )?;
        }
        Ok(())
    })?;

    let status = if ingested > 0 {
        "ingested"
    } else if measured_zero > 0 {
        "measured_zero"
    } else {
        "source_unavailable"
    };

    Ok(QdGazettesSyncReport {
        status: String::from(status),
        source_url: String::from(QUERIDO_DIARIO_GAZETTES_URL),
        municipalities_checked: total_checked,
        municipalities_ingested: ingested,
        municipalities_measured_zero: measured_zero,
        municipalities_unavailable: unavailable,
        bronze_objects_stored,
        bronze_bytes_stored,
        detail: format!(
            "Querido Diário /gazettes: {ingested}/{total_checked} municípios arquivados em Bronze CAS ({bronze_objects_stored} objetos, {bronze_bytes_stored} B)."
        ),
    })
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use capiba_store::db::{init_schema, open_connection};

    use super::*;

    #[test]
    fn falabr_parser_filters_municipal_and_drops_pii() {
        let csv = "\
data registro;data prazo resposta;data resposta;faixa etária;raça/cor;gênero;município manifestante;uf do município manifestante;município manifestação;uf do município manifestação;tipo manifestação;código Órgão siorg;código do Órgão;nome Órgão;município do Órgão;uf do Órgão;assunto;dias para resolução;dias de atraso;formulário;situação;esfera;serviço;outro serviço;demanda atendida;satisfação
01/01/2025;03/02/2025;01/03/2025;40-59 anos;Parda;Feminino;JOÃO PESSOA;PB;UBATUBA;SP;Denúncia;;2722;Prefeitura Municipal;UBATUBA;SP;Saúde;59;10;Denúncia;Concluída;Municipal;;;;
02/01/2025;03/02/2025;;20-39 anos;Branca;Masculino;UBATUBA;SP;UBATUBA;SP;Reclamação;;2722;Prefeitura Municipal;UBATUBA;SP;Educação;11;;Padrão;Em Análise;Municipal;;;;
03/01/2025;03/02/2025;04/01/2025;40-59 anos;Branca;Masculino;RECIFE;PE;RECIFE;PE;Solicitação;304;17;Ministério da Saúde;BRASÍLIA;DF;SUS;1;;Padrão;Concluída;Federal;;;;
";
        let mut cursor = Cursor::new(csv.as_bytes());
        let mut agg = BTreeMap::new();
        let (rows, mun_rows) =
            stream_parse_falabr_csv(&mut cursor, Some(2025), None, &[], &mut agg).expect("parse");

        assert_eq!(rows, 3);
        assert_eq!(mun_rows, 2);
        let key = ((String::from("ubatuba"), String::from("SP")), 2025);
        let stats = agg.get(&key).expect("ubatuba 2025");
        assert_eq!(stats.total, 2);
        assert_eq!(stats.resolved, 1);
        assert_eq!(stats.delayed, 1);
        assert!((stats.sum_resolution_days - 70.0).abs() < 1e-6);
        assert_eq!(stats.count_resolution_days, 2);
    }

    #[test]
    fn querido_diario_validates_official_brazilian_domains() {
        let payload = r#"{
          "cities": [
            {
              "territory_id": "3550308",
              "territory_name": "São Paulo",
              "state_code": "SP",
              "level": "3",
              "availability_date": "2026-11-01",
              "publication_urls": [
                "https://diariooficial.prefeitura.sp.gov.br/",
                "https://gov.br.phishing.example.com/"
              ]
            },
            {
              "territory_id": "1100023",
              "territory_name": "Ariquemes",
              "state_code": "RO",
              "level": "1",
              "publication_urls": [
                "http://www.diariomunicipal.com.br/arom/pesquisar"
              ]
            },
            {
              "territory_id": "1100015",
              "territory_name": "Alta Floresta D'Oeste",
              "state_code": "RO",
              "level": "0"
            }
          ]
        }"#
        .as_bytes();

        let cities = parse_querido_diario_cities(payload).expect("parse qd");
        assert_eq!(cities.len(), 3);
        assert_eq!(cities[0].ibge7, "3550308");
        assert_eq!(cities[0].level, 3);
        assert_eq!(cities[0].total_urls, 2);
        assert_eq!(
            cities[0].official_urls,
            vec!["https://diariooficial.prefeitura.sp.gov.br/"]
        );

        assert_eq!(cities[1].ibge7, "1100023");
        assert_eq!(cities[1].total_urls, 1);
        assert!(cities[1].official_urls.is_empty());

        assert_eq!(cities[2].ibge7, "1100015");
        assert_eq!(cities[2].level, 0);
    }

    #[test]
    fn persist_querido_diario_and_falabr_preserves_runtime_channels() {
        let conn = open_connection(Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("schema");
        let now = utc_now_iso();
        conn.execute_batch(&format!(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, '{now}'),
             ('br-sp', 'br', 'state', 'São Paulo', '35', '{now}'),
             ('br-sp-ubatuba', 'br-sp', 'municipality', 'Ubatuba', '3555406', '{now}');
             INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, official_channels_json, created_at)
             VALUES ('pref-ubatuba', 'Prefeitura de Ubatuba', 'executive', 'executive_head', 'municipal',
                     '{{\"authority_ed25519_pubkey_hex\":\"cafebabe\"}}', '{now}');
             INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role)
             VALUES ('pref-ubatuba', 'br-sp-ubatuba', 'primary');"
        ))
        .expect("seed");

        let db = CivicSqlDb::from_sqlite_connection(conn);
        let mut agg = BTreeMap::new();
        agg.insert(
            ((String::from("ubatuba"), String::from("SP")), 2025),
            FalabrMunYearAgg {
                total: 10,
                resolved: 8,
                archived_without_response: 0,
                delayed: 1,
                sum_resolution_days: 150.0,
                count_resolution_days: 10,
            },
        );
        let (m_upd, ind_cnt, yrs) =
            persist_falabr_aggregations_db(&db, &agg, "sha-falabr", FALABR_OUVIDORIA_ZIP_URL)
                .expect("persist falabr");
        assert_eq!(m_upd, 1);
        assert_eq!(ind_cnt, 7);
        assert_eq!(yrs, vec![2025]);

        let qd_cities = vec![QueridoDiarioCity {
            ibge7: String::from("3555406"),
            level: 2,
            total_urls: 2,
            official_urls: vec![String::from("https://portal.ubatuba.sp.gov.br/diario")],
            availability_date: Some(String::from("2026-10-01")),
        }];
        let (qd_m, qd_off, qd_ch, qd_ind) =
            persist_querido_diario_db(&db, &qd_cities, "sha-qd", None).expect("persist qd");
        assert_eq!(qd_m, 1);
        assert_eq!(qd_off, 1);
        assert_eq!(qd_ch, 1);
        assert_eq!(qd_ind, 3);

        let rows = db
            .query_rows(
                "SELECT official_channels_json FROM authority_units WHERE id = 'pref-ubatuba'",
                &[],
            )
            .expect("query ch");
        let ch_json: Value = serde_json::from_str(&rows[0].get_string(0).unwrap()).unwrap();
        assert_eq!(ch_json["authority_ed25519_pubkey_hex"], "cafebabe");
        assert_eq!(
            ch_json["diario_oficial_url"],
            "https://portal.ubatuba.sp.gov.br/diario"
        );
        assert_eq!(ch_json["diario_oficial_dominio_validado"], true);
    }

    #[test]
    fn falabr_separates_arquivada_without_response_emits_censorship_and_marks_absent_muns() {
        let csv = "\
data registro;município do Órgão;uf do Órgão;dias para resolução;dias de atraso;situação;esfera
01/01/2025;UBATUBA;SP;10;0;Concluída;Municipal
02/01/2025;UBATUBA;SP;5;0;Arquivada;Municipal
03/01/2025;UBATUBA;SP;;0;Arquivada;Municipal
04/01/2025;UBATUBA;SP;;0;Arquivada - Atendida;Municipal
05/01/2025;UBATUBA;SP;;2;Em Análise;Municipal
06/01/2024;OLINDA;PE;7;0;Concluída;Municipal
";
        let mut cursor = Cursor::new(csv.as_bytes());
        let mut agg = BTreeMap::new();
        let mut adherent = BTreeSet::new();
        let (rows, mun_rows) = stream_parse_falabr_csv_with_adherence(
            &mut cursor,
            Some(2025),
            None,
            &[2025],
            &mut agg,
            Some(&mut adherent),
        )
        .expect("parse");

        assert_eq!(rows, 6);
        assert_eq!(mun_rows, 5);
        assert!(adherent.contains(&(String::from("olinda"), String::from("PE"))));

        let uba = agg
            .get(&((String::from("ubatuba"), String::from("SP")), 2025))
            .expect("uba 2025");
        // Resolved: Concluída (1) + Arquivada with dias_para_resolucao=5 (1) + Arquivada - Atendida (1) = 3
        // Unresolved/open/censored: Arquivada without dias_para_resolucao (1) + Em Análise (1) = 2
        assert_eq!(uba.total, 5);
        assert_eq!(uba.resolved, 3);
        assert_eq!(uba.archived_without_response, 1);

        // Regressão Cap. 86 T1: esfera Municipal sem municipio_do_orgao válido NÃO usa fallback para municipio_manifestacao
        let unattr_csv = "\
data registro;município manifestante;uf do município manifestante;município manifestação;uf do município manifestação;município do Órgão;uf do Órgão;dias para resolução;dias de atraso;situação;esfera
01/01/2025;RECIFE;PE;OLINDA;PE;Não informado;;5;0;Concluída;Municipal
02/01/2025;RECIFE;PE;CARUARU;PE;;;5;0;Concluída;Municipal
03/01/2025;RECIFE;PE;OLINDA;PE;GARANHUNS;PE;4;0;Concluída;Municipal
";
        let mut cur_u = Cursor::new(unattr_csv.as_bytes());
        let mut agg_u = BTreeMap::new();
        let mut adh_u = BTreeSet::new();
        let mut unattributed = 0_usize;
        let (rows_u, mun_rows_u) = stream_parse_falabr_csv_with_adherence_and_unattributed(
            &mut cur_u,
            Some(2025),
            None,
            &[2025],
            &mut agg_u,
            Some(&mut adh_u),
            Some(&mut unattributed),
        )
        .expect("parse unattr");
        assert_eq!(rows_u, 3);
        assert_eq!(mun_rows_u, 1);
        assert_eq!(unattributed, 2);
        assert!(!adh_u.contains(&(String::from("olinda"), String::from("PE"))));
        assert!(!adh_u.contains(&(String::from("caruaru"), String::from("PE"))));
        assert!(adh_u.contains(&(String::from("garanhuns"), String::from("PE"))));

        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        let now = utc_now_iso();
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
                 ('br', NULL, 'country', 'Brasil', NULL, ?1),
                 ('br-sp', 'br', 'state', 'São Paulo', '35', ?1),
                 ('br-pe', 'br', 'state', 'Pernambuco', '26', ?1),
                 ('br-sp-ubatuba', 'br-sp', 'municipality', 'Ubatuba', '3555406', ?1),
                 ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', ?1),
                 ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', ?1)",
                &[SqlParam::from(&now)],
            )?;
            Ok(())
        })
        .expect("seed");

        let (m_upd, ind_cnt, _) = persist_falabr_aggregations_with_scope_db(
            &db,
            &agg,
            &adherent,
            None,
            &[2025],
            true,
            "sha-falabr-2025",
            FALABR_OUVIDORIA_ZIP_URL,
        )
        .expect("persist");
        assert_eq!(m_upd, 1);
        assert_eq!(ind_cnt, 7);

        let abertas = db
            .query_rows(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-sp-ubatuba' AND metric_key = 'falabr_manifestacoes_abertas'",
                &[],
            )
            .expect("abertas");
        assert_eq!(abertas[0].get_i64(0).unwrap(), 20_000); // 2.0

        let censura = db
            .query_rows(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-sp-ubatuba' AND metric_key = 'falabr_taxa_censura_pct'",
                &[],
            )
            .expect("censura");
        assert_eq!(censura[0].get_i64(0).unwrap(), 400_000); // 40.0%

        // Olinda was adherent in 2024 but had 0 in 2025 -> measured_zero
        let prov_olinda = db
            .query_rows(
                "SELECT status, records_count FROM territory_data_provenance
                 WHERE territory_id = 'br-pe-olinda' AND source_code = 'falabr_cgu_ouvidorias'",
                &[],
            )
            .expect("olinda");
        assert_eq!(prov_olinda[0].get_string(0).unwrap(), "measured_zero");
        assert_eq!(prov_olinda[0].get_i64(1).unwrap(), 0);

        // Recife never appeared in Fala.BR -> inapplicable
        let prov_recife = db
            .query_rows(
                "SELECT status, records_count FROM territory_data_provenance
                 WHERE territory_id = 'br-pe-recife' AND source_code = 'falabr_cgu_ouvidorias'",
                &[],
            )
            .expect("recife");
        assert_eq!(prov_recife[0].get_string(0).unwrap(), "inapplicable");
        assert_eq!(prov_recife[0].get_i64(1).unwrap(), 0);
    }

    #[test]
    fn querido_diario_marks_unscraped_cities_connector_pending_and_uses_dynamic_year() {
        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        let now = utc_now_iso();
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
                 ('br', NULL, 'country', 'Brasil', NULL, ?1),
                 ('br-pe', 'br', 'state', 'Pernambuco', '26', ?1),
                 ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', ?1)",
                &[SqlParam::from(&now)],
            )?;
            Ok(())
        })
        .unwrap();

        let cities = vec![QueridoDiarioCity {
            ibge7: String::from("2609600"),
            level: 0,
            official_urls: Vec::new(),
            total_urls: 0,
            availability_date: Some(String::from("2025-11-15")),
        }];
        persist_querido_diario_db(&db, &cities, "sha-qd-pending", None).expect("persist");

        let prov = db
            .query_opt(
                "SELECT status, reference_year, reference_period FROM territory_data_provenance
                 WHERE territory_id = 'br-pe-olinda' AND source_code = 'querido_diario_municipios'",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(prov.get_string(0).unwrap(), "connector_pending");
        assert_eq!(prov.get_i64(1).unwrap(), 2025);
        assert_eq!(prov.get_string(2).unwrap(), "2025-11-15");

        let inicio_cnt: i64 = db
            .query_opt(
                "SELECT COUNT(*) FROM territory_indicators WHERE metric_key = 'querido_diario_inicio_acervo_ano'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(inicio_cnt, 0);
    }

    #[test]
    fn falabr_lai_streams_utf16le_zero_pii_and_aggregates_federal_honestly_on_br() {
        // Simula dump real CGU Fala.BR Filtrado em UTF-16LE BOM com campo multilinhas entre aspas e PII descartado
        let csv_text = "\u{FEFF}IdPedido;ProtocoloPedido;Esfera;OrgaoDestinatario;Situacao;DataRegistro;ResumoSolicitacao;DetalhamentoSolicitacao;PrazoAtendimento;FoiProrrogado;FoiReencaminhado;FormaResposta;OrigemSolicitacao;IdSolicitante;AssuntoPedido;SubAssuntoPedido;Tag;DataResposta;Resposta;Decisao;EspecificacaoDecisao;DetalhamentoDecisao;MotivoNegativaAcesso;PrazoRestricaoAcesso\r\n\
101;23546001;Federal;UFF;Concluída;01/12/2025;\"Resumo\";\"Linha 1\nE-mail: pessoa@exemplo.com CPF 123.456.789-00\";22/12/2025;Não;Não;Sistema;Web;999;Assunto;;Tag;11/12/2025;\"Resposta ok\";Acesso Concedido;Resposta solicitada inserida no Fala.Br;;;\r\n\
102;23546002;Federal;PF;Concluída;01/12/2025;\"Resumo 2\";\"Pedido\";22/12/2025;Não;Não;Sistema;Web;998;Assunto;;Tag;21/12/2025;\"Negado\";Acesso Negado;Informação sigilosa de acordo com legislação específica;;;\r\n\
103;23546003;Federal;DNIT;Concluída;01/12/2025;\"Resumo 3\";\"Pedido\";22/12/2025;Não;Não;Sistema;Web;997;Assunto;;Tag;04/12/2025;\"Parcial\";Acesso Parcialmente Concedido;Parte da informação contém dados pessoais (art. 31 da Lei nº 12527/2011);;;\r\n\
104;23546004;Federal;MEC;Concluída;01/12/2025;\"Resumo 4\";\"Pedido\";22/12/2025;Não;Não;Sistema;Web;996;Assunto;;Tag;06/12/2025;\"Inexistente\";Informação Inexistente; ;;;\r\n";

        let mut utf16_bytes = Vec::with_capacity(csv_text.len() * 2);
        for u in csv_text.encode_utf16() {
            utf16_bytes.extend_from_slice(&u.to_le_bytes());
        }

        let mut mun_agg = BTreeMap::new();
        let mut br_agg = BTreeMap::new();
        let mut adherent = BTreeSet::new();
        let (rows, mun_rows, fed_rows) = stream_parse_falabr_lai_csv(
            Cursor::new(utf16_bytes),
            Some(2025),
            None,
            &[2025, 2026],
            &mut mun_agg,
            &mut br_agg,
            Some(&mut adherent),
        )
        .expect("parse utf16le lai");

        assert_eq!(rows, 4);
        assert_eq!(mun_rows, 0);
        assert_eq!(fed_rows, 4);
        assert!(mun_agg.is_empty());
        let br_2025 = br_agg.get(&2025).expect("br 2025");
        assert_eq!(br_2025.total, 4);
        assert_eq!(br_2025.attended, 2); // Concedido + Parcialmente Concedido
        assert_eq!(br_2025.sigilo_denials, 2); // Sigilosa + Parcial com dados pessoais
        // Tempos: 10 + 20 + 3 + 5 = 38 dias / 4 = 9.5 dias
        assert!((br_2025.sum_response_days - 38.0).abs() < 1e-6);

        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        let now = utc_now_iso();
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
                 ('br', NULL, 'country', 'Brasil', NULL, ?1),
                 ('br-pe', 'br', 'state', 'Pernambuco', '26', ?1),
                 ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', ?1)",
                &[SqlParam::from(&now)],
            )?;
            Ok(())
        })
        .unwrap();

        let (upd, ind_cnt, yrs) = persist_falabr_lai_db(
            &db,
            &mun_agg,
            &br_agg,
            &adherent,
            None,
            &[2025, 2026],
            true,
            "sha-lai-fed",
            FALABR_LAI_BASE_URL,
        )
        .expect("persist federal lai");
        assert_eq!(upd, 1);
        assert_eq!(ind_cnt, 7);
        assert_eq!(yrs, vec![2025]);

        let br_total = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id = 'br' AND metric_key = 'lai_pedidos_total'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(br_total, 40_000);

        let br_sigilo = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id = 'br' AND metric_key = 'lai_negativas_sigilo_pct'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(br_sigilo, 500_000); // 50.0%

        // Não deve fabricar linhas nem proveniência municipal quando o dump é federal-only
        let mun_prov_cnt: i64 = db
            .query_opt(
                "SELECT COUNT(*) FROM territory_data_provenance WHERE territory_id = 'br-pe-recife' AND source_code = 'falabr_cgu_lai'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(mun_prov_cnt, 0);
    }

    #[test]
    fn falabr_lai_municipal_records_inapplicable_vs_measured_zero() {
        let csv_text = "\
Esfera;Município do Órgão;UF do Órgão;DataRegistro;DataResposta;Decisao;EspecificacaoDecisao
Municipal;UBATUBA;SP;01/02/2025;11/02/2025;Acesso Concedido;Resposta solicitada inserida no Fala.Br
Municipal;OLINDA;PE;05/03/2024;07/03/2024;Acesso Negado;Informação sigilosa de acordo com legislação específica
";
        let mut mun_agg = BTreeMap::new();
        let mut br_agg = BTreeMap::new();
        let mut adherent = BTreeSet::new();
        let (rows, mun_rows, fed_rows) = stream_parse_falabr_lai_csv(
            Cursor::new(csv_text.as_bytes()),
            Some(2025),
            None,
            &[2025],
            &mut mun_agg,
            &mut br_agg,
            Some(&mut adherent),
        )
        .expect("parse mun lai");

        assert_eq!(rows, 2);
        assert_eq!(mun_rows, 1);
        assert_eq!(fed_rows, 0);
        assert!(adherent.contains(&(String::from("olinda"), String::from("PE"))));

        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        let now = utc_now_iso();
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
                 ('br', NULL, 'country', 'Brasil', NULL, ?1),
                 ('br-sp', 'br', 'state', 'São Paulo', '35', ?1),
                 ('br-pe', 'br', 'state', 'Pernambuco', '26', ?1),
                 ('br-sp-ubatuba', 'br-sp', 'municipality', 'Ubatuba', '3555406', ?1),
                 ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', ?1),
                 ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', ?1)",
                &[SqlParam::from(&now)],
            )?;
            Ok(())
        })
        .unwrap();

        persist_falabr_lai_db(
            &db,
            &mun_agg,
            &br_agg,
            &adherent,
            None,
            &[2025],
            true,
            "sha-lai-mun",
            FALABR_LAI_BASE_URL,
        )
        .expect("persist mun lai");

        let olinda_st = db
            .query_opt(
                "SELECT status FROM territory_data_provenance WHERE territory_id = 'br-pe-olinda' AND source_code = 'falabr_cgu_lai'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_string(0)
            .unwrap();
        assert_eq!(olinda_st, "measured_zero");

        let recife_st = db
            .query_opt(
                "SELECT status FROM territory_data_provenance WHERE territory_id = 'br-pe-recife' AND source_code = 'falabr_cgu_lai'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_string(0)
            .unwrap();
        assert_eq!(recife_st, "inapplicable");
    }

    #[tokio::test]
    async fn querido_diario_gazettes_archives_to_bronze_with_caps_and_provenance() {
        let dir = std::env::temp_dir().join(format!("capiba_qd_gaz_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cas = LocalFsBronzeCas::new(dir.clone());

        // 7 gazettes (deve limitar a MAX_GAZETTES_PER_MUN = 5) + excerpt > 100 KB (deve limitar a MAX_BYTES_PER_ITEM = 65536)
        let huge_excerpt = "Contrato administrativo municipal ".repeat(3500);
        let payload = json!({
            "total_gazettes": 42,
            "gazettes": [
                {
                    "territory_id": "2611606",
                    "date": "2026-05-10",
                    "scraped_at": "2026-05-10T12:00:00",
                    "edition": "100",
                    "is_extra_edition": false,
                    "url": "https://data.queridodiario.ok.org.br/2611606/2026-05-10/a.pdf",
                    "txt_url": "https://data.queridodiario.ok.org.br/2611606/2026-05-10/a.txt",
                    "excerpts": [huge_excerpt]
                },
                {"territory_id": "2611606", "date": "2026-05-09", "url": "https://example.org/2.pdf", "excerpts": ["Extrato 2"]},
                {"territory_id": "2611606", "date": "2026-05-08", "url": "https://example.org/3.pdf", "excerpts": ["Extrato 3"]},
                {"territory_id": "2611606", "date": "2026-05-07", "url": "https://example.org/4.pdf", "excerpts": ["Extrato 4"]},
                {"territory_id": "2611606", "date": "2026-05-06", "url": "https://example.org/5.pdf", "excerpts": ["Extrato 5"]},
                {"territory_id": "2611606", "date": "2026-05-05", "url": "https://example.org/6.pdf", "excerpts": ["Extrato 6"]},
                {"territory_id": "2611606", "date": "2026-05-04", "url": "https://example.org/7.pdf", "excerpts": ["Extrato 7"]}
            ]
        });
        let raw_bytes = serde_json::to_vec(&payload).unwrap();
        let arch = archive_querido_diario_gazettes_to_bronze(&cas, "2611606", &raw_bytes)
            .expect("archive qd");
        assert_eq!(arch.refs.len(), MAX_GAZETTES_PER_MUN);
        assert_eq!(arch.total_gazettes, 42);
        assert_eq!(arch.latest_date.as_deref(), Some("2026-05-10"));
        for r in &arch.refs {
            assert!(r.byte_len as usize <= MAX_BYTES_PER_ITEM);
            assert!(r.relative_path.starts_with("bronze/F/querido_diario_gazettes/"));
            let verified = cas.get_verified_sync(&r.sha256_hex).expect("verified sha256");
            assert_eq!(verified.len() as u64, r.byte_len);
        }

        // Testa também caminho offline em sync_querido_diario_gazettes_db com seleção de aderentes
        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        let now = utc_now_iso();
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
                 ('br', NULL, 'country', 'Brasil', NULL, ?1),
                 ('br-pe', 'br', 'state', 'Pernambuco', '26', ?1),
                 ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', ?1)",
                &[SqlParam::from(&now)],
            )?;
            upsert_data_provenance_with_meta_db(
                tx,
                "br-pe-recife",
                "F",
                "querido_diario_municipios",
                "Querido Diário (OKBR)",
                "ingested",
                Some(2026),
                1,
                Some(QUERIDO_DIARIO_CITIES_URL),
                Some("sha-qd"),
                "aderente",
                &now,
                &ProvenanceMeta::default(),
            )?;
            Ok(())
        })
        .unwrap();

        let off_rep = sync_querido_diario_gazettes_db(&db, &dir, Some("PE"), 10, false)
            .await
            .expect("offline qd gazettes");
        assert_eq!(off_rep.status, "source_unavailable");
        assert_eq!(off_rep.municipalities_checked, 1);
        assert_eq!(off_rep.municipalities_unavailable, 1);

        let prov = db
            .query_opt(
                "SELECT status, axis_code FROM territory_data_provenance WHERE territory_id = 'br-pe-recife' AND source_code = 'querido_diario_gazettes'",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(prov.get_string(0).unwrap(), "source_unavailable");
        assert_eq!(prov.get_string(1).unwrap(), "F");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn streaming_csv_reader_preserves_newlines_and_multibyte_utf8_across_chunk_boundaries() {
        struct FixedChunkReader<'a> {
            data: &'a [u8],
            pos: usize,
            chunk_sizes: &'a [usize],
            step: usize,
        }
        impl<'a> Read for FixedChunkReader<'a> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.pos >= self.data.len() {
                    return Ok(0);
                }
                let want = self.chunk_sizes.get(self.step).copied().unwrap_or(3);
                self.step += 1;
                let n = want.min(buf.len()).min(self.data.len() - self.pos);
                buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }

        let csv_utf8 = "\
Esfera;Município do Órgão;UF do Órgão;DataRegistro;DataResposta;Decisao;EspecificacaoDecisao
Municipal;SÃO PAULO;SP;01/02/2025;11/02/2025;Acesso Negado;Informação sigilosa de acordo com legislação específica
Municipal;JABOATÃO DOS GUARARAPES;PE;05/02/2025;07/02/2025;Acesso Concedido;Resposta solicitada inserida no Fala.Br
";
        let bytes = csv_utf8.as_bytes();
        // Posiciona corte exatamente no fim da linha 1 (logo após `\n`) e no meio de `ÃO`/`ÇÃ` UTF-8.
        let first_nl = bytes.iter().position(|&b| b == b'\n').unwrap() + 1;
        let sao_pos = csv_utf8.find("SÃO").unwrap() + 2; // corta no meio do UTF-8 de 'Ã' (2 bytes)
        let second_nl = bytes[first_nl..]
            .iter()
            .position(|&b| b == b'\n')
            .unwrap()
            + first_nl
            + 1;
        let chunks = [
            first_nl,
            sao_pos - first_nl,
            second_nl - sao_pos,
            3,
            3,
        ];
        let reader = FixedChunkReader {
            data: bytes,
            pos: 0,
            chunk_sizes: &chunks,
            step: 0,
        };

        let mut mun_agg = BTreeMap::new();
        let mut br_agg = BTreeMap::new();
        let (rows, mun_rows, fed_rows) = stream_parse_falabr_lai_csv(
            reader,
            Some(2025),
            None,
            &[2025],
            &mut mun_agg,
            &mut br_agg,
            None,
        )
        .expect("chunked utf8 parse");

        assert_eq!(rows, 2);
        assert_eq!(mun_rows, 2);
        assert_eq!(fed_rows, 0);
        let sp = mun_agg
            .get(&((String::from("sao paulo"), String::from("SP")), 2025))
            .expect("sao paulo preservado sem corromper UTF-8 nem fundir linha");
        assert_eq!(sp.total, 1);
        assert_eq!(sp.sigilo_denials, 1);
        let jab = mun_agg
            .get(&((String::from("jaboatao dos guararapes"), String::from("PE")), 2025))
            .expect("jaboatao preservado");
        assert_eq!(jab.total, 1);
        assert_eq!(jab.attended, 1);
    }

    #[test]
    fn falabr_lai_tracks_open_censura_over_30d_and_p90_only_with_quorum_10() {
        let mut csv = String::from(
            "Esfera;Municipio do Orgao;UF do Orgao;Situacao;Data Registro;Data Resposta;Dias para Resolucao;Decisao;Especificacao Decisao\n",
        );
        for d in [2, 4, 6, 8, 10, 12, 15, 20, 35, 45] {
            csv.push_str(&format!(
                "Municipal;Recife;PE;Concluida;01/02/2025;15/02/2025;{d};Acesso Concedido;\n"
            ));
        }
        csv.push_str("Municipal;Recife;PE;Em Tramitacao;01/03/2025;;;;\n");
        csv.push_str("Municipal;Recife;PE;Em Analise;05/03/2025;;;;\n");

        let mut mun_agg = BTreeMap::new();
        let mut br_agg = BTreeMap::new();
        let (rows, mun_rows, _) = stream_parse_falabr_lai_csv(
            csv.as_bytes(),
            Some(2025),
            None,
            &[2025],
            &mut mun_agg,
            &mut br_agg,
            None,
        )
        .expect("parse");
        assert_eq!(rows, 12);
        assert_eq!(mun_rows, 12);
        let rec = mun_agg
            .get(&((String::from("recife"), String::from("PE")), 2025))
            .expect("recife");
        assert_eq!(rec.total, 12);
        assert_eq!(rec.open, 2);
        assert_eq!(rec.over_30d, 2);
        assert_eq!(lai_p90_response_days(&rec.response_days_samples), Some(35.0));
        assert_eq!(lai_p90_response_days(&[1.0, 2.0, 3.0]), None);
    }
}
