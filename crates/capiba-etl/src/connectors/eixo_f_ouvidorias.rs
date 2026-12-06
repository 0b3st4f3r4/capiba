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
use std::io::{BufRead, BufReader};
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use chrono::{Datelike, Utc};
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
pub const QUERIDO_DIARIO_CITIES_URL: &str = "https://api.queridodiario.org.br/cities";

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

pub(crate) fn stream_parse_falabr_csv_with_adherence<R: BufRead>(
    reader: &mut R,
    fallback_year: Option<i64>,
    uf_filter: Option<&str>,
    years_filter: &[i64],
    agg: &mut BTreeMap<((String, String), i64), FalabrMunYearAgg>,
    mut adherent_muns: Option<&mut BTreeSet<(String, String)>>,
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
    let i_mun_manif = find_col(&["municipio_manifestacao"]);
    let i_uf_manif = find_col(&["uf_do_municipio_manifestacao", "uf_manifestacao"]);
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

        // Prioriza município/UF do órgão municipal destinatário; fallback para município da manifestação.
        // Campos do manifestante (faixa etária, raça, gênero, município manifestante) e assunto são
        // estritamente ignorados/descartados (Zero-PII).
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
            _ => match (get(i_mun_manif), get(i_uf_manif)) {
                (Some(m), Some(u))
                    if !m.is_empty()
                        && !m.eq_ignore_ascii_case("nao informado")
                        && !m.eq_ignore_ascii_case("não informado")
                        && u.len() == 2
                        && !u.eq_ignore_ascii_case("NI") =>
                {
                    (m, u)
                }
                _ => continue,
            },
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
    let mut agg: BTreeMap<((String, String), i64), FalabrMunYearAgg> = BTreeMap::new();
    let mut adherent_muns: BTreeSet<(String, String)> = BTreeSet::new();

    for idx in 0..archive.len() {
        let entry = archive
            .by_index(idx)
            .map_err(|e| StoreError::BadRequest(format!("Erro entrada ZIP Fala.BR: {e}")))?;
        let name = entry.name().to_owned();
        if !name.to_ascii_lowercase().ends_with(".csv") {
            continue;
        }
        let fallback_yr = extract_year_from_filename(&name);
        let mut reader = BufReader::with_capacity(64 * 1024, entry);
        let (rows, mun_rows) = stream_parse_falabr_csv_with_adherence(
            &mut reader,
            fallback_yr,
            norm_uf.as_deref(),
            years_filter,
            &mut agg,
            Some(&mut adherent_muns),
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
        detail: format!(
            "Fala.BR e-Ouv processado em streaming Zero-PII: {total_mun_rows} registros municipais em {muns_updated} municípios."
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
}
