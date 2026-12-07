#![forbid(unsafe_code)]

//! Official INEP / MEC connector — Municipal Teacher & School Management Indicators
//! (`AFD`, `ATU`, `ICG`, and `IRD` 2024, Zero-PII, strictly outside `s_epi_ppm`).
//!
//! Methodological guardrails:
//! - Only municipality-level (`ibge7`) spreadsheets are ingested; school-level rows are forbidden.
//! - Strict filter: `NO_CATEGORIA == "Total"` and `NO_DEPENDENCIA == "Municipal"`.
//! - `ATU` (average class size) is stratified by stage (`creche`, `pre_escola`, `ef_anos_iniciais`,
//!   `ef_anos_finais`) to prevent Simpson's paradox; no cross-stage mean is computed.
//! - `AFD`, `ICG`, and `IRD` are `ScaleKind::Ordinal` compositions: only percentage shares per
//!   tier are ingested; numeric averaging of ordinal level codes is forbidden.
//! - Strict TLS verification using the pinned RNP ICPEdu intermediate CA (`RNP_ICPEDU_CA_SHA256`)
//!   over HTTP/1.1 without disabling certificate validation.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use serde::Serialize;

use crate::common::checked_scale_metric_x10000;
use crate::common::hash::{hash_multiple_files, sha256_hex};
use crate::common::http::{
    build_http_client, build_http_client_with_extra_der, source_cache_dir, stream_download_to_cache,
};
use crate::common::xlsx::stream_xlsx_first_sheet_rows;
use crate::connectors::inep_education_indicators::{RNP_ICPEDU_CA_SHA256, RNP_ICPEDU_CA_URL};

pub const INEP_AFD_2024_URL: &str = "https://download.inep.gov.br/informacoes_estatisticas/indicadores_educacionais/2024/AFD_2024_MUNICIPIOS.zip";
pub const INEP_ATU_2024_URL: &str = "https://download.inep.gov.br/informacoes_estatisticas/indicadores_educacionais/2024/ATU_2024_MUNICIPIOS.zip";
pub const INEP_ICG_2024_URL: &str = "https://download.inep.gov.br/informacoes_estatisticas/indicadores_educacionais/2024/ICG_2024_MUNICIPIOS.zip";
pub const INEP_IRD_2024_URL: &str = "https://download.inep.gov.br/informacoes_estatisticas/indicadores_educacionais/2024/IRD_2024_MUNICIPIOS.zip";

pub const INEP_TEACHER_SOURCE_CODE: &str = "inep_teacher_management";
pub const INEP_TEACHER_SOURCE_NAME: &str =
    "INEP / MEC — Municipal Teacher & School Management Indicators (AFD, ATU, ICG, IRD)";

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

/// Datasets covered by the INEP municipal teacher and school management indicator suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InepTeacherDataset {
    Afd2024,
    Atu2024,
    Icg2024,
    Ird2024,
}

impl InepTeacherDataset {
    fn url(self) -> &'static str {
        match self {
            Self::Afd2024 => INEP_AFD_2024_URL,
            Self::Atu2024 => INEP_ATU_2024_URL,
            Self::Icg2024 => INEP_ICG_2024_URL,
            Self::Ird2024 => INEP_IRD_2024_URL,
        }
    }

    fn cache_filename(self) -> &'static str {
        match self {
            Self::Afd2024 => "AFD_2024_MUNICIPIOS.zip",
            Self::Atu2024 => "ATU_2024_MUNICIPIOS.zip",
            Self::Icg2024 => "ICG_2024_MUNICIPIOS.zip",
            Self::Ird2024 => "IRD_2024_MUNICIPIOS.zip",
        }
    }

    fn unit(self) -> &'static str {
        match self {
            Self::Atu2024 => "alunos/turma",
            Self::Afd2024 | Self::Icg2024 | Self::Ird2024 => "%",
        }
    }

    fn column_mappings(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Atu2024 => &[
                ("CRE_CAT_0", "inep_atu_creche"),
                ("PRE_CAT_0", "inep_atu_pre_escola"),
                ("FUN_AI_CAT_0", "inep_atu_ef_anos_iniciais"),
                ("FUN_AF_CAT_0", "inep_atu_ef_anos_finais"),
            ],
            Self::Afd2024 => &[
                ("ED_INF_CAT_1", "inep_afd_inf_grupo1_pct"),
                ("ED_INF_CAT_5", "inep_afd_inf_grupo5_pct"),
                ("FUN_CAT_1", "inep_afd_ef_grupo1_pct"),
                ("FUN_CAT_2", "inep_afd_ef_grupo2_pct"),
                ("FUN_CAT_3", "inep_afd_ef_grupo3_pct"),
                ("FUN_CAT_4", "inep_afd_ef_grupo4_pct"),
                ("FUN_CAT_5", "inep_afd_ef_grupo5_pct"),
            ],
            Self::Icg2024 => &[
                ("EDU_BAS_CAT_1", "inep_icg_nivel1_pct"),
                ("EDU_BAS_CAT_2", "inep_icg_nivel2_pct"),
                ("EDU_BAS_CAT_3", "inep_icg_nivel3_pct"),
                ("EDU_BAS_CAT_4", "inep_icg_nivel4_pct"),
                ("EDU_BAS_CAT_5", "inep_icg_nivel5_pct"),
                ("EDU_BAS_CAT_6", "inep_icg_nivel6_pct"),
            ],
            Self::Ird2024 => &[
                ("EDU_BAS_CAT_1", "inep_ird_baixa_pct"),
                ("EDU_BAS_CAT_2", "inep_ird_media_baixa_pct"),
                ("EDU_BAS_CAT_3", "inep_ird_media_alta_pct"),
                ("EDU_BAS_CAT_4", "inep_ird_alta_pct"),
            ],
        }
    }
}

/// Summary report emitted after syncing INEP teacher and school management datasets.
#[derive(Debug, Clone, Serialize)]
pub struct InepTeacherManagementSyncReport {
    pub status: String,
    pub source_url: String,
    pub payload_sha256: String,
    pub datasets_loaded: usize,
    pub datasets_expected: usize,
    pub is_truncated: bool,
    pub municipalities_ingested: usize,
    pub municipalities_unavailable: usize,
    pub indicators_upserted: usize,
    pub detail: String,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct InepMetricValue {
    pub value: f64,
    pub unit: &'static str,
}

pub(crate) type InepTeacherAcc = BTreeMap<(String, i64, &'static str), InepMetricValue>;

fn parse_inep_numeric(raw: &str, max_bound: f64) -> Option<f64> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "--"
        || trimmed == "-"
        || trimmed.eq_ignore_ascii_case("n.d.")
    {
        return None;
    }
    let normalized = if trimmed.contains(',') && !trimmed.contains('.') {
        trimmed.replace(',', ".")
    } else {
        trimmed.to_owned()
    };
    let val = normalized.parse::<f64>().ok()?;
    (val.is_finite() && (0.0..=max_bound).contains(&val)).then_some(val)
}

#[derive(Debug)]
struct InepColIndex {
    year_col: usize,
    municipality_col: usize,
    category_col: usize,
    dependency_col: usize,
    metrics: Vec<(usize, &'static str)>,
}

fn build_col_index(header_row: &[String], dataset: InepTeacherDataset) -> Option<InepColIndex> {
    let mut map = HashMap::with_capacity(header_row.len());
    for (idx, cell) in header_row.iter().enumerate() {
        let key = cell.trim().to_ascii_uppercase();
        if !key.is_empty() {
            map.insert(key, idx);
        }
    }
    let year_col = *map.get("NU_ANO_CENSO")?;
    let municipality_col = *map.get("CO_MUNICIPIO")?;
    let category_col = *map.get("NO_CATEGORIA")?;
    let dependency_col = *map.get("NO_DEPENDENCIA")?;
    let mut metrics = Vec::new();
    for &(col_name, metric_key) in dataset.column_mappings() {
        if let Some(&col_i) = map.get(col_name) {
            metrics.push((col_i, metric_key));
        }
    }
    Some(InepColIndex {
        year_col,
        municipality_col,
        category_col,
        dependency_col,
        metrics,
    })
}

/// Streams the first worksheet of an INEP workbook and accumulates valid municipal rows.
pub(crate) fn stream_inep_teacher_xlsx_into_map(
    xlsx_reader: impl std::io::Read + std::io::Seek,
    dataset: InepTeacherDataset,
    valid_ibge7: &BTreeSet<String>,
    acc: &mut InepTeacherAcc,
) -> StoreResult<usize> {
    let mut cols: Option<InepColIndex> = None;
    let mut matched_rows = 0_usize;
    let max_bound = match dataset {
        InepTeacherDataset::Atu2024 => 200.0,
        InepTeacherDataset::Afd2024 | InepTeacherDataset::Icg2024 | InepTeacherDataset::Ird2024 => {
            100.0
        }
    };
    let unit = dataset.unit();

    stream_xlsx_first_sheet_rows(xlsx_reader, |row| {
        if cols.is_none() {
            if let Some(found) = build_col_index(row, dataset) {
                cols = Some(found);
            }
            return;
        }
        let Some(ref idx) = cols else {
            return;
        };
        let category_norm =
            normalize_pt_ascii(row.get(idx.category_col).map(String::as_str).unwrap_or(""));
        let dependency_norm = normalize_pt_ascii(
            row.get(idx.dependency_col)
                .map(String::as_str)
                .unwrap_or(""),
        );
        if category_norm != "total" || dependency_norm != "municipal" {
            return;
        }
        let raw_code = row
            .get(idx.municipality_col)
            .map(String::as_str)
            .unwrap_or("");
        let municipality_code: String = raw_code.chars().filter(char::is_ascii_digit).collect();
        if municipality_code.len() != 7
            || (!valid_ibge7.is_empty() && !valid_ibge7.contains(&municipality_code))
        {
            return;
        }
        let year = row
            .get(idx.year_col)
            .and_then(|s| s.trim().parse::<i64>().ok())
            .unwrap_or(2024);

        let mut emitted = false;
        for &(col_i, metric_key) in &idx.metrics {
            if let Some(raw) = row.get(col_i)
                && let Some(value) = parse_inep_numeric(raw, max_bound)
            {
                acc.insert(
                    (municipality_code.clone(), year, metric_key),
                    InepMetricValue { value, unit },
                );
                emitted = true;
            }
        }
        if emitted {
            matched_rows += 1;
        }
    })?;

    Ok(matched_rows)
}

fn process_inep_zip_file(
    zip_path: &Path,
    dataset: InepTeacherDataset,
    valid_ibge7: &BTreeSet<String>,
    acc: &mut InepTeacherAcc,
) -> StoreResult<usize> {
    let file = File::open(zip_path).map_err(|e| {
        StoreError::BadRequest(format!("Failed to open {}: {e}", zip_path.display()))
    })?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| StoreError::BadRequest(format!("Invalid INEP ZIP archive: {e}")))?;
    let mut xlsx_name: Option<String> = None;
    for i in 0..archive.len() {
        let Ok(entry) = archive.by_index(i) else {
            continue;
        };
        let Ok(name) = entry.name() else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".xlsx") && !lower.contains("__macosx") {
            xlsx_name = Some(name.into_owned());
            break;
        }
    }
    let xlsx_name = xlsx_name.ok_or_else(|| {
        StoreError::BadRequest(format!("No .xlsx workbook found inside {}", zip_path.display()))
    })?;
    let mut entry = archive
        .by_name(&xlsx_name)
        .map_err(|e| StoreError::BadRequest(format!("Failed to open entry {xlsx_name}: {e}")))?;
    let mut xlsx_bytes = Vec::new();
    std::io::Read::read_to_end(&mut entry, &mut xlsx_bytes)
        .map_err(|e| StoreError::BadRequest(format!("Failed to extract {xlsx_name}: {e}")))?;
    stream_inep_teacher_xlsx_into_map(Cursor::new(xlsx_bytes), dataset, valid_ibge7, acc)
}

async fn resolve_verified_rnp_ca_der(
    raw_dir: &Path,
    cache_dir: &Path,
    online: bool,
) -> StoreResult<Vec<u8>> {
    let shared_ca = raw_dir
        .join("inep_indicadores")
        .join("rnpicpedugr46ovtlsca2025.crt");
    let local_ca = cache_dir.join("rnpicpedugr46ovtlsca2025.crt");
    let ca_path = if shared_ca.is_file() {
        shared_ca
    } else {
        if !local_ca.is_file() {
            if !online {
                return Err(StoreError::BadRequest(String::from(
                    "RNP ICPEdu intermediate CA certificate missing from offline cache.",
                )));
            }
            let plain = build_http_client(30).map_err(|e| {
                StoreError::BadRequest(format!("Failed to build GlobalSign AIA HTTP client: {e}"))
            })?;
            stream_download_to_cache(&plain, &[RNP_ICPEDU_CA_URL], &local_ca)
                .await
                .map_err(StoreError::BadRequest)?;
        }
        local_ca
    };
    let der = std::fs::read(&ca_path).map_err(|e| {
        StoreError::BadRequest(format!("Failed to read RNP CA file {}: {e}", ca_path.display()))
    })?;
    let actual_sha = sha256_hex(&der);
    if actual_sha != RNP_ICPEDU_CA_SHA256 {
        return Err(StoreError::BadRequest(format!(
            "Invalid RNP ICPEdu CA SHA-256: expected {RNP_ICPEDU_CA_SHA256}, got {actual_sha}"
        )));
    }
    Ok(der)
}

/// Persists accumulated INEP teacher and school management metrics and provenance into SQLite.
pub(crate) fn persist_inep_teacher_map_db(
    db: &CivicSqlDb,
    acc: &InepTeacherAcc,
    ibge_to_territory_id: &HashMap<String, String>,
    scoped_territory_ids: &[String],
    datasets_loaded: usize,
    datasets_expected: usize,
    payload_sha256: &str,
) -> StoreResult<InepTeacherManagementSyncReport> {
    let mut by_tid: BTreeMap<String, Vec<(i64, &'static str, InepMetricValue)>> = BTreeMap::new();
    for ((ibge, year, key), &mv) in acc {
        let Some(tid) = ibge_to_territory_id.get(ibge) else {
            continue;
        };
        by_tid.entry(tid.clone()).or_default().push((*year, *key, mv));
    }

    let now = utc_now_iso();
    let is_truncated = datasets_loaded < datasets_expected;
    let mut municipalities_ingested = 0_usize;
    let mut municipalities_unavailable = 0_usize;
    let mut indicators_upserted = 0_usize;

    db.in_transaction(|tx| {
        for tid in scoped_territory_ids {
            if let Some(items) = by_tid.get(tid) {
                municipalities_ingested += 1;
                let mut latest_year = 0_i64;
                for &(yr, key, mv) in items {
                    if yr >= latest_year {
                        latest_year = yr;
                    }
                    if let Some(scaled) = checked_scale_metric_x10000(mv.value) {
                        let ref_period = yr.to_string();
                        tx.execute(
                            INDICATOR_UPSERT_SQL,
                            &[
                                SqlParam::from(tid),
                                SqlParam::from(key),
                                SqlParam::Int(scaled),
                                SqlParam::from(mv.unit),
                                SqlParam::Int(yr),
                                SqlParam::from(INEP_TEACHER_SOURCE_NAME),
                                SqlParam::from(INEP_AFD_2024_URL),
                                SqlParam::from(&ref_period),
                                SqlParam::from(&now),
                            ],
                        )?;
                        indicators_upserted += 1;
                    }
                }
                let year_str = latest_year.to_string();
                let meta = ProvenanceMeta {
                    source_total_records: Some(items.len() as i64),
                    is_truncated,
                    reference_period: Some(&year_str),
                    is_provisional: is_truncated,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    INEP_TEACHER_SOURCE_CODE,
                    INEP_TEACHER_SOURCE_NAME,
                    "ingested",
                    Some(latest_year),
                    items.len() as i64,
                    Some(INEP_AFD_2024_URL),
                    Some(payload_sha256),
                    "INEP 2024 municipal slice (dependency=Municipal, outside s_epi_ppm; ordinal compositions without synthetic means, ATU stratified by stage).",
                    &now,
                    &meta,
                )?;
            } else {
                municipalities_unavailable += 1;
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    INEP_TEACHER_SOURCE_CODE,
                    INEP_TEACHER_SOURCE_NAME,
                    "source_unavailable",
                    None,
                    0,
                    Some(INEP_AFD_2024_URL),
                    Some(payload_sha256),
                    "Municipality absent from INEP municipal AFD/ATU/ICG/IRD 2024 spreadsheets.",
                    &now,
                    &ProvenanceMeta::default(),
                )?;
            }
        }
        Ok(())
    })?;

    Ok(InepTeacherManagementSyncReport {
        status: String::from(if municipalities_ingested > 0 {
            "ingested"
        } else {
            "source_unavailable"
        }),
        source_url: String::from(INEP_AFD_2024_URL),
        payload_sha256: payload_sha256.to_owned(),
        datasets_loaded,
        datasets_expected,
        is_truncated,
        municipalities_ingested,
        municipalities_unavailable,
        indicators_upserted,
        detail: format!(
            "INEP teacher/management ({datasets_loaded}/{datasets_expected} datasets, truncated={is_truncated}): {municipalities_ingested} municipalities ingested, {municipalities_unavailable} unavailable, {indicators_upserted} indicators."
        ),
    })
}

/// Downloads (when online) and ingests INEP 2024 municipal AFD, ATU, ICG, and IRD indicators.
pub async fn sync_inep_teacher_management_db(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<InepTeacherManagementSyncReport> {
    sync_inep_teacher_management_with_raw_dir_db(db, Path::new("data/raw"), uf_filter, online).await
}

pub(crate) async fn sync_inep_teacher_management_with_raw_dir_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<InepTeacherManagementSyncReport> {
    db.init_schema()?;
    let cache_dir = source_cache_dir(raw_dir, "inep_teacher_management");
    std::fs::create_dir_all(&cache_dir).map_err(|e| {
        StoreError::BadRequest(format!("Failed to create INEP cache directory: {e}"))
    })?;

    let datasets = [
        InepTeacherDataset::Afd2024,
        InepTeacherDataset::Atu2024,
        InepTeacherDataset::Icg2024,
        InepTeacherDataset::Ird2024,
    ];

    if online {
        let missing_any = datasets
            .iter()
            .any(|d| !cache_dir.join(d.cache_filename()).is_file());
        if missing_any {
            let rnp_der = resolve_verified_rnp_ca_der(raw_dir, &cache_dir, online).await?;
            let client = build_http_client_with_extra_der(120, &[&rnp_der], true).map_err(|e| {
                StoreError::BadRequest(format!("Failed to build TLS HTTP client for INEP: {e}"))
            })?;
            for dataset in datasets {
                let dest = cache_dir.join(dataset.cache_filename());
                if !dest.is_file() {
                    stream_download_to_cache(&client, &[dataset.url()], &dest)
                        .await
                        .map_err(StoreError::BadRequest)?;
                }
            }
        }
    }

    let norm_uf = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let rows = db.query_rows(
        "SELECT id, ibge_code, COALESCE(parent_id, '')
         FROM territories
         WHERE level = 'municipality' AND ibge_code IS NOT NULL",
        &[],
    )?;
    let mut ibge_to_tid = HashMap::with_capacity(rows.len());
    let mut valid_ibge7 = BTreeSet::new();
    let mut scoped_tids = Vec::new();
    for row in rows {
        let tid = row.get_string(0)?;
        let ibge: String = row.get_string(1)?.chars().filter(char::is_ascii_digit).collect();
        let parent_id = row.get_string(2)?;
        if ibge.len() != 7 {
            continue;
        }
        if let Some(ref required_uf) = norm_uf
            && parent_id.strip_prefix("br-") != Some(required_uf.as_str())
        {
            continue;
        }
        scoped_tids.push(tid.clone());
        valid_ibge7.insert(ibge.clone());
        ibge_to_tid.insert(ibge, tid);
    }
    scoped_tids.sort();
    scoped_tids.dedup();

    let mut acc: InepTeacherAcc = BTreeMap::new();
    let mut loaded_paths: Vec<PathBuf> = Vec::new();
    for dataset in datasets {
        let zip_path = cache_dir.join(dataset.cache_filename());
        if !zip_path.is_file() {
            continue;
        }
        process_inep_zip_file(&zip_path, dataset, &valid_ibge7, &mut acc)?;
        loaded_paths.push(zip_path);
    }

    if loaded_paths.is_empty() {
        return Ok(InepTeacherManagementSyncReport {
            status: String::from("source_unavailable"),
            source_url: String::from(INEP_AFD_2024_URL),
            payload_sha256: String::new(),
            datasets_loaded: 0,
            datasets_expected: datasets.len(),
            is_truncated: true,
            municipalities_ingested: 0,
            municipalities_unavailable: scoped_tids.len(),
            indicators_upserted: 0,
            detail: String::from("No INEP teacher/management ZIP archives found in cache."),
        });
    }

    let payload_sha = hash_multiple_files(&loaded_paths)?;
    persist_inep_teacher_map_db(
        db,
        &acc,
        &ibge_to_tid,
        &scoped_tids,
        loaded_paths.len(),
        datasets.len(),
        &payload_sha,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use capiba_store::db::{init_schema, open_connection};
    use std::io::Write;

    fn build_minimal_xlsx_bytes(headers: &[&str], rows: &[Vec<&str>]) -> Vec<u8> {
        let col_name = |idx: usize| -> String {
            let mut n = idx + 1;
            let mut s = String::new();
            while n > 0 {
                let rem = (n - 1) % 26;
                s.insert(0, (b'A' + rem as u8) as char);
                n = (n - 1) / 26;
            }
            s
        };
        let mut sheet_rows = String::new();
        let all_rows = std::iter::once(headers.to_vec()).chain(rows.iter().cloned());
        for (r_idx, row) in all_rows.enumerate() {
            let rn = r_idx + 1;
            sheet_rows.push_str(&format!("<row r=\"{rn}\">"));
            for (c_idx, val) in row.iter().enumerate() {
                let cell_ref = format!("{}{}", col_name(c_idx), rn);
                let escaped = val
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;");
                sheet_rows.push_str(&format!(
                    "<c r=\"{cell_ref}\" t=\"inlineStr\"><is><t>{escaped}</t></is></c>"
                ));
            }
            sheet_rows.push_str("</row>");
        }
        let sheet_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><sheetData>{sheet_rows}</sheetData></worksheet>"
        );
        let wb_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\"><sheets><sheet name=\"Data\" sheetId=\"1\" r:id=\"rId1\"/></sheets></workbook>";
        let rels_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" Target=\"worksheets/sheet1.xml\"/></Relationships>";
        let ct_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"xml\" ContentType=\"application/xml\"/><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.main+xml\"/><Override PartName=\"/xl/worksheets/sheet1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/></Types>";

        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut buf);
            let opts = zip::write::SimpleFileOptions::default();
            for (name, body) in [
                ("[Content_Types].xml", ct_xml),
                ("xl/workbook.xml", wb_xml),
                ("xl/_rels/workbook.xml.rels", rels_xml),
                ("xl/worksheets/sheet1.xml", sheet_xml.as_str()),
            ] {
                zw.start_file(name, opts).unwrap();
                zw.write_all(body.as_bytes()).unwrap();
            }
            zw.finish().unwrap();
        }
        buf.into_inner()
    }

    #[test]
    fn parses_inep_teacher_management_datasets_strictly_municipal_total() {
        let conn = open_connection(Path::new(":memory:")).expect("in-memory db");
        init_schema(&conn).expect("schema init");
        let now = utc_now_iso();
        conn.execute_batch(&format!(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, '{now}'),
             ('br-pe', 'br', 'state', 'PE', '26', '{now}'),
             ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '{now}'),
             ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', '{now}');"
        ))
        .unwrap();
        let db = CivicSqlDb::from_sqlite_connection(conn);
        let valid_codes = BTreeSet::from([String::from("2611606"), String::from("2609600")]);
        let mut ibge_to_tid = HashMap::new();
        ibge_to_tid.insert(String::from("2611606"), String::from("br-pe-recife"));
        ibge_to_tid.insert(String::from("2609600"), String::from("br-pe-olinda"));
        let scoped_tids = vec![String::from("br-pe-olinda"), String::from("br-pe-recife")];

        let mut acc: InepTeacherAcc = BTreeMap::new();

        let atu_bytes = build_minimal_xlsx_bytes(
            &["NU_ANO_CENSO", "CO_MUNICIPIO", "NO_CATEGORIA", "NO_DEPENDENCIA", "CRE_CAT_0", "PRE_CAT_0", "FUN_AI_CAT_0", "FUN_AF_CAT_0"],
            &[
                vec!["2024", "2611606", "Total", "Total", "99.0", "99.0", "99.0", "99.0"],
                vec!["2024", "2611606", "Urbana", "Municipal", "88.0", "88.0", "88.0", "88.0"],
                vec!["2024", "2611606", "Total", "Municipal", "16.5", "20.1", "23.4", "105.0"],
                vec!["2024", "2609600", "Total", "Estadual", "12.0", "12.0", "12.0", "12.0"],
            ],
        );
        stream_inep_teacher_xlsx_into_map(
            Cursor::new(atu_bytes),
            InepTeacherDataset::Atu2024,
            &valid_codes,
            &mut acc,
        )
        .unwrap();

        let afd_bytes = build_minimal_xlsx_bytes(
            &["NU_ANO_CENSO", "CO_MUNICIPIO", "NO_CATEGORIA", "NO_DEPENDENCIA", "ED_INF_CAT_1", "ED_INF_CAT_5", "FUN_CAT_1", "FUN_CAT_2", "FUN_CAT_3", "FUN_CAT_4", "FUN_CAT_5"],
            &[vec!["2024", "2611606", "Total", "Municipal", "81,2", "1.5", "72.0", "1.0", "18.0", "0.5", "--"]],
        );
        stream_inep_teacher_xlsx_into_map(
            Cursor::new(afd_bytes),
            InepTeacherDataset::Afd2024,
            &valid_codes,
            &mut acc,
        )
        .unwrap();

        let icg_bytes = build_minimal_xlsx_bytes(
            &["NU_ANO_CENSO", "CO_MUNICIPIO", "NO_CATEGORIA", "NO_DEPENDENCIA", "EDU_BAS_CAT_1", "EDU_BAS_CAT_2", "EDU_BAS_CAT_3", "EDU_BAS_CAT_4", "EDU_BAS_CAT_5", "EDU_BAS_CAT_6"],
            &[vec!["2024", "2611606", "Total", "Municipal", "10.0", "25.0", "30.0", "20.0", "10.0", "5.0"]],
        );
        stream_inep_teacher_xlsx_into_map(
            Cursor::new(icg_bytes),
            InepTeacherDataset::Icg2024,
            &valid_codes,
            &mut acc,
        )
        .unwrap();

        let ird_bytes = build_minimal_xlsx_bytes(
            &["NU_ANO_CENSO", "CO_MUNICIPIO", "NO_CATEGORIA", "NO_DEPENDENCIA", "EDU_BAS_CAT_1", "EDU_BAS_CAT_2", "EDU_BAS_CAT_3", "EDU_BAS_CAT_4"],
            &[vec!["2024", "2611606", "Total", "Municipal", "5.0", "15.0", "35.0", "45.0"]],
        );
        stream_inep_teacher_xlsx_into_map(
            Cursor::new(ird_bytes),
            InepTeacherDataset::Ird2024,
            &valid_codes,
            &mut acc,
        )
        .unwrap();

        let report = persist_inep_teacher_map_db(
            &db,
            &acc,
            &ibge_to_tid,
            &scoped_tids,
            4,
            4,
            "sha_inep_teacher",
        )
        .unwrap();
        assert_eq!(report.municipalities_ingested, 1);
        assert_eq!(report.municipalities_unavailable, 1);
        assert_eq!(report.indicators_upserted, 20);

        let get_val = |key: &str| -> Option<i64> {
            db.query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id='br-pe-recife' AND metric_key=?1 AND reference_year=2024",
                &[SqlParam::from(key)],
            )
            .unwrap()
            .map(|r| r.get_i64(0).unwrap())
        };
        assert_eq!(get_val("inep_atu_creche"), Some(165_000));
        assert_eq!(get_val("inep_atu_ef_anos_finais"), Some(1_050_000));
        assert_eq!(get_val("inep_afd_inf_grupo1_pct"), Some(812_000));
        assert_eq!(get_val("inep_afd_ef_grupo5_pct"), None);
        assert_eq!(get_val("inep_icg_nivel6_pct"), Some(50_000));
        assert_eq!(get_val("inep_ird_alta_pct"), Some(450_000));
    }
}
