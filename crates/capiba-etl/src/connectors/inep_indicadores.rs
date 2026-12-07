#![forbid(unsafe_code)]

//! Conector Oficial INEP / MEC — Indicadores Educacionais Municipais (`TDI 2024`,
//! `Taxas de Rendimento 2023/2024` e `IED 2024`, Onda 5B-2 / 6B-2, `handoff-etl-parte5.md §4.3`).
//!
//! Autenticação TLS estrita: `download.inep.gov.br` envia cadeia TLS incompleta sem o
//! intermediário `RNP ICPEdu GR46 OV TLS CA 2025` da GlobalSign (`e10747d4...`).
//! Este conector **nunca** desabilita verificação TLS — baixa/carrega o `.crt` oficial
//! da GlobalSign, valida seu `SHA-256` fixado e injeta-o em `build_http_client_with_extra_der`.
//!
//! Travas anti-Campbell (`handoff-etl-parte5.md §4.3`):
//! - Exposição diagnóstica estritamente lateral (fora de `s_epi_ppm`);
//! - `TDI` carrega nota metodológica da Resolução CNE/CEB 2/2018 (ruptura pós-2020);
//! - `Abandono` no Censo Escolar é autodeclarado pela escola (não equivale a evasão medida).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::Cursor;
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use serde::Serialize;

use crate::common::checked_scale_metric_x10000;
use crate::common::hash::{sha256_file, sha256_hex};
use crate::common::http::{
    build_http_client, build_http_client_with_extra_der, source_cache_dir, stream_download_to_cache,
};
use crate::common::xlsx::stream_xlsx_first_sheet_rows;

pub const RNP_ICPEDU_CA_URL: &str =
    "http://secure.globalsign.com/cacert/rnpicpedugr46ovtlsca2025.crt";
pub const RNP_ICPEDU_CA_SHA256: &str =
    "e10747d4da7bab09cba9952f019d3534cb9fba070bf13d8791b1699cd2ff59dd";

pub const INEP_TDI_2024_URL: &str = "https://download.inep.gov.br/informacoes_estatisticas/indicadores_educacionais/2024/TDI_2024_MUNICIPIOS.zip";
pub const INEP_TX_REND_2023_URL: &str = "https://download.inep.gov.br/informacoes_estatisticas/indicadores_educacionais/2023/tx_rend_municipios_2023.zip";
pub const INEP_TX_REND_2024_URL: &str = "https://download.inep.gov.br/informacoes_estatisticas/indicadores_educacionais/2024/tx_rend_municipios_2024.zip";
pub const INEP_IED_2024_URL: &str = "https://download.inep.gov.br/informacoes_estatisticas/indicadores_educacionais/2024/IED_2024_MUNICIPIOS.zip";

pub const INEP_IND_SOURCE_CODE: &str = "inep_indicadores_educacionais";
pub const INEP_IND_SOURCE_NAME: &str =
    "INEP / MEC — Indicadores Educacionais Municipais (TDI, Rendimento e IED)";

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InepIndicatorDatasetKind {
    Tdi2024,
    TxRend2023,
    TxRend2024,
    Ied2024,
}

impl InepIndicatorDatasetKind {
    fn default_year(self) -> i64 {
        match self {
            Self::TxRend2023 => 2023,
            Self::Tdi2024 | Self::TxRend2024 | Self::Ied2024 => 2024,
        }
    }

    fn url(self) -> &'static str {
        match self {
            Self::Tdi2024 => INEP_TDI_2024_URL,
            Self::TxRend2023 => INEP_TX_REND_2023_URL,
            Self::TxRend2024 => INEP_TX_REND_2024_URL,
            Self::Ied2024 => INEP_IED_2024_URL,
        }
    }

    fn cache_filename(self) -> &'static str {
        match self {
            Self::Tdi2024 => "TDI_2024_MUNICIPIOS.zip",
            Self::TxRend2023 => "tx_rend_municipios_2023.zip",
            Self::TxRend2024 => "tx_rend_municipios_2024.zip",
            Self::Ied2024 => "IED_2024_MUNICIPIOS.zip",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct DepPair {
    publica: Option<f64>,
    total: Option<f64>,
}

impl DepPair {
    fn resolve(&self) -> Option<f64> {
        self.publica.or(self.total)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct InepIndicadoresSyncReport {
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

fn parse_inep_pct(raw: &str) -> Option<f64> {
    let t = raw.trim();
    if t.is_empty() || t == "--" || t == "-" || t.eq_ignore_ascii_case("n.d.") {
        return None;
    }
    let normalized = if t.contains(',') && !t.contains('.') {
        t.replace(',', ".")
    } else {
        t.to_owned()
    };
    let val = normalized.parse::<f64>().ok()?;
    (val.is_finite() && (0.0..=100.0).contains(&val)).then_some(val)
}

#[derive(Debug, Default)]
struct InepColIdx {
    ano: usize,
    co_mun: usize,
    categoria: usize,
    dependencia: usize,
    // TDI
    fun_cat_0: Option<usize>,
    med_cat_0: Option<usize>,
    // Taxas de rendimento
    tx_aprov_ef: Option<usize>,
    tx_aprov_em: Option<usize>,
    tx_reprov_ef: Option<usize>,
    tx_reprov_em: Option<usize>,
    tx_aband_ef: Option<usize>,
    tx_aband_em: Option<usize>,
    // IED Níveis 4, 5, 6
    fun_cat_4: Option<usize>,
    fun_cat_5: Option<usize>,
    fun_cat_6: Option<usize>,
    med_cat_4: Option<usize>,
    med_cat_5: Option<usize>,
    med_cat_6: Option<usize>,
}

fn build_col_idx(header_row: &[String]) -> Option<InepColIdx> {
    let mut map = HashMap::with_capacity(header_row.len());
    for (idx, cell) in header_row.iter().enumerate() {
        let key = cell.trim().to_ascii_uppercase();
        if !key.is_empty() {
            map.insert(key, idx);
        }
    }
    let ano = *map.get("NU_ANO_CENSO")?;
    let co_mun = *map.get("CO_MUNICIPIO")?;
    let categoria = *map.get("NO_CATEGORIA")?;
    let dependencia = *map.get("NO_DEPENDENCIA")?;
    Some(InepColIdx {
        ano,
        co_mun,
        categoria,
        dependencia,
        fun_cat_0: map.get("FUN_CAT_0").copied(),
        med_cat_0: map.get("MED_CAT_0").copied(),
        tx_aprov_ef: map.get("1_CAT_FUN").copied(),
        tx_aprov_em: map.get("1_CAT_MED").copied(),
        tx_reprov_ef: map.get("2_CAT_FUN").copied(),
        tx_reprov_em: map.get("2_CAT_MED").copied(),
        tx_aband_ef: map.get("3_CAT_FUN").copied(),
        tx_aband_em: map.get("3_CAT_MED").copied(),
        fun_cat_4: map.get("FUN_CAT_4").copied(),
        fun_cat_5: map.get("FUN_CAT_5").copied(),
        fun_cat_6: map.get("FUN_CAT_6").copied(),
        med_cat_4: map.get("MED_CAT_4").copied(),
        med_cat_5: map.get("MED_CAT_5").copied(),
        med_cat_6: map.get("MED_CAT_6").copied(),
    })
}

fn sum_three_levels(
    row: &[String],
    c4: Option<usize>,
    c5: Option<usize>,
    c6: Option<usize>,
) -> Option<f64> {
    let v4 = c4.and_then(|i| row.get(i)).and_then(|s| parse_inep_pct(s));
    let v5 = c5.and_then(|i| row.get(i)).and_then(|s| parse_inep_pct(s));
    let v6 = c6.and_then(|i| row.get(i)).and_then(|s| parse_inep_pct(s));
    if v4.is_none() && v5.is_none() && v6.is_none() {
        return None;
    }
    let sum = v4.unwrap_or(0.0) + v5.unwrap_or(0.0) + v6.unwrap_or(0.0);
    (sum.is_finite() && (0.0..=100.5).contains(&sum)).then(|| sum.min(100.0))
}

pub(crate) fn stream_inep_xlsx_into_map(
    xlsx_reader: impl std::io::Read + std::io::Seek,
    kind: InepIndicatorDatasetKind,
    valid_ibge7: &BTreeSet<String>,
    acc: &mut BTreeMap<(String, i64, &'static str), DepPair>,
) -> StoreResult<usize> {
    let mut cols: Option<InepColIdx> = None;
    let mut matched_rows = 0_usize;

    stream_xlsx_first_sheet_rows(xlsx_reader, |row| {
        if cols.is_none() {
            if let Some(found) = build_col_idx(row) {
                cols = Some(found);
            }
            return;
        }
        let Some(ref idx) = cols else {
            return;
        };
        let cat_norm = normalize_pt_ascii(row.get(idx.categoria).map(String::as_str).unwrap_or(""));
        if cat_norm != "total" {
            return;
        }
        let dep_norm =
            normalize_pt_ascii(row.get(idx.dependencia).map(String::as_str).unwrap_or(""));
        let is_publica = match dep_norm.as_str() {
            "publica" => true,
            "total" => false,
            _ => return,
        };
        let ibge_raw = row.get(idx.co_mun).map(String::as_str).unwrap_or("");
        let ibge7: String = ibge_raw.chars().filter(char::is_ascii_digit).collect();
        if ibge7.len() != 7 || (!valid_ibge7.is_empty() && !valid_ibge7.contains(&ibge7)) {
            return;
        }
        let year = row
            .get(idx.ano)
            .and_then(|s| s.trim().parse::<i64>().ok())
            .unwrap_or_else(|| kind.default_year());

        let mut push_metric = |key: &'static str, val_opt: Option<f64>| {
            let Some(v) = val_opt else {
                return;
            };
            let entry = acc.entry((ibge7.clone(), year, key)).or_default();
            if is_publica {
                entry.publica = Some(v);
            } else {
                entry.total = Some(v);
            }
        };

        matched_rows += 1;
        match kind {
            InepIndicatorDatasetKind::Tdi2024 => {
                push_metric(
                    "inep_tdi_ef_pct",
                    idx.fun_cat_0.and_then(|i| row.get(i)).and_then(|s| parse_inep_pct(s)),
                );
                push_metric(
                    "inep_tdi_em_pct",
                    idx.med_cat_0.and_then(|i| row.get(i)).and_then(|s| parse_inep_pct(s)),
                );
            }
            InepIndicatorDatasetKind::TxRend2023 | InepIndicatorDatasetKind::TxRend2024 => {
                push_metric(
                    "inep_taxa_aprovacao_ef_pct",
                    idx.tx_aprov_ef.and_then(|i| row.get(i)).and_then(|s| parse_inep_pct(s)),
                );
                push_metric(
                    "inep_taxa_reprovacao_ef_pct",
                    idx.tx_reprov_ef.and_then(|i| row.get(i)).and_then(|s| parse_inep_pct(s)),
                );
                push_metric(
                    "inep_taxa_abandono_ef_pct",
                    idx.tx_aband_ef.and_then(|i| row.get(i)).and_then(|s| parse_inep_pct(s)),
                );
                push_metric(
                    "inep_taxa_aprovacao_em_pct",
                    idx.tx_aprov_em.and_then(|i| row.get(i)).and_then(|s| parse_inep_pct(s)),
                );
                push_metric(
                    "inep_taxa_reprovacao_em_pct",
                    idx.tx_reprov_em.and_then(|i| row.get(i)).and_then(|s| parse_inep_pct(s)),
                );
                push_metric(
                    "inep_taxa_abandono_em_pct",
                    idx.tx_aband_em.and_then(|i| row.get(i)).and_then(|s| parse_inep_pct(s)),
                );
            }
            InepIndicatorDatasetKind::Ied2024 => {
                push_metric(
                    "inep_ied_esforco_alto_ef_pct",
                    sum_three_levels(row, idx.fun_cat_4, idx.fun_cat_5, idx.fun_cat_6),
                );
                push_metric(
                    "inep_ied_esforco_alto_em_pct",
                    sum_three_levels(row, idx.med_cat_4, idx.med_cat_5, idx.med_cat_6),
                );
            }
        }
    })?;

    Ok(matched_rows)
}

fn process_inep_zip_file(
    zip_path: &Path,
    kind: InepIndicatorDatasetKind,
    valid_ibge7: &BTreeSet<String>,
    acc: &mut BTreeMap<(String, i64, &'static str), DepPair>,
) -> StoreResult<usize> {
    let f = File::open(zip_path).map_err(|e| {
        StoreError::BadRequest(format!("Falha ao abrir {}: {e}", zip_path.display()))
    })?;
    let mut outer = zip::ZipArchive::new(f)
        .map_err(|e| StoreError::BadRequest(format!("ZIP INEP inválido: {e}")))?;
    let xlsx_name = (0..outer.len())
        .filter_map(|i| {
            outer
                .by_index(i)
                .ok()
                .and_then(|e| e.name().ok().map(|n| n.into_owned()))
        })
        .find(|n| {
            let low = n.to_ascii_lowercase();
            low.ends_with(".xlsx") && !low.contains("__macosx")
        })
        .ok_or_else(|| {
            StoreError::BadRequest(format!(
                "Nenhum .xlsx encontrado dentro de {}",
                zip_path.display()
            ))
        })?;
    let mut entry = outer
        .by_name(&xlsx_name)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao ler {xlsx_name}: {e}")))?;
    let mut xlsx_bytes = Vec::new();
    std::io::Read::read_to_end(&mut entry, &mut xlsx_bytes)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao extrair {xlsx_name}: {e}")))?;
    stream_inep_xlsx_into_map(Cursor::new(xlsx_bytes), kind, valid_ibge7, acc)
}

pub(crate) fn persist_inep_indicators_map_db(
    db: &CivicSqlDb,
    acc: &BTreeMap<(String, i64, &'static str), DepPair>,
    ibge_to_tid: &HashMap<String, String>,
    scoped_tids: &[String],
    datasets_loaded: usize,
    datasets_expected: usize,
    payload_sha256: &str,
) -> StoreResult<InepIndicadoresSyncReport> {
    let mut by_tid: BTreeMap<String, Vec<(i64, &'static str, f64)>> = BTreeMap::new();
    for ((ibge, year, key), pair) in acc {
        let Some(val) = pair.resolve() else {
            continue;
        };
        let Some(tid) = ibge_to_tid.get(ibge) else {
            continue;
        };
        by_tid.entry(tid.clone()).or_default().push((*year, *key, val));
    }

    let now = utc_now_iso();
    let is_truncated = datasets_loaded < datasets_expected;
    let mut muns_ingested = 0_usize;
    let mut muns_unavail = 0_usize;
    let mut indicators_upserted = 0_usize;

    db.in_transaction(|tx| {
        for tid in scoped_tids {
            if let Some(items) = by_tid.get(tid) {
                muns_ingested += 1;
                let mut latest_yr = 0_i64;
                for &(yr, key, val) in items {
                    if yr >= latest_yr {
                        latest_yr = yr;
                    }
                    if let Some(scaled) = checked_scale_metric_x10000(val) {
                        let ref_p = yr.to_string();
                        tx.execute(
                            INDICATOR_UPSERT_SQL,
                            &[
                                SqlParam::from(tid),
                                SqlParam::from(key),
                                SqlParam::Int(scaled),
                                SqlParam::from("%"),
                                SqlParam::Int(yr),
                                SqlParam::from(INEP_IND_SOURCE_NAME),
                                SqlParam::from(INEP_TDI_2024_URL),
                                SqlParam::from(&ref_p),
                                SqlParam::from(&now),
                            ],
                        )?;
                        indicators_upserted += 1;
                    }
                }
                let yr_str = latest_yr.to_string();
                let meta = ProvenanceMeta {
                    source_total_records: Some(items.len() as i64),
                    is_truncated,
                    reference_period: Some(&yr_str),
                    is_provisional: is_truncated,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    INEP_IND_SOURCE_CODE,
                    INEP_IND_SOURCE_NAME,
                    "ingested",
                    Some(latest_yr),
                    items.len() as i64,
                    Some(payload_sha256),
                    Some(INEP_TDI_2024_URL),
                    "INEP TDI 2024 + tx_rend 2023/2024 + IED 2024 (selo diagnóstico lateral anti-Campbell fora de s_epi_ppm; TDI pós-2020 reflete CNE/CEB 2/2018; Abandono autodeclarado).",
                    &now,
                    &meta,
                )?;
            } else {
                muns_unavail += 1;
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    INEP_IND_SOURCE_CODE,
                    INEP_IND_SOURCE_NAME,
                    "source_unavailable",
                    None,
                    0,
                    Some(payload_sha256),
                    Some(INEP_TDI_2024_URL),
                    "Município sem série educacional INEP TDI/tx_rend/IED no corte carregado.",
                    &now,
                    &ProvenanceMeta::default(),
                )?;
            }
        }
        Ok(())
    })?;

    Ok(InepIndicadoresSyncReport {
        status: String::from(if muns_ingested > 0 { "ingested" } else { "source_unavailable" }),
        source_url: String::from(INEP_TDI_2024_URL),
        payload_sha256: payload_sha256.to_owned(),
        datasets_loaded,
        datasets_expected,
        is_truncated,
        municipalities_ingested: muns_ingested,
        municipalities_unavailable: muns_unavail,
        indicators_upserted,
        detail: format!(
            "INEP Indicadores ({}/{} datasets, truncated={}): {} municípios ingeridos, {} indisponíveis, {} indicadores.",
            datasets_loaded, datasets_expected, is_truncated, muns_ingested, muns_unavail, indicators_upserted
        ),
    })
}

async fn ensure_verified_rnp_ca_der(cache_dir: &Path, online: bool) -> StoreResult<Vec<u8>> {
    let ca_path = cache_dir.join("rnpicpedugr46ovtlsca2025.crt");
    if !ca_path.exists() {
        if !online {
            return Err(StoreError::BadRequest(String::from(
                "Certificado intermediário RNP ICPEdu ausente no cache offline.",
            )));
        }
        let plain_client = build_http_client(30)
            .map_err(|e| StoreError::BadRequest(format!("Erro cliente GlobalSign AIA: {e}")))?;
        stream_download_to_cache(&plain_client, &[RNP_ICPEDU_CA_URL], &ca_path)
            .await
            .map_err(StoreError::BadRequest)?;
    }
    let der = std::fs::read(&ca_path).map_err(|e| {
        StoreError::BadRequest(format!("Falha ao ler certificado RNP {}: {e}", ca_path.display()))
    })?;
    let actual_sha = sha256_hex(&der);
    if actual_sha != RNP_ICPEDU_CA_SHA256 {
        return Err(StoreError::BadRequest(format!(
            "SHA-256 inválido do certificado intermediário RNP ICPEdu: esperado {RNP_ICPEDU_CA_SHA256}, obtido {actual_sha}"
        )));
    }
    Ok(der)
}

pub async fn sync_inep_indicadores_db(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<InepIndicadoresSyncReport> {
    let cache_dir = source_cache_dir(Path::new("data/raw"), "inep_indicadores");
    let kinds = [
        InepIndicatorDatasetKind::Tdi2024,
        InepIndicatorDatasetKind::TxRend2023,
        InepIndicatorDatasetKind::TxRend2024,
        InepIndicatorDatasetKind::Ied2024,
    ];

    if online {
        let rnp_der = ensure_verified_rnp_ca_der(&cache_dir, online).await?;
        let client = build_http_client_with_extra_der(120, &[&rnp_der], true)
            .map_err(|e| StoreError::BadRequest(format!("Erro cliente TLS INEP+RNP: {e}")))?;
        for kind in kinds {
            let dest = cache_dir.join(kind.cache_filename());
            if !dest.exists() {
                stream_download_to_cache(&client, &[kind.url()], &dest)
                    .await
                    .map_err(StoreError::BadRequest)?;
            }
        }
    }

    let norm_uf = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let terr_rows = db.query_rows(
        "SELECT id, ibge_code, COALESCE(parent_id, '')
         FROM territories
         WHERE level = 'municipality' AND ibge_code IS NOT NULL",
        &[],
    )?;
    let mut ibge_to_tid = HashMap::with_capacity(terr_rows.len());
    let mut valid_ibge7 = BTreeSet::new();
    let mut scoped_tids = Vec::new();
    for r in terr_rows {
        let tid = r.get_string(0)?;
        let ibge = r.get_string(1)?;
        let parent_id = r.get_string(2)?;
        if let Some(ref req) = norm_uf
            && parent_id.strip_prefix("br-") != Some(req.as_str())
        {
            continue;
        }
        scoped_tids.push(tid.clone());
        valid_ibge7.insert(ibge.clone());
        ibge_to_tid.insert(ibge, tid);
    }
    scoped_tids.sort();
    scoped_tids.dedup();

    let mut acc: BTreeMap<(String, i64, &'static str), DepPair> = BTreeMap::new();
    let mut loaded = 0_usize;
    let mut hash_parts = String::new();
    for kind in kinds {
        let zip_path = cache_dir.join(kind.cache_filename());
        if !zip_path.exists() {
            continue;
        }
        process_inep_zip_file(&zip_path, kind, &valid_ibge7, &mut acc)?;
        if let Ok(h) = sha256_file(&zip_path) {
            hash_parts.push_str(&h);
        }
        loaded += 1;
    }

    if loaded == 0 {
        return Ok(InepIndicadoresSyncReport {
            status: String::from("source_unavailable"),
            source_url: String::from(INEP_TDI_2024_URL),
            payload_sha256: String::new(),
            datasets_loaded: 0,
            datasets_expected: kinds.len(),
            is_truncated: true,
            municipalities_ingested: 0,
            municipalities_unavailable: scoped_tids.len(),
            indicators_upserted: 0,
            detail: String::from("Nenhum pacote INEP TDI/tx_rend/IED carregado."),
        });
    }

    let combined_sha = sha256_hex(hash_parts.as_bytes());
    persist_inep_indicators_map_db(
        db,
        &acc,
        &ibge_to_tid,
        &scoped_tids,
        loaded,
        kinds.len(),
        &combined_sha,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    fn build_test_xlsx_bytes(headers: &[&str], rows: &[&[&str]]) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut buf);
            let opts = SimpleFileOptions::default();
            zw.start_file("xl/worksheets/sheet1.xml", opts).unwrap();
            let mut xml = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?><worksheet><sheetData>");
            xml.push_str("<row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><is><t>MEC / INEP</t></is></row></row>");
            xml.push_str("<row r=\"9\">");
            for (idx, h) in headers.iter().enumerate() {
                let col = (b'A' + idx as u8) as char;
                xml.push_str(&format!("<c r=\"{col}9\" t=\"inlineStr\"><is><t>{h}</t></is></c>"));
            }
            xml.push_str("</row>");
            for (r_i, r) in rows.iter().enumerate() {
                let rnum = 10 + r_i;
                xml.push_str(&format!("<row r=\"{rnum}\">"));
                for (c_i, val) in r.iter().enumerate() {
                    let col = (b'A' + c_i as u8) as char;
                    xml.push_str(&format!(
                        "<c r=\"{col}{rnum}\" t=\"inlineStr\"><is><t>{val}</t></is></c>"
                    ));
                }
                xml.push_str("</row>");
            }
            xml.push_str("</sheetData></worksheet>");
            zw.write_all(xml.as_bytes()).unwrap();
            zw.finish().unwrap();
        }
        buf.into_inner()
    }

    #[test]
    fn streams_tdi_tx_rend_and_ied_preferring_publica_and_ignoring_double_dash() {
        let mut acc = BTreeMap::new();
        let valid = BTreeSet::from([String::from("2611606")]);

        let tdi_x = build_test_xlsx_bytes(
            &["NU_ANO_CENSO", "CO_MUNICIPIO", "NO_CATEGORIA", "NO_DEPENDENCIA", "FUN_CAT_0", "MED_CAT_0"],
            &[
                &["2024", "2611606", "Total", "Total", "12.5", "--"],
                &["2024", "2611606", "Total", "Pública", "14.2", "21.0"],
                &["2024", "2611606", "Urbana", "Pública", "9.9", "9.9"],
            ],
        );
        stream_inep_xlsx_into_map(Cursor::new(tdi_x), InepIndicatorDatasetKind::Tdi2024, &valid, &mut acc)
            .expect("tdi");

        let ied_x = build_test_xlsx_bytes(
            &["NU_ANO_CENSO", "CO_MUNICIPIO", "NO_CATEGORIA", "NO_DEPENDENCIA", "FUN_CAT_4", "FUN_CAT_5", "FUN_CAT_6", "MED_CAT_4", "MED_CAT_5", "MED_CAT_6"],
            &[
                &["2024", "2611606", "Total", "Pública", "20.0", "10.0", "5.5", "--", "--", "--"],
            ],
        );
        stream_inep_xlsx_into_map(Cursor::new(ied_x), InepIndicatorDatasetKind::Ied2024, &valid, &mut acc)
            .expect("ied");

        let tx_x = build_test_xlsx_bytes(
            &["NU_ANO_CENSO", "CO_MUNICIPIO", "NO_CATEGORIA", "NO_DEPENDENCIA", "1_CAT_FUN", "2_CAT_FUN", "3_CAT_FUN"],
            &[
                &["2023", "2611606", "Total", "Pública", "95.2", "3.8", "1.0"],
            ],
        );
        stream_inep_xlsx_into_map(Cursor::new(tx_x), InepIndicatorDatasetKind::TxRend2023, &valid, &mut acc)
            .expect("tx23");

        assert_eq!(acc.get(&(String::from("2611606"), 2024, "inep_tdi_ef_pct")).unwrap().resolve(), Some(14.2));
        assert_eq!(acc.get(&(String::from("2611606"), 2024, "inep_ied_esforco_alto_ef_pct")).unwrap().resolve(), Some(35.5));
        assert!(!acc.contains_key(&(String::from("2611606"), 2024, "inep_ied_esforco_alto_em_pct")));

        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                        ('br-pe', 'br', 'state', 'Pernambuco', '26', '2026-01-01T00:00:00Z'),
                        ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let mut ibge_to_tid = HashMap::new();
        ibge_to_tid.insert(String::from("2611606"), String::from("br-pe-recife"));
        let rep = persist_inep_indicators_map_db(
            &db,
            &acc,
            &ibge_to_tid,
            &[String::from("br-pe-recife")],
            4,
            4,
            "sha",
        )
        .expect("persist");
        assert_eq!(rep.municipalities_ingested, 1);
        assert!(!rep.is_truncated);
        assert_eq!(rep.indicators_upserted, 6);
    }
}
