#![forbid(unsafe_code)]

//! Conector Oficial ANA / SNIRH — SNISB (Sistema Nacional de Informações sobre Segurança
//! de Barragens, `handoff-etl-parte5.md §1.3`, Onda 5B-2 #1, Eixo C).
//!
//! Migra do host legado indisponível (`www.snirh.gov.br/arcgis`) para o endpoint ativo
//! `portal1.snirh.gov.br/server/rest/services/SNISB/Barragens_SNISB/MapServer/0/query`,
//! pagina integralmente todas as barragens (`resultRecordCount=1000`), exclui registros
//! marcados com `ORG_IC_EXCLUIDO = 1`, associa `(UF, município)` aos territórios oficiais
//! e persiste exclusivamente contagens ordinais Zero-PII (jamais médias sobre CRI/DPA).

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::time::Duration;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use chrono::{Datelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::checked_scale_metric_x10000;
use crate::common::hash::{sha256_file, sha256_hex};
use crate::common::http::{build_http_client, get_bytes_with_retry, source_cache_dir};

pub const ANA_SNISB_QUERY_URL: &str =
    "https://portal1.snirh.gov.br/server/rest/services/SNISB/Barragens_SNISB/MapServer/0/query";
pub const ANA_SNISB_SOURCE_NAME: &str = "ANA / SNIRH — SNISB Barragens";
pub const ANA_SNISB_SOURCE_CODE: &str = "ana_snisb_barragens";
const SNISB_PAGE_SIZE: usize = 1000;
const SNISB_MAX_PAGES: usize = 60;
pub(crate) const ANA_SNISB_CACHE_TTL_SECS: u64 = 24 * 3600;

use crate::connectors::axis_c_common::INDICATOR_UPSERT_NONPROVISIONAL_SQL as INDICATOR_UPSERT_SQL;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SnisbDamRecord {
    pub uf: String,
    pub municipality_name: String,
    pub regulada_pnsb: bool,
    pub cri_alto: bool,
    pub dpa_alto: bool,
    pub possui_psb: bool,
    pub possui_pae: bool,
    pub autuada: bool,
    #[serde(default)]
    pub codigo_snisb: Option<String>,
    #[serde(default)]
    pub nome_barragem: Option<String>,
    #[serde(default)]
    pub latitude: Option<f64>,
    #[serde(default)]
    pub longitude: Option<f64>,
}

impl SnisbDamRecord {
    /// Returns `true` when the dam triggers an effective safety veto under PNSB (Lei 12.334/2010):
    /// high CRI & high DPA together, high DPA lacking PAE, PNSB-regulated lacking PSB, or sanctioned (`autuada`).
    #[must_use]
    pub const fn has_effective_veto(&self) -> bool {
        (self.cri_alto && self.dpa_alto)
            || (self.dpa_alto && !self.possui_pae)
            || (self.regulada_pnsb && !self.possui_psb)
            || self.autuada
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct SnisbCachedDump {
    pub expected_total: Option<usize>,
    pub is_truncated: bool,
    #[serde(default)]
    pub cached_at_epoch_secs: Option<u64>,
    pub dams: Vec<SnisbDamRecord>,
}

#[derive(Debug, Default, Clone, Copy)]
struct SnisbMunAgg {
    total: usize,
    pnsb: usize,
    cri_alto: usize,
    dpa_alto: usize,
    cri_dpa_alto: usize,
    sem_pae_dpa_alto: usize,
    sem_psb_pnsb: usize,
    autuadas: usize,
    veto_efetivo_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnaSnisbSyncReport {
    pub status: String,
    pub source_url: String,
    pub cache_path: Option<String>,
    pub payload_sha256: Option<String>,
    pub expected_total: Option<usize>,
    pub dams_loaded: usize,
    pub is_truncated: bool,
    pub unmatched_dams: usize,
    pub municipalities_ingested: usize,
    pub municipalities_measured_zero: usize,
    pub indicators_upserted: usize,
    pub detail: String,
}

fn is_truthy_sim(val: Option<&Value>) -> bool {
    let Some(s) = val.and_then(Value::as_str) else {
        return false;
    };
    normalize_pt_ascii(s) == "sim"
}

fn is_alto(val: Option<&Value>) -> bool {
    let Some(s) = val.and_then(Value::as_str) else {
        return false;
    };
    normalize_pt_ascii(s) == "alto"
}

fn is_excluded(val: Option<&Value>) -> bool {
    match val {
        Some(Value::Number(n)) => n.as_i64() == Some(1) || n.as_f64() == Some(1.0),
        Some(Value::String(s)) => s.trim() == "1" || s.trim().eq_ignore_ascii_case("true"),
        Some(Value::Bool(b)) => *b,
        _ => false,
    }
}

fn extract_snisb_geometry(feature: &Value) -> (Option<f64>, Option<f64>) {
    let Some(geom) = feature.get("geometry") else {
        return (None, None);
    };
    let lon = geom.get("x").and_then(Value::as_f64);
    let lat = geom.get("y").and_then(Value::as_f64);
    match (lat, lon) {
        (Some(la), Some(lo))
            if la.is_finite()
                && lo.is_finite()
                && (-35.0..=6.0).contains(&la)
                && (-75.0..=-32.0).contains(&lo) =>
        {
            (Some(la), Some(lo))
        }
        _ => (None, None),
    }
}

fn snisb_str_attr(attrs: &Value, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|k| {
        attrs.get(*k).and_then(|v| match v {
            Value::String(s) => {
                let t = s.trim();
                (!t.is_empty()).then(|| t.to_owned())
            }
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
    })
}

/// Faz parsing de uma página ArcGIS JSON do SNISB, ignorando registros `ORG_IC_EXCLUIDO = 1`.
pub(crate) fn parse_snisb_arcgis_page(raw_bytes: &[u8]) -> Result<(Vec<SnisbDamRecord>, bool), String> {
    let val: Value = serde_json::from_slice(raw_bytes)
        .map_err(|e| format!("JSON inválido do ANA SNISB: {e}"))?;
    if let Some(err_obj) = val.get("error") {
        return Err(format!("Erro retornado pelo MapServer SNISB: {err_obj}"));
    }
    let exceeded = val
        .get("exceededTransferLimit")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let feats = val
        .get("features")
        .and_then(Value::as_array)
        .ok_or_else(|| String::from("Campo 'features' ausente na resposta SNISB."))?;

    let mut out = Vec::with_capacity(feats.len());
    for f in feats {
        let attrs = f.get("attributes").unwrap_or(f);
        if is_excluded(attrs.get("ORG_IC_EXCLUIDO")) {
            continue;
        }
        let uf = attrs
            .get("ING_SG_UFMUNICIPIO")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase();
        let mun = attrs
            .get("ING_NM_MUNICIPIO")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if uf.len() != 2 || mun.is_empty() {
            continue;
        }
        let (latitude, longitude) = extract_snisb_geometry(f);
        out.push(SnisbDamRecord {
            uf,
            municipality_name: mun.to_owned(),
            regulada_pnsb: is_truthy_sim(attrs.get("REGULADA_PELO_PNSB")),
            cri_alto: is_alto(attrs.get("CATEGORIA_RISCO")),
            dpa_alto: is_alto(attrs.get("DANO_POTENCIAL")),
            possui_psb: is_truthy_sim(attrs.get("POSSUI_PLANO_SEGURANCA")),
            possui_pae: is_truthy_sim(attrs.get("POSSUI_PAE")),
            autuada: is_truthy_sim(attrs.get("BARRAGEM_AUTUADA")),
            codigo_snisb: snisb_str_attr(attrs, &["CODIGO_SNISB", "OBJECTID"]),
            nome_barragem: snisb_str_attr(attrs, &["NOME_BARRAGEM", "NOM_BARRAGEM"]),
            latitude,
            longitude,
        });
    }
    Ok((out, exceeded))
}

type SnisbMunIndex = (HashMap<(String, String), String>, Vec<String>);

fn load_mun_lookup_by_uf_name(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
) -> StoreResult<SnisbMunIndex> {
    let norm_uf = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase);
    let rows = db.query_rows(
        "SELECT id, name, COALESCE(parent_id, '')
         FROM territories
         WHERE level = 'municipality'",
        &[],
    )?;
    let mut map = HashMap::with_capacity(rows.len() * 2);
    let mut scoped_tids = Vec::new();
    for r in rows {
        let tid = r.get_string(0)?;
        let name = r.get_string(1)?;
        let parent_id = r.get_string(2)?;
        let uf = parent_id
            .strip_prefix("br-")
            .unwrap_or("")
            .to_ascii_uppercase();
        if uf.len() != 2 {
            continue;
        }
        if let Some(ref req) = norm_uf
            && &uf != req
        {
            continue;
        }
        scoped_tids.push(tid.clone());
        let n1 = normalize_pt_ascii(&name);
        map.insert((uf.clone(), n1.clone()), tid.clone());
        let n2 = n1.replace('-', " ");
        map.entry((uf, n2)).or_insert(tid);
    }
    Ok((map, scoped_tids))
}

pub(crate) fn persist_snisb_dump_db(
    db: &CivicSqlDb,
    dump: &SnisbCachedDump,
    uf_filter: Option<&str>,
    payload_sha256: &str,
    ref_year: i64,
) -> StoreResult<(usize, usize, usize, usize)> {
    let (lookup, mut scoped_tids) = load_mun_lookup_by_uf_name(db, uf_filter)?;
    scoped_tids.sort();
    scoped_tids.dedup();
    let norm_uf = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase);

    let mut by_tid: BTreeMap<String, SnisbMunAgg> = BTreeMap::new();
    let mut unmatched = 0_usize;
    for dam in &dump.dams {
        if let Some(ref req) = norm_uf
            && &dam.uf != req
        {
            continue;
        }
        let n1 = normalize_pt_ascii(&dam.municipality_name);
        let n2 = n1.replace('-', " ");
        let Some(tid) = lookup
            .get(&(dam.uf.clone(), n1))
            .or_else(|| lookup.get(&(dam.uf.clone(), n2)))
        else {
            unmatched += 1;
            continue;
        };
        let e = by_tid.entry(tid.clone()).or_default();
        e.total += 1;
        if dam.regulada_pnsb {
            e.pnsb += 1;
            if !dam.possui_psb {
                e.sem_psb_pnsb += 1;
            }
        }
        if dam.cri_alto {
            e.cri_alto += 1;
        }
        if dam.dpa_alto {
            e.dpa_alto += 1;
            if !dam.possui_pae {
                e.sem_pae_dpa_alto += 1;
            }
        }
        if dam.cri_alto && dam.dpa_alto {
            e.cri_dpa_alto += 1;
        }
        if dam.autuada {
            e.autuadas += 1;
        }
        if dam.has_effective_veto() {
            e.veto_efetivo_count += 1;
        }
    }

    let now = utc_now_iso();
    let yr_str = ref_year.to_string();
    let mut muns_ingested = 0_usize;
    let mut muns_zero = 0_usize;
    let mut indicators_upserted = 0_usize;
    let allow_measured_zero = !dump.is_truncated && !dump.dams.is_empty();

    db.in_transaction(|tx| {
        for tid in &scoped_tids {
            if let Some(agg) = by_tid.get(tid) {
                muns_ingested += 1;
                let veto_flag = usize::from(agg.veto_efetivo_count > 0);
                for (key, val, unit) in [
                    ("snisb_barragens_total", agg.total, "barragens"),
                    ("snisb_barragens_pnsb_count", agg.pnsb, "barragens"),
                    ("snisb_barragens_cri_alto_count", agg.cri_alto, "barragens"),
                    ("snisb_barragens_dpa_alto_count", agg.dpa_alto, "barragens"),
                    ("snisb_barragens_cri_dpa_alto_count", agg.cri_dpa_alto, "barragens"),
                    ("snisb_barragens_sem_pae_dpa_alto_count", agg.sem_pae_dpa_alto, "barragens"),
                    ("snisb_barragens_sem_psb_pnsb_count", agg.sem_psb_pnsb, "barragens"),
                    ("snisb_barragens_autuadas_count", agg.autuadas, "barragens"),
                    ("snisb_barragens_veto_efetivo_count", agg.veto_efetivo_count, "barragens"),
                    ("snisb_barragens_veto_efetivo_flag", veto_flag, "flag_0_1"),
                ] {
                    if let Some(scaled) = checked_scale_metric_x10000(val as f64) {
                        tx.execute(
                            INDICATOR_UPSERT_SQL,
                            &[
                                SqlParam::from(tid),
                                SqlParam::from(key),
                                SqlParam::Int(scaled),
                                SqlParam::from(unit),
                                SqlParam::Int(ref_year),
                                SqlParam::from(ANA_SNISB_SOURCE_NAME),
                                SqlParam::from(ANA_SNISB_QUERY_URL),
                                SqlParam::from(&yr_str),
                                SqlParam::from(&now),
                            ],
                        )?;
                        indicators_upserted += 1;
                    }
                }
                let meta = ProvenanceMeta {
                    source_total_records: Some(dump.dams.len() as i64),
                    is_truncated: dump.is_truncated,
                    reference_period: Some(&yr_str),
                    is_provisional: dump.is_truncated,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    ANA_SNISB_SOURCE_CODE,
                    ANA_SNISB_SOURCE_NAME,
                    "ingested",
                    Some(ref_year),
                    agg.total as i64,
                    Some(ANA_SNISB_QUERY_URL),
                    Some(payload_sha256),
                    &format!(
                        "SNISB: {} barragens ({} PNSB, {} CRI alto, {} DPA alto, {} sem PAE, {} autuadas, veto_efetivo={}).",
                        agg.total,
                        agg.pnsb,
                        agg.cri_alto,
                        agg.dpa_alto,
                        agg.sem_pae_dpa_alto,
                        agg.autuadas,
                        agg.veto_efetivo_count
                    ),
                    &now,
                    &meta,
                )?;
            } else if allow_measured_zero {
                muns_zero += 1;
                for (key, unit) in [
                    ("snisb_barragens_total", "barragens"),
                    ("snisb_barragens_veto_efetivo_count", "barragens"),
                    ("snisb_barragens_veto_efetivo_flag", "flag_0_1"),
                ] {
                    if let Some(scaled) = checked_scale_metric_x10000(0.0) {
                        tx.execute(
                            INDICATOR_UPSERT_SQL,
                            &[
                                SqlParam::from(tid),
                                SqlParam::from(key),
                                SqlParam::Int(scaled),
                                SqlParam::from(unit),
                                SqlParam::Int(ref_year),
                                SqlParam::from(ANA_SNISB_SOURCE_NAME),
                                SqlParam::from(ANA_SNISB_QUERY_URL),
                                SqlParam::from(&yr_str),
                                SqlParam::from(&now),
                            ],
                        )?;
                        indicators_upserted += 1;
                    }
                }
                let meta = ProvenanceMeta {
                    source_total_records: Some(dump.dams.len() as i64),
                    is_truncated: false,
                    reference_period: Some(&yr_str),
                    is_provisional: false,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    ANA_SNISB_SOURCE_CODE,
                    ANA_SNISB_SOURCE_NAME,
                    "measured_zero",
                    Some(ref_year),
                    0,
                    Some(ANA_SNISB_QUERY_URL),
                    Some(payload_sha256),
                    "SNISB completo sem barragens cadastradas no município (zero medido).",
                    &now,
                    &meta,
                )?;
            } else {
                let meta = ProvenanceMeta {
                    source_total_records: Some(dump.dams.len() as i64),
                    is_truncated: true,
                    reference_period: Some(&yr_str),
                    is_provisional: true,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    ANA_SNISB_SOURCE_CODE,
                    ANA_SNISB_SOURCE_NAME,
                    "source_unavailable",
                    Some(ref_year),
                    0,
                    Some(ANA_SNISB_QUERY_URL),
                    Some(payload_sha256),
                    "Paginação SNISB truncada — recusado measured_zero para municípios ausentes.",
                    &now,
                    &meta,
                )?;
            }
        }

        if uf_filter.is_none() {
            let br_meta = ProvenanceMeta {
                source_total_records: Some(dump.dams.len() as i64),
                is_truncated: dump.is_truncated,
                reference_period: Some(&yr_str),
                is_provisional: dump.is_truncated,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                "br",
                "C",
                ANA_SNISB_SOURCE_CODE,
                ANA_SNISB_SOURCE_NAME,
                if dump.dams.is_empty() { "source_unavailable" } else { "ingested" },
                Some(ref_year),
                dump.dams.len() as i64,
                Some(ANA_SNISB_QUERY_URL),
                Some(payload_sha256),
                &format!(
                    "ANA SNISB nacional: {} barragens carregadas (esperado={:?}, is_truncated={}, unmatched_dams={unmatched}, ingested_muns={muns_ingested}, measured_zero={muns_zero}).",
                    dump.dams.len(),
                    dump.expected_total,
                    dump.is_truncated
                ),
                &now,
                &br_meta,
            )?;
        }
        Ok(())
    })?;

    Ok((muns_ingested, muns_zero, indicators_upserted, unmatched))
}

pub(crate) fn snisb_page_query_url(offset: usize) -> String {
    let out_fields = "OBJECTID,CODIGO_SNISB,NOME_BARRAGEM,ING_SG_UFMUNICIPIO,ING_NM_MUNICIPIO,REGULADA_PELO_PNSB,CATEGORIA_RISCO,DANO_POTENCIAL,POSSUI_PLANO_SEGURANCA,POSSUI_PAE,BARRAGEM_AUTUADA,ORG_IC_EXCLUIDO";
    format!(
        "{ANA_SNISB_QUERY_URL}?where=1%3D1&outFields={out_fields}&returnGeometry=true&outSR=4326&resultRecordCount={SNISB_PAGE_SIZE}&resultOffset={offset}&f=json"
    )
}

fn is_snisb_cache_fresh(path: &Path, dump: &SnisbCachedDump, ttl_secs: u64) -> bool {
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if let Some(cached_at) = dump.cached_at_epoch_secs {
        return now_secs.saturating_sub(cached_at) < ttl_secs;
    }
    path.metadata()
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|age| age.as_secs() < ttl_secs)
}

/// Sincroniza barragens do SNISB/ANA (`portal1.snirh.gov.br`, cache em `data/raw/ana_snisb/snisb_barragens.json`).
pub async fn sync_ana_snisb_db(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<AnaSnisbSyncReport> {
    sync_ana_snisb_with_raw_dir_ttl_db(
        db,
        Path::new("data/raw"),
        uf_filter,
        online,
        ANA_SNISB_CACHE_TTL_SECS,
    )
    .await
}

#[allow(dead_code)]
pub(crate) async fn sync_ana_snisb_with_raw_dir_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<AnaSnisbSyncReport> {
    sync_ana_snisb_with_raw_dir_ttl_db(db, raw_dir, uf_filter, online, ANA_SNISB_CACHE_TTL_SECS)
        .await
}

pub(crate) async fn sync_ana_snisb_with_raw_dir_ttl_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    uf_filter: Option<&str>,
    online: bool,
    cache_ttl_secs: u64,
) -> StoreResult<AnaSnisbSyncReport> {
    db.init_schema()?;
    let cache_dir = source_cache_dir(raw_dir, "ana_snisb");
    std::fs::create_dir_all(&cache_dir)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao criar cache SNISB: {e}")))?;
    let cache_path = cache_dir.join("snisb_barragens.json");

    let (dump, sha): (SnisbCachedDump, String) = if cache_path.is_file()
        && cache_path.metadata().map(|m| m.len() > 100).unwrap_or(false)
        && let Ok(bytes) = std::fs::read(&cache_path)
        && let Ok(parsed) = serde_json::from_slice::<SnisbCachedDump>(&bytes)
        && !parsed.dams.is_empty()
        && is_snisb_cache_fresh(&cache_path, &parsed, cache_ttl_secs)
    {
        let h = sha256_file(&cache_path).unwrap_or_else(|_| sha256_hex(&bytes));
        (parsed, h)
    } else if online {
        let client = build_http_client(45)
            .map_err(|e| StoreError::BadRequest(format!("Erro cliente HTTP SNISB: {e}")))?;
        let count_url = format!("{ANA_SNISB_QUERY_URL}?where=1%3D1&returnCountOnly=true&f=json");
        let expected_total = match get_bytes_with_retry(&client, &count_url, &[], 1).await {
            Ok((st, b)) if (200..300).contains(&st) => serde_json::from_slice::<Value>(&b)
                .ok()
                .and_then(|v| v.get("count").and_then(Value::as_u64))
                .map(|c| c as usize),
            _ => None,
        };

        let mut dams = Vec::new();
        let mut is_truncated = false;
        for page_idx in 0..SNISB_MAX_PAGES {
            let offset = page_idx * SNISB_PAGE_SIZE;
            let page_url = snisb_page_query_url(offset);
            let Ok((st, bytes)) = get_bytes_with_retry(&client, &page_url, &[], 2).await else {
                if page_idx == 0 {
                    return Ok(AnaSnisbSyncReport {
                        status: String::from("source_unavailable"),
                        source_url: String::from(ANA_SNISB_QUERY_URL),
                        cache_path: None,
                        payload_sha256: None,
                        expected_total,
                        dams_loaded: 0,
                        is_truncated: true,
                        unmatched_dams: 0,
                        municipalities_ingested: 0,
                        municipalities_measured_zero: 0,
                        indicators_upserted: 0,
                        detail: String::from("Falha HTTP na página inicial do ANA SNISB."),
                    });
                }
                is_truncated = true;
                break;
            };
            if !(200..300).contains(&st) {
                if page_idx == 0 {
                    return Ok(AnaSnisbSyncReport {
                        status: String::from("source_unavailable"),
                        source_url: String::from(ANA_SNISB_QUERY_URL),
                        cache_path: None,
                        payload_sha256: None,
                        expected_total,
                        dams_loaded: 0,
                        is_truncated: true,
                        unmatched_dams: 0,
                        municipalities_ingested: 0,
                        municipalities_measured_zero: 0,
                        indicators_upserted: 0,
                        detail: format!("ANA SNISB retornou HTTP {st} na página inicial."),
                    });
                }
                is_truncated = true;
                break;
            }
            let Ok((page_dams, exceeded)) = parse_snisb_arcgis_page(&bytes) else {
                is_truncated = true;
                break;
            };
            let raw_empty = page_dams.is_empty();
            dams.extend(page_dams);
            if !exceeded || raw_empty {
                break;
            }
            if page_idx + 1 == SNISB_MAX_PAGES {
                is_truncated = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
        }

        if dams.is_empty() {
            return Ok(AnaSnisbSyncReport {
                status: String::from("source_unavailable"),
                source_url: String::from(ANA_SNISB_QUERY_URL),
                cache_path: None,
                payload_sha256: None,
                expected_total,
                dams_loaded: 0,
                is_truncated: true,
                unmatched_dams: 0,
                municipalities_ingested: 0,
                municipalities_measured_zero: 0,
                indicators_upserted: 0,
                detail: String::from("Nenhuma barragem retornada pela API SNISB."),
            });
        }

        let now_epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .ok();
        let d = SnisbCachedDump {
            expected_total,
            is_truncated,
            cached_at_epoch_secs: now_epoch,
            dams,
        };
        let encoded = serde_json::to_vec(&d).unwrap_or_default();
        let h = sha256_hex(&encoded);
        if !is_truncated {
            let _ = std::fs::write(&cache_path, &encoded);
        }
        (d, h)
    } else {
        return Ok(AnaSnisbSyncReport {
            status: String::from("source_unavailable"),
            source_url: String::from(ANA_SNISB_QUERY_URL),
            cache_path: None,
            payload_sha256: None,
            expected_total: None,
            dams_loaded: 0,
            is_truncated: true,
            unmatched_dams: 0,
            municipalities_ingested: 0,
            municipalities_measured_zero: 0,
            indicators_upserted: 0,
            detail: format!("Cache SNISB ausente em {} e modo offline ativo.", cache_path.display()),
        });
    };

    let ref_year = i64::from(Utc::now().year());
    let (muns_ingested, muns_zero, indicators_upserted, unmatched_dams) =
        persist_snisb_dump_db(db, &dump, uf_filter, &sha, ref_year)?;

    Ok(AnaSnisbSyncReport {
        status: String::from("ingested"),
        source_url: String::from(ANA_SNISB_QUERY_URL),
        cache_path: cache_path.is_file().then(|| cache_path.display().to_string()),
        payload_sha256: Some(sha),
        expected_total: dump.expected_total,
        dams_loaded: dump.dams.len(),
        is_truncated: dump.is_truncated,
        unmatched_dams,
        municipalities_ingested: muns_ingested,
        municipalities_measured_zero: muns_zero,
        indicators_upserted,
        detail: format!(
            "ANA SNISB ({}): {} barragens ({muns_ingested} municípios com barragens, {muns_zero} zero medido, unmatched={unmatched_dams}, truncated={}).",
            ref_year, dump.dams.len(), dump.is_truncated
        ),
    })
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;

    #[test]
    fn parses_snisb_page_filters_excluded_and_blocks_measured_zero_when_truncated() {
        let json = r#"{
            "exceededTransferLimit": true,
            "features": [
                {"attributes": {
                    "ING_SG_UFMUNICIPIO": "PE",
                    "ING_NM_MUNICIPIO": "Caruaru",
                    "REGULADA_PELO_PNSB": "Sim",
                    "CATEGORIA_RISCO": "Alto",
                    "DANO_POTENCIAL": "Alto",
                    "POSSUI_PLANO_SEGURANCA": "Não",
                    "POSSUI_PAE": "Não",
                    "BARRAGEM_AUTUADA": "Sim",
                    "ORG_IC_EXCLUIDO": 0.0
                }},
                {"attributes": {
                    "ING_SG_UFMUNICIPIO": "PE",
                    "ING_NM_MUNICIPIO": "Olinda",
                    "REGULADA_PELO_PNSB": "Sim",
                    "CATEGORIA_RISCO": "Baixo",
                    "DANO_POTENCIAL": "Alto",
                    "POSSUI_PLANO_SEGURANCA": "Sim",
                    "POSSUI_PAE": "Não",
                    "BARRAGEM_AUTUADA": "Não",
                    "ORG_IC_EXCLUIDO": 1.0
                }}
            ]
        }"#
        .as_bytes();
        let (recs, exceeded) = parse_snisb_arcgis_page(json).expect("parse snisb");
        assert!(exceeded);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].municipality_name, "Caruaru");
        assert!(recs[0].cri_alto && recs[0].dpa_alto && recs[0].autuada);

        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                        ('br-pe', 'br', 'state', 'Pernambuco', '26', '2026-01-01T00:00:00Z'),
                        ('br-pe-caruaru', 'br-pe', 'municipality', 'Caruaru', '2604106', '2026-01-01T00:00:00Z'),
                        ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        // 1. Quando truncado, Olinda (sem barragens) recebe source_unavailable, NÃO measured_zero
        let trunc_dump = SnisbCachedDump {
            expected_total: Some(28059),
            is_truncated: true,
            cached_at_epoch_secs: None,
            dams: recs.clone(),
        };
        let (ing, zero, _ind, _unm) =
            persist_snisb_dump_db(&db, &trunc_dump, None, "sha-trunc", 2026).expect("trunc");
        assert_eq!(ing, 1);
        assert_eq!(zero, 0);
        let olinda_st: String = db
            .query_opt(
                "SELECT status FROM territory_data_provenance WHERE territory_id = 'br-pe-olinda' AND source_code = 'ana_snisb_barragens'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_string(0)
            .unwrap();
        assert_eq!(olinda_st, "source_unavailable");

        // 2. Quando completo (!is_truncated), Olinda recebe measured_zero e Caruaru guarda contagens exatas
        let full_dump = SnisbCachedDump {
            expected_total: Some(1),
            is_truncated: false,
            cached_at_epoch_secs: None,
            dams: recs,
        };
        let (ing2, zero2, _ind2, _unm2) =
            persist_snisb_dump_db(&db, &full_dump, None, "sha-full", 2026).expect("full");
        assert_eq!(ing2, 1);
        assert_eq!(zero2, 1);
        let olinda_st2: String = db
            .query_opt(
                "SELECT status FROM territory_data_provenance WHERE territory_id = 'br-pe-olinda' AND source_code = 'ana_snisb_barragens'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_string(0)
            .unwrap();
        assert_eq!(olinda_st2, "measured_zero");
        let car_sem_pae: i64 = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id = 'br-pe-caruaru' AND metric_key = 'snisb_barragens_sem_pae_dpa_alto_count'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(car_sem_pae, 10_000);
    }

    #[tokio::test]
    async fn snisb_requests_geometry_emits_effective_veto_flags_and_enforces_cache_ttl() {
        let query_url = snisb_page_query_url(0);
        assert!(query_url.contains("returnGeometry=true"));
        assert!(query_url.contains("outSR=4326"));
        assert!(query_url.contains("CODIGO_SNISB"));

        let arcgis_json = r#"{
            "exceededTransferLimit": false,
            "features": [{
                "attributes": {
                    "OBJECTID": 42,
                    "CODIGO_SNISB": "SNISB-42",
                    "NOME_BARRAGEM": "Barragem Jucazinho",
                    "ING_SG_UFMUNICIPIO": "PE",
                    "ING_NM_MUNICIPIO": "Caruaru",
                    "REGULADA_PELO_PNSB": "Sim",
                    "CATEGORIA_RISCO": "Alto",
                    "DANO_POTENCIAL": "Alto",
                    "POSSUI_PLANO_SEGURANCA": "Não",
                    "POSSUI_PAE": "Não",
                    "BARRAGEM_AUTUADA": "Sim",
                    "ORG_IC_EXCLUIDO": 0
                },
                "geometry": { "x": -35.75, "y": -8.28 }
            }]
        }"#
        .as_bytes();
        let (dams, exceeded) = parse_snisb_arcgis_page(arcgis_json).expect("parse arcgis");
        assert!(!exceeded);
        assert_eq!(dams.len(), 1);
        assert_eq!(dams[0].latitude, Some(-8.28));
        assert_eq!(dams[0].longitude, Some(-35.75));
        assert!(dams[0].has_effective_veto());

        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        let now = utc_now_iso();
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', NULL, ?1),
                        ('br-pe', 'br', 'state', 'Pernambuco', '26', ?1),
                        ('br-pe-caruaru', 'br-pe', 'municipality', 'Caruaru', '2604106', ?1)",
                &[SqlParam::from(&now)],
            )?;
            Ok(())
        })
        .unwrap();

        let dump = SnisbCachedDump {
            expected_total: Some(1),
            is_truncated: false,
            cached_at_epoch_secs: Some(1), // Timestamp expirado (< now - ttl)
            dams,
        };
        persist_snisb_dump_db(&db, &dump, Some("PE"), "sha-veto", 2026).expect("persist");
        let veto_flag: i64 = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-caruaru' AND metric_key = 'snisb_barragens_veto_efetivo_flag'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(veto_flag, 10_000);

        let tmp = std::env::temp_dir().join(format!("capiba_snisb_ttl_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let snisb_dir = source_cache_dir(&tmp, "ana_snisb");
        std::fs::create_dir_all(&snisb_dir).unwrap();
        std::fs::write(
            snisb_dir.join("snisb_barragens.json"),
            serde_json::to_vec(&dump).unwrap(),
        )
        .unwrap();
        let expired_rep =
            sync_ana_snisb_with_raw_dir_ttl_db(&db, &tmp, Some("PE"), false, 60)
                .await
                .expect("offline expired ttl");
        assert_eq!(expired_rep.status, "source_unavailable");
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
