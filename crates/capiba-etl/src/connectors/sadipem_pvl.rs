#![forbid(unsafe_code)]

//! Conector Oficial STN / Tesouro Transparente — SADIPEM / PVL
//! (Sistema de Análise da Dívida Pública, Operações de Crédito e Garantias da União, Estados e Municípios).
//!
//! Referência: `handoff-etl-parte7.md §2.7B.1 [P1]`, Eixo A (Zero-PII).
//!
//! Regras invariantes de isolamento estocológico:
//! - Captura o pipeline de pleitos de crédito municipais (`Deferido`, `Indeferido/Arquivado`,
//!   `Em Análise` e garantias da União) antes do vencimento financeiro.
//! - **PROIBIDO** somar ou fundir com `SICONFI RGF DCL` ou `reserve_i64`; gravado exclusivamente
//!   em métricas diagnósticas laterais `sadipem_pvl_*` fora dos índices compostos.

use std::collections::{BTreeMap, HashMap};
use std::io::BufRead;
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use chrono::{Datelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::csv::digits_only;
use crate::common::hash::sha256_file;
use crate::common::http::{build_http_client, get_bytes_with_retry, source_cache_dir};
use crate::common::{checked_cents_to_x10000, checked_scale_metric_x10000, parse_decimal_to_cents};

pub const SADIPEM_PVL_URL: &str = "https://apidatalake.tesouro.gov.br/ords/sadipem/tt/pvl";
pub const SADIPEM_PVL_SOURCE_CODE: &str = "stn_sadipem_pvl";
pub const SADIPEM_PVL_SOURCE_NAME: &str =
    "STN / Tesouro Transparente — SADIPEM / PVL (Pleitos de Crédito)";

const SADIPEM_PAGE_LIMIT: usize = 5000;
const SADIPEM_MAX_PAGES: usize = 30;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PvlDecisionClass {
    Deferido,
    IndeferidoArquivado,
    EmAnalise,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SadipemMunYearAgg {
    pub deferidos_qtd: usize,
    pub deferidos_valor_cents: i128,
    pub indeferidos_arquivados_qtd: usize,
    pub indeferidos_arquivados_valor_cents: i128,
    pub em_analise_qtd: usize,
    pub com_garantia_uniao_qtd: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SadipemPvlSyncReport {
    pub status: String,
    pub source_url: String,
    pub cache_path: Option<String>,
    pub payload_sha256: Option<String>,
    pub pages_read: usize,
    pub total_items_read: usize,
    pub municipal_items_matched: usize,
    pub is_truncated: bool,
    pub municipalities_ingested: usize,
    pub municipalities_measured_zero: usize,
    pub municipalities_unavailable: usize,
    pub indicators_upserted: usize,
}

pub(crate) fn classify_pvl_status(status_raw: &str) -> PvlDecisionClass {
    let norm = normalize_pt_ascii(status_raw);
    if norm.contains("indeferido") || norm.contains("arquivado") || norm.contains("cancelado") {
        return PvlDecisionClass::IndeferidoArquivado;
    }
    if norm.contains("deferido")
        || norm.contains("regularizado")
        || norm.contains("manifestacao tecnica favoravel")
        || norm.contains("encaminhado a pgfn")
    {
        return PvlDecisionClass::Deferido;
    }
    PvlDecisionClass::EmAnalise
}

fn extract_pvl_year(item: &Value) -> Option<i64> {
    let valid_yr = |y: i64| (1995..=2100).contains(&y).then_some(y);
    for field in ["data_status", "data_protocolo"] {
        if let Some(s) = item.get(field).and_then(Value::as_str).map(str::trim) {
            // Formato dd/mm/yyyy
            if s.len() >= 10 && s.as_bytes().get(2) == Some(&b'/') && s.as_bytes().get(5) == Some(&b'/')
                && let Ok(y) = s[6..10].parse::<i64>()
                && let Some(vy) = valid_yr(y)
            {
                return Some(vy);
            }
            // Formato ISO yyyy-mm-dd...
            if s.len() >= 4
                && s.as_bytes().get(4) == Some(&b'-')
                && let Ok(y) = s[..4].parse::<i64>()
                && let Some(vy) = valid_yr(y)
            {
                return Some(vy);
            }
        }
    }
    if let Some(num_pvl) = item.get("num_pvl").and_then(Value::as_str)
        && let Some((_, tail)) = num_pvl.split_once('/')
        && let Some(y_str) = tail.get(..4)
        && let Ok(y) = y_str.parse::<i64>()
    {
        return valid_yr(y);
    }
    None
}

fn extract_json_ibge7(v: Option<&Value>) -> Option<String> {
    let raw = match v? {
        Value::Number(n) => n.to_string(),
        Value::String(s) => digits_only(s),
        _ => return None,
    };
    (raw.len() == 7 && raw.bytes().any(|b| b != b'0')).then_some(raw)
}

fn extract_json_brl_cents(v: Option<&Value>) -> Option<i128> {
    match v? {
        Value::Number(n) => parse_decimal_to_cents(&n.to_string()),
        Value::String(s) => parse_decimal_to_cents(s),
        _ => None,
    }
    .filter(|&c| c > 0)
}

/// Faz parsing de uma página JSON da API ORDS `/sadipem/tt/pvl`, retornando
/// `(items_na_pagina, items_municipais_casados, has_more)`.
pub(crate) fn parse_sadipem_pvl_page(
    raw_bytes: &[u8],
    agg: &mut BTreeMap<(String, i64), SadipemMunYearAgg>,
) -> Result<(usize, usize, bool), String> {
    let root: Value = serde_json::from_slice(raw_bytes)
        .map_err(|e| format!("JSON inválido SADIPEM/PVL: {e}"))?;
    let has_more = root
        .get("hasMore")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let Some(items) = root.get("items").and_then(Value::as_array) else {
        return Ok((0, 0, false));
    };

    let mut matched = 0_usize;
    for it in items {
        let tipo_int = it
            .get("tipo_interessado")
            .and_then(Value::as_str)
            .map(normalize_pt_ascii)
            .unwrap_or_default();
        if !tipo_int.contains("municipio") {
            continue;
        }
        let Some(ibge7) = extract_json_ibge7(it.get("cod_ibge")) else {
            continue;
        };
        let Some(year) = extract_pvl_year(it) else {
            continue;
        };
        let status_raw = it.get("status").and_then(Value::as_str).unwrap_or("");
        let tipo_op = it
            .get("tipo_operacao")
            .and_then(Value::as_str)
            .map(normalize_pt_ascii)
            .unwrap_or_default();
        let cents = extract_json_brl_cents(it.get("valor")).unwrap_or(0);

        let entry = agg.entry((ibge7, year)).or_default();
        matched += 1;
        match classify_pvl_status(status_raw) {
            PvlDecisionClass::Deferido => {
                entry.deferidos_qtd += 1;
                entry.deferidos_valor_cents = entry.deferidos_valor_cents.saturating_add(cents);
            }
            PvlDecisionClass::IndeferidoArquivado => {
                entry.indeferidos_arquivados_qtd += 1;
                entry.indeferidos_arquivados_valor_cents = entry
                    .indeferidos_arquivados_valor_cents
                    .saturating_add(cents);
            }
            PvlDecisionClass::EmAnalise => {
                entry.em_analise_qtd += 1;
            }
        }
        if tipo_op.contains("garantia da uniao") {
            entry.com_garantia_uniao_qtd += 1;
        }
    }

    Ok((items.len(), matched, has_more))
}

pub(crate) fn persist_sadipem_pvl_db(
    db: &CivicSqlDb,
    agg: &BTreeMap<(String, i64), SadipemMunYearAgg>,
    uf_filter: Option<&str>,
    is_truncated: bool,
    payload_sha256: &str,
    source_url: &str,
) -> StoreResult<(usize, usize, usize, usize)> {
    let norm_uf = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| format!("br-{}", u.to_ascii_lowercase()));

    let mun_by_ibge: HashMap<String, String> = if let Some(ref pid) = norm_uf {
        db.query_rows(
            "SELECT id, ibge_code FROM territories WHERE level = 'municipality' AND parent_id = ?1 AND ibge_code IS NOT NULL",
            &[SqlParam::from(pid)],
        )?
    } else {
        db.query_rows(
            "SELECT id, ibge_code FROM territories WHERE level = 'municipality' AND ibge_code IS NOT NULL",
            &[],
        )?
    }
    .into_iter()
    .filter_map(|r| {
        let tid = r.get_string(0).ok()?;
        let ibge = digits_only(&r.get_string(1).ok()?);
        (ibge.len() == 7).then_some((ibge, tid))
    })
    .collect();

    let mut by_tid: BTreeMap<String, Vec<(i64, &SadipemMunYearAgg)>> = BTreeMap::new();
    for ((ibge7, yr), st) in agg {
        if let Some(tid) = mun_by_ibge.get(ibge7) {
            by_tid.entry(tid.clone()).or_default().push((*yr, st));
        }
    }

    let mut all_tids: Vec<String> = mun_by_ibge.values().cloned().collect();
    all_tids.sort();
    let current_year = i64::from(Utc::now().year());
    let now = utc_now_iso();

    let mut muns_ingested = 0_usize;
    let mut muns_zero = 0_usize;
    let mut muns_unavail = 0_usize;
    let mut indicators_upserted = 0_usize;

    db.in_transaction(|tx| {
        for tid in &all_tids {
            if let Some(series) = by_tid.get(tid) {
                let mut total_recs = 0_i64;
                let mut max_yr = 0_i64;
                let mut has_prov = false;
                for (yr, st) in series {
                    let yr_cnt = (st.deferidos_qtd
                        + st.indeferidos_arquivados_qtd
                        + st.em_analise_qtd) as i64;
                    total_recs = total_recs.saturating_add(yr_cnt);
                    max_yr = max_yr.max(*yr);
                    let is_prov = *yr >= current_year;
                    has_prov |= is_prov;
                    let yr_str = yr.to_string();

                    for (key, scaled_opt, unit) in [
                        (
                            "sadipem_pvl_deferidos_qtd",
                            checked_scale_metric_x10000(st.deferidos_qtd as f64),
                            "pleitos",
                        ),
                        (
                            "sadipem_pvl_deferidos_valor_brl",
                            checked_cents_to_x10000(st.deferidos_valor_cents),
                            "BRL",
                        ),
                        (
                            "sadipem_pvl_indeferidos_arquivados_qtd",
                            checked_scale_metric_x10000(st.indeferidos_arquivados_qtd as f64),
                            "pleitos",
                        ),
                        (
                            "sadipem_pvl_indeferidos_arquivados_valor_brl",
                            checked_cents_to_x10000(st.indeferidos_arquivados_valor_cents),
                            "BRL",
                        ),
                        (
                            "sadipem_pvl_em_analise_qtd",
                            checked_scale_metric_x10000(st.em_analise_qtd as f64),
                            "pleitos",
                        ),
                        (
                            "sadipem_pvl_com_garantia_uniao_qtd",
                            checked_scale_metric_x10000(st.com_garantia_uniao_qtd as f64),
                            "pleitos",
                        ),
                    ] {
                        if let Some(scaled) = scaled_opt {
                            tx.execute(
                                INDICATOR_UPSERT_SQL,
                                &[
                                    SqlParam::from(tid),
                                    SqlParam::from(key),
                                    SqlParam::Int(scaled),
                                    SqlParam::from(unit),
                                    SqlParam::Int(*yr),
                                    SqlParam::from(SADIPEM_PVL_SOURCE_NAME),
                                    SqlParam::from(source_url),
                                    SqlParam::Int(i64::from(is_prov)),
                                    SqlParam::from(&yr_str),
                                    SqlParam::from(&now),
                                ],
                            )?;
                            indicators_upserted += 1;
                        }
                    }
                }
                let period = max_yr.to_string();
                let meta = ProvenanceMeta {
                    source_total_records: Some(total_recs),
                    is_truncated,
                    reference_period: Some(&period),
                    is_provisional: has_prov,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "A",
                    SADIPEM_PVL_SOURCE_CODE,
                    SADIPEM_PVL_SOURCE_NAME,
                    "ingested",
                    Some(max_yr),
                    total_recs,
                    Some(source_url),
                    Some(payload_sha256),
                    &format!(
                        "SADIPEM/PVL: {total_recs} pleitos de operação de crédito ingeridos até {max_yr}."
                    ),
                    &now,
                    &meta,
                )?;
                muns_ingested += 1;
            } else if is_truncated {
                let meta = ProvenanceMeta {
                    source_total_records: None,
                    is_truncated: true,
                    reference_period: None,
                    is_provisional: false,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "A",
                    SADIPEM_PVL_SOURCE_CODE,
                    SADIPEM_PVL_SOURCE_NAME,
                    "source_unavailable",
                    None,
                    0,
                    Some(source_url),
                    Some(payload_sha256),
                    "SADIPEM/PVL paginado com truncamento; recusado measured_zero para município ausente.",
                    &now,
                    &meta,
                )?;
                muns_unavail += 1;
            } else {
                let period = current_year.to_string();
                let meta = ProvenanceMeta {
                    source_total_records: Some(0),
                    is_truncated: false,
                    reference_period: Some(&period),
                    is_provisional: false,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "A",
                    SADIPEM_PVL_SOURCE_CODE,
                    SADIPEM_PVL_SOURCE_NAME,
                    "measured_zero",
                    Some(current_year),
                    0,
                    Some(source_url),
                    Some(payload_sha256),
                    "SADIPEM/PVL nacional completo sem pleitos municipais registrados neste município (zero medido).",
                    &now,
                    &meta,
                )?;
                muns_zero += 1;
            }
        }
        Ok(())
    })?;

    Ok((muns_ingested, muns_zero, muns_unavail, indicators_upserted))
}

pub async fn sync_sadipem_pvl_db(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<SadipemPvlSyncReport> {
    sync_sadipem_pvl_with_raw_dir_db(db, Path::new("data/raw"), uf_filter, online).await
}

pub(crate) async fn sync_sadipem_pvl_with_raw_dir_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<SadipemPvlSyncReport> {
    db.init_schema()?;
    let cache_dir = source_cache_dir(raw_dir, "sadipem_pvl");
    std::fs::create_dir_all(&cache_dir)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao criar cache SADIPEM/PVL: {e}")))?;
    let cache_path = cache_dir.join("pvl_pages.jsonl");

    let mut agg: BTreeMap<(String, i64), SadipemMunYearAgg> = BTreeMap::new();
    let mut pages_read = 0_usize;
    let mut total_items_read = 0_usize;
    let mut municipal_items_matched = 0_usize;
    let mut is_truncated = false;
    let mut payload_sha = None;

    if cache_path.is_file()
        && cache_path.metadata().is_ok_and(|m| m.len() > 0)
    {
        let file = std::fs::File::open(&cache_path)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao abrir cache SADIPEM: {e}")))?;
        let mut reader = std::io::BufReader::new(file);
        let mut line = String::new();
        while reader
            .read_line(&mut line)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao ler cache SADIPEM: {e}")))?
            > 0
        {
            if !line.trim().is_empty() {
                let (cnt, matched, _) = parse_sadipem_pvl_page(line.as_bytes(), &mut agg)
                    .map_err(StoreError::BadRequest)?;
                pages_read += 1;
                total_items_read += cnt;
                municipal_items_matched += matched;
            }
            line.clear();
        }
        payload_sha = sha256_file(&cache_path).ok();
    } else if online {
        let client = build_http_client(45)
            .map_err(|e| StoreError::BadRequest(format!("Erro cliente HTTP SADIPEM: {e}")))?;
        let tmp_path = cache_dir.join("pvl_pages.jsonl.tmp");
        let mut out_lines = Vec::new();
        let mut finished_cleanly = false;

        for page in 0..SADIPEM_MAX_PAGES {
            let offset = page * SADIPEM_PAGE_LIMIT;
            let url = format!("{SADIPEM_PVL_URL}?limit={SADIPEM_PAGE_LIMIT}&offset={offset}");
            let Ok((status, bytes)) = get_bytes_with_retry(&client, &url, &[], 2).await else {
                is_truncated = true;
                break;
            };
            if !(200..300).contains(&status) {
                is_truncated = true;
                break;
            }
            let Ok((cnt, matched, has_more)) = parse_sadipem_pvl_page(&bytes, &mut agg) else {
                is_truncated = true;
                break;
            };
            pages_read += 1;
            total_items_read += cnt;
            municipal_items_matched += matched;
            let mut single_line = String::from_utf8_lossy(&bytes).replace(['\r', '\n'], " ");
            single_line.push('\n');
            out_lines.push(single_line);
            if !has_more || cnt == 0 {
                finished_cleanly = true;
                break;
            }
            if page + 1 >= SADIPEM_MAX_PAGES {
                is_truncated = true;
                break;
            }
        }

        if !out_lines.is_empty() {
            let mut joined = String::new();
            for l in &out_lines {
                joined.push_str(l);
            }
            std::fs::write(&tmp_path, joined.as_bytes())
                .map_err(|e| StoreError::BadRequest(format!("Erro ao gravar cache SADIPEM: {e}")))?;
            payload_sha = sha256_file(&tmp_path).ok();
            if finished_cleanly && !is_truncated {
                std::fs::rename(&tmp_path, &cache_path).map_err(|e| {
                    StoreError::BadRequest(format!("Erro ao consolidar cache SADIPEM: {e}"))
                })?;
            }
        }
    }

    if pages_read == 0 {
        return Ok(SadipemPvlSyncReport {
            status: String::from("source_unavailable"),
            source_url: String::from(SADIPEM_PVL_URL),
            cache_path: cache_path.is_file().then(|| cache_path.display().to_string()),
            payload_sha256: None,
            pages_read: 0,
            total_items_read: 0,
            municipal_items_matched: 0,
            is_truncated: false,
            municipalities_ingested: 0,
            municipalities_measured_zero: 0,
            municipalities_unavailable: 0,
            indicators_upserted: 0,
        });
    }

    let sha = payload_sha.unwrap_or_default();
    let (muns_ing, muns_zero, muns_unavail, inds) = persist_sadipem_pvl_db(
        db,
        &agg,
        uf_filter,
        is_truncated,
        &sha,
        SADIPEM_PVL_URL,
    )?;

    Ok(SadipemPvlSyncReport {
        status: if is_truncated {
            String::from("partial_truncated")
        } else {
            String::from("ingested")
        },
        source_url: String::from(SADIPEM_PVL_URL),
        cache_path: cache_path.is_file().then(|| cache_path.display().to_string()),
        payload_sha256: (!sha.is_empty()).then_some(sha),
        pages_read,
        total_items_read,
        municipal_items_matched,
        is_truncated,
        municipalities_ingested: muns_ing,
        municipalities_measured_zero: muns_zero,
        municipalities_unavailable: muns_unavail,
        indicators_upserted: inds,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use capiba_store::db::{init_schema, open_connection};

    #[test]
    fn parses_sadipem_pvl_classifies_statuses_i128_and_guards_truncation() {
        let page = r#"{
            "hasMore": false,
            "items": [
                {
                    "id_pleito": 1,
                    "tipo_interessado": "Município",
                    "cod_ibge": 2611606,
                    "status": "Deferido (PVL-IF)",
                    "tipo_operacao": "Operação contratual interna (com garantia da União)",
                    "valor": 3500000.50,
                    "data_status": "27/05/2024"
                },
                {
                    "id_pleito": 2,
                    "tipo_interessado": "Município",
                    "cod_ibge": "2611606",
                    "status": "Indeferido",
                    "tipo_operacao": "Operação contratual interna",
                    "valor": 1200000,
                    "data_protocolo": "2024-03-10T12:00:00Z"
                },
                {
                    "id_pleito": 3,
                    "tipo_interessado": "Município",
                    "cod_ibge": 2611606,
                    "status": "Em retificação pelo interessado",
                    "tipo_operacao": "Operação contratual interna",
                    "valor": 500000,
                    "num_pvl": "PVL02.001007/2024-12"
                },
                {
                    "id_pleito": 4,
                    "tipo_interessado": "Estado",
                    "cod_ibge": 2611606,
                    "status": "Deferido",
                    "tipo_operacao": "Operação contratual interna",
                    "valor": 99999999,
                    "data_status": "15/06/2024"
                }
            ]
        }"#
        .as_bytes();

        let mut agg = BTreeMap::new();
        let (cnt, matched, has_more) = parse_sadipem_pvl_page(page, &mut agg).expect("parse");
        assert_eq!(cnt, 4);
        assert_eq!(matched, 3); // Estado excluído
        assert!(!has_more);

        let st = agg.get(&(String::from("2611606"), 2024)).expect("recife 2024");
        assert_eq!(st.deferidos_qtd, 1);
        assert_eq!(st.deferidos_valor_cents, 350_000_050);
        assert_eq!(st.indeferidos_arquivados_qtd, 1);
        assert_eq!(st.indeferidos_arquivados_valor_cents, 120_000_000);
        assert_eq!(st.em_analise_qtd, 1);
        assert_eq!(st.com_garantia_uniao_qtd, 1);

        let conn = open_connection(Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("schema");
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

        // Quando truncado, Olinda não pode virar measured_zero
        let (ing, z, unav, _) =
            persist_sadipem_pvl_db(&db, &agg, Some("PE"), true, "sha-trunc", SADIPEM_PVL_URL)
                .expect("persist trunc");
        assert_eq!((ing, z, unav), (1, 0, 1));

        // Quando completo, Olinda vira measured_zero
        let (ing2, z2, unav2, inds) =
            persist_sadipem_pvl_db(&db, &agg, Some("PE"), false, "sha-ok", SADIPEM_PVL_URL)
                .expect("persist full");
        assert_eq!((ing2, z2, unav2), (1, 1, 0));
        assert_eq!(inds, 6);
    }
}
