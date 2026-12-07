//! TCE-CE SIM municipal procurements connector (Axis A capture-recapture, Zero-PII).

use std::collections::HashMap;

use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use chrono::{Datelike, Utc};
use serde_json::Value;

use crate::common::checked_scale_metric_x10000;
use crate::common::csv::{decode_latin1_or_utf8, digits_only};
use crate::common::hash::sha256_hex;
use crate::common::http::{build_http_client, get_bytes_with_retry};

use super::{INDICATOR_UPSERT_SQL, TceCapturaBatchReport, parse_flex_brl};

pub const TCE_CE_MUNICIPIOS_URL: &str =
    "https://api.tce.ce.gov.br/index.php/sim/1_0/municipios.json";
pub const TCE_CE_LICITACOES_URL: &str =
    "https://api.tce.ce.gov.br/index.php/sim/1_0/licitacoes.json";

const TCE_CE_PAGE_SIZE: usize = 100;
const TCE_CE_MAX_PAGES: usize = 30;

/// Parses TCE-CE SIM `municipios.json` returning `geoibgeId (IBGE 7) -> codigo_municipio`.
pub(crate) fn parse_tce_ce_municipios(raw_bytes: &[u8]) -> HashMap<String, String> {
    let text = decode_latin1_or_utf8(raw_bytes);
    let Ok(val) = serde_json::from_str::<Value>(&text) else {
        return HashMap::new();
    };
    let Some(arr) = val
        .pointer("/rsp/_content")
        .or_else(|| val.pointer("/resposta/conteudo"))
        .and_then(Value::as_array)
    else {
        return HashMap::new();
    };
    let mut out = HashMap::with_capacity(arr.len());
    for it in arr {
        let ibge = digits_only(
            it.get("geoibgeId")
                .or_else(|| it.get("codigo_ibge"))
                .and_then(|v| match v {
                    Value::String(s) => Some(s.as_str()),
                    _ => None,
                })
                .unwrap_or(""),
        );
        let cod = it
            .get("codigo_municipio")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        if ibge.len() == 7 && !cod.is_empty() {
            out.insert(ibge, cod);
        }
    }
    out
}

/// Parses TCE-CE SIM `licitacoes.json` (Zero-PII: discards CPFs and manager names).
pub(crate) fn parse_tce_ce_licitacoes(raw_bytes: &[u8]) -> Option<(usize, f64, usize)> {
    let text = decode_latin1_or_utf8(raw_bytes);
    let val = serde_json::from_str::<Value>(&text).ok()?;
    let arr = val
        .pointer("/rsp/_content")
        .or_else(|| val.pointer("/resposta/conteudo"))
        .or_else(|| val.as_array().map(|_| &val))
        .and_then(Value::as_array)?;
    let mut cnt = 0_usize;
    let mut total_brl = 0.0_f64;
    for it in arr {
        cnt += 1;
        let est = parse_flex_brl(it.get("valor_orcado_estimado"))
            .or_else(|| parse_flex_brl(it.get("valor_limite_superior")))
            .unwrap_or(0.0)
            .max(0.0);
        total_brl += est;
    }
    Some((cnt, total_brl, arr.len()))
}

pub(crate) fn should_mark_tce_ce_page_truncated(page: usize) -> bool {
    page > 0
}

pub async fn sync_tce_ce_db(
    db: &CivicSqlDb,
    online: bool,
    limit: Option<usize>,
    year: i64,
) -> StoreResult<TceCapturaBatchReport> {
    db.init_schema()?;
    let mut targets: Vec<(String, String)> = db
        .query_rows(
            "SELECT id, ibge_code
             FROM territories
             WHERE level = 'municipality' AND parent_id = 'br-ce' AND ibge_code IS NOT NULL
             ORDER BY CASE WHEN id IN (SELECT DISTINCT territory_id FROM authority_territories) THEN 0 ELSE 1 END, id ASC",
            &[],
        )?
        .into_iter()
        .filter_map(|r| Some((r.get_string(0).ok()?, r.get_string(1).ok()?)))
        .collect();
    if let Some(n) = limit.filter(|&v| v > 0) {
        targets.truncate(n);
    }

    if !online || targets.is_empty() {
        return Ok(TceCapturaBatchReport {
            tribunal: String::from("TCE-CE"),
            year,
            status: String::from("source_unavailable"),
            municipalities_checked: targets.len(),
            municipalities_ingested: 0,
            indicators_upserted: 0,
            total_records_read: 0,
            detail: String::from("Modo offline ou sem municípios CE cadastrados."),
        });
    }

    let Ok(client) = build_http_client(30) else {
        return Ok(TceCapturaBatchReport {
            tribunal: String::from("TCE-CE"),
            year,
            status: String::from("source_unavailable"),
            municipalities_checked: targets.len(),
            municipalities_ingested: 0,
            indicators_upserted: 0,
            total_records_read: 0,
            detail: String::from("Falha ao inicializar cliente HTTP TCE-CE."),
        });
    };

    let Ok((st, m_bytes)) = get_bytes_with_retry(&client, TCE_CE_MUNICIPIOS_URL, &[], 2).await else {
        return Ok(TceCapturaBatchReport {
            tribunal: String::from("TCE-CE"),
            year,
            status: String::from("source_unavailable"),
            municipalities_checked: targets.len(),
            municipalities_ingested: 0,
            indicators_upserted: 0,
            total_records_read: 0,
            detail: String::from("Catálogo TCE-CE SIM municipios.json indisponível."),
        });
    };
    if !(200..300).contains(&st) {
        return Ok(TceCapturaBatchReport {
            tribunal: String::from("TCE-CE"),
            year,
            status: String::from("source_unavailable"),
            municipalities_checked: targets.len(),
            municipalities_ingested: 0,
            indicators_upserted: 0,
            total_records_read: 0,
            detail: format!("TCE-CE municipios.json respondeu HTTP {st}."),
        });
    }

    let cod_by_ibge = parse_tce_ce_municipios(&m_bytes);
    let now = utc_now_iso();
    let yr_str = year.to_string();
    let src_name = "TCE-CE SIM — Licitações Municipais (Captura-Recaptura)";

    let mut muns_ingested = 0_usize;
    let mut indicators_upserted = 0_usize;
    let mut total_records_read = 0_usize;

    for (tid, ibge) in &targets {
        let Some(cod_mun) = cod_by_ibge.get(ibge) else {
            continue;
        };
        let mut total_cnt = 0_usize;
        let mut total_brl = 0.0_f64;
        let mut any_http_ok = false;
        let mut truncated = false;
        let mut hash_input = Vec::new();
        let first_url = format!(
            "{TCE_CE_LICITACOES_URL}?codigo_municipio={cod_mun}&data_realizacao_autuacao_licitacao={year}-01-01_{year}-12-31&quantidade={TCE_CE_PAGE_SIZE}&deslocamento=0"
        );

        for page in 0..TCE_CE_MAX_PAGES {
            let offset = page * TCE_CE_PAGE_SIZE;
            let url = format!(
                "{TCE_CE_LICITACOES_URL}?codigo_municipio={cod_mun}&data_realizacao_autuacao_licitacao={year}-01-01_{year}-12-31&quantidade={TCE_CE_PAGE_SIZE}&deslocamento={offset}"
            );
            let Ok((code, bytes)) = get_bytes_with_retry(&client, &url, &[], 2).await else {
                if should_mark_tce_ce_page_truncated(page) {
                    truncated = true;
                }
                break;
            };
            if !(200..300).contains(&code) {
                if should_mark_tce_ce_page_truncated(page) {
                    truncated = true;
                }
                break;
            }
            let Some((cnt, brl, raw_len)) = parse_tce_ce_licitacoes(&bytes) else {
                if should_mark_tce_ce_page_truncated(page) {
                    truncated = true;
                }
                break;
            };
            any_http_ok = true;
            total_cnt += cnt;
            total_brl += brl;
            hash_input.extend_from_slice(&bytes[..bytes.len().min(256)]);
            if raw_len < TCE_CE_PAGE_SIZE {
                break;
            }
            if page + 1 == TCE_CE_MAX_PAGES {
                truncated = true;
            }
        }

        if !any_http_ok {
            continue;
        }
        total_records_read += total_cnt;
        let hash = sha256_hex(&hash_input);
        let ce_is_prov = (year >= i64::from(Utc::now().year())) || truncated;
        db.in_transaction(|tx| {
            for (k, val, unit) in [
                ("tce_ce_licitacoes_qtd", total_cnt as f64, "licitacoes"),
                ("tce_ce_licitacoes_valor_brl", total_brl, "BRL"),
            ] {
                if let Some(scaled) = checked_scale_metric_x10000(val) {
                    tx.execute(
                        INDICATOR_UPSERT_SQL,
                        &[
                            SqlParam::from(tid),
                            SqlParam::from(k),
                            SqlParam::Int(scaled),
                            SqlParam::from(unit),
                            SqlParam::Int(year),
                            SqlParam::from(src_name),
                            SqlParam::from(&first_url),
                            SqlParam::Int(i64::from(ce_is_prov)),
                            SqlParam::from(&yr_str),
                            SqlParam::from(&now),
                        ],
                    )?;
                    indicators_upserted += 1;
                }
            }
            let meta = ProvenanceMeta {
                source_total_records: Some(total_cnt as i64),
                is_truncated: truncated,
                reference_period: Some(&yr_str),
                is_provisional: ce_is_prov,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                tid,
                "A",
                "tce_ce_licitacoes",
                src_name,
                if total_cnt > 0 { "ingested" } else { "measured_zero" },
                Some(year),
                total_cnt as i64,
                Some(&first_url),
                Some(&hash),
                &format!(
                    "TCE-CE SIM ({year}): {total_cnt} licitações municipais (R$ {total_brl:.2})."
                ),
                &now,
                &meta,
            )?;
            Ok(())
        })?;
        muns_ingested += 1;
    }

    Ok(TceCapturaBatchReport {
        tribunal: String::from("TCE-CE"),
        year,
        status: if muns_ingested > 0 {
            String::from("ingested")
        } else {
            String::from("source_unavailable")
        },
        municipalities_checked: targets.len(),
        municipalities_ingested: muns_ingested,
        indicators_upserted,
        total_records_read,
        detail: format!(
            "TCE-CE SIM ({year}): {muns_ingested} municípios sincronizados ({total_records_read} licitações)."
        ),
    })
}
