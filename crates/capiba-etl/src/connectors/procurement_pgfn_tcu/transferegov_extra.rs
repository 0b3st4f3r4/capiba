//! TransfereGov Fund-to-Fund and TED (Termo de Execução Descentralizada) connector.

use std::collections::BTreeMap;

use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use chrono::{Datelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::checked_scale_metric_x10000;
use crate::common::hash::sha256_hex;
use crate::common::http::{build_http_client, get_bytes_with_retry};

use super::{INDICATOR_UPSERT_SQL, parse_json_f64};

pub const TRANSFEREGOV_FUNDOAFUNDO_PROGRAMA_URL: &str =
    "https://api.transferegov.gestao.gov.br/fundoafundo/programa";
pub const TRANSFEREGOV_TED_BENEFICIARIO_URL: &str =
    "https://api.transferegov.gestao.gov.br/ted/programa_beneficiario";

const TRANSFEREGOV_PAGE_SIZE: usize = 500;
const TRANSFEREGOV_MAX_PAGES: usize = 40;

#[derive(Debug, Clone, Default)]
pub struct TransfereGovExtraAgg {
    pub fundoafundo_by_year: BTreeMap<i64, usize>,
    pub fundoafundo_total: usize,
    pub ted_beneficiarios_count: usize,
    pub ted_valor_total_brl: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransfereGovExtraSyncReport {
    pub status: String,
    pub fundoafundo_programas_read: usize,
    pub ted_beneficiarios_read: usize,
    pub ted_valor_total_brl: f64,
    pub indicators_upserted: usize,
    #[serde(default)]
    pub is_truncated: bool,
    pub payload_sha256: Option<String>,
    pub detail: String,
}

pub(crate) fn parse_fundoafundo_programas(
    raw_bytes: &[u8],
    agg: &mut TransfereGovExtraAgg,
) -> Result<usize, String> {
    let val: Value = serde_json::from_slice(raw_bytes)
        .map_err(|e| format!("JSON inválido TransfereGov Fundo-a-Fundo: {e}"))?;
    let Some(arr) = val.as_array() else {
        return Ok(0);
    };
    for it in arr {
        let year = it
            .get("ano_programa")
            .and_then(Value::as_i64)
            .unwrap_or(2024);
        *agg.fundoafundo_by_year.entry(year).or_insert(0) += 1;
        agg.fundoafundo_total += 1;
    }
    Ok(arr.len())
}

pub(crate) fn parse_ted_beneficiarios(
    raw_bytes: &[u8],
    agg: &mut TransfereGovExtraAgg,
) -> Result<usize, String> {
    let val: Value = serde_json::from_slice(raw_bytes)
        .map_err(|e| format!("JSON inválido TransfereGov TED: {e}"))?;
    let Some(arr) = val.as_array() else {
        return Ok(0);
    };
    for it in arr {
        let val_brl = parse_json_f64(it.get("vl_valor_beneficiario"))
            .unwrap_or(0.0)
            .max(0.0);
        agg.ted_beneficiarios_count += 1;
        agg.ted_valor_total_brl += val_brl;
    }
    Ok(arr.len())
}

async fn fetch_paginated_with<F, Fut>(
    base_url: &str,
    max_records: usize,
    agg: &mut TransfereGovExtraAgg,
    hash_acc: &mut Vec<u8>,
    current_count: impl Fn(&TransfereGovExtraAgg) -> usize,
    parse_fn: fn(&[u8], &mut TransfereGovExtraAgg) -> Result<usize, String>,
    mut fetch_page: F,
) -> (bool, bool)
where
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = Result<(u16, Vec<u8>), String>>,
{
    let mut offset = 0_usize;
    let mut any_ok = false;
    let mut truncated = false;
    let max_offset = TRANSFEREGOV_PAGE_SIZE * TRANSFEREGOV_MAX_PAGES;
    while current_count(agg) < max_records {
        let page_lim = (max_records - current_count(agg)).min(TRANSFEREGOV_PAGE_SIZE);
        let url = format!("{base_url}?limit={page_lim}&offset={offset}");
        let Ok((st, bytes)) = fetch_page(url).await else {
            if any_ok {
                truncated = true;
            }
            break;
        };
        if !(200..300).contains(&st) {
            if any_ok {
                truncated = true;
            }
            break;
        }
        let Ok(n) = parse_fn(&bytes, agg) else {
            if any_ok {
                truncated = true;
            }
            break;
        };
        any_ok = true;
        hash_acc.extend_from_slice(&bytes[..bytes.len().min(512)]);
        if n == 0 || n < page_lim {
            break;
        }
        offset += n;
        // Resposta atingiu `page_lim` (incluindo teto `--limit` / `max_records` ou máximo de páginas):
        // página cheia impede atestar completude e exige `is_truncated = true`.
        if current_count(agg) >= max_records || offset >= max_offset {
            truncated = true;
            break;
        }
    }
    (any_ok, truncated)
}

async fn fetch_paginated_endpoint(
    client: &reqwest::Client,
    base_url: &str,
    max_records: usize,
    agg: &mut TransfereGovExtraAgg,
    hash_acc: &mut Vec<u8>,
    current_count: impl Fn(&TransfereGovExtraAgg) -> usize,
    parse_fn: fn(&[u8], &mut TransfereGovExtraAgg) -> Result<usize, String>,
) -> (bool, bool) {
    fetch_paginated_with(
        base_url,
        max_records,
        agg,
        hash_acc,
        current_count,
        parse_fn,
        |url| async move {
            get_bytes_with_retry(client, &url, &[], 2)
                .await
                .map_err(|e| e.to_string())
        },
    )
    .await
}

pub async fn sync_transferegov_extra_db(
    db: &CivicSqlDb,
    online: bool,
    limit: Option<usize>,
) -> StoreResult<TransfereGovExtraSyncReport> {
    db.init_schema()?;
    if !online {
        return Ok(TransfereGovExtraSyncReport {
            status: String::from("source_unavailable"),
            fundoafundo_programas_read: 0,
            ted_beneficiarios_read: 0,
            ted_valor_total_brl: 0.0,
            indicators_upserted: 0,
            is_truncated: false,
            payload_sha256: None,
            detail: String::from("Modo offline para TransfereGov Fundo-a-Fundo & TED."),
        });
    }

    let Ok(client) = build_http_client(25) else {
        return Ok(TransfereGovExtraSyncReport {
            status: String::from("source_unavailable"),
            fundoafundo_programas_read: 0,
            ted_beneficiarios_read: 0,
            ted_valor_total_brl: 0.0,
            indicators_upserted: 0,
            is_truncated: false,
            payload_sha256: None,
            detail: String::from("Falha ao inicializar cliente HTTP TransfereGov."),
        });
    };

    let max_records = limit
        .filter(|&v| v > 0)
        .unwrap_or(TRANSFEREGOV_PAGE_SIZE * TRANSFEREGOV_MAX_PAGES);
    let mut agg = TransfereGovExtraAgg::default();
    let mut hash_acc = Vec::new();

    // 1. Fund-to-Fund Programs
    let (faf_ok, faf_trunc) = fetch_paginated_endpoint(
        &client,
        TRANSFEREGOV_FUNDOAFUNDO_PROGRAMA_URL,
        max_records,
        &mut agg,
        &mut hash_acc,
        |a| a.fundoafundo_total,
        parse_fundoafundo_programas,
    )
    .await;

    // 2. TED Program Beneficiaries
    let (ted_ok, ted_trunc) = fetch_paginated_endpoint(
        &client,
        TRANSFEREGOV_TED_BENEFICIARIO_URL,
        max_records,
        &mut agg,
        &mut hash_acc,
        |a| a.ted_beneficiarios_count,
        parse_ted_beneficiarios,
    )
    .await;

    let any_ok = faf_ok || ted_ok;
    let truncated = faf_trunc || ted_trunc;

    if !any_ok {
        return Ok(TransfereGovExtraSyncReport {
            status: String::from("source_unavailable"),
            fundoafundo_programas_read: 0,
            ted_beneficiarios_read: 0,
            ted_valor_total_brl: 0.0,
            indicators_upserted: 0,
            is_truncated: false,
            payload_sha256: None,
            detail: String::from("Endpoints TransfereGov Fundo-a-Fundo & TED indisponíveis."),
        });
    }

    let has_br = db
        .query_opt("SELECT 1 FROM territories WHERE id = 'br'", &[])?
        .is_some();
    let payload_sha = sha256_hex(&hash_acc);
    let now = utc_now_iso();
    let ref_year = i64::from(Utc::now().year());
    let ref_period = ref_year.to_string();
    let src_name = "TransfereGov / MGI — Fundo-a-Fundo & TED";
    let mut indicators_upserted = 0_usize;

    if has_br {
        db.in_transaction(|tx| {
            for (&yr, &cnt) in &agg.fundoafundo_by_year {
                let yr_s = yr.to_string();
                if let Some(scaled) = checked_scale_metric_x10000(cnt as f64) {
                    tx.execute(
                        INDICATOR_UPSERT_SQL,
                        &[
                            SqlParam::from("br"),
                            SqlParam::from("transferegov_fundoafundo_programas_qtd"),
                            SqlParam::Int(scaled),
                            SqlParam::from("programas"),
                            SqlParam::Int(yr),
                            SqlParam::from(src_name),
                            SqlParam::from(TRANSFEREGOV_FUNDOAFUNDO_PROGRAMA_URL),
                            SqlParam::Int(0),
                            SqlParam::from(&yr_s),
                            SqlParam::from(&now),
                        ],
                    )?;
                    indicators_upserted += 1;
                }
            }
            for (k, v, unit) in [
                (
                    "transferegov_ted_beneficiarios_qtd",
                    agg.ted_beneficiarios_count as f64,
                    "beneficiarios",
                ),
                ("transferegov_ted_valor_brl", agg.ted_valor_total_brl, "BRL"),
            ] {
                if let Some(scaled) = checked_scale_metric_x10000(v) {
                    tx.execute(
                        INDICATOR_UPSERT_SQL,
                        &[
                            SqlParam::from("br"),
                            SqlParam::from(k),
                            SqlParam::Int(scaled),
                            SqlParam::from(unit),
                            SqlParam::Int(ref_year),
                            SqlParam::from(src_name),
                            SqlParam::from(TRANSFEREGOV_TED_BENEFICIARIO_URL),
                            SqlParam::Int(0),
                            SqlParam::from(&ref_period),
                            SqlParam::from(&now),
                        ],
                    )?;
                    indicators_upserted += 1;
                }
            }
            let total_recs = (agg.fundoafundo_total + agg.ted_beneficiarios_count) as i64;
            let meta = ProvenanceMeta {
                source_total_records: Some(total_recs),
                is_truncated: truncated,
                reference_period: Some(&ref_period),
                is_provisional: false,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                "br",
                "A",
                "transferegov_fundoafundo_ted",
                src_name,
                if total_recs > 0 {
                    "ingested"
                } else {
                    "measured_zero"
                },
                Some(ref_year),
                total_recs,
                Some(TRANSFEREGOV_FUNDOAFUNDO_PROGRAMA_URL),
                Some(&payload_sha),
                &format!(
                    "TransfereGov Extra: {} programas Fundo-a-Fundo, {} beneficiários TED (R$ {:.2}).",
                    agg.fundoafundo_total, agg.ted_beneficiarios_count, agg.ted_valor_total_brl
                ),
                &now,
                &meta,
            )?;
            Ok(())
        })?;
    }

    Ok(TransfereGovExtraSyncReport {
        status: String::from("ingested"),
        fundoafundo_programas_read: agg.fundoafundo_total,
        ted_beneficiarios_read: agg.ted_beneficiarios_count,
        ted_valor_total_brl: agg.ted_valor_total_brl,
        indicators_upserted,
        is_truncated: truncated,
        payload_sha256: Some(payload_sha),
        detail: format!(
            "TransfereGov Fundo-a-Fundo ({} programas) & TED ({} beneficiários, R$ {:.2}, truncated={truncated}) sincronizados.",
            agg.fundoafundo_total, agg.ted_beneficiarios_count, agg.ted_valor_total_brl
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_fundoafundo_page(n: usize) -> Vec<u8> {
        let items: Vec<Value> = (0..n)
            .map(|i| serde_json::json!({"id": i, "ano_programa": 2024}))
            .collect();
        serde_json::to_vec(&items).unwrap()
    }

    #[tokio::test]
    async fn marks_truncated_when_response_hits_limit_100_or_60() {
        for lim in [100_usize, 60_usize] {
            let mut agg = TransfereGovExtraAgg::default();
            let mut hash_acc = Vec::new();
            let (ok, trunc) = fetch_paginated_with(
                TRANSFEREGOV_FUNDOAFUNDO_PROGRAMA_URL,
                lim,
                &mut agg,
                &mut hash_acc,
                |a| a.fundoafundo_total,
                parse_fundoafundo_programas,
                move |_url| async move { Ok((200_u16, synthetic_fundoafundo_page(lim))) },
            )
            .await;
            assert!(ok);
            assert!(trunc, "limit={lim} must mark is_truncated=true when page hits limit");
            assert_eq!(agg.fundoafundo_total, lim);
        }

        // Resposta menor que page_lim (42 < 60): não truncada.
        let mut agg = TransfereGovExtraAgg::default();
        let mut hash_acc = Vec::new();
        let (ok, trunc) = fetch_paginated_with(
            TRANSFEREGOV_FUNDOAFUNDO_PROGRAMA_URL,
            60,
            &mut agg,
            &mut hash_acc,
            |a| a.fundoafundo_total,
            parse_fundoafundo_programas,
            |_url| async move { Ok((200_u16, synthetic_fundoafundo_page(42))) },
        )
        .await;
        assert!(ok);
        assert!(!trunc);
        assert_eq!(agg.fundoafundo_total, 42);
    }

    #[tokio::test]
    async fn marks_truncated_on_mid_pagination_http_error() {
        let mut agg = TransfereGovExtraAgg::default();
        let mut hash_acc = Vec::new();
        let mut call_idx = 0_usize;
        let (ok, trunc) = fetch_paginated_with(
            TRANSFEREGOV_TED_BENEFICIARIO_URL,
            800,
            &mut agg,
            &mut hash_acc,
            |a| a.ted_beneficiarios_count,
            parse_ted_beneficiarios,
            move |_url| {
                let idx = call_idx;
                call_idx += 1;
                async move {
                    if idx == 0 {
                        let page: Vec<Value> = (0..TRANSFEREGOV_PAGE_SIZE)
                            .map(|_| serde_json::json!({"vl_valor_beneficiario": 100.0}))
                            .collect();
                        Ok((200_u16, serde_json::to_vec(&page).unwrap()))
                    } else {
                        Ok((503_u16, Vec::new()))
                    }
                }
            },
        )
        .await;
        assert!(ok);
        assert!(trunc);
        assert_eq!(agg.ted_beneficiarios_count, TRANSFEREGOV_PAGE_SIZE);
    }
}
