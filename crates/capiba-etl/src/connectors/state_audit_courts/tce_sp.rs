//! TCE-SP Transparency Portal municipal expenditures connector (Axis A capture-recapture).

use std::collections::HashMap;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use chrono::{Datelike, Utc};
use serde_json::Value;

use crate::common::csv::decode_latin1_or_utf8;
use crate::common::hash::sha256_hex;
use crate::common::http::{build_http_client, get_bytes_with_retry};
use crate::common::{checked_cents_to_x10000, checked_scale_metric_x10000, parse_decimal_to_cents};

use super::{INDICATOR_UPSERT_SQL, TceCapturaBatchReport};

pub const TCE_SP_MUNICIPIOS_URL: &str = "https://transparencia.tce.sp.gov.br/api/json/municipios";
pub const TCE_SP_DESPESAS_BASE: &str = "https://transparencia.tce.sp.gov.br/api/json/despesas";

/// Parses TCE-SP municipality list (`[{"municipio": slug, "municipio_extenso": nome}]`),
/// returning `normalize_pt_ascii(nome) -> slug`.
pub(crate) fn parse_tce_sp_municipios(raw_bytes: &[u8]) -> HashMap<String, String> {
    let text = decode_latin1_or_utf8(raw_bytes);
    let Ok(val) = serde_json::from_str::<Value>(&text) else {
        return HashMap::new();
    };
    let Some(arr) = val.as_array() else {
        return HashMap::new();
    };
    let mut out = HashMap::with_capacity(arr.len());
    for it in arr {
        let slug = it
            .get("municipio")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        let nome = it
            .get("municipio_extenso")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if !slug.is_empty() && !nome.is_empty() {
            out.insert(normalize_pt_ascii(nome), slug);
        }
    }
    out
}

fn parse_flex_cents(raw: Option<&Value>) -> Option<i128> {
    match raw? {
        Value::String(s) => parse_decimal_to_cents(s),
        Value::Number(n) => parse_decimal_to_cents(&n.to_string()),
        _ => None,
    }
}

/// Parses TCE-SP `/api/json/despesas/{slug}/{ano}/{mes}` into signed `i128` cents.
/// Sums `Empenhado` + `Reforço` minus `Anulação` (avoiding double counting `Valor Liquidado`/`Valor Pago`).
pub(crate) fn parse_tce_sp_despesas(raw_bytes: &[u8]) -> Result<(usize, i128), String> {
    let text = decode_latin1_or_utf8(raw_bytes);
    let val = serde_json::from_str::<Value>(&text)
        .map_err(|e| format!("JSON inválido do TCE-SP despesas: {e}"))?;
    let arr = val
        .as_array()
        .ok_or_else(|| String::from("Resposta TCE-SP despesas não é um array JSON."))?;
    let mut count = 0_usize;
    let mut net_cents = 0_i128;
    for it in arr {
        let evento = normalize_pt_ascii(
            it.get("evento")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        let cents = parse_flex_cents(it.get("vl_despesa")).unwrap_or(0);
        if evento == "empenhado" {
            count += 1;
            net_cents = net_cents.saturating_add(cents);
        } else if evento == "reforco" || evento == "reforco de empenho" {
            net_cents = net_cents.saturating_add(cents);
        } else if evento == "anulacao" || evento == "anulacao de empenho" {
            net_cents = net_cents.saturating_sub(cents);
        }
    }
    Ok((count, net_cents))
}

/// Synchronizes municipal expenditures from TCE-SP (`transparencia.tce.sp.gov.br/api/json`).
pub async fn sync_tce_sp_db(
    db: &CivicSqlDb,
    online: bool,
    limit: Option<usize>,
    year: i64,
) -> StoreResult<TceCapturaBatchReport> {
    db.init_schema()?;
    let mut targets: Vec<(String, String)> = db
        .query_rows(
            "SELECT id, name
             FROM territories
             WHERE level = 'municipality' AND parent_id = 'br-sp'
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
            tribunal: String::from("TCE-SP"),
            year,
            status: String::from("source_unavailable"),
            municipalities_checked: targets.len(),
            municipalities_ingested: 0,
            indicators_upserted: 0,
            total_records_read: 0,
            detail: String::from("Modo offline ou sem municípios SP cadastrados."),
        });
    }

    let Ok(client) = build_http_client(45) else {
        return Ok(TceCapturaBatchReport {
            tribunal: String::from("TCE-SP"),
            year,
            status: String::from("source_unavailable"),
            municipalities_checked: targets.len(),
            municipalities_ingested: 0,
            indicators_upserted: 0,
            total_records_read: 0,
            detail: String::from("Falha ao inicializar cliente HTTP TCE-SP."),
        });
    };

    let Ok((st, m_bytes)) = get_bytes_with_retry(&client, TCE_SP_MUNICIPIOS_URL, &[], 2).await
    else {
        return Ok(TceCapturaBatchReport {
            tribunal: String::from("TCE-SP"),
            year,
            status: String::from("source_unavailable"),
            municipalities_checked: targets.len(),
            municipalities_ingested: 0,
            indicators_upserted: 0,
            total_records_read: 0,
            detail: String::from("Catálogo de municípios TCE-SP indisponível."),
        });
    };
    if !(200..300).contains(&st) {
        return Ok(TceCapturaBatchReport {
            tribunal: String::from("TCE-SP"),
            year,
            status: String::from("source_unavailable"),
            municipalities_checked: targets.len(),
            municipalities_ingested: 0,
            indicators_upserted: 0,
            total_records_read: 0,
            detail: format!("TCE-SP /municipios respondeu HTTP {st}."),
        });
    }
    let slug_by_norm = parse_tce_sp_municipios(&m_bytes);

    let now = utc_now_iso();
    let yr_str = year.to_string();
    let src_name = "TCE-SP Portal da Transparência — Despesas (Captura-Recaptura)";
    let mut muns_ingested = 0_usize;
    let mut indicators_upserted = 0_usize;
    let mut total_records_read = 0_usize;

    let current_year = i64::from(Utc::now().year());
    for (tid, name) in &targets {
        let Some(slug) = slug_by_norm.get(&normalize_pt_ascii(name)) else {
            continue;
        };
        let mut total_cnt = 0_usize;
        let mut total_cents = 0_i128;
        let mut months_succeeded = 0_usize;
        let mut months_failed = 0_usize;
        let mut combined_hash_input = Vec::new();
        let last_url = format!("{TCE_SP_DESPESAS_BASE}/{slug}/{year}/1");

        for chunk in [1_i64, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12].chunks(4) {
            let mut futs = Vec::with_capacity(chunk.len());
            for &mes in chunk {
                let u = format!("{TCE_SP_DESPESAS_BASE}/{slug}/{year}/{mes}");
                let c = client.clone();
                futs.push(async move { get_bytes_with_retry(&c, &u, &[], 1).await });
            }
            let res_list = match futs.len() {
                4 => {
                    let f3 = futs.pop().unwrap();
                    let f2 = futs.pop().unwrap();
                    let f1 = futs.pop().unwrap();
                    let f0 = futs.pop().unwrap();
                    let (r0, r1, r2, r3) = tokio::join!(f0, f1, f2, f3);
                    vec![r0, r1, r2, r3]
                }
                _ => Vec::new(),
            };
            for r in res_list {
                match r {
                    Ok((code, bytes)) if (200..300).contains(&code) => {
                        match parse_tce_sp_despesas(&bytes) {
                            Ok((cnt, net_cents)) => {
                                months_succeeded += 1;
                                total_cnt += cnt;
                                total_cents = total_cents.saturating_add(net_cents);
                                combined_hash_input.extend_from_slice(&bytes[..bytes.len().min(256)]);
                            }
                            Err(_) => {
                                months_failed += 1;
                            }
                        }
                    }
                    _ => {
                        months_failed += 1;
                    }
                }
            }
        }

        if months_succeeded == 0 {
            continue;
        }
        total_records_read += total_cnt;
        let hash = sha256_hex(&combined_hash_input);
        let is_truncated = months_failed > 0;
        let negative_net = total_cents < 0;
        let is_prov = (year >= current_year) || is_truncated || negative_net;
        let total_brl_display = (total_cents as f64) / 100.0;
        db.in_transaction(|tx| {
            if total_cnt == 0 && is_truncated {
                let meta = ProvenanceMeta {
                    source_total_records: Some(0),
                    is_truncated: true,
                    reference_period: Some(&yr_str),
                    is_provisional: true,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "A",
                    "tce_sp_despesas",
                    src_name,
                    "source_unavailable",
                    Some(year),
                    0,
                    Some(&last_url),
                    Some(&hash),
                    &format!(
                        "TCE-SP ({year}): {months_failed}/12 mês(es) falharam com 0 empenhos recuperados (recusado measured_zero)."
                    ),
                    &now,
                    &meta,
                )?;
                return Ok(());
            }

            if let Some(scaled) = checked_scale_metric_x10000(total_cnt as f64) {
                tx.execute(
                    INDICATOR_UPSERT_SQL,
                    &[
                        SqlParam::from(tid),
                        SqlParam::from("tce_sp_despesas_qtd"),
                        SqlParam::Int(scaled),
                        SqlParam::from("empenhos"),
                        SqlParam::Int(year),
                        SqlParam::from(src_name),
                        SqlParam::from(&last_url),
                        SqlParam::Int(i64::from(is_prov)),
                        SqlParam::from(&yr_str),
                        SqlParam::from(&now),
                    ],
                )?;
                indicators_upserted += 1;
            }
            if !negative_net
                && let Some(scaled) = checked_cents_to_x10000(total_cents)
            {
                tx.execute(
                    INDICATOR_UPSERT_SQL,
                    &[
                        SqlParam::from(tid),
                        SqlParam::from("tce_sp_despesas_valor_brl"),
                        SqlParam::Int(scaled),
                        SqlParam::from("BRL"),
                        SqlParam::Int(year),
                        SqlParam::from(src_name),
                        SqlParam::from(&last_url),
                        SqlParam::Int(i64::from(is_prov)),
                        SqlParam::from(&yr_str),
                        SqlParam::from(&now),
                    ],
                )?;
                indicators_upserted += 1;
            }
            let status = if total_cnt > 0 { "ingested" } else { "measured_zero" };
            let meta = ProvenanceMeta {
                source_total_records: Some(total_cnt as i64),
                is_truncated,
                reference_period: Some(&yr_str),
                is_provisional: is_prov,
                budget_basis: None,
            };
            let detail = if negative_net {
                format!(
                    "TCE-SP ({year}): {total_cnt} empenhos (saldo liquido negativo R$ {total_brl_display:.2}; negative_annual_net suprimido; {months_succeeded}/12 meses)."
                )
            } else {
                format!(
                    "TCE-SP ({year}): {total_cnt} empenhos (R$ {total_brl_display:.2}; {months_succeeded}/12 meses) para captura-recaptura."
                )
            };
            upsert_data_provenance_with_meta_db(
                tx,
                tid,
                "A",
                "tce_sp_despesas",
                src_name,
                status,
                Some(year),
                total_cnt as i64,
                Some(&last_url),
                Some(&hash),
                &detail,
                &now,
                &meta,
            )?;
            Ok(())
        })?;
        if total_cnt > 0 || !is_truncated {
            muns_ingested += 1;
        }
    }

    Ok(TceCapturaBatchReport {
        tribunal: String::from("TCE-SP"),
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
            "TCE-SP Despesas ({year}): {muns_ingested} municípios sincronizados ({total_records_read} empenhos)."
        ),
    })
}
