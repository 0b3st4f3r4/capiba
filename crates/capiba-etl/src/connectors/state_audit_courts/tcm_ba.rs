//! TCM-BA OpenAPI municipal procurements and expenditures connector (Axis A capture-recapture, Zero-PII).

use std::collections::HashMap;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use chrono::{Datelike, Utc};
use serde_json::Value;

use crate::common::checked_scale_metric_x10000;
use crate::common::csv::decode_latin1_or_utf8;
use crate::common::hash::sha256_hex;
use crate::common::http::{build_http_client, get_bytes_with_retry, percent_encode_query};

use super::{INDICATOR_UPSERT_SQL, TceCapturaBatchReport, parse_flex_brl};

pub const TCM_BA_API_BASE: &str = "https://portaltcm-api.tcm.ba.gov.br";

/// Classifies provenance status and truncation across TCM-BA's 16 slices (12 months + 4 quarters).
pub(crate) fn tcm_ba_slice_status(mun_total_recs: usize, failed_slices: usize) -> (&'static str, bool) {
    let is_truncated = failed_slices > 0;
    let status = if mun_total_recs > 0 {
        "ingested"
    } else if is_truncated {
        "source_unavailable"
    } else {
        "measured_zero"
    };
    (status, is_truncated)
}

/// Parses `/api/referencia/municipios-tcm` and `/api/referencia/entidades-por-municipio`,
/// returning `normalize_pt_ascii(nome_municipio) -> id_unidade_prefeitura`.
pub(crate) fn parse_tcm_ba_entity_map(
    muns_bytes: &[u8],
    ents_bytes: Option<&[u8]>,
) -> HashMap<String, String> {
    let mut out = HashMap::new();
    if let Ok(Value::Array(arr)) = serde_json::from_slice::<Value>(muns_bytes) {
        for it in arr {
            let cod = it
                .get("cd_sappe")
                .and_then(Value::as_str)
                .map(|s| s.trim().trim_start_matches('0').to_owned())
                .filter(|s| !s.is_empty());
            let Some(ent_id) = cod else {
                continue;
            };
            for field in ["nm_mun", "nm_munp"] {
                if let Some(name) = it.get(field).and_then(Value::as_str) {
                    let norm = normalize_pt_ascii(name);
                    if !norm.is_empty() {
                        out.insert(norm, ent_id.clone());
                    }
                }
            }
        }
    }
    if let Some(eb) = ents_bytes
        && let Ok(Value::Array(arr)) = serde_json::from_slice::<Value>(eb)
    {
        for it in arr {
            let id_opt = it.get("idUnidadeJurisdicionada").and_then(|v| match v {
                Value::Number(n) => Some(n.to_string()),
                Value::String(s) => Some(s.trim().to_owned()),
                _ => None,
            });
            let nm_opt = it.get("nm_Unidade").and_then(Value::as_str);
            if let (Some(id), Some(nm)) = (id_opt, nm_opt) {
                let norm = normalize_pt_ascii(nm);
                if let Some(mun_part) = norm.strip_prefix("prefeitura municipal de ") {
                    out.entry(mun_part.trim().to_owned()).or_insert(id);
                }
            }
        }
    }
    out
}

/// Parses TCM-BA `/api/licitacao` returning `(count, total_brl)`.
pub(crate) fn parse_tcm_ba_licitacoes(raw_bytes: &[u8]) -> Option<(usize, f64)> {
    let text = decode_latin1_or_utf8(raw_bytes);
    let val = serde_json::from_str::<Value>(&text).ok()?;
    let arr = val.as_array()?;
    let mut cnt = 0_usize;
    let mut total_brl = 0.0_f64;
    for it in arr {
        cnt += 1;
        let v = parse_flex_brl(it.get("vlProcessoAquisicao"))
            .or_else(|| parse_flex_brl(it.get("valor")))
            .unwrap_or(0.0)
            .max(0.0);
        total_brl += v;
    }
    Some((cnt, total_brl))
}

/// Parses TCM-BA `/api/despesa` (`despesa=E`) (Zero-PII: discards `credor` immediately).
pub(crate) fn parse_tcm_ba_despesas(raw_bytes: &[u8]) -> Option<(usize, f64)> {
    let text = decode_latin1_or_utf8(raw_bytes);
    let val = serde_json::from_str::<Value>(&text).ok()?;
    let arr = val.as_array()?;
    let mut cnt = 0_usize;
    let mut total_brl = 0.0_f64;
    for it in arr {
        cnt += 1;
        let v = parse_flex_brl(it.get("valor"))
            .or_else(|| parse_flex_brl(it.get("vl_empenho")))
            .unwrap_or(0.0)
            .max(0.0);
        total_brl += v;
    }
    Some((cnt, total_brl))
}

pub async fn sync_tcm_ba_db(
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
             WHERE level = 'municipality' AND parent_id = 'br-ba'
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
            tribunal: String::from("TCM-BA"),
            year,
            status: String::from("source_unavailable"),
            municipalities_checked: targets.len(),
            municipalities_ingested: 0,
            indicators_upserted: 0,
            total_records_read: 0,
            detail: String::from("Modo offline ou sem municípios BA cadastrados."),
        });
    }

    let Ok(client) = build_http_client(25) else {
        return Ok(TceCapturaBatchReport {
            tribunal: String::from("TCM-BA"),
            year,
            status: String::from("source_unavailable"),
            municipalities_checked: targets.len(),
            municipalities_ingested: 0,
            indicators_upserted: 0,
            total_records_read: 0,
            detail: String::from("Falha ao inicializar cliente HTTP TCM-BA."),
        });
    };

    let muns_url = format!("{TCM_BA_API_BASE}/api/referencia/municipios-tcm");
    let ents_url = format!("{TCM_BA_API_BASE}/api/referencia/entidades-por-municipio");
    let Ok((st_m, m_bytes)) = get_bytes_with_retry(&client, &muns_url, &[], 2).await else {
        return Ok(TceCapturaBatchReport {
            tribunal: String::from("TCM-BA"),
            year,
            status: String::from("source_unavailable"),
            municipalities_checked: targets.len(),
            municipalities_ingested: 0,
            indicators_upserted: 0,
            total_records_read: 0,
            detail: String::from("TCM-BA /api/referencia/municipios-tcm indisponível."),
        });
    };
    if !(200..300).contains(&st_m) {
        return Ok(TceCapturaBatchReport {
            tribunal: String::from("TCM-BA"),
            year,
            status: String::from("source_unavailable"),
            municipalities_checked: targets.len(),
            municipalities_ingested: 0,
            indicators_upserted: 0,
            total_records_read: 0,
            detail: format!("TCM-BA municipios-tcm respondeu HTTP {st_m}."),
        });
    }
    let ents_opt = match get_bytes_with_retry(&client, &ents_url, &[], 1).await {
        Ok((st_e, eb)) if (200..300).contains(&st_e) => Some(eb),
        _ => None,
    };
    let ent_by_norm = parse_tcm_ba_entity_map(&m_bytes, ents_opt.as_deref());

    let now = utc_now_iso();
    let yr_str = year.to_string();
    let src_name = "TCM-BA Portal TCM — Licitações & Empenhos (Captura-Recaptura)";
    let quarters = [
        (format!("01/01/{year}"), format!("31/03/{year}")),
        (format!("01/04/{year}"), format!("30/06/{year}")),
        (format!("01/07/{year}"), format!("30/09/{year}")),
        (format!("01/10/{year}"), format!("31/12/{year}")),
    ];

    let mut muns_ingested = 0_usize;
    let mut indicators_upserted = 0_usize;
    let mut total_records_read = 0_usize;

    for (tid, name) in &targets {
        let Some(ent_id) = ent_by_norm.get(&normalize_pt_ascii(name)) else {
            continue;
        };
        let mut lic_cnt = 0_usize;
        let mut lic_brl = 0.0_f64;
        let mut emp_cnt = 0_usize;
        let mut emp_brl = 0.0_f64;
        let mut any_http_ok = false;
        let mut failed_slices = 0_usize;
        let mut hash_input = Vec::new();
        let ref_url = format!("{TCM_BA_API_BASE}/api/licitacao?entidades={ent_id}&ano={year}&mes=01");

        for chunk in [1_u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12].chunks(4) {
            let mut futs = Vec::with_capacity(chunk.len());
            for &m in chunk {
                let u = format!(
                    "{TCM_BA_API_BASE}/api/licitacao?entidades={ent_id}&ano={year}&mes={m:02}"
                );
                let c = client.clone();
                futs.push(async move { get_bytes_with_retry(&c, &u, &[], 1).await });
            }
            if futs.len() == 4 {
                let f3 = futs.pop().unwrap();
                let f2 = futs.pop().unwrap();
                let f1 = futs.pop().unwrap();
                let f0 = futs.pop().unwrap();
                let (r0, r1, r2, r3) = tokio::join!(f0, f1, f2, f3);
                for res in [r0, r1, r2, r3] {
                    if let Ok((st, bytes)) = res
                        && (200..300).contains(&st)
                        && let Some((c, v)) = parse_tcm_ba_licitacoes(&bytes)
                    {
                        any_http_ok = true;
                        lic_cnt += c;
                        lic_brl += v;
                        hash_input.extend_from_slice(&bytes[..bytes.len().min(128)]);
                    } else {
                        failed_slices += 1;
                    }
                }
            }
        }

        for (dt_ini, dt_fim) in &quarters {
            let u = format!(
                "{TCM_BA_API_BASE}/api/despesa?despesa=E&ano={year}&entidade={ent_id}&dataInicio={}&dataFinal={}",
                percent_encode_query(dt_ini),
                percent_encode_query(dt_fim)
            );
            if let Ok((st, bytes)) = get_bytes_with_retry(&client, &u, &[], 1).await
                && (200..300).contains(&st)
                && let Some((c, v)) = parse_tcm_ba_despesas(&bytes)
            {
                any_http_ok = true;
                emp_cnt += c;
                emp_brl += v;
                hash_input.extend_from_slice(&bytes[..bytes.len().min(128)]);
            } else {
                failed_slices += 1;
            }
        }

        if !any_http_ok {
            continue;
        }
        let mun_total_recs = lic_cnt + emp_cnt;
        let (prov_status, is_truncated) = tcm_ba_slice_status(mun_total_recs, failed_slices);
        total_records_read += mun_total_recs;
        let hash = sha256_hex(&hash_input);

        let ba_is_prov = (year >= i64::from(Utc::now().year())) || is_truncated;
        db.in_transaction(|tx| {
            if mun_total_recs > 0 || !is_truncated {
                for (k, val, unit) in [
                    ("tcm_ba_licitacoes_qtd", lic_cnt as f64, "licitacoes"),
                    ("tcm_ba_licitacoes_valor_brl", lic_brl, "BRL"),
                    ("tcm_ba_empenhos_qtd", emp_cnt as f64, "empenhos"),
                    ("tcm_ba_empenhos_valor_brl", emp_brl, "BRL"),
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
                                SqlParam::from(&ref_url),
                                SqlParam::Int(i64::from(ba_is_prov)),
                                SqlParam::from(&yr_str),
                                SqlParam::from(&now),
                            ],
                        )?;
                        indicators_upserted += 1;
                    }
                }
            }
            let meta = ProvenanceMeta {
                source_total_records: Some(mun_total_recs as i64),
                is_truncated,
                reference_period: Some(&yr_str),
                is_provisional: ba_is_prov,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                tid,
                "A",
                "tcm_ba_captura",
                src_name,
                prov_status,
                Some(year),
                mun_total_recs as i64,
                Some(&ref_url),
                Some(&hash),
                &format!(
                    "TCM-BA ({year}): {lic_cnt} licitações (R$ {lic_brl:.2}) e {emp_cnt} empenhos (R$ {emp_brl:.2}); fatias_falhas={failed_slices}."
                ),
                &now,
                &meta,
            )?;
            Ok(())
        })?;
        if prov_status != "source_unavailable" {
            muns_ingested += 1;
        }
    }

    Ok(TceCapturaBatchReport {
        tribunal: String::from("TCM-BA"),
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
            "TCM-BA ({year}): {muns_ingested} municípios sincronizados ({total_records_read} registros)."
        ),
    })
}
