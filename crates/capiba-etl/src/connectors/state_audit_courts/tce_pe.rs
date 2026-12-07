//! TCE-PE open-data contracts connector (Axis A capture-recapture, Zero-PII).

use std::collections::{BTreeMap, HashMap};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use chrono::{Datelike, Utc};
use serde_json::Value;

use crate::common::checked_scale_metric_x10000;
use crate::common::csv::{decode_latin1_or_utf8, digits_only};
use crate::common::hash::sha256_hex;
use crate::common::http::{build_http_client, get_bytes_with_retry, percent_encode_query};

use super::{INDICATOR_UPSERT_SQL, TceCapturaBatchReport, parse_flex_brl};

pub const TCE_PE_MUNICIPIOS_URL: &str =
    "https://sistemas.tce.pe.gov.br/DadosAbertos/Municipios!json";
pub const TCE_PE_CONTRATOS_BASE: &str =
    "https://sistemas.tce.pe.gov.br/DadosAbertos/Contratos!json";

const TCE_PE_HARD_LIMIT: usize = 100_000;

#[derive(Debug, Default, Clone)]
pub(crate) struct MunAggregate {
    pub count: usize,
    pub total_brl: f64,
    pub truncated: bool,
}

/// Parses TCE-PE `Municipios!json` returning `(ibge7 -> municipality_name)` for `UF = PE`.
pub(crate) fn parse_tce_pe_municipios(raw_bytes: &[u8]) -> HashMap<String, String> {
    let text = decode_latin1_or_utf8(raw_bytes);
    let Ok(val) = serde_json::from_str::<Value>(&text) else {
        return HashMap::new();
    };
    let Some(arr) = val
        .pointer("/resposta/conteudo")
        .or_else(|| val.get("conteudo"))
        .and_then(Value::as_array)
    else {
        return HashMap::new();
    };
    let mut out = HashMap::new();
    for item in arr {
        let uf = item
            .get("UNIDADEFEDERATIVA")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase();
        if uf != "PE" {
            continue;
        }
        let ibge = digits_only(
            item.get("CODIGOIBGE")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        let mun = item
            .get("MUNICIPIO")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if ibge.len() == 7 && !mun.is_empty() {
            out.insert(ibge, mun.to_owned());
        }
    }
    out
}

/// Parses TCE-PE `Contratos!json` aggregating count and total value per normalized municipality
/// (Zero-PII: discards CPF/RazaoSocial).
pub(crate) fn parse_tce_pe_contracts_by_mun(
    raw_bytes: &[u8],
    target_year: i64,
) -> (HashMap<String, MunAggregate>, usize, bool) {
    let text = decode_latin1_or_utf8(raw_bytes);
    let Ok(val) = serde_json::from_str::<Value>(&text) else {
        return (HashMap::new(), 0, false);
    };
    let items_opt = val
        .pointer("/resposta/conteudo")
        .or_else(|| val.get("conteudo"))
        .and_then(Value::as_array)
        .or_else(|| val.as_array());
    let Some(items) = items_opt else {
        return (HashMap::new(), 0, false);
    };

    let truncated = items.len() >= TCE_PE_HARD_LIMIT;
    let yr_str = target_year.to_string();
    let mut by_mun: HashMap<String, MunAggregate> = HashMap::new();
    for it in items {
        let ano = it
            .get("AnoContrato")
            .and_then(|v| v.as_str().map(str::to_owned).or_else(|| v.as_i64().map(|n| n.to_string())))
            .unwrap_or_default();
        if !ano.is_empty() && ano.trim() != yr_str {
            continue;
        }
        let mun_norm = normalize_pt_ascii(
            it.get("Municipio")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        if mun_norm.is_empty() {
            continue;
        }
        let valor = parse_flex_brl(it.get("Valor")).unwrap_or(0.0).max(0.0);
        let entry = by_mun.entry(mun_norm).or_default();
        entry.count += 1;
        entry.total_brl += valor;
        entry.truncated |= truncated;
    }
    (by_mun, items.len(), truncated)
}

/// Classifies TCE-PE provenance status without certifying truncated runs as `measured_zero`.
pub(crate) fn tce_pe_provenance_status(agg: &MunAggregate) -> &'static str {
    if agg.count > 0 {
        "ingested"
    } else if agg.truncated {
        "source_unavailable"
    } else {
        "measured_zero"
    }
}

/// Synchronizes municipal contracts from TCE-PE (for PNCP vs TCE-PE capture-recapture).
pub async fn sync_tce_pe_db(
    db: &CivicSqlDb,
    online: bool,
    limit: Option<usize>,
    year: i64,
) -> StoreResult<TceCapturaBatchReport> {
    db.init_schema()?;
    let mut targets: Vec<(String, String, String)> = db
        .query_rows(
            "SELECT id, ibge_code, name
             FROM territories
             WHERE level = 'municipality' AND parent_id = 'br-pe' AND ibge_code IS NOT NULL
             ORDER BY CASE WHEN id IN (SELECT DISTINCT territory_id FROM authority_territories) THEN 0 ELSE 1 END, id ASC",
            &[],
        )?
        .into_iter()
        .filter_map(|r| {
            Some((
                r.get_string(0).ok()?,
                r.get_string(1).ok()?,
                r.get_string(2).ok()?,
            ))
        })
        .collect();
    if let Some(n) = limit.filter(|&v| v > 0) {
        targets.truncate(n);
    }

    if !online || targets.is_empty() {
        return Ok(TceCapturaBatchReport {
            tribunal: String::from("TCE-PE"),
            year,
            status: String::from("source_unavailable"),
            municipalities_checked: targets.len(),
            municipalities_ingested: 0,
            indicators_upserted: 0,
            total_records_read: 0,
            detail: String::from("Modo offline ou sem municípios PE cadastrados."),
        });
    }

    let Ok(client) = build_http_client(45) else {
        return Ok(TceCapturaBatchReport {
            tribunal: String::from("TCE-PE"),
            year,
            status: String::from("source_unavailable"),
            municipalities_checked: targets.len(),
            municipalities_ingested: 0,
            indicators_upserted: 0,
            total_records_read: 0,
            detail: String::from("Falha ao inicializar cliente HTTP TCE-PE."),
        });
    };

    let pe_names_by_ibge = match get_bytes_with_retry(&client, TCE_PE_MUNICIPIOS_URL, &[], 2).await {
        Ok((st, b)) if (200..300).contains(&st) => parse_tce_pe_municipios(&b),
        _ => HashMap::new(),
    };

    let mut per_tid: BTreeMap<String, (MunAggregate, String, String)> = BTreeMap::new();
    let mut total_records_read = 0_usize;

    let mut fallback_targets: Vec<&(String, String, String)> = Vec::new();
    let mut used_bulk_ok = false;
    if limit.is_none() && !pe_names_by_ibge.is_empty() {
        let bulk_url = format!("{TCE_PE_CONTRATOS_BASE}?AnoContrato={year}");
        if let Ok((st, bytes)) = get_bytes_with_retry(&client, &bulk_url, &[], 2).await
            && (200..300).contains(&st)
        {
            let (by_mun, raw_len, truncated) = parse_tce_pe_contracts_by_mun(&bytes, year);
            if !truncated && !by_mun.is_empty() {
                used_bulk_ok = true;
                total_records_read = raw_len;
                let hash = sha256_hex(&bytes);
                for target in &targets {
                    let (tid, ibge, _) = target;
                    if let Some(official_name) = pe_names_by_ibge.get(ibge) {
                        let agg = by_mun
                            .get(&normalize_pt_ascii(official_name))
                            .cloned()
                            .unwrap_or_default();
                        per_tid.insert(tid.clone(), (agg, bulk_url.clone(), hash.clone()));
                    } else {
                        fallback_targets.push(target);
                    }
                }
            }
        }
    }

    if !used_bulk_ok {
        fallback_targets = targets.iter().collect();
    }

    for &(tid, ibge, name) in &fallback_targets {
        let official_name = pe_names_by_ibge.get(ibge).unwrap_or(name);
        let url = format!(
            "{TCE_PE_CONTRATOS_BASE}?AnoContrato={year}&Municipio={}",
            percent_encode_query(official_name)
        );
        if let Ok((st, bytes)) = get_bytes_with_retry(&client, &url, &[], 2).await
            && (200..300).contains(&st)
        {
            let (by_mun, raw_len, trunc) = parse_tce_pe_contracts_by_mun(&bytes, year);
            total_records_read += raw_len;
            let mut agg = by_mun
                .into_values()
                .reduce(|mut a, b| {
                    a.count += b.count;
                    a.total_brl += b.total_brl;
                    a.truncated |= b.truncated;
                    a
                })
                .unwrap_or_default();
            agg.truncated |= trunc;
            if !pe_names_by_ibge.contains_key(ibge) && agg.count == 0 {
                agg.truncated = true;
            }
            per_tid.insert(tid.clone(), (agg, url, sha256_hex(&bytes)));
        }
    }

    if per_tid.is_empty() {
        return Ok(TceCapturaBatchReport {
            tribunal: String::from("TCE-PE"),
            year,
            status: String::from("source_unavailable"),
            municipalities_checked: targets.len(),
            municipalities_ingested: 0,
            indicators_upserted: 0,
            total_records_read: 0,
            detail: String::from("API TCE-PE Contratos!json indisponível."),
        });
    }

    let now = utc_now_iso();
    let current_year = i64::from(Utc::now().year());
    let yr_str = year.to_string();
    let src_name = "TCE-PE Dados Abertos — Contratos (Captura-Recaptura)";
    let mut indicators_upserted = 0_usize;
    let mut muns_ingested = 0_usize;

    db.in_transaction(|tx| {
        for (tid, (agg, url, hash)) in &per_tid {
            let status = tce_pe_provenance_status(agg);
            let is_prov = (year >= current_year) || agg.truncated;
            if agg.count > 0 || !agg.truncated {
                for (k, val, unit) in [
                    ("tce_pe_contratos_qtd", agg.count as f64, "contratos"),
                    ("tce_pe_contratos_valor_brl", agg.total_brl, "BRL"),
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
                                SqlParam::from(url),
                                SqlParam::Int(i64::from(is_prov)),
                                SqlParam::from(&yr_str),
                                SqlParam::from(&now),
                            ],
                        )?;
                        indicators_upserted += 1;
                    }
                }
            }
            let meta = ProvenanceMeta {
                source_total_records: Some(agg.count as i64),
                is_truncated: agg.truncated,
                reference_period: Some(&yr_str),
                is_provisional: is_prov,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                tid,
                "A",
                "tce_pe_contratos",
                src_name,
                status,
                Some(year),
                agg.count as i64,
                Some(url),
                Some(hash),
                &format!(
                    "TCE-PE ({year}): {} contratos municipais (R$ {:.2}) para captura-recaptura.",
                    agg.count, agg.total_brl
                ),
                &now,
                &meta,
            )?;
            if status != "source_unavailable" {
                muns_ingested += 1;
            }
        }
        Ok(())
    })?;

    Ok(TceCapturaBatchReport {
        tribunal: String::from("TCE-PE"),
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
            "TCE-PE Contratos ({year}): {muns_ingested} municípios sincronizados ({total_records_read} registros)."
        ),
    })
}
