//! Conectores P3 — Captura-Recaptura TCE-PE & TCE-SP (Eixo A, Zero-PII).
//!
//! Permitem auditar a taxa de captura-recaptura entre o portal nacional PNCP e
//! os Tribunais de Contas Estaduais independentes:
//! - TCE-PE (`sistemas.tce.pe.gov.br/DadosAbertos/Municipios!json` & `Contratos!json`):
//!   grava `tce_pe_contratos_qtd` e `tce_pe_contratos_valor_brl` + proveniência `tce_pe_contratos`.
//! - TCE-SP (`transparencia.tce.sp.gov.br/api/json/municipios` & `/despesas/{slug}/{ano}/{mes}`):
//!   grava `tce_sp_despesas_qtd` e `tce_sp_despesas_valor_brl` + proveniência `tce_sp_despesas`.

use std::collections::{BTreeMap, HashMap};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::csv::{decode_latin1_or_utf8, digits_only};
use crate::common::hash::sha256_hex;
use crate::common::http::{build_http_client, get_bytes_with_retry, percent_encode_query};
use crate::common::scale_metric_x10000;

pub const TCE_PE_MUNICIPIOS_URL: &str =
    "https://sistemas.tce.pe.gov.br/DadosAbertos/Municipios!json";
pub const TCE_PE_CONTRATOS_BASE: &str =
    "https://sistemas.tce.pe.gov.br/DadosAbertos/Contratos!json";
pub const TCE_SP_MUNICIPIOS_URL: &str = "https://transparencia.tce.sp.gov.br/api/json/municipios";
pub const TCE_SP_DESPESAS_BASE: &str = "https://transparencia.tce.sp.gov.br/api/json/despesas";

const TCE_PE_HARD_LIMIT: usize = 100_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TceCapturaBatchReport {
    pub tribunal: String,
    pub year: i64,
    pub status: String,
    pub municipalities_checked: usize,
    pub municipalities_ingested: usize,
    pub indicators_upserted: usize,
    pub total_records_read: usize,
    pub detail: String,
}

fn parse_flex_brl(raw: Option<&Value>) -> Option<f64> {
    match raw? {
        Value::Number(n) => n.as_f64().filter(|v| v.is_finite()),
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                return None;
            }
            let clean = t.replace(' ', "");
            if clean.contains(',') && clean.contains('.') {
                clean.replace('.', "").replace(',', ".").parse::<f64>().ok()
            } else if clean.contains(',') {
                clean.replace(',', ".").parse::<f64>().ok()
            } else {
                clean.parse::<f64>().ok()
            }
        }
        _ => None,
    }
}

/// Faz parsing de `Municipios!json` do TCE-PE retornando `(ibge7 -> nome_municipio)` para UF = PE.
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

#[derive(Debug, Default, Clone)]
pub(crate) struct MunAggregate {
    pub count: usize,
    pub total_brl: f64,
    pub truncated: bool,
}

/// Faz parsing de `Contratos!json` do TCE-PE agregando contagem e valor total por município
/// normalizado (Zero-PII: descarta CPF/RazaoSocial).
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

/// Faz parsing da lista de municípios do TCE-SP (`[{"municipio": slug, "municipio_extenso": nome}]`),
/// retornando mapa `normalize_pt_ascii(nome) -> slug`.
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

/// Faz parsing de `/api/json/despesas/{slug}/{ano}/{mes}` do TCE-SP.
/// Soma `Empenhado` + `Reforço` menos `Anulação` (evitando dupla contagem de `Valor Liquidado`/`Valor Pago`).
pub(crate) fn parse_tce_sp_despesas(raw_bytes: &[u8]) -> (usize, f64) {
    let text = decode_latin1_or_utf8(raw_bytes);
    let Ok(val) = serde_json::from_str::<Value>(&text) else {
        return (0, 0.0);
    };
    let Some(arr) = val.as_array() else {
        return (0, 0.0);
    };
    let mut count = 0_usize;
    let mut net_brl = 0.0_f64;
    for it in arr {
        let evento = normalize_pt_ascii(
            it.get("evento")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        let v = parse_flex_brl(it.get("vl_despesa")).unwrap_or(0.0);
        if evento == "empenhado" {
            count += 1;
            net_brl += v;
        } else if evento == "reforco" {
            net_brl += v;
        } else if evento == "anulacao" {
            net_brl -= v;
        }
    }
    (count, net_brl.max(0.0))
}

const INDICATOR_UPSERT_SQL: &str = "INSERT INTO territory_indicators (
        territory_id, metric_key, metric_value_x10000, unit, reference_year,
        source_name, source_url, is_provisional, reference_period, updated_at
     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9)
     ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
        metric_value_x10000 = EXCLUDED.metric_value_x10000,
        source_url = EXCLUDED.source_url,
        reference_period = EXCLUDED.reference_period,
        updated_at = EXCLUDED.updated_at";

/// Sincroniza contratos municipais do TCE-PE (para captura-recaptura PNCP vs TCE-PE).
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

    // Quando sem limite, consulta lote anual único (`AnoContrato={year}`); se truncar em 100k ou houver `--limit`,
    // consulta individualmente por `Municipio`.
    let mut used_bulk_ok = false;
    if limit.is_none() {
        let bulk_url = format!("{TCE_PE_CONTRATOS_BASE}?AnoContrato={year}");
        if let Ok((st, bytes)) = get_bytes_with_retry(&client, &bulk_url, &[], 2).await
            && (200..300).contains(&st)
        {
            let (by_mun, raw_len, truncated) = parse_tce_pe_contracts_by_mun(&bytes, year);
            if !truncated && !by_mun.is_empty() {
                used_bulk_ok = true;
                total_records_read = raw_len;
                let hash = sha256_hex(&bytes);
                for (tid, ibge, name) in &targets {
                    let official_name = pe_names_by_ibge.get(ibge).unwrap_or(name);
                    let agg = by_mun
                        .get(&normalize_pt_ascii(official_name))
                        .cloned()
                        .unwrap_or_default();
                    per_tid.insert(tid.clone(), (agg, bulk_url.clone(), hash.clone()));
                }
            }
        }
    }

    if !used_bulk_ok {
        for (tid, ibge, name) in &targets {
            let official_name = pe_names_by_ibge.get(ibge).unwrap_or(name);
            let url = format!(
                "{TCE_PE_CONTRATOS_BASE}?AnoContrato={year}&Municipio={}",
                percent_encode_query(official_name)
            );
            if let Ok((st, bytes)) = get_bytes_with_retry(&client, &url, &[], 2).await
                && (200..300).contains(&st)
            {
                let (by_mun, raw_len, _trunc) = parse_tce_pe_contracts_by_mun(&bytes, year);
                total_records_read += raw_len;
                let agg = by_mun
                    .into_values()
                    .reduce(|mut a, b| {
                        a.count += b.count;
                        a.total_brl += b.total_brl;
                        a.truncated |= b.truncated;
                        a
                    })
                    .unwrap_or_default();
                per_tid.insert(tid.clone(), (agg, url, sha256_hex(&bytes)));
            }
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
    let yr_str = year.to_string();
    let src_name = "TCE-PE Dados Abertos — Contratos (Captura-Recaptura)";
    let mut indicators_upserted = 0_usize;
    let mut muns_ingested = 0_usize;

    db.in_transaction(|tx| {
        for (tid, (agg, url, hash)) in &per_tid {
            for (k, val, unit) in [
                ("tce_pe_contratos_qtd", agg.count as f64, "contratos"),
                ("tce_pe_contratos_valor_brl", agg.total_brl, "BRL"),
            ] {
                tx.execute(
                    INDICATOR_UPSERT_SQL,
                    &[
                        SqlParam::from(tid),
                        SqlParam::from(k),
                        SqlParam::Int(scale_metric_x10000(val)),
                        SqlParam::from(unit),
                        SqlParam::Int(year),
                        SqlParam::from(src_name),
                        SqlParam::from(url),
                        SqlParam::from(&yr_str),
                        SqlParam::from(&now),
                    ],
                )?;
                indicators_upserted += 1;
            }
            let status = if agg.count > 0 { "ingested" } else { "measured_zero" };
            let meta = ProvenanceMeta {
                source_total_records: Some(agg.count as i64),
                is_truncated: agg.truncated,
                reference_period: Some(&yr_str),
                is_provisional: false,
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
            muns_ingested += 1;
        }
        Ok(())
    })?;

    Ok(TceCapturaBatchReport {
        tribunal: String::from("TCE-PE"),
        year,
        status: String::from("ingested"),
        municipalities_checked: targets.len(),
        municipalities_ingested: muns_ingested,
        indicators_upserted,
        total_records_read,
        detail: format!(
            "TCE-PE Contratos ({year}): {muns_ingested} municípios sincronizados ({total_records_read} registros)."
        ),
    })
}

/// Sincroniza despesas municipais do TCE-SP (`transparencia.tce.sp.gov.br/api/json`).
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

    for (tid, name) in &targets {
        let Some(slug) = slug_by_norm.get(&normalize_pt_ascii(name)) else {
            continue;
        };
        let mut total_cnt = 0_usize;
        let mut total_brl = 0.0_f64;
        let mut any_http_ok = false;
        let mut combined_hash_input = Vec::new();
        let last_url = format!("{TCE_SP_DESPESAS_BASE}/{slug}/{year}/1");

        // Consulta os 12 meses em blocos de 4 requisições paralelas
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
                if let Ok((code, bytes)) = r
                    && (200..300).contains(&code)
                {
                    any_http_ok = true;
                    let (cnt, brl) = parse_tce_sp_despesas(&bytes);
                    total_cnt += cnt;
                    total_brl += brl;
                    combined_hash_input.extend_from_slice(&bytes[..bytes.len().min(256)]);
                }
            }
        }

        if !any_http_ok {
            continue;
        }
        total_records_read += total_cnt;
        let hash = sha256_hex(&combined_hash_input);
        db.in_transaction(|tx| {
            for (k, val, unit) in [
                ("tce_sp_despesas_qtd", total_cnt as f64, "empenhos"),
                ("tce_sp_despesas_valor_brl", total_brl, "BRL"),
            ] {
                tx.execute(
                    INDICATOR_UPSERT_SQL,
                    &[
                        SqlParam::from(tid),
                        SqlParam::from(k),
                        SqlParam::Int(scale_metric_x10000(val)),
                        SqlParam::from(unit),
                        SqlParam::Int(year),
                        SqlParam::from(src_name),
                        SqlParam::from(&last_url),
                        SqlParam::from(&yr_str),
                        SqlParam::from(&now),
                    ],
                )?;
                indicators_upserted += 1;
            }
            let status = if total_cnt > 0 { "ingested" } else { "measured_zero" };
            let meta = ProvenanceMeta {
                source_total_records: Some(total_cnt as i64),
                is_truncated: false,
                reference_period: Some(&yr_str),
                is_provisional: false,
                budget_basis: None,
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
                &format!(
                    "TCE-SP ({year}): {total_cnt} empenhos (R$ {total_brl:.2}) para captura-recaptura."
                ),
                &now,
                &meta,
            )?;
            Ok(())
        })?;
        muns_ingested += 1;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tce_pe_latin1_contracts_and_tce_sp_despesas() {
        let pe_mun_json = r#"{"resposta":{"conteudo":[
            {"CODIGOIBGE":"2611606","UNIDADEFEDERATIVA":"PE","MUNICIPIO":"Recife"},
            {"CODIGOIBGE":"2609600","UNIDADEFEDERATIVA":"PE","MUNICIPIO":"Olinda"}
        ]}}"#
        .as_bytes();
        let pe_muns = parse_tce_pe_municipios(pe_mun_json);
        assert_eq!(pe_muns.get("2611606").map(String::as_str), Some("Recife"));

        // Simula payload Latin-1 com 'Ç' (0xC7) e mistura de anos
        let mut pe_contracts = Vec::new();
        pe_contracts.extend_from_slice(br#"{"resposta":{"conteudo":[{"AnoContrato":"2024","Municipio":"Recife","Objeto":"SERVI"#);
        pe_contracts.push(0xC7);
        pe_contracts.extend_from_slice(br#"OS","Valor":"15000.50"},{"AnoContrato":"2024","Municipio":"Recife","Valor":"5000.00"},{"AnoContrato":"2023","Municipio":"Recife","Valor":"99999.00"}]}}"#);
        let (by_mun, raw_len, truncated) = parse_tce_pe_contracts_by_mun(&pe_contracts, 2024);
        assert_eq!(raw_len, 3);
        assert!(!truncated);
        let rec = by_mun.get("recife").expect("recife");
        assert_eq!(rec.count, 2);
        assert!((rec.total_brl - 20_000.50).abs() < 0.01);

        let sp_muns = parse_tce_sp_municipios(
            br#"[{"municipio":"campinas","municipio_extenso":"Campinas"}]"#,
        );
        assert_eq!(sp_muns.get("campinas").map(String::as_str), Some("campinas"));

        let sp_desp = r#"[
            {"evento":"Empenhado","vl_despesa":"10000,50"},
            {"evento":"Reforço","vl_despesa":"1000,00"},
            {"evento":"Anulação","vl_despesa":"500,50"},
            {"evento":"Valor Liquidado","vl_despesa":"9000,00"},
            {"evento":"Valor Pago","vl_despesa":"9000,00"}
        ]"#
        .as_bytes();
        let (sp_cnt, sp_val) = parse_tce_sp_despesas(sp_desp);
        assert_eq!(sp_cnt, 1);
        assert!((sp_val - 10_500.0).abs() < 0.01);
    }
}
