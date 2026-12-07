//! Conectores P3 + Onda 1 — Captura-Recaptura TCEs Estaduais/Municipais (Eixo A, Zero-PII).
//!
//! Permitem auditar a taxa de captura-recaptura entre o portal nacional PNCP e
//! os Tribunais de Contas Estaduais/Municipais independentes:
//! - TCE-PE (`sistemas.tce.pe.gov.br/DadosAbertos/Municipios!json` & `Contratos!json`)
//! - TCE-SP (`transparencia.tce.sp.gov.br/api/json/municipios` & `/despesas/{slug}/{ano}/{mes}`)
//! - TCE-RS (`dados.tce.rs.gov.br/dados/licitacon/contrato/ano/{2024,2025,2026}.csv.zip`)
//! - TCE-CE SIM (`api.tce.ce.gov.br/index.php/sim/1_0/municipios.json` & `licitacoes.json`)
//! - TCM-BA (`portaltcm-api.tcm.ba.gov.br/api/referencia/*`, `/api/licitacao`, `/api/despesa`)

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use chrono::{Datelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::csv::{
    decode_cp1252_line, decode_latin1_or_utf8, detect_csv_delimiter, digits_only, is_valid_zip_file,
    normalize_header_key, parse_delimited_line,
};
use crate::common::hash::{hash_multiple_files, sha256_hex};
use crate::common::http::{
    build_http_client, get_bytes_with_retry, percent_encode_query, source_cache_dir,
    stream_download_to_cache,
};
use crate::common::{
    checked_cents_to_x10000, checked_scale_metric_x10000, normalize_iso_date,
    parse_decimal_to_cents,
};

pub const TCE_PE_MUNICIPIOS_URL: &str =
    "https://sistemas.tce.pe.gov.br/DadosAbertos/Municipios!json";
pub const TCE_PE_CONTRATOS_BASE: &str =
    "https://sistemas.tce.pe.gov.br/DadosAbertos/Contratos!json";
pub const TCE_SP_MUNICIPIOS_URL: &str = "https://transparencia.tce.sp.gov.br/api/json/municipios";
pub const TCE_SP_DESPESAS_BASE: &str = "https://transparencia.tce.sp.gov.br/api/json/despesas";
pub const TCE_RS_CONTRATO_YEAR_BASE: &str =
    "https://dados.tce.rs.gov.br/dados/licitacon/contrato/ano";
pub const TCE_CE_MUNICIPIOS_URL: &str =
    "https://api.tce.ce.gov.br/index.php/sim/1_0/municipios.json";
pub const TCE_CE_LICITACOES_URL: &str =
    "https://api.tce.ce.gov.br/index.php/sim/1_0/licitacoes.json";
pub const TCM_BA_API_BASE: &str = "https://portaltcm-api.tcm.ba.gov.br";

const TCE_PE_HARD_LIMIT: usize = 100_000;
const TCE_RS_DEFAULT_YEARS: &[i64] = &[2024, 2025, 2026];
const TCE_CE_PAGE_SIZE: usize = 100;
const TCE_CE_MAX_PAGES: usize = 30;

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

fn parse_flex_cents(raw: Option<&Value>) -> Option<i128> {
    match raw? {
        Value::String(s) => parse_decimal_to_cents(s),
        Value::Number(n) => parse_decimal_to_cents(&n.to_string()),
        _ => None,
    }
}

/// Faz parsing de `/api/json/despesas/{slug}/{ano}/{mes}` do TCE-SP em centavos `i128` com sinal.
/// Soma `Empenhado` + `Reforço` menos `Anulação` (evitando dupla contagem de `Valor Liquidado`/`Valor Pago`).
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

const INDICATOR_UPSERT_SQL: &str = "INSERT INTO territory_indicators (
        territory_id, metric_key, metric_value_x10000, unit, reference_year,
        source_name, source_url, is_provisional, reference_period, updated_at
     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
     ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
        metric_value_x10000 = EXCLUDED.metric_value_x10000,
        source_url = EXCLUDED.source_url,
        is_provisional = EXCLUDED.is_provisional,
        reference_period = EXCLUDED.reference_period,
        updated_at = EXCLUDED.updated_at";

/// Classifica status de proveniência do TCE-PE sem certificar truncamento como `measured_zero`.
pub(crate) fn tce_pe_provenance_status(agg: &MunAggregate) -> &'static str {
    if agg.count > 0 {
        "ingested"
    } else if agg.truncated {
        "source_unavailable"
    } else {
        "measured_zero"
    }
}

/// Classifica status de proveniência e truncamento das 16 fatias (12 meses + 4 trimestres) do TCM-BA.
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
    // consulta individualmente por `Municipio`. Exige `pe_names_by_ibge.contains_key(ibge) && !truncated` no modo bulk.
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

// ============================================================================
// TCE-RS (LicitaCon ZIPs anuais 2024/2025/2026 em streaming)
// ============================================================================

pub(crate) fn extract_rs_municipality_key_from_orgao(nm_orgao: &str) -> String {
    let mut norm = normalize_pt_ascii(nm_orgao);
    for suffix in [" - rs", "/rs", " rs"] {
        if let Some(stripped) = norm.strip_suffix(suffix) {
            norm = stripped.trim().to_owned();
        }
    }
    for prefix in [
        "prefeitura municipal de ",
        "prefeitura municipal do ",
        "prefeitura municipal da ",
        "prefeitura municipal dos ",
        "prefeitura municipal das ",
        "prefeitura de ",
        "prefeitura do ",
        "prefeitura da ",
        "camara municipal de vereadores de ",
        "camara municipal de ",
        "camara municipal do ",
        "camara municipal da ",
        "camara de vereadores de ",
        "camara de vereadores do ",
        "camara de vereadores da ",
        "municipio de ",
        "municipio do ",
        "municipio da ",
        "pm de ",
        "pm do ",
        "pm da ",
        "pm dos ",
        "pm das ",
        "cm de ",
        "cm do ",
        "cm da ",
        "cm dos ",
        "cm das ",
        "pm ",
        "cm ",
    ] {
        if let Some(rest) = norm.strip_prefix(prefix) {
            return rest.trim().to_owned();
        }
    }
    norm.trim().to_owned()
}

pub(crate) fn normalize_rs_abbrev(norm: &str) -> String {
    let collapsed = norm.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut padded = format!(" {collapsed} ");
    for (abbr, full) in [
        (" cx sul ", " caxias do sul "),
        (" cxsul ", " caxias do sul "),
        (" n hamburgo ", " novo hamburgo "),
        (" nhamburgo ", " novo hamburgo "),
        (" p alegre ", " porto alegre "),
        (" palegre ", " porto alegre "),
        (" s livramento ", " santana do livramento "),
        (" slivramento ", " santana do livramento "),
        (" sta maria ", " santa maria "),
        (" stamaria ", " santa maria "),
        (" sta cruz ", " santa cruz do sul "),
        (" stacruz ", " santa cruz do sul "),
        (" s leopoldo ", " sao leopoldo "),
        (" sleopoldo ", " sao leopoldo "),
        (" p fundo ", " passo fundo "),
        (" pfundo ", " passo fundo "),
        (" r grande ", " rio grande "),
        (" rgrande ", " rio grande "),
    ] {
        if padded.contains(abbr) {
            padded = padded.replace(abbr, full);
        }
    }
    padded.trim().to_owned()
}

pub(crate) fn is_state_or_consortium_rs_orgao(nm_orgao: &str) -> bool {
    let norm = normalize_pt_ascii(nm_orgao);
    [
        "cons interm",
        "consorcio",
        "estado do rio grande",
        "secretaria da saude do rs",
        "secretaria de obras publicas",
        "banrisul",
        "brigada militar",
        "policia civil",
        "assembleia legislativa",
        "tribunal de",
        "ministerio publico",
        "defensoria publica",
        "corsan",
        "detran",
        "ipergs",
        "procergs",
        "condesus",
        "consisa",
        "cirenor",
        "comaja",
        "consim",
    ]
    .iter()
    .any(|kw| norm.contains(kw))
        || norm.starts_with("ses ")
        || norm.starts_with("bm ")
        || norm.starts_with("pc ")
        || norm.starts_with("sop ")
        || norm.starts_with("ci ")
        || norm.starts_with("cis ")
        || norm.starts_with("cisa ")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RsOrgaoResolution<'a> {
    Municipality(&'a str),
    StateOrConsortium,
    Unmapped,
}

pub(crate) fn resolve_rs_municipality_tid<'a>(
    nm_orgao: &str,
    rs_tid_by_norm: &'a HashMap<String, String>,
    rs_names_sorted_desc: &[String],
) -> RsOrgaoResolution<'a> {
    let direct_key = extract_rs_municipality_key_from_orgao(nm_orgao);
    if let Some(tid) = rs_tid_by_norm.get(&direct_key) {
        return RsOrgaoResolution::Municipality(tid.as_str());
    }
    if is_state_or_consortium_rs_orgao(nm_orgao) {
        return RsOrgaoResolution::StateOrConsortium;
    }
    let norm = normalize_rs_abbrev(&normalize_pt_ascii(nm_orgao));
    if let Some(tid) = rs_tid_by_norm.get(&norm) {
        return RsOrgaoResolution::Municipality(tid.as_str());
    }
    for sep in [" de ", " do ", " da "] {
        if let Some(tail) = norm.rsplit(sep).next() {
            let trimmed = tail.trim();
            if let Some(tid) = rs_tid_by_norm.get(trimmed) {
                return RsOrgaoResolution::Municipality(tid.as_str());
            }
        }
    }
    let has_mun_entity_hint = [
        "dmae", "dae", "samae", "fasc", "fas", "codeca", "ipasem", "ipam", "iprem", "fsss",
        "fhste", "fspsce", "funvers", "fund", "fundacao", "fundo", "autarquia", "prev", "rpps",
        "hospital", "municipal", "mun ", "pref", "camara", "agua", "esgoto", "saneamento",
    ]
    .iter()
    .any(|kw| norm.contains(kw));
    if has_mun_entity_hint {
        for city_norm in rs_names_sorted_desc {
            if city_norm.len() < 4 {
                continue;
            }
            if (norm == *city_norm || norm.ends_with(&format!(" {city_norm}")))
                && let Some(tid) = rs_tid_by_norm.get(city_norm)
            {
                return RsOrgaoResolution::Municipality(tid.as_str());
            }
        }
    }
    RsOrgaoResolution::Unmapped
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct TceRsMunAggregate {
    pub count: usize,
    pub total_cents: i128,
    pub valid_iso_dates: usize,
}

type TceRsMunYearAggMap = BTreeMap<(String, i64), TceRsMunAggregate>;

#[derive(Debug, Clone, Default)]
pub(crate) struct TceRsStreamSummary {
    pub aggs: TceRsMunYearAggMap,
    pub total_read: usize,
    pub mapped_rows: usize,
    pub state_or_consortium_rows: usize,
    pub unmapped_non_state_rows: usize,
}

pub(crate) fn parse_tce_rs_contract_dates(
    start_raw: Option<&str>,
    end_raw: Option<&str>,
) -> (Option<String>, Option<String>) {
    (
        start_raw.and_then(normalize_iso_date),
        end_raw.and_then(normalize_iso_date),
    )
}

#[cfg(test)]
pub(crate) fn stream_tce_rs_contrato_zip(
    zip_path: &Path,
    rs_tid_by_norm: &HashMap<String, String>,
    fallback_year: i64,
) -> StoreResult<(TceRsMunYearAggMap, usize)> {
    let summary = stream_tce_rs_contrato_zip_summary(
        zip_path,
        rs_tid_by_norm,
        &HashMap::new(),
        fallback_year,
    )?;
    Ok((summary.aggs, summary.total_read))
}

pub(crate) fn stream_tce_rs_contrato_zip_summary(
    zip_path: &Path,
    rs_tid_by_norm: &HashMap<String, String>,
    rs_tid_by_ibge7: &HashMap<String, String>,
    fallback_year: i64,
) -> StoreResult<TceRsStreamSummary> {
    let f = File::open(zip_path)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao abrir {}: {e}", zip_path.display())))?;
    let mut archive = zip::ZipArchive::new(f)
        .map_err(|e| StoreError::BadRequest(format!("ZIP TCE-RS inválido ({}): {e}", zip_path.display())))?;

    let mut rs_names_sorted_desc: Vec<String> = rs_tid_by_norm.keys().cloned().collect();
    rs_names_sorted_desc.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));

    let mut summary = TceRsStreamSummary::default();
    let mut buf = Vec::with_capacity(2048);

    for idx in 0..archive.len() {
        let entry = archive
            .by_index(idx)
            .map_err(|e| StoreError::BadRequest(format!("Erro entrada ZIP TCE-RS: {e}")))?;
        if entry.is_dir() {
            continue;
        }
        let fname = entry
            .name()
            .map_err(|e| StoreError::BadRequest(format!("Nome de entrada ZIP TCE-RS inválido: {e}")))?
            .to_ascii_lowercase();
        // Processa apenas `contrato.csv` (evita ler `pessoas.csv` ou `responsavel_con.csv` com CPFs)
        if !fname.ends_with("contrato.csv") {
            continue;
        }
        let mut reader = BufReader::with_capacity(131_072, entry);
        buf.clear();
        let hdr_len = reader
            .read_until(b'\n', &mut buf)
            .map_err(|e| StoreError::BadRequest(format!("Erro leitura header TCE-RS: {e}")))?;
        if hdr_len == 0 {
            continue;
        }
        let header_line = decode_cp1252_line(&buf);
        let delim = detect_csv_delimiter(&header_line);
        let headers: HashMap<String, usize> = parse_delimited_line(&header_line, delim)
            .into_iter()
            .enumerate()
            .map(|(i, h)| (normalize_header_key(&h), i))
            .collect();
        let i_orgao = headers.get("nm_orgao").copied();
        let i_cd_ibge = headers
            .get("cd_municipio_ibge")
            .or_else(|| headers.get("codigo_ibge"))
            .copied();
        let i_nm_mun = headers
            .get("nm_municipio")
            .or_else(|| headers.get("municipio"))
            .copied();
        let i_ano = headers.get("ano_contrato").copied();
        let i_valor = headers.get("vl_contrato").copied();
        let i_dt_ini = headers.get("dt_inicio_vigencia").copied();
        let i_dt_fim = headers.get("dt_final_vigencia").copied();
        if i_orgao.is_none() && i_cd_ibge.is_none() && i_nm_mun.is_none() {
            continue;
        }

        loop {
            buf.clear();
            let n = reader
                .read_until(b'\n', &mut buf)
                .map_err(|e| StoreError::BadRequest(format!("Erro leitura TCE-RS: {e}")))?;
            if n == 0 {
                break;
            }
            let line = decode_cp1252_line(&buf);
            if line.trim().is_empty() {
                continue;
            }
            let cols = parse_delimited_line(&line, delim);
            summary.total_read += 1;

            let tid_from_ibge = i_cd_ibge
                .and_then(|i| cols.get(i))
                .map(|s| digits_only(s))
                .filter(|d| d.len() == 7)
                .and_then(|d| rs_tid_by_ibge7.get(&d).map(String::as_str));

            let tid_from_mun_col = tid_from_ibge.or_else(|| {
                i_nm_mun
                    .and_then(|i| cols.get(i))
                    .map(|s| normalize_pt_ascii(s))
                    .and_then(|k| rs_tid_by_norm.get(&k).map(String::as_str))
            });

            let resolved = if let Some(tid) = tid_from_mun_col {
                RsOrgaoResolution::Municipality(tid)
            } else {
                let nm_orgao = i_orgao.and_then(|i| cols.get(i)).map(String::as_str).unwrap_or("");
                resolve_rs_municipality_tid(nm_orgao, rs_tid_by_norm, &rs_names_sorted_desc)
            };

            let tid = match resolved {
                RsOrgaoResolution::Municipality(t) => {
                    summary.mapped_rows += 1;
                    t
                }
                RsOrgaoResolution::StateOrConsortium => {
                    summary.state_or_consortium_rows += 1;
                    continue;
                }
                RsOrgaoResolution::Unmapped => {
                    summary.unmapped_non_state_rows += 1;
                    continue;
                }
            };

            let year = i_ano
                .and_then(|i| cols.get(i))
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(fallback_year);
            let val_cents = i_valor
                .and_then(|i| cols.get(i))
                .and_then(|s| parse_decimal_to_cents(s))
                .unwrap_or(0)
                .max(0);
            let (dt_ini, dt_fim) = parse_tce_rs_contract_dates(
                i_dt_ini.and_then(|i| cols.get(i)).map(String::as_str),
                i_dt_fim.and_then(|i| cols.get(i)).map(String::as_str),
            );
            let agg = summary.aggs.entry((tid.to_owned(), year)).or_default();
            agg.count += 1;
            agg.total_cents = agg.total_cents.saturating_add(val_cents);
            if dt_ini.is_some() || dt_fim.is_some() {
                agg.valid_iso_dates += 1;
            }
        }
    }

    Ok(summary)
}

#[cfg(test)]
pub(crate) fn persist_tce_rs_aggregates_db(
    db: &CivicSqlDb,
    combined_aggs: &TceRsMunYearAggMap,
    payload_sha: &str,
    zip_count: usize,
    current_year: i64,
    src_url: &str,
) -> StoreResult<(usize, usize)> {
    let summary = TceRsStreamSummary {
        aggs: combined_aggs.clone(),
        total_read: combined_aggs.values().map(|a| a.count).sum(),
        mapped_rows: combined_aggs.values().map(|a| a.count).sum(),
        state_or_consortium_rows: 0,
        unmapped_non_state_rows: 0,
    };
    persist_tce_rs_summary_db(db, &summary, payload_sha, zip_count, current_year, src_url)
}

pub(crate) fn persist_tce_rs_summary_db(
    db: &CivicSqlDb,
    summary: &TceRsStreamSummary,
    payload_sha: &str,
    zip_count: usize,
    current_year: i64,
    src_url: &str,
) -> StoreResult<(usize, usize)> {
    let now = utc_now_iso();
    let src_name = "TCE-RS LicitaCon — Contratos Municipais (Captura-Recaptura)";
    let mut touched_muns: HashSet<String> = HashSet::new();
    let mut mun_years: HashMap<String, BTreeMap<i64, (usize, i128)>> = HashMap::new();
    let mut indicators_upserted = 0_usize;
    let partial_gap = summary.unmapped_non_state_rows > 0
        && summary.unmapped_non_state_rows * 100 >= summary.mapped_rows.max(1) * 5;
    let has_br_rs = db
        .query_opt("SELECT 1 FROM territories WHERE id = 'br-rs'", &[])?
        .is_some();

    let indicator_prov_sql = "INSERT INTO territory_indicators (
            territory_id, metric_key, metric_value_x10000, unit, reference_year,
            source_name, source_url, is_provisional, reference_period, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
            metric_value_x10000 = EXCLUDED.metric_value_x10000,
            source_url = EXCLUDED.source_url,
            is_provisional = EXCLUDED.is_provisional,
            reference_period = EXCLUDED.reference_period,
            updated_at = EXCLUDED.updated_at";

    db.in_transaction(|tx| {
        for ((tid, yr), agg) in &summary.aggs {
            let yr_str = yr.to_string();
            let is_prov = if *yr >= current_year { 1 } else { 0 };
            if let Some(cnt_scaled) = checked_scale_metric_x10000(agg.count as f64) {
                tx.execute(
                    indicator_prov_sql,
                    &[
                        SqlParam::from(tid),
                        SqlParam::from("tce_rs_contratos_qtd"),
                        SqlParam::Int(cnt_scaled),
                        SqlParam::from("contratos"),
                        SqlParam::Int(*yr),
                        SqlParam::from(src_name),
                        SqlParam::from(src_url),
                        SqlParam::Int(is_prov),
                        SqlParam::from(&yr_str),
                        SqlParam::from(&now),
                    ],
                )?;
                indicators_upserted += 1;
            }
            if let Some(brl_scaled) = checked_cents_to_x10000(agg.total_cents) {
                tx.execute(
                    indicator_prov_sql,
                    &[
                        SqlParam::from(tid),
                        SqlParam::from("tce_rs_contratos_valor_brl"),
                        SqlParam::Int(brl_scaled),
                        SqlParam::from("BRL"),
                        SqlParam::Int(*yr),
                        SqlParam::from(src_name),
                        SqlParam::from(src_url),
                        SqlParam::Int(is_prov),
                        SqlParam::from(&yr_str),
                        SqlParam::from(&now),
                    ],
                )?;
                indicators_upserted += 1;
            }
            touched_muns.insert(tid.clone());
            let yr_entry = mun_years.entry(tid.clone()).or_default().entry(*yr).or_insert((0, 0));
            yr_entry.0 += agg.count;
            yr_entry.1 = yr_entry.1.saturating_add(agg.total_cents);
        }

        let mut global_min_yr = i64::MAX;
        let mut global_max_yr = 0_i64;
        for (tid, by_yr) in &mun_years {
            let min_yr = *by_yr.keys().next().unwrap_or(&current_year);
            let max_yr = *by_yr.keys().next_back().unwrap_or(&current_year);
            global_min_yr = global_min_yr.min(min_yr);
            global_max_yr = global_max_yr.max(max_yr);
            let tot_cnt: usize = by_yr.values().map(|(c, _)| *c).sum();
            let period_str = if min_yr == max_yr {
                format!("{max_yr}")
            } else {
                format!("{min_yr}..{max_yr}")
            };
            let breakdown: Vec<String> = by_yr
                .iter()
                .map(|(y, (c, cents))| format!("{y}={c} (R$ {}.{:02})", cents / 100, (cents % 100).abs()))
                .collect();
            let meta = ProvenanceMeta {
                source_total_records: Some(tot_cnt as i64),
                is_truncated: partial_gap,
                reference_period: Some(&period_str),
                is_provisional: max_yr >= current_year,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                tid,
                "A",
                "tce_rs_contratos",
                src_name,
                if tot_cnt > 0 { "ingested" } else { "measured_zero" },
                Some(max_yr),
                tot_cnt as i64,
                Some(src_url),
                Some(payload_sha),
                &format!(
                    "TCE-RS LicitaCon ({period_str}, {zip_count} ZIPs; lote mapeados={} estaduais/consorcios={} nao_mapeados={}): {}",
                    summary.mapped_rows,
                    summary.state_or_consortium_rows,
                    summary.unmapped_non_state_rows,
                    breakdown.join(", ")
                ),
                &now,
                &meta,
            )?;
        }

        if has_br_rs && summary.total_read > 0 {
            let st_min = if global_min_yr == i64::MAX { current_year } else { global_min_yr };
            let st_max = if global_max_yr == 0 { current_year } else { global_max_yr };
            let st_period = if st_min == st_max {
                format!("{st_max}")
            } else {
                format!("{st_min}..{st_max}")
            };
            let st_meta = ProvenanceMeta {
                source_total_records: Some(summary.total_read as i64),
                is_truncated: partial_gap,
                reference_period: Some(&st_period),
                is_provisional: st_max >= current_year,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                "br-rs",
                "A",
                "tce_rs_contratos",
                src_name,
                "ingested",
                Some(st_max),
                summary.mapped_rows as i64,
                Some(src_url),
                Some(payload_sha),
                &format!(
                    "TCE-RS estadual ({st_period}): mapeados={}, estaduais/consorcios={}, nao_mapeados={} de {} contratos.",
                    summary.mapped_rows,
                    summary.state_or_consortium_rows,
                    summary.unmapped_non_state_rows,
                    summary.total_read
                ),
                &now,
                &st_meta,
            )?;
        }
        Ok(())
    })?;

    Ok((touched_muns.len(), indicators_upserted))
}

/// Sincroniza contratos municipais do TCE-RS (LicitaCon `contrato/ano/{2024,2025,2026}.csv.zip`),
/// priorizando cache local em `data/raw/tce_rs/`.
pub async fn sync_tce_rs_db(
    db: &CivicSqlDb,
    raw_cache_dir: &Path,
    online: bool,
    years: &[i64],
) -> StoreResult<TceCapturaBatchReport> {
    db.init_schema()?;
    let target_years: Vec<i64> = if years.is_empty() {
        TCE_RS_DEFAULT_YEARS.to_vec()
    } else {
        years.to_vec()
    };

    let rs_rows = db.query_rows(
        "SELECT id, name, COALESCE(ibge_code, '') FROM territories WHERE level = 'municipality' AND parent_id = 'br-rs'",
        &[],
    )?;
    let mut rs_tid_by_norm: HashMap<String, String> = HashMap::new();
    let mut rs_tid_by_ibge7: HashMap<String, String> = HashMap::new();
    for r in rs_rows {
        let tid = r.get_string(0)?;
        let name = r.get_string(1)?;
        let ibge = r.get_string(2)?;
        rs_tid_by_norm.insert(normalize_pt_ascii(&name), tid.clone());
        let d = digits_only(&ibge);
        if d.len() == 7 {
            rs_tid_by_ibge7.insert(d, tid);
        }
    }

    if rs_tid_by_norm.is_empty() {
        return Ok(TceCapturaBatchReport {
            tribunal: String::from("TCE-RS"),
            year: *target_years.last().unwrap_or(&2026),
            status: String::from("source_unavailable"),
            municipalities_checked: 0,
            municipalities_ingested: 0,
            indicators_upserted: 0,
            total_records_read: 0,
            detail: String::from("Sem municípios do RS cadastrados em territories."),
        });
    }

    let cache_dir = source_cache_dir(raw_cache_dir, "tce_rs");
    std::fs::create_dir_all(&cache_dir)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao criar cache TCE-RS: {e}")))?;
    let client = if online {
        build_http_client(300).ok()
    } else {
        None
    };

    let mut combined_summary = TceRsStreamSummary::default();
    let mut zip_paths: Vec<PathBuf> = Vec::new();

    for &yr in &target_years {
        let dest = cache_dir.join(format!("{yr}.csv.zip"));
        let url = format!("{TCE_RS_CONTRATO_YEAR_BASE}/{yr}.csv.zip");
        if !is_valid_zip_file(&dest) {
            let Some(ref cli) = client else {
                continue;
            };
            if stream_download_to_cache(cli, &[url.as_str()], &dest)
                .await
                .is_err()
                || !is_valid_zip_file(&dest)
            {
                let _ = std::fs::remove_file(&dest);
                continue;
            }
        }
        zip_paths.push(dest.clone());
        if let Ok(yr_sum) = stream_tce_rs_contrato_zip_summary(
            &dest,
            &rs_tid_by_norm,
            &rs_tid_by_ibge7,
            yr,
        ) {
            combined_summary.total_read += yr_sum.total_read;
            combined_summary.mapped_rows += yr_sum.mapped_rows;
            combined_summary.state_or_consortium_rows += yr_sum.state_or_consortium_rows;
            combined_summary.unmapped_non_state_rows += yr_sum.unmapped_non_state_rows;
            for ((tid, rec_yr), agg) in yr_sum.aggs {
                let e = combined_summary.aggs.entry((tid, rec_yr)).or_default();
                e.count += agg.count;
                e.total_cents = e.total_cents.saturating_add(agg.total_cents);
                e.valid_iso_dates += agg.valid_iso_dates;
            }
        }
    }

    if zip_paths.is_empty() {
        return Ok(TceCapturaBatchReport {
            tribunal: String::from("TCE-RS"),
            year: *target_years.last().unwrap_or(&2026),
            status: String::from("source_unavailable"),
            municipalities_checked: rs_tid_by_norm.len(),
            municipalities_ingested: 0,
            indicators_upserted: 0,
            total_records_read: 0,
            detail: String::from("ZIPs LicitaCon TCE-RS ausentes no cache local e download indisponível."),
        });
    }

    let payload_sha = hash_multiple_files(&zip_paths)
        .unwrap_or_else(|_| sha256_hex(b"tce_rs_licitacon"));
    let current_year = i64::from(Utc::now().year());
    let src_url = format!("{TCE_RS_CONTRATO_YEAR_BASE}/2024.csv.zip");
    let (muns_ingested, indicators_upserted) = persist_tce_rs_summary_db(
        db,
        &combined_summary,
        &payload_sha,
        zip_paths.len(),
        current_year,
        &src_url,
    )?;

    Ok(TceCapturaBatchReport {
        tribunal: String::from("TCE-RS"),
        year: *target_years.last().unwrap_or(&2026),
        status: String::from("ingested"),
        municipalities_checked: rs_tid_by_norm.len(),
        municipalities_ingested: muns_ingested,
        indicators_upserted,
        total_records_read: combined_summary.total_read,
        detail: format!(
            "TCE-RS LicitaCon: {muns_ingested} municípios RS ingeridos (mapeados={}, estaduais/consorcios={}, nao_mapeados={} de {} contratos em {} ZIPs).",
            combined_summary.mapped_rows,
            combined_summary.state_or_consortium_rows,
            combined_summary.unmapped_non_state_rows,
            combined_summary.total_read,
            zip_paths.len()
        ),
    })
}

// ============================================================================
// TCE-CE SIM (`municipios.json` com `geoibgeId` & `licitacoes.json`)
// ============================================================================

/// Faz parsing de `municipios.json` do TCE-CE SIM retornando mapa `geoibgeId (IBGE 7) -> codigo_municipio`.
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

/// Faz parsing de `licitacoes.json` do TCE-CE SIM (Zero-PII: descarta CPFs e nomes de gestores).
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

// ============================================================================
// TCM-BA (OpenAPI `/api/referencia/*`, `/api/licitacao`, `/api/despesa`)
// ============================================================================

/// Faz parsing de `/api/referencia/municipios-tcm` e `/api/referencia/entidades-por-municipio`,
/// retornando mapa `normalize_pt_ascii(nome_municipio) -> id_unidade_prefeitura`.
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

/// Faz parsing de `/api/licitacao` do TCM-BA retornando `(qtd, valor_total_brl)`.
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

/// Faz parsing de `/api/despesa` (`despesa=E`) do TCM-BA (Zero-PII: descarta `credor` imediatamente).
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

        // 1. Licitações por mês (contabilizando fatias com falha para sinalizar truncamento)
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

        // 2. Despesas/Empenhos por trimestre (`dd/MM/yyyy`)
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
        let (sp_cnt, sp_cents) = parse_tce_sp_despesas(sp_desp).expect("parse tce sp");
        assert_eq!(sp_cnt, 1);
        assert_eq!(sp_cents, 1_050_000);

        // Regressões Cap. 91 T6: JSON inválido retorna Err, variantes "de empenho" e saldo líquido negativo em i128
        assert!(parse_tce_sp_despesas(b"{not-json").is_err());
        let sp_variantes = r#"[
            {"evento":"Empenhado","vl_despesa":"100,00"},
            {"evento":"Reforço de Empenho","vl_despesa":"50,25"},
            {"evento":"Anulação de Empenho","vl_despesa":"200,50"}
        ]"#.as_bytes();
        let (cnt_v, cents_v) = parse_tce_sp_despesas(sp_variantes).expect("parse variantes");
        assert_eq!(cnt_v, 1);
        assert_eq!(cents_v, -5_025);

        // Verifica que INDICATOR_UPSERT_SQL atualiza is_provisional em ON CONFLICT DO UPDATE
        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', '2026-01-01T00:00:00Z'),
                        ('br-sp', 'br', 'state', 'São Paulo', '2026-01-01T00:00:00Z'),
                        ('br-sp-recife', 'br-sp', 'municipality', 'Teste', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                INDICATOR_UPSERT_SQL,
                &[
                    SqlParam::from("br-sp-recife"),
                    SqlParam::from("tce_sp_despesas_qtd"),
                    SqlParam::Int(10_000),
                    SqlParam::from("empenhos"),
                    SqlParam::Int(2025),
                    SqlParam::from("TCE-SP"),
                    SqlParam::from("https://tce"),
                    SqlParam::Int(0),
                    SqlParam::from("2025"),
                    SqlParam::from("2026-01-01T00:00:00Z"),
                ],
            )?;
            tx.execute(
                INDICATOR_UPSERT_SQL,
                &[
                    SqlParam::from("br-sp-recife"),
                    SqlParam::from("tce_sp_despesas_qtd"),
                    SqlParam::Int(20_000),
                    SqlParam::from("empenhos"),
                    SqlParam::Int(2025),
                    SqlParam::from("TCE-SP"),
                    SqlParam::from("https://tce"),
                    SqlParam::Int(1),
                    SqlParam::from("2025"),
                    SqlParam::from("2026-01-02T00:00:00Z"),
                ],
            )?;
            Ok(())
        }).expect("upsert");
        let prov: i64 = db.query_opt(
            "SELECT is_provisional FROM territory_indicators WHERE territory_id = 'br-sp-recife' AND metric_key = 'tce_sp_despesas_qtd'",
            &[],
        ).unwrap().unwrap().get_i64(0).unwrap();
        assert_eq!(prov, 1);
    }

    #[test]
    fn parses_tce_rs_streaming_tce_ce_and_tcm_ba_zero_pii() {
        use std::io::Write;
        // 1. TCE-RS LicitaCon ZIP streaming
        let tmp_dir = std::env::temp_dir().join(format!("capiba-tce-rs-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).expect("mkdir");
        let zip_path = tmp_dir.join("2024.csv.zip");
        let csv_content = "\
CD_ORGAO,NM_ORGAO,NR_LICITACAO,ANO_LICITACAO,CD_TIPO_MODALIDADE,NR_CONTRATO,ANO_CONTRATO,TP_INSTRUMENTO,NR_PROCESSO,ANO_PROCESSO,TP_DOCUMENTO,NR_DOCUMENTO,DT_INICIO_VIGENCIA,DT_FINAL_VIGENCIA,VL_CONTRATO\n\
54001,PM DE PORTO ALEGRE,1,2024,PRD,1,2024,C,01,2024,J,07203215000159,2024-03-01,2024-12-31,12500.50\n\
54002,CM DE PARAI,2,2024,PRI,2,2024,C,02,2024,F,12345678901,2024-04-01,2024-12-31,3500.00\n";
        {
            let f = File::create(&zip_path).expect("zip");
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file("contrato.csv", zip::write::SimpleFileOptions::default())
                .expect("start");
            zw.write_all(csv_content.as_bytes()).expect("write");
            zw.finish().expect("finish");
        }
        let mut rs_map = HashMap::new();
        rs_map.insert(String::from("porto alegre"), String::from("br-rs-porto-alegre"));
        rs_map.insert(String::from("parai"), String::from("br-rs-parai"));
        let (rs_agg, rs_read) = stream_tce_rs_contrato_zip(&zip_path, &rs_map, 2024).expect("rs");
        assert_eq!(rs_read, 2);
        assert_eq!(
            rs_agg.get(&(String::from("br-rs-porto-alegre"), 2024)).map(|a| (a.count, a.total_cents, a.valid_iso_dates)),
            Some((1, 1_250_050, 1))
        );
        assert_eq!(
            rs_agg.get(&(String::from("br-rs-parai"), 2024)).map(|a| (a.count, a.total_cents)),
            Some((1, 350_000))
        );
        assert_eq!(
            parse_tce_rs_contract_dates(Some("01/03/2024"), Some("2024-12-31T00:00:00Z")),
            (Some(String::from("2024-03-01")), Some(String::from("2024-12-31")))
        );

        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                        ('br-rs', 'br', 'state', 'Rio Grande do Sul', '43', '2026-01-01T00:00:00Z'),
                        ('br-rs-parai', 'br-rs', 'municipality', 'Paraí', '4314001', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");
        let mut multi_aggs = TceRsMunYearAggMap::new();
        multi_aggs.insert(
            (String::from("br-rs-parai"), 2024),
            TceRsMunAggregate { count: 2, total_cents: 100_050, valid_iso_dates: 2 },
        );
        multi_aggs.insert(
            (String::from("br-rs-parai"), 2026),
            TceRsMunAggregate { count: 3, total_cents: 250_025, valid_iso_dates: 3 },
        );
        persist_tce_rs_aggregates_db(
            &db,
            &multi_aggs,
            &sha256_hex(b"rs-multi"),
            2,
            2026,
            TCE_RS_CONTRATO_YEAR_BASE,
        )
        .expect("persist rs");
        let prov = db
            .query_rows(
                "SELECT reference_year, reference_period, records_count, detail FROM territory_data_provenance WHERE territory_id = 'br-rs-parai' AND source_code = 'tce_rs_contratos'",
                &[],
            )
            .expect("prov");
        assert_eq!(prov[0].get_i64(0).unwrap(), 2026);
        assert_eq!(prov[0].get_string(1).unwrap(), "2024..2026");
        assert_eq!(prov[0].get_i64(2).unwrap(), 5);
        let notes = prov[0].get_string(3).unwrap();
        assert!(notes.contains("2024=2 (R$ 1000.50)"));
        assert!(notes.contains("2026=3 (R$ 2500.25)"));

        let _ = std::fs::remove_dir_all(&tmp_dir);

        // 2. TCE-CE SIM
        let ce_muns = parse_tce_ce_municipios(
            br#"{"rsp":{"_content":[{"codigo_municipio":"002","nome_municipio":"ABAIARA","geoibgeId":"2300101"}]}}"#,
        );
        assert_eq!(ce_muns.get("2300101").map(String::as_str), Some("002"));
        let (ce_cnt, ce_brl, _) = parse_tce_ce_licitacoes(
            br#"{"rsp":{"_content":[{"numero_licitacao":"DL-1","cpf_gestor":"00011122233","valor_orcado_estimado":"26000.50"}]}}"#,
        )
        .expect("ce lic");
        assert_eq!(ce_cnt, 1);
        assert!((ce_brl - 26_000.50).abs() < 0.01);

        // 3. TCM-BA
        let ba_ents = parse_tcm_ba_entity_map(
            br#"[{"nm_mun":"SALVADOR","cd_sappe":"334"}]"#,
            Some(r#"[{"idUnidadeJurisdicionada":1,"nm_Unidade":"Prefeitura Municipal de ABAÍRA"}]"#.as_bytes()),
        );
        assert_eq!(ba_ents.get("salvador").map(String::as_str), Some("334"));
        assert_eq!(ba_ents.get("abaira").map(String::as_str), Some("1"));
        let (ba_lic_cnt, ba_lic_val) =
            parse_tcm_ba_licitacoes(br#"[{"cdUnidade":334,"vlProcessoAquisicao":1002229.78}]"#)
                .expect("ba lic");
        assert_eq!(ba_lic_cnt, 1);
        assert!((ba_lic_val - 1_002_229.78).abs() < 0.01);
        let (ba_emp_cnt, ba_emp_val) = parse_tcm_ba_despesas(
            br#"[{"empenho":"1020001","credor":"PESSOA FISICA","valor":10494.0}]"#,
        )
        .expect("ba emp");
        assert_eq!(ba_emp_cnt, 1);
        assert!((ba_emp_val - 10_494.0).abs() < 0.01);
    }

    #[test]
    fn tce_rs_resolves_autarquias_fundos_rpps_and_tce_ce_truncates_partial_pages() {
        let mut rs_map = HashMap::new();
        rs_map.insert(String::from("porto alegre"), String::from("br-rs-porto-alegre"));
        rs_map.insert(String::from("caxias do sul"), String::from("br-rs-caxias-do-sul"));
        rs_map.insert(String::from("novo hamburgo"), String::from("br-rs-novo-hamburgo"));
        rs_map.insert(String::from("sapucaia do sul"), String::from("br-rs-sapucaia-do-sul"));
        let mut sorted: Vec<String> = rs_map.keys().cloned().collect();
        sorted.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));

        assert_eq!(
            resolve_rs_municipality_tid(
                "DMAE - DEP. MUNICIPAL DE ÁGUA E ESGOTOS - PORTO ALEGRE",
                &rs_map,
                &sorted,
            ),
            RsOrgaoResolution::Municipality("br-rs-porto-alegre")
        );
        assert_eq!(
            resolve_rs_municipality_tid(
                "SAMAE - SERVIÇO AUTÔN. MUN. DE ÁGUA E ESGOTO - CX.SUL",
                &rs_map,
                &sorted,
            ),
            RsOrgaoResolution::Municipality("br-rs-caxias-do-sul")
        );
        assert_eq!(
            resolve_rs_municipality_tid(
                "IPASEM - INST. DE PREV. E ASSIST. DOS SERV. MUNIC. DE N. HAMBURGO",
                &rs_map,
                &sorted,
            ),
            RsOrgaoResolution::Municipality("br-rs-novo-hamburgo")
        );
        assert_eq!(
            resolve_rs_municipality_tid(
                "FSSS - FUNDAÇÃO DE SAUDE SAPUCAIA DO SUL",
                &rs_map,
                &sorted,
            ),
            RsOrgaoResolution::Municipality("br-rs-sapucaia-do-sul")
        );
        assert_eq!(
            resolve_rs_municipality_tid("SES - SECRETARIA DA SAÚDE DO RS", &rs_map, &sorted),
            RsOrgaoResolution::StateOrConsortium
        );
        assert_eq!(
            resolve_rs_municipality_tid("CI-CS - CONS. INTERM. - CI - CENTRO SUL", &rs_map, &sorted),
            RsOrgaoResolution::StateOrConsortium
        );
        assert!(!should_mark_tce_ce_page_truncated(0));
        assert!(should_mark_tce_ce_page_truncated(1));
    }

    #[test]
    fn tce_pe_and_tcm_ba_block_measured_zero_when_truncated_and_keep_empty_ano_contrato() {
        // TCE-PE mantém aceitação de AnoContrato vazio e propaga truncamento
        let pe_payload = br#"{"resposta":{"conteudo":[{"Municipio":"SAO CAITANO","Valor":"1500,50"}]}}"#;
        let (by_mun, raw_len, trunc) = parse_tce_pe_contracts_by_mun(pe_payload, 2025);
        assert_eq!(raw_len, 1);
        assert!(!trunc);
        assert_eq!(by_mun.get("sao caitano").map(|a| a.count), Some(1));

        let trunc_zero = MunAggregate {
            count: 0,
            total_brl: 0.0,
            truncated: true,
        };
        assert_eq!(tce_pe_provenance_status(&trunc_zero), "source_unavailable");
        assert_eq!(
            tce_pe_provenance_status(&MunAggregate::default()),
            "measured_zero"
        );

        // TCM-BA: se qualquer fatia mensal/trimestral falhar (`failed_slices > 0`), `is_truncated = true`
        // e `mun_total_recs == 0` é bloqueado de emitir `measured_zero`.
        assert_eq!(tcm_ba_slice_status(0, 15), ("source_unavailable", true));
        assert_eq!(tcm_ba_slice_status(4, 3), ("ingested", true));
        assert_eq!(tcm_ba_slice_status(0, 0), ("measured_zero", false));
    }
}
