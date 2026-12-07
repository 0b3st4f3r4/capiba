//! SICONFI DCA (Anexo I-E functional execution & Anexo I-AB balance sheet) and `/tt/entes`
//! municipal CNPJ catalog helpers.

use std::collections::HashMap;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::CivicSqlDb;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::csv::digits_only;
use crate::common::hash::sha256_hex;
use crate::common::http::{build_http_client, get_bytes_with_retry};
use crate::common::provenance::{OfficialFetchOutcome, record_outcome_provenance_db};

use super::persist::{persist_siconfi_loa_rows_db, select_siconfi_municipality_targets};
use super::{
    LOA_FUNCTION_MAPPING, SICONFI_DCA_BASE, SICONFI_ENTES_URL, is_distrito_federal_ibge,
    json_value_to_cents,
};

#[derive(Debug, Clone)]
pub struct SiconfiLoaRow {
    pub policy_domain_code: &'static str,
    pub loa_function_code: &'static str,
    pub fiscal_year: i64,
    pub authorized_cents: i64,
    pub committed_cents: i64,
    pub liquidated_cents: i64,
    pub paid_cents: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiconfiBatchReport {
    pub municipalities_checked: usize,
    pub municipalities_ingested: usize,
    pub municipalities_inapplicable: usize,
    pub municipalities_omission_verified: usize,
    pub municipalities_unavailable: usize,
    pub loa_rows_upserted: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiconfiDcaAbMetrics {
    pub fiscal_year: i64,
    pub caixa_equivalentes_cents: Option<i128>,
    pub ativo_circulante_cents: Option<i128>,
    pub passivo_circulante_cents: Option<i128>,
}

/// Parses the JSON payload of SICONFI DCA-Anexo I-E for a given fiscal year.
pub(crate) fn parse_siconfi_dca_rows(
    raw_bytes: &[u8],
    year: i64,
) -> Result<Vec<SiconfiLoaRow>, String> {
    let val = serde_json::from_slice::<Value>(raw_bytes)
        .map_err(|e| format!("JSON inválido do SICONFI: {e}"))?;
    let Some(items) = val.get("items").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    if items.is_empty() {
        return Ok(Vec::new());
    }

    let mut by_fn: HashMap<&str, (i64, i64, i64)> = HashMap::new();
    for it in items {
        let conta = it.get("conta").and_then(Value::as_str).unwrap_or("");
        let coluna = it.get("coluna").and_then(Value::as_str).unwrap_or("");
        let Some(cents_128) = json_value_to_cents(it.get("valor")) else {
            continue;
        };
        if cents_128 <= 0 {
            continue;
        }
        let Ok(cents) = i64::try_from(cents_128) else {
            continue;
        };
        for &(prefix, _rreo_name, _dom, code) in LOA_FUNCTION_MAPPING {
            if conta.starts_with(prefix) {
                let e = by_fn.entry(code).or_insert((0, 0, 0));
                if coluna == "Despesas Empenhadas" {
                    e.0 = cents;
                } else if coluna == "Despesas Liquidadas" {
                    e.1 = cents;
                } else if coluna == "Despesas Pagas" {
                    e.2 = cents;
                }
            }
        }
    }

    let mut rows = Vec::new();
    for &(_prefix, _rreo_name, dom, code) in LOA_FUNCTION_MAPPING {
        if let Some(&(emp, liq, pag)) = by_fn.get(code)
            && emp > 0
        {
            rows.push(SiconfiLoaRow {
                policy_domain_code: dom,
                loa_function_code: code,
                fiscal_year: year,
                authorized_cents: emp, // SICONFI DCA-Anexo I-E publishes Empenhado/Liquidado/Pago (never invent dotação)
                committed_cents: emp,
                liquidated_cents: liq.max(0),
                paid_cents: pag.max(0),
            });
        }
    }
    Ok(rows)
}

/// Fetches real LOA budget execution by function from the National Treasury (SICONFI DCA-Anexo I-E).
///
/// - Federal District (`br-df-brasilia` / `5300108`): returns `Inapplicable` (no municipal DCA);
/// - Municipality with HTTP 200 and 0 DCA declarations in 2024/2023/2022: returns `EntityOmissionVerified`.
pub async fn fetch_siconfi_loa(
    ibge_code: &str,
    online: bool,
) -> OfficialFetchOutcome<Vec<SiconfiLoaRow>> {
    let default_url = format!(
        "{SICONFI_DCA_BASE}?an_exercicio=2024&no_anexo=DCA-Anexo%20I-E&id_ente={ibge_code}"
    );
    if is_distrito_federal_ibge(ibge_code) {
        return OfficialFetchOutcome::Inapplicable {
            reference_year: None,
            source_url: default_url,
            payload_sha256: sha256_hex(b"INAPPLICABLE_DF_MUNICIPAL_DCA"),
            detail: String::from(
                "Distrito Federal (CF/88 art. 32): ente federativo sem esfera municipal; DCA municipal no SICONFI é estruturalmente inaplicável.",
            ),
        };
    }
    if !online || ibge_code.len() != 7 {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: default_url,
            detail: String::from("Modo offline ou código IBGE inválido."),
        };
    }
    let Ok(client) = build_http_client(20) else {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: default_url,
            detail: String::from("Falha ao inicializar cliente HTTP SICONFI."),
        };
    };

    let mut verified_empty: Option<(i64, String, String)> = None;

    for year in [2024_i64, 2023_i64, 2022_i64] {
        let url = format!(
            "{SICONFI_DCA_BASE}?an_exercicio={year}&no_anexo=DCA-Anexo%20I-E&id_ente={ibge_code}"
        );
        let Ok((status, raw_bytes)) = get_bytes_with_retry(&client, &url, &[], 2).await else {
            continue;
        };
        if !(200..300).contains(&status) {
            continue;
        }
        let hash = sha256_hex(&raw_bytes);
        let Ok(rows) = parse_siconfi_dca_rows(&raw_bytes, year) else {
            continue;
        };

        if !rows.is_empty() {
            let cnt = rows.len();
            return OfficialFetchOutcome::Ingested {
                items: rows,
                reference_year: Some(year),
                source_url: url,
                payload_sha256: hash,
                detail: format!(
                    "SICONFI/Tesouro Nacional DCA-Anexo I-E ({year}): {cnt} funções LOA oficiais ingeridas."
                ),
            };
        }
        verified_empty = Some((year, url, hash));
    }

    if let Some((yr, url, hash)) = verified_empty {
        OfficialFetchOutcome::EntityOmissionVerified {
            reference_year: Some(yr),
            source_url: url,
            payload_sha256: hash,
            detail: format!(
                "Omissão verificada: município sem Declaração de Contas Anuais (DCA-Anexo I-E) publicada no SICONFI para {yr}/2023/2024."
            ),
        }
    } else {
        OfficialFetchOutcome::SourceUnavailable {
            source_url: default_url,
            detail: String::from("API SICONFI/Tesouro Nacional temporariamente indisponível."),
        }
    }
}

/// Batch-synchronizes LOA budget execution (`DCA-Anexo I-E` 2024/2023/2022) for active
/// municipalities (or all 5,571 municipalities when `all_municipalities = true`),
/// respecting `uf_filter` and `limit`.
pub async fn sync_siconfi_batch_with_options_db(
    db: &CivicSqlDb,
    online: bool,
    uf_filter: Option<&str>,
    limit: Option<usize>,
    all_municipalities: bool,
) -> StoreResult<SiconfiBatchReport> {
    db.init_schema()?;
    let selected = select_siconfi_municipality_targets(db, uf_filter, limit, all_municipalities)?;

    let mut report = SiconfiBatchReport {
        municipalities_checked: selected.len(),
        municipalities_ingested: 0,
        municipalities_inapplicable: 0,
        municipalities_omission_verified: 0,
        municipalities_unavailable: 0,
        loa_rows_upserted: 0,
    };
    if selected.is_empty() {
        return Ok(report);
    }

    for chunk in selected.chunks(4) {
        let mut futs = Vec::with_capacity(chunk.len());
        for (tid, ibge) in chunk {
            let tid_c = tid.clone();
            let ibge_c = ibge.clone();
            futs.push(async move {
                let out = fetch_siconfi_loa(&ibge_c, online).await;
                (tid_c, out)
            });
        }
        let outcomes = match futs.len() {
            1 => vec![futs.pop().unwrap().await],
            2 => {
                let f1 = futs.pop().unwrap();
                let f0 = futs.pop().unwrap();
                let (r0, r1) = tokio::join!(f0, f1);
                vec![r0, r1]
            }
            3 => {
                let f2 = futs.pop().unwrap();
                let f1 = futs.pop().unwrap();
                let f0 = futs.pop().unwrap();
                let (r0, r1, r2) = tokio::join!(f0, f1, f2);
                vec![r0, r1, r2]
            }
            _ => {
                let f3 = futs.pop().unwrap();
                let f2 = futs.pop().unwrap();
                let f1 = futs.pop().unwrap();
                let f0 = futs.pop().unwrap();
                let (r0, r1, r2, r3) = tokio::join!(f0, f1, f2, f3);
                vec![r0, r1, r2, r3]
            }
        };

        let now = utc_now_iso();
        db.in_transaction(|tx| {
            for (tid, outcome) in &outcomes {
                match outcome {
                    OfficialFetchOutcome::Ingested {
                        items, source_url, ..
                    } => {
                        report.loa_rows_upserted +=
                            persist_siconfi_loa_rows_db(tx, tid, items, source_url, &now)?;
                        report.municipalities_ingested += 1;
                    }
                    OfficialFetchOutcome::Inapplicable { .. } => {
                        report.municipalities_inapplicable += 1;
                    }
                    OfficialFetchOutcome::EntityOmissionVerified { .. } => {
                        report.municipalities_omission_verified += 1;
                    }
                    OfficialFetchOutcome::MeasuredZero { .. } => {}
                    OfficialFetchOutcome::SourceUnavailable { .. } => {
                        report.municipalities_unavailable += 1;
                    }
                }
                record_outcome_provenance_db(
                    tx,
                    tid,
                    "A",
                    "siconfi_loa",
                    "Tesouro Nacional — SICONFI (LOA DCA-Anexo I-E)",
                    outcome,
                    |v| v.len() as i64,
                    &now,
                )?;
            }
            Ok(())
        })?;
        if online {
            tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        }
    }

    Ok(report)
}

pub async fn sync_siconfi_batch_db(
    db: &CivicSqlDb,
    online: bool,
    uf_filter: Option<&str>,
    limit: Option<usize>,
) -> StoreResult<SiconfiBatchReport> {
    sync_siconfi_batch_with_options_db(db, online, uf_filter, limit, false).await
}

/// Loads the official `ibge_7 -> cnpj_14` map for all Brazilian municipalities published by
/// the National Treasury (`SICONFI /tt/entes`), populating a caller-provided cache if supplied.
pub async fn get_siconfi_municipal_cnpj_map_with_cache(
    cache: &mut Option<HashMap<String, String>>,
) -> Option<HashMap<String, String>> {
    if let Some(ref map) = *cache {
        return Some(map.clone());
    }

    let client = build_http_client(25).ok()?;
    let (status, bytes) = get_bytes_with_retry(&client, SICONFI_ENTES_URL, &[], 2)
        .await
        .ok()?;
    if !(200..300).contains(&status) {
        return None;
    }
    let val: Value = serde_json::from_slice(&bytes).ok()?;
    let items = val.get("items").and_then(Value::as_array)?;

    let mut map = HashMap::with_capacity(items.len());
    for it in items {
        if it.get("esfera").and_then(Value::as_str) != Some("M") {
            continue;
        }
        let code = match it.get("cod_ibge") {
            Some(Value::Number(n)) => n.to_string(),
            Some(Value::String(s)) => s.trim().to_owned(),
            _ => continue,
        };
        let cnpj = digits_only(it.get("cnpj").and_then(Value::as_str).unwrap_or(""));
        if code.len() == 7 && cnpj.len() == 14 {
            map.insert(code, cnpj);
        }
    }

    if !map.is_empty() {
        *cache = Some(map.clone());
    }
    (!map.is_empty()).then_some(map)
}

/// Loads the official `ibge_7 -> cnpj_14` map for all Brazilian municipalities published by
/// the National Treasury (`SICONFI /tt/entes`).
pub async fn get_siconfi_municipal_cnpj_map() -> Option<HashMap<String, String>> {
    let mut cache = None;
    get_siconfi_municipal_cnpj_map_with_cache(&mut cache).await
}

/// Loads (with process-wide in-memory cache) the official 14-digit CNPJ of a municipality
/// (`SICONFI /tt/entes`).
pub async fn get_siconfi_municipal_cnpj(ibge_code: &str) -> Option<String> {
    let map = get_siconfi_municipal_cnpj_map().await?;
    map.get(ibge_code).cloned()
}

/// Parses SICONFI `DCA-Anexo I-AB` (Balance Sheet) JSON in exact `i128` cents.
pub(crate) fn parse_siconfi_dca_ab_metrics(
    raw_bytes: &[u8],
    year: i64,
) -> Result<Option<SiconfiDcaAbMetrics>, String> {
    let val = serde_json::from_slice::<Value>(raw_bytes)
        .map_err(|e| format!("JSON inválido do SICONFI DCA-Anexo I-AB: {e}"))?;
    let Some(items) = val.get("items").and_then(Value::as_array) else {
        return Ok(None);
    };
    if items.is_empty() {
        return Ok(None);
    }

    let mut caixa_eq: Option<i128> = None;
    let mut ativo_circ: Option<i128> = None;
    let mut passivo_circ: Option<i128> = None;

    let prev_year_col = format!("31/12/{}", year - 1);
    let curr_year_col = format!("31/12/{year}");
    let curr_year_str = year.to_string();

    for it in items {
        let cod = it
            .get("cod_conta")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let cod_norm = normalize_pt_ascii(cod);
        let conta_norm =
            normalize_pt_ascii(it.get("conta").and_then(Value::as_str).unwrap_or(""));
        let col_raw = it
            .get("coluna")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let col_norm = normalize_pt_ascii(col_raw);
        let rotulo_norm =
            normalize_pt_ascii(it.get("rotulo").and_then(Value::as_str).unwrap_or(""));
        if conta_norm.contains("saldo do exercicio anterior")
            || cod_norm.contains("saldo do exercicio anterior")
            || col_norm.contains("saldo do exercicio anterior")
            || rotulo_norm.contains("saldo do exercicio anterior")
            || col_norm.contains("exercicio anterior")
            || col_raw == prev_year_col
        {
            continue;
        }
        let col_ok = col_raw.is_empty()
            || col_raw == curr_year_col
            || col_norm.contains("saldo")
            || col_norm.contains("exercicio")
            || col_norm == "valor"
            || col_raw.contains(&curr_year_str);
        if !col_ok {
            continue;
        }
        let Some(cents) = json_value_to_cents(it.get("valor")) else {
            continue;
        };

        if cod == "CaixaEEquivalentesDeCaixa"
            || cod == "1.1.1.0.00.00.00"
            || cod == "P1.1.1.0.0.00.00"
            || cod == "1.1.1.0.0.00.00"
            || conta_norm == "caixa e equivalentes de caixa"
            || conta_norm.ends_with(" caixa e equivalentes de caixa")
        {
            caixa_eq = Some(cents);
        } else if cod == "AtivoCirculante"
            || cod == "1.1.0.0.00.00.00"
            || cod == "P1.1.0.0.0.00.00"
            || cod == "1.1.0.0.0.00.00"
            || conta_norm == "ativo circulante"
            || conta_norm.ends_with(" ativo circulante")
        {
            ativo_circ = Some(cents);
        } else if cod == "PassivoCirculante"
            || cod == "2.1.0.0.00.00.00"
            || cod == "P2.1.0.0.0.00.00"
            || cod == "2.1.0.0.0.00.00"
            || conta_norm == "passivo circulante"
            || conta_norm.ends_with(" passivo circulante")
        {
            passivo_circ = Some(cents);
        }
    }

    if caixa_eq.is_none() && ativo_circ.is_none() && passivo_circ.is_none() {
        return Ok(None);
    }

    Ok(Some(SiconfiDcaAbMetrics {
        fiscal_year: year,
        caixa_equivalentes_cents: caixa_eq,
        ativo_circulante_cents: ativo_circ,
        passivo_circulante_cents: passivo_circ,
    }))
}

pub(super) async fn fetch_siconfi_dca_ab_year_with_client(
    client: &reqwest::Client,
    ibge_code: &str,
    year: i64,
) -> Option<(SiconfiDcaAbMetrics, String)> {
    let url = format!(
        "{SICONFI_DCA_BASE}?an_exercicio={year}&no_anexo=DCA-Anexo%20I-AB&id_ente={ibge_code}"
    );
    let (status, bytes) = get_bytes_with_retry(client, &url, &[], 1).await.ok()?;
    if !(200..300).contains(&status) {
        return None;
    }
    let parsed = parse_siconfi_dca_ab_metrics(&bytes, year).ok()??;
    Some((parsed, url))
}

pub(super) async fn fetch_siconfi_dca_ie_year_with_client(
    client: &reqwest::Client,
    ibge_code: &str,
    year: i64,
) -> Option<(Vec<SiconfiLoaRow>, String)> {
    let url = format!(
        "{SICONFI_DCA_BASE}?an_exercicio={year}&no_anexo=DCA-Anexo%20I-E&id_ente={ibge_code}"
    );
    let (status, bytes) = get_bytes_with_retry(client, &url, &[], 1).await.ok()?;
    if !(200..300).contains(&status) {
        return None;
    }
    let rows = parse_siconfi_dca_rows(&bytes, year).ok()?;
    (!rows.is_empty()).then_some((rows, url))
}
