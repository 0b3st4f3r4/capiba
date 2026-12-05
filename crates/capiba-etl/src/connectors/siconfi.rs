//! Conector Oficial SICONFI / Tesouro Nacional (Eixo A — Execução LOA DCA Anexo I-E
//! e catálogo oficial `/tt/entes` de CNPJs municipais com cache em memória).

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::bairro_match::find_managing_authority_for_domain_db;
use crate::common::csv::digits_only;
use crate::common::hash::sha256_hex;
use crate::common::http::{build_http_client, get_bytes_with_retry};
use crate::common::provenance::{OfficialFetchOutcome, record_outcome_provenance_db};

const SICONFI_DCA_BASE: &str = "https://apidatalake.tesouro.gov.br/ords/siconfi/tt/dca";
pub const SICONFI_ENTES_URL: &str = "https://apidatalake.tesouro.gov.br/ords/siconfi/tt/entes";

static SICONFI_MUNICIPAL_CNPJS: OnceLock<Mutex<Option<HashMap<String, String>>>> = OnceLock::new();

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

/// Retorna `true` quando o código IBGE pertence ao Distrito Federal (`5300108` / prefixo `53`),
/// ente federativo híbrido sem esfera municipal (CF/88 art. 32).
pub fn is_distrito_federal_ibge(ibge_code: &str) -> bool {
    let trimmed = ibge_code.trim();
    trimmed == "5300108" || (trimmed.len() == 7 && trimmed.starts_with("53"))
}

/// Interpreta o payload JSON do endpoint SICONFI DCA-Anexo I-E para um exercício fiscal.
pub(crate) fn parse_siconfi_dca_rows(raw_bytes: &[u8], year: i64) -> Result<Vec<SiconfiLoaRow>, String> {
    let val = serde_json::from_slice::<Value>(raw_bytes)
        .map_err(|e| format!("JSON inválido do SICONFI: {e}"))?;
    let Some(items) = val.get("items").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    if items.is_empty() {
        return Ok(Vec::new());
    }

    let mapping: &[(&str, &str, &str)] = &[
        ("12 - ", "educacao", "12"),
        ("10 - ", "saude", "10"),
        ("08 - ", "assistencia_social", "08"),
        ("14 - ", "infancia_juventude", "14"),
        ("13 - ", "cultura_esporte_lazer", "13"),
        ("15 - ", "infraestrutura_saneamento_habitacao", "15"),
        ("06 - ", "seguranca_ordem_publica", "06"),
        ("18 - ", "meio_ambiente_defesa_civil", "18"),
        ("26 - ", "mobilidade_transporte", "26"),
        ("04 - ", "orcamento_integridade_administracao", "04"),
    ];

    let mut by_fn: HashMap<&str, (i64, i64, i64)> = HashMap::new();
    for it in items {
        let conta = it.get("conta").and_then(Value::as_str).unwrap_or("");
        let coluna = it.get("coluna").and_then(Value::as_str).unwrap_or("");
        let valor_reais = it.get("valor").and_then(Value::as_f64).unwrap_or(0.0);
        if valor_reais <= 0.0 {
            continue;
        }
        let cents = (valor_reais * 100.0).round() as i64;
        for &(prefix, _dom, code) in mapping {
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
    for &(_prefix, dom, code) in mapping {
        if let Some(&(emp, liq, pag)) = by_fn.get(code)
            && emp > 0
        {
            rows.push(SiconfiLoaRow {
                policy_domain_code: dom,
                loa_function_code: code,
                fiscal_year: year,
                authorized_cents: emp, // SICONFI DCA-Anexo I-E publica Empenhado/Liquidado/Pago (sem inventar dotação)
                committed_cents: emp,
                liquidated_cents: liq.max(0),
                paid_cents: pag.max(0),
            });
        }
    }
    Ok(rows)
}

/// Busca execução orçamentária LOA real por função no Tesouro Nacional (SICONFI DCA-Anexo I-E).
///
/// - Distrito Federal (`br-df-brasilia` / `5300108` / UF `"DF"`): retorna `Inapplicable` (não há DCA municipal);
/// - Município com resposta HTTP 200 e 0 declarações DCA em 2024/2023/2022: retorna `EntityOmissionVerified`.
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiconfiBatchReport {
    pub municipalities_checked: usize,
    pub municipalities_ingested: usize,
    pub municipalities_inapplicable: usize,
    pub municipalities_omission_verified: usize,
    pub municipalities_unavailable: usize,
    pub loa_rows_upserted: usize,
}

pub fn persist_siconfi_loa_rows_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    items: &[SiconfiLoaRow],
    source_url: &str,
    now: &str,
) -> StoreResult<usize> {
    let upsert_loa_sql = "INSERT INTO budget_execution_loa (
            territory_id, authority_unit_id, policy_domain_code, fiscal_year,
            loa_function_code, authorized_cents, committed_cents, liquidated_cents,
            paid_cents, source_name, source_url, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9,
                   'Tesouro Nacional — SICONFI (DCA-Anexo I-E Oficial)', ?10, ?11)
         ON CONFLICT(territory_id, policy_domain_code, fiscal_year, source_name) DO UPDATE SET
            authority_unit_id = EXCLUDED.authority_unit_id,
            loa_function_code = EXCLUDED.loa_function_code,
            authorized_cents = EXCLUDED.authorized_cents,
            committed_cents = EXCLUDED.committed_cents,
            liquidated_cents = EXCLUDED.liquidated_cents,
            paid_cents = EXCLUDED.paid_cents,
            updated_at = EXCLUDED.updated_at";
    let mut cnt = 0_usize;
    for l in items {
        let auth_id = find_managing_authority_for_domain_db(tx, mun_tid, l.policy_domain_code);
        tx.execute(
            upsert_loa_sql,
            &[
                SqlParam::from(mun_tid),
                SqlParam::from(auth_id),
                SqlParam::from(l.policy_domain_code),
                SqlParam::Int(l.fiscal_year),
                SqlParam::from(l.loa_function_code),
                SqlParam::Int(l.authorized_cents),
                SqlParam::Int(l.committed_cents),
                SqlParam::Int(l.liquidated_cents),
                SqlParam::Int(l.paid_cents),
                SqlParam::from(source_url),
                SqlParam::from(now),
            ],
        )?;
        cnt += 1;
    }
    Ok(cnt)
}

/// Sincroniza em lote a execução orçamentária LOA (`DCA-Anexo I-E` 2024/2023/2022) para os
/// municípios ativos (ou filtrados por `uf_filter`/`limit`).
pub async fn sync_siconfi_batch_db(
    db: &CivicSqlDb,
    online: bool,
    uf_filter: Option<&str>,
    limit: Option<usize>,
) -> StoreResult<SiconfiBatchReport> {
    db.init_schema()?;
    let uf_parent = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| format!("br-{}", u.to_lowercase()));
    let targets: Vec<(String, String)> = if let Some(ref pid) = uf_parent {
        db.query_rows(
            "SELECT DISTINCT m.id, m.ibge_code
             FROM authority_territories at
             JOIN territories m ON m.id = at.territory_id
             WHERE m.level = 'municipality' AND m.ibge_code IS NOT NULL AND length(m.ibge_code) = 7
               AND m.parent_id = ?1
             ORDER BY m.id ASC",
            &[SqlParam::from(pid)],
        )?
    } else {
        db.query_rows(
            "SELECT DISTINCT m.id, m.ibge_code
             FROM authority_territories at
             JOIN territories m ON m.id = at.territory_id
             WHERE m.level = 'municipality' AND m.ibge_code IS NOT NULL AND length(m.ibge_code) = 7
             ORDER BY m.id ASC",
            &[],
        )?
    }
    .into_iter()
    .map(|r| Ok((r.get_string(0)?, r.get_string(1)?)))
    .collect::<StoreResult<Vec<_>>>()?;

    let selected: Vec<(String, String)> = match limit {
        Some(n) if n > 0 => targets.into_iter().take(n).collect(),
        _ => targets,
    };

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


/// Carrega (com cache em memória por processo) o mapa oficial `codigo_ibge_7 -> cnpj_14` de todos os
/// 5.570 municípios brasileiros publicado pelo Tesouro Nacional (`SICONFI /tt/entes`).
pub async fn get_siconfi_municipal_cnpj_map() -> Option<HashMap<String, String>> {
    let lock = SICONFI_MUNICIPAL_CNPJS.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = lock.lock()
        && let Some(ref map) = *guard
    {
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

    if !map.is_empty()
        && let Ok(mut guard) = lock.lock()
    {
        *guard = Some(map.clone());
    }
    (!map.is_empty()).then_some(map)
}

/// Carrega (com cache em memória por processo) o CNPJ oficial de 14 dígitos de um município
/// (`SICONFI /tt/entes`).
pub async fn get_siconfi_municipal_cnpj(ibge_code: &str) -> Option<String> {
    let map = get_siconfi_municipal_cnpj_map().await?;
    map.get(ibge_code).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn distrito_federal_returns_inapplicable_without_omission() {
        assert!(is_distrito_federal_ibge("5300108"));
        assert!(!is_distrito_federal_ibge("2611606"));

        let out = fetch_siconfi_loa("5300108", false).await;
        assert!(
            matches!(out, OfficialFetchOutcome::Inapplicable { .. }),
            "DF municipal DCA must be Inapplicable, got {out:?}"
        );

        let mun_offline = fetch_siconfi_loa("2611606", false).await;
        assert!(matches!(
            mun_offline,
            OfficialFetchOutcome::SourceUnavailable { .. }
        ));
    }

    #[test]
    fn parses_siconfi_dca_payload_empty_vs_populated() {
        let empty_rows = parse_siconfi_dca_rows(br#"{"items":[]}"#, 2023).expect("empty parse");
        assert!(empty_rows.is_empty());

        let populated = r#"{
            "items": [
                {"conta": "12 - Educação", "coluna": "Despesas Empenhadas", "valor": 1000.50},
                {"conta": "12 - Educação", "coluna": "Despesas Liquidadas", "valor": 900.25},
                {"conta": "12 - Educação", "coluna": "Despesas Pagas", "valor": 850.00}
            ]
        }"#
        .as_bytes();
        let rows = parse_siconfi_dca_rows(populated, 2023).expect("populated parse");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].policy_domain_code, "educacao");
        assert_eq!(rows[0].committed_cents, 100_050);
        assert_eq!(rows[0].liquidated_cents, 90_025);
        assert_eq!(rows[0].paid_cents, 85_000);
    }
}

