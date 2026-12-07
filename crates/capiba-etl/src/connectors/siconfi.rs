//! Conector Oficial SICONFI / Tesouro Nacional (Eixo A — Execução LOA DCA Anexo I-E,
//! RREO Anexos 01/02 multi-ano 2019–2025 com `budget_basis='loa_authorized'`, RGF,
//! Transferências Constitucionais/FUNDEB via CKAN + `tabmun.csv`, e catálogo `/tt/entes`).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use chrono::{Datelike, Days, NaiveDate};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::neighborhood_match::find_managing_authority_for_domain_db;
use crate::common::csv::{
    decode_latin1_or_utf8, detect_csv_delimiter, digits_only, normalize_header_key,
    parse_delimited_line,
};
use crate::common::hash::{hash_multiple_files, sha256_hex};
use crate::common::http::{
    build_http_client, get_bytes_with_retry, source_cache_dir, stream_download_to_cache,
};
use crate::common::provenance::{
    OfficialFetchOutcome, record_outcome_provenance_db, record_outcome_provenance_with_meta_db,
};
use crate::common::{
    checked_cents_to_x10000, checked_scale_metric_x10000, normalize_iso_date,
    parse_decimal_to_cents,
};

const SICONFI_DCA_BASE: &str = "https://apidatalake.tesouro.gov.br/ords/siconfi/tt/dca";
pub const SICONFI_RREO_BASE: &str = "https://apidatalake.tesouro.gov.br/ords/siconfi/tt/rreo";
pub const SICONFI_RGF_BASE: &str = "https://apidatalake.tesouro.gov.br/ords/siconfi/tt/rgf";
pub const SICONFI_ENTES_URL: &str = "https://apidatalake.tesouro.gov.br/ords/siconfi/tt/entes";
pub const SICONFI_EXTRATO_ENTREGAS_URL: &str =
    "https://apidatalake.tesouro.gov.br/ords/siconfi/tt/extrato_entregas";

pub const TESOURO_CKAN_PACKAGE_SHOW: &str =
    "https://www.tesourotransparente.gov.br/ckan/api/3/action/package_show";
pub const TABMUN_FALLBACK_URL: &str =
    "https://www.tesourotransparente.gov.br/ckan/dataset/abb968cb-3710-4f85-89cf-875c91b9c7f6/resource/eebb3bc6-9eea-4496-8bcf-304f33155282/download/tabmun.csv";
pub const FUNDEB_FALLBACK_URL: &str =
    "https://www.tesourotransparente.gov.br/ckan/dataset/3b5a779d-78f5-4602-a6b7-23ece6d60f27/resource/18d5b0ae-8037-461e-8685-3f0d7752a287/download/fundeb-por-municipio.csv";
pub const FPM_FALLBACK_URL: &str =
    "https://www.tesourotransparente.gov.br/ckan/dataset/3b5a779d-78f5-4602-a6b7-23ece6d60f27/resource/d69ff32a-6681-4114-81f0-233bb6b17f58/download/fpm-por-municipio.csv";
pub const TRANSF_MENSAL_FALLBACK_URL: &str =
    "https://www.tesourotransparente.gov.br/ckan/dataset/af4e7c47-2132-4d9a-bd7c-34e28a210b03/resource/63b5f470-135f-4431-9158-ca8b7a43f61b/download/transferenciamensalmunicipios202610.csv.csv";

pub const DEFAULT_RREO_YEARS: &[i64] = &[2019, 2020, 2021, 2022, 2023, 2024, 2025];

static SICONFI_MUNICIPAL_CNPJS: OnceLock<Mutex<Option<HashMap<String, String>>>> = OnceLock::new();

/// Mapeamento unificado das 10 funções LOA do Capiba (`prefixo DCA`, `nome RREO-02 normalizado`,
/// `policy_domain_code`, `loa_function_code`).
const LOA_FUNCTION_MAPPING: &[(&str, &str, &str, &str)] = &[
    ("12 - ", "educacao", "educacao", "12"),
    ("10 - ", "saude", "saude", "10"),
    ("08 - ", "assistencia social", "assistencia_social", "08"),
    ("14 - ", "direitos da cidadania", "infancia_juventude", "14"),
    ("13 - ", "cultura", "cultura_esporte_lazer", "13"),
    ("15 - ", "urbanismo", "infraestrutura_saneamento_habitacao", "15"),
    ("06 - ", "seguranca publica", "seguranca_ordem_publica", "06"),
    ("18 - ", "gestao ambiental", "meio_ambiente_defesa_civil", "18"),
    ("26 - ", "transporte", "mobilidade_transporte", "26"),
    ("04 - ", "administracao", "orcamento_integridade_administracao", "04"),
];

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
            paid_cents, source_name, source_url, reference_period, is_provisional,
            budget_basis, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9,
                   'Tesouro Nacional — SICONFI (DCA-Anexo I-E Oficial)', ?10, ?11, 0,
                   'dca_committed', ?12)
         ON CONFLICT(territory_id, policy_domain_code, fiscal_year, source_name) DO UPDATE SET
            authority_unit_id = EXCLUDED.authority_unit_id,
            loa_function_code = EXCLUDED.loa_function_code,
            authorized_cents = EXCLUDED.authorized_cents,
            committed_cents = EXCLUDED.committed_cents,
            liquidated_cents = EXCLUDED.liquidated_cents,
            paid_cents = EXCLUDED.paid_cents,
            reference_period = EXCLUDED.reference_period,
            is_provisional = 0,
            budget_basis = 'dca_committed',
            updated_at = EXCLUDED.updated_at";
    let mut cnt = 0_usize;
    for l in items {
        let dca_ref_period = l.fiscal_year.to_string();
        // Se RREO (`budget_basis='loa_authorized'`) já existir para este domínio/ano,
        // apenas enriquece `paid_cents` sem duplicar linha em `SUM(authorized_cents)`.
        let has_loa_auth = tx
            .query_opt(
                "SELECT EXISTS(
                    SELECT 1 FROM budget_execution_loa
                    WHERE territory_id = ?1 AND policy_domain_code = ?2
                      AND fiscal_year = ?3 AND budget_basis = 'loa_authorized'
                )",
                &[
                    SqlParam::from(mun_tid),
                    SqlParam::from(l.policy_domain_code),
                    SqlParam::Int(l.fiscal_year),
                ],
            )?
            .and_then(|r| r.get_bool(0).ok())
            .unwrap_or(false);
        if has_loa_auth {
            tx.execute(
                "UPDATE budget_execution_loa
                 SET paid_cents = CASE WHEN paid_cents <= 0 AND ?1 > 0 THEN ?1 ELSE paid_cents END,
                     updated_at = ?2
                 WHERE territory_id = ?3 AND policy_domain_code = ?4
                   AND fiscal_year = ?5 AND budget_basis = 'loa_authorized'",
                &[
                    SqlParam::Int(l.paid_cents),
                    SqlParam::from(now),
                    SqlParam::from(mun_tid),
                    SqlParam::from(l.policy_domain_code),
                    SqlParam::Int(l.fiscal_year),
                ],
            )?;
            cnt += 1;
            continue;
        }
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
                SqlParam::from(&dca_ref_period),
                SqlParam::from(now),
            ],
        )?;
        cnt += 1;
    }
    Ok(cnt)
}

fn select_siconfi_municipality_targets(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
    limit: Option<usize>,
    all_municipalities: bool,
) -> StoreResult<Vec<(String, String)>> {
    let uf_parent = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| format!("br-{}", u.to_lowercase()));
    let targets: Vec<(String, String)> = match (all_municipalities, uf_parent) {
        (true, Some(ref pid)) => db.query_rows(
            "SELECT m.id, m.ibge_code
             FROM territories m
             WHERE m.level = 'municipality' AND m.ibge_code IS NOT NULL AND length(m.ibge_code) = 7
               AND m.parent_id = ?1
             ORDER BY CASE WHEN m.id IN (SELECT DISTINCT territory_id FROM authority_territories) THEN 0 ELSE 1 END, m.id ASC",
            &[SqlParam::from(pid)],
        )?,
        (true, None) => db.query_rows(
            "SELECT m.id, m.ibge_code
             FROM territories m
             WHERE m.level = 'municipality' AND m.ibge_code IS NOT NULL AND length(m.ibge_code) = 7
             ORDER BY CASE WHEN m.id IN (SELECT DISTINCT territory_id FROM authority_territories) THEN 0 ELSE 1 END, m.id ASC",
            &[],
        )?,
        (false, Some(ref pid)) => db.query_rows(
            "SELECT DISTINCT m.id, m.ibge_code
             FROM authority_territories at
             JOIN territories m ON m.id = at.territory_id
             WHERE m.level = 'municipality' AND m.ibge_code IS NOT NULL AND length(m.ibge_code) = 7
               AND m.parent_id = ?1
             ORDER BY m.id ASC",
            &[SqlParam::from(pid)],
        )?,
        (false, None) => db.query_rows(
            "SELECT DISTINCT m.id, m.ibge_code
             FROM authority_territories at
             JOIN territories m ON m.id = at.territory_id
             WHERE m.level = 'municipality' AND m.ibge_code IS NOT NULL AND length(m.ibge_code) = 7
             ORDER BY m.id ASC",
            &[],
        )?,
    }
    .into_iter()
    .map(|r| Ok((r.get_string(0)?, r.get_string(1)?)))
    .collect::<StoreResult<Vec<_>>>()?;

    Ok(match limit {
        Some(n) if n > 0 => targets.into_iter().take(n).collect(),
        _ => targets,
    })
}

/// Sincroniza em lote a execução orçamentária LOA (`DCA-Anexo I-E` 2024/2023/2022) para os
/// municípios ativos (ou todos os 5.571 municípios quando `all_municipalities = true`),
/// respeitando `uf_filter` e `limit`.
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

// ============================================================================
// RREO (Anexo 01 + Anexo 02), RGF e Tesouro Transparente CKAN Transferências
// ============================================================================

#[derive(Debug, Clone)]
pub struct SiconfiRreoLoaRow {
    pub policy_domain_code: &'static str,
    pub loa_function_code: &'static str,
    pub fiscal_year: i64,
    pub authorized_cents: i64,
    pub committed_cents: i64,
    pub liquidated_cents: i64,
    pub reference_period: String,
    pub is_provisional: bool,
}

#[derive(Debug, Clone)]
pub struct SiconfiRreo01Summary {
    pub fiscal_year: i64,
    pub reference_period: String,
    pub is_provisional: bool,
    pub receita_prevista_atualizada_brl: Option<f64>,
    pub receita_realizada_brl: Option<f64>,
    pub despesa_dotacao_atualizada_brl: Option<f64>,
    pub despesa_empenhada_brl: Option<f64>,
    pub despesa_liquidada_brl: Option<f64>,
    pub despesa_paga_brl: Option<f64>,
}

#[derive(Debug, Clone)]
pub struct SiconfiRgfMetrics {
    pub fiscal_year: i64,
    pub reference_period: String,
    pub is_provisional: bool,
    pub despesa_pessoal_rcl_pct: Option<f64>,
    pub dcl_rcl_pct: Option<f64>,
    pub rgf_05: Option<(SiconfiRgf05Metrics, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiconfiRreo07Summary {
    pub fiscal_year: i64,
    pub reference_period: String,
    pub is_provisional: bool,
    pub rp_proc_pagar_cents: Option<i128>,
    pub rp_nao_proc_pagar_cents: Option<i128>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiconfiRgf05Metrics {
    pub fiscal_year: i64,
    pub reference_period: String,
    pub is_provisional: bool,
    pub caixa_bruta_cents: Option<i128>,
    pub obrigacoes_fin_cents: Option<i128>,
    pub caixa_liquida_cents: Option<i128>,
}

fn current_utc_year() -> i64 {
    i64::from(chrono::Utc::now().year())
}

fn normalize_siconfi_header(s: &str) -> String {
    let pre: String = s
        .chars()
        .map(|c| match c {
            'º' | '°' => 'o',
            'ª' => 'a',
            _ => c,
        })
        .collect();
    normalize_pt_ascii(&pre)
}

fn parse_siconfi_f64(v: Option<&Value>) -> Option<f64> {
    match v? {
        Value::Number(n) => n.as_f64().filter(|x| x.is_finite()),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return None;
            }
            let clean = trimmed.replace(' ', "");
            let normalized = if clean.contains(',') && clean.contains('.') {
                clean.replace('.', "").replace(',', ".")
            } else if clean.contains(',') {
                clean.replace(',', ".")
            } else {
                clean
            };
            normalized.parse::<f64>().ok().filter(|x| x.is_finite())
        }
        _ => None,
    }
}

fn matches_rgf_period(col_norm: &str, periodo: i64) -> bool {
    col_norm.contains(&format!("{periodo}o quadrimestre"))
        || col_norm.contains(&format!("{periodo} quadrimestre"))
        || col_norm.contains(&format!("{periodo}o semestre"))
        || col_norm.contains(&format!("{periodo} semestre"))
}

/// Interpreta o payload JSON do `RREO-Anexo 02` (Despesas por Função Exceto Intra-Orçamentárias),
/// preenchendo `authorized_cents` real (`DOTAÇÃO ATUALIZADA (a)`) para `budget_basis='loa_authorized'`.
pub(crate) fn parse_siconfi_rreo_02_rows(
    raw_bytes: &[u8],
    year: i64,
    periodo: i64,
    current_year: i64,
) -> Result<Vec<SiconfiRreoLoaRow>, String> {
    let val = serde_json::from_slice::<Value>(raw_bytes)
        .map_err(|e| format!("JSON inválido do SICONFI RREO-02: {e}"))?;
    let Some(items) = val.get("items").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    if items.is_empty() {
        return Ok(Vec::new());
    }

    let has_exceto_intra = items.iter().any(|it| {
        it.get("rotulo")
            .and_then(Value::as_str)
            .is_some_and(|r| r.to_ascii_lowercase().contains("exceto intra"))
    });

    // (dot_atualizada, dot_inicial, empenhada, liquidada)
    let mut by_fn: HashMap<&str, (i64, i64, i64, i64)> = HashMap::new();
    for it in items {
        let rotulo = it.get("rotulo").and_then(Value::as_str).unwrap_or("");
        let rot_low = rotulo.to_ascii_lowercase();
        if has_exceto_intra {
            if !rot_low.contains("exceto intra") {
                continue;
            }
        } else if rot_low.contains("intra-or") {
            continue;
        }

        let conta = it.get("conta").and_then(Value::as_str).unwrap_or("");
        let conta_norm = normalize_pt_ascii(conta);
        let coluna_norm = normalize_siconfi_header(it.get("coluna").and_then(Value::as_str).unwrap_or(""));
        let Some(valor_reais) = parse_siconfi_f64(it.get("valor")) else {
            continue;
        };
        if valor_reais <= 0.0 {
            continue;
        }
        let cents = (valor_reais * 100.0).round() as i64;
        for &(_dca_pref, rreo_name, _dom, code) in LOA_FUNCTION_MAPPING {
            if conta_norm == rreo_name {
                let e = by_fn.entry(code).or_insert((0, 0, 0, 0));
                if coluna_norm.starts_with("dotacao atualizada") {
                    e.0 = cents;
                } else if coluna_norm.starts_with("dotacao inicial") {
                    e.1 = cents;
                } else if coluna_norm.starts_with("despesas empenhadas ate o bimestre") {
                    e.2 = cents;
                } else if coluna_norm.starts_with("despesas liquidadas ate o bimestre") {
                    e.3 = cents;
                }
            }
        }
    }

    let reference_period = format!("{year}-B{periodo}");
    let is_provisional = periodo < 6 || year > current_year;
    let mut rows = Vec::new();
    for &(_dca_pref, _rreo_name, dom, code) in LOA_FUNCTION_MAPPING {
        if let Some(&(dot_atual, dot_ini, emp, liq)) = by_fn.get(code) {
            let auth = if dot_atual > 0 { dot_atual } else { dot_ini };
            if auth > 0 || emp > 0 {
                rows.push(SiconfiRreoLoaRow {
                    policy_domain_code: dom,
                    loa_function_code: code,
                    fiscal_year: year,
                    authorized_cents: auth.max(0),
                    committed_cents: emp.max(0),
                    liquidated_cents: liq.max(0),
                    reference_period: reference_period.clone(),
                    is_provisional,
                });
            }
        }
    }
    Ok(rows)
}

/// Subfunções críticas do `RREO-Anexo 02` (Despesas Liquidadas até o Bimestre, em BRL).
#[derive(Debug, Clone, Default)]
pub struct SiconfiRreo02SubfuncMetrics {
    pub fiscal_year: i64,
    pub reference_period: String,
    pub is_provisional: bool,
    pub subfunc_301_atencao_basica_brl: Option<f64>,
    pub subfunc_302_assist_hospitalar_brl: Option<f64>,
    pub subfunc_365_educacao_infantil_brl: Option<f64>,
    pub subfunc_361_ensino_fundamental_brl: Option<f64>,
    pub subfunc_511_saneamento_rural_brl: Option<f64>,
    pub subfunc_512_saneamento_urbano_brl: Option<f64>,
}

fn match_rreo_02_subfunction(conta_norm: &str) -> Option<&'static str> {
    let trimmed = conta_norm.trim();
    let stripped = trimmed
        .split_once(" - ")
        .map(|(_, rhs)| rhs.trim())
        .unwrap_or(trimmed);
    match stripped {
        "atencao basica" => Some("301"),
        "assistencia hospitalar e ambulatorial" => Some("302"),
        "educacao infantil" => Some("365"),
        "ensino fundamental" => Some("361"),
        "saneamento basico rural" => Some("511"),
        "saneamento basico urbano" => Some("512"),
        _ => None,
    }
}

/// Extrai despesa liquidada até o bimestre das subfunções-chave do `RREO-Anexo 02`.
pub(crate) fn parse_siconfi_rreo_02_subfunctions(
    raw_bytes: &[u8],
    year: i64,
    periodo: i64,
    current_year: i64,
) -> Result<Option<SiconfiRreo02SubfuncMetrics>, String> {
    let val = serde_json::from_slice::<Value>(raw_bytes)
        .map_err(|e| format!("JSON inválido do SICONFI RREO-02 subfunções: {e}"))?;
    let Some(items) = val.get("items").and_then(Value::as_array) else {
        return Ok(None);
    };
    if items.is_empty() {
        return Ok(None);
    }

    let has_exceto_intra = items.iter().any(|it| {
        it.get("rotulo")
            .and_then(Value::as_str)
            .is_some_and(|r| r.to_ascii_lowercase().contains("exceto intra"))
    });

    let mut out = SiconfiRreo02SubfuncMetrics {
        fiscal_year: year,
        reference_period: format!("{year}-B{periodo}"),
        is_provisional: periodo < 6 || year > current_year,
        ..Default::default()
    };

    for it in items {
        let rotulo = it.get("rotulo").and_then(Value::as_str).unwrap_or("");
        let rot_low = rotulo.to_ascii_lowercase();
        if has_exceto_intra {
            if !rot_low.contains("exceto intra") {
                continue;
            }
        } else if rot_low.contains("intra-or") {
            continue;
        }

        let conta_norm = normalize_pt_ascii(it.get("conta").and_then(Value::as_str).unwrap_or(""));
        let Some(sub_code) = match_rreo_02_subfunction(&conta_norm) else {
            continue;
        };
        let col_norm =
            normalize_siconfi_header(it.get("coluna").and_then(Value::as_str).unwrap_or(""));
        if !col_norm.starts_with("despesas liquidadas ate o bimestre") {
            continue;
        }
        let Some(valor_reais) = parse_siconfi_f64(it.get("valor")) else {
            continue;
        };
        if !valor_reais.is_finite() || valor_reais < 0.0 {
            continue;
        }
        match sub_code {
            "301" => out.subfunc_301_atencao_basica_brl = Some(valor_reais),
            "302" => out.subfunc_302_assist_hospitalar_brl = Some(valor_reais),
            "365" => out.subfunc_365_educacao_infantil_brl = Some(valor_reais),
            "361" => out.subfunc_361_ensino_fundamental_brl = Some(valor_reais),
            "511" => out.subfunc_511_saneamento_rural_brl = Some(valor_reais),
            "512" => out.subfunc_512_saneamento_urbano_brl = Some(valor_reais),
            _ => {}
        }
    }

    let any_present = out.subfunc_301_atencao_basica_brl.is_some()
        || out.subfunc_302_assist_hospitalar_brl.is_some()
        || out.subfunc_365_educacao_infantil_brl.is_some()
        || out.subfunc_361_ensino_fundamental_brl.is_some()
        || out.subfunc_511_saneamento_rural_brl.is_some()
        || out.subfunc_512_saneamento_urbano_brl.is_some();
    Ok(any_present.then_some(out))
}

/// Interpreta o payload JSON do `RREO-Anexo 01` (Balanço Orçamentário agregado).
pub(crate) fn parse_siconfi_rreo_01_summary(
    raw_bytes: &[u8],
    year: i64,
    periodo: i64,
    current_year: i64,
) -> Result<Option<SiconfiRreo01Summary>, String> {
    let val = serde_json::from_slice::<Value>(raw_bytes)
        .map_err(|e| format!("JSON inválido do SICONFI RREO-01: {e}"))?;
    let Some(items) = val.get("items").and_then(Value::as_array) else {
        return Ok(None);
    };
    if items.is_empty() {
        return Ok(None);
    }

    let mut sum = SiconfiRreo01Summary {
        fiscal_year: year,
        reference_period: format!("{year}-B{periodo}"),
        is_provisional: periodo < 6 || year > current_year,
        receita_prevista_atualizada_brl: None,
        receita_realizada_brl: None,
        despesa_dotacao_atualizada_brl: None,
        despesa_empenhada_brl: None,
        despesa_liquidada_brl: None,
        despesa_paga_brl: None,
    };

    for it in items {
        if let Some(co_poder) = it
            .get("co_poder")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !co_poder.eq_ignore_ascii_case("E")
        {
            continue;
        }
        if let Some(inst) = it
            .get("instituicao")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !is_executive_siconfi_institution(inst)
        {
            continue;
        }
        let cod = it.get("cod_conta").and_then(Value::as_str).unwrap_or("");
        let col_norm = normalize_siconfi_header(it.get("coluna").and_then(Value::as_str).unwrap_or(""));
        let Some(v) = parse_siconfi_f64(it.get("valor")) else {
            continue;
        };
        match cod {
            "ReceitasExcetoIntraOrcamentarias" => {
                if col_norm.starts_with("previsao atualizada") {
                    sum.receita_prevista_atualizada_brl = Some(v);
                } else if col_norm.starts_with("ate o bimestre") {
                    sum.receita_realizada_brl = Some(v);
                }
            }
            "DespesasExcetoIntraOrcamentarias" => {
                if col_norm.starts_with("dotacao atualizada") {
                    sum.despesa_dotacao_atualizada_brl = Some(v);
                } else if col_norm.starts_with("despesas empenhadas ate o bimestre") {
                    sum.despesa_empenhada_brl = Some(v);
                } else if col_norm.starts_with("despesas liquidadas") {
                    sum.despesa_liquidada_brl = Some(v);
                } else if col_norm.starts_with("despesas pagas") {
                    sum.despesa_paga_brl = Some(v);
                }
            }
            _ => {}
        }
    }

    let any_present = sum.receita_realizada_brl.is_some()
        || sum.despesa_dotacao_atualizada_brl.is_some()
        || sum.despesa_paga_brl.is_some();
    Ok(any_present.then_some(sum))
}

/// Interpreta o payload JSON do `/tt/rgf` (`rgf_despesa_pessoal_rcl_pct`, `rgf_dcl_rcl_pct`).
pub(crate) fn parse_siconfi_rgf_metrics(
    raw_bytes: &[u8],
    year: i64,
    periodo: i64,
    periodicidade: &str,
    current_year: i64,
) -> Result<Option<SiconfiRgfMetrics>, String> {
    let val = serde_json::from_slice::<Value>(raw_bytes)
        .map_err(|e| format!("JSON inválido do SICONFI RGF: {e}"))?;
    let Some(items) = val.get("items").and_then(Value::as_array) else {
        return Ok(None);
    };
    if items.is_empty() {
        return Ok(None);
    }

    let mut dtp_pct: Option<f64> = None;
    let mut dtp_val: Option<f64> = None;
    let mut rcl_pessoal_adj: Option<f64> = None;
    let mut dcl_pct: Option<f64> = None;
    let mut dcl_val: Option<f64> = None;
    let mut rcl_divida_adj: Option<f64> = None;

    for it in items {
        if let Some(co_poder) = it
            .get("co_poder")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !co_poder.eq_ignore_ascii_case("E")
        {
            continue;
        }
        if let Some(inst) = it
            .get("instituicao")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !is_executive_siconfi_institution(inst)
        {
            continue;
        }
        let cod = it.get("cod_conta").and_then(Value::as_str).unwrap_or("");
        let col_raw = it.get("coluna").and_then(Value::as_str).unwrap_or("");
        let col_norm = normalize_siconfi_header(col_raw);
        let Some(v) = parse_siconfi_f64(it.get("valor")) else {
            continue;
        };

        if cod == "DespesaComPessoalTotal" {
            if col_raw.contains('%') && col_norm.contains("sobre a rcl") {
                dtp_pct = Some(v);
            } else if col_norm == "valor" || matches_rgf_period(&col_norm, periodo) {
                dtp_val = Some(v);
            }
        } else if cod == "ReceitaCorrenteLiquidaAjustada" && col_norm == "valor" {
            rcl_pessoal_adj = Some(v);
        } else if cod == "DividaConsolidadaLiquidaDemonstrativoSimplificado" {
            if col_raw.contains('%') && col_norm.contains("sobre a rcl") {
                dcl_pct = Some(v);
            } else if col_norm.starts_with("valor") {
                dcl_val = Some(v);
            }
        } else if cod == "DividaConsolidadaLiquida" {
            let matches_period = matches_rgf_period(&col_norm, periodo) || col_norm == "valor";
            if matches_period && dcl_val.is_none() {
                dcl_val = Some(v);
            }
        } else if cod == "ReceitaCorrenteLiquidaAjustadaParaCalculoDosLimitesDeEndividamento" {
            let matches_period = matches_rgf_period(&col_norm, periodo)
                || col_norm == "valor"
                || col_norm.starts_with("valor ate");
            if matches_period && rcl_divida_adj.is_none() {
                rcl_divida_adj = Some(v);
            }
        }
    }

    if dtp_pct.is_none()
        && let (Some(dtp), Some(rcl)) = (dtp_val, rcl_pessoal_adj)
        && rcl > 0.0
    {
        dtp_pct = Some((dtp / rcl) * 100.0);
    }
    if dcl_pct.is_none()
        && let (Some(dcl), Some(rcl)) = (dcl_val, rcl_divida_adj)
        && rcl > 0.0
    {
        dcl_pct = Some((dcl / rcl) * 100.0);
    }

    if dtp_pct.is_none() && dcl_pct.is_none() {
        return Ok(None);
    }

    let is_provisional = match periodicidade {
        "S" => periodo < 2 || year >= current_year,
        _ => periodo < 3 || year >= current_year,
    };

    Ok(Some(SiconfiRgfMetrics {
        fiscal_year: year,
        reference_period: format!("{year}-{periodicidade}{periodo}"),
        is_provisional,
        despesa_pessoal_rcl_pct: dtp_pct,
        dcl_rcl_pct: dcl_pct,
        rgf_05: None,
    }))
}

fn rreo_07_conta_priority(conta_norm: &str) -> u8 {
    if conta_norm.starts_with("total iii") || conta_norm == "total" {
        4
    } else if conta_norm.contains("exceto intra-orcamentarios") {
        3
    } else if conta_norm == "poder executivo" {
        2
    } else if conta_norm.is_empty() {
        1
    } else {
        0
    }
}

/// Interpreta o payload JSON do `RREO-Anexo 07` (Demonstrativo dos Restos a Pagar) em centavos `i128` exatos.
pub(crate) fn parse_siconfi_rreo_07_summary(
    raw_bytes: &[u8],
    year: i64,
    periodo: i64,
    current_year: i64,
) -> Result<Option<SiconfiRreo07Summary>, String> {
    let val = serde_json::from_slice::<Value>(raw_bytes)
        .map_err(|e| format!("JSON inválido do SICONFI RREO-07: {e}"))?;
    let Some(items) = val.get("items").and_then(Value::as_array) else {
        return Ok(None);
    };
    if items.is_empty() {
        return Ok(None);
    }

    let mut proc_best: Option<(u8, i128)> = None;
    let mut nao_proc_best: Option<(u8, i128)> = None;
    let mut saw_proc_section = false;
    let mut saw_nao_proc_section = false;

    for it in items {
        let cod = it.get("cod_conta").and_then(Value::as_str).unwrap_or("").trim();
        if cod.starts_with("RestosAPagarProcessados") {
            saw_proc_section = true;
        } else if cod.starts_with("RestosAPagarNaoProcessados") {
            saw_nao_proc_section = true;
        }

        let conta_norm = normalize_pt_ascii(it.get("conta").and_then(Value::as_str).unwrap_or(""));
        let prio = rreo_07_conta_priority(&conta_norm);
        if prio == 0 {
            continue;
        }
        let Some(cents) = json_value_to_cents(it.get("valor")) else {
            continue;
        };

        if cod == "RestosAPagarProcessadosENaoProcessadosLiquidadosAPagar"
            && proc_best.is_none_or(|(p, _)| prio > p)
        {
            proc_best = Some((prio, cents));
        } else if cod == "RestosAPagarNaoProcessadosAPagar"
            && nao_proc_best.is_none_or(|(p, _)| prio > p)
        {
            nao_proc_best = Some((prio, cents));
        }
    }

    let rp_proc_pagar_cents = proc_best
        .map(|(_, c)| c)
        .or(if saw_proc_section { Some(0) } else { None });
    let rp_nao_proc_pagar_cents = nao_proc_best
        .map(|(_, c)| c)
        .or(if saw_nao_proc_section { Some(0) } else { None });

    if rp_proc_pagar_cents.is_none() && rp_nao_proc_pagar_cents.is_none() {
        return Ok(None);
    }

    Ok(Some(SiconfiRreo07Summary {
        fiscal_year: year,
        reference_period: format!("{year}-B{periodo}"),
        is_provisional: periodo < 6 || year > current_year,
        rp_proc_pagar_cents,
        rp_nao_proc_pagar_cents,
    }))
}

fn rgf_05_conta_priority(conta_norm: &str) -> u8 {
    if conta_norm.starts_with("total iv") || conta_norm == "total" {
        3
    } else if conta_norm.starts_with("total dos recursos nao vinculados") {
        2
    } else if conta_norm.is_empty() {
        1
    } else {
        0
    }
}

fn update_best_cents(slot: &mut Option<(u8, i128)>, prio: u8, cents: i128) {
    if slot.is_none_or(|(p, _)| prio > p) {
        *slot = Some((prio, cents));
    }
}

/// Interpreta o payload JSON do `RGF-Anexo 05` (Disponibilidade de Caixa e Restos a Pagar, LRF art. 42)
/// em centavos `i128` exatos, filtrando Poder Executivo (`co_poder = E`) quando preenchido.
pub(crate) fn parse_siconfi_rgf_05_metrics(
    raw_bytes: &[u8],
    year: i64,
    periodo: i64,
    periodicidade: &str,
    current_year: i64,
) -> Result<Option<SiconfiRgf05Metrics>, String> {
    let val = serde_json::from_slice::<Value>(raw_bytes)
        .map_err(|e| format!("JSON inválido do SICONFI RGF-05: {e}"))?;
    let Some(items) = val.get("items").and_then(Value::as_array) else {
        return Ok(None);
    };
    if items.is_empty() {
        return Ok(None);
    }

    let mut caixa_bruta: Option<(u8, i128)> = None;
    let mut caixa_liq_apos_rp: Option<(u8, i128)> = None;
    let mut caixa_liq_antes_rp: Option<(u8, i128)> = None;
    let mut explicit_obrig: Option<(u8, i128)> = None;
    let mut rp_proc_ant: Option<(u8, i128)> = None;
    let mut rp_proc_ex: Option<(u8, i128)> = None;
    let mut rp_nao_proc_ant: Option<(u8, i128)> = None;
    let mut demais_obrig: Option<(u8, i128)> = None;
    let mut rp_nao_proc_ex: Option<(u8, i128)> = None;

    for it in items {
        if let Some(co_poder) = it
            .get("co_poder")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !co_poder.eq_ignore_ascii_case("E")
        {
            continue;
        }
        if let Some(inst) = it
            .get("instituicao")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !is_executive_siconfi_institution(inst)
        {
            continue;
        }
        let conta_norm = normalize_pt_ascii(it.get("conta").and_then(Value::as_str).unwrap_or(""));
        let prio = rgf_05_conta_priority(&conta_norm);
        if prio == 0 {
            continue;
        }
        let Some(cents) = json_value_to_cents(it.get("valor")) else {
            continue;
        };
        let cod = it.get("cod_conta").and_then(Value::as_str).unwrap_or("").trim();
        match cod {
            "DisponibilidadeDeCaixaBruta" => update_best_cents(&mut caixa_bruta, prio, cents),
            "DisponibilidadeDeCaixaLiquidaAposRP" => {
                update_best_cents(&mut caixa_liq_apos_rp, prio, cents);
            }
            "DisponibilidadeDeCaixaLiquida" => {
                update_best_cents(&mut caixa_liq_antes_rp, prio, cents);
            }
            "ObrigacoesFinanceiras" => update_best_cents(&mut explicit_obrig, prio, cents),
            "RestosAPagarLiquidadosENaoPagosDeExerciciosAnteriores" => {
                update_best_cents(&mut rp_proc_ant, prio, cents);
            }
            "RestosAPagarLiquidadosENaoPagosDoExercicio" => {
                update_best_cents(&mut rp_proc_ex, prio, cents);
            }
            "RestosAPagarEmpenhadosENaoLiquidadosDeExerciciosAnteriores" => {
                update_best_cents(&mut rp_nao_proc_ant, prio, cents);
            }
            "DemaisObrigacoesFinanceiras" => update_best_cents(&mut demais_obrig, prio, cents),
            "RestosAPagarEmpenhadosENaoLiquidadosDoExercicio" => {
                update_best_cents(&mut rp_nao_proc_ex, prio, cents);
            }
            _ => {}
        }
    }

    let caixa_bruta_cents = caixa_bruta.map(|(_, c)| c);
    let caixa_liquida_cents = caixa_liq_apos_rp
        .or(caixa_liq_antes_rp)
        .map(|(_, c)| c);

    let obrigacoes_fin_cents = if let Some((_, c)) = explicit_obrig {
        Some(c)
    } else if rp_proc_ant.is_some()
        || rp_proc_ex.is_some()
        || rp_nao_proc_ant.is_some()
        || demais_obrig.is_some()
        || rp_nao_proc_ex.is_some()
    {
        let mut sum: Option<i128> = Some(0);
        let include_h = caixa_liq_apos_rp.is_some() || caixa_liq_antes_rp.is_none();
        let parts = [
            rp_proc_ant.map(|(_, c)| c),
            rp_proc_ex.map(|(_, c)| c),
            rp_nao_proc_ant.map(|(_, c)| c),
            demais_obrig.map(|(_, c)| c),
            if include_h {
                rp_nao_proc_ex.map(|(_, c)| c)
            } else {
                None
            },
        ];
        for c in parts.into_iter().flatten() {
            sum = sum.and_then(|acc| acc.checked_add(c));
        }
        sum
    } else if caixa_bruta_cents.is_some() && caixa_liquida_cents.is_some() {
        Some(0)
    } else {
        None
    };

    if caixa_bruta_cents.is_none()
        && obrigacoes_fin_cents.is_none()
        && caixa_liquida_cents.is_none()
    {
        return Ok(None);
    }

    let is_provisional = match periodicidade {
        "S" => periodo < 2 || year > current_year,
        _ => periodo < 3 || year > current_year,
    };

    Ok(Some(SiconfiRgf05Metrics {
        fiscal_year: year,
        reference_period: format!("{year}-{periodicidade}{periodo}"),
        is_provisional,
        caixa_bruta_cents,
        obrigacoes_fin_cents,
        caixa_liquida_cents,
    }))
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SiconfiExtratoSummary {
    pub has_dca: bool,
    pub latest_rreo_period: Option<i64>,
    pub latest_rgf_period: Option<(String, i64)>,
    pub latest_published_at: Option<String>,
    pub executive_deliveries_count: usize,
    pub retificacoes_count: usize,
    pub max_atraso_entrega_dias: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiconfiDcaAbMetrics {
    pub fiscal_year: i64,
    pub caixa_equivalentes_cents: Option<i128>,
    pub ativo_circulante_cents: Option<i128>,
    pub passivo_circulante_cents: Option<i128>,
}

fn json_value_to_cents(val: Option<&Value>) -> Option<i128> {
    let v = val?;
    if let Some(s) = v.as_str() {
        return parse_decimal_to_cents(s);
    }
    if let Some(n) = v.as_i64() {
        return i128::from(n).checked_mul(100);
    }
    if let Some(n) = v.as_u64() {
        return i128::from(n).checked_mul(100);
    }
    if v.is_number() {
        let raw = v.to_string();
        if let Some(cents) = parse_decimal_to_cents(&raw) {
            return Some(cents);
        }
    }
    if let Some(f) = v.as_f64()
        && f.is_finite()
    {
        return parse_decimal_to_cents(&format!("{f:.2}"));
    }
    None
}

/// Faz parsing do `DCA-Anexo I-AB` (Balanço Patrimonial) do SICONFI em centavos `i128` exatos.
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
        let cod = it.get("cod_conta").and_then(Value::as_str).unwrap_or("").trim();
        let cod_norm = normalize_pt_ascii(cod);
        let conta_norm = normalize_pt_ascii(it.get("conta").and_then(Value::as_str).unwrap_or(""));
        let col_raw = it.get("coluna").and_then(Value::as_str).unwrap_or("").trim();
        let col_norm = normalize_pt_ascii(col_raw);
        let rotulo_norm = normalize_pt_ascii(it.get("rotulo").and_then(Value::as_str).unwrap_or(""));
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

fn is_executive_siconfi_institution(instituicao: &str) -> bool {
    let norm = normalize_pt_ascii(instituicao);
    if norm.is_empty() {
        return false;
    }
    if norm.contains("camara")
        || norm.contains("vereador")
        || norm.contains("legislativ")
        || norm.contains("previdencia")
        || norm.contains("rpps")
        || norm.contains("iprev")
        || norm.contains("regime proprio")
    {
        return false;
    }
    norm.contains("prefeitura")
        || norm.contains("municipio")
        || norm.contains("executivo")
        || norm.contains("governo")
        || norm.contains("administracao direta")
}

fn end_of_month_date(year: i32, month: u32) -> Option<NaiveDate> {
    if month == 12 {
        NaiveDate::from_ymd_opt(year, 12, 31)
    } else {
        NaiveDate::from_ymd_opt(year, month + 1, 1)?.checked_sub_days(Days::new(1))
    }
}

fn siconfi_legal_deadline(ent_key: &str, periodicidade: &str, periodo: i64, exercicio: i64) -> Option<NaiveDate> {
    let yr = i32::try_from(exercicio).ok()?;
    match ent_key {
        "dca" => NaiveDate::from_ymd_opt(yr.checked_add(1)?, 4, 30),
        "rreo" if (1..=6).contains(&periodo) => {
            let end_m = u32::try_from(periodo * 2).ok()?;
            end_of_month_date(yr, end_m)?.checked_add_days(Days::new(30))
        }
        "rgf" if periodicidade == "S" && (1..=2).contains(&periodo) => {
            let end_m = u32::try_from(periodo * 6).ok()?;
            end_of_month_date(yr, end_m)?.checked_add_days(Days::new(30))
        }
        "rgf" if periodicidade == "Q" && (1..=3).contains(&periodo) => {
            let end_m = u32::try_from(periodo * 4).ok()?;
            end_of_month_date(yr, end_m)?.checked_add_days(Days::new(30))
        }
        _ => None,
    }
}

#[derive(Default)]
struct ExtratoGroupAcc {
    count: usize,
    explicit_re: usize,
    first_date: Option<NaiveDate>,
    deadline: Option<NaiveDate>,
}

/// Faz parsing de `/tt/extrato_entregas?id_ente={ibge}&an_referencia={ano}`,
/// filtrando exclusivamente entregas do Poder Executivo (excluindo Câmara de Vereadores/RPPS).
pub(crate) fn parse_siconfi_extrato_entregas(raw_bytes: &[u8]) -> Result<SiconfiExtratoSummary, String> {
    let val = serde_json::from_slice::<Value>(raw_bytes)
        .map_err(|e| format!("JSON inválido do SICONFI extrato_entregas: {e}"))?;
    let Some(items) = val.get("items").and_then(Value::as_array) else {
        return Ok(SiconfiExtratoSummary::default());
    };

    let mut summary = SiconfiExtratoSummary::default();
    let mut best_rgf_rank: Option<(i64, bool)> = None;
    let mut groups: HashMap<(String, String, i64), ExtratoGroupAcc> = HashMap::new();

    for it in items {
        let inst = it
            .get("instituicao")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !is_executive_siconfi_institution(inst) {
            continue;
        }
        let status_norm = normalize_pt_ascii(
            it.get("status_relatorio")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        if matches!(
            status_norm.as_str(),
            "ed" | "em edicao" | "ex" | "excluido" | "excluida" | "de" | "deshomologado" | "ca" | "cancelado"
        ) {
            continue;
        }
        let is_retificado = status_norm == "re" || status_norm.contains("retificad");

        let parsed_iso_dt = it
            .get("data_status")
            .and_then(Value::as_str)
            .and_then(normalize_iso_date);
        if let Some(ref iso_dt) = parsed_iso_dt
            && summary
                .latest_published_at
                .as_deref()
                .is_none_or(|cur| iso_dt.as_str() > cur)
        {
            summary.latest_published_at = Some(iso_dt.clone());
        }
        let ent = normalize_pt_ascii(it.get("entregavel").and_then(Value::as_str).unwrap_or(""));
        let per_str = it
            .get("periodicidade")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase();
        let periodo = it.get("periodo").and_then(Value::as_i64).unwrap_or(0);
        let exercicio = it.get("exercicio").and_then(Value::as_i64);

        summary.executive_deliveries_count += 1;

        let (ent_key, norm_per): (&str, String) = if ent.contains("dca") || ent.contains("balanco anual") {
            summary.has_dca = true;
            ("dca", if per_str.is_empty() { String::from("A") } else { per_str })
        } else if (ent.contains("rreo") || ent.contains("resumido de execucao orcamentaria"))
            && (1..=6).contains(&periodo)
        {
            summary.latest_rreo_period = Some(
                summary
                    .latest_rreo_period
                    .map_or(periodo, |cur| cur.max(periodo)),
            );
            ("rreo", if per_str.is_empty() { String::from("B") } else { per_str })
        } else if (ent.contains("rgf") || ent.contains("gestao fiscal")) && periodo >= 1 {
            let norm_per = if per_str == "S" { "S" } else { "Q" };
            let end_month = if norm_per == "S" {
                periodo * 6
            } else {
                periodo * 4
            };
            let rank = (end_month, norm_per == "Q");
            if best_rgf_rank.is_none_or(|cur| rank > cur) {
                best_rgf_rank = Some(rank);
                summary.latest_rgf_period = Some((String::from(norm_per), periodo));
            }
            ("rgf", String::from(norm_per))
        } else {
            (ent.as_str(), per_str)
        };

        let grp = groups
            .entry((String::from(ent_key), norm_per.clone(), periodo))
            .or_default();
        grp.count += 1;
        if is_retificado {
            grp.explicit_re += 1;
        }
        if let Some(ref iso_dt) = parsed_iso_dt
            && let Ok(dt) = NaiveDate::parse_from_str(iso_dt, "%Y-%m-%d")
            && grp.first_date.is_none_or(|cur| dt < cur)
        {
            grp.first_date = Some(dt);
        }
        if grp.deadline.is_none()
            && let Some(yr) = exercicio
        {
            grp.deadline = siconfi_legal_deadline(ent_key, &norm_per, periodo, yr);
        }
    }

    summary.retificacoes_count = groups
        .values()
        .map(|g| g.count.saturating_sub(1).max(g.explicit_re))
        .sum();
    summary.max_atraso_entrega_dias = groups
        .values()
        .filter_map(|g| match (g.first_date, g.deadline) {
            (Some(dt), Some(dl)) => Some((dt - dl).num_days().max(0)),
            _ => None,
        })
        .max();

    Ok(summary)
}

async fn fetch_siconfi_extrato_entregas(
    client: &reqwest::Client,
    ibge_code: &str,
    year: i64,
) -> Option<(SiconfiExtratoSummary, String, String)> {
    let url = format!(
        "{SICONFI_EXTRATO_ENTREGAS_URL}?id_ente={ibge_code}&an_referencia={year}"
    );
    let (status, bytes) = get_bytes_with_retry(client, &url, &[], 1).await.ok()?;
    if !(200..300).contains(&status) {
        return None;
    }
    let summary = parse_siconfi_extrato_entregas(&bytes).ok()?;
    Some((summary, url, sha256_hex(&bytes)))
}

#[derive(Debug, Clone)]
pub struct RreoYearBundle {
    pub rows: Vec<SiconfiRreoLoaRow>,
    pub summary_01: Option<SiconfiRreo01Summary>,
    pub summary_07: Option<(SiconfiRreo07Summary, String)>,
    pub subfuncs: Option<SiconfiRreo02SubfuncMetrics>,
    pub source_url: String,
    pub payload_sha256: String,
    pub reference_period: String,
    pub is_provisional: bool,
}

type ExtratoYearTuple = (i64, SiconfiExtratoSummary, String);
type RreoWithDcaPayload = (
    Vec<RreoYearBundle>,
    Vec<(SiconfiDcaAbMetrics, String)>,
    Vec<(Vec<SiconfiLoaRow>, String)>,
    Vec<ExtratoYearTuple>,
);

async fn fetch_siconfi_rreo_year_with_client(
    client: &reqwest::Client,
    ibge_code: &str,
    year: i64,
    current_year: i64,
    extrato_opt: Option<&(SiconfiExtratoSummary, String, String)>,
) -> OfficialFetchOutcome<RreoYearBundle> {
    let default_url = format!(
        "{SICONFI_RREO_BASE}?an_exercicio={year}&nr_periodo=6&co_tipo_demonstrativo=RREO&no_anexo=RREO-Anexo%2002&id_ente={ibge_code}"
    );
    if is_distrito_federal_ibge(ibge_code) {
        return OfficialFetchOutcome::Inapplicable {
            reference_year: Some(year),
            source_url: default_url,
            payload_sha256: sha256_hex(b"INAPPLICABLE_DF_MUNICIPAL_RREO"),
            detail: String::from(
                "Distrito Federal (CF/88 art. 32): ente federativo sem esfera municipal; RREO municipal no SICONFI é estruturalmente inaplicável.",
            ),
        };
    }

    let mut optimized_periods: Vec<i64> = Vec::new();
    let candidate_periods: &[i64] = if let Some((ext, ext_url, ext_hash)) = extrato_opt {
        match ext.latest_rreo_period {
            Some(p) => {
                optimized_periods.push(p);
                for fallback_p in [6, 5, 4, 3, 2, 1] {
                    if fallback_p != p && fallback_p < p {
                        optimized_periods.push(fallback_p);
                    }
                }
                &optimized_periods
            }
            None => {
                return OfficialFetchOutcome::EntityOmissionVerified {
                    reference_year: Some(year),
                    source_url: ext_url.clone(),
                    payload_sha256: ext_hash.clone(),
                    detail: format!(
                        "Omissão verificada via SICONFI extrato_entregas: Prefeitura sem RREO entregue em {year}."
                    ),
                };
            }
        }
    } else {
        &[6, 5, 4, 3, 2, 1]
    };
    let mut verified_empty: Option<(String, String)> = None;

    for &periodo in candidate_periods {
        let url_02 = format!(
            "{SICONFI_RREO_BASE}?an_exercicio={year}&nr_periodo={periodo}&co_tipo_demonstrativo=RREO&no_anexo=RREO-Anexo%2002&id_ente={ibge_code}"
        );
        let Ok((status_02, bytes_02)) = get_bytes_with_retry(client, &url_02, &[], 2).await else {
            continue;
        };
        if !(200..300).contains(&status_02) {
            continue;
        }
        let Ok(rows) = parse_siconfi_rreo_02_rows(&bytes_02, year, periodo, current_year) else {
            continue;
        };
        if rows.is_empty() {
            verified_empty = Some((url_02, sha256_hex(&bytes_02)));
            continue;
        }

        let subfuncs = parse_siconfi_rreo_02_subfunctions(&bytes_02, year, periodo, current_year)
            .ok()
            .flatten();

        // Consulta também RREO-Anexo 01 e RREO-Anexo 07 para o mesmo exercício/bimestre.
        let url_01 = format!(
            "{SICONFI_RREO_BASE}?an_exercicio={year}&nr_periodo={periodo}&co_tipo_demonstrativo=RREO&no_anexo=RREO-Anexo%2001&id_ente={ibge_code}"
        );
        let mut combined = bytes_02;
        let summary_01 = match get_bytes_with_retry(client, &url_01, &[], 1).await {
            Ok((st, b1)) if (200..300).contains(&st) => {
                combined.extend_from_slice(&b1);
                parse_siconfi_rreo_01_summary(&b1, year, periodo, current_year)
                    .ok()
                    .flatten()
            }
            _ => None,
        };

        let url_07 = format!(
            "{SICONFI_RREO_BASE}?an_exercicio={year}&nr_periodo={periodo}&co_tipo_demonstrativo=RREO&no_anexo=RREO-Anexo%2007&id_ente={ibge_code}"
        );
        let summary_07 = match get_bytes_with_retry(client, &url_07, &[], 1).await {
            Ok((st, b7)) if (200..300).contains(&st) => {
                combined.extend_from_slice(&b7);
                parse_siconfi_rreo_07_summary(&b7, year, periodo, current_year)
                    .ok()
                    .flatten()
                    .map(|s| (s, url_07))
            }
            _ => None,
        };

        let ref_period = rows[0].reference_period.clone();
        let is_prov = rows[0].is_provisional;
        let cnt = rows.len();
        return OfficialFetchOutcome::Ingested {
            items: RreoYearBundle {
                rows,
                summary_01,
                summary_07,
                subfuncs,
                source_url: url_02.clone(),
                payload_sha256: sha256_hex(&combined),
                reference_period: ref_period.clone(),
                is_provisional: is_prov,
            },
            reference_year: Some(year),
            source_url: url_02,
            payload_sha256: sha256_hex(&combined),
            detail: format!(
                "SICONFI RREO Anexos 01/02 ({ref_period}, provisional={is_prov}): {cnt} funções LOA com dotação atualizada oficial."
            ),
        };
    }

    if let Some((url, hash)) = verified_empty {
        OfficialFetchOutcome::EntityOmissionVerified {
            reference_year: Some(year),
            source_url: url,
            payload_sha256: hash,
            detail: format!(
                "Omissão verificada: município sem RREO-Anexo 02 publicado no SICONFI para {year}."
            ),
        }
    } else {
        OfficialFetchOutcome::SourceUnavailable {
            source_url: default_url,
            detail: format!("API SICONFI RREO ({year}) temporariamente indisponível."),
        }
    }
}

async fn fetch_siconfi_rgf_year_with_client(
    client: &reqwest::Client,
    ibge_code: &str,
    year: i64,
    current_year: i64,
    extrato_opt: Option<&(SiconfiExtratoSummary, String, String)>,
) -> OfficialFetchOutcome<SiconfiRgfMetrics> {
    let default_url = format!(
        "{SICONFI_RGF_BASE}?an_exercicio={year}&in_periodicidade=Q&nr_periodo=3&co_tipo_demonstrativo=RGF&co_poder=E&id_ente={ibge_code}"
    );
    if is_distrito_federal_ibge(ibge_code) {
        return OfficialFetchOutcome::Inapplicable {
            reference_year: Some(year),
            source_url: default_url,
            payload_sha256: sha256_hex(b"INAPPLICABLE_DF_MUNICIPAL_RGF"),
            detail: String::from(
                "Distrito Federal (CF/88 art. 32): RGF municipal no SICONFI é estruturalmente inaplicável.",
            ),
        };
    }

    let mut optimized_attempts: Vec<(String, i64)> = Vec::new();
    let mut verified_empty: Option<(String, String)> = None;
    let fallback_attempts: &[(&str, i64)] = &[("Q", 3), ("Q", 2), ("Q", 1), ("S", 2), ("S", 1)];

    let attempts: Vec<(&str, i64)> = if let Some((ext, ext_url, ext_hash)) = extrato_opt {
        match ext.latest_rgf_period {
            Some((ref per, num)) => {
                optimized_attempts.push((per.clone(), num));
                for &(fp, fn_) in fallback_attempts {
                    if fp != per || fn_ != num {
                        optimized_attempts.push((String::from(fp), fn_));
                    }
                }
                optimized_attempts
                    .iter()
                    .map(|(p, n)| (p.as_str(), *n))
                    .collect()
            }
            None => {
                return OfficialFetchOutcome::EntityOmissionVerified {
                    reference_year: Some(year),
                    source_url: ext_url.clone(),
                    payload_sha256: ext_hash.clone(),
                    detail: format!(
                        "Omissão verificada via SICONFI extrato_entregas: Executivo sem RGF entregue em {year}."
                    ),
                };
            }
        }
    } else {
        fallback_attempts.to_vec()
    };

    for (per, num) in attempts {
        let url = format!(
            "{SICONFI_RGF_BASE}?an_exercicio={year}&in_periodicidade={per}&nr_periodo={num}&co_tipo_demonstrativo=RGF&co_poder=E&id_ente={ibge_code}"
        );
        let Ok((status, bytes)) = get_bytes_with_retry(client, &url, &[], 2).await else {
            continue;
        };
        if !(200..300).contains(&status) {
            continue;
        }
        let hash = sha256_hex(&bytes);
        let Ok(parsed) = parse_siconfi_rgf_metrics(&bytes, year, num, per, current_year) else {
            continue;
        };
        if let Some(mut metrics) = parsed {
            // Consulta RGF-Anexo 05 (Disponibilidade de Caixa × RP) no mesmo período; falha/omissão é ignorada sem quebrar RGF-01.
            let url_05 = format!(
                "{SICONFI_RGF_BASE}?an_exercicio={year}&in_periodicidade={per}&nr_periodo={num}&co_tipo_demonstrativo=RGF&no_anexo=RGF-Anexo%2005&co_poder=E&id_ente={ibge_code}"
            );
            let mut combined = bytes;
            if let Ok((st5, b5)) = get_bytes_with_retry(client, &url_05, &[], 1).await
                && (200..300).contains(&st5)
                && let Ok(Some(m05)) = parse_siconfi_rgf_05_metrics(&b5, year, num, per, current_year)
            {
                combined.extend_from_slice(&b5);
                metrics.rgf_05 = Some((m05, url_05));
            }
            let combined_hash = sha256_hex(&combined);
            let ref_p = metrics.reference_period.clone();
            return OfficialFetchOutcome::Ingested {
                items: metrics,
                reference_year: Some(year),
                source_url: url,
                payload_sha256: combined_hash,
                detail: format!("SICONFI RGF Poder Executivo ({ref_p}) ingerido."),
            };
        }
        verified_empty = Some((url, hash));
    }

    if let Some((url, hash)) = verified_empty {
        OfficialFetchOutcome::EntityOmissionVerified {
            reference_year: Some(year),
            source_url: url,
            payload_sha256: hash,
            detail: format!("Omissão verificada: município sem RGF publicado no SICONFI para {year}."),
        }
    } else {
        OfficialFetchOutcome::SourceUnavailable {
            source_url: default_url,
            detail: format!("API SICONFI RGF ({year}) temporariamente indisponível."),
        }
    }
}

fn is_rreo_period_provisional(reference_period: &str, fallback_flag: bool) -> bool {
    let up = reference_period.trim().to_ascii_uppercase();
    if up.ends_with("-B1")
        || up.ends_with("-B2")
        || up.ends_with("-B3")
        || up.ends_with("-B4")
        || up.ends_with("-B5")
    {
        return true;
    }
    if up.ends_with("-B6") {
        return false;
    }
    fallback_flag
}

pub fn persist_siconfi_rreo_rows_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    items: &[SiconfiRreoLoaRow],
    source_url: &str,
    now: &str,
) -> StoreResult<usize> {
    let upsert_sql = "INSERT INTO budget_execution_loa (
            territory_id, authority_unit_id, policy_domain_code, fiscal_year,
            loa_function_code, authorized_cents, committed_cents, liquidated_cents,
            paid_cents, source_name, source_url, reference_period, is_provisional,
            budget_basis, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9,
                   'Tesouro Nacional — SICONFI (RREO Anexo 02 Oficial)', ?10, ?11, ?12,
                   'loa_authorized', ?13)
         ON CONFLICT(territory_id, policy_domain_code, fiscal_year, source_name) DO UPDATE SET
            authority_unit_id = EXCLUDED.authority_unit_id,
            loa_function_code = EXCLUDED.loa_function_code,
            authorized_cents = EXCLUDED.authorized_cents,
            committed_cents = EXCLUDED.committed_cents,
            liquidated_cents = EXCLUDED.liquidated_cents,
            paid_cents = CASE WHEN EXCLUDED.paid_cents > 0 THEN EXCLUDED.paid_cents ELSE budget_execution_loa.paid_cents END,
            source_url = EXCLUDED.source_url,
            reference_period = EXCLUDED.reference_period,
            is_provisional = EXCLUDED.is_provisional,
            budget_basis = 'loa_authorized',
            updated_at = EXCLUDED.updated_at";

    let mut cnt = 0_usize;
    for r in items {
        // Preserva `paid_cents` de eventual linha DCA anterior e remove a linha `dca_committed`
        // para impedir contagem dupla em `SUM(authorized_cents)` nos repositórios.
        let dca_paid: i64 = tx
            .query_opt(
                "SELECT COALESCE(MAX(paid_cents), 0) FROM budget_execution_loa
                 WHERE territory_id = ?1 AND policy_domain_code = ?2
                   AND fiscal_year = ?3 AND budget_basis = 'dca_committed'",
                &[
                    SqlParam::from(mun_tid),
                    SqlParam::from(r.policy_domain_code),
                    SqlParam::Int(r.fiscal_year),
                ],
            )?
            .and_then(|row| row.get_i64(0).ok())
            .unwrap_or(0);

        tx.execute(
            "DELETE FROM budget_execution_loa
             WHERE territory_id = ?1 AND policy_domain_code = ?2
               AND fiscal_year = ?3 AND budget_basis = 'dca_committed'",
            &[
                SqlParam::from(mun_tid),
                SqlParam::from(r.policy_domain_code),
                SqlParam::Int(r.fiscal_year),
            ],
        )?;

        let auth_id = find_managing_authority_for_domain_db(tx, mun_tid, r.policy_domain_code);
        let is_prov = is_rreo_period_provisional(&r.reference_period, r.is_provisional);
        tx.execute(
            upsert_sql,
            &[
                SqlParam::from(mun_tid),
                SqlParam::from(auth_id),
                SqlParam::from(r.policy_domain_code),
                SqlParam::Int(r.fiscal_year),
                SqlParam::from(r.loa_function_code),
                SqlParam::Int(r.authorized_cents),
                SqlParam::Int(r.committed_cents),
                SqlParam::Int(r.liquidated_cents),
                SqlParam::Int(dca_paid.max(0)),
                SqlParam::from(source_url),
                SqlParam::from(&r.reference_period),
                SqlParam::Int(if is_prov { 1 } else { 0 }),
                SqlParam::from(now),
            ],
        )?;
        cnt += 1;
    }
    Ok(cnt)
}

const INDICATOR_WITH_META_UPSERT_SQL: &str = "INSERT INTO territory_indicators (
        territory_id, metric_key, metric_value_x10000, unit, reference_year,
        source_name, source_url, is_provisional, reference_period, updated_at
     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
     ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
        metric_value_x10000 = EXCLUDED.metric_value_x10000,
        source_url = EXCLUDED.source_url,
        is_provisional = EXCLUDED.is_provisional,
        reference_period = EXCLUDED.reference_period,
        updated_at = EXCLUDED.updated_at";

#[allow(clippy::too_many_arguments)]
fn upsert_indicator_with_meta_db(
    tx: &impl SqlExec,
    territory_id: &str,
    metric_key: &str,
    value: f64,
    unit: &str,
    reference_year: i64,
    source_name: &str,
    source_url: &str,
    is_provisional: bool,
    reference_period: &str,
    now: &str,
) -> StoreResult<()> {
    let Some(scaled) = checked_scale_metric_x10000(value) else {
        return Ok(());
    };
    upsert_scaled_indicator_with_meta_db(
        tx,
        territory_id,
        metric_key,
        scaled,
        unit,
        reference_year,
        source_name,
        source_url,
        is_provisional,
        reference_period,
        now,
    )
}

#[allow(clippy::too_many_arguments)]
fn upsert_scaled_indicator_with_meta_db(
    tx: &impl SqlExec,
    territory_id: &str,
    metric_key: &str,
    scaled: i64,
    unit: &str,
    reference_year: i64,
    source_name: &str,
    source_url: &str,
    is_provisional: bool,
    reference_period: &str,
    now: &str,
) -> StoreResult<()> {
    tx.execute(
        INDICATOR_WITH_META_UPSERT_SQL,
        &[
            SqlParam::from(territory_id),
            SqlParam::from(metric_key),
            SqlParam::Int(scaled),
            SqlParam::from(unit),
            SqlParam::Int(reference_year),
            SqlParam::from(source_name),
            SqlParam::from(source_url),
            SqlParam::Int(if is_provisional { 1 } else { 0 }),
            SqlParam::from(reference_period),
            SqlParam::from(now),
        ],
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn persist_cents_metrics_with_meta_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    pairs: &[(&str, Option<i128>)],
    fiscal_year: i64,
    source_name: &str,
    source_url: &str,
    is_provisional: bool,
    reference_period: &str,
    now: &str,
) -> StoreResult<usize> {
    let mut cnt = 0_usize;
    for &(key, cents_opt) in pairs {
        if let Some(scaled) = cents_opt.and_then(checked_cents_to_x10000) {
            upsert_scaled_indicator_with_meta_db(
                tx,
                mun_tid,
                key,
                scaled,
                "BRL",
                fiscal_year,
                source_name,
                source_url,
                is_provisional,
                reference_period,
                now,
            )?;
            cnt += 1;
        }
    }
    Ok(cnt)
}

pub fn persist_siconfi_rreo_01_indicators_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    s: &SiconfiRreo01Summary,
    source_url: &str,
    now: &str,
) -> StoreResult<usize> {
    let src = "Tesouro Nacional — SICONFI (RREO Anexo 01 Oficial)";
    let pairs = [
        ("rreo_receita_prevista_atualizada_brl", s.receita_prevista_atualizada_brl),
        ("rreo_receita_realizada_brl", s.receita_realizada_brl),
        ("rreo_despesa_dotacao_atualizada_brl", s.despesa_dotacao_atualizada_brl),
        ("rreo_despesa_empenhada_brl", s.despesa_empenhada_brl),
        ("rreo_despesa_liquidada_brl", s.despesa_liquidada_brl),
        ("rreo_despesa_paga_brl", s.despesa_paga_brl),
        ("siconfi_rreo_despesa_paga_brl", s.despesa_paga_brl),
    ];
    let mut cnt = 0_usize;
    for (key, val_opt) in pairs {
        if let Some(v) = val_opt {
            upsert_indicator_with_meta_db(
                tx,
                mun_tid,
                key,
                v,
                "BRL",
                s.fiscal_year,
                src,
                source_url,
                s.is_provisional,
                &s.reference_period,
                now,
            )?;
            cnt += 1;
        }
    }
    Ok(cnt)
}

pub fn persist_siconfi_rreo_subfunc_indicators_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    sf: &SiconfiRreo02SubfuncMetrics,
    source_url: &str,
    now: &str,
) -> StoreResult<usize> {
    let src = "Tesouro Nacional — SICONFI (RREO Anexo 02 Subfunções Oficial)";
    let pairs = [
        ("siconfi_subfunc_301_atencao_basica_brl", sf.subfunc_301_atencao_basica_brl),
        ("siconfi_subfunc_302_assist_hospitalar_brl", sf.subfunc_302_assist_hospitalar_brl),
        ("siconfi_subfunc_365_educacao_infantil_brl", sf.subfunc_365_educacao_infantil_brl),
        ("siconfi_subfunc_361_ensino_fundamental_brl", sf.subfunc_361_ensino_fundamental_brl),
        ("siconfi_subfunc_511_saneamento_rural_brl", sf.subfunc_511_saneamento_rural_brl),
        ("siconfi_subfunc_512_saneamento_urbano_brl", sf.subfunc_512_saneamento_urbano_brl),
    ];
    let mut cnt = 0_usize;
    for (key, val_opt) in pairs {
        if let Some(v) = val_opt {
            upsert_indicator_with_meta_db(
                tx,
                mun_tid,
                key,
                v,
                "BRL",
                sf.fiscal_year,
                src,
                source_url,
                sf.is_provisional,
                &sf.reference_period,
                now,
            )?;
            cnt += 1;
        }
    }
    Ok(cnt)
}

pub fn persist_siconfi_rgf_indicators_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    m: &SiconfiRgfMetrics,
    source_url: &str,
    now: &str,
) -> StoreResult<usize> {
    let src = "Tesouro Nacional — SICONFI (RGF Poder Executivo Oficial)";
    let mut cnt = 0_usize;
    for (key, val_opt) in [
        ("rgf_despesa_pessoal_rcl_pct", m.despesa_pessoal_rcl_pct),
        ("rgf_dcl_rcl_pct", m.dcl_rcl_pct),
    ] {
        if let Some(v) = val_opt {
            upsert_indicator_with_meta_db(
                tx,
                mun_tid,
                key,
                v,
                "pct",
                m.fiscal_year,
                src,
                source_url,
                m.is_provisional,
                &m.reference_period,
                now,
            )?;
            cnt += 1;
        }
    }
    Ok(cnt)
}

pub fn persist_siconfi_rreo_07_indicators_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    s: &SiconfiRreo07Summary,
    source_url: &str,
    now: &str,
) -> StoreResult<usize> {
    persist_cents_metrics_with_meta_db(
        tx,
        mun_tid,
        &[
            ("siconfi_rreo07_rp_proc_pagar_brl", s.rp_proc_pagar_cents),
            ("siconfi_rreo07_rp_nao_proc_pagar_brl", s.rp_nao_proc_pagar_cents),
        ],
        s.fiscal_year,
        "Tesouro Nacional — SICONFI (RREO Anexo 07 Oficial)",
        source_url,
        s.is_provisional,
        &s.reference_period,
        now,
    )
}

pub fn persist_siconfi_rgf_05_indicators_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    m: &SiconfiRgf05Metrics,
    source_url: &str,
    now: &str,
) -> StoreResult<usize> {
    persist_cents_metrics_with_meta_db(
        tx,
        mun_tid,
        &[
            ("siconfi_rgf05_caixa_bruta_brl", m.caixa_bruta_cents),
            ("siconfi_rgf05_obrigacoes_fin_brl", m.obrigacoes_fin_cents),
            ("siconfi_rgf05_caixa_liquida_brl", m.caixa_liquida_cents),
        ],
        m.fiscal_year,
        "Tesouro Nacional — SICONFI (RGF Anexo 05 Oficial)",
        source_url,
        m.is_provisional,
        &m.reference_period,
        now,
    )
}

/// Persiste métricas laterais de entrega SICONFI (`siconfi_retificacoes_count` e `siconfi_atraso_entrega_dias`),
/// mantidas estritamente fora de `s_gov_ppm`.
pub fn persist_siconfi_extrato_indicators_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    fiscal_year: i64,
    ext: &SiconfiExtratoSummary,
    source_url: &str,
    now: &str,
) -> StoreResult<usize> {
    if ext.executive_deliveries_count == 0 {
        return Ok(0);
    }
    let src = "Tesouro Nacional — SICONFI (Extrato de Entregas)";
    let yr_str = fiscal_year.to_string();
    let mut cnt = 0_usize;
    upsert_indicator_with_meta_db(
        tx,
        mun_tid,
        "siconfi_retificacoes_count",
        ext.retificacoes_count as f64,
        "retificacoes",
        fiscal_year,
        src,
        source_url,
        false,
        &yr_str,
        now,
    )?;
    cnt += 1;
    if let Some(atraso_dias) = ext.max_atraso_entrega_dias {
        upsert_indicator_with_meta_db(
            tx,
            mun_tid,
            "siconfi_atraso_entrega_dias",
            atraso_dias as f64,
            "dias",
            fiscal_year,
            src,
            source_url,
            false,
            &yr_str,
            now,
        )?;
        cnt += 1;
    }
    Ok(cnt)
}

pub fn persist_siconfi_dca_ab_indicators_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    m: &SiconfiDcaAbMetrics,
    source_url: &str,
    now: &str,
) -> StoreResult<usize> {
    let src = "Tesouro Nacional — SICONFI (DCA-Anexo I-AB Oficial)";
    let yr_str = m.fiscal_year.to_string();
    let mut cnt = 0_usize;
    for (key, cents_opt) in [
        ("siconfi_dca_caixa_equivalentes_brl", m.caixa_equivalentes_cents),
        ("siconfi_dca_ativo_circulante_brl", m.ativo_circulante_cents),
        ("siconfi_dca_passivo_circulante_brl", m.passivo_circulante_cents),
    ] {
        if let Some(scaled) = cents_opt.and_then(checked_cents_to_x10000) {
            tx.execute(
                INDICATOR_WITH_META_UPSERT_SQL,
                &[
                    SqlParam::from(mun_tid),
                    SqlParam::from(key),
                    SqlParam::Int(scaled),
                    SqlParam::from("BRL"),
                    SqlParam::Int(m.fiscal_year),
                    SqlParam::from(src),
                    SqlParam::from(source_url),
                    SqlParam::Int(0),
                    SqlParam::from(&yr_str),
                    SqlParam::from(now),
                ],
            )?;
            cnt += 1;
        }
    }
    Ok(cnt)
}

async fn fetch_siconfi_dca_ab_year_with_client(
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

async fn fetch_siconfi_dca_ie_year_with_client(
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

// --- Tesouro Transparente CKAN Transferências (`tabmun.csv` + FUNDEB/FPM/Mensal) ---

#[derive(Debug, Clone, Default)]
pub struct TabmunLookup {
    pub siafi_to_ibge7: HashMap<String, String>,
    pub uf_name_to_ibge7: HashMap<(String, String), String>,
}

impl TabmunLookup {
    pub fn resolve_by_siafi_or_name(&self, siafi_raw: &str, uf_raw: &str, mun_raw: &str) -> Option<&String> {
        let siafi_digits = digits_only(siafi_raw);
        if !siafi_digits.is_empty() {
            let padded = format!("{siafi_digits:0>4}");
            if let Some(ibge) = self.siafi_to_ibge7.get(&padded) {
                return Some(ibge);
            }
        }
        let uf_up = uf_raw.trim().to_ascii_uppercase();
        let mun_norm = normalize_pt_ascii(mun_raw);
        self.uf_name_to_ibge7.get(&(uf_up, mun_norm))
    }
}

/// Faz parsing do `tabmun.csv` (sem cabeçalho: `SIAFI;CNPJ;MUNICIPIO;UF;IBGE7`).
pub(crate) fn parse_tabmun_csv(raw_bytes: &[u8]) -> TabmunLookup {
    let text = decode_latin1_or_utf8(raw_bytes);
    let mut lookup = TabmunLookup::default();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let delim = detect_csv_delimiter(line);
        let cols = parse_delimited_line(line, delim);
        if cols.len() < 5 {
            continue;
        }
        let siafi = digits_only(&cols[0]);
        let name = cols[2].trim();
        let uf = cols[3].trim().to_ascii_uppercase();
        let ibge7 = digits_only(&cols[4]);
        if siafi.is_empty() || ibge7.len() != 7 || uf.len() != 2 {
            continue;
        }
        let padded = format!("{siafi:0>4}");
        lookup.siafi_to_ibge7.insert(padded, ibge7.clone());
        lookup
            .uf_name_to_ibge7
            .insert((uf, normalize_pt_ascii(name)), ibge7);
    }
    lookup
}

fn parse_pt_brl_float(raw: &str) -> Option<f64> {
    let s = raw.trim();
    if s.is_empty() || s == "-" || s.eq_ignore_ascii_case("n.d.") {
        return None;
    }
    let clean = s.replace(' ', "");
    if clean.contains(',') && clean.contains('.') {
        clean.replace('.', "").replace(',', ".").parse::<f64>().ok()
    } else if clean.contains(',') {
        clean.replace(',', ".").parse::<f64>().ok()
    } else {
        clean.parse::<f64>().ok()
    }
}

#[derive(Debug, Clone)]
pub struct AnnualTransferPoint {
    pub ibge7: String,
    pub year: i64,
    pub total_brl: f64,
    pub reference_period: String,
    pub is_provisional: bool,
}

/// Faz parsing de séries mensais matriciais do Tesouro CKAN (`fundeb-por-municipio.csv`,
/// `fpm-por-municipio.csv`) com join SIAFI->IBGE7 via `tabmun.csv`, agregando por ano.
pub(crate) fn parse_tesouro_annual_matrix_csv(
    raw_bytes: &[u8],
    tabmun: &TabmunLookup,
    target_years: &[i64],
    current_year: i64,
) -> Vec<AnnualTransferPoint> {
    let text = decode_latin1_or_utf8(raw_bytes);
    let mut lines = text.lines();
    let Some(header) = lines.next() else {
        return Vec::new();
    };
    let delim = detect_csv_delimiter(header);
    let hdr_cols = parse_delimited_line(header, delim);
    let headers: HashMap<String, usize> = hdr_cols
        .iter()
        .enumerate()
        .map(|(i, h)| (normalize_header_key(h), i))
        .collect();

    let Some(i_cod) = headers.get("cod_mun").copied() else {
        return Vec::new();
    };
    let i_mun = headers.get("municipio").copied();
    let i_uf = headers.get("uf").copied();
    let i_mes = headers.get("mes").copied();

    let year_filter: HashSet<i64> = target_years.iter().copied().collect();
    let mut year_cols: Vec<(i64, usize)> = Vec::new();
    for (idx, h) in hdr_cols.iter().enumerate() {
        if let Ok(yr) = h.trim().parse::<i64>()
            && (2007..=2035).contains(&yr)
            && (year_filter.is_empty() || year_filter.contains(&yr))
        {
            year_cols.push((yr, idx));
        }
    }
    if year_cols.is_empty() {
        return Vec::new();
    }

    // (ibge7, year) -> (sum_brl, max_month, months_seen)
    let mut acc: HashMap<(String, i64), (f64, i64, BTreeSet<i64>)> = HashMap::new();
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let cols = parse_delimited_line(line, delim);
        let cod = cols.get(i_cod).map(String::as_str).unwrap_or("");
        let mun = i_mun.and_then(|i| cols.get(i)).map(String::as_str).unwrap_or("");
        let uf = i_uf.and_then(|i| cols.get(i)).map(String::as_str).unwrap_or("");
        let Some(ibge7) = tabmun.resolve_by_siafi_or_name(cod, uf, mun) else {
            continue;
        };
        let mes = i_mes
            .and_then(|i| cols.get(i))
            .and_then(|s| s.trim().parse::<i64>().ok())
            .unwrap_or(12)
            .clamp(1, 12);

        for &(yr, col_idx) in &year_cols {
            let Some(val) = cols.get(col_idx).and_then(|s| parse_pt_brl_float(s)) else {
                continue;
            };
            if val <= 0.0 {
                continue;
            }
            let entry = acc
                .entry((ibge7.clone(), yr))
                .or_insert_with(|| (0.0, 0, BTreeSet::new()));
            entry.0 += val;
            entry.1 = entry.1.max(mes);
            entry.2.insert(mes);
        }
    }

    let mut out: Vec<AnnualTransferPoint> = acc
        .into_iter()
        .map(|((ibge7, year), (total_brl, max_month, months))| AnnualTransferPoint {
            ibge7,
            year,
            total_brl,
            reference_period: format!("{year}-M{max_month:02}"),
            is_provisional: months.len() < 12 && (year >= current_year || max_month < 12),
        })
        .collect();
    out.sort_by(|a, b| a.ibge7.cmp(&b.ibge7).then_with(|| a.year.cmp(&b.year)));
    out
}

#[derive(Debug, Clone)]
pub struct MonthlyTransferPoint {
    pub ibge7: String,
    pub year: i64,
    pub month: i64,
    pub total_brl: f64,
    pub fpm_brl: f64,
    pub fundeb_brl: f64,
}

/// Faz parsing de `transferenciamensalmunicipiosYYYYMM.csv` (`Município;UF;ANO;Mês;1º..3º Decêndio;...;Transferência`),
/// resolvendo IBGE7 via `tabmun.csv`.
pub(crate) fn parse_tesouro_transferencia_mensal_csv(
    raw_bytes: &[u8],
    tabmun: &TabmunLookup,
) -> Vec<MonthlyTransferPoint> {
    let text = decode_latin1_or_utf8(raw_bytes);
    let mut lines = text.lines();
    let Some(header) = lines.next() else {
        return Vec::new();
    };
    let delim = detect_csv_delimiter(header);
    let headers: HashMap<String, usize> = parse_delimited_line(header, delim)
        .into_iter()
        .enumerate()
        .map(|(i, h)| (normalize_header_key(&h), i))
        .collect();

    let Some(i_mun) = headers.get("municipio").copied() else {
        return Vec::new();
    };
    let Some(i_uf) = headers.get("uf").copied() else {
        return Vec::new();
    };
    let Some(i_ano) = headers.get("ano").copied() else {
        return Vec::new();
    };
    let Some(i_mes) = headers.get("mes").copied() else {
        return Vec::new();
    };
    let i_d1 = headers.get("1o_decendio").or_else(|| headers.get("1_decendio")).copied();
    let i_d2 = headers.get("2o_decendio").or_else(|| headers.get("2_decendio")).copied();
    let i_d3 = headers.get("3o_decendio").or_else(|| headers.get("3_decendio")).copied();
    let i_transf = headers.get("transferencia").copied();

    // (ibge7, ano, mes) -> (total, fpm, fundeb)
    let mut acc: HashMap<(String, i64, i64), (f64, f64, f64)> = HashMap::new();
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let cols = parse_delimited_line(line, delim);
        let mun = cols.get(i_mun).map(String::as_str).unwrap_or("");
        let uf = cols.get(i_uf).map(String::as_str).unwrap_or("");
        let Some(ibge7) = tabmun.resolve_by_siafi_or_name("", uf, mun) else {
            continue;
        };
        let Some(ano) = cols.get(i_ano).and_then(|s| s.trim().parse::<i64>().ok()) else {
            continue;
        };
        let Some(mes) = cols.get(i_mes).and_then(|s| s.trim().parse::<i64>().ok()) else {
            continue;
        };
        let sum_dec = [i_d1, i_d2, i_d3]
            .into_iter()
            .flatten()
            .filter_map(|idx| cols.get(idx).and_then(|s| parse_pt_brl_float(s)))
            .sum::<f64>();
        if sum_dec <= 0.0 {
            continue;
        }
        let t_kind = i_transf
            .and_then(|i| cols.get(i))
            .map(|s| s.trim().to_ascii_uppercase())
            .unwrap_or_default();
        let entry = acc.entry((ibge7.clone(), ano, mes)).or_insert((0.0, 0.0, 0.0));
        entry.0 += sum_dec;
        if t_kind == "FPM" {
            entry.1 += sum_dec;
        } else if t_kind == "FUNDEB" {
            entry.2 += sum_dec;
        }
    }

    let mut out: Vec<MonthlyTransferPoint> = acc
        .into_iter()
        .map(|((ibge7, year, month), (total_brl, fpm_brl, fundeb_brl))| MonthlyTransferPoint {
            ibge7,
            year,
            month,
            total_brl,
            fpm_brl,
            fundeb_brl,
        })
        .collect();
    out.sort_by(|a, b| {
        a.ibge7
            .cmp(&b.ibge7)
            .then_with(|| a.year.cmp(&b.year))
            .then_with(|| a.month.cmp(&b.month))
    });
    out
}

pub(crate) fn select_ckan_resource_url(bytes: &[u8], url_substring: &str) -> Option<String> {
    let val = serde_json::from_slice::<Value>(bytes).ok()?;
    let resources = val.pointer("/result/resources")?.as_array()?;
    let needle = url_substring.to_ascii_lowercase();
    let mut best: Option<(String, String)> = None; // (yyyymm_or_last_mod, url)
    for res in resources {
        let Some(u) = res.get("url").and_then(Value::as_str) else {
            continue;
        };
        if !u.to_ascii_lowercase().contains(&needle) {
            continue;
        }
        let stamp = res
            .get("last_modified")
            .or_else(|| res.get("created"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if best.as_ref().is_none_or(|(b_st, b_u)| (stamp.as_str(), u) > (b_st.as_str(), b_u.as_str())) {
            best = Some((stamp, u.to_owned()));
        }
    }
    best.map(|(_, u)| u)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TesouroTransfersReport {
    pub status: String,
    pub territories_updated: usize,
    pub indicators_upserted: usize,
    pub payload_sha256: Option<String>,
    pub detail: String,
}

async fn resolve_cached_or_download_ckan(
    client: Option<&reqwest::Client>,
    cache_path: &Path,
    ckan_package_id: &str,
    url_needle: &str,
    fallback_url: &str,
    online: bool,
) -> Result<(String, Vec<u8>), String> {
    if cache_path.is_file()
        && let Ok(bytes) = std::fs::read(cache_path)
        && !bytes.is_empty()
    {
        return Ok((fallback_url.to_owned(), bytes));
    }
    if !online {
        return Err(format!("Cache local ausente em {} (modo offline).", cache_path.display()));
    }
    let Some(c) = client else {
        return Err(String::from("Cliente HTTP indisponível."));
    };
    let pkg_url = format!("{TESOURO_CKAN_PACKAGE_SHOW}?id={ckan_package_id}");
    let discovered = match get_bytes_with_retry(c, &pkg_url, &[], 1).await {
        Ok((st, b)) if (200..300).contains(&st) => select_ckan_resource_url(&b, url_needle),
        _ => None,
    };
    let mut urls: Vec<&str> = Vec::new();
    if let Some(ref d) = discovered {
        urls.push(d.as_str());
    }
    if discovered.as_deref() != Some(fallback_url) {
        urls.push(fallback_url);
    }
    let (used_url, _sha) = stream_download_to_cache(c, &urls, cache_path).await?;
    let bytes = std::fs::read(cache_path).map_err(|e| format!("Falha ao ler cache {}: {e}", cache_path.display()))?;
    Ok((used_url, bytes))
}

/// Sincroniza transferências oficiais do Tesouro Transparente CKAN (`fundeb-por-municipio.csv`,
/// `fpm-por-municipio.csv` e `transferenciamensalmunicipios...csv`) via `tabmun.csv` (SIAFI->IBGE7).
pub async fn sync_tesouro_transferencias_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    online: bool,
    uf_filter: Option<&str>,
    years: &[i64],
) -> StoreResult<TesouroTransfersReport> {
    db.init_schema()?;
    let cache_dir = source_cache_dir(raw_dir, "siconfi");
    let client = build_http_client(45).ok();
    let target_years: Vec<i64> = if years.is_empty() {
        DEFAULT_RREO_YEARS.to_vec()
    } else {
        years.to_vec()
    };

    let tabmun_res = resolve_cached_or_download_ckan(
        client.as_ref(),
        &cache_dir.join("tabmun.csv"),
        "lista-de-municipios-do-siafi",
        "tabmun.csv",
        TABMUN_FALLBACK_URL,
        online,
    )
    .await;
    let Ok((tabmun_url, tabmun_bytes)) = tabmun_res else {
        return Ok(TesouroTransfersReport {
            status: String::from("source_unavailable"),
            territories_updated: 0,
            indicators_upserted: 0,
            payload_sha256: None,
            detail: String::from("tabmun.csv do Tesouro CKAN indisponível."),
        });
    };
    let tabmun = parse_tabmun_csv(&tabmun_bytes);

    let fundeb_res = resolve_cached_or_download_ckan(
        client.as_ref(),
        &cache_dir.join("fundeb-por-municipio.csv"),
        "transferencias-obrigatorias-da-uniao-por-municipio",
        "fundeb-por-municipio.csv",
        FUNDEB_FALLBACK_URL,
        online,
    )
    .await;
    let fpm_res = resolve_cached_or_download_ckan(
        client.as_ref(),
        &cache_dir.join("fpm-por-municipio.csv"),
        "transferencias-obrigatorias-da-uniao-por-municipio",
        "fpm-por-municipio.csv",
        FPM_FALLBACK_URL,
        online,
    )
    .await;
    let mensal_res = resolve_cached_or_download_ckan(
        client.as_ref(),
        &cache_dir.join("transferenciamensalmunicipios_latest.csv"),
        "transferencias-constitucionais-para-municipios",
        "transferenciamensalmunicipios2026",
        TRANSF_MENSAL_FALLBACK_URL,
        online,
    )
    .await;

    let current_year = current_utc_year();
    let mut file_paths = vec![cache_dir.join("tabmun.csv")];
    let mut fundeb_pts = Vec::new();
    let mut fundeb_url = FUNDEB_FALLBACK_URL.to_owned();
    if let Ok((u, bytes)) = fundeb_res {
        fundeb_url = u;
        file_paths.push(cache_dir.join("fundeb-por-municipio.csv"));
        fundeb_pts = parse_tesouro_annual_matrix_csv(&bytes, &tabmun, &target_years, current_year);
    }
    let mut fpm_pts = Vec::new();
    let mut fpm_url = FPM_FALLBACK_URL.to_owned();
    if let Ok((u, bytes)) = fpm_res {
        fpm_url = u;
        file_paths.push(cache_dir.join("fpm-por-municipio.csv"));
        fpm_pts = parse_tesouro_annual_matrix_csv(&bytes, &tabmun, &target_years, current_year);
    }
    let mut mensal_pts = Vec::new();
    let mut mensal_url = TRANSF_MENSAL_FALLBACK_URL.to_owned();
    if let Ok((u, bytes)) = mensal_res {
        mensal_url = u;
        file_paths.push(cache_dir.join("transferenciamensalmunicipios_latest.csv"));
        mensal_pts = parse_tesouro_transferencia_mensal_csv(&bytes, &tabmun);
    }

    if fundeb_pts.is_empty() && fpm_pts.is_empty() && mensal_pts.is_empty() {
        return Ok(TesouroTransfersReport {
            status: String::from("source_unavailable"),
            territories_updated: 0,
            indicators_upserted: 0,
            payload_sha256: None,
            detail: format!("CSVs de transferências do Tesouro CKAN indisponíveis (tabmun={tabmun_url})."),
        });
    }

    let combined_sha = hash_multiple_files(&file_paths)?;
    let uf_parent = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| format!("br-{}", u.to_lowercase()));
    let mun_rows = if let Some(ref pid) = uf_parent {
        db.query_rows(
            "SELECT id, ibge_code FROM territories
             WHERE level = 'municipality' AND ibge_code IS NOT NULL AND parent_id = ?1",
            &[SqlParam::from(pid)],
        )?
    } else {
        db.query_rows(
            "SELECT id, ibge_code FROM territories
             WHERE level = 'municipality' AND ibge_code IS NOT NULL",
            &[],
        )?
    };
    let mun_by_ibge: HashMap<String, String> = mun_rows
        .into_iter()
        .filter_map(|r| Some((r.get_string(1).ok()?, r.get_string(0).ok()?)))
        .collect();

    let now = utc_now_iso();
    let mut touched: HashMap<String, (usize, Option<i64>, Option<String>, bool)> = HashMap::new();
    let mut indicators_upserted = 0_usize;

    db.in_transaction(|tx| {
        let mut record_touch = |tid: &str, yr: i64, period: &str, prov: bool| {
            let e = touched.entry(tid.to_owned()).or_insert((0, None, None, false));
            e.0 += 1;
            if e.1.is_none_or(|cur| yr >= cur) {
                e.1 = Some(yr);
                e.2 = Some(period.to_owned());
                e.3 = prov;
            }
        };

        for pt in &fundeb_pts {
            let Some(tid) = mun_by_ibge.get(&pt.ibge7) else {
                continue;
            };
            upsert_indicator_with_meta_db(
                tx,
                tid,
                "tesouro_fundeb_transferido_brl",
                pt.total_brl,
                "BRL",
                pt.year,
                "Tesouro Transparente CKAN — Transferências Obrigatórias (FUNDEB)",
                &fundeb_url,
                pt.is_provisional,
                &pt.reference_period,
                &now,
            )?;
            indicators_upserted += 1;
            record_touch(tid, pt.year, &pt.reference_period, pt.is_provisional);
        }

        for pt in &fpm_pts {
            let Some(tid) = mun_by_ibge.get(&pt.ibge7) else {
                continue;
            };
            upsert_indicator_with_meta_db(
                tx,
                tid,
                "tesouro_fpm_transferido_brl",
                pt.total_brl,
                "BRL",
                pt.year,
                "Tesouro Transparente CKAN — Transferências Obrigatórias (FPM)",
                &fpm_url,
                pt.is_provisional,
                &pt.reference_period,
                &now,
            )?;
            indicators_upserted += 1;
            record_touch(tid, pt.year, &pt.reference_period, pt.is_provisional);
        }

        for pt in &mensal_pts {
            let Some(tid) = mun_by_ibge.get(&pt.ibge7) else {
                continue;
            };
            let ref_p = format!("{}-M{:02}", pt.year, pt.month);
            upsert_indicator_with_meta_db(
                tx,
                tid,
                "tesouro_transferencias_constitucionais_mes_brl",
                pt.total_brl,
                "BRL",
                pt.year,
                "Tesouro Transparente CKAN — Transferências Constitucionais Mensais",
                &mensal_url,
                true,
                &ref_p,
                &now,
            )?;
            indicators_upserted += 1;
            if pt.fpm_brl > 0.0 {
                upsert_indicator_with_meta_db(
                    tx,
                    tid,
                    "tesouro_fpm_mes_brl",
                    pt.fpm_brl,
                    "BRL",
                    pt.year,
                    "Tesouro Transparente CKAN — Transferências Constitucionais Mensais",
                    &mensal_url,
                    true,
                    &ref_p,
                    &now,
                )?;
                indicators_upserted += 1;
            }
            if pt.fundeb_brl > 0.0 {
                upsert_indicator_with_meta_db(
                    tx,
                    tid,
                    "tesouro_fundeb_mes_brl",
                    pt.fundeb_brl,
                    "BRL",
                    pt.year,
                    "Tesouro Transparente CKAN — Transferências Constitucionais Mensais",
                    &mensal_url,
                    true,
                    &ref_p,
                    &now,
                )?;
                indicators_upserted += 1;
            }
            record_touch(tid, pt.year, &ref_p, true);
        }

        for (tid, (cnt, max_yr, ref_p, is_prov)) in &touched {
            let meta = ProvenanceMeta {
                source_total_records: Some(*cnt as i64),
                is_truncated: false,
                reference_period: ref_p.as_deref(),
                is_provisional: *is_prov,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                tid,
                "A",
                "tesouro_transferencias",
                "Tesouro Transparente CKAN — Transferências Constitucionais / FUNDEB",
                "ingested",
                *max_yr,
                *cnt as i64,
                Some(&fundeb_url),
                Some(&combined_sha),
                &format!(
                    "{cnt} indicadores de transferências federais (FUNDEB/FPM/mensal via tabmun.csv) ingeridos."
                ),
                &now,
                &meta,
            )?;
        }
        Ok(())
    })?;

    Ok(TesouroTransfersReport {
        status: String::from("ingested"),
        territories_updated: touched.len(),
        indicators_upserted,
        payload_sha256: Some(combined_sha),
        detail: format!(
            "FUNDEB ({} pontos), FPM ({} pontos) e Mensal ({} pontos) ingeridos em {} municípios.",
            fundeb_pts.len(),
            fpm_pts.len(),
            mensal_pts.len(),
            touched.len()
        ),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiconfiRreoBatchReport {
    pub years_requested: Vec<i64>,
    pub municipalities_checked: usize,
    pub rreo_municipalities_ingested: usize,
    pub rreo_municipalities_inapplicable: usize,
    pub rreo_municipalities_omission_verified: usize,
    pub rreo_municipalities_unavailable: usize,
    pub loa_rows_upserted: usize,
    pub rreo_01_indicators_upserted: usize,
    pub rgf_municipalities_ingested: usize,
    pub rgf_indicators_upserted: usize,
    pub transfers: TesouroTransfersReport,
}

/// Sincroniza em lote SICONFI RREO (`RREO-Anexo 01` e `02`, `2019..=2025`, `budget_basis='loa_authorized'`),
/// SICONFI RGF (`rgf_despesa_pessoal_rcl_pct`, `rgf_dcl_rcl_pct`) e Tesouro CKAN Transferências
/// (`fundeb-por-municipio.csv`, `fpm-por-municipio.csv`, `transferenciamensalmunicipios...csv` via `tabmun.csv`),
/// otimizando as consultas por `/tt/extrato_entregas` (Poder Executivo) e suportando `--all-municipalities`.
pub async fn sync_siconfi_rreo_batch_with_options_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    online: bool,
    uf_filter: Option<&str>,
    limit: Option<usize>,
    years: &[i64],
    all_municipalities: bool,
) -> StoreResult<SiconfiRreoBatchReport> {
    db.init_schema()?;
    let target_years: Vec<i64> = if years.is_empty() {
        DEFAULT_RREO_YEARS.to_vec()
    } else {
        years.to_vec()
    };
    let current_year = current_utc_year();

    let selected = select_siconfi_municipality_targets(db, uf_filter, limit, all_municipalities)?;

    let mut report = SiconfiRreoBatchReport {
        years_requested: target_years.clone(),
        municipalities_checked: selected.len(),
        rreo_municipalities_ingested: 0,
        rreo_municipalities_inapplicable: 0,
        rreo_municipalities_omission_verified: 0,
        rreo_municipalities_unavailable: 0,
        loa_rows_upserted: 0,
        rreo_01_indicators_upserted: 0,
        rgf_municipalities_ingested: 0,
        rgf_indicators_upserted: 0,
        transfers: TesouroTransfersReport {
            status: String::from("pending"),
            territories_updated: 0,
            indicators_upserted: 0,
            payload_sha256: None,
            detail: String::new(),
        },
    };

    let client = if online { build_http_client(25).ok() } else { None };

    for chunk in selected.chunks(4) {
        let mut results = Vec::with_capacity(chunk.len());
        for (tid, ibge) in chunk {
            let tid_c = tid.clone();
            let ibge_c = ibge.clone();
            let years_c = target_years.clone();
            let client_c = client.clone();
            results.push(async move {
                if is_distrito_federal_ibge(&ibge_c) {
                    let df_rreo: OfficialFetchOutcome<RreoWithDcaPayload> =
                        OfficialFetchOutcome::Inapplicable {
                            reference_year: None,
                            source_url: format!("{SICONFI_RREO_BASE}?id_ente={ibge_c}"),
                            payload_sha256: sha256_hex(b"INAPPLICABLE_DF_MUNICIPAL_RREO"),
                            detail: String::from(
                                "Distrito Federal (CF/88 art. 32): ente federativo sem esfera municipal; RREO municipal no SICONFI é estruturalmente inaplicável.",
                            ),
                        };
                    let df_rgf: OfficialFetchOutcome<Vec<SiconfiRgfMetrics>> =
                        OfficialFetchOutcome::Inapplicable {
                            reference_year: None,
                            source_url: format!("{SICONFI_RGF_BASE}?id_ente={ibge_c}"),
                            payload_sha256: sha256_hex(b"INAPPLICABLE_DF_MUNICIPAL_RGF"),
                            detail: String::from(
                                "Distrito Federal (CF/88 art. 32): RGF municipal no SICONFI é estruturalmente inaplicável.",
                            ),
                        };
                    return (tid_c, df_rreo, df_rgf);
                }
                let Some(ref c) = client_c else {
                    let off_rreo = OfficialFetchOutcome::SourceUnavailable {
                        source_url: format!("{SICONFI_RREO_BASE}?id_ente={ibge_c}"),
                        detail: String::from("Modo offline ou cliente HTTP indisponível."),
                    };
                    let off_rgf = OfficialFetchOutcome::SourceUnavailable {
                        source_url: format!("{SICONFI_RGF_BASE}?id_ente={ibge_c}"),
                        detail: String::from("Modo offline ou cliente HTTP indisponível."),
                    };
                    return (tid_c, off_rreo, off_rgf);
                };

                let mut rreo_bundles = Vec::new();
                let mut rreo_empty: Option<(i64, String, String)> = None;
                let mut rgf_list = Vec::new();
                let mut rgf_empty: Option<(i64, String, String)> = None;
                let mut dca_ab_list: Vec<(SiconfiDcaAbMetrics, String)> = Vec::new();
                let mut dca_ie_list: Vec<(Vec<SiconfiLoaRow>, String)> = Vec::new();
                let mut extrato_list: Vec<ExtratoYearTuple> = Vec::new();
                let mut latest_pub_at: Option<String> = None;

                for yr in years_c {
                    let extrato = fetch_siconfi_extrato_entregas(c, &ibge_c, yr).await;
                    if let Some((ref ext, ref ext_url, _)) = extrato {
                        if ext.executive_deliveries_count > 0 {
                            extrato_list.push((yr, ext.clone(), ext_url.clone()));
                        }
                        if let Some(ref pub_dt) = ext.latest_published_at
                            && latest_pub_at.as_deref().is_none_or(|cur| pub_dt.as_str() > cur)
                        {
                            latest_pub_at = Some(pub_dt.clone());
                        }
                        if ext.has_dca {
                            if let Some(ab) = fetch_siconfi_dca_ab_year_with_client(c, &ibge_c, yr).await {
                                dca_ab_list.push(ab);
                            }
                            if let Some(ie) = fetch_siconfi_dca_ie_year_with_client(c, &ibge_c, yr).await {
                                dca_ie_list.push(ie);
                            }
                        }
                    }
                    match fetch_siconfi_rreo_year_with_client(
                        c,
                        &ibge_c,
                        yr,
                        current_year,
                        extrato.as_ref(),
                    )
                    .await
                    {
                        OfficialFetchOutcome::Ingested { items, .. } => rreo_bundles.push(items),
                        OfficialFetchOutcome::EntityOmissionVerified {
                            reference_year,
                            source_url,
                            payload_sha256,
                            ..
                        } => rreo_empty = Some((reference_year.unwrap_or(yr), source_url, payload_sha256)),
                        _ => {}
                    }
                    match fetch_siconfi_rgf_year_with_client(
                        c,
                        &ibge_c,
                        yr,
                        current_year,
                        extrato.as_ref(),
                    )
                    .await
                    {
                        OfficialFetchOutcome::Ingested { items, .. } => rgf_list.push(items),
                        OfficialFetchOutcome::EntityOmissionVerified {
                            reference_year,
                            source_url,
                            payload_sha256,
                            ..
                        } => rgf_empty = Some((reference_year.unwrap_or(yr), source_url, payload_sha256)),
                        _ => {}
                    }
                }

                let pub_suffix = latest_pub_at
                    .as_deref()
                    .map(|dt| format!("; source_published_at={dt}"))
                    .unwrap_or_default();

                let rreo_out = if !rreo_bundles.is_empty() {
                    let latest = rreo_bundles.iter().max_by_key(|b| b.rows[0].fiscal_year).unwrap();
                    let latest_yr = latest.rows[0].fiscal_year;
                    let total_rows: usize = rreo_bundles.iter().map(|b| b.rows.len()).sum();
                    OfficialFetchOutcome::Ingested {
                        reference_year: Some(latest_yr),
                        source_url: latest.source_url.clone(),
                        payload_sha256: latest.payload_sha256.clone(),
                        detail: format!(
                            "SICONFI RREO Anexos 01/02 ({} anos, última safra {}): {total_rows} funções LOA reais (budget_basis=loa_authorized){pub_suffix}.",
                            rreo_bundles.len(),
                            latest.reference_period
                        ),
                        items: (rreo_bundles, dca_ab_list, dca_ie_list, extrato_list),
                    }
                } else if let Some((yr, url, hash)) = rreo_empty {
                    OfficialFetchOutcome::EntityOmissionVerified {
                        reference_year: Some(yr),
                        source_url: url,
                        payload_sha256: hash,
                        detail: format!("Omissão verificada: município sem RREO publicado no SICONFI ({yr})."),
                    }
                } else {
                    OfficialFetchOutcome::SourceUnavailable {
                        source_url: format!("{SICONFI_RREO_BASE}?id_ente={ibge_c}"),
                        detail: String::from("API SICONFI RREO temporariamente indisponível."),
                    }
                };

                let rgf_out = if !rgf_list.is_empty() {
                    let latest = rgf_list.iter().max_by_key(|m| m.fiscal_year).unwrap();
                    let latest_yr = latest.fiscal_year;
                    let cnt = rgf_list.len();
                    OfficialFetchOutcome::Ingested {
                        reference_year: Some(latest_yr),
                        source_url: format!(
                            "{SICONFI_RGF_BASE}?an_exercicio={latest_yr}&in_periodicidade=Q&nr_periodo=3&co_tipo_demonstrativo=RGF&co_poder=E&id_ente={ibge_c}"
                        ),
                        payload_sha256: sha256_hex(latest.reference_period.as_bytes()),
                        detail: format!(
                            "SICONFI RGF Poder Executivo ({cnt} anos, última safra {}){pub_suffix}.",
                            latest.reference_period
                        ),
                        items: rgf_list,
                    }
                } else if let Some((yr, url, hash)) = rgf_empty {
                    OfficialFetchOutcome::EntityOmissionVerified {
                        reference_year: Some(yr),
                        source_url: url,
                        payload_sha256: hash,
                        detail: format!("Omissão verificada: município sem RGF publicado no SICONFI ({yr})."),
                    }
                } else {
                    OfficialFetchOutcome::SourceUnavailable {
                        source_url: format!("{SICONFI_RGF_BASE}?id_ente={ibge_c}"),
                        detail: String::from("API SICONFI RGF temporariamente indisponível."),
                    }
                };

                (tid_c, rreo_out, rgf_out)
            });
        }

        let batch_outcomes = match results.len() {
            0 => Vec::new(),
            1 => vec![results.pop().unwrap().await],
            2 => {
                let f1 = results.pop().unwrap();
                let f0 = results.pop().unwrap();
                let (r0, r1) = tokio::join!(f0, f1);
                vec![r0, r1]
            }
            3 => {
                let f2 = results.pop().unwrap();
                let f1 = results.pop().unwrap();
                let f0 = results.pop().unwrap();
                let (r0, r1, r2) = tokio::join!(f0, f1, f2);
                vec![r0, r1, r2]
            }
            _ => {
                let f3 = results.pop().unwrap();
                let f2 = results.pop().unwrap();
                let f1 = results.pop().unwrap();
                let f0 = results.pop().unwrap();
                let (r0, r1, r2, r3) = tokio::join!(f0, f1, f2, f3);
                vec![r0, r1, r2, r3]
            }
        };

        let now = utc_now_iso();
        db.in_transaction(|tx| {
            for (tid, rreo_out, rgf_out) in &batch_outcomes {
                let (rreo_ref_p, rreo_prov) = match rreo_out {
                    OfficialFetchOutcome::Ingested {
                        items: (items, dca_ab_items, dca_ie_items, extrato_items),
                        ..
                    } => {
                        for b in items {
                            report.loa_rows_upserted +=
                                persist_siconfi_rreo_rows_db(tx, tid, &b.rows, &b.source_url, &now)?;
                            if let Some(ref s1) = b.summary_01 {
                                report.rreo_01_indicators_upserted +=
                                    persist_siconfi_rreo_01_indicators_db(
                                        tx,
                                        tid,
                                        s1,
                                        &b.source_url,
                                        &now,
                                    )?;
                            }
                            if let Some((ref s7, ref url_07)) = b.summary_07 {
                                report.rreo_01_indicators_upserted +=
                                    persist_siconfi_rreo_07_indicators_db(
                                        tx,
                                        tid,
                                        s7,
                                        url_07,
                                        &now,
                                    )?;
                            }
                            if let Some(ref sf) = b.subfuncs {
                                report.rreo_01_indicators_upserted +=
                                    persist_siconfi_rreo_subfunc_indicators_db(
                                        tx,
                                        tid,
                                        sf,
                                        &b.source_url,
                                        &now,
                                    )?;
                            }
                        }
                        for (ie_rows, ie_url) in dca_ie_items {
                            let _ = persist_siconfi_loa_rows_db(tx, tid, ie_rows, ie_url, &now)?;
                        }
                        for (ab, ab_url) in dca_ab_items {
                            report.rreo_01_indicators_upserted +=
                                persist_siconfi_dca_ab_indicators_db(tx, tid, ab, ab_url, &now)?;
                        }
                        for (ext_yr, ext_sum, ext_url) in extrato_items {
                            report.rreo_01_indicators_upserted +=
                                persist_siconfi_extrato_indicators_db(tx, tid, *ext_yr, ext_sum, ext_url, &now)?;
                        }
                        report.rreo_municipalities_ingested += 1;
                        let latest = items.iter().max_by_key(|b| b.rows[0].fiscal_year).unwrap();
                        (Some(latest.reference_period.as_str()), latest.is_provisional)
                    }
                    OfficialFetchOutcome::Inapplicable { .. } => {
                        report.rreo_municipalities_inapplicable += 1;
                        (None, false)
                    }
                    OfficialFetchOutcome::EntityOmissionVerified { .. } => {
                        report.rreo_municipalities_omission_verified += 1;
                        (None, false)
                    }
                    OfficialFetchOutcome::MeasuredZero { .. } => (None, false),
                    OfficialFetchOutcome::SourceUnavailable { .. } => {
                        report.rreo_municipalities_unavailable += 1;
                        (None, false)
                    }
                };
                let rreo_meta = ProvenanceMeta {
                    source_total_records: None,
                    is_truncated: false,
                    reference_period: rreo_ref_p,
                    is_provisional: rreo_prov,
                    budget_basis: Some("loa_authorized"),
                };
                record_outcome_provenance_with_meta_db(
                    tx,
                    tid,
                    "A",
                    "siconfi_rreo",
                    "Tesouro Nacional — SICONFI (RREO Anexos 01/02)",
                    rreo_out,
                    |(bundles, _, _, _)| bundles.iter().map(|b| b.rows.len() as i64).sum(),
                    &now,
                    &rreo_meta,
                )?;

                let (rgf_ref_p, rgf_prov) = match rgf_out {
                    OfficialFetchOutcome::Ingested {
                        items, source_url, ..
                    } => {
                        for m in items {
                            report.rgf_indicators_upserted +=
                                persist_siconfi_rgf_indicators_db(tx, tid, m, source_url, &now)?;
                            if let Some((ref m05, ref url_05)) = m.rgf_05 {
                                report.rgf_indicators_upserted +=
                                    persist_siconfi_rgf_05_indicators_db(
                                        tx,
                                        tid,
                                        m05,
                                        url_05,
                                        &now,
                                    )?;
                            }
                        }
                        report.rgf_municipalities_ingested += 1;
                        let latest = items.iter().max_by_key(|m| m.fiscal_year).unwrap();
                        (Some(latest.reference_period.as_str()), latest.is_provisional)
                    }
                    _ => (None, false),
                };
                let rgf_meta = ProvenanceMeta {
                    source_total_records: None,
                    is_truncated: false,
                    reference_period: rgf_ref_p,
                    is_provisional: rgf_prov,
                    budget_basis: None,
                };
                record_outcome_provenance_with_meta_db(
                    tx,
                    tid,
                    "A",
                    "siconfi_rgf",
                    "Tesouro Nacional — SICONFI (RGF Poder Executivo)",
                    rgf_out,
                    |v| v.len() as i64,
                    &now,
                    &rgf_meta,
                )?;
            }
            Ok(())
        })?;

        if online {
            tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        }
    }

    report.transfers =
        sync_tesouro_transferencias_db(db, raw_dir, online, uf_filter, &target_years).await?;

    Ok(report)
}

pub async fn sync_siconfi_rreo_batch_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    online: bool,
    uf_filter: Option<&str>,
    limit: Option<usize>,
    years: &[i64],
) -> StoreResult<SiconfiRreoBatchReport> {
    sync_siconfi_rreo_batch_with_options_db(db, raw_dir, online, uf_filter, limit, years, false)
        .await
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

    #[test]
    fn parses_rreo_01_02_and_rgf_with_provisional_flag() {
        let rreo_02 = r#"{
            "items": [
                {"rotulo": "Total das Despesas Exceto Intra-Orçamentárias", "conta": "Educação", "coluna": "DOTAÇÃO ATUALIZADA (a)", "valor": 2000000.00},
                {"rotulo": "Total das Despesas Exceto Intra-Orçamentárias", "conta": "Educação", "coluna": "DESPESAS EMPENHADAS ATÉ O BIMESTRE (b)", "valor": 1800000.00},
                {"rotulo": "Total das Despesas Exceto Intra-Orçamentárias", "conta": "Educação", "coluna": "DESPESAS LIQUIDADAS ATÉ O BIMESTRE (d)", "valor": 1700000.00},
                {"rotulo": "Total das Despesas Intra-Orçamentárias", "conta": "Educação", "coluna": "DOTAÇÃO ATUALIZADA (a)", "valor": 999999.00},
                {"rotulo": "Total das Despesas Exceto Intra-Orçamentárias", "conta": "Saúde", "coluna": "DOTAÇÃO ATUALIZADA (a)", "valor": 1500000.00},
                {"rotulo": "Total das Despesas Exceto Intra-Orçamentárias", "conta": "Saúde", "coluna": "DESPESAS EMPENHADAS ATÉ O BIMESTRE (b)", "valor": 1400000.00}
            ]
        }"#.as_bytes();

        let rows_b6 = parse_siconfi_rreo_02_rows(rreo_02, 2024, 6, 2026).expect("rreo02 b6");
        assert_eq!(rows_b6.len(), 2);
        assert_eq!(rows_b6[0].policy_domain_code, "educacao");
        assert_eq!(rows_b6[0].authorized_cents, 200_000_000);
        assert_eq!(rows_b6[0].committed_cents, 180_000_000);
        assert_eq!(rows_b6[0].liquidated_cents, 170_000_000);
        assert_eq!(rows_b6[0].reference_period, "2024-B6");
        assert!(!rows_b6[0].is_provisional);

        let rows_b4 = parse_siconfi_rreo_02_rows(rreo_02, 2026, 4, 2026).expect("rreo02 b4");
        assert_eq!(rows_b4[0].reference_period, "2026-B4");
        assert!(rows_b4[0].is_provisional);

        let rreo_01 = r#"{
            "items": [
                {"cod_conta": "ReceitasExcetoIntraOrcamentarias", "coluna": "PREVISÃO ATUALIZADA (a)", "valor": 9400000.0},
                {"cod_conta": "ReceitasExcetoIntraOrcamentarias", "coluna": "Até o Bimestre (c)", "valor": 9000000.0},
                {"cod_conta": "DespesasExcetoIntraOrcamentarias", "coluna": "DOTAÇÃO ATUALIZADA (e)", "valor": 9700000.0},
                {"cod_conta": "DespesasExcetoIntraOrcamentarias", "coluna": "DESPESAS PAGAS ATÉ O BIMESTRE (j)", "valor": 8500000.0}
            ]
        }"#.as_bytes();
        let s1 = parse_siconfi_rreo_01_summary(rreo_01, 2024, 6, 2026)
            .expect("rreo01")
            .expect("some summary");
        assert_eq!(s1.receita_realizada_brl, Some(9_000_000.0));
        assert_eq!(s1.despesa_paga_brl, Some(8_500_000.0));

        let rgf = r#"{
            "items": [
                {"cod_conta": "DespesaComPessoalTotal", "coluna": "% sobre a RCL Ajustada", "valor": 43.4},
                {"cod_conta": "DividaConsolidadaLiquidaDemonstrativoSimplificado", "coluna": "% SOBRE A RCL AJUSTADA", "valor": 35.89}
            ]
        }"#.as_bytes();
        let m_rgf = parse_siconfi_rgf_metrics(rgf, 2024, 3, "Q", 2026)
            .expect("rgf")
            .expect("some rgf");
        assert_eq!(m_rgf.despesa_pessoal_rcl_pct, Some(43.4));
        assert_eq!(m_rgf.dcl_rcl_pct, Some(35.89));
        assert_eq!(m_rgf.reference_period, "2024-Q3");
        assert!(!m_rgf.is_provisional);
    }

    #[test]
    fn parses_rreo_02_subfunctions_cleanly() {
        let payload = r#"{
            "items": [
                {"rotulo": "Despesas (Exceto Intra-Orçamentárias)", "conta": "Atenção Básica", "coluna": "DESPESAS LIQUIDADAS ATÉ O BIMESTRE (d)", "valor": 120500000.50},
                {"rotulo": "Despesas (Exceto Intra-Orçamentárias)", "conta": "302 - Assistência Hospitalar e Ambulatorial", "coluna": "DESPESAS LIQUIDADAS ATÉ O BIMESTRE (d)", "valor": 85400000.00},
                {"rotulo": "Despesas (Exceto Intra-Orçamentárias)", "conta": "Educação Infantil", "coluna": "DESPESAS LIQUIDADAS ATÉ O BIMESTRE (d)", "valor": 95000000.00},
                {"rotulo": "Despesas (Exceto Intra-Orçamentárias)", "conta": "Ensino Fundamental", "coluna": "DESPESAS LIQUIDADAS ATÉ O BIMESTRE (d)", "valor": 210000000.00},
                {"rotulo": "Despesas (Exceto Intra-Orçamentárias)", "conta": "Saneamento Básico Rural", "coluna": "DESPESAS LIQUIDADAS ATÉ O BIMESTRE (d)", "valor": 0.0},
                {"rotulo": "Despesas (Exceto Intra-Orçamentárias)", "conta": "Saneamento Básico Urbano", "coluna": "DESPESAS LIQUIDADAS ATÉ O BIMESTRE (d)", "valor": 41000000.25},
                {"rotulo": "Despesas (Intra-Orçamentárias)", "conta": "Atenção Básica", "coluna": "DESPESAS LIQUIDADAS ATÉ O BIMESTRE (d)", "valor": 999999999.0}
            ]
        }"#
        .as_bytes();
        let sf = parse_siconfi_rreo_02_subfunctions(payload, 2024, 6, 2025)
            .expect("parse subfuncs")
            .expect("some subfuncs");
        assert_eq!(sf.subfunc_301_atencao_basica_brl, Some(120500000.50));
        assert_eq!(sf.subfunc_302_assist_hospitalar_brl, Some(85400000.00));
        assert_eq!(sf.subfunc_365_educacao_infantil_brl, Some(95000000.00));
        assert_eq!(sf.subfunc_361_ensino_fundamental_brl, Some(210000000.00));
        assert_eq!(sf.subfunc_511_saneamento_rural_brl, Some(0.0));
        assert_eq!(sf.subfunc_512_saneamento_urbano_brl, Some(41000000.25));
        assert!(!sf.is_provisional);
        assert_eq!(sf.reference_period, "2024-B6");
    }

    #[test]
    fn rreo_replaces_dca_without_double_counting_and_persists_transfers() {
        let tmp = std::env::temp_dir().join(format!("capiba-siconfi-rreo-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let db_path = tmp.join("test.db");
        let stat_path = tmp.join("static");
        crate::run_offline_fixture(&db_path, &stat_path).expect("seed fixture");

        let db = CivicSqlDb::open_sqlite(&db_path).expect("open db");
        let now = utc_now_iso();

        // 1. Seed DCA para 2024 educacao com paid_cents = 80_000_000
        db.in_transaction(|tx| {
            persist_siconfi_loa_rows_db(
                tx,
                "br-pe-recife",
                &[SiconfiLoaRow {
                    policy_domain_code: "educacao",
                    loa_function_code: "12",
                    fiscal_year: 2024,
                    authorized_cents: 90_000_000,
                    committed_cents: 90_000_000,
                    liquidated_cents: 85_000_000,
                    paid_cents: 80_000_000,
                }],
                "https://apidatalake.tesouro.gov.br/ords/siconfi/tt/dca",
                &now,
            )
        })
        .expect("persist dca");

        // 2. RREO-02 2024 para educacao deve substituir DCA, preservar paid_cents e gravar loa_authorized
        db.in_transaction(|tx| {
            persist_siconfi_rreo_rows_db(
                tx,
                "br-pe-recife",
                &[SiconfiRreoLoaRow {
                    policy_domain_code: "educacao",
                    loa_function_code: "12",
                    fiscal_year: 2024,
                    authorized_cents: 120_000_000,
                    committed_cents: 100_000_000,
                    liquidated_cents: 95_000_000,
                    reference_period: String::from("2024-B6"),
                    is_provisional: false,
                }],
                "https://apidatalake.tesouro.gov.br/ords/siconfi/tt/rreo",
                &now,
            )
        })
        .expect("persist rreo");

        let row = db
            .query_opt(
                "SELECT COUNT(*), COALESCE(SUM(authorized_cents), 0), COALESCE(SUM(paid_cents), 0), MAX(budget_basis), MAX(reference_period)
                 FROM budget_execution_loa
                 WHERE territory_id = 'br-pe-recife' AND policy_domain_code = 'educacao' AND fiscal_year = 2024",
                &[],
            )
            .expect("query loa")
            .expect("row");
        assert_eq!(row.get_i64(0).unwrap(), 1, "must not double count DCA + RREO");
        assert_eq!(row.get_i64(1).unwrap(), 120_000_000);
        assert_eq!(row.get_i64(2).unwrap(), 80_000_000);
        assert_eq!(row.get_opt_string(3).unwrap().as_deref(), Some("loa_authorized"));
        assert_eq!(row.get_opt_string(4).unwrap().as_deref(), Some("2024-B6"));

        // 3. Parsing de tabmun + fundeb + transferenciamensalmunicipios
        let tabmun = parse_tabmun_csv(b"2531;10565000000192;RECIFE                                       ;PE;2611606\n");
        let fundeb = parse_tesouro_annual_matrix_csv(
            "COD_MUN;Município;UF;Município - UF;Mês;2024;2025\n\
             2531;Recife;PE;Recife - PE;1; 10.000.000,50 ; 11.000.000,00 \n\
             2531;Recife;PE;Recife - PE;2; 5.000.000,25 ;  \n".as_bytes(),
            &tabmun,
            &[2024, 2025],
            2026,
        );
        assert_eq!(fundeb.len(), 2);
        assert!((fundeb[0].total_brl - 15_000_000.75).abs() < 0.01);
        assert_eq!(fundeb[0].reference_period, "2024-M02");
        assert!(fundeb[0].is_provisional);

        let mensal = parse_tesouro_transferencia_mensal_csv(
            "Município;UF;ANO;Mês;1º Decêndio;2º Decêndio;3º Decêndio;Item transferência;Transferência;\n\
             Recife;PE;2026;09;1000.00;2000.00;3000.00;FPM;FPM;\n\
             Recife;PE;2026;09;500.00;500.00;0.00;FPM;FUNDEB;\n".as_bytes(),
            &tabmun,
        );
        assert_eq!(mensal.len(), 1);
        assert!((mensal[0].total_brl - 7000.0).abs() < 0.01);
        assert!((mensal[0].fpm_brl - 6000.0).abs() < 0.01);
        assert!((mensal[0].fundeb_brl - 1000.0).abs() < 0.01);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parses_extrato_entregas_and_selects_all_municipalities() {
        let payload = r#"{
            "items": [
                {"exercicio":2024,"cod_ibge":2611606,"instituicao":"Câmara de Vereadores de Recife - PE","entregavel":"Relatório de Gestão Fiscal","periodo":3,"periodicidade":"Q","data_status":"2026-01-10T00:00:00Z"},
                {"exercicio":2024,"cod_ibge":2611606,"instituicao":"Prefeitura Municipal de Recife - PE","entregavel":"Relatório de Gestão Fiscal","periodo":2,"periodicidade":"Q","data_status":"2025-09-30T12:00:00Z"},
                {"exercicio":2024,"cod_ibge":2611606,"instituicao":"Prefeitura Municipal de Recife - PE","entregavel":"Relatório Resumido de Execução Orçamentária","periodo":5,"periodicidade":"B","data_status":"2025-11-28T10:15:00Z"},
                {"exercicio":2024,"cod_ibge":2611606,"instituicao":"Prefeitura Municipal de Recife - PE","entregavel":"Balanço Anual (DCA)","periodo":1,"periodicidade":"A","data_status":"2025-04-30"}
            ]
        }"#.as_bytes();
        let sum = parse_siconfi_extrato_entregas(payload).expect("extrato");
        assert!(sum.has_dca);
        assert_eq!(sum.latest_rreo_period, Some(5));
        assert_eq!(sum.latest_rgf_period, Some((String::from("Q"), 2)));
        assert_eq!(sum.latest_published_at.as_deref(), Some("2025-11-28"));

        let dca_ab_json = r#"{
            "items": [
                {"cod_conta":"1.1.1.0.00.00.00","conta":"Caixa e Equivalentes de Caixa","coluna":"Saldo do Exercício","valor":512345678.90},
                {"cod_conta":"1.1.0.0.00.00.00","conta":"Ativo Circulante","coluna":"Saldo do Exercício","valor":"900000000.25"},
                {"cod_conta":"2.1.0.0.00.00.00","conta":"Passivo Circulante","coluna":"Saldo do Exercício","valor":310000000.10}
            ]
        }"#.as_bytes();
        let ab = parse_siconfi_dca_ab_metrics(dca_ab_json, 2024)
            .expect("ab ok")
            .expect("ab some");
        assert_eq!(ab.caixa_equivalentes_cents, Some(51_234_567_890));
        assert_eq!(ab.ativo_circulante_cents, Some(90_000_000_025));
        assert_eq!(ab.passivo_circulante_cents, Some(31_000_000_010));

        let camara_only = r#"{
            "items": [
                {"exercicio":2024,"cod_ibge":2611606,"instituicao":"Câmara de Vereadores de Recife - PE","entregavel":"Relatório de Gestão Fiscal","periodo":3,"periodicidade":"Q"}
            ]
        }"#.as_bytes();
        let sum2 = parse_siconfi_extrato_entregas(camara_only).expect("camara only");
        assert!(!sum2.has_dca);
        assert_eq!(sum2.latest_rreo_period, None);
        assert_eq!(sum2.latest_rgf_period, None);

        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                        ('br-pe', 'br', 'state', 'Pernambuco', '26', '2026-01-01T00:00:00Z'),
                        ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z'),
                        ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, created_at)
                 VALUES ('pref-recife', 'Prefeitura', 'executive', 'executive_head', 'municipal', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO authority_territories (authority_unit_id, territory_id)
                 VALUES ('pref-recife', 'br-pe-recife')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let active_only = select_siconfi_municipality_targets(&db, None, None, false).expect("active");
        assert_eq!(active_only.len(), 1);
        assert_eq!(active_only[0].0, "br-pe-recife");

        let all_muns = select_siconfi_municipality_targets(&db, None, None, true).expect("all");
        assert_eq!(all_muns.len(), 2);

        let limited = select_siconfi_municipality_targets(&db, None, Some(1), true).expect("limited");
        assert_eq!(limited.len(), 1);
    }

    #[test]
    fn rreo_preserves_paid_cents_across_updates_distinguishes_b1_b5_vs_b6_and_emits_rreo01_paid() {
        let tmp = std::env::temp_dir().join(format!("capiba-siconfi-dec066-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let db_path = tmp.join("test.db");
        let stat_path = tmp.join("static");
        crate::run_offline_fixture(&db_path, &stat_path).expect("seed fixture");

        let db = CivicSqlDb::open_sqlite(&db_path).expect("open db");
        let now = utc_now_iso();

        // 1. Seed DCA-I-E 2024 com paid_cents = 80_000_000 (is_provisional = 0)
        db.in_transaction(|tx| {
            persist_siconfi_loa_rows_db(
                tx,
                "br-pe-recife",
                &[SiconfiLoaRow {
                    policy_domain_code: "saude",
                    loa_function_code: "10",
                    fiscal_year: 2024,
                    authorized_cents: 90_000_000,
                    committed_cents: 90_000_000,
                    liquidated_cents: 85_000_000,
                    paid_cents: 80_000_000,
                }],
                "https://apidatalake.tesouro.gov.br/ords/siconfi/tt/dca",
                &now,
            )
        })
        .expect("persist dca");

        let dca_prov: i64 = db
            .query_opt(
                "SELECT is_provisional FROM budget_execution_loa
                 WHERE territory_id = 'br-pe-recife' AND policy_domain_code = 'saude' AND fiscal_year = 2024",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(dca_prov, 0);

        // 2. RREO-02 2024-B5 (provisional) substitui DCA preservando paid_cents = 80_000_000
        db.in_transaction(|tx| {
            persist_siconfi_rreo_rows_db(
                tx,
                "br-pe-recife",
                &[SiconfiRreoLoaRow {
                    policy_domain_code: "saude",
                    loa_function_code: "10",
                    fiscal_year: 2024,
                    authorized_cents: 110_000_000,
                    committed_cents: 100_000_000,
                    liquidated_cents: 95_000_000,
                    reference_period: String::from("2024-B5"),
                    is_provisional: true,
                }],
                "https://apidatalake.tesouro.gov.br/ords/siconfi/tt/rreo",
                &now,
            )
        })
        .expect("persist b5");

        let b5_row = db
            .query_opt(
                "SELECT paid_cents, is_provisional, reference_period FROM budget_execution_loa
                 WHERE territory_id = 'br-pe-recife' AND policy_domain_code = 'saude' AND fiscal_year = 2024",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(b5_row.get_i64(0).unwrap(), 80_000_000);
        assert_eq!(b5_row.get_i64(1).unwrap(), 1);
        assert_eq!(b5_row.get_opt_string(2).unwrap().as_deref(), Some("2024-B5"));

        // 3. Re-execução com 2024-B6 (encerrado) deve preservar paid_cents = 80_000_000 (mesmo sem dca_committed)
        // e atualizar is_provisional = 0!
        db.in_transaction(|tx| {
            persist_siconfi_rreo_rows_db(
                tx,
                "br-pe-recife",
                &[SiconfiRreoLoaRow {
                    policy_domain_code: "saude",
                    loa_function_code: "10",
                    fiscal_year: 2024,
                    authorized_cents: 120_000_000,
                    committed_cents: 105_000_000,
                    liquidated_cents: 98_000_000,
                    reference_period: String::from("2024-B6"),
                    is_provisional: false,
                }],
                "https://apidatalake.tesouro.gov.br/ords/siconfi/tt/rreo",
                &now,
            )?;
            let s1 = SiconfiRreo01Summary {
                fiscal_year: 2024,
                reference_period: String::from("2024-B6"),
                is_provisional: false,
                receita_prevista_atualizada_brl: Some(9_400_000.0),
                receita_realizada_brl: Some(9_000_000.0),
                despesa_dotacao_atualizada_brl: Some(9_700_000.0),
                despesa_empenhada_brl: Some(9_200_000.0),
                despesa_liquidada_brl: Some(8_800_000.0),
                despesa_paga_brl: Some(8_500_000.0),
            };
            persist_siconfi_rreo_01_indicators_db(
                tx,
                "br-pe-recife",
                &s1,
                "https://apidatalake.tesouro.gov.br/ords/siconfi/tt/rreo",
                &now,
            )?;
            Ok(())
        })
        .expect("persist b6 + rreo01");

        let b6_row = db
            .query_opt(
                "SELECT authorized_cents, paid_cents, is_provisional, reference_period FROM budget_execution_loa
                 WHERE territory_id = 'br-pe-recife' AND policy_domain_code = 'saude' AND fiscal_year = 2024",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(b6_row.get_i64(0).unwrap(), 120_000_000);
        assert_eq!(b6_row.get_i64(1).unwrap(), 80_000_000);
        assert_eq!(b6_row.get_i64(2).unwrap(), 0);
        assert_eq!(b6_row.get_opt_string(3).unwrap().as_deref(), Some("2024-B6"));

        let rreo01_paid: i64 = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 'siconfi_rreo_despesa_paga_brl' AND reference_year = 2024",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(rreo01_paid, 85_000_000_000);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn siconfi_dca_rejects_prior_balance_preserves_exact_cents_rgf_filters_exec_and_extrato_tracks_rectifications() {
        // 1. json_value_to_cents prioriza string/inteiro exato antes de f64, e parse_siconfi_dca_rows adota json_value_to_cents
        assert_eq!(
            json_value_to_cents(Some(&serde_json::json!("999999999999.99"))),
            Some(99_999_999_999_999)
        );
        assert_eq!(
            json_value_to_cents(Some(&serde_json::json!(999_999_999_999_i64))),
            Some(99_999_999_999_900)
        );
        let dca_rows = parse_siconfi_dca_rows(
            br#"{"items":[{"conta":"12 - Educacao","coluna":"Despesas Empenhadas","valor":"123456789012.34"}]}"#,
            2024,
        )
        .expect("dca string valor");
        assert_eq!(dca_rows.len(), 1);
        assert_eq!(dca_rows[0].committed_cents, 12_345_678_901_234);

        // 2. parse_siconfi_dca_ab_metrics rejeita "Saldo do Exercício Anterior" em conta/cod_conta/coluna/rotulo
        let dca_ab = r#"{
            "items": [
                {"cod_conta":"1.1.1.0.00.00.00","conta":"Caixa e Equivalentes de Caixa","coluna":"Saldo do Exercício Anterior","valor":999999999.00},
                {"cod_conta":"1.1.1.0.00.00.00","conta":"Saldo do Exercício Anterior - Caixa e Equivalentes","coluna":"Saldo do Exercício","valor":888888888.00},
                {"cod_conta":"1.1.1.0.00.00.00","conta":"Caixa e Equivalentes de Caixa","coluna":"Saldo do Exercício","valor":"500000.25"}
            ]
        }"#
        .as_bytes();
        let ab = parse_siconfi_dca_ab_metrics(dca_ab, 2024)
            .expect("ab ok")
            .expect("ab some");
        assert_eq!(ab.caixa_equivalentes_cents, Some(50_000_025));

        // 3. parse_siconfi_rgf_metrics rejeita co_poder != "E" e instituição não-executiva quando preenchidos,
        //    mas mantém aceitação quando campos vêm ausentes em fixtures sintéticas.
        let rgf_mixed = r#"{
            "items": [
                {"co_poder":"L","instituicao":"Câmara Municipal","cod_conta":"DespesaComPessoalTotal","coluna":"% sobre a RCL Ajustada","valor":4.5},
                {"co_poder":"E","instituicao":"Instituto de Previdência Municipal (RPPS)","cod_conta":"DividaConsolidadaLiquidaDemonstrativoSimplificado","coluna":"% SOBRE A RCL AJUSTADA","valor":99.0},
                {"co_poder":"E","instituicao":"Prefeitura Municipal de Recife - PE","cod_conta":"DespesaComPessoalTotal","coluna":"% sobre a RCL Ajustada","valor":44.2}
            ]
        }"#
        .as_bytes();
        let m_rgf = parse_siconfi_rgf_metrics(rgf_mixed, 2024, 3, "Q", 2026)
            .expect("rgf ok")
            .expect("rgf some");
        assert_eq!(m_rgf.despesa_pessoal_rcl_pct, Some(44.2));

        // 4. Regressão Cap. 90 T5: cabeçalho real STN com 'º' (U+00BA) + valor stringificado
        let rgf_ordinal = r#"{
            "items": [
                {"co_poder":"E","instituicao":"Prefeitura Municipal de Olinda - PE","cod_conta":"DespesaComPessoalTotal","coluna":"Até o 3º Quadrimestre","valor":"120000000.00"},
                {"co_poder":"E","instituicao":"Prefeitura Municipal de Olinda - PE","cod_conta":"ReceitaCorrenteLiquidaAjustada","coluna":"Valor","valor":"300000000.00"},
                {"co_poder":"E","instituicao":"Prefeitura Municipal de Olinda - PE","cod_conta":"DividaConsolidadaLiquida","coluna":"Até o 3º Quadrimestre","valor":"90000000.00"},
                {"co_poder":"E","instituicao":"Prefeitura Municipal de Olinda - PE","cod_conta":"ReceitaCorrenteLiquidaAjustadaParaCalculoDosLimitesDeEndividamento","coluna":"Até o 3º Quadrimestre","valor":"300000000.00"}
            ]
        }"#.as_bytes();
        let m_ord = parse_siconfi_rgf_metrics(rgf_ordinal, 2024, 3, "Q", 2026)
            .expect("rgf ord")
            .expect("some rgf ord");
        assert!((m_ord.despesa_pessoal_rcl_pct.unwrap() - 40.0).abs() < 1e-6);
        assert!((m_ord.dcl_rcl_pct.unwrap() - 30.0).abs() < 1e-6);

        // 5. DCA-Anexo I-AB no formato vivo da STN (coluna "31/12/2024", cod_conta "P1.1.1.0.0.00.00")
        let dca_ab_live = r#"{
            "items": [
                {"cod_conta":"P1.1.1.0.0.00.00","conta":"1.1.1.0.0.00.00 - Caixa e Equivalentes de Caixa","coluna":"31/12/2023","valor":111.00},
                {"cod_conta":"P1.1.1.0.0.00.00","conta":"1.1.1.0.0.00.00 - Caixa e Equivalentes de Caixa","coluna":"31/12/2024","valor":802570332.31},
                {"cod_conta":"P1.1.0.0.0.00.00","conta":"1.1.0.0.0.00.00 - Ativo Circulante","coluna":"31/12/2024","valor":4986386745.71},
                {"cod_conta":"P2.1.0.0.0.00.00","conta":"2.1.0.0.0.00.00 - Passivo Circulante","coluna":"31/12/2024","valor":1234567890.12}
            ]
        }"#.as_bytes();
        let ab_live = parse_siconfi_dca_ab_metrics(dca_ab_live, 2024)
            .expect("ab live ok")
            .expect("ab live some");
        assert_eq!(ab_live.caixa_equivalentes_cents, Some(80_257_033_231));
        assert_eq!(ab_live.ativo_circulante_cents, Some(498_638_674_571));
        assert_eq!(ab_live.passivo_circulante_cents, Some(123_456_789_012));
        assert_eq!(m_rgf.dcl_rcl_pct, None);

        // 4. parse_siconfi_extrato_entregas detecta retificações via status_relatorio ("RE"/"Retificado") e múltiplas entregas
        let ext_payload = br#"{
            "items": [
                {"exercicio":2024,"instituicao":"Prefeitura Municipal de Recife - PE","entregavel":"RREO","periodo":6,"periodicidade":"B","tipo_relatorio":"P","status_relatorio":"HO","data_status":"2025-02-05"},
                {"exercicio":2024,"instituicao":"Prefeitura Municipal de Recife - PE","entregavel":"RREO","periodo":6,"periodicidade":"B","tipo_relatorio":"P","status_relatorio":"RE","data_status":"2025-02-15"},
                {"exercicio":2024,"instituicao":"Prefeitura Municipal de Recife - PE","entregavel":"RGF","periodo":3,"periodicidade":"Q","tipo_relatorio":"S","status_relatorio":"HO","data_status":"2025-01-25"},
                {"exercicio":2024,"instituicao":"Prefeitura Municipal de Recife - PE","entregavel":"RGF","periodo":3,"periodicidade":"Q","tipo_relatorio":"S","status_relatorio":"HO","data_status":"2025-01-29"},
                {"exercicio":2024,"instituicao":"Prefeitura Municipal de Recife - PE","entregavel":"DCA","periodo":1,"periodicidade":"A","status_relatorio":"Retificado","data_status":"2025-05-10"}
            ]
        }"#;
        let ext = parse_siconfi_extrato_entregas(ext_payload).expect("ext");
        assert_eq!(ext.retificacoes_count, 3); // 1 RREO-B6 + 1 RGF-Q3 + 1 DCA
        // DCA 2024 prazo legal = 2025-04-30; entrega em 2025-05-10 -> 10 dias (RREO B6 prazo 2025-01-30, entrega 2025-02-05 -> 6 dias; RGF Q3 em dia)
        assert_eq!(ext.max_atraso_entrega_dias, Some(10));

        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                        ('br-pe', 'br', 'state', 'Pernambuco', '26', '2026-01-01T00:00:00Z'),
                        ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            persist_siconfi_extrato_indicators_db(tx, "br-pe-recife", 2024, &ext, SICONFI_EXTRATO_ENTREGAS_URL, "2026-01-01T00:00:00Z")?;
            Ok(())
        })
        .expect("persist ext");

        let ret_val: i64 = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id = 'br-pe-recife' AND metric_key = 'siconfi_retificacoes_count'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        let atr_val: i64 = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id = 'br-pe-recife' AND metric_key = 'siconfi_atraso_entrega_dias'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(ret_val, 30_000);
        assert_eq!(atr_val, 100_000);
    }

    #[test]
    fn parses_and_persists_rreo_07_and_rgf_05_exact_cents_and_provisional() {
        // 1. RREO Anexo 07 com valores em string e float + seleção de TOTAL (III) sem dupla contagem
        let rreo07_json = br#"{
            "items": [
                {"cod_conta":"RestosAPagarProcessadosENaoProcessadosLiquidadosAPagar","conta":"PODER EXECUTIVO","coluna":"Saldo e = (a+ b) - (c + d)","valor":31493408.01},
                {"cod_conta":"RestosAPagarProcessadosENaoProcessadosLiquidadosAPagar","conta":"PODER LEGISLATIVO","coluna":"Saldo e = (a+ b) - (c + d)","valor":100000.00},
                {"cod_conta":"RestosAPagarProcessadosENaoProcessadosLiquidadosAPagar","conta":"TOTAL (III) = (I + II)","coluna":"Saldo e = (a+ b) - (c + d)","valor":"31593408.01"},
                {"cod_conta":"RestosAPagarNaoProcessadosAPagar","conta":"PODER EXECUTIVO","coluna":"Saldo k = (f + g) - (i + j)","valor":1223559.65},
                {"cod_conta":"RestosAPagarNaoProcessadosAPagar","conta":"TOTAL (III) = (I + II)","coluna":"Saldo k = (f + g) - (i + j)","valor":1374779.44}
            ]
        }"#;
        let s7 = parse_siconfi_rreo_07_summary(rreo07_json, 2024, 6, 2026)
            .expect("rreo07")
            .expect("some rreo07");
        assert_eq!(s7.rp_proc_pagar_cents, Some(3_159_340_801));
        assert_eq!(s7.rp_nao_proc_pagar_cents, Some(137_477_944));
        assert!(!s7.is_provisional);
        assert_eq!(s7.reference_period, "2024-B6");

        // RREO Anexo 07 onde saldos a pagar são 0 e omitidos pela API (apenas linhas de inscritos/pagos)
        let rreo07_zero = br#"{
            "items": [
                {"cod_conta":"RestosAPagarProcessadosENaoProcessadosLiquidadosPagos","conta":"TOTAL (III) = (I + II)","valor":1000.00},
                {"cod_conta":"RestosAPagarNaoProcessadosPagos","conta":"TOTAL (III) = (I + II)","valor":500.00}
            ]
        }"#;
        let s7_z = parse_siconfi_rreo_07_summary(rreo07_zero, 2026, 2, 2026)
            .expect("rreo07 zero")
            .expect("some rreo07 zero");
        assert_eq!(s7_z.rp_proc_pagar_cents, Some(0));
        assert_eq!(s7_z.rp_nao_proc_pagar_cents, Some(0));
        assert!(s7_z.is_provisional);

        // 2. RGF Anexo 05 com insuficiência de caixa negativa (LRF art. 42) e filtro co_poder=E
        let rgf05_json = r#"{
            "items": [
                {"co_poder":"L","instituicao":"Câmara Municipal","cod_conta":"DisponibilidadeDeCaixaBruta","conta":"TOTAL (IV) = (I + II + III)","valor":999999.00},
                {"co_poder":"E","instituicao":"Prefeitura Municipal de Olinda - PE","cod_conta":"DisponibilidadeDeCaixaBruta","conta":"Recursos Não Vinculados de Impostos","valor":-2000.00},
                {"co_poder":"E","instituicao":"Prefeitura Municipal de Olinda - PE","cod_conta":"DisponibilidadeDeCaixaBruta","conta":"TOTAL (IV) = (I + II + III)","valor":76700735.34},
                {"co_poder":"E","instituicao":"Prefeitura Municipal de Olinda - PE","cod_conta":"RestosAPagarLiquidadosENaoPagosDeExerciciosAnteriores","conta":"TOTAL (IV) = (I + II + III)","valor":3105866.87},
                {"co_poder":"E","instituicao":"Prefeitura Municipal de Olinda - PE","cod_conta":"RestosAPagarLiquidadosENaoPagosDoExercicio","conta":"TOTAL (IV) = (I + II + III)","valor":62475115.17},
                {"co_poder":"E","instituicao":"Prefeitura Municipal de Olinda - PE","cod_conta":"DemaisObrigacoesFinanceiras","conta":"TOTAL (IV) = (I + II + III)","valor":20663884.46},
                {"co_poder":"E","instituicao":"Prefeitura Municipal de Olinda - PE","cod_conta":"RestosAPagarEmpenhadosENaoLiquidadosDoExercicio","conta":"TOTAL (IV) = (I + II + III)","valor":3432024.66},
                {"co_poder":"E","instituicao":"Prefeitura Municipal de Olinda - PE","cod_conta":"DisponibilidadeDeCaixaLiquidaAposRP","conta":"TOTAL (IV) = (I + II + III)","valor":-12976155.82}
            ]
        }"#
        .as_bytes();
        let m05 = parse_siconfi_rgf_05_metrics(rgf05_json, 2026, 2, "Q", 2026)
            .expect("rgf05")
            .expect("some rgf05");
        assert_eq!(m05.caixa_bruta_cents, Some(7_670_073_534));
        assert_eq!(m05.obrigacoes_fin_cents, Some(8_967_689_116));
        assert_eq!(m05.caixa_liquida_cents, Some(-1_297_615_582));
        assert!(m05.is_provisional);
        assert_eq!(m05.reference_period, "2026-Q2");

        // Payload vazio retorna Ok(None) graciosamente
        assert_eq!(
            parse_siconfi_rreo_07_summary(br#"{"items":[]}"#, 2024, 6, 2026).unwrap(),
            None
        );
        assert_eq!(
            parse_siconfi_rgf_05_metrics(br#"{"items":[]}"#, 2024, 3, "Q", 2026).unwrap(),
            None
        );

        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                        ('br-pe', 'br', 'state', 'Pernambuco', '26', '2026-01-01T00:00:00Z'),
                        ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            let c7 = persist_siconfi_rreo_07_indicators_db(
                tx,
                "br-pe-olinda",
                &s7,
                SICONFI_RREO_BASE,
                "2026-01-01T00:00:00Z",
            )?;
            let c5 = persist_siconfi_rgf_05_indicators_db(
                tx,
                "br-pe-olinda",
                &m05,
                SICONFI_RGF_BASE,
                "2026-01-01T00:00:00Z",
            )?;
            assert_eq!(c7, 2);
            assert_eq!(c5, 3);
            Ok(())
        })
        .expect("persist rreo07 rgf05");

        let proc_x10000: i64 = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id = 'br-pe-olinda' AND metric_key = 'siconfi_rreo07_rp_proc_pagar_brl'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(proc_x10000, 315_934_080_100);

        let liq_row = db
            .query_opt(
                "SELECT metric_value_x10000, is_provisional, reference_period FROM territory_indicators WHERE territory_id = 'br-pe-olinda' AND metric_key = 'siconfi_rgf05_caixa_liquida_brl'",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(liq_row.get_i64(0).unwrap(), -129_761_558_200);
        assert_eq!(liq_row.get_i64(1).unwrap(), 1);
        assert_eq!(liq_row.get_string(2).unwrap(), "2026-Q2");
    }
}

