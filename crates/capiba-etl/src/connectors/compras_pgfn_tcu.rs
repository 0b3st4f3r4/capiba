//! Conectores Onda 1 — Compras.gov.br (PNCP Lei 14.133), PGFN Dívida Ativa (SIDA),
//! TCU Certidões Consolidadas (TCU/CNJ/CEIS/CNEP) e TransfereGov Fundo-a-Fundo & TED (Eixo A).
//!
//! Política estrita Zero-PII & Zero Dado Sintético:
//! - PGFN SIDA: leitura em streaming de ZIP sem estourar RAM, filtrando exclusivamente
//!   Pessoa Jurídica (CNPJ 14 dígitos, descartando integralmente CPF/PF na leitura),
//!   com semi-join contra CNPJs presentes no banco + agregados municipais.
//! - TCU Certidões Consolidadas: consulta apenas CNPJs de 14 dígitos (contratadas e eventuais
//!   sócios PJ no QSA), com pausa educada de 400ms, registrando achados multi-emissor em `metadata_json`.
//! - Compras.gov.br 14.133 e TransfereGov Fundo-a-Fundo/TED: respeitam FKs do schema
//!   (`public_contracts.authority_unit_id`, `contractors.id`, `territory_data_provenance`) sem
//!   inventar entidades sintéticas quando `niFornecedor` não está disponível no endpoint de compras.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::time::Duration;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use chrono::{Datelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::bairro_match::slugify;
use crate::common::csv::{
    decode_cp1252_line, detect_csv_delimiter, digits_only, is_valid_zip_file,
    normalize_header_key, parse_delimited_line,
};
use crate::common::hash::{sha256_file, sha256_hex};
use crate::common::http::{
    build_http_client, get_bytes_with_retry, source_cache_dir, stream_download_to_cache,
};
use crate::common::{
    checked_cents_to_x10000, checked_scale_metric_x10000, cnpj_root_8, merge_json_objects,
    normalize_iso_date, parse_decimal_to_cents,
};

pub const COMPRAS_GOV_PNCP_14133_URL: &str =
    "https://dadosabertos.compras.gov.br/modulo-contratacoes/1_consultarContratacoes_PNCP_14133";
pub const PGFN_SIDA_ZIP_URL: &str =
    "https://dadosabertos.pgfn.gov.br/2026_trimestre_03/Dados_abertos_Sistema_SIDA.zip";
pub const TCU_CERTIDOES_BASE_URL: &str =
    "https://certidoes-apf.apps.tcu.gov.br/api/rest/publico/certidoes";
pub const TRANSFEREGOV_FUNDOAFUNDO_PROGRAMA_URL: &str =
    "https://api.transferegov.gestao.gov.br/fundoafundo/programa";
pub const TRANSFEREGOV_TED_BENEFICIARIO_URL: &str =
    "https://api.transferegov.gestao.gov.br/ted/programa_beneficiario";

const COMPRAS_GOV_MODALIDADES: &[u32] = &[6, 8, 9, 4];
const COMPRAS_GOV_PAGE_SIZE: usize = 50;
const COMPRAS_GOV_MAX_PAGES: usize = 20;
const TCU_POLITE_DELAY_MS: u64 = 400;
const TRANSFEREGOV_PAGE_SIZE: usize = 500;
const TRANSFEREGOV_MAX_PAGES: usize = 40;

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

fn parse_flex_number(raw: Option<&str>) -> Option<f64> {
    let s = raw?.trim();
    if s.is_empty() || s == "-" || s.eq_ignore_ascii_case("null") {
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
    .filter(|v| v.is_finite())
}

fn parse_json_f64(v: Option<&Value>) -> Option<f64> {
    match v? {
        Value::Number(n) => n.as_f64().filter(|x| x.is_finite()),
        Value::String(s) => parse_flex_number(Some(s)),
        _ => None,
    }
}

fn json_brl_to_cents(v: Option<&Value>) -> Option<i128> {
    match v? {
        Value::String(s) => parse_decimal_to_cents(s),
        Value::Number(n) => parse_decimal_to_cents(&n.to_string()),
        _ => None,
    }
}

fn resolve_municipality_authority_unit_db(
    tx: &impl SqlExec,
    mun_tid: &str,
) -> StoreResult<Option<String>> {
    let row = tx.query_opt(
        "SELECT u.id
         FROM authority_units u
         JOIN authority_territories at ON at.authority_unit_id = u.id
         WHERE at.territory_id = ?1
           AND u.active = 1
         ORDER BY CASE WHEN u.branch = 'executive' THEN 0 ELSE 1 END,
                  CASE u.unit_kind
                      WHEN 'executive_head' THEN 0
                      WHEN 'secretariat_or_ministry' THEN 1
                      WHEN 'autarchy_or_agency' THEN 2
                      ELSE 3
                  END,
                  u.id ASC
         LIMIT 1",
        &[SqlParam::from(mun_tid)],
    )?;
    Ok(row.and_then(|r| r.get_string(0).ok()))
}

// ============================================================================
// 1. Compras.gov.br — PNCP Lei 14.133/2021
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComprasGovItem {
    pub numero_controle_pncp: String,
    pub unidade_ibge: Option<String>,
    pub codigo_modalidade: Option<i64>,
    pub modalidade_nome: String,
    pub objeto_compra: String,
    pub valor_estimado_brl: f64,
    #[serde(default)]
    pub valor_estimado_cents: Option<i128>,
    pub valor_homologado_brl: f64,
    #[serde(default)]
    pub valor_homologado_cents: Option<i64>,
    #[serde(default)]
    pub valor_homologado_cents_i128: Option<i128>,
    pub data_publicacao: String,
    pub year: i64,
    pub orgao_cnpj: String,
    pub supplier_cnpj: Option<String>,
    pub supplier_name: Option<String>,
}

/// Classifica dispensa de licitação no PNCP 14.133:
/// prioriza `modalidade_nome` normalizado quando não vazio; fallback para código PNCP `8` (Dispensa),
/// nunca `6` (Pregão Eletrônico).
pub(crate) fn is_compras_gov_dispensa(item: &ComprasGovItem) -> bool {
    let nome_norm = normalize_pt_ascii(&item.modalidade_nome);
    if !nome_norm.is_empty() {
        return nome_norm.contains("dispensa");
    }
    item.codigo_modalidade == Some(8)
}

/// Classifica inexigibilidade de licitação no PNCP 14.133:
/// prioriza `modalidade_nome` normalizado quando não vazio; fallback para código PNCP `9`.
pub(crate) fn is_compras_gov_inexigibilidade(item: &ComprasGovItem) -> bool {
    let nome_norm = normalize_pt_ascii(&item.modalidade_nome);
    if !nome_norm.is_empty() {
        return nome_norm.contains("inexigib");
    }
    item.codigo_modalidade == Some(9)
}

pub(crate) fn compras_gov_effective_value_cents(item: &ComprasGovItem) -> i128 {
    item.valor_homologado_cents_i128
        .or_else(|| item.valor_homologado_cents.map(i128::from))
        .or_else(|| {
            (item.valor_homologado_brl.is_finite() && item.valor_homologado_brl > 0.0)
                .then(|| {
                    crate::common::parse_decimal_to_cents(&format!(
                        "{:.2}",
                        item.valor_homologado_brl
                    ))
                })
                .flatten()
        })
        .or(item.valor_estimado_cents)
        .or_else(|| {
            (item.valor_estimado_brl.is_finite() && item.valor_estimado_brl > 0.0)
                .then(|| {
                    crate::common::parse_decimal_to_cents(&format!(
                        "{:.2}",
                        item.valor_estimado_brl
                    ))
                })
                .flatten()
        })
        .unwrap_or(0)
}

#[derive(Debug, Clone, Default)]
pub struct ComprasGovPageParsed {
    pub items: Vec<ComprasGovItem>,
    pub total_registros: usize,
    pub total_paginas: usize,
    pub paginas_restantes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComprasGovSyncReport {
    pub status: String,
    pub year: i64,
    pub municipalities_checked: usize,
    pub municipalities_ingested: usize,
    pub municipalities_measured_zero: usize,
    pub municipalities_unavailable: usize,
    pub total_contratacoes_read: usize,
    pub contracts_upserted: usize,
    pub indicators_upserted: usize,
    pub detail: String,
}

pub(crate) fn parse_compras_gov_14133_page(
    raw_bytes: &[u8],
    expected_ibge: Option<&str>,
    fallback_year: i64,
) -> Result<ComprasGovPageParsed, String> {
    let val: Value = serde_json::from_slice(raw_bytes)
        .map_err(|e| format!("JSON inválido retornado pelo Compras.gov.br: {e}"))?;
    let total_registros = val
        .get("totalRegistros")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let total_paginas = val
        .get("totalPaginas")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let paginas_restantes = val
        .get("paginasRestantes")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;

    let Some(arr) = val.get("resultado").and_then(Value::as_array) else {
        return Ok(ComprasGovPageParsed {
            items: Vec::new(),
            total_registros,
            total_paginas,
            paginas_restantes,
        });
    };

    let mut items = Vec::with_capacity(arr.len());
    for it in arr {
        if it.get("contratacaoExcluida").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        let orgao_cnpj_peek = digits_only(
            it.get("orgaoEntidadeCnpj")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        let ano_peek = it
            .get("anoCompraPncp")
            .and_then(Value::as_i64)
            .unwrap_or(fallback_year);
        let seq_peek = it
            .get("sequencialCompraPncp")
            .or_else(|| it.get("sequencialCompra"))
            .or_else(|| it.get("numeroCompra"))
            .and_then(|v| match v {
                Value::Number(n) => Some(n.to_string()),
                Value::String(s) => {
                    let t = s.trim();
                    (!t.is_empty()).then(|| t.to_owned())
                }
                _ => None,
            });
        let ncp_owned: String = if let Some(ncp) = it
            .get("numeroControlePNCP")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            ncp.to_owned()
        } else if !orgao_cnpj_peek.is_empty()
            && let Some(seq) = seq_peek
        {
            format!("fallback:{orgao_cnpj_peek}/{ano_peek}/{seq}")
        } else {
            continue;
        };
        let unidade_ibge = it
            .get("unidadeOrgaoCodigoIbge")
            .and_then(|v| match v {
                Value::Number(n) => Some(n.to_string()),
                Value::String(s) => Some(digits_only(s)),
                _ => None,
            })
            .filter(|s| s.len() == 7);
        if let (Some(exp), Some(got)) = (expected_ibge, unidade_ibge.as_deref())
            && got != exp
        {
            continue;
        }
        let codigo_modalidade = it.get("codigoModalidade").and_then(Value::as_i64);
        let modalidade_nome = it
            .get("modalidadeNome")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Lei 14.133")
            .to_owned();
        let objeto_compra = it
            .get("objetoCompra")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Contratação PNCP 14.133")
            .to_owned();
        let valor_estimado_cents = json_brl_to_cents(it.get("valorTotalEstimado"))
            .filter(|&c| c > 0);
        let valor_estimado_brl = parse_json_f64(it.get("valorTotalEstimado"))
            .unwrap_or(0.0)
            .max(0.0);
        let valor_homologado_cents_i128 = json_brl_to_cents(it.get("valorTotalHomologado"))
            .filter(|&c| c > 0);
        let valor_homologado_brl = parse_json_f64(it.get("valorTotalHomologado"))
            .unwrap_or(0.0)
            .max(0.0);
        let valor_homologado_cents = valor_homologado_cents_i128
            .and_then(|c| i64::try_from(c).ok());
        let data_publicacao = it
            .get("dataPublicacaoPncp")
            .or_else(|| it.get("dataInclusaoPncp"))
            .and_then(Value::as_str)
            .map(|s| s.chars().take(10).collect::<String>())
            .filter(|s| s.len() == 10)
            .unwrap_or_else(|| format!("{fallback_year}-01-01"));
        let year = it
            .get("anoCompraPncp")
            .and_then(Value::as_i64)
            .or_else(|| data_publicacao.get(0..4).and_then(|y| y.parse::<i64>().ok()))
            .unwrap_or(fallback_year);
        let orgao_cnpj = digits_only(
            it.get("orgaoEntidadeCnpj")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        // Zero-PII: só retém fornecedor se houver CNPJ de 14 dígitos explícito
        let supplier_cnpj = it
            .get("niFornecedor")
            .and_then(Value::as_str)
            .map(digits_only)
            .filter(|d| d.len() == 14);
        let supplier_name = supplier_cnpj.as_ref().and_then(|_| {
            it.get("nomeRazaoSocialFornecedor")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        });

        items.push(ComprasGovItem {
            numero_controle_pncp: ncp_owned,
            unidade_ibge,
            codigo_modalidade,
            modalidade_nome,
            objeto_compra,
            valor_estimado_brl,
            valor_estimado_cents,
            valor_homologado_brl,
            valor_homologado_cents,
            valor_homologado_cents_i128,
            data_publicacao,
            year,
            orgao_cnpj,
            supplier_cnpj,
            supplier_name,
        });
    }

    Ok(ComprasGovPageParsed {
        items,
        total_registros,
        total_paginas,
        paginas_restantes,
    })
}

fn infer_domain_brief(obj: &str) -> &'static str {
    crate::connectors::pncp::classify_policy_domain(obj, None)
}

pub async fn sync_compras_gov_14133_db(
    db: &CivicSqlDb,
    online: bool,
    uf_filter: Option<&str>,
    limit: Option<usize>,
    year: i64,
) -> StoreResult<ComprasGovSyncReport> {
    db.init_schema()?;
    let uf_parent = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| format!("br-{}", u.to_lowercase()));

    let mut targets: Vec<(String, String)> = if let Some(ref pid) = uf_parent {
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
    .filter_map(|r| Some((r.get_string(0).ok()?, r.get_string(1).ok()?)))
    .collect();

    if let Some(n) = limit.filter(|&v| v > 0) {
        targets.truncate(n);
    }

    if !online || targets.is_empty() {
        return Ok(ComprasGovSyncReport {
            status: String::from("source_unavailable"),
            year,
            municipalities_checked: targets.len(),
            municipalities_ingested: 0,
            municipalities_measured_zero: 0,
            municipalities_unavailable: targets.len(),
            total_contratacoes_read: 0,
            contracts_upserted: 0,
            indicators_upserted: 0,
            detail: String::from("Modo offline ou sem municípios ativos com código IBGE."),
        });
    }

    let Ok(client) = build_http_client(30) else {
        return Ok(ComprasGovSyncReport {
            status: String::from("source_unavailable"),
            year,
            municipalities_checked: targets.len(),
            municipalities_ingested: 0,
            municipalities_measured_zero: 0,
            municipalities_unavailable: targets.len(),
            total_contratacoes_read: 0,
            contracts_upserted: 0,
            indicators_upserted: 0,
            detail: String::from("Falha ao inicializar cliente HTTP Compras.gov.br."),
        });
    };

    let dt_ini = format!("{year}-01-01");
    let dt_fim = format!("{year}-12-31");
    let current_year = i64::from(Utc::now().year());
    let is_prov = year >= current_year;
    let yr_str = year.to_string();
    let now = utc_now_iso();
    let src_name = "Compras.gov.br — Dados Abertos PNCP Lei 14.133/2021";

    let mut muns_ingested = 0_usize;
    let mut muns_zero = 0_usize;
    let mut muns_unavail = 0_usize;
    let mut total_read = 0_usize;
    let mut contracts_upserted = 0_usize;
    let mut indicators_upserted = 0_usize;

    for (tid, ibge) in &targets {
        let mut mun_items: Vec<ComprasGovItem> = Vec::new();
        let mut seen_ncp: HashSet<String> = HashSet::new();
        let mut hash_input = Vec::new();
        let mut any_http_ok = false;
        let mut modalities_failed = 0_usize;
        let mut reported_total = 0_usize;
        let mut truncated = false;
        let mut first_url = format!(
            "{COMPRAS_GOV_PNCP_14133_URL}?pagina=1&tamanhoPagina={COMPRAS_GOV_PAGE_SIZE}&dataPublicacaoPncpInicial={dt_ini}&dataPublicacaoPncpFinal={dt_fim}&codigoModalidade=6&unidadeOrgaoCodigoIbge={ibge}"
        );

        for &mod_code in COMPRAS_GOV_MODALIDADES {
            let mut page = 1_usize;
            loop {
                let url = format!(
                    "{COMPRAS_GOV_PNCP_14133_URL}?pagina={page}&tamanhoPagina={COMPRAS_GOV_PAGE_SIZE}&dataPublicacaoPncpInicial={dt_ini}&dataPublicacaoPncpFinal={dt_fim}&codigoModalidade={mod_code}&unidadeOrgaoCodigoIbge={ibge}"
                );
                if page == 1 && mod_code == COMPRAS_GOV_MODALIDADES[0] {
                    first_url = url.clone();
                }
                let Ok((status, bytes)) = get_bytes_with_retry(&client, &url, &[], 2).await else {
                    modalities_failed += 1;
                    break;
                };
                if !(200..300).contains(&status) {
                    modalities_failed += 1;
                    break;
                }
                let Ok(parsed) = parse_compras_gov_14133_page(&bytes, Some(ibge), year) else {
                    modalities_failed += 1;
                    break;
                };
                any_http_ok = true;
                if page == 1 {
                    reported_total += parsed.total_registros;
                }
                hash_input.extend_from_slice(&bytes[..bytes.len().min(512)]);
                for item in parsed.items {
                    if seen_ncp.insert(item.numero_controle_pncp.clone()) {
                        mun_items.push(item);
                    }
                }
                if parsed.paginas_restantes == 0 || page >= parsed.total_paginas.max(1) {
                    break;
                }
                if page >= COMPRAS_GOV_MAX_PAGES {
                    truncated = true;
                    break;
                }
                page += 1;
            }
        }

        if modalities_failed > 0 {
            truncated = true;
        }

        if !any_http_ok {
            muns_unavail += 1;
            continue;
        }

        total_read += mun_items.len();
        let payload_sha = sha256_hex(&hash_input);
        let total_qtd = mun_items.len();
        let dispensas_qtd = mun_items
            .iter()
            .filter(|i| is_compras_gov_dispensa(i))
            .count();
        let dispensas_val_cents: i128 = mun_items
            .iter()
            .filter(|i| is_compras_gov_dispensa(i))
            .map(compras_gov_effective_value_cents)
            .fold(0_i128, i128::saturating_add);
        let inexigibilidades_qtd = mun_items
            .iter()
            .filter(|i| is_compras_gov_inexigibilidade(i))
            .count();
        let inexigibilidades_val_cents: i128 = mun_items
            .iter()
            .filter(|i| is_compras_gov_inexigibilidade(i))
            .map(compras_gov_effective_value_cents)
            .fold(0_i128, i128::saturating_add);
        let sum_est_cents: i128 = mun_items
            .iter()
            .filter_map(|i| {
                i.valor_estimado_cents.or_else(|| {
                    crate::common::parse_decimal_to_cents(&format!("{:.2}", i.valor_estimado_brl))
                })
            })
            .fold(0_i128, i128::saturating_add);
        let sum_hom_cents: i128 = mun_items
            .iter()
            .filter_map(|i| {
                i.valor_homologado_cents_i128
                    .or_else(|| i.valor_homologado_cents.map(i128::from))
                    .or_else(|| {
                        crate::common::parse_decimal_to_cents(&format!(
                            "{:.2}",
                            i.valor_homologado_brl
                        ))
                    })
            })
            .fold(0_i128, i128::saturating_add);
        let effective_truncated = truncated || reported_total > total_qtd;
        let effective_prov = is_prov || effective_truncated;

        db.in_transaction(|tx| {
            if total_qtd == 0 && modalities_failed > 0 {
                muns_unavail += 1;
                let meta = ProvenanceMeta {
                    source_total_records: Some(reported_total as i64),
                    is_truncated: true,
                    reference_period: Some(&yr_str),
                    is_provisional: effective_prov,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "A",
                    "compras_gov_14133",
                    src_name,
                    "source_unavailable",
                    Some(year),
                    0,
                    Some(&first_url),
                    Some(&payload_sha),
                    &format!(
                        "Compras.gov.br PNCP 14.133 ({year}): {modalities_failed} modalidade(s) falharam com 0 itens recuperados (recusado measured_zero)."
                    ),
                    &now,
                    &meta,
                )?;
                return Ok(());
            }

            for (k, scaled_opt, unit) in [
                (
                    "compras_gov_14133_qtd",
                    checked_scale_metric_x10000(total_qtd as f64),
                    "contratacoes",
                ),
                (
                    "compras_gov_14133_dispensas_qtd",
                    checked_scale_metric_x10000(dispensas_qtd as f64),
                    "contratacoes",
                ),
                (
                    "compras_gov_14133_dispensas_valor_brl",
                    crate::common::checked_cents_to_x10000(dispensas_val_cents),
                    "BRL",
                ),
                (
                    "compras_gov_14133_inexigibilidades_qtd",
                    checked_scale_metric_x10000(inexigibilidades_qtd as f64),
                    "contratacoes",
                ),
                (
                    "compras_gov_14133_inexigibilidades_valor_brl",
                    crate::common::checked_cents_to_x10000(inexigibilidades_val_cents),
                    "BRL",
                ),
                (
                    "compras_gov_14133_valor_estimado_brl",
                    crate::common::checked_cents_to_x10000(sum_est_cents),
                    "BRL",
                ),
                (
                    "compras_gov_14133_valor_homologado_brl",
                    crate::common::checked_cents_to_x10000(sum_hom_cents),
                    "BRL",
                ),
            ] {
                if let Some(scaled) = scaled_opt {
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
                            SqlParam::Int(if effective_prov { 1 } else { 0 }),
                            SqlParam::from(&yr_str),
                            SqlParam::from(&now),
                        ],
                    )?;
                    indicators_upserted += 1;
                }
            }

            // Só grava em `public_contracts` quando houver `supplier_cnpj` (14 dígitos) real,
            // `authority_unit_id` existente no schema e `valor_homologado_brl > 0.0` (Zero Dado Sintético;
            // editais apenas estimados permanecem somente nos indicadores agregados `compras_gov_*`).
            contracts_upserted += persist_compras_gov_contracts_db(
                tx, tid, &mun_items, src_name, &first_url, &now,
            )?;

            let status_str = if total_qtd > 0 {
                muns_ingested += 1;
                "ingested"
            } else {
                muns_zero += 1;
                "measured_zero"
            };
            let meta = ProvenanceMeta {
                source_total_records: Some(reported_total.max(total_qtd) as i64),
                is_truncated: effective_truncated,
                reference_period: Some(&yr_str),
                is_provisional: effective_prov,
                budget_basis: None,
            };
            let sum_hom_reais = (sum_hom_cents as f64) / 100.0;
            upsert_data_provenance_with_meta_db(
                tx,
                tid,
                "A",
                "compras_gov_14133",
                src_name,
                status_str,
                Some(year),
                total_qtd as i64,
                Some(&first_url),
                Some(&payload_sha),
                &format!(
                    "Compras.gov.br PNCP 14.133 ({year}): {total_qtd} contratações ({dispensas_qtd} dispensas, R$ {sum_hom_reais:.2} homologados; modalities_failed={modalities_failed})."
                ),
                &now,
                &meta,
            )?;
            Ok(())
        })?;
    }

    let overall_status = if muns_ingested > 0 || muns_zero > 0 {
        String::from("ingested")
    } else {
        String::from("source_unavailable")
    };

    Ok(ComprasGovSyncReport {
        status: overall_status,
        year,
        municipalities_checked: targets.len(),
        municipalities_ingested: muns_ingested,
        municipalities_measured_zero: muns_zero,
        municipalities_unavailable: muns_unavail,
        total_contratacoes_read: total_read,
        contracts_upserted,
        indicators_upserted,
        detail: format!(
            "Compras.gov.br 14.133 ({year}): {muns_ingested} municípios com contratações, {muns_zero} zero medido, {muns_unavail} indisponíveis."
        ),
    })
}

pub fn persist_compras_gov_contracts_db(
    tx: &impl SqlExec,
    tid: &str,
    mun_items: &[ComprasGovItem],
    src_name: &str,
    source_url: &str,
    now: &str,
) -> StoreResult<usize> {
    let Some(auth_id) = resolve_municipality_authority_unit_db(tx, tid)? else {
        return Ok(0);
    };
    let mut contracts_upserted = 0_usize;
    for item in mun_items {
        let Some(ref sup_cnpj) = item.supplier_cnpj else {
            continue;
        };
        if !(item.valor_homologado_brl.is_finite() && item.valor_homologado_brl > 0.0) {
            continue;
        }
        let hom_cents_i128 = item
            .valor_homologado_cents
            .map(i128::from)
            .or_else(|| parse_decimal_to_cents(&format!("{:.2}", item.valor_homologado_brl)))
            .unwrap_or(0);
        if hom_cents_i128 <= 0 {
            continue;
        }
        let init_cents = i64::try_from(hom_cents_i128).unwrap_or(i64::MAX);

        let existing_cid = tx
            .query_opt(
                "SELECT id FROM contractors
                 WHERE replace(replace(replace(cnpj, '.', ''), '/', ''), '-', '') = ?1
                 LIMIT 1",
                &[SqlParam::from(sup_cnpj)],
            )?
            .and_then(|r| r.get_string(0).ok());
        let cid = if let Some(eid) = existing_cid {
            eid
        } else {
            let new_cid = format!("cgov-forn-{}", slugify(sup_cnpj));
            let sup_name = item
                .supplier_name
                .as_deref()
                .unwrap_or("Fornecedor Compras.gov.br");
            tx.execute(
                "INSERT INTO contractors (
                    id, cnpj, legal_name, trade_name, entity_kind, source_name, created_at
                 ) VALUES (?1, ?2, ?3, ?3, 'empresa_privada', 'Compras.gov.br (API Oficial)', ?4)
                 ON CONFLICT(id) DO UPDATE SET legal_name = excluded.legal_name",
                &[
                    SqlParam::from(&new_cid),
                    SqlParam::from(sup_cnpj),
                    SqlParam::from(sup_name),
                    SqlParam::from(now),
                ],
            )?;
            new_cid
        };

        let canonical_id = format!("pncp-ct-{}", slugify(&item.numero_controle_pncp));
        let existing_row = tx.query_opt(
            "SELECT id, source_name, COALESCE(metadata_json, '{}')
             FROM public_contracts
             WHERE id = ?1 OR contract_number = ?2
             ORDER BY CASE WHEN id = ?1 THEN 0 ELSE 1 END
             LIMIT 1",
            &[
                SqlParam::from(&canonical_id),
                SqlParam::from(&item.numero_controle_pncp),
            ],
        )?;

        let cgov_meta = json!({
            "modalidade": item.modalidade_nome,
            "orgao_cnpj": item.orgao_cnpj,
            "valor_estimado_brl": item.valor_estimado_brl,
            "valor_homologado_brl": item.valor_homologado_brl,
            "valor_homologado_cents": init_cents,
            "contract_stage": "signed_contract",
        })
        .to_string();
        let start_iso = normalize_iso_date(&item.data_publicacao)
            .unwrap_or_else(|| format!("{}-01-01", item.year));

        if let Some(row) = existing_row {
            let existing_id = row.get_string(0)?;
            let existing_src = row.get_string(1)?;
            let existing_meta = row.get_string(2)?;
            let merged_meta = merge_json_objects(&existing_meta, &cgov_meta);
            if existing_src.starts_with("PNCP") {
                tx.execute(
                    "UPDATE public_contracts
                     SET metadata_json = ?1, updated_at = ?2
                     WHERE id = ?3",
                    &[
                        SqlParam::from(&merged_meta),
                        SqlParam::from(now),
                        SqlParam::from(&existing_id),
                    ],
                )?;
            } else {
                tx.execute(
                    "UPDATE public_contracts
                     SET initial_value_cents = ?1,
                         start_date = COALESCE(?2, start_date),
                         metadata_json = ?3,
                         updated_at = ?4
                     WHERE id = ?5",
                    &[
                        SqlParam::Int(init_cents),
                        SqlParam::from(&start_iso),
                        SqlParam::from(&merged_meta),
                        SqlParam::from(now),
                        SqlParam::from(&existing_id),
                    ],
                )?;
            }
        } else {
            let domain = infer_domain_brief(&item.objeto_compra);
            tx.execute(
                "INSERT INTO public_contracts (
                    id, contract_number, contractor_id, authority_unit_id, territory_id,
                    policy_domain_code, object_summary, initial_value_cents,
                    amendments_value_cents, paid_value_cents, start_date, end_date,
                    status, source_name, source_url, metadata_json, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, 0, ?9, NULL, 'active', ?10, ?11, ?12, ?13)
                 ON CONFLICT(id) DO UPDATE SET
                    initial_value_cents = excluded.initial_value_cents,
                    start_date = COALESCE(excluded.start_date, public_contracts.start_date),
                    metadata_json = excluded.metadata_json,
                    updated_at = excluded.updated_at",
                &[
                    SqlParam::from(&canonical_id),
                    SqlParam::from(&item.numero_controle_pncp),
                    SqlParam::from(&cid),
                    SqlParam::from(&auth_id),
                    SqlParam::from(tid),
                    SqlParam::from(domain),
                    SqlParam::from(&item.objeto_compra),
                    SqlParam::Int(init_cents),
                    SqlParam::from(&start_iso),
                    SqlParam::from(src_name),
                    SqlParam::from(source_url),
                    SqlParam::from(&cgov_meta),
                    SqlParam::from(now),
                ],
            )?;
        }
        contracts_upserted += 1;
    }
    Ok(contracts_upserted)
}

// ============================================================================
// 2. PGFN Dívida Ativa (SIDA) — Streaming ZIP, PJ-only, Zero-PII
// ============================================================================

#[derive(Debug, Clone, Default)]
pub struct PgfnContractorAgg {
    pub principal_inscricoes_count: usize,
    pub principal_consolidado_cents: i128,
    pub corresponsavel_inscricoes_count: usize,
    pub corresponsavel_consolidado_cents: i128,
    pub matched_cnpjs: BTreeSet<String>,
    pub seen_principal: HashSet<(String, String)>,
    pub corresp_dedup: HashMap<(String, String), i128>,
    pub situacoes: BTreeSet<String>,
    pub sample_inscricoes: Vec<String>,
    pub principal_earliest_data_inscricao: Option<String>,
    pub corresponsavel_earliest_data_inscricao: Option<String>,
}

impl PgfnContractorAgg {
    pub fn effective_inscricoes_count(&self) -> usize {
        if self.principal_inscricoes_count > 0 {
            self.principal_inscricoes_count
        } else {
            self.corresponsavel_inscricoes_count
        }
    }

    pub fn effective_consolidado_cents(&self) -> i128 {
        if self.principal_inscricoes_count > 0 {
            self.principal_consolidado_cents
        } else {
            self.corresponsavel_consolidado_cents
        }
    }

    pub fn debt_role(&self) -> &'static str {
        if self.principal_inscricoes_count > 0 {
            "principal"
        } else {
            "corresponsavel_only"
        }
    }

    pub fn effective_data_inscricao(&self) -> Option<&str> {
        if self.principal_inscricoes_count > 0 {
            self.principal_earliest_data_inscricao.as_deref()
        } else {
            self.corresponsavel_earliest_data_inscricao.as_deref()
        }
    }
}

pub(crate) fn parse_pgfn_vintage(source_url: &str, cache_path: &Path) -> (i64, String) {
    let candidates = [cache_path.to_string_lossy().into_owned(), source_url.to_owned()];
    for src in candidates {
        let lower = src.to_ascii_lowercase();
        let bytes = lower.as_bytes();
        for i in 0..bytes.len() {
            if i + 4 <= bytes.len()
                && bytes[i..i + 4].iter().all(u8::is_ascii_digit)
                && let Ok(yr) = lower[i..i + 4].parse::<i64>()
                && (2015..=2050).contains(&yr)
            {
                let rest = &lower[i + 4..];
                if let Some(q_tail) = rest.strip_prefix("_trimestre_")
                    && let Some(q) = q_tail
                        .chars()
                        .take_while(char::is_ascii_digit)
                        .collect::<String>()
                        .parse::<u8>()
                        .ok()
                        .filter(|q| (1..=4).contains(q))
                {
                    return (yr, format!("{yr}-Q{q}"));
                }
                if (rest.starts_with("-q") || rest.starts_with("_q"))
                    && let Some(q) = rest[2..]
                        .chars()
                        .next()
                        .and_then(|c| c.to_digit(10))
                        .map(|d| d as u8)
                        .filter(|q| (1..=4).contains(q))
                {
                    return (yr, format!("{yr}-Q{q}"));
                }
            }
        }
    }
    let yr = i64::from(Utc::now().year());
    (yr, yr.to_string())
}

#[derive(Debug, Clone, Default)]
pub struct PgfnMunAgg {
    pub inscricoes_count: usize,
    pub total_consolidado_cents: i128,
}

#[derive(Debug, Clone, Default)]
pub struct PgfnStreamStats {
    pub total_rows_scanned: usize,
    pub pf_rows_discarded: usize,
    pub pj_rows_accepted: usize,
    pub pj_total_consolidado_cents: i128,
    pub by_contractor_cnpj: HashMap<String, PgfnContractorAgg>,
    pub by_contractor_root8: HashMap<String, PgfnContractorAgg>,
    pub by_uf_mun: HashMap<(String, String), PgfnMunAgg>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PgfnSyncReport {
    pub status: String,
    pub cache_path: String,
    pub payload_sha256: Option<String>,
    pub total_rows_scanned: usize,
    pub pf_rows_discarded: usize,
    pub pj_rows_accepted: usize,
    pub matched_contractors: usize,
    pub matched_osc_facilities: usize,
    pub territories_updated: usize,
    pub indicators_upserted: usize,
    pub detail: String,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct PgfnColMap {
    delim: char,
    i_tipo_pessoa: Option<usize>,
    i_cpf_cnpj: usize,
    i_tipo_devedor: Option<usize>,
    i_inscricao: Option<usize>,
    i_situacao: Option<usize>,
    i_data_inscricao: Option<usize>,
    i_valor: Option<usize>,
    i_uf: Option<usize>,
    i_mun: Option<usize>,
}

fn build_pgfn_col_map(header_line: &str) -> Option<PgfnColMap> {
    let delim = detect_csv_delimiter(header_line);
    let headers: HashMap<String, usize> = parse_delimited_line(header_line, delim)
        .into_iter()
        .enumerate()
        .map(|(i, h)| (normalize_header_key(&h), i))
        .collect();
    let find_col = |names: &[&str]| names.iter().find_map(|&n| headers.get(n).copied());

    let i_cpf_cnpj = find_col(&[
        "cpf_cnpj",
        "cpf_ou_cnpj",
        "cnpj_cpf",
        "cpf_cnpj_devedor",
        "cpf_ou_cnpj_do_devedor",
        "cnpj",
    ])?;

    Some(PgfnColMap {
        delim,
        i_tipo_pessoa: find_col(&["tipo_pessoa", "tipo_de_pessoa", "tp_pessoa"]),
        i_cpf_cnpj,
        i_tipo_devedor: find_col(&["tipo_devedor", "tp_devedor"]),
        i_inscricao: find_col(&["numero_inscricao", "nr_inscricao", "inscricao"]),
        i_situacao: find_col(&["situacao_inscricao", "situacao", "indicador_ajuizado"]),
        i_data_inscricao: find_col(&[
            "data_inscricao",
            "dt_inscricao",
            "data_de_inscricao",
            "data_da_inscricao",
        ]),
        i_valor: find_col(&["valor_consolidado", "vl_consolidado", "valor_total"]),
        i_uf: find_col(&["uf_devedor", "uf_unidade_responsavel", "uf"]),
        i_mun: find_col(&["municipio_devedor", "municipio"]),
    })
}

fn accumulate_pgfn_contractor_hit(
    entry: &mut PgfnContractorAgg,
    cols: &[String],
    cmap: PgfnColMap,
    cnpj14: &str,
    is_principal: bool,
    valor_cents: i128,
    row_seq: usize,
) {
    let insc_raw = cmap
        .i_inscricao
        .and_then(|i| cols.get(i))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let dedup_insc = insc_raw
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("__row_{row_seq}"));
    let dedup_key = (cnpj14.to_owned(), dedup_insc);

    entry.matched_cnpjs.insert(cnpj14.to_owned());

    if is_principal {
        if entry.seen_principal.insert(dedup_key.clone()) {
            entry.principal_inscricoes_count += 1;
            entry.principal_consolidado_cents =
                entry.principal_consolidado_cents.saturating_add(valor_cents);
        }
        if let Some(prev_corresp) = entry.corresp_dedup.remove(&dedup_key) {
            entry.corresponsavel_inscricoes_count =
                entry.corresponsavel_inscricoes_count.saturating_sub(1);
            entry.corresponsavel_consolidado_cents =
                entry.corresponsavel_consolidado_cents.saturating_sub(prev_corresp);
        }
    } else if !entry.seen_principal.contains(&dedup_key)
        && !entry.corresp_dedup.contains_key(&dedup_key)
    {
        entry.corresp_dedup.insert(dedup_key, valor_cents);
        entry.corresponsavel_inscricoes_count += 1;
        entry.corresponsavel_consolidado_cents =
            entry.corresponsavel_consolidado_cents.saturating_add(valor_cents);
    }

    if let Some(sit) = cmap
        .i_situacao
        .and_then(|i| cols.get(i))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        && entry.situacoes.len() < 10
    {
        entry.situacoes.insert(sit.to_owned());
    }
    if let Some(insc) = insc_raw
        && entry.sample_inscricoes.len() < 10
        && !entry.sample_inscricoes.iter().any(|x| x == insc)
    {
        entry.sample_inscricoes.push(insc.to_owned());
    }
    if let Some(dt_iso) = cmap
        .i_data_inscricao
        .and_then(|i| cols.get(i))
        .and_then(|s| normalize_iso_date(s))
    {
        let slot = if is_principal {
            &mut entry.principal_earliest_data_inscricao
        } else {
            &mut entry.corresponsavel_earliest_data_inscricao
        };
        if slot.as_deref().is_none_or(|cur| dt_iso.as_str() < cur) {
            *slot = Some(dt_iso);
        }
    }
}

/// Processa uma linha PGFN em streaming mantendo ESTRITAMENTE PJ (CNPJ 14 dígitos).
/// Descarta qualquer registro PF/CPF/mascarado imediatamente sem reter nome ou documento pessoal.
pub(crate) fn process_pgfn_csv_line_with_roots(
    line: &str,
    cmap: PgfnColMap,
    known_cnpjs: &HashSet<String>,
    known_roots: &HashSet<String>,
    stats: &mut PgfnStreamStats,
) {
    if line.trim().is_empty() {
        return;
    }
    let cols = parse_delimited_line(line, cmap.delim);
    stats.total_rows_scanned += 1;

    // Zero-PII: rejeita PF por tipo de pessoa explícito ou documento mascarado / != 14 dígitos
    if let Some(i_tp) = cmap.i_tipo_pessoa {
        let tp = cols
            .get(i_tp)
            .map(|s| normalize_pt_ascii(s).to_ascii_uppercase())
            .unwrap_or_default();
        if !tp.is_empty()
            && tp != "J"
            && tp != "PJ"
            && !tp.contains("JURIDICA")
        {
            stats.pf_rows_discarded += 1;
            return;
        }
    }

    let raw_doc = cols.get(cmap.i_cpf_cnpj).map(String::as_str).unwrap_or("").trim();
    if raw_doc.contains('*') {
        stats.pf_rows_discarded += 1;
        return;
    }
    let cnpj14 = digits_only(raw_doc);
    if cnpj14.len() != 14 {
        stats.pf_rows_discarded += 1;
        return;
    }

    let valor_cents = cmap
        .i_valor
        .and_then(|i| cols.get(i))
        .and_then(|s| parse_decimal_to_cents(s))
        .unwrap_or(0)
        .max(0);

    let is_principal = cmap.i_tipo_devedor.is_none_or(|i| {
        let td = cols
            .get(i)
            .map(|s| normalize_pt_ascii(s))
            .unwrap_or_default();
        td.is_empty() || td.contains("principal")
    });

    stats.pj_rows_accepted += 1;
    if is_principal {
        stats.pj_total_consolidado_cents = stats
            .pj_total_consolidado_cents
            .saturating_add(valor_cents);
    }

    let row_seq = stats.total_rows_scanned;
    if known_cnpjs.contains(&cnpj14) {
        let entry = stats.by_contractor_cnpj.entry(cnpj14.clone()).or_default();
        accumulate_pgfn_contractor_hit(
            entry,
            &cols,
            cmap,
            &cnpj14,
            is_principal,
            valor_cents,
            row_seq,
        );
    }
    if let Some(root8) = cnpj_root_8(&cnpj14)
        && known_roots.contains(&root8)
    {
        let entry = stats.by_contractor_root8.entry(root8).or_default();
        accumulate_pgfn_contractor_hit(
            entry,
            &cols,
            cmap,
            &cnpj14,
            is_principal,
            valor_cents,
            row_seq,
        );
    }

    if is_principal
        && let (Some(i_uf), Some(i_mun)) = (cmap.i_uf, cmap.i_mun)
    {
        let uf = cols.get(i_uf).map(|s| s.trim().to_ascii_uppercase()).unwrap_or_default();
        let mun = cols.get(i_mun).map(|s| normalize_pt_ascii(s)).unwrap_or_default();
        if uf.len() == 2 && !mun.is_empty() {
            let agg = stats.by_uf_mun.entry((uf, mun)).or_default();
            agg.inscricoes_count += 1;
            agg.total_consolidado_cents = agg.total_consolidado_cents.saturating_add(valor_cents);
        }
    }
}

/// Faz leitura em streaming (constante em RAM) de um arquivo ZIP da PGFN SIDA.
pub(crate) fn stream_pgfn_zip_into_stats(
    zip_path: &Path,
    known_cnpjs: &HashSet<String>,
) -> StoreResult<PgfnStreamStats> {
    let f = File::open(zip_path)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao abrir {}: {e}", zip_path.display())))?;
    let mut archive = zip::ZipArchive::new(f)
        .map_err(|e| StoreError::BadRequest(format!("ZIP PGFN inválido ({}): {e}", zip_path.display())))?;

    let known_roots: HashSet<String> = known_cnpjs
        .iter()
        .filter_map(|c| cnpj_root_8(c))
        .collect();
    let mut stats = PgfnStreamStats::default();
    let mut buf = Vec::with_capacity(2048);

    for idx in 0..archive.len() {
        let entry = archive
            .by_index(idx)
            .map_err(|e| StoreError::BadRequest(format!("Erro entrada ZIP PGFN: {e}")))?;
        if entry.is_dir() {
            continue;
        }
        let name_low = entry
            .name()
            .map_err(|e| StoreError::BadRequest(format!("Nome de entrada ZIP PGFN inválido: {e}")))?
            .to_ascii_lowercase();
        if !name_low.ends_with(".csv") && !name_low.ends_with(".txt") {
            continue;
        }

        let mut reader = BufReader::with_capacity(131_072, entry);
        buf.clear();
        let header_bytes = reader
            .read_until(b'\n', &mut buf)
            .map_err(|e| StoreError::BadRequest(format!("Erro leitura header PGFN: {e}")))?;
        if header_bytes == 0 {
            continue;
        }
        let header_line = decode_cp1252_line(&buf);
        let Some(cmap) = build_pgfn_col_map(&header_line) else {
            continue;
        };

        loop {
            buf.clear();
            let n = reader
                .read_until(b'\n', &mut buf)
                .map_err(|e| StoreError::BadRequest(format!("Erro leitura streaming PGFN: {e}")))?;
            if n == 0 {
                break;
            }
            let line = decode_cp1252_line(&buf);
            process_pgfn_csv_line_with_roots(&line, cmap, known_cnpjs, &known_roots, &mut stats);
        }
    }

    Ok(stats)
}

pub fn persist_pgfn_stats_db(
    db: &CivicSqlDb,
    stats: &PgfnStreamStats,
    payload_sha256: &str,
    source_url: &str,
    cache_path: &Path,
) -> StoreResult<PgfnSyncReport> {
    let contractors: Vec<(String, String, String)> = db
        .query_rows(
            "SELECT id, cnpj, COALESCE(metadata_json, '{}') FROM contractors",
            &[],
        )?
        .into_iter()
        .filter_map(|r| Some((r.get_string(0).ok()?, r.get_string(1).ok()?, r.get_string(2).ok()?)))
        .collect();

    let osc_facilities: Vec<(String, String, String, String)> = db
        .query_rows(
            "SELECT id, territory_id, COALESCE(external_id, ''), COALESCE(metadata_json, '{}')
             FROM public_facilities WHERE facility_type = 'osc'",
            &[],
        )?
        .into_iter()
        .filter_map(|r| {
            Some((
                r.get_string(0).ok()?,
                r.get_string(1).ok()?,
                r.get_string(2).ok()?,
                r.get_string(3).ok()?,
            ))
        })
        .collect();

    let mut mun_by_uf_name: HashMap<(String, String), String> = HashMap::new();
    let mun_rows = db.query_rows(
        "SELECT id, parent_id, name FROM territories WHERE level = 'municipality'",
        &[],
    )?;
    for r in mun_rows {
        let tid = r.get_string(0)?;
        let pid = r.get_opt_string(1)?.unwrap_or_default();
        let name = r.get_string(2)?;
        let uf = pid.strip_prefix("br-").unwrap_or("").to_ascii_uppercase();
        if uf.len() == 2 {
            mun_by_uf_name.insert((uf, normalize_pt_ascii(&name)), tid);
        }
    }

    let has_br = db
        .query_opt("SELECT 1 FROM territories WHERE id = 'br'", &[])?
        .is_some();

    let contract_terrs: Vec<(String, String)> = db
        .query_rows("SELECT DISTINCT contractor_id, territory_id FROM public_contracts", &[])?
        .into_iter()
        .filter_map(|r| Some((r.get_string(0).ok()?, r.get_string(1).ok()?)))
        .collect();
    let mut terrs_by_contractor: HashMap<String, Vec<String>> = HashMap::new();
    for (cid, tid) in contract_terrs {
        terrs_by_contractor.entry(cid).or_default().push(tid);
    }

    let now = utc_now_iso();
    let (ref_year, ref_period) = parse_pgfn_vintage(source_url, cache_path);
    let src_name = "PGFN — Dívida Ativa da União (Sistema SIDA PJ-only)";

    let mut matched_contractors = 0_usize;
    let mut matched_osc = 0_usize;
    let mut indicators_upserted = 0_usize;
    let mut flagged_by_terr: HashMap<String, HashSet<String>> = HashMap::new();
    let mut mun_totals: BTreeMap<String, PgfnMunAgg> = BTreeMap::new();

    for ((uf, mun_norm), agg) in &stats.by_uf_mun {
        if let Some(tid) = mun_by_uf_name.get(&(uf.clone(), mun_norm.clone())) {
            let entry = mun_totals.entry(tid.clone()).or_default();
            entry.inscricoes_count += agg.inscricoes_count;
            entry.total_consolidado_cents = entry
                .total_consolidado_cents
                .saturating_add(agg.total_consolidado_cents);
        }
    }

    db.in_transaction(|tx| {
        for (cid, cnpj_raw, existing_meta) in &contractors {
            let cnpj14 = digits_only(cnpj_raw);
            let root8_opt = cnpj_root_8(&cnpj14);
            let matched = if let Some(hit) = stats.by_contractor_cnpj.get(&cnpj14) {
                Some((hit, "cnpj_exact"))
            } else if let Some(ref r8) = root8_opt {
                stats
                    .by_contractor_root8
                    .get(r8)
                    .map(|hit| (hit, "cnpj_root_8"))
            } else {
                None
            };
            let Some((hit, match_scope)) = matched else {
                continue;
            };
            matched_contractors += 1;
            let eff_cents_i128 = hit.effective_consolidado_cents();
            let eff_cnt = hit.effective_inscricoes_count();
            let debt_cents = i64::try_from(eff_cents_i128).unwrap_or(i64::MAX);
            let principal_cents_i64 = i64::try_from(hit.principal_consolidado_cents).unwrap_or(i64::MAX);
            let corresp_cents_i64 = i64::try_from(hit.corresponsavel_consolidado_cents).unwrap_or(i64::MAX);
            let debt_role = hit.debt_role();
            let sit_vec: Vec<&str> = hit.situacoes.iter().map(String::as_str).collect();
            let first_code = hit
                .sample_inscricoes
                .first()
                .map(String::as_str)
                .unwrap_or("SIDA-PJ");
            let total_brl_approx = (debt_cents as f64) / 100.0;
            let eff_data_inscricao = hit.effective_data_inscricao();
            let merged = if match_scope == "cnpj_root_8" {
                // Anti-Gatecrasher (Cap. 35 §5): match exclusivamente por raiz 8 dígitos do grupo
                // NÃO popula `pgfn_sanctions` nem `pgfn_divida_ativa` (e limpa eventuais chaves antigas).
                let mut base_map = match serde_json::from_str::<Value>(existing_meta) {
                    Ok(Value::Object(m)) => m,
                    _ => serde_json::Map::new(),
                };
                base_map.remove("pgfn_sanctions");
                base_map.remove("pgfn_divida_ativa");
                if let Some(ref r8) = root8_opt {
                    base_map.insert(String::from("cnpj_root_8"), json!(r8));
                }
                base_map.insert(
                    String::from("pgfn_group_root8_exposure"),
                    json!({
                        "inscricoes_count": eff_cnt,
                        "principal_inscricoes_count": hit.principal_inscricoes_count,
                        "principal_consolidado_cents": principal_cents_i64,
                        "corresponsavel_inscricoes_count": hit.corresponsavel_inscricoes_count,
                        "corresponsavel_consolidado_cents": corresp_cents_i64,
                        "debt_role": debt_role,
                        "matched_cnpjs_count": hit.matched_cnpjs.len(),
                        "vintage_period": ref_period,
                        "data_inscricao": eff_data_inscricao,
                        "total_consolidado_brl": total_brl_approx,
                        "total_consolidado_cents": debt_cents,
                        "cnpj_root_8": root8_opt,
                        "match_scope": "cnpj_root_8",
                        "situacoes": sit_vec,
                        "sample_inscricoes": hit.sample_inscricoes,
                        "checked_at": now,
                        "payload_sha256": payload_sha256,
                    }),
                );
                Value::Object(base_map).to_string()
            } else {
                let overlay = json!({
                    "cnpj_root_8": root8_opt,
                    "pgfn_divida_ativa": {
                        "inscricoes_count": eff_cnt,
                        "principal_inscricoes_count": hit.principal_inscricoes_count,
                        "principal_consolidado_cents": principal_cents_i64,
                        "corresponsavel_inscricoes_count": hit.corresponsavel_inscricoes_count,
                        "corresponsavel_consolidado_cents": corresp_cents_i64,
                        "debt_role": debt_role,
                        "matched_cnpjs_count": hit.matched_cnpjs.len(),
                        "vintage_period": ref_period,
                        "start_date": eff_data_inscricao,
                        "data_inscricao": eff_data_inscricao,
                        "total_consolidado_brl": total_brl_approx,
                        "total_consolidado_cents": debt_cents,
                        "cnpj_root_8": root8_opt,
                        "match_scope": match_scope,
                        "situacoes": sit_vec,
                        "sample_inscricoes": hit.sample_inscricoes,
                        "checked_at": now,
                        "payload_sha256": payload_sha256,
                    },
                    "pgfn_sanctions": [{
                        "issuer": "PGFN",
                        "registry": "SIDA",
                        "code": first_code,
                        "category": format!("Dívida Ativa SIDA ({eff_cnt} inscrições PJ, {debt_role}, {match_scope})"),
                        "fine_cents": debt_cents,
                        "start_date": eff_data_inscricao,
                        "data_inscricao": eff_data_inscricao,
                        "is_principal": hit.principal_inscricoes_count > 0,
                        "principal_inscricoes_count": hit.principal_inscricoes_count,
                        "principal_consolidado_cents": principal_cents_i64,
                        "corresponsavel_inscricoes_count": hit.corresponsavel_inscricoes_count,
                        "corresponsavel_consolidado_cents": corresp_cents_i64,
                        "debt_role": debt_role,
                        "matched_cnpjs_count": hit.matched_cnpjs.len(),
                        "vintage_period": ref_period,
                        "cnpj_root_8": root8_opt,
                        "match_scope": match_scope,
                    }],
                })
                .to_string();
                merge_json_objects(existing_meta, &overlay)
            };
            tx.execute(
                "UPDATE contractors SET metadata_json = ?1 WHERE id = ?2",
                &[SqlParam::from(merged), SqlParam::from(cid)],
            )?;
            if match_scope == "cnpj_exact"
                && let Some(tids) = terrs_by_contractor.get(cid)
            {
                for tid in tids {
                    flagged_by_terr
                        .entry(tid.clone())
                        .or_default()
                        .insert(cid.clone());
                }
            }
        }

        for (fid, _tid, ext_id, existing_meta) in &osc_facilities {
            let cnpj14 = digits_only(ext_id);
            if cnpj14.len() != 14 {
                continue;
            }
            let Some(hit) = stats.by_contractor_cnpj.get(&cnpj14) else {
                continue;
            };
            matched_osc += 1;
            let debt_cents = i64::try_from(hit.effective_consolidado_cents()).unwrap_or(i64::MAX);
            let overlay = json!({
                "pgfn_divida_ativa": {
                    "inscricoes_count": hit.effective_inscricoes_count(),
                    "principal_inscricoes_count": hit.principal_inscricoes_count,
                    "principal_consolidado_cents": i64::try_from(hit.principal_consolidado_cents).unwrap_or(i64::MAX),
                    "corresponsavel_inscricoes_count": hit.corresponsavel_inscricoes_count,
                    "corresponsavel_consolidado_cents": i64::try_from(hit.corresponsavel_consolidado_cents).unwrap_or(i64::MAX),
                    "debt_role": hit.debt_role(),
                    "vintage_period": ref_period,
                    "total_consolidado_cents": debt_cents,
                    "total_consolidado_brl": (debt_cents as f64) / 100.0,
                    "cnpj_root_8": cnpj_root_8(&cnpj14),
                    "match_scope": "cnpj_exact",
                    "checked_at": now,
                }
            })
            .to_string();
            let merged = merge_json_objects(existing_meta, &overlay);
            tx.execute(
                "UPDATE public_facilities SET metadata_json = ?1, updated_at = ?2 WHERE id = ?3",
                &[SqlParam::from(merged), SqlParam::from(&now), SqlParam::from(fid)],
            )?;
        }

        if has_br {
            if let Some(cnt_scaled) = checked_scale_metric_x10000(stats.pj_rows_accepted as f64) {
                tx.execute(
                    INDICATOR_UPSERT_SQL,
                    &[
                        SqlParam::from("br"),
                        SqlParam::from("pgfn_pj_inscricoes_total"),
                        SqlParam::Int(cnt_scaled),
                        SqlParam::from("inscricoes"),
                        SqlParam::Int(ref_year),
                        SqlParam::from(src_name),
                        SqlParam::from(source_url),
                        SqlParam::Int(0),
                        SqlParam::from(&ref_period),
                        SqlParam::from(&now),
                    ],
                )?;
                indicators_upserted += 1;
            }
            if let Some(total_scaled) = checked_cents_to_x10000(stats.pj_total_consolidado_cents) {
                tx.execute(
                    INDICATOR_UPSERT_SQL,
                    &[
                        SqlParam::from("br"),
                        SqlParam::from("pgfn_pj_divida_consolidada_total_brl"),
                        SqlParam::Int(total_scaled),
                        SqlParam::from("BRL"),
                        SqlParam::Int(ref_year),
                        SqlParam::from(src_name),
                        SqlParam::from(source_url),
                        SqlParam::Int(0),
                        SqlParam::from(&ref_period),
                        SqlParam::from(&now),
                    ],
                )?;
                indicators_upserted += 1;
            }
            let br_meta = ProvenanceMeta {
                source_total_records: Some(stats.pj_rows_accepted as i64),
                is_truncated: false,
                reference_period: Some(&ref_period),
                is_provisional: false,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                "br",
                "A",
                "pgfn_divida_ativa",
                src_name,
                if stats.pj_rows_accepted > 0 { "ingested" } else { "measured_zero" },
                Some(ref_year),
                stats.pj_rows_accepted as i64,
                Some(source_url),
                Some(payload_sha256),
                &format!(
                    "PGFN SIDA PJ-only: {} inscrições PJ (PF descartadas={}); R$ {}.{:02} consolidados; {} contratadas cruzadas.",
                    stats.pj_rows_accepted,
                    stats.pf_rows_discarded,
                    stats.pj_total_consolidado_cents / 100,
                    (stats.pj_total_consolidado_cents % 100).abs(),
                    matched_contractors
                ),
                &now,
                &br_meta,
            )?;
        }

        let all_terrs: BTreeSet<String> = mun_totals
            .keys()
            .chain(flagged_by_terr.keys())
            .cloned()
            .collect();

        for tid in &all_terrs {
            let agg = mun_totals.get(tid).cloned().unwrap_or_default();
            let flagged_ctrs = flagged_by_terr.get(tid).map_or(0, HashSet::len);
            for (k, val_opt, unit) in [
                (
                    "pgfn_pj_inscricoes_qtd",
                    checked_scale_metric_x10000(agg.inscricoes_count as f64),
                    "inscricoes",
                ),
                (
                    "pgfn_pj_divida_consolidada_brl",
                    checked_cents_to_x10000(agg.total_consolidado_cents),
                    "BRL",
                ),
                (
                    "contratadas_divida_ativa_pgfn_count",
                    checked_scale_metric_x10000(flagged_ctrs as f64),
                    "entidades",
                ),
            ] {
                if let Some(scaled) = val_opt {
                    tx.execute(
                        INDICATOR_UPSERT_SQL,
                        &[
                            SqlParam::from(tid),
                            SqlParam::from(k),
                            SqlParam::Int(scaled),
                            SqlParam::from(unit),
                            SqlParam::Int(ref_year),
                            SqlParam::from(src_name),
                            SqlParam::from(source_url),
                            SqlParam::Int(0),
                            SqlParam::from(&ref_period),
                            SqlParam::from(&now),
                        ],
                    )?;
                    indicators_upserted += 1;
                }
            }
            let meta = ProvenanceMeta {
                source_total_records: Some(agg.inscricoes_count as i64),
                is_truncated: false,
                reference_period: Some(&ref_period),
                is_provisional: false,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                tid,
                "A",
                "pgfn_divida_ativa",
                src_name,
                if agg.inscricoes_count > 0 || flagged_ctrs > 0 {
                    "ingested"
                } else {
                    "measured_zero"
                },
                Some(ref_year),
                agg.inscricoes_count as i64,
                Some(source_url),
                Some(payload_sha256),
                &format!(
                    "PGFN SIDA PJ-only: {} inscrições (R$ {}.{:02}), {} contratadas locais inscritas.",
                    agg.inscricoes_count,
                    agg.total_consolidado_cents / 100,
                    (agg.total_consolidado_cents % 100).abs(),
                    flagged_ctrs
                ),
                &now,
                &meta,
            )?;
        }

        Ok(())
    })?;

    Ok(PgfnSyncReport {
        status: String::from("ingested"),
        cache_path: cache_path.display().to_string(),
        payload_sha256: Some(payload_sha256.to_owned()),
        total_rows_scanned: stats.total_rows_scanned,
        pf_rows_discarded: stats.pf_rows_discarded,
        pj_rows_accepted: stats.pj_rows_accepted,
        matched_contractors,
        matched_osc_facilities: matched_osc,
        territories_updated: mun_totals.len().max(flagged_by_terr.len()),
        indicators_upserted,
        detail: format!(
            "PGFN SIDA PJ-only: {} linhas lidas, {} PF descartadas, {} PJ aceitas, {} contratadas cruzadas.",
            stats.total_rows_scanned,
            stats.pf_rows_discarded,
            stats.pj_rows_accepted,
            matched_contractors
        ),
    })
}

pub async fn sync_pgfn_divida_ativa_db(
    db: &CivicSqlDb,
    raw_cache_dir: &Path,
    online: bool,
) -> StoreResult<PgfnSyncReport> {
    db.init_schema()?;
    let cache_dir = source_cache_dir(raw_cache_dir, "pgfn");
    std::fs::create_dir_all(&cache_dir)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao criar cache PGFN: {e}")))?;
    let zip_path = cache_dir.join("Dados_abertos_Sistema_SIDA.zip");

    if !is_valid_zip_file(&zip_path) {
        if !online {
            return Ok(PgfnSyncReport {
                status: String::from("source_unavailable"),
                cache_path: zip_path.display().to_string(),
                payload_sha256: None,
                total_rows_scanned: 0,
                pf_rows_discarded: 0,
                pj_rows_accepted: 0,
                matched_contractors: 0,
                matched_osc_facilities: 0,
                territories_updated: 0,
                indicators_upserted: 0,
                detail: format!("Cache PGFN ausente em {} (modo offline).", zip_path.display()),
            });
        }
        let client = build_http_client(1800)
            .map_err(|e| StoreError::BadRequest(format!("Erro cliente HTTP PGFN: {e}")))?;
        if let Err(err) = stream_download_to_cache(&client, &[PGFN_SIDA_ZIP_URL], &zip_path).await {
            return Ok(PgfnSyncReport {
                status: String::from("source_unavailable"),
                cache_path: zip_path.display().to_string(),
                payload_sha256: None,
                total_rows_scanned: 0,
                pf_rows_discarded: 0,
                pj_rows_accepted: 0,
                matched_contractors: 0,
                matched_osc_facilities: 0,
                territories_updated: 0,
                indicators_upserted: 0,
                detail: format!("Falha ao baixar PGFN SIDA: {err}"),
            });
        }
    }

    let mut known_cnpjs: HashSet<String> = HashSet::new();
    for r in db.query_rows("SELECT cnpj FROM contractors", &[])? {
        let d = digits_only(&r.get_string(0)?);
        if d.len() == 14 {
            known_cnpjs.insert(d);
        }
    }
    for r in db.query_rows(
        "SELECT COALESCE(external_id, '') FROM public_facilities WHERE facility_type = 'osc'",
        &[],
    )? {
        let d = digits_only(&r.get_string(0)?);
        if d.len() == 14 {
            known_cnpjs.insert(d);
        }
    }

    let sha = sha256_file(&zip_path)?;
    let stats = stream_pgfn_zip_into_stats(&zip_path, &known_cnpjs)?;
    persist_pgfn_stats_db(db, &stats, &sha, PGFN_SIDA_ZIP_URL, &zip_path)
}

// ============================================================================
// 3. TCU Certidões Consolidadas (TCU / CNJ / CEIS / CNEP)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TcuCertidaoFinding {
    pub issuer: String,
    pub emissor_raw: String,
    pub tipo: String,
    pub situacao: String,
    pub descricao: String,
    pub data_hora_emissao: Option<String>,
    pub is_consta: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TcuCertidoesSyncReport {
    pub status: String,
    pub cnpjs_checked: usize,
    pub cnpjs_with_findings: usize,
    pub contractors_updated: usize,
    pub indicators_upserted: usize,
    pub detail: String,
}

fn normalize_tcu_issuer(emissor_raw: &str, tipo: &str) -> String {
    let norm = normalize_pt_ascii(emissor_raw).to_ascii_uppercase();
    let tipo_norm = normalize_pt_ascii(tipo).to_ascii_uppercase();
    if norm.contains("TCU") {
        String::from("TCU")
    } else if norm.contains("CNJ") || tipo_norm.contains("CNIA") {
        String::from("CNJ")
    } else if norm.contains("IBAMA") {
        String::from("IBAMA")
    } else if norm.contains("PGFN") {
        String::from("PGFN")
    } else if norm.contains("PORTAL DA TRANSPARENCIA") || norm.contains("CGU") {
        String::from("CGU")
    } else if norm.is_empty() {
        String::from("TCU")
    } else {
        norm
    }
}

pub(crate) fn is_tcu_situacao_consta(situacao: &str) -> bool {
    let up = normalize_pt_ascii(situacao).to_ascii_uppercase();
    up.contains("CONSTA") && !up.contains("NADA") && !up.contains("INDISPONIVEL")
}

pub(crate) fn parse_tcu_certidoes_response(raw_bytes: &[u8]) -> Result<Vec<TcuCertidaoFinding>, String> {
    let val: Value = serde_json::from_slice(raw_bytes)
        .map_err(|e| format!("JSON inválido TCU Certidões: {e}"))?;
    let Some(arr) = val.get("certidoes").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for it in arr {
        let emissor_raw = it
            .get("emissor")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        let tipo = it
            .get("tipo")
            .and_then(Value::as_str)
            .unwrap_or("Certidao")
            .trim()
            .to_owned();
        let situacao = it
            .get("situacao")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        let descricao = it
            .get("descricao")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        let data_hora_emissao = it
            .get("dataHoraEmissao")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let issuer = normalize_tcu_issuer(&emissor_raw, &tipo);
        let is_consta = is_tcu_situacao_consta(&situacao);
        out.push(TcuCertidaoFinding {
            issuer,
            emissor_raw,
            tipo,
            situacao,
            descricao,
            data_hora_emissao,
            is_consta,
        });
    }
    Ok(out)
}

pub async fn sync_tcu_certidoes_db(
    db: &CivicSqlDb,
    online: bool,
    limit: Option<usize>,
) -> StoreResult<TcuCertidoesSyncReport> {
    db.init_schema()?;

    let contractors: Vec<(String, String, String)> = db
        .query_rows(
            "SELECT id, cnpj, COALESCE(metadata_json, '{}')
             FROM contractors
             ORDER BY CASE WHEN metadata_json LIKE '%tcu_certidoes%' THEN 1 ELSE 0 END, id ASC",
            &[],
        )?
        .into_iter()
        .filter_map(|r| Some((r.get_string(0).ok()?, r.get_string(1).ok()?, r.get_string(2).ok()?)))
        .collect();

    // Opcionalmente inclui CNPJs PJ (14 dígitos) de sócios PJ do QSA — nunca CPF (11 dígitos)
    let qsa_pj_rows: Vec<(String, String)> = db
        .query_rows(
            "SELECT DISTINCT contractor_id, cpf_cnpj_socio
             FROM contractor_partners_qsa
             WHERE cpf_cnpj_socio IS NOT NULL",
            &[],
        )?
        .into_iter()
        .filter_map(|r| Some((r.get_string(0).ok()?, r.get_string(1).ok()?)))
        .collect();

    let mut targets_by_cnpj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut existing_meta_by_cid: HashMap<String, String> = HashMap::new();
    for (cid, cnpj_raw, meta) in contractors {
        existing_meta_by_cid.insert(cid.clone(), meta);
        let d = digits_only(&cnpj_raw);
        if d.len() == 14 {
            targets_by_cnpj.entry(d).or_default().push(cid);
        }
    }
    for (cid, doc_raw) in qsa_pj_rows {
        if doc_raw.contains('*') {
            continue;
        }
        let d = digits_only(&doc_raw);
        if d.len() == 14 {
            targets_by_cnpj.entry(d).or_default().push(cid);
        }
    }

    let mut cnpj_list: Vec<String> = targets_by_cnpj.keys().cloned().collect();
    if let Some(n) = limit.filter(|&v| v > 0) {
        cnpj_list.truncate(n);
    }

    if !online || cnpj_list.is_empty() {
        return Ok(TcuCertidoesSyncReport {
            status: String::from("source_unavailable"),
            cnpjs_checked: 0,
            cnpjs_with_findings: 0,
            contractors_updated: 0,
            indicators_upserted: 0,
            detail: String::from("Modo offline ou sem CNPJs contratados/QSA PJ para consultar no TCU."),
        });
    }

    let Ok(client) = build_http_client(20) else {
        return Ok(TcuCertidoesSyncReport {
            status: String::from("source_unavailable"),
            cnpjs_checked: 0,
            cnpjs_with_findings: 0,
            contractors_updated: 0,
            indicators_upserted: 0,
            detail: String::from("Falha ao inicializar cliente HTTP TCU Certidões."),
        });
    };

    let mut results_by_cnpj: HashMap<String, (Vec<TcuCertidaoFinding>, String, String)> = HashMap::new();
    for (idx, cnpj) in cnpj_list.iter().enumerate() {
        if idx > 0 {
            tokio::time::sleep(Duration::from_millis(TCU_POLITE_DELAY_MS)).await;
        }
        let url = format!("{TCU_CERTIDOES_BASE_URL}/{cnpj}?seEmitirPDF=false");
        let Ok((status, bytes)) = get_bytes_with_retry(&client, &url, &[], 2).await else {
            continue;
        };
        if !(200..300).contains(&status) {
            continue;
        }
        if let Ok(findings) = parse_tcu_certidoes_response(&bytes)
            && !findings.is_empty()
        {
            results_by_cnpj.insert(cnpj.clone(), (findings, url, sha256_hex(&bytes)));
        }
    }

    if results_by_cnpj.is_empty() {
        return Ok(TcuCertidoesSyncReport {
            status: String::from("source_unavailable"),
            cnpjs_checked: cnpj_list.len(),
            cnpjs_with_findings: 0,
            contractors_updated: 0,
            indicators_upserted: 0,
            detail: String::from("API TCU Certidões Consolidadas indisponível ou sem retorno válido."),
        });
    }

    let contract_terrs: Vec<(String, String)> = db
        .query_rows("SELECT DISTINCT contractor_id, territory_id FROM public_contracts", &[])?
        .into_iter()
        .filter_map(|r| Some((r.get_string(0).ok()?, r.get_string(1).ok()?)))
        .collect();
    let mut terrs_by_contractor: HashMap<String, Vec<String>> = HashMap::new();
    for (cid, tid) in contract_terrs {
        terrs_by_contractor.entry(cid).or_default().push(tid);
    }

    let now = utc_now_iso();
    let ref_year = i64::from(Utc::now().year());
    let ref_period = ref_year.to_string();
    let src_name = "TCU — Certidões Consolidadas APF (TCU/CNJ/CEIS/CNEP)";
    let mut cnpjs_with_findings = 0_usize;
    let mut contractors_updated = 0_usize;
    let mut indicators_upserted = 0_usize;
    let mut terr_checked: HashMap<String, HashSet<String>> = HashMap::new();
    let mut terr_consta: HashMap<String, HashSet<String>> = HashMap::new();

    db.in_transaction(|tx| {
        for (cnpj, (findings, url, sha)) in &results_by_cnpj {
            let consta_list: Vec<&TcuCertidaoFinding> =
                findings.iter().filter(|f| f.is_consta).collect();
            if !consta_list.is_empty() {
                cnpjs_with_findings += 1;
            }
            let Some(cids) = targets_by_cnpj.get(cnpj) else {
                continue;
            };
            let certidoes_json: Vec<Value> = findings
                .iter()
                .map(|f| {
                    json!({
                        "issuer": f.issuer,
                        "emissor": f.emissor_raw,
                        "tipo": f.tipo,
                        "situacao": f.situacao,
                        "descricao": f.descricao,
                        "dataHoraEmissao": f.data_hora_emissao,
                    })
                })
                .collect();
            let multi_issuer_sanctions: Vec<Value> = consta_list
                .iter()
                .map(|f| {
                    json!({
                        "issuer": f.issuer,
                        "registry": f.tipo,
                        "code": format!("{}-{}", f.issuer, f.tipo),
                        "category": if f.descricao.is_empty() { f.situacao.clone() } else { f.descricao.clone() },
                        "situacao": f.situacao,
                    })
                })
                .collect();

            for cid in cids {
                let base_meta = existing_meta_by_cid
                    .get(cid)
                    .map(String::as_str)
                    .unwrap_or("{}");
                let overlay = json!({
                    "cnpj_root_8": cnpj_root_8(cnpj),
                    "tcu_match_scope": "cnpj_exact",
                    "tcu_consta": !consta_list.is_empty(),
                    "tcu_certidoes": certidoes_json,
                    "multi_issuer_sanctions": multi_issuer_sanctions,
                    "tcu_certidao_url": url,
                    "tcu_certidao_sha256": sha,
                    "tcu_certidao_checked_at": now,
                })
                .to_string();
                let merged = merge_json_objects(base_meta, &overlay);
                existing_meta_by_cid.insert(cid.clone(), merged.clone());
                tx.execute(
                    "UPDATE contractors SET metadata_json = ?1 WHERE id = ?2",
                    &[SqlParam::from(merged), SqlParam::from(cid)],
                )?;
                contractors_updated += 1;

                if let Some(tids) = terrs_by_contractor.get(cid) {
                    for tid in tids {
                        terr_checked
                            .entry(tid.clone())
                            .or_default()
                            .insert(cid.clone());
                        if !consta_list.is_empty() {
                            terr_consta
                                .entry(tid.clone())
                                .or_default()
                                .insert(cid.clone());
                        }
                    }
                }
            }
        }

        for (tid, checked_set) in &terr_checked {
            let checked_cnt = checked_set.len();
            let consta_cnt = terr_consta.get(tid).map_or(0, HashSet::len);
            for (k, v) in [
                ("tcu_certidoes_consultadas_qtd", checked_cnt as f64),
                ("tcu_certidoes_consta_qtd", consta_cnt as f64),
            ] {
                if let Some(scaled) = checked_scale_metric_x10000(v) {
                    tx.execute(
                        INDICATOR_UPSERT_SQL,
                        &[
                            SqlParam::from(tid),
                            SqlParam::from(k),
                            SqlParam::Int(scaled),
                            SqlParam::from("entidades"),
                            SqlParam::Int(ref_year),
                            SqlParam::from(src_name),
                            SqlParam::from(TCU_CERTIDOES_BASE_URL),
                            SqlParam::Int(0),
                            SqlParam::from(&ref_period),
                            SqlParam::from(&now),
                        ],
                    )?;
                    indicators_upserted += 1;
                }
            }
            let meta = ProvenanceMeta {
                source_total_records: Some(checked_cnt as i64),
                is_truncated: false,
                reference_period: Some(&ref_period),
                is_provisional: false,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                tid,
                "A",
                "tcu_certidoes_apf",
                src_name,
                if consta_cnt > 0 { "ingested" } else { "measured_zero" },
                Some(ref_year),
                checked_cnt as i64,
                Some(TCU_CERTIDOES_BASE_URL),
                None,
                &format!(
                    "TCU Certidões Consolidadas: {checked_cnt} contratadas consultadas, {consta_cnt} com apontamento CONSTA (TCU/CNJ/CEIS/CNEP)."
                ),
                &now,
                &meta,
            )?;
        }
        Ok(())
    })?;

    Ok(TcuCertidoesSyncReport {
        status: String::from("ingested"),
        cnpjs_checked: results_by_cnpj.len(),
        cnpjs_with_findings,
        contractors_updated,
        indicators_upserted,
        detail: format!(
            "TCU Certidões: {} CNPJs consultados ({} com CONSTA), {} registros de contratadas atualizados.",
            results_by_cnpj.len(),
            cnpjs_with_findings,
            contractors_updated
        ),
    })
}

// ============================================================================
// 4. TransfereGov Fundo-a-Fundo & TED
// ============================================================================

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
            payload_sha256: None,
            detail: String::from("Falha ao inicializar cliente HTTP TransfereGov."),
        });
    };

    let max_records = limit.filter(|&v| v > 0).unwrap_or(TRANSFEREGOV_PAGE_SIZE * TRANSFEREGOV_MAX_PAGES);
    let mut agg = TransfereGovExtraAgg::default();
    let mut hash_acc = Vec::new();
    let mut any_ok = false;
    let mut truncated = false;

    // 1. Fundo-a-Fundo Programas
    let mut offset = 0_usize;
    while agg.fundoafundo_total < max_records {
        let page_lim = (max_records - agg.fundoafundo_total).min(TRANSFEREGOV_PAGE_SIZE);
        let url = format!("{TRANSFEREGOV_FUNDOAFUNDO_PROGRAMA_URL}?limit={page_lim}&offset={offset}");
        let Ok((st, bytes)) = get_bytes_with_retry(&client, &url, &[], 2).await else {
            break;
        };
        if !(200..300).contains(&st) {
            break;
        }
        let Ok(n) = parse_fundoafundo_programas(&bytes, &mut agg) else {
            break;
        };
        any_ok = true;
        hash_acc.extend_from_slice(&bytes[..bytes.len().min(512)]);
        if n < page_lim {
            break;
        }
        offset += n;
        if offset >= TRANSFEREGOV_PAGE_SIZE * TRANSFEREGOV_MAX_PAGES {
            truncated = true;
            break;
        }
    }

    // 2. TED Programa Beneficiário
    offset = 0;
    while agg.ted_beneficiarios_count < max_records {
        let page_lim = (max_records - agg.ted_beneficiarios_count).min(TRANSFEREGOV_PAGE_SIZE);
        let url = format!("{TRANSFEREGOV_TED_BENEFICIARIO_URL}?limit={page_lim}&offset={offset}");
        let Ok((st, bytes)) = get_bytes_with_retry(&client, &url, &[], 2).await else {
            break;
        };
        if !(200..300).contains(&st) {
            break;
        }
        let Ok(n) = parse_ted_beneficiarios(&bytes, &mut agg) else {
            break;
        };
        any_ok = true;
        hash_acc.extend_from_slice(&bytes[..bytes.len().min(512)]);
        if n < page_lim {
            break;
        }
        offset += n;
        if offset >= TRANSFEREGOV_PAGE_SIZE * TRANSFEREGOV_MAX_PAGES {
            truncated = true;
            break;
        }
    }

    if !any_ok {
        return Ok(TransfereGovExtraSyncReport {
            status: String::from("source_unavailable"),
            fundoafundo_programas_read: 0,
            ted_beneficiarios_read: 0,
            ted_valor_total_brl: 0.0,
            indicators_upserted: 0,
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
                ("transferegov_ted_beneficiarios_qtd", agg.ted_beneficiarios_count as f64, "beneficiarios"),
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
                if total_recs > 0 { "ingested" } else { "measured_zero" },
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
        payload_sha256: Some(payload_sha),
        detail: format!(
            "TransfereGov Fundo-a-Fundo ({} programas) & TED ({} beneficiários, R$ {:.2}) sincronizados.",
            agg.fundoafundo_total, agg.ted_beneficiarios_count, agg.ted_valor_total_brl
        ),
    })
}

// ============================================================================
// Testes Unitários
// ============================================================================

#[cfg(test)]
mod tests {
    use std::io::Write;
    use super::*;

    #[test]
    fn parses_compras_gov_14133_filters_excluded_and_other_ibge() {
        let payload = r#"{
            "resultado": [
                {
                    "numeroControlePNCP": "45857439000173-1-000011/2025",
                    "anoCompraPncp": 2025,
                    "orgaoEntidadeCnpj": "45857439000173",
                    "unidadeOrgaoCodigoIbge": 2611606,
                    "codigoModalidade": 6,
                    "modalidadeNome": "Dispensa",
                    "objetoCompra": "AQUISIÇÃO DE MERENDA ESCOLAR",
                    "valorTotalEstimado": 4583.4,
                    "valorTotalHomologado": 4500.0,
                    "dataPublicacaoPncp": "2025-01-02T08:29:46",
                    "contratacaoExcluida": false
                },
                {
                    "numeroControlePNCP": "99999999000199-1-000001/2025",
                    "anoCompraPncp": 2025,
                    "unidadeOrgaoCodigoIbge": 2611606,
                    "codigoModalidade": 6,
                    "contratacaoExcluida": true
                },
                {
                    "numeroControlePNCP": "11111111000111-1-000002/2025",
                    "anoCompraPncp": 2025,
                    "unidadeOrgaoCodigoIbge": 3550308,
                    "codigoModalidade": 6,
                    "contratacaoExcluida": false
                }
            ],
            "totalRegistros": 3,
            "totalPaginas": 1,
            "paginasRestantes": 0
        }"#
        .as_bytes();

        let parsed = parse_compras_gov_14133_page(payload, Some("2611606"), 2025).expect("parse");
        assert_eq!(parsed.items.len(), 1);
        assert_eq!(parsed.items[0].numero_controle_pncp, "45857439000173-1-000011/2025");
        assert_eq!(parsed.items[0].codigo_modalidade, Some(6));
        assert!((parsed.items[0].valor_homologado_brl - 4500.0).abs() < 0.01);
    }

    #[test]
    fn pgfn_streaming_enforces_pj_only_zero_pii_and_semi_join() {
        let tmp_dir = std::env::temp_dir().join(format!("capiba-pgfn-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).expect("mkdir");
        let zip_path = tmp_dir.join("sida_test.zip");

        let csv_data = "\
CPF_CNPJ;TIPO_PESSOA;TIPO_DEVEDOR;NOME_DEVEDOR;UF_DEVEDOR;MUNICIPIO_DEVEDOR;NUMERO_INSCRICAO;SITUACAO_INSCRICAO;VALOR_CONSOLIDADO\n\
***.123.456-**;Pessoa física;Principal;JOAO PESSOA FISICA;PE;RECIFE;1111;ATIVA;99999.00\n\
12345678901;F;Principal;MARIA CPF;PE;RECIFE;2222;ATIVA;50000.00\n\
12.345.678/0001-99;Pessoa jurídica;Principal;EMPRESA TESTE LTDA;PE;RECIFE;3333;ATIVA EM COBRANCA;15000.50\n\
12.345.678/0001-99;J;Corresponsável;EMPRESA TESTE LTDA;PE;RECIFE;3333;ATIVA EM COBRANCA;15000.50\n\
98.765.432/0001-10;J;Principal;OUTRA EMPRESA SA;PE;RECIFE;4444;PARCELADA;5000.00\n";

        {
            let f = File::create(&zip_path).expect("create zip");
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("sida_pe.csv", opts).expect("start");
            zw.write_all(csv_data.as_bytes()).expect("write");
            zw.finish().expect("finish");
        }

        let known: HashSet<String> = [String::from("12345678000199")].into_iter().collect();
        let stats = stream_pgfn_zip_into_stats(&zip_path, &known).expect("stream");
        assert_eq!(stats.total_rows_scanned, 5);
        assert_eq!(stats.pf_rows_discarded, 2);
        assert_eq!(stats.pj_rows_accepted, 3);
        assert_eq!(stats.pj_total_consolidado_cents, 2_000_050);

        let ctr_hit = stats.by_contractor_cnpj.get("12345678000199").expect("semi-join");
        assert_eq!(ctr_hit.principal_inscricoes_count, 1);
        assert_eq!(ctr_hit.corresponsavel_inscricoes_count, 0);
        assert_eq!(ctr_hit.principal_consolidado_cents, 1_500_050);
        assert_eq!(ctr_hit.effective_consolidado_cents(), 1_500_050);
        assert_eq!(ctr_hit.debt_role(), "principal");
        assert!(!stats.by_contractor_cnpj.contains_key("98765432000110"));

        let mun_agg = stats
            .by_uf_mun
            .get(&(String::from("PE"), String::from("recife")))
            .expect("recife agg");
        assert_eq!(mun_agg.inscricoes_count, 2);
        assert_eq!(mun_agg.total_consolidado_cents, 2_000_050);

        // Valida persistência no SQLite em memória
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
            tx.execute(
                "INSERT INTO contractors (id, cnpj, legal_name, source_name, created_at)
                 VALUES ('ctr-1', '12.345.678/0001-99', 'Empresa Teste LTDA', 'PNCP', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let rep = persist_pgfn_stats_db(&db, &stats, "sha_pgfn", PGFN_SIDA_ZIP_URL, &zip_path)
            .expect("persist");
        assert_eq!(rep.matched_contractors, 1);
        let meta: String = db
            .query_opt("SELECT metadata_json FROM contractors WHERE id = 'ctr-1'", &[])
            .unwrap()
            .unwrap()
            .get_string(0)
            .unwrap();
        assert!(meta.contains("pgfn_divida_ativa"));
        assert!(meta.contains("pgfn_sanctions"));
        assert!(!meta.contains("JOAO PESSOA FISICA"));
        assert!(!meta.contains("12345678901"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn parses_tcu_certidoes_and_transferegov_extra() {
        let tcu_json = r#"{
            "certidoes": [
                {"emissor": "TCU", "tipo": "Inidôneos", "situacao": "CONSTA", "descricao": "Licitantes Inidôneos"},
                {"emissor": "CNJ", "tipo": "CNIA", "situacao": "NADA_CONSTA", "descricao": "Improbidade"},
                {"emissor": "Portal da Transparência", "tipo": "CEIS", "situacao": "SISTEMA_INDISPONIVEL", "descricao": "CEIS"}
            ]
        }"#
        .as_bytes();
        let findings = parse_tcu_certidoes_response(tcu_json).expect("tcu");
        assert_eq!(findings.len(), 3);
        assert!(findings[0].is_consta);
        assert_eq!(findings[0].issuer, "TCU");
        assert!(!findings[1].is_consta);
        assert_eq!(findings[1].issuer, "CNJ");
        assert!(!findings[2].is_consta);
        assert_eq!(findings[2].issuer, "CGU");

        let mut agg = TransfereGovExtraAgg::default();
        parse_fundoafundo_programas(
            br#"[{"id_programa":1,"ano_programa":2024},{"id_programa":2,"ano_programa":2024}]"#,
            &mut agg,
        )
        .expect("faf");
        parse_ted_beneficiarios(
            br#"[{"tx_codigo_siorg":"470","vl_valor_beneficiario":800000},{"tx_codigo_siorg":"429","vl_valor_beneficiario":1200000.5}]"#,
            &mut agg,
        )
        .expect("ted");
        assert_eq!(agg.fundoafundo_total, 2);
        assert_eq!(agg.ted_beneficiarios_count, 2);
        assert!((agg.ted_valor_total_brl - 2_000_000.5).abs() < 0.01);
    }

    #[test]
    fn pgfn_exact_trillion_cents_no_fp64_drift_and_cnpj_root8_match() {
        let cmap = build_pgfn_col_map(
            "CPF_CNPJ;TIPO_PESSOA;TIPO_DEVEDOR;UF_DEVEDOR;MUNICIPIO_DEVEDOR;NUMERO_INSCRICAO;SITUACAO_INSCRICAO;VALOR_CONSOLIDADO",
        )
        .expect("cmap");
        let known_cnpjs: HashSet<String> = [String::from("12345678000199")].into_iter().collect();
        let known_roots: HashSet<String> = known_cnpjs
            .iter()
            .filter_map(|c| cnpj_root_8(c))
            .collect();
        let mut stats = PgfnStreamStats::default();
        // Filial 0002-80 (mesma raiz 12345678) com valor acima de 2^53 / 10_000 (R$ 2,839 trilhões)
        process_pgfn_csv_line_with_roots(
            "12.345.678/0002-80;J;Principal;PE;RECIFE;9988;ATIVA;2839942197752,51",
            cmap,
            &known_cnpjs,
            &known_roots,
            &mut stats,
        );
        assert_eq!(stats.pj_total_consolidado_cents, 283_994_219_775_251);
        assert_eq!(
            checked_cents_to_x10000(stats.pj_total_consolidado_cents),
            Some(28_399_421_977_525_100)
        );
        assert!(!stats.by_contractor_cnpj.contains_key("12345678000199"));
        assert!(stats.by_contractor_root8.contains_key("12345678"));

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
            tx.execute(
                "INSERT INTO contractors (id, cnpj, legal_name, source_name, created_at)
                 VALUES ('ctr-matriz', '12.345.678/0001-99', 'Empresa Matriz LTDA', 'PNCP', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let rep = persist_pgfn_stats_db(
            &db,
            &stats,
            "sha_root8",
            PGFN_SIDA_ZIP_URL,
            Path::new("/tmp/fake.zip"),
        )
        .expect("persist");
        assert_eq!(rep.matched_contractors, 1);

        let val_x10000: i64 = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id = 'br' AND metric_key = 'pgfn_pj_divida_consolidada_total_brl'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(val_x10000, 28_399_421_977_525_100);

        let meta: String = db
            .query_opt(
                "SELECT metadata_json FROM contractors WHERE id = 'ctr-matriz'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_string(0)
            .unwrap();
        assert!(meta.contains("\"cnpj_root_8\":\"12345678\""));
        assert!(meta.contains("\"match_scope\":\"cnpj_root_8\""));
        assert!(meta.contains("\"pgfn_group_root8_exposure\""));
        assert!(!meta.contains("\"pgfn_sanctions\""));
        assert!(!meta.contains("\"pgfn_divida_ativa\""));
    }

    #[test]
    fn pgfn_vintage_parser_and_corresponsavel_only_segregation_work() {
        assert_eq!(
            parse_pgfn_vintage(
                "https://dadosabertos.pgfn.gov.br/2025_trimestre_02/Dados_abertos_Sistema_SIDA.zip",
                Path::new("/tmp/Dados_abertos_Sistema_SIDA.zip")
            ),
            (2025, String::from("2025-Q2"))
        );
        assert_eq!(
            parse_pgfn_vintage(
                "https://dadosabertos.pgfn.gov.br/Dados.zip",
                Path::new("data/raw/pgfn/2026_trimestre_03/Dados_abertos_Sistema_SIDA.zip")
            ),
            (2026, String::from("2026-Q3"))
        );

        let cmap = build_pgfn_col_map(
            "CPF_CNPJ;TIPO_PESSOA;TIPO_DEVEDOR;UF_DEVEDOR;MUNICIPIO_DEVEDOR;NUMERO_INSCRICAO;SITUACAO_INSCRICAO;VALOR_CONSOLIDADO",
        )
        .expect("cmap");
        let known_cnpjs: HashSet<String> = [String::from("55555555000155")].into_iter().collect();
        let known_roots: HashSet<String> = known_cnpjs
            .iter()
            .filter_map(|c| cnpj_root_8(c))
            .collect();
        let mut stats = PgfnStreamStats::default();
        // Linha corresponsável repetida não soma em dobro
        process_pgfn_csv_line_with_roots(
            "55.555.555/0001-55;J;Corresponsável;PE;RECIFE;7777;ATIVA;9000.00",
            cmap,
            &known_cnpjs,
            &known_roots,
            &mut stats,
        );
        process_pgfn_csv_line_with_roots(
            "55.555.555/0001-55;J;Corresponsável;PE;RECIFE;7777;ATIVA;9000.00",
            cmap,
            &known_cnpjs,
            &known_roots,
            &mut stats,
        );
        let hit = stats
            .by_contractor_cnpj
            .get("55555555000155")
            .expect("corresp");
        assert_eq!(hit.principal_inscricoes_count, 0);
        assert_eq!(hit.corresponsavel_inscricoes_count, 1);
        assert_eq!(hit.corresponsavel_consolidado_cents, 900_000);
        assert_eq!(hit.debt_role(), "corresponsavel_only");
    }

    #[test]
    fn pgfn_parses_data_inscricao_iso_and_clears_stale_sanctions_on_root8_only() {
        let cmap = build_pgfn_col_map(
            "CPF_CNPJ;TIPO_PESSOA;TIPO_DEVEDOR;UF_DEVEDOR;MUNICIPIO_DEVEDOR;NUMERO_INSCRICAO;SITUACAO_INSCRICAO;DATA_INSCRICAO;VALOR_CONSOLIDADO",
        )
        .expect("cmap");
        let known_cnpjs: HashSet<String> = [
            String::from("12345678000199"),
            String::from("98765432000110"),
        ]
        .into_iter()
        .collect();
        let known_roots: HashSet<String> = known_cnpjs
            .iter()
            .filter_map(|c| cnpj_root_8(c))
            .collect();
        let mut stats = PgfnStreamStats::default();
        // Match exato com DATA_INSCRICAO BR
        process_pgfn_csv_line_with_roots(
            "12.345.678/0001-99;J;Principal;PE;RECIFE;1001;ATIVA;15/03/2023;1000.00",
            cmap,
            &known_cnpjs,
            &known_roots,
            &mut stats,
        );
        // Match apenas por root8 (filial 0002-00)
        process_pgfn_csv_line_with_roots(
            "98.765.432/0002-00;J;Principal;PE;RECIFE;2002;ATIVA;20/05/2024;2500.00",
            cmap,
            &known_cnpjs,
            &known_roots,
            &mut stats,
        );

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
            tx.execute(
                "INSERT INTO contractors (id, cnpj, legal_name, source_name, metadata_json, created_at)
                 VALUES ('ctr-exact', '12345678000199', 'Exata Ltda', 'PNCP', '{}', '2026-01-01T00:00:00Z'),
                        ('ctr-root8', '98765432000110', 'Matriz Limpa SA', 'PNCP', '{\"pgfn_sanctions\":[{\"code\":\"STALE\"}],\"pgfn_divida_ativa\":{\"inscricoes_count\":1}}', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        persist_pgfn_stats_db(
            &db,
            &stats,
            "sha_dates",
            PGFN_SIDA_ZIP_URL,
            Path::new("/tmp/2026_trimestre_03_sida.zip"),
        )
        .expect("persist");

        let exact_meta: Value = serde_json::from_str(
            &db.query_opt("SELECT metadata_json FROM contractors WHERE id = 'ctr-exact'", &[])
                .unwrap()
                .unwrap()
                .get_string(0)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            exact_meta["pgfn_sanctions"][0]["start_date"].as_str(),
            Some("2023-03-15")
        );
        assert_eq!(
            exact_meta["pgfn_sanctions"][0]["data_inscricao"].as_str(),
            Some("2023-03-15")
        );

        let root8_meta: Value = serde_json::from_str(
            &db.query_opt("SELECT metadata_json FROM contractors WHERE id = 'ctr-root8'", &[])
                .unwrap()
                .unwrap()
                .get_string(0)
                .unwrap(),
        )
        .unwrap();
        assert!(root8_meta.get("pgfn_sanctions").is_none());
        assert!(root8_meta.get("pgfn_divida_ativa").is_none());
        assert_eq!(
            root8_meta["pgfn_group_root8_exposure"]["data_inscricao"].as_str(),
            Some("2024-05-20")
        );
        assert_eq!(
            root8_meta["pgfn_group_root8_exposure"]["match_scope"].as_str(),
            Some("cnpj_root_8")
        );
    }

    #[test]
    fn compras_gov_persists_only_homologated_and_unifies_canonical_pncp_id() {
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
            tx.execute(
                "INSERT INTO policy_domains (code, popular_label, loa_function_code)
                 VALUES ('educacao', 'Educacao', '12') ON CONFLICT DO NOTHING",
                &[],
            )?;
            tx.execute(
                "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, active, created_at)
                 VALUES ('pref-recife', 'Prefeitura', 'executive', 'executive_head', 'municipal', 1, '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO authority_territories (authority_unit_id, territory_id)
                 VALUES ('pref-recife', 'br-pe-recife')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO contractors (id, cnpj, legal_name, source_name, created_at)
                 VALUES ('pncp-forn-12345678000199', '12345678000199', 'Fornecedor A Ltda', 'PNCP (API Oficial)', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            // Contrato já ingerido pelo PNCP com mesmo numero_controle_pncp
            let existing_pncp_id = format!("pncp-ct-{}", slugify("45857439000173-1-000011/2025"));
            tx.execute(
                "INSERT INTO public_contracts (
                    id, contract_number, contractor_id, authority_unit_id, territory_id,
                    policy_domain_code, object_summary, initial_value_cents,
                    amendments_value_cents, paid_value_cents, start_date, status, source_name, metadata_json, updated_at
                 ) VALUES (
                    ?1, 'CT-11/2025', 'pncp-forn-12345678000199',
                    'pref-recife', 'br-pe-recife', 'educacao', 'Merenda', 450000, 50000, 0,
                    '2025-01-05', 'active', 'PNCP — Portal Nacional de Contratações Públicas (Oficial)',
                    '{\"valor_global_cents\":500000}', '2026-01-01T00:00:00Z'
                 )",
                &[SqlParam::from(&existing_pncp_id)],
            )?;
            Ok(())
        })
        .expect("seed");

        let payload = br#"{
            "resultado": [
                {
                    "numeroControlePNCP": "45857439000173-1-000011/2025",
                    "anoCompraPncp": 2025,
                    "orgaoEntidadeCnpj": "45857439000173",
                    "unidadeOrgaoCodigoIbge": 2611606,
                    "codigoModalidade": 6,
                    "modalidadeNome": "Dispensa",
                    "objetoCompra": "AQUISICAO DE MERENDA ESCOLAR",
                    "valorTotalEstimado": 4800.00,
                    "valorTotalHomologado": 4500.00,
                    "dataPublicacaoPncp": "2025-01-02T08:29:46",
                    "niFornecedor": "12345678000199",
                    "nomeRazaoSocialFornecedor": "Fornecedor A Ltda",
                    "contratacaoExcluida": false
                },
                {
                    "numeroControlePNCP": "45857439000173-1-000022/2025",
                    "anoCompraPncp": 2025,
                    "orgaoEntidadeCnpj": "45857439000173",
                    "unidadeOrgaoCodigoIbge": 2611606,
                    "codigoModalidade": 6,
                    "modalidadeNome": "Pregao",
                    "objetoCompra": "EDITAL APENAS ESTIMADO",
                    "valorTotalEstimado": 99000.00,
                    "valorTotalHomologado": 0.0,
                    "dataPublicacaoPncp": "2025-02-01T08:00:00",
                    "niFornecedor": "12345678000199",
                    "nomeRazaoSocialFornecedor": "Fornecedor A Ltda",
                    "contratacaoExcluida": false
                },
                {
                    "numeroControlePNCP": "45857439000173-1-000033/2025",
                    "anoCompraPncp": 2025,
                    "orgaoEntidadeCnpj": "45857439000173",
                    "unidadeOrgaoCodigoIbge": 2611606,
                    "codigoModalidade": 6,
                    "modalidadeNome": "Dispensa",
                    "objetoCompra": "SERVICO HOMOLOGADO NOVO",
                    "valorTotalEstimado": 15000.00,
                    "valorTotalHomologado": 12345.67,
                    "dataPublicacaoPncp": "2025-03-10T10:00:00",
                    "niFornecedor": "12345678000199",
                    "nomeRazaoSocialFornecedor": "Fornecedor A Ltda",
                    "contratacaoExcluida": false
                }
            ]
        }"#;
        let parsed = parse_compras_gov_14133_page(payload, Some("2611606"), 2025).expect("parse");
        assert_eq!(parsed.items.len(), 3);

        let upserted = db
            .in_transaction(|tx| {
                persist_compras_gov_contracts_db(
                    tx,
                    "br-pe-recife",
                    &parsed.items,
                    "Compras.gov.br — Dados Abertos PNCP Lei 14.133/2021",
                    COMPRAS_GOV_PNCP_14133_URL,
                    "2026-12-06T00:00:00Z",
                )
            })
            .expect("persist");
        // Apenas 2 itens têm valor_homologado > 0; o edital apenas estimado é ignorado em public_contracts.
        assert_eq!(upserted, 2);

        let total_rows: i64 = db
            .query_opt("SELECT COUNT(*) FROM public_contracts", &[])
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(total_rows, 2, "must not duplicate existing pncp-ct-* or persist estimate-only");

        let new_ct_id = format!("pncp-ct-{}", slugify("45857439000173-1-000033/2025"));
        let new_row = db
            .query_opt(
                "SELECT id, initial_value_cents, status, metadata_json
                 FROM public_contracts
                 WHERE id = ?1",
                &[SqlParam::from(&new_ct_id)],
            )
            .unwrap()
            .expect("new canonical contract");
        assert_eq!(new_row.get_i64(1).unwrap(), 1_234_567);
        assert_eq!(new_row.get_string(2).unwrap(), "active");
        let meta: Value = serde_json::from_str(&new_row.get_string(3).unwrap()).unwrap();
        assert_eq!(meta["contract_stage"].as_str(), Some("signed_contract"));
        assert!((meta["valor_estimado_brl"].as_f64().unwrap() - 15000.0).abs() < 0.01);

        let existing_pncp_id = format!("pncp-ct-{}", slugify("45857439000173-1-000011/2025"));
        let pncp_row_meta: Value = serde_json::from_str(
            &db.query_opt(
                "SELECT metadata_json FROM public_contracts WHERE id = ?1",
                &[SqlParam::from(&existing_pncp_id)],
            )
            .unwrap()
            .unwrap()
            .get_string(0)
            .unwrap(),
        )
        .unwrap();
        assert_eq!(pncp_row_meta["valor_global_cents"].as_i64(), Some(500_000));
        assert_eq!(pncp_row_meta["contract_stage"].as_str(), Some("signed_contract"));
    }

    #[test]
    fn pncp_14133_dispensa_classifier_rejects_pregao_6_and_uses_pncp_8_fallback() {
        let mk = |codigo: Option<i64>, nome: &str| ComprasGovItem {
            numero_controle_pncp: String::from("1-1-1/2025"),
            unidade_ibge: Some(String::from("2611606")),
            codigo_modalidade: codigo,
            modalidade_nome: String::from(nome),
            objeto_compra: String::from("Objeto"),
            valor_estimado_brl: 100.0,
            valor_estimado_cents: Some(10_000),
            valor_homologado_brl: 100.0,
            valor_homologado_cents: None,
            valor_homologado_cents_i128: None,
            data_publicacao: String::from("2025-01-10"),
            year: 2025,
            orgao_cnpj: String::from("10565000000192"),
            supplier_cnpj: None,
            supplier_name: None,
        };
        assert!(!is_compras_gov_dispensa(&mk(Some(6), "Pregão - Eletrônico")));
        assert!(!is_compras_gov_dispensa(&mk(Some(6), "")));
        assert!(is_compras_gov_dispensa(&mk(Some(8), "")));
        assert!(is_compras_gov_dispensa(&mk(Some(8), "Dispensa de Licitação")));
        assert!(is_compras_gov_dispensa(&mk(None, "Dispensa")));
        assert!(!is_compras_gov_dispensa(&mk(Some(9), "Inexigibilidade")));
    }

    #[test]
    fn compras_gov_handles_i64_overflow_and_word_boundary_domains() {
        let huge_payload = br#"{
            "resultado": [{
                "numeroControlePNCP": "12345678000199-1-000001/2025",
                "anoCompraPncp": 2025,
                "orgaoEntidadeCnpj": "12345678000199",
                "unidadeOrgaoCodigoIbge": 2611606,
                "codigoModalidade": 8,
                "modalidadeNome": "Dispensa",
                "objetoCompra": "Terceirizacao de mao de obra administrativa",
                "valorTotalEstimado": 1000.00,
                "valorTotalHomologado": "99999999999999999999.00",
                "dataPublicacaoPncp": "2025-01-10T08:00:00",
                "contratacaoExcluida": false
            }]
        }"#;
        let parsed = parse_compras_gov_14133_page(huge_payload, Some("2611606"), 2025).expect("parse");
        assert_eq!(parsed.items.len(), 1);
        assert_eq!(parsed.items[0].valor_homologado_cents, None);
        assert_eq!(infer_domain_brief(&parsed.items[0].objeto_compra), "orcamento_integridade_administracao");
        assert_eq!(infer_domain_brief("Atendimento as suas necessidades administrativas"), "orcamento_integridade_administracao");
        assert_eq!(infer_domain_brief("Manobra operacional de transporte coletivo"), "mobilidade_transporte");
    }

    #[test]
    fn compras_gov_fallback_dedup_key_and_inexigibilidade_values_in_i128() {
        let payload = br#"{
            "resultado": [
                {
                    "numeroControlePNCP": "",
                    "anoCompraPncp": 2025,
                    "sequencialCompraPncp": 42,
                    "orgaoEntidadeCnpj": "10565000000192",
                    "unidadeOrgaoCodigoIbge": 2611606,
                    "codigoModalidade": 9,
                    "modalidadeNome": "Inexigibilidade",
                    "objetoCompra": "Contratacao artistica",
                    "valorTotalEstimado": 250000.50,
                    "valorTotalHomologado": 240000.25,
                    "contratacaoExcluida": false
                },
                {
                    "numeroControlePNCP": "10565000000192-1-000043/2025",
                    "anoCompraPncp": 2025,
                    "orgaoEntidadeCnpj": "10565000000192",
                    "unidadeOrgaoCodigoIbge": 2611606,
                    "codigoModalidade": 8,
                    "modalidadeNome": "Dispensa",
                    "objetoCompra": "Aquisicao emergencial",
                    "valorTotalEstimado": 100000.00,
                    "valorTotalHomologado": 0.0,
                    "contratacaoExcluida": false
                }
            ]
        }"#;
        let parsed = parse_compras_gov_14133_page(payload, Some("2611606"), 2025).expect("parse");
        assert_eq!(parsed.items.len(), 2);
        assert_eq!(parsed.items[0].numero_controle_pncp, "fallback:10565000000192/2025/42");
        assert!(is_compras_gov_inexigibilidade(&parsed.items[0]));
        assert_eq!(compras_gov_effective_value_cents(&parsed.items[0]), 24_000_025);
        assert!(is_compras_gov_dispensa(&parsed.items[1]));
        assert_eq!(compras_gov_effective_value_cents(&parsed.items[1]), 10_000_000);
    }
}
