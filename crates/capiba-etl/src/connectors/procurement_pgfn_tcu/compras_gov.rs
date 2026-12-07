//! Compras.gov.br (Law 14.133/2021 PNCP) procurement connector.

use std::collections::HashSet;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use chrono::{Datelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::csv::digits_only;
use crate::common::hash::sha256_hex;
use crate::common::http::{build_http_client, get_bytes_with_retry};
use crate::common::neighborhood_match::slugify;
use crate::common::{
    checked_scale_metric_x10000, merge_json_objects, normalize_iso_date, parse_decimal_to_cents,
};

use super::{INDICATOR_UPSERT_SQL, json_brl_to_cents, parse_json_f64};

pub const COMPRAS_GOV_PNCP_14133_URL: &str =
    "https://dadosabertos.compras.gov.br/modulo-contratacoes/1_consultarContratacoes_PNCP_14133";

const COMPRAS_GOV_MODALIDADES: &[u32] = &[6, 8, 9, 4];
const COMPRAS_GOV_PAGE_SIZE: usize = 50;
const COMPRAS_GOV_MAX_PAGES: usize = 20;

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

/// Classifies waiver of bidding (`dispensa`) in PNCP Law 14.133:
/// prioritizes normalized `modalidade_nome` when non-empty; falls back to PNCP code `8` (Dispensa),
/// never `6` (Electronic Auction).
pub(crate) fn is_compras_gov_dispensa(item: &ComprasGovItem) -> bool {
    let nome_norm = normalize_pt_ascii(&item.modalidade_nome);
    if !nome_norm.is_empty() {
        return nome_norm.contains("dispensa");
    }
    item.codigo_modalidade == Some(8)
}

/// Classifies non-competition (`inexigibilidade`) in PNCP Law 14.133:
/// prioritizes normalized `modalidade_nome` when non-empty; falls back to PNCP code `9`.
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
                .then(|| parse_decimal_to_cents(&format!("{:.2}", item.valor_homologado_brl)))
                .flatten()
        })
        .or(item.valor_estimado_cents)
        .or_else(|| {
            (item.valor_estimado_brl.is_finite() && item.valor_estimado_brl > 0.0)
                .then(|| parse_decimal_to_cents(&format!("{:.2}", item.valor_estimado_brl)))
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
        let valor_estimado_cents =
            json_brl_to_cents(it.get("valorTotalEstimado")).filter(|&c| c > 0);
        let valor_estimado_brl = parse_json_f64(it.get("valorTotalEstimado"))
            .unwrap_or(0.0)
            .max(0.0);
        let valor_homologado_cents_i128 =
            json_brl_to_cents(it.get("valorTotalHomologado")).filter(|&c| c > 0);
        let valor_homologado_brl = parse_json_f64(it.get("valorTotalHomologado"))
            .unwrap_or(0.0)
            .max(0.0);
        let valor_homologado_cents =
            valor_homologado_cents_i128.and_then(|c| i64::try_from(c).ok());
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
        // Zero-PII: retain supplier only when an explicit 14-digit CNPJ is present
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

pub(super) fn infer_domain_brief(obj: &str) -> &'static str {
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
                i.valor_estimado_cents
                    .or_else(|| parse_decimal_to_cents(&format!("{:.2}", i.valor_estimado_brl)))
            })
            .fold(0_i128, i128::saturating_add);
        let sum_hom_cents: i128 = mun_items
            .iter()
            .filter_map(|i| {
                i.valor_homologado_cents_i128
                    .or_else(|| i.valor_homologado_cents.map(i128::from))
                    .or_else(|| parse_decimal_to_cents(&format!("{:.2}", i.valor_homologado_brl)))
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

            // Persist into `public_contracts` only when a real 14-digit `supplier_cnpj`,
            // existing `authority_unit_id`, and `valor_homologado_brl > 0.0` are present
            // (Zero Synthetic Data; estimate-only notices stay in aggregate `compras_gov_*` indicators).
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
