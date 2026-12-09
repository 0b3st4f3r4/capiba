//! Database persistence and batch orchestration for PNCP contracts and Receita Federal QSA enrichment.

use std::collections::{HashMap, HashSet};
#[cfg(feature = "sqlite")]
use std::path::Path;
use std::time::Duration;

#[cfg(feature = "sqlite")]
use capiba_store::db::Connection;
use capiba_core::civic_stoch::{
    CaptureRecaptureEstimator, SafeCaptureRecaptureOut, safe_two_list_capture_recapture,
};
use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam};
#[cfg(feature = "sqlite")]
use capiba_store::sql_db::SqliteConnRef;
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_db};
use chrono::{Datelike, Utc};
use serde::{Deserialize, Serialize};

use crate::common::csv::digits_only;
use crate::common::hash::sha256_hex;
use crate::common::neighborhood_match::slugify;
use crate::common::provenance::{OfficialFetchOutcome, record_outcome_provenance_with_meta_db};
use crate::connectors::qsa::{
    QsaCompanyResult, fetch_rfb_qsa_for_cnpj, is_qsa_structurally_inapplicable,
    persist_qsa_company_result_db,
};
use crate::connectors::siconfi::get_siconfi_municipal_cnpj;

use super::parse::RealPncpContract;
use super::transport::fetch_city_pncp_contracts_with_pop;
use super::{PNCP_CONTRACTS_BASE, QSA_POLITE_DELAY_MS};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PncpQsaSyncReport {
    pub municipalities_checked: usize,
    pub municipalities_ingested: usize,
    pub municipalities_measured_zero: usize,
    pub municipalities_inapplicable: usize,
    pub municipalities_omission_verified: usize,
    pub municipalities_unavailable: usize,
    pub contractors_upserted: usize,
    pub contracts_upserted: usize,
    pub qsa_contractors_checked: usize,
    pub qsa_contractors_enriched: usize,
    pub qsa_partners_inserted: usize,
    pub qsa_municipalities_enriched: usize,
}

/// Resolves an existing `authority_unit_id` in the database for the municipality and LOA policy
/// domain, compatible with both standardized municipalities (`prefeitura-{uf}-{slug}`,
/// `sec-*-{uf}-{slug}`) and the Recife pilot (`prefeitura-recife`, `sec-educ-recife`, etc.).
fn resolve_contract_authority_unit_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    policy_domain_code: &str,
) -> StoreResult<Option<String>> {
    // 1. Look for a municipal unit linked to the territory whose `policy_domain_code` matches.
    let rows = tx.query_rows(
        "SELECT u.id, u.policy_domain_code, u.unit_kind
         FROM authority_units u
         JOIN authority_territories at ON at.authority_unit_id = u.id
         WHERE at.territory_id = ?1
           AND u.active = 1
           AND u.scope_level = 'municipal'
           AND u.branch = 'executive'
         ORDER BY CASE u.unit_kind
             WHEN 'secretariat_or_ministry' THEN 1
             WHEN 'autarchy_or_agency' THEN 2
             WHEN 'executive_head' THEN 3
             ELSE 4
         END, u.id ASC",
        &[SqlParam::from(mun_tid)],
    )?;
    let units: Vec<(String, Option<String>, String)> = rows
        .into_iter()
        .map(|r| Ok((r.get_string(0)?, r.get_opt_string(1)?, r.get_string(2)?)))
        .collect::<StoreResult<Vec<_>>>()?;

    for (uid, dom_opt, _) in &units {
        if let Some(dom) = dom_opt
            && dom.split(',').any(|part| part.trim() == policy_domain_code)
        {
            return Ok(Some(uid.clone()));
        }
    }

    // 2. Compatibility with historical Recife pilot IDs (where `policy_domain_code` may be NULL).
    if mun_tid == "br-pe-recife" {
        let recife_target = match policy_domain_code {
            "educacao" => "sec-educ-recife",
            "saude" => "sesau-recife",
            "assistencia_social" | "infancia_juventude" => "sdsdh-recife",
            "cultura_esporte_lazer" => "secult-recife",
            "infraestrutura_saneamento_habitacao" => "emlurb-recife",
            "mobilidade_transporte" => "cttu-recife",
            "seguranca_ordem_publica" => "segov-guarda-recife",
            "meio_ambiente_defesa_civil" => "defesa-civil-recife",
            "orcamento_integridade_administracao" => "seplag-recife",
            _ => "prefeitura-recife",
        };
        if units.iter().any(|(uid, _, _)| uid == recife_target) {
            return Ok(Some(String::from(recife_target)));
        }
    }

    // 3. Safe fallback: municipal executive head, or first executive unit.
    if let Some((uid, _, _)) = units.iter().find(|(_, _, kind)| kind == "executive_head") {
        return Ok(Some(uid.clone()));
    }
    if let Some((uid, _, _)) = units.first() {
        return Ok(Some(uid.clone()));
    }

    // 4. Last fallback: any active unit directly linked to the municipality.
    let any_unit = tx
        .query_opt(
            "SELECT u.id
             FROM authority_units u
             JOIN authority_territories at ON at.authority_unit_id = u.id
             WHERE at.territory_id = ?1 AND u.active = 1
             LIMIT 1",
            &[SqlParam::from(mun_tid)],
        )?
        .and_then(|r| r.get_string(0).ok());
    Ok(any_unit)
}

/// Persists real PNCP suppliers and contracts into `contractors` and `public_contracts`
/// (integer cents `i64`, `ON CONFLICT(id) DO UPDATE` preserving all FKs).
///
/// Returns `(contractors_upserted, contracts_upserted)`.
#[cfg(feature = "sqlite")]
pub fn persist_city_pncp_contracts(
    tx: &Connection,
    mun_tid: &str,
    items: &[RealPncpContract],
    fallback_source_url: &str,
    now: &str,
) -> StoreResult<(usize, usize)> {
    persist_city_pncp_contracts_db(&SqliteConnRef(tx), mun_tid, items, fallback_source_url, now)
}

/// Dual-SQL version of [`persist_city_pncp_contracts`] operating over [`SqlExec`].
pub fn persist_city_pncp_contracts_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    items: &[RealPncpContract],
    fallback_source_url: &str,
    now: &str,
) -> StoreResult<(usize, usize)> {
    if items.is_empty() {
        return Ok((0, 0));
    }

    let mut auth_cache: HashMap<String, Option<String>> = HashMap::new();
    let mut seen_contractors: HashSet<String> = HashSet::new();
    let mut contracts_upserted = 0_usize;

    for c in items {
        let auth_id = if let Some(cached) = auth_cache.get(&c.policy_domain_code) {
            cached.clone()
        } else {
            let resolved = resolve_contract_authority_unit_db(tx, mun_tid, &c.policy_domain_code)?;
            auth_cache.insert(c.policy_domain_code.clone(), resolved.clone());
            resolved
        };
        let Some(authority_unit_id) = auth_id else {
            continue;
        };

        // Reuse existing contractor by CNPJ (masked or unmasked) to respect UNIQUE(cnpj) and FKs.
        let existing_cid = tx
            .query_opt(
                "SELECT id FROM contractors
                 WHERE replace(replace(replace(cnpj, '.', ''), '/', ''), '-', '') = ?1
                 LIMIT 1",
                &[SqlParam::from(&c.supplier_cnpj)],
            )?
            .and_then(|r| r.get_string(0).ok());

        let final_cid = if let Some(eid) = existing_cid {
            if let Some(root8) = crate::common::cnpj_root_8(&c.supplier_cnpj) {
                tx.execute(
                    "UPDATE contractors SET cnpj_root_8 = ?1 WHERE id = ?2 AND COALESCE(cnpj_root_8, '') != ?1",
                    &[SqlParam::from(root8.as_str()), SqlParam::from(eid.as_str())],
                )?;
            }
            eid
        } else {
            let cid = format!("pncp-forn-{}", slugify(&c.supplier_cnpj));
            let root8_opt = crate::common::cnpj_root_8(&c.supplier_cnpj);
            tx.execute(
                "INSERT INTO contractors (
                    id, cnpj, cnpj_root_8, legal_name, trade_name, entity_kind, source_name, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?4, ?5, 'PNCP (API Oficial)', ?6)
                 ON CONFLICT(id) DO UPDATE SET
                    cnpj_root_8 = COALESCE(excluded.cnpj_root_8, contractors.cnpj_root_8),
                    legal_name = excluded.legal_name,
                    entity_kind = excluded.entity_kind",
                &[
                    SqlParam::from(&cid),
                    SqlParam::from(&c.supplier_cnpj),
                    SqlParam::from(root8_opt.as_deref()),
                    SqlParam::from(&c.supplier_name),
                    SqlParam::from(&c.supplier_kind),
                    SqlParam::from(now),
                ],
            )?;
            cid
        };
        seen_contractors.insert(final_cid.clone());

        let ct_id = format!("pncp-ct-{}", slugify(&c.pncp_id));
        let contract_url = if c.source_url.trim().is_empty() {
            fallback_source_url
        } else {
            c.source_url.as_str()
        };
        let net_amendments_cents = c.global_value_cents - c.initial_value_cents;
        let suppression_cents = (c.initial_value_cents - c.global_value_cents).max(0);
        let meta_json = serde_json::json!({
            "modalidade": c.modalidade,
            "amparo_legal_codigo": c.amparo_legal_codigo,
            "amparo_legal_nome": c.amparo_legal_nome,
            "art_75_viii_emergencial": c.art_75_viii_emergencial,
            "valor_estimado_cents": c.valor_estimado_cents,
            "valor_homologado_cents": c.valor_homologado_cents,
            "valor_global_cents": c.global_value_cents,
            "net_amendments_cents": net_amendments_cents,
            "suppression_cents": suppression_cents,
            "paid_value_cents": serde_json::Value::Null,
            "paid_value_codd_tag": "applicable_unknown",
            "paid_value_disbursement_state": "unknown_source_omitted",
            "orgao_cnpj": c.orgao_cnpj,
            "orgao_name": c.orgao_name,
            "unidade_name": c.unidade_name,
        })
        .to_string();

        tx.execute(
            "INSERT INTO public_contracts (
                id, contract_number, contractor_id, authority_unit_id, territory_id,
                policy_domain_code, object_summary, initial_value_cents,
                amendments_value_cents, start_date, end_date,
                status, source_name, source_url, metadata_json, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'active',
                       'PNCP — Portal Nacional de Contratações Públicas (Oficial)', ?12, ?13, ?14)
             ON CONFLICT(id) DO UPDATE SET
                contract_number = excluded.contract_number,
                contractor_id = excluded.contractor_id,
                authority_unit_id = excluded.authority_unit_id,
                policy_domain_code = excluded.policy_domain_code,
                object_summary = excluded.object_summary,
                initial_value_cents = excluded.initial_value_cents,
                amendments_value_cents = excluded.amendments_value_cents,
                start_date = excluded.start_date,
                end_date = excluded.end_date,
                source_url = excluded.source_url,
                metadata_json = excluded.metadata_json,
                updated_at = excluded.updated_at",
            &[
                SqlParam::from(&ct_id),
                SqlParam::from(&c.contract_number),
                SqlParam::from(&final_cid),
                SqlParam::from(&authority_unit_id),
                SqlParam::from(mun_tid),
                SqlParam::from(&c.policy_domain_code),
                SqlParam::from(&c.object_summary),
                SqlParam::from(c.initial_value_cents.max(0)),
                SqlParam::from(c.amendments_value_cents.max(0)),
                SqlParam::from(&c.start_date),
                SqlParam::from(c.end_date.as_deref()),
                SqlParam::from(contract_url),
                SqlParam::from(&meta_json),
                SqlParam::from(now),
            ],
        )?;
        contracts_upserted += 1;
    }

    Ok((seen_contractors.len(), contracts_upserted))
}

fn extract_pncp_source_total(detail: &str, persisted_count: usize) -> Option<i64> {
    if let Some(prefix) = detail.split(" registros totais").next()
        && let Some(num_str) = prefix.rsplit("; ").next()
        && let Ok(n) = num_str.trim().parse::<i64>()
    {
        return Some(n.max(persisted_count as i64));
    }
    Some(persisted_count as i64)
}

fn record_pncp_provenance_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    outcome: &OfficialFetchOutcome<Vec<RealPncpContract>>,
    persisted_count: usize,
    checked_at: &str,
) -> StoreResult<()> {
    let meta = match outcome {
        OfficialFetchOutcome::Ingested { detail, .. } => {
            let src_tot = extract_pncp_source_total(detail, persisted_count);
            let truncated = src_tot.is_some_and(|t| t > persisted_count as i64);
            ProvenanceMeta {
                source_total_records: src_tot,
                is_truncated: truncated,
                reference_period: None,
                is_provisional: false,
                budget_basis: None,
            }
        }
        OfficialFetchOutcome::EntityOmissionVerified { .. }
        | OfficialFetchOutcome::Inapplicable { .. }
        | OfficialFetchOutcome::MeasuredZero { .. } => ProvenanceMeta {
            source_total_records: Some(0),
            is_truncated: false,
            reference_period: None,
            is_provisional: false,
            budget_basis: None,
        },
        OfficialFetchOutcome::SourceUnavailable { .. } => ProvenanceMeta::default(),
    };
    record_outcome_provenance_with_meta_db(
        tx,
        mun_tid,
        "A",
        "pncp_contracts",
        "PNCP — Contratos Públicos Oficiais (Lei 14.133/2021)",
        outcome,
        |_| persisted_count as i64,
        checked_at,
        &meta,
    )
}

const CAPTURE_RECAPTURE_SOURCE_NAME: &str = "Capiba — Captura-Recaptura (TCE × PNCP)";

fn normalize_contract_match_key(contract_number: &str, contractor_cnpj: &str) -> String {
    let num = normalize_pt_ascii(contract_number)
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>();
    let doc = digits_only(contractor_cnpj);
    format!("{doc}:{num}")
}

/// Evaluates `TCE × PNCP` two-list capture-recapture for `mun_tid` via
/// [`safe_two_list_capture_recapture`], persisting the lower-bound / Chapman estimates
/// only when overlap and list-independence guards pass (and refusing when `n11 == 0`
/// or either list is truncated/dependent).
pub fn reconcile_tce_pncp_capture_recapture_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    now: &str,
) -> StoreResult<Option<SafeCaptureRecaptureOut>> {
    let rows = tx.query_rows(
        "SELECT pc.contract_number,
                COALESCE(c.cnpj, pc.contractor_id),
                pc.source_name
         FROM public_contracts pc
         LEFT JOIN contractors c ON c.id = pc.contractor_id
         WHERE pc.territory_id = ?1",
        &[SqlParam::from(mun_tid)],
    )?;

    let mut pncp_keys: HashSet<String> = HashSet::new();
    let mut tce_keys: HashSet<String> = HashSet::new();
    for r in rows {
        let num = r.get_string(0)?;
        let doc = r.get_string(1)?;
        let src = r.get_string(2)?.to_ascii_lowercase();
        let key = normalize_contract_match_key(&num, &doc);
        if src.contains("pncp") {
            pncp_keys.insert(key);
        } else if src.contains("tce") || src.contains("tcm") {
            tce_keys.insert(key);
        }
    }

    let both = pncp_keys.intersection(&tce_keys).count() as u64;
    let pncp_only = (pncp_keys.len() as u64).saturating_sub(both);
    let tce_row_only = (tce_keys.len() as u64).saturating_sub(both);

    let tce_agg_count: u64 = if tce_keys.is_empty() {
        tx.query_opt(
            "SELECT COALESCE(SUM(metric_value_x10000), 0)
             FROM territory_indicators
             WHERE territory_id = ?1
               AND (metric_key LIKE 'tce_%_contratos_qtd'
                    OR metric_key LIKE 'tce_%_licitacoes_qtd'
                    OR metric_key LIKE 'tcm_%_licitacoes_qtd')",
            &[SqlParam::from(mun_tid)],
        )?
        .and_then(|r| r.get_i64(0).ok())
        .map(|x| (x.max(0) / 10_000) as u64)
        .unwrap_or(0)
    } else {
        0
    };
    let tce_only = if !tce_keys.is_empty() {
        tce_row_only
    } else {
        tce_agg_count
    };

    if pncp_keys.is_empty() && tce_only == 0 && both == 0 {
        return Ok(None);
    }

    let any_truncated = tx
        .query_opt(
            "SELECT EXISTS(
                SELECT 1 FROM territory_data_provenance
                WHERE territory_id = ?1
                  AND (source_code = 'pncp_contracts' OR source_code LIKE 'tce_%' OR source_code LIKE 'tcm_%')
                  AND is_truncated = 1
            )",
            &[SqlParam::from(mun_tid)],
        )?
        .and_then(|r| r.get_bool(0).ok())
        .unwrap_or(false);
    let lists_independent = !any_truncated;

    let Ok(out) = safe_two_list_capture_recapture(pncp_only, tce_only, both, lists_independent)
    else {
        return Ok(None);
    };

    let ref_year = i64::from(Utc::now().year());
    if out.estimator != CaptureRecaptureEstimator::RefusedDependentOrZeroOverlap
        && let (Some(total_est), Some(unseen_est)) = (out.total_estimate, out.unseen_estimate)
    {
        for (metric_key, val) in [
            ("tce_pncp_capture_recapture_total", total_est),
            ("tce_pncp_capture_recapture_unseen", unseen_est),
        ] {
            if let Some(scaled) = crate::common::checked_scale_metric_x10000(val as f64) {
                tx.execute(
                    "INSERT INTO territory_indicators (
                        territory_id, metric_key, metric_value_x10000, unit, reference_year,
                        source_name, source_url, is_provisional, reference_period, updated_at
                     ) VALUES (?1, ?2, ?3, 'contratos', ?4, ?5, ?6, 0, ?7, ?8)
                     ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
                        metric_value_x10000 = excluded.metric_value_x10000,
                        updated_at = excluded.updated_at",
                    &[
                        SqlParam::from(mun_tid),
                        SqlParam::from(metric_key),
                        SqlParam::Int(scaled),
                        SqlParam::Int(ref_year),
                        SqlParam::from(CAPTURE_RECAPTURE_SOURCE_NAME),
                        SqlParam::from(super::PNCP_CONTRACTS_BASE),
                        SqlParam::from(ref_year.to_string()),
                        SqlParam::from(now),
                    ],
                )?;
            }
        }
    } else {
        tx.execute(
            "DELETE FROM territory_indicators
             WHERE territory_id = ?1 AND source_name = ?2",
            &[
                SqlParam::from(mun_tid),
                SqlParam::from(CAPTURE_RECAPTURE_SOURCE_NAME),
            ],
        )?;
    }

    Ok(Some(out))
}

#[derive(Debug, Clone)]
struct ActiveCityTarget {
    territory_id: String,
    name: String,
    ibge_code: String,
    uf: String,
    population: Option<f64>,
}

fn load_active_municipalities_db(
    db: &impl SqlExec,
    uf_filter: Option<&str>,
) -> StoreResult<Vec<ActiveCityTarget>> {
    let uf_parent = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| format!("br-{}", u.to_lowercase()));

    let q_rows = if let Some(ref parent_id) = uf_parent {
        db.query_rows(
            "SELECT m.id, m.name, m.ibge_code, m.parent_id, MAX(ti.metric_value_x10000) AS pop
             FROM authority_territories at
             JOIN territories m ON m.id = at.territory_id
             LEFT JOIN territory_indicators ti
               ON ti.territory_id = m.id AND ti.metric_key = 'populacao_total'
             WHERE m.level = 'municipality'
               AND m.ibge_code IS NOT NULL
               AND length(m.ibge_code) = 7
               AND m.parent_id = ?1
             GROUP BY m.id, m.name, m.ibge_code, m.parent_id
             ORDER BY m.id ASC",
            &[SqlParam::from(parent_id)],
        )?
    } else {
        db.query_rows(
            "SELECT m.id, m.name, m.ibge_code, m.parent_id, MAX(ti.metric_value_x10000) AS pop
             FROM authority_territories at
             JOIN territories m ON m.id = at.territory_id
             LEFT JOIN territory_indicators ti
               ON ti.territory_id = m.id AND ti.metric_key = 'populacao_total'
             WHERE m.level = 'municipality'
               AND m.ibge_code IS NOT NULL
               AND length(m.ibge_code) = 7
             GROUP BY m.id, m.name, m.ibge_code, m.parent_id
             ORDER BY m.id ASC",
            &[],
        )?
    };

    let mut rows = Vec::with_capacity(q_rows.len());
    for r in q_rows {
        let pid = r.get_string(3)?;
        let uf = pid
            .strip_prefix("br-")
            .unwrap_or("BR")
            .to_uppercase();
        let pop_x10000 = r.get_opt_i64(4)?;
        rows.push(ActiveCityTarget {
            territory_id: r.get_string(0)?,
            name: r.get_string(1)?,
            ibge_code: r.get_string(2)?,
            uf,
            population: pop_x10000.map(crate::common::unscale_metric_x10000),
        });
    }
    Ok(rows)
}

async fn sync_pncp_contracts_stage_db(
    db: &CivicSqlDb,
    targets: &[ActiveCityTarget],
    online: bool,
    report: &mut PncpQsaSyncReport,
) -> StoreResult<()> {
    // Stage 1: PNCP ingestion in small concurrent pairs (avoids overloading Serpro/PNCP).
    let mut consecutive_unavailable = 0_usize;
    let mut circuit_tripped = false;
    for (pair_idx, pair) in targets.chunks(2).enumerate() {
        if online && pair_idx > 0 && !circuit_tripped {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let outcomes: Vec<(&ActiveCityTarget, OfficialFetchOutcome<Vec<RealPncpContract>>)> =
            if circuit_tripped {
                pair.iter()
                    .map(|c| {
                        (
                            c,
                            OfficialFetchOutcome::SourceUnavailable {
                                source_url: format!(
                                    "{PNCP_CONTRACTS_BASE}?codigoMunicipioIbge={}",
                                    c.ibge_code
                                ),
                                detail: String::from(
                                    "Circuit breaker PNCP acionado após 5 indisponibilidades consecutivas da API Serpro/PNCP.",
                                ),
                            },
                        )
                    })
                    .collect()
            } else if pair.len() == 2 {
                let (o0, o1) = tokio::join!(
                    fetch_city_pncp_contracts_with_pop(
                        &pair[0].ibge_code,
                        &pair[0].name,
                        &pair[0].uf,
                        pair[0].population,
                        online
                    ),
                    fetch_city_pncp_contracts_with_pop(
                        &pair[1].ibge_code,
                        &pair[1].name,
                        &pair[1].uf,
                        pair[1].population,
                        online
                    ),
                );
                vec![(&pair[0], o0), (&pair[1], o1)]
            } else {
                let o0 = fetch_city_pncp_contracts_with_pop(
                    &pair[0].ibge_code,
                    &pair[0].name,
                    &pair[0].uf,
                    pair[0].population,
                    online,
                )
                .await;
                vec![(&pair[0], o0)]
            };

        let now = utc_now_iso();
        db.in_transaction(|tx| {
            for (city, outcome) in &outcomes {
                report.municipalities_checked += 1;
                let mut persisted_contracts = 0_usize;
                match outcome {
                    OfficialFetchOutcome::Ingested {
                        items, source_url, ..
                    } => {
                        consecutive_unavailable = 0;
                        let (c_up, ct_up) = persist_city_pncp_contracts_db(
                            tx,
                            &city.territory_id,
                            items,
                            source_url,
                            &now,
                        )?;
                        persisted_contracts = ct_up;
                        report.contractors_upserted += c_up;
                        report.contracts_upserted += ct_up;
                        report.municipalities_ingested += 1;
                    }
                    OfficialFetchOutcome::MeasuredZero { .. } => {
                        consecutive_unavailable = 0;
                        report.municipalities_measured_zero += 1;
                    }
                    OfficialFetchOutcome::Inapplicable { .. } => {
                        consecutive_unavailable = 0;
                        report.municipalities_inapplicable += 1;
                    }
                    OfficialFetchOutcome::EntityOmissionVerified { .. } => {
                        consecutive_unavailable = 0;
                        report.municipalities_omission_verified += 1;
                    }
                    OfficialFetchOutcome::SourceUnavailable { .. } => {
                        if online && !circuit_tripped {
                            consecutive_unavailable += 1;
                            if consecutive_unavailable >= 5 {
                                circuit_tripped = true;
                            }
                        }
                        report.municipalities_unavailable += 1;
                    }
                }
                record_pncp_provenance_db(
                    tx,
                    &city.territory_id,
                    outcome,
                    persisted_contracts,
                    &now,
                )?;
                let _ = reconcile_tce_pncp_capture_recapture_db(tx, &city.territory_id, &now)?;
            }
            Ok(())
        })?;
    }
    Ok(())
}

async fn enrich_qsa_stage_db(
    db: &CivicSqlDb,
    targets: &[ActiveCityTarget],
    online: bool,
    top_qsa_per_city: usize,
    report: &mut PncpQsaSyncReport,
) -> StoreResult<()> {
    let mut fetched_qsa_cache: HashMap<String, Option<QsaCompanyResult>> = HashMap::new();
    let mut made_qsa_http_call = false;

    for city in targets {
        // Select Top-N corporate suppliers (14-digit CNPJ) by contracted value in the city.
        let top_contractors: Vec<(String, String, bool)> = db
            .query_rows(
                "SELECT c.id,
                        c.cnpj,
                        EXISTS(SELECT 1 FROM contractor_partners_qsa q WHERE q.contractor_id = c.id) AS has_qsa
                 FROM public_contracts pc
                 JOIN contractors c ON c.id = pc.contractor_id
                 WHERE pc.territory_id = ?1
                   AND length(replace(replace(replace(c.cnpj, '.', ''), '/', ''), '-', '')) = 14
                 GROUP BY c.id, c.cnpj
                 ORDER BY SUM(pc.initial_value_cents + pc.amendments_value_cents) DESC
                 LIMIT ?2",
                &[
                    SqlParam::from(&city.territory_id),
                    SqlParam::from(top_qsa_per_city as i64),
                ],
            )?
            .into_iter()
            .map(|r| Ok((r.get_string(0)?, r.get_string(1)?, r.get_bool(2)?)))
            .collect::<StoreResult<Vec<_>>>()?;

        if top_contractors.is_empty() {
            continue;
        }

        let mut city_qsa_hashes: Vec<String> = Vec::new();
        let mut city_last_source_url: Option<String> = None;
        let mut city_had_success = false;
        let mut city_had_existing_qsa = false;
        let mut city_all_inapplicable = true;

        for (cid, cnpj, already_has_qsa) in &top_contractors {
            if *already_has_qsa {
                city_had_existing_qsa = true;
                continue;
            }
            let cnpj_digits = digits_only(cnpj);
            if cnpj_digits.len() != 14 {
                continue;
            }

            report.qsa_contractors_checked += 1;

            let qsa_opt = if let Some(cached) = fetched_qsa_cache.get(&cnpj_digits) {
                cached.clone()
            } else {
                if online && made_qsa_http_call {
                    tokio::time::sleep(Duration::from_millis(QSA_POLITE_DELAY_MS)).await;
                }
                if online {
                    made_qsa_http_call = true;
                }
                let res = fetch_rfb_qsa_for_cnpj(&cnpj_digits, online).await;
                fetched_qsa_cache.insert(cnpj_digits.clone(), res.clone());
                res
            };

            if let Some(qsa) = qsa_opt {
                if !is_qsa_structurally_inapplicable(&qsa) {
                    city_all_inapplicable = false;
                }
                let inserted =
                    db.in_transaction(|tx| persist_qsa_company_result_db(tx, cid, &qsa))?;

                report.qsa_contractors_enriched += 1;
                report.qsa_partners_inserted += inserted;
                city_qsa_hashes.push(qsa.payload_sha256);
                city_last_source_url = Some(qsa.source_url);
                city_had_success = true;
            }
        }

        // Update `rfb_qsa` provenance for the city based on the actual count of persisted partners.
        let now = utc_now_iso();
        let city_partners_total: i64 = db
            .query_opt(
                "SELECT COUNT(DISTINCT q.id)
                 FROM contractor_partners_qsa q
                 JOIN public_contracts pc ON pc.contractor_id = q.contractor_id
                 WHERE pc.territory_id = ?1",
                &[SqlParam::from(&city.territory_id)],
            )?
            .map(|r| r.get_i64(0))
            .transpose()?
            .unwrap_or(0);
        let ref_year = i64::from(Utc::now().year());

        if city_partners_total > 0 {
            let combined_hash = if city_qsa_hashes.is_empty() {
                None
            } else {
                Some(sha256_hex(city_qsa_hashes.join("|").as_bytes()))
            };
            upsert_data_provenance_db(
                db,
                &city.territory_id,
                "A",
                "rfb_qsa",
                "Receita Federal — QSA (Quadro de Sócios de Contratadas/OSCs)",
                "ingested",
                Some(ref_year),
                city_partners_total,
                city_last_source_url
                    .as_deref()
                    .or(Some("https://brasilapi.com.br/api/cnpj/v1/")),
                combined_hash.as_deref(),
                &format!(
                    "{city_partners_total} sócios reais ingeridos via Receita Federal (QSA) para os Top-{top_qsa_per_city} CNPJs contratados da cidade."
                ),
                &now,
            )?;
            report.qsa_municipalities_enriched += 1;
        } else if city_had_success {
            let combined_hash = sha256_hex(city_qsa_hashes.join("|").as_bytes());
            let (qsa_status, qsa_detail) = if city_all_inapplicable {
                (
                    "inapplicable",
                    "CNPJs consultados na Receita Federal retornaram HTTP 200 sem QSA por natureza jurídica (S.A./Empresário Individual/órgão público — estruturalmente inaplicável).",
                )
            } else {
                (
                    "measured_zero",
                    "CNPJs consultados na Receita Federal retornaram HTTP 200 com 0 sócios listados no QSA (zero medido).",
                )
            };
            upsert_data_provenance_db(
                db,
                &city.territory_id,
                "A",
                "rfb_qsa",
                "Receita Federal — QSA (Quadro de Sócios de Contratadas/OSCs)",
                qsa_status,
                Some(ref_year),
                0,
                city_last_source_url
                    .as_deref()
                    .or(Some("https://brasilapi.com.br/api/cnpj/v1/")),
                Some(&combined_hash),
                qsa_detail,
                &now,
            )?;
        } else if !city_had_existing_qsa {
            upsert_data_provenance_db(
                db,
                &city.territory_id,
                "A",
                "rfb_qsa",
                "Receita Federal — QSA (Quadro de Sócios de Contratadas/OSCs)",
                "source_unavailable",
                None,
                0,
                Some("https://brasilapi.com.br/api/cnpj/v1/"),
                None,
                "API QSA (BrasilAPI / Minha Receita) indisponível ou modo offline — não penaliza o ente.",
                &now,
            )?;
        }
    }

    Ok(())
}

/// Synchronizes real PNCP contracts for all active municipalities (or filtered by `uf_filter`),
/// writes `territory_data_provenance` (`pncp_contracts`) with `payload_sha256`, and automatically
/// triggers Receita Federal QSA lookups (with polite rate limiting) for the top `top_qsa_per_city`
/// highest-value contracted CNPJs per city, persisting `contractor_partners_qsa` and `rfb_qsa`
/// provenance.
#[cfg(feature = "sqlite")]
pub async fn sync_pncp_and_qsa(
    db_path: &Path,
    online: bool,
    uf_filter: Option<&str>,
    top_qsa_per_city: usize,
) -> StoreResult<PncpQsaSyncReport> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    sync_pncp_and_qsa_db(&db, online, uf_filter, top_qsa_per_city).await
}

/// Dual-SQL version of [`sync_pncp_and_qsa`] operating over [`CivicSqlDb`].
pub async fn sync_pncp_and_qsa_db(
    db: &CivicSqlDb,
    online: bool,
    uf_filter: Option<&str>,
    top_qsa_per_city: usize,
) -> StoreResult<PncpQsaSyncReport> {
    sync_pncp_and_qsa_with_limit_db(db, online, uf_filter, top_qsa_per_city, None).await
}

/// Limit-capable version with a circuit breaker against consecutive Serpro/PNCP timeouts.
pub async fn sync_pncp_and_qsa_with_limit_db(
    db: &CivicSqlDb,
    online: bool,
    uf_filter: Option<&str>,
    top_qsa_per_city: usize,
    limit: Option<usize>,
) -> StoreResult<PncpQsaSyncReport> {
    db.init_schema()?;
    let mut targets = load_active_municipalities_db(db, uf_filter)?;
    if let Some(n) = limit
        && n > 0
    {
        targets.truncate(n);
    }

    let mut report = PncpQsaSyncReport::default();
    if targets.is_empty() {
        return Ok(report);
    }

    // Pre-warm the official SICONFI catalog (1 request for all 5,570 municipalities) before batches.
    if online {
        let _ = get_siconfi_municipal_cnpj(&targets[0].ibge_code).await;
    }

    sync_pncp_contracts_stage_db(db, &targets, online, &mut report).await?;

    if top_qsa_per_city > 0 {
        enrich_qsa_stage_db(db, &targets, online, top_qsa_per_city, &mut report).await?;
    }

    Ok(report)
}
