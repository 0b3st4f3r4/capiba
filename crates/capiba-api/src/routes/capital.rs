#![forbid(unsafe_code)]

//! Capital Traceability routes (PNCP contracts, LOA, parliamentary amendments, QSA alerts)
//! and System 3* (high-value silence queue and field audits).

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use capiba_core::capital::{
    ClientelismRiskInput, evaluate_clientelism_risk_with_params, evaluate_stewardship_funder_cap,
};
use capiba_core::cpf::normalize_pt_ascii;
use capiba_core::sha256::{parse_sha256_hex, sha256_hex};
use capiba_stoch::math::CoddValue;
use capiba_store::auth_repo::{
    current_epoch_day, verify_territorial_eligibility_pass_against_trusted,
};
use capiba_store::capital_repo::{
    ContractAuditOut, ContractTailQuantilesOut, EquivocationCertificateOut, FiscalEdgeKind,
    LoaExecutionOut, ParliamentaryAmendmentOut, QsaRiskAlertOut, RecordFieldAuditInput,
    build_contract_tail_quantiles_from_indicators, extract_contract_year, s3star_action_scope,
    select_primary_tail_quantiles,
};
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::sql_db::SqlParam;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::Deserialize;

use crate::dto::{
    AmendmentsQuery, AuditQueueQuery, EquivocationsQuery, FieldAuditReq, LedgerEventApiOut,
    LoaQuery, QsaAlertsQuery,
};
use crate::error::{ApiError, ApiResult};
use crate::security::{
    authorize_operator_or_citizen_async, has_operator_headers, header_str,
    require_scoped_pass_nullifier, verify_operator_headers_async,
};
use crate::state::{AppState, extract_session_token, require_citizen_async};

#[derive(Deserialize)]
pub struct CapitalContractsQuery {
    pub contractor_id: Option<String>,
    pub authority_unit_id: Option<String>,
    pub policy_domain_code: Option<String>,
    pub territory_id: Option<String>,
    #[serde(default)]
    pub divergence_only: bool,
    #[serde(default)]
    pub include_quantiles: bool,
}

pub async fn capital_contracts_handler(
    State(state): State<AppState>,
    Query(q): Query<CapitalContractsQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let mut results = state
        .oltp
        .list_contracts_with_audit_scoped(
            q.contractor_id.as_deref(),
            q.authority_unit_id.as_deref(),
            q.policy_domain_code.as_deref(),
            q.territory_id.as_deref(),
            q.divergence_only,
        )
        .await?;
    let mut resolved_mun_tid = q
        .territory_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if results.is_empty()
        && let Some(ref tid) = q.territory_id
        && let Some(info) = state.oltp.resolve_municipality_info(tid).await?
        && info.municipality_id != *tid
    {
        resolved_mun_tid = Some(info.municipality_id.clone());
        results = state
            .oltp
            .list_contracts_with_audit_scoped(
                q.contractor_id.as_deref(),
                q.authority_unit_id.as_deref(),
                q.policy_domain_code.as_deref(),
                Some(info.municipality_id.as_str()),
                q.divergence_only,
            )
            .await?;
    }

    if !q.include_quantiles {
        let val = serde_json::to_value(results).map_err(StoreError::Serialization)?;
        return Ok(Json(val));
    }

    let mut tail_quantiles: Option<ContractTailQuantilesOut> = None;
    let mut tail_quantiles_by_year: Vec<ContractTailQuantilesOut> = Vec::new();
    if let Some(ref tid) = resolved_mun_tid {
        let mun_tid = match state.oltp.resolve_municipality_info(tid).await? {
            Some(info) => info.municipality_id,
            None => tid.clone(),
        };
        if let Ok(dossier) = state.oltp.get_territory_dossier(&mun_tid).await {
            let has_filters = q.divergence_only
                || q.contractor_id.as_deref().is_some_and(|s| !s.trim().is_empty())
                || q.authority_unit_id.as_deref().is_some_and(|s| !s.trim().is_empty())
                || q.policy_domain_code.as_deref().is_some_and(|s| !s.trim().is_empty());
            let all_contracts = if has_filters {
                state
                    .oltp
                    .list_contracts_with_audit_scoped(None, None, None, Some(&mun_tid), false)
                    .await?
            } else {
                results.clone()
            };
            let mut counts_by_year: BTreeMap<i64, i64> = BTreeMap::new();
            let mut total_pos = 0_i64;
            for c in &all_contracts {
                if c.total_value_cents > 0 {
                    total_pos += 1;
                    if let Some(yr) = extract_contract_year(&c.start_date) {
                        *counts_by_year.entry(yr).or_insert(0) += 1;
                    }
                }
            }
            tail_quantiles_by_year = build_contract_tail_quantiles_from_indicators(
                &mun_tid,
                &dossier.indicators,
                &counts_by_year,
                total_pos,
            );
            tail_quantiles = select_primary_tail_quantiles(&tail_quantiles_by_year);
        }
    }

    Ok(Json(serde_json::json!({
        "contracts": results,
        "tail_quantiles": tail_quantiles,
        "tail_quantiles_by_year": tail_quantiles_by_year,
    })))
}

pub async fn capital_loa_handler(
    State(state): State<AppState>,
    Query(q): Query<LoaQuery>,
) -> ApiResult<Json<Vec<LoaExecutionOut>>> {
    let items = state
        .oltp
        .get_loa_execution(
            q.territory_id.as_deref(),
            q.policy_domain_code.as_deref(),
            q.fiscal_year,
        )
        .await?;
    Ok(Json(items))
}

pub async fn capital_amendments_handler(
    State(state): State<AppState>,
    Query(q): Query<AmendmentsQuery>,
) -> ApiResult<Json<Vec<ParliamentaryAmendmentOut>>> {
    let items = state
        .oltp
        .list_parliamentary_amendments(
            q.territory_id.as_deref(),
            q.policy_domain_code.as_deref(),
            q.fiscal_year,
            q.limit,
        )
        .await?;
    Ok(Json(items))
}

pub async fn capital_qsa_alerts_handler(
    State(state): State<AppState>,
    Query(q): Query<QsaAlertsQuery>,
) -> ApiResult<Json<Vec<QsaRiskAlertOut>>> {
    let items = state
        .oltp
        .evaluate_qsa_risk_alerts(q.territory_id.as_deref())
        .await?;
    Ok(Json(items))
}

pub async fn capital_equivocations_handler(
    State(state): State<AppState>,
    Query(q): Query<EquivocationsQuery>,
) -> ApiResult<Json<Vec<EquivocationCertificateOut>>> {
    let items = state
        .oltp
        .list_equivocation_certificates(
            q.entity_type.as_deref(),
            q.entity_id.as_deref(),
            q.territory_id.as_deref(),
        )
        .await?;
    Ok(Json(items))
}

#[derive(Deserialize, Default)]
pub struct FiscalFlowsQuery {
    pub territory_id: Option<String>,
    pub fiscal_year: Option<i64>,
    pub edge_kind: Option<String>,
}

/// `GET /api/capital/fiscal-flows`: exposes `list_fiscal_flow_edges` and `summarize_fiscal_flow_edges`
/// (`hub_capture_ratio_ppm` computed strictly in `i128` over `DeterministicKey` edges).
pub async fn capital_fiscal_flows_handler(
    State(state): State<AppState>,
    Query(q): Query<FiscalFlowsQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let tid = q
        .territory_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| StoreError::BadRequest(String::from("territory_id é obrigatório.")))?
        .to_owned();
    let kind_opt = q
        .edge_kind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(FiscalEdgeKind::parse_str)
        .transpose()?;
    let edges = state
        .oltp
        .list_fiscal_flow_edges(&tid, q.fiscal_year, kind_opt)
        .await?;
    let summary = state
        .oltp
        .summarize_fiscal_flow_edges(&tid, q.fiscal_year)
        .await?;
    Ok(Json(serde_json::json!({
        "territory_id": tid,
        "fiscal_year": q.fiscal_year,
        "edge_kind_filter": kind_opt.map(FiscalEdgeKind::as_str),
        "summary": summary,
        "edges": edges,
        "epistemic_rule": "Apenas arestas DeterministicKey somam weight_cents ou acionam capital_divergence_alert; FungiblePool e OpaqueGap permanecem contexto não-causal.",
    })))
}

#[derive(Deserialize, Default)]
pub struct ClientelismRiskQuery {
    pub territory_id: Option<String>,
    pub fiscal_year: Option<i64>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ElectoralOfficeCohort {
    FederalDeputy = 1,
    StateDeputy = 2,
    Senator = 3,
    OtherFederalParliamentary = 4,
    MunicipalCouncilor = 5,
}

impl ElectoralOfficeCohort {
    fn as_str(self) -> &'static str {
        match self {
            Self::FederalDeputy => "federal_deputy",
            Self::StateDeputy => "state_deputy",
            Self::Senator => "senator",
            Self::OtherFederalParliamentary => "other_federal_parliamentary",
            Self::MunicipalCouncilor => "municipal_councilor",
        }
    }

    fn is_federal_or_state(self) -> bool {
        !matches!(self, Self::MunicipalCouncilor)
    }

    fn classify(role_title: &str, legislative_house_id: &str) -> Option<Self> {
        let role = normalize_pt_ascii(role_title);
        let house = legislative_house_id.trim().to_ascii_lowercase();
        if role.contains("prefeit")
            || role.contains("governador")
            || role.contains("presidente")
        {
            return None;
        }
        if (role.contains("deputad") && role.contains("federal")) || house == "camara-deputados-br"
        {
            return Some(Self::FederalDeputy);
        }
        if role.contains("deputad") {
            return Some(Self::StateDeputy);
        }
        if role.contains("senador") || house == "senado-br" {
            return Some(Self::Senator);
        }
        if role.contains("vereador") {
            return Some(Self::MunicipalCouncilor);
        }
        if role.contains("parlamentar")
            || role.contains("emenda")
            || house == "congresso-br"
        {
            return Some(Self::OtherFederalParliamentary);
        }
        None
    }
}

fn is_pix_or_individual_amendment(purpose: &str, source_name: &str) -> bool {
    let p = normalize_pt_ascii(purpose);
    let s = normalize_pt_ascii(source_name);
    if p.contains("bancada")
        || p.contains("comissao")
        || p.contains("relator")
        || p.contains("rp 9")
        || p.contains("rp9")
        || p.contains("rp-9")
        || p.contains("coletiva")
    {
        return false;
    }
    p.contains("individual")
        || p.contains("pix")
        || p.contains("transferencia especial")
        || p.contains("transferencias especiais")
        || p.contains("transferegov")
        || p.contains("rp 6")
        || p.contains("rp6")
        || s.contains("transferencias especiais")
        || s.contains("emenda pix")
        || s.contains("transferegov")
}

async fn compute_clientelism_risk_json(
    state: &AppState,
    territory_id: &str,
    fiscal_year: Option<i64>,
) -> StoreResult<serde_json::Value> {
    let db = state.civic_sql_db()?;
    let tid_for_yr = territory_id.to_owned();
    let resolved_fiscal_year = match fiscal_year {
        Some(fy) => Some(fy),
        None => tokio::task::spawn_blocking(move || -> StoreResult<Option<i64>> {
            if let Some(yr) = db
                .query_opt(
                    "SELECT reference_year FROM territory_indicators
                     WHERE territory_id = ?1 AND metric_key = 'capag_rcl_brl'
                     ORDER BY COALESCE(is_provisional, 0) ASC, reference_year DESC LIMIT 1",
                    &[SqlParam::from(tid_for_yr.as_str())],
                )?
                .and_then(|r| r.get_opt_i64(0).ok().flatten())
            {
                return Ok(Some(yr));
            }
            if let Some(yr) = db
                .query_opt(
                    "SELECT MAX(fiscal_year) FROM parliamentary_amendments WHERE territory_id = ?1",
                    &[SqlParam::from(tid_for_yr.as_str())],
                )?
                .and_then(|r| r.get_opt_i64(0).ok().flatten())
            {
                return Ok(Some(yr));
            }
            Ok(db
                .query_opt(
                    "SELECT MAX(fiscal_year) FROM fiscal_flow_edges WHERE territory_id = ?1",
                    &[SqlParam::from(tid_for_yr.as_str())],
                )?
                .and_then(|r| r.get_opt_i64(0).ok().flatten()))
        })
        .await
        .map_err(|e| StoreError::BadRequest(format!("Erro ao resolver ano fiscal: {e}")))??,
    };

    let summary = state
        .oltp
        .summarize_fiscal_flow_edges(territory_id, resolved_fiscal_year)
        .await?;
    let div_contracts = state
        .oltp
        .list_contracts_with_audit_scoped(None, None, None, Some(territory_id), true)
        .await?;

    let db = state.civic_sql_db()?;
    let tid_owned = territory_id.to_owned();
    struct ClientelismDbMetrics {
        hhi: i64,
        electoral_cycle_year: Option<i64>,
        electoral_office_cohort: Option<&'static str>,
        rcl_cents: i64,
        rcl_reference_year: Option<i64>,
        amendments_cents: i64,
        emendas_fallback_cents: i64,
        s3_div_audits: i64,
    }
    let db_metrics =
        tokio::task::spawn_blocking(move || -> StoreResult<ClientelismDbMetrics> {
            let am_rows = if let Some(fy) = resolved_fiscal_year {
                db.query_rows(
                    "SELECT allocated_cents, paid_cents, purpose, source_name
                     FROM parliamentary_amendments
                     WHERE territory_id = ?1 AND fiscal_year = ?2",
                    &[SqlParam::from(tid_owned.as_str()), SqlParam::from(fy)],
                )?
            } else {
                db.query_rows(
                    "SELECT allocated_cents, paid_cents, purpose, source_name
                     FROM parliamentary_amendments
                     WHERE territory_id = ?1",
                    &[SqlParam::from(tid_owned.as_str())],
                )?
            };
            let mut amendments_cents = 0_i64;
            for r in am_rows {
                let alloc = r.get_i64(0)?;
                let paid = r.get_i64(1)?;
                let purpose = r.get_string(2)?;
                let source_name = r.get_string(3)?;
                if is_pix_or_individual_amendment(&purpose, &source_name) {
                    amendments_cents =
                        amendments_cents.saturating_add(alloc.max(paid).max(0));
                }
            }

            // Homogeneous electoral cycle + single legislative office cohort (never mix 2024 municipal
            // with 2022 federal/state or mix distinct offices in one HHI).
            let vote_rows = if let Some(fy) = resolved_fiscal_year {
                db.query_rows(
                    "SELECT v.election_year, COALESCE(m.role_title, ''), COALESCE(m.legislative_house_id, ''),
                            v.nominal_votes, v.vote_share_ppm
                     FROM mandate_territory_votes v
                     JOIN mandates m ON m.id = v.mandate_id
                     WHERE v.territory_id = ?1 AND v.election_year <= ?2",
                    &[SqlParam::from(tid_owned.as_str()), SqlParam::from(fy)],
                )?
            } else {
                db.query_rows(
                    "SELECT v.election_year, COALESCE(m.role_title, ''), COALESCE(m.legislative_house_id, ''),
                            v.nominal_votes, v.vote_share_ppm
                     FROM mandate_territory_votes v
                     JOIN mandates m ON m.id = v.mandate_id
                     WHERE v.territory_id = ?1",
                    &[SqlParam::from(tid_owned.as_str())],
                )?
            };
            let mut grouped_votes: BTreeMap<(i64, ElectoralOfficeCohort), Vec<(i128, i128)>> =
                BTreeMap::new();
            for r in vote_rows {
                let elec_yr = r.get_i64(0)?;
                let role_title = r.get_string(1)?;
                let house_id = r.get_string(2)?;
                let Some(cohort) = ElectoralOfficeCohort::classify(&role_title, &house_id) else {
                    continue;
                };
                let nom = i128::from(r.get_i64(3)?.max(0));
                let share = i128::from(r.get_i64(4)?.max(0));
                grouped_votes
                    .entry((elec_yr, cohort))
                    .or_default()
                    .push((nom, share));
            }
            let selected_key = grouped_votes
                .keys()
                .filter(|(_, c)| c.is_federal_or_state())
                .max_by(|(y1, c1), (y2, c2)| y1.cmp(y2).then_with(|| c2.cmp(c1)))
                .copied()
                .or_else(|| {
                    grouped_votes
                        .keys()
                        .max_by(|(y1, c1), (y2, c2)| y1.cmp(y2).then_with(|| c2.cmp(c1)))
                        .copied()
                });
            let (hhi, electoral_cycle_year, electoral_office_cohort) =
                if let Some(key) = selected_key {
                    let entries = &grouped_votes[&key];
                    let total_votes: i128 = entries.iter().map(|(v, _)| *v).sum();
                    let hhi_val = if total_votes > 0 {
                        let sum_sq: i128 = entries.iter().map(|(v, _)| v * v).sum();
                        let val = (sum_sq * 10_000_i128) / (total_votes * total_votes);
                        i64::try_from(val.clamp(0, 10_000)).unwrap_or(10_000)
                    } else {
                        let sum_share_sq: i128 = entries.iter().map(|(_, s)| s * s).sum();
                        let val = sum_share_sq / 100_000_000_i128;
                        i64::try_from(val.clamp(0, 10_000)).unwrap_or(0)
                    };
                    (hhi_val, Some(key.0), Some(key.1.as_str()))
                } else {
                    (0, None, None)
                };

            let rcl_row = if let Some(fy) = resolved_fiscal_year {
                db.query_opt(
                    "SELECT metric_value_x10000, reference_year FROM territory_indicators
                     WHERE territory_id = ?1 AND metric_key = 'capag_rcl_brl'
                       AND reference_year <= ?2
                     ORDER BY (reference_year = ?2) DESC, COALESCE(is_provisional, 0) ASC, reference_year DESC
                     LIMIT 1",
                    &[SqlParam::from(tid_owned.as_str()), SqlParam::from(fy)],
                )?
            } else {
                db.query_opt(
                    "SELECT metric_value_x10000, reference_year FROM territory_indicators
                     WHERE territory_id = ?1 AND metric_key = 'capag_rcl_brl'
                     ORDER BY COALESCE(is_provisional, 0) ASC, reference_year DESC LIMIT 1",
                    &[SqlParam::from(tid_owned.as_str())],
                )?
            };
            let (rcl_x10k, rcl_reference_year) = match rcl_row {
                Some(r) => (r.get_i64(0).unwrap_or(0), r.get_opt_i64(1).ok().flatten()),
                None => (0, None),
            };
            let rcl_cents = (i128::from(rcl_x10k.max(0)) / 100_i128)
                .try_into()
                .unwrap_or(i64::MAX);

            // Fallback strictly uses Transferências Especiais / Emenda Pix indicators for the same year,
            // NEVER total CGU amendments (`emendas_cgu_pago_brl`).
            let em_target_year = resolved_fiscal_year.or(rcl_reference_year);
            let em_x10k = if let Some(yr) = em_target_year {
                db.query_opt(
                    "SELECT MAX(metric_value_x10000) FROM territory_indicators
                     WHERE territory_id = ?1
                       AND metric_key IN (
                           'emendas_cgu_transf_especial_empenhado_brl',
                           'emendas_cgu_transf_especial_pago_brl',
                           'emendas_pix_brl'
                       )
                       AND reference_year = ?2",
                    &[SqlParam::from(tid_owned.as_str()), SqlParam::from(yr)],
                )?
                .and_then(|r| r.get_opt_i64(0).ok().flatten())
                .unwrap_or(0)
            } else {
                0
            };
            let emendas_fallback_cents = (i128::from(em_x10k.max(0)) / 100_i128)
                .try_into()
                .unwrap_or(i64::MAX);

            let s3_cnt = db
                .query_opt(
                    "SELECT COUNT(*) FROM field_audits_s3star
                     WHERE territory_id = ?1
                       AND finding_status IN ('irregularity_found', 'access_denied')",
                    &[SqlParam::from(tid_owned.as_str())],
                )?
                .and_then(|r| r.get_i64(0).ok())
                .unwrap_or(0);

            Ok(ClientelismDbMetrics {
                hhi,
                electoral_cycle_year,
                electoral_office_cohort,
                rcl_cents,
                rcl_reference_year,
                amendments_cents,
                emendas_fallback_cents,
                s3_div_audits: s3_cnt,
            })
        })
        .await
        .map_err(|e| StoreError::BadRequest(format!("Erro ao calcular risco de clientelismo: {e}")))??;

    let emendas_cents = if db_metrics.amendments_cents > 0 {
        db_metrics.amendments_cents
    } else {
        db_metrics.emendas_fallback_cents
    };
    let has_opaque_gap = summary.opaque_gap_edges > 0;
    let has_s3star_divergence = db_metrics.s3_div_audits > 0 || !div_contracts.is_empty();

    let input = ClientelismRiskInput {
        electoral_hhi_10000: db_metrics.hhi,
        emendas_pix_plus_individuais_cents: emendas_cents,
        rcl_cents: db_metrics.rcl_cents,
        has_opaque_gap,
        has_s3star_divergence,
    };
    let capital_params = state.policy_params.params.capital;
    let assessment = evaluate_clientelism_risk_with_params(input, &capital_params);
    let alert_flag = assessment.alert;
    let (ratio_ppm, ratio_status) = match assessment.discretionary_rcl_ratio_ppm {
        CoddValue::Known(v) => (Some(v), "known"),
        CoddValue::ApplicableUnknown => (None, "applicable_unknown"),
        CoddValue::Inapplicable => (None, "inapplicable"),
        CoddValue::NotAskable => (None, "not_askable"),
    };

    Ok(serde_json::json!({
        "territory_id": territory_id,
        "fiscal_year": resolved_fiscal_year,
        "rcl_reference_year": db_metrics.rcl_reference_year,
        "electoral_cycle_year": db_metrics.electoral_cycle_year,
        "electoral_office_cohort": db_metrics.electoral_office_cohort,
        "amendments_scope": "emendas_pix_plus_individuais",
        "clientelism_risk_alert": alert_flag,
        "high_electoral_hhi": assessment.high_electoral_hhi,
        "high_discretionary_rcl_ratio": assessment.high_discretionary_rcl_ratio,
        "has_opaque_gap_or_s3star": assessment.has_opaque_gap_or_s3star,
        "discretionary_rcl_ratio_ppm": ratio_ppm,
        "discretionary_rcl_ratio_status": ratio_status,
        "inputs": {
            "electoral_hhi_10000": db_metrics.hhi,
            "emendas_pix_plus_individuais_cents": emendas_cents,
            "rcl_cents": db_metrics.rcl_cents,
            "has_opaque_gap": has_opaque_gap,
            "has_s3star_divergence": has_s3star_divergence,
            "opaque_gap_edges_count": summary.opaque_gap_edges,
        },
        "policy_epoch": state.policy_params.params.policy_epoch,
        "thresholds": {
            "min_hhi_10000": capital_params.high_electoral_hhi_10000,
            "min_discretionary_rcl_ratio_ppm": capital_params.high_discretionary_amendment_rcl_ppm,
        },
    }))
}

/// `GET /api/capital/clientelism-risk`: evaluates `clientelism_risk_alert` requiring co-occurrence
/// of high electoral HHI (`>= 2,500`), high `(Emenda Pix + individuais) / RCL` (`>= 50,000 ppm`),
/// and `OpaqueGap` or verified `S3*` divergence.
pub async fn capital_clientelism_risk_handler(
    State(state): State<AppState>,
    Query(q): Query<ClientelismRiskQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let raw_tid = q
        .territory_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| StoreError::BadRequest(String::from("territory_id é obrigatório.")))?;
    let resolved_tid = match state.oltp.resolve_municipality_info(raw_tid).await? {
        Some(info) => info.municipality_id,
        None => raw_tid.to_owned(),
    };
    let out = compute_clientelism_risk_json(&state, &resolved_tid, q.fiscal_year).await?;
    Ok(Json(out))
}

pub async fn audit_silent_queue_handler(
    State(state): State<AppState>,
    Query(q): Query<AuditQueueQuery>,
) -> ApiResult<Json<Vec<ContractAuditOut>>> {
    let limit = q.limit.clamp(1, 50);
    let items = state
        .oltp
        .get_silent_high_value_audit_queue_scoped(None, q.territory_id.as_deref(), limit)
        .await?;
    Ok(Json(items))
}

pub async fn create_field_audit_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<FieldAuditReq>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    let token = extract_session_token(&headers);
    let nonce = body
        .nonce
        .clone()
        .or_else(|| header_str(&headers, "x-capiba-nonce"));
    let org_opt = body
        .community_org_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let mut actor_pk = body
        .actor_pubkey_hex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let actor_sig = body
        .actor_signature_hex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| header_str(&headers, "x-capiba-signature"));

    let (action_nullifier, actor_pep_declared) = if org_opt.is_none() {
        if !body.quorum_witnesses.is_empty() {
            return Err(StoreError::BadRequest(String::from(
                "Testemunhas S3* cidadãs devem ser autenticadas e enviadas individualmente (lote quorum_witnesses desabilitado).",
            ))
            .into());
        }
        let expected_scope =
            s3star_action_scope(body.contract_id.as_deref(), body.facility_id.as_deref());
        if let Some(ref pass) = body.eligibility_pass {
            let local_pk = state.keypair.public_key_info();
            if !verify_territorial_eligibility_pass_against_trusted(
                &local_pk,
                &state.trusted_idp_pubkeys,
                pass,
            ) {
                return Err(StoreError::Auth {
                    status: 401,
                    message: String::from("Passe territorial efêmero inválido."),
                }
                .into());
            }
            if (pass.epoch_day - current_epoch_day()).abs() > 1 {
                return Err(StoreError::Auth {
                    status: 401,
                    message: String::from("Passe territorial efêmero expirado."),
                }
                .into());
            }
            if pass.territory_id != body.territory_id {
                return Err(StoreError::TerritoryNotEligible {
                    detail: format!(
                        "Passe territorial emitido para '{}' não autoriza '{}'.",
                        pass.territory_id, body.territory_id
                    ),
                    home_territory_id: pass.territory_id.clone(),
                    home_rpa_id: None,
                    target_territory_id: body.territory_id.clone(),
                }
                .into());
            }
            let ephem = pass.ephemeral_pubkey_hex.trim().to_ascii_lowercase();
            if let Some(ref provided) = actor_pk
                && provided != &ephem
            {
                return Err(StoreError::Auth {
                    status: 401,
                    message: String::from("actor_pubkey_hex não corresponde ao passe territorial."),
                }
                .into());
            }
            let expected_scope_nullifier = require_scoped_pass_nullifier(pass, &expected_scope)?;
            let nonce_val = nonce
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| StoreError::Auth {
                    status: 401,
                    message: String::from("Nonce obrigatório para vistoria S3* assinada."),
                })?;
            let cap_id = sha256_hex(
                format!("s3star|{}|{}|{}", body.territory_id, ephem, nonce_val).as_bytes(),
            );
            let exp_ts = (pass.epoch_day.saturating_add(2)).saturating_mul(86_400);
            let expires_at = DateTime::from_timestamp(exp_ts, 0)
                .unwrap_or_else(|| Utc::now() + ChronoDuration::hours(48))
                .to_rfc3339();
            let outbox_ctx = state.outbox_ctx();
            if !state
                .oltp
                .consume_capability(&cap_id, &expires_at, Some(&outbox_ctx))
                .await?
            {
                return Err(StoreError::Auth {
                    status: 401,
                    message: String::from("Nonce S3* já utilizado (replay bloqueado)."),
                }
                .into());
            }
            if actor_pk.is_none() {
                actor_pk = Some(ephem);
            }
            (Some(expected_scope_nullifier), pass.actor_pep_declared)
        } else {
            let citizen = require_citizen_async(&state, token.as_deref()).await?;
            let pep_declared = citizen.is_publicly_exposed();
            let id_store = state.require_identity_store()?;
            let elig = id_store
                .check_territory_eligibility(&citizen, &body.territory_id)
                .await?;
            if !elig.allowed {
                return Err(StoreError::TerritoryNotEligible {
                    detail: elig.reason,
                    home_territory_id: citizen.home_territory_id,
                    home_rpa_id: citizen.home_rpa_id,
                    target_territory_id: body.territory_id.clone(),
                }
                .into());
            }
            (
                Some(state.keypair.derive_action_nullifier_with_pepper(
                    state.nullifier_pepper(),
                    &citizen.id,
                    &expected_scope,
                )),
                pep_declared,
            )
        }
    } else {
        let op_msg = format!(
            "capiba:s3star-osc:v1|{}|{}|{}",
            body.territory_id,
            org_opt.as_deref().unwrap_or(""),
            nonce.as_deref().unwrap_or("")
        );
        if state.identity_store.is_some() {
            authorize_operator_or_citizen_async(
                &state,
                &headers,
                !state.operator_public_keys_hex.is_empty(),
                nonce.as_deref(),
                actor_sig.as_deref(),
                "s3star-osc",
                op_msg.as_bytes(),
            )
            .await?;
        } else if !has_operator_headers(&headers)
            || verify_operator_headers_async(
                &state,
                &headers,
                nonce.as_deref(),
                actor_sig.as_deref(),
                "s3star-osc",
                op_msg.as_bytes(),
            )
            .await?
            .is_none()
        {
            return Err(StoreError::Auth {
                status: 401,
                message: String::from("Assinatura de operador obrigatória neste papel de nó."),
            }
            .into());
        }
        (None, false)
    };

    let out = state
        .oltp
        .record_s3star_field_audit_or_quorum(&RecordFieldAuditInput {
            community_org_id: org_opt,
            actor_pubkey_hex: actor_pk,
            actor_signature_hex: actor_sig,
            quorum_witnesses: body.quorum_witnesses,
            territory_id: body.territory_id,
            finding_status: body.finding_status,
            summary: body.summary,
            contract_id: body.contract_id,
            facility_id: body.facility_id,
            evidence_hash: body.evidence_hash,
            action_nullifier,
            actor_pep_declared,
        })
        .await?;

    if out.sealed {
        let entry = out.ledger_entry.ok_or_else(|| {
            StoreError::Conflict(String::from("Vistoria S3* selada sem entrada no ledger."))
        })?;
        let mut body_val = serde_json::to_value(LedgerEventApiOut::from(entry))
            .map_err(StoreError::Serialization)?;
        if let Some(obj) = body_val.as_object_mut() {
            obj.insert(String::from("sealed"), serde_json::json!(true));
            obj.insert(
                String::from("quorum_count"),
                serde_json::json!(out.quorum_count),
            );
            obj.insert(
                String::from("quorum_required"),
                serde_json::json!(out.quorum_required),
            );
            obj.insert(String::from("audit_id"), serde_json::json!(out.audit_id));
            obj.insert(
                String::from("actor_pep_declared"),
                serde_json::json!(out.actor_pep_declared),
            );
            obj.insert(
                String::from("pep_witness_count"),
                serde_json::json!(out.pep_witness_count),
            );
        }
        Ok((StatusCode::CREATED, Json(body_val)))
    } else {
        let body_val = serde_json::json!({
            "sealed": false,
            "quorum_count": out.quorum_count,
            "quorum_required": out.quorum_required,
            "audit_id": serde_json::Value::Null,
            "actor_pep_declared": out.actor_pep_declared,
            "pep_witness_count": out.pep_witness_count,
            "message": format!(
                "Testemunho S3* registrado ({}/{} testemunhas independentes).",
                out.quorum_count, out.quorum_required
            ),
        });
        Ok((StatusCode::ACCEPTED, Json(body_val)))
    }
}

/// `GET /api/capital/forensic-pack/{territory_id}`: generates a zero-PII, PQC-signed B2Counterpower
/// forensic pack bundling contracts, LOA execution, amendments, QSA alerts, equivocations,
/// S3* queue, ledger integrity, and lakehouse manifest digests.
pub async fn capital_forensic_pack_handler(
    State(state): State<AppState>,
    AxumPath(territory_id): AxumPath<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let resolved_tid = match state.oltp.resolve_municipality_info(&territory_id).await? {
        Some(info) => info.municipality_id,
        None => {
            return Err(StoreError::NotFound(format!(
                "Território '{territory_id}' não encontrado para pacote forense."
            ))
            .into());
        }
    };

    let contracts = state
        .oltp
        .list_contracts_with_audit_scoped(None, None, None, Some(&resolved_tid), false)
        .await?;
    let amendments = state
        .oltp
        .list_parliamentary_amendments(Some(&resolved_tid), None, None, 200)
        .await?;
    let loa_execution = state
        .oltp
        .get_loa_execution(Some(&resolved_tid), None, None)
        .await?;
    let qsa_alerts = state
        .oltp
        .evaluate_qsa_risk_alerts(Some(&resolved_tid))
        .await?;
    let equivocations = state
        .oltp
        .list_equivocation_certificates(None, None, Some(&resolved_tid))
        .await?;
    let silent_queue = state
        .oltp
        .get_silent_high_value_audit_queue_scoped(None, Some(&resolved_tid), 50)
        .await?;
    let ledger_verify = state.oltp.verify_incremental_from_checkpoint().await?;
    let latest_checkpoint = state.oltp.latest_checkpoint().await?;
    let fork_manifest = state.lakehouse.build_full_fork_manifest().await.ok();
    let fiscal_flow_summary = state
        .oltp
        .summarize_fiscal_flow_edges(&resolved_tid, None)
        .await?;
    let clientelism_risk = compute_clientelism_risk_json(&state, &resolved_tid, None).await?;

    let evidence = serde_json::json!({
        "territory_id": resolved_tid,
        "contracts_count": contracts.len(),
        "contracts": contracts,
        "amendments_count": amendments.len(),
        "amendments": amendments,
        "loa_execution_count": loa_execution.len(),
        "loa_execution": loa_execution,
        "qsa_alerts_count": qsa_alerts.len(),
        "qsa_alerts": qsa_alerts,
        "equivocation_certificates_count": equivocations.len(),
        "equivocation_certificates": equivocations,
        "silent_high_value_queue_count": silent_queue.len(),
        "silent_high_value_queue": silent_queue,
        "fiscal_flow_summary": fiscal_flow_summary,
        "clientelism_risk": clientelism_risk,
        "ledger_verification": {
            "valid": ledger_verify.valid,
            "checked_entries": ledger_verify.checked_entries,
            "last_entry_hash": ledger_verify.last_entry_hash,
        },
        "latest_checkpoint": latest_checkpoint,
        "lakehouse_manifest_sha256_hex": fork_manifest.as_ref().map(|m| m.manifest_sha256_hex.clone()),
        "lakehouse_graph_sha256_hex": fork_manifest.as_ref().and_then(|m| m.graph_sha256_hex.clone()),
    });

    let kp = Arc::clone(&state.keypair);
    let tid_for_sign = resolved_tid.clone();
    let (
        evidence,
        canonical_evidence_json,
        pack_sha256_hex,
        signing_message,
        signature_envelope,
        signing_public_key,
    ) = tokio::task::spawn_blocking(move || -> ApiResult<_> {
        let canonical_evidence_json = capiba_store::ledger_repo::canonical_json(&evidence);
        let pack_sha256_hex = sha256_hex(canonical_evidence_json.as_bytes());
        let signing_message =
            format!("capiba:forensic-pack:v1|{tid_for_sign}|{pack_sha256_hex}");
        let signature_envelope = kp.sign(signing_message.as_bytes())?;
        let signing_public_key = kp.public_key_info();
        Ok((
            evidence,
            canonical_evidence_json,
            pack_sha256_hex,
            signing_message,
            signature_envelope,
            signing_public_key,
        ))
    })
    .await
    .map_err(|e| ApiError(StoreError::Crypto(format!("Erro interno de tarefa: {e}"))))??;

    Ok(Json(serde_json::json!({
        "schema": "capiba:b2-forensic-pack:v1",
        "territory_id": resolved_tid,
        "generated_at": Utc::now().to_rfc3339(),
        "zero_pii_attestation": true,
        "signing_message": signing_message,
        "pack_sha256_hex": pack_sha256_hex,
        "canonical_evidence_json": canonical_evidence_json,
        "evidence": evidence,
        "signature_scheme": signature_envelope.signature_scheme,
        "signature_envelope": signature_envelope,
        "signing_public_key": signing_public_key,
    })))
}

const MAINTAINER_QUARANTINE_MIN_MONTHS: u16 = 36;

#[derive(Deserialize)]
pub struct StewardshipAccountingBody {
    pub funder_hash_hex: String,
    pub funder_label: String,
    pub fiscal_year: i64,
    pub contribution_cents: i64,
    #[serde(default)]
    pub cumulative_funder_cents: Option<i64>,
    #[serde(default)]
    pub annual_budget_cents: Option<i64>,
    pub purpose: String,
    #[serde(default)]
    pub receipt_sha256: Option<String>,
    #[serde(default)]
    pub nonce: Option<String>,
    #[serde(default)]
    pub signature_hex: Option<String>,
    #[serde(default)]
    pub cnpj_root_8: Option<String>,
    #[serde(default)]
    pub funder_cnpj: Option<String>,
    #[serde(default)]
    pub funder_kind: Option<String>,
    #[serde(default)]
    pub is_b2g: Option<bool>,
    #[serde(default)]
    pub is_public_entity: Option<bool>,
    #[serde(default)]
    pub has_public_contract: Option<bool>,
    #[serde(default)]
    pub is_public_contractor: Option<bool>,
    #[serde(default)]
    pub is_party_fund: Option<bool>,
    #[serde(default)]
    pub is_political_party: Option<bool>,
    #[serde(default)]
    pub maintainer_quarantine_months: Option<u16>,
    #[serde(default)]
    pub months_since_public_or_contractor_role: Option<u16>,
    #[serde(default)]
    pub maintainer_in_quarantine: Option<bool>,
}

fn parse_stewardship_cnpj_root_8(
    cnpj_root_8: Option<&str>,
    funder_cnpj: Option<&str>,
) -> StoreResult<Option<String>> {
    let raw = cnpj_root_8
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| funder_cnpj.map(str::trim).filter(|s| !s.is_empty()));
    let Some(raw_val) = raw else {
        return Ok(None);
    };
    let digits: String = raw_val.chars().filter(char::is_ascii_digit).collect();
    if digits.len() == 8 || digits.len() == 14 {
        Ok(Some(digits[..8].to_owned()))
    } else {
        Err(StoreError::BadRequest(String::from(
            "cnpj_root_8 inválido (esperado 8 dígitos ou CNPJ de 14 dígitos).",
        )))
    }
}

fn validate_stewardship_prohibited_sources(
    body: &StewardshipAccountingBody,
    funder_label: &str,
) -> StoreResult<String> {
    if body.is_b2g == Some(true)
        || body.is_public_entity == Some(true)
        || body.has_public_contract == Some(true)
        || body.is_public_contractor == Some(true)
        || body.is_party_fund == Some(true)
        || body.is_political_party == Some(true)
    {
        return Err(StoreError::BadRequest(String::from(
            "Cláusula Pétrea I violada: receita B2G, ente público estatal, contratada pública ou fundo partidário/eleitoral é terminantemente vedada.",
        )));
    }
    if body.maintainer_in_quarantine == Some(true) {
        return Err(StoreError::BadRequest(String::from(
            "Cláusula Pétrea I violada: Mantenedor em quarentena estatutária de 36 meses.",
        )));
    }
    if let Some(months) = body
        .maintainer_quarantine_months
        .or(body.months_since_public_or_contractor_role)
        && months < MAINTAINER_QUARANTINE_MIN_MONTHS
    {
        return Err(StoreError::BadRequest(format!(
            "Cláusula Pétrea I violada: quarentena estatutária exige >= {MAINTAINER_QUARANTINE_MIN_MONTHS} meses após vínculo executivo ou contratada pública (informado: {months})."
        )));
    }

    let kind_norm = body
        .funder_kind
        .as_deref()
        .map(normalize_pt_ascii)
        .map(|s| s.replace([' ', '-'], "_"))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| String::from("civil_society"));
    const FORBIDDEN_KINDS: &[&str] = &[
        "b2g",
        "govtech",
        "public_entity",
        "ente_publico",
        "governo",
        "prefeitura",
        "estado",
        "uniao",
        "autarquia",
        "fundacao_publica",
        "estatal",
        "empresa_estatal",
        "universidade_publica",
        "public_university",
        "public_contractor",
        "contratada_publica",
        "fornecedor_pncp",
        "concessionaria",
        "concessionaire",
        "consorcio_publico",
        "party_fund",
        "fundo_partidario",
        "fundo_eleitoral",
        "fefc",
        "political_party",
        "partido_politico",
        "mandato_parlamentar",
        "emenda_parlamentar",
        "emenda_impositiva",
    ];
    if FORBIDDEN_KINDS.contains(&kind_norm.as_str()) {
        return Err(StoreError::BadRequest(format!(
            "Cláusula Pétrea I violada: funder_kind '{kind_norm}' é proibido (B2G, ente público, contratada pública ou fundo partidário)."
        )));
    }

    let label_norm = normalize_pt_ascii(funder_label);
    const FORBIDDEN_LABEL_MARKERS: &[&str] = &[
        "fundo partidario",
        "fundo eleitoral",
        "fundo especial de financiamento de campanha",
        "fefc",
        "partido politico",
        "diretorio nacional",
        "diretorio estadual",
        "diretorio municipal",
        "prefeitura municipal",
        "governo federal",
        "governo estadual",
        "governo do estado",
        "secretaria municipal",
        "secretaria estadual",
        "universidade federal",
        "universidade estadual",
        "instituto federal",
        "empresa estatal",
    ];
    if FORBIDDEN_LABEL_MARKERS
        .iter()
        .any(|m| label_norm.contains(m))
    {
        return Err(StoreError::BadRequest(String::from(
            "Cláusula Pétrea I violada: entidade financiadora identificada como ente público estatal ou fundo partidário/eleitoral.",
        )));
    }

    Ok(kind_norm)
}

/// `POST /api/stewardship/accounting`: records an immutable zero-PII stewardship accounting entry
/// enforcing Cláusula Pétrea I (`<= 5%` cumulative annual cap computed from `audit_ledger` grouped
/// by `cnpj_root_8` + `fiscal_year`, hard lock against B2G/public contracts/party funds, and 36-month quarantine).
pub async fn record_stewardship_accounting_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<StewardshipAccountingBody>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    let funder_hash_hex = parse_sha256_hex(&body.funder_hash_hex).ok_or_else(|| {
        StoreError::BadRequest(String::from(
            "funder_hash_hex inválido (esperado SHA-256 hexadecimal de 64 caracteres sem PII).",
        ))
    })?;
    let funder_label = body.funder_label.trim();
    if funder_label.is_empty() || funder_label.len() > 160 {
        return Err(StoreError::BadRequest(String::from(
            "funder_label deve ter entre 1 e 160 caracteres.",
        ))
        .into());
    }
    let purpose = body.purpose.trim();
    if purpose.is_empty() || purpose.len() > 280 {
        return Err(StoreError::BadRequest(String::from(
            "purpose deve ter entre 1 e 280 caracteres.",
        ))
        .into());
    }
    if !(2020..=2100).contains(&body.fiscal_year) {
        return Err(StoreError::BadRequest(String::from(
            "fiscal_year fora do intervalo permitido (2020..=2100).",
        ))
        .into());
    }
    if body.contribution_cents <= 0 {
        return Err(StoreError::BadRequest(String::from(
            "contribution_cents deve ser > 0.",
        ))
        .into());
    }
    if let Some(decl_budget) = body.annual_budget_cents
        && decl_budget <= 0
    {
        return Err(StoreError::BadRequest(String::from(
            "annual_budget_cents deve ser > 0 quando informado.",
        ))
        .into());
    }
    if let Some(decl_cum) = body.cumulative_funder_cents
        && decl_cum < 0
    {
        return Err(StoreError::BadRequest(String::from(
            "cumulative_funder_cents não pode ser negativo.",
        ))
        .into());
    }

    let cnpj_root_8_opt = parse_stewardship_cnpj_root_8(
        body.cnpj_root_8.as_deref(),
        body.funder_cnpj.as_deref(),
    )?;
    let funder_kind_norm = validate_stewardship_prohibited_sources(&body, funder_label)?;

    let receipt_sha256 = body
        .receipt_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw| {
            parse_sha256_hex(raw).ok_or_else(|| {
                StoreError::BadRequest(String::from(
                    "receipt_sha256 inválido (esperado hexadecimal de 64 caracteres).",
                ))
            })
        })
        .transpose()?;

    let auth_msg = format!(
        "capiba:stewardship-accounting:v1|{}|{}|{}|{}|{}",
        funder_hash_hex,
        body.fiscal_year,
        body.contribution_cents,
        body.cumulative_funder_cents.unwrap_or(0),
        body.annual_budget_cents.unwrap_or(0),
    );
    if verify_operator_headers_async(
        &state,
        &headers,
        body.nonce.as_deref(),
        body.signature_hex.as_deref(),
        "stewardship-accounting",
        auth_msg.as_bytes(),
    )
    .await?
    .is_none()
    {
        if state.identity_store.is_some() {
            let token = extract_session_token(&headers);
            let _acc = require_citizen_async(&state, token.as_deref()).await?;
            return Err(StoreError::Auth {
                status: 403,
                message: String::from(
                    "Operação restrita a operador autorizado (assinatura Ed25519 x-capiba-operator-sig obrigatória; fallback cidadão proibido).",
                ),
            }
            .into());
        }
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Assinatura de operador obrigatória nesta configuração de nó."),
        }
        .into());
    }

    let db = state.civic_sql_db()?;
    let root8_clone = cnpj_root_8_opt.clone();
    let funder_hash_clone = funder_hash_hex.clone();
    let fiscal_year = body.fiscal_year;
    let decl_budget_opt = body.annual_budget_cents;

    let (prior_funder_cents, ledger_annual_budget_opt) = tokio::task::spawn_blocking(
        move || -> StoreResult<(i64, Option<i64>)> {
            if let Some(ref root8) = root8_clone {
                let contractor_hits = db
                    .query_opt(
                        "SELECT COUNT(*) FROM contractors c
                         LEFT JOIN public_contracts pc ON pc.contractor_id = c.id
                         WHERE c.cnpj_root_8 = ?1
                            OR SUBSTR(REPLACE(REPLACE(REPLACE(c.cnpj, '.', ''), '/', ''), '-', ''), 1, 8) = ?1",
                        &[SqlParam::from(root8.as_str())],
                    )?
                    .and_then(|r| r.get_i64(0).ok())
                    .unwrap_or(0);
                if contractor_hits > 0 {
                    return Err(StoreError::BadRequest(format!(
                        "Cláusula Pétrea I violada: cnpj_root_8 '{root8}' pertence a contratada/fornecedora pública registrada no PNCP/QSA."
                    )));
                }
            }

            let quarantine_rows = db.query_rows(
                "SELECT payload_json FROM audit_ledger
                 WHERE event_type = 'stewardship_quarantine_block'
                 ORDER BY seq ASC",
                &[],
            )?;
            for qr in quarantine_rows {
                let raw = qr.get_string(0)?;
                let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
                    continue;
                };
                let same_funder = val.get("funder_hash_hex").and_then(serde_json::Value::as_str)
                    == Some(funder_hash_clone.as_str())
                    || (root8_clone.is_some()
                        && val.get("cnpj_root_8").and_then(serde_json::Value::as_str)
                            == root8_clone.as_deref());
                if same_funder {
                    let months_elapsed = val
                        .get("months_since_end")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0);
                    if months_elapsed < u64::from(MAINTAINER_QUARANTINE_MIN_MONTHS) {
                        return Err(StoreError::BadRequest(String::from(
                            "Cláusula Pétrea I violada: financiador/mantenedor sob bloqueio de quarentena de 36 meses no audit_ledger.",
                        )));
                    }
                }
            }

            let ledger_rows = db.query_rows(
                "SELECT payload_json FROM audit_ledger
                 WHERE event_type IN ('stewardship_accounting_entry', 'stewardship_budget_approved')
                 ORDER BY seq ASC",
                &[],
            )?;
            let mut prior_cents = 0_i64;
            let mut ledger_budget: Option<i64> = None;
            for r in ledger_rows {
                let raw = r.get_string(0)?;
                let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
                    continue;
                };
                if val.get("fiscal_year").and_then(serde_json::Value::as_i64) != Some(fiscal_year) {
                    continue;
                }
                if let Some(b) = val
                    .get("annual_budget_cents")
                    .and_then(serde_json::Value::as_i64)
                    .filter(|&v| v > 0)
                {
                    ledger_budget = Some(match ledger_budget {
                        Some(prev) => prev.min(b),
                        None => b,
                    });
                }
                let contrib = val
                    .get("contribution_cents")
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(0);
                if contrib <= 0 {
                    continue;
                }
                let entry_hash = val.get("funder_hash_hex").and_then(serde_json::Value::as_str);
                let entry_root8 = val.get("cnpj_root_8").and_then(serde_json::Value::as_str);
                let matches_group = match root8_clone.as_deref() {
                    Some(r8) => entry_root8 == Some(r8) || entry_hash == Some(funder_hash_clone.as_str()),
                    None => entry_hash == Some(funder_hash_clone.as_str()),
                };
                if matches_group {
                    prior_cents = prior_cents.saturating_add(contrib);
                }
            }
            Ok((prior_cents, ledger_budget))
        },
    )
    .await
    .map_err(|e| StoreError::BadRequest(format!("Erro ao consultar audit_ledger: {e}")))??;

    let effective_annual_budget_cents = match (ledger_annual_budget_opt, decl_budget_opt) {
        (Some(ledger_budget), Some(decl_budget)) => {
            if decl_budget > ledger_budget {
                return Err(StoreError::BadRequest(format!(
                    "Orçamento anual autodeclarado ({decl_budget}) diverge acima do orçamento ancorado no audit_ledger ({ledger_budget}) para o exercício {}.",
                    body.fiscal_year
                ))
                .into());
            }
            ledger_budget
        }
        (Some(ledger_budget), None) => ledger_budget,
        (None, _) => {
            return Err(StoreError::BadRequest(format!(
                "Cláusula Pétrea I: orçamento anual não ancorado no audit_ledger para o exercício {} (exige evento prévio 'stewardship_budget_approved' no ledger; autodeclaração inicial de annual_budget_cents é proibida).",
                body.fiscal_year
            ))
            .into());
        }
    };

    let computed_cumulative_funder_cents = prior_funder_cents
        .checked_add(body.contribution_cents)
        .ok_or_else(|| StoreError::BadRequest(String::from("Estouro numérico em acumulado do financiador.")))?;

    let check = evaluate_stewardship_funder_cap(
        computed_cumulative_funder_cents,
        effective_annual_budget_cents,
    )
    .ok_or_else(|| {
        StoreError::BadRequest(String::from(
            "Falha ao avaliar teto da Cláusula Pétrea I sobre orçamento anual.",
        ))
    })?;
    if check.exceeds_cap {
        return Err(StoreError::BadRequest(format!(
            "Cláusula Pétrea I violada: acumulado real no audit_ledger ({computed_cumulative_funder_cents} / {effective_annual_budget_cents}) atingiria {} ppm ({:.2}%), acima do teto máximo de {} ppm (5.00%).",
            check.funder_share_ppm,
            f64::from(check.funder_share_ppm as i32) / 10_000.0,
            check.max_allowed_ppm,
        ))
        .into());
    }

    let entity_id = if let Some(ref root8) = cnpj_root_8_opt {
        format!("stewardship:{}:cnpj8:{}", body.fiscal_year, root8)
    } else {
        format!("stewardship:{}:{}", body.fiscal_year, &funder_hash_hex[..16])
    };
    let payload = serde_json::json!({
        "funder_hash_hex": funder_hash_hex,
        "funder_label": funder_label,
        "cnpj_root_8": cnpj_root_8_opt,
        "funder_kind": funder_kind_norm,
        "fiscal_year": body.fiscal_year,
        "contribution_cents": body.contribution_cents,
        "cumulative_funder_cents": computed_cumulative_funder_cents,
        "annual_budget_cents": effective_annual_budget_cents,
        "funder_share_ppm": check.funder_share_ppm,
        "max_allowed_ppm": check.max_allowed_ppm,
        "clausula_petrea_compliant": true,
        "quarantine_36m_verified": true,
        "purpose": purpose,
        "receipt_sha256": receipt_sha256,
    });
    let entry = state
        .oltp
        .append_event("stewardship_accounting_entry", &entity_id, &payload, None)
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({
            "recorded": true,
            "clausula_petrea_compliant": true,
            "funder_share_ppm": check.funder_share_ppm,
            "max_allowed_ppm": check.max_allowed_ppm,
            "computed_cumulative_funder_cents": computed_cumulative_funder_cents,
            "effective_annual_budget_cents": effective_annual_budget_cents,
            "cnpj_root_8": cnpj_root_8_opt,
            "ledger_entry": LedgerEventApiOut::from(entry),
        })),
    ))
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use axum::http::{Method, Request};
    use capiba_store::db::open_connection;
    use tower::ServiceExt;

    #[tokio::test]
    async fn stewardship_accounting_aggregates_audit_ledger_by_cnpj_root8_and_enforces_b2g_and_quarantine() {
        let tmp = std::env::temp_dir().join(format!(
            "capiba_capital_steward_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let db_path = tmp.join("cap.db");
        let static_dir = tmp.join("static");
        let web_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

        let op_sk = ed25519_dalek::SigningKey::from_bytes(&[41u8; 32]);
        let op_pk_hex = hex::encode(op_sk.verifying_key().to_bytes());
        let mut state = AppState::new(
            db_path.clone(),
            static_dir,
            web_dir,
            String::from("cap-steward-salt"),
            "cap-steward-seed",
        )
        .expect("state");

        {
            let conn = open_connection(&db_path).expect("open db");
            conn.execute_batch(
                "INSERT OR IGNORE INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br-pe-rec', NULL, 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z');
                 INSERT OR IGNORE INTO contractors (id, cnpj, cnpj_root_8, legal_name, source_name, created_at)
                 VALUES ('ctr-pub-1', '12.345.678/0001-90', '12345678', 'Fornecedora PNCP SA', 'PNCP', '2026-01-01T00:00:00Z');",
            )
            .expect("seed contractor");
        }
        // App with empty operator_public_keys_hex MUST still reject citizen fallback (403)!
        let app_no_op = crate::create_router(state.clone());
        let reg_req = Request::builder()
            .method(Method::POST)
            .uri("/api/auth/register")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "cpf": "11144477735",
                    "password": "SenhaForte!2026",
                    "display_name": "Auditora Civil",
                    "housing_status": "fixed_residence",
                    "cep": "51220-000",
                    "address_street": "Rua Teste, 10",
                    "address_neighborhood": "Recife",
                    "territory_id": "br-pe-rec"
                })
                .to_string(),
            ))
            .expect("reg req");
        let reg_resp = app_no_op.clone().oneshot(reg_req).await.expect("reg");
        assert_eq!(reg_resp.status(), StatusCode::CREATED);
        let reg_bytes = to_bytes(reg_resp.into_body(), 1024 * 1024)
            .await
            .expect("reg bytes");
        let reg_val: serde_json::Value = serde_json::from_slice(&reg_bytes).expect("reg json");
        let token = reg_val["access_token"]
            .as_str()
            .expect("access_token")
            .to_owned();

        let cit_req = Request::builder()
            .method(Method::POST)
            .uri("/api/stewardship/accounting")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(
                serde_json::json!({
                    "funder_hash_hex": sha256_hex(b"osc-matriz-0001"),
                    "funder_label": "Observatorio Social Independente",
                    "cnpj_root_8": "99887766",
                    "funder_kind": "osc",
                    "fiscal_year": 2026,
                    "contribution_cents": 30_000_000,
                    "annual_budget_cents": 1_000_000_000,
                    "purpose": "Tentativa cidadão sem operador"
                })
                .to_string(),
            ))
            .expect("cit req");
        let cit_resp = app_no_op.oneshot(cit_req).await.expect("cit oneshot");
        assert_eq!(
            cit_resp.status(),
            StatusCode::FORBIDDEN,
            "citizen fallback must be forbidden even when operator_public_keys_hex is empty"
        );

        state.operator_public_keys_hex = vec![op_pk_hex.clone()];
        let app = crate::create_router(state.clone());
        let nonce_seq = std::sync::atomic::AtomicU64::new(1);

        let post_steward = |payload: serde_json::Value| {
            let app = app.clone();
            let op_sk = op_sk.clone();
            let op_pk_hex = op_pk_hex.clone();
            let n = nonce_seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            async move {
                use ed25519_dalek::Signer as _;
                let nonce = format!("steward-op-{n}");
                let auth_msg = format!(
                    "capiba:stewardship-accounting:v1|{}|{}|{}|{}|{}",
                    payload["funder_hash_hex"].as_str().unwrap_or(""),
                    payload["fiscal_year"].as_i64().unwrap_or(0),
                    payload["contribution_cents"].as_i64().unwrap_or(0),
                    payload["cumulative_funder_cents"].as_i64().unwrap_or(0),
                    payload["annual_budget_cents"].as_i64().unwrap_or(0),
                );
                let sig = hex::encode(op_sk.sign(auth_msg.as_bytes()).to_bytes());
                let req = Request::builder()
                    .method(Method::POST)
                    .uri("/api/stewardship/accounting")
                    .header("content-type", "application/json")
                    .header("x-capiba-operator-pubkey", &op_pk_hex)
                    .header("x-capiba-operator-sig", &sig)
                    .header("x-capiba-nonce", &nonce)
                    .body(Body::from(payload.to_string()))
                    .expect("req");
                let resp = app.oneshot(req).await.expect("oneshot");
                let status = resp.status();
                let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.expect("bytes");
                let val: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
                (status, val)
            }
        };

        // 0. Before `stewardship_budget_approved` exists in audit_ledger, self-declaring annual_budget_cents MUST be rejected (400)!
        let (st_no_budget, _) = post_steward(serde_json::json!({
            "funder_hash_hex": sha256_hex(b"osc-matriz-0001"),
            "funder_label": "Observatorio Social Independente",
            "cnpj_root_8": "99887766",
            "funder_kind": "osc",
            "fiscal_year": 2026,
            "contribution_cents": 30_000_000,
            "annual_budget_cents": 1_000_000_000,
            "purpose": "Autodeclaracao inicial sem evento stewardship_budget_approved"
        }))
        .await;
        assert_eq!(st_no_budget, StatusCode::BAD_REQUEST);

        // Anchor annual budget in audit_ledger via `stewardship_budget_approved`
        state
            .oltp
            .append_event(
                "stewardship_budget_approved",
                "stewardship:2026:budget",
                &serde_json::json!({
                    "fiscal_year": 2026,
                    "annual_budget_cents": 1_000_000_000_i64,
                }),
                None,
            )
            .await
            .expect("seed stewardship_budget_approved");

        // 1. Filial 0001 contributes 30M of 1B (3%)
        let (st1, res1) = post_steward(serde_json::json!({
            "funder_hash_hex": sha256_hex(b"osc-matriz-0001"),
            "funder_label": "Observatorio Social Independente",
            "cnpj_root_8": "99887766",
            "funder_kind": "osc",
            "fiscal_year": 2026,
            "contribution_cents": 30_000_000,
            "cumulative_funder_cents": 30_000_000,
            "annual_budget_cents": 1_000_000_000,
            "maintainer_quarantine_months": 48,
            "purpose": "Contrato B2Counterpower espelho ETL"
        }))
        .await;
        assert_eq!(st1, StatusCode::CREATED, "first contribution failed: {res1}");
        assert_eq!(res1["computed_cumulative_funder_cents"], 30_000_000);

        // 2. Filial 0002 (different funder_hash_hex, SAME cnpj_root_8) lies about cumulative=25M
        //    and inflates annual_budget_cents=2B -> MUST be caught & rejected via audit_ledger!
        let (st2_inflate, _) = post_steward(serde_json::json!({
            "funder_hash_hex": sha256_hex(b"osc-filial-0002"),
            "funder_label": "Observatorio Social Filial",
            "cnpj_root_8": "99887766",
            "fiscal_year": 2026,
            "contribution_cents": 25_000_000,
            "cumulative_funder_cents": 25_000_000,
            "annual_budget_cents": 2_000_000_000,
            "purpose": "Tentativa de inflar orcamento anual"
        }))
        .await;
        assert_eq!(st2_inflate, StatusCode::BAD_REQUEST);

        // 3. Filial 0002 with matching 1B budget, lying cumulative=25M -> real sum is 30M+25M=55M > 50M -> 400!
        let (st2_over, _) = post_steward(serde_json::json!({
            "funder_hash_hex": sha256_hex(b"osc-filial-0002"),
            "funder_label": "Observatorio Social Filial",
            "cnpj_root_8": "99887766",
            "fiscal_year": 2026,
            "contribution_cents": 25_000_000,
            "cumulative_funder_cents": 25_000_000,
            "annual_budget_cents": 1_000_000_000,
            "purpose": "Tentativa de subdeclarar acumulado entre filiais do mesmo cnpj_root_8"
        }))
        .await;
        assert_eq!(st2_over, StatusCode::BAD_REQUEST);

        // 4. Hard lock against public contractor cnpj_root_8 in PNCP/QSA (`12345678`)
        let (st_pub_ctr, _) = post_steward(serde_json::json!({
            "funder_hash_hex": sha256_hex(b"fornecedora-pncp"),
            "funder_label": "Instituto Privado Associado",
            "cnpj_root_8": "12345678",
            "fiscal_year": 2026,
            "contribution_cents": 1_000_000,
            "annual_budget_cents": 1_000_000_000,
            "purpose": "Patrocinio"
        }))
        .await;
        assert_eq!(st_pub_ctr, StatusCode::BAD_REQUEST);

        // 5. Hard lock against B2G / party fund / public university / < 36m quarantine
        for bad_payload in [
            serde_json::json!({
                "funder_hash_hex": sha256_hex(b"b2g-univ"),
                "funder_label": "Universidade Federal de Teste",
                "funder_kind": "public_university",
                "fiscal_year": 2026,
                "contribution_cents": 1_000_000,
                "annual_budget_cents": 1_000_000_000,
                "purpose": "Contrato B2G"
            }),
            serde_json::json!({
                "funder_hash_hex": sha256_hex(b"fundo-partidario"),
                "funder_label": "Diretorio Nacional Partido X",
                "funder_kind": "fundo_partidario",
                "fiscal_year": 2026,
                "contribution_cents": 1_000_000,
                "annual_budget_cents": 1_000_000_000,
                "purpose": "Repasse partidario"
            }),
            serde_json::json!({
                "funder_hash_hex": sha256_hex(b"osc-quar"),
                "funder_label": "Instituto Civil B",
                "fiscal_year": 2026,
                "contribution_cents": 1_000_000,
                "annual_budget_cents": 1_000_000_000,
                "maintainer_quarantine_months": 35,
                "purpose": "Aporte com quarentena incompleta"
            }),
        ] {
            let (st_bad, _) = post_steward(bad_payload).await;
            assert_eq!(st_bad, StatusCode::BAD_REQUEST);
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn clientelism_risk_isolates_electoral_cycle_and_pix_individual_amendments() {
        let tmp = std::env::temp_dir().join(format!(
            "capiba_capital_cli_{}_{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let db_path = tmp.join("cli.db");
        let static_dir = tmp.join("static");
        let web_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

        let state = AppState::new(
            db_path.clone(),
            static_dir,
            web_dir,
            String::from("cap-cli-salt"),
            "cap-cli-seed",
        )
        .expect("state");

        {
            let conn = open_connection(&db_path).expect("open db");
            conn.execute_batch(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br-pe-mun', NULL, 'municipality', 'Mun Teste', '2699999', '2026-01-01T00:00:00Z');
                 INSERT INTO policy_domains (code, popular_label, loa_function_code, pilot_priority)
                 VALUES ('saude', 'Saúde', '10', 1) ON CONFLICT DO NOTHING;
                 INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, created_at) VALUES
                    ('au-mun', 'Camara', 'legislative', 'legislative_house', 'municipal', '2026-01-01T00:00:00Z'),
                    ('camara-deputados-br', 'Camara dos Deputados', 'legislative', 'legislative_house', 'federal', '2026-01-01T00:00:00Z');
                 -- 2022 Federal Deputies: competitive (4 equal candidates -> HHI = 2500? Wait: 5 equal -> HHI = 2000 < 2500!)
                 -- 2024 Municipal Mayor: concentrated (1 candidate 100% -> HHI = 10000 >= 2500!)
                 INSERT INTO mandates (id, authority_unit_id, legislative_house_id, holder_name, role_title, term_start, status, election_year, term_status, created_at) VALUES
                    ('m-fed-1', 'au-mun', 'camara-deputados-br', 'Dep 1', 'Deputado(a) Federal', '2023-02-01', 'active', 2022, 'in_office', '2026-01-01T00:00:00Z'),
                    ('m-fed-2', 'au-mun', 'camara-deputados-br', 'Dep 2', 'Deputado(a) Federal', '2023-02-01', 'active', 2022, 'in_office', '2026-01-01T00:00:00Z'),
                    ('m-fed-3', 'au-mun', 'camara-deputados-br', 'Dep 3', 'Deputado(a) Federal', '2023-02-01', 'active', 2022, 'in_office', '2026-01-01T00:00:00Z'),
                    ('m-fed-4', 'au-mun', 'camara-deputados-br', 'Dep 4', 'Deputado(a) Federal', '2023-02-01', 'active', 2022, 'in_office', '2026-01-01T00:00:00Z'),
                    ('m-fed-5', 'au-mun', 'camara-deputados-br', 'Dep 5', 'Deputado(a) Federal', '2023-02-01', 'active', 2022, 'in_office', '2026-01-01T00:00:00Z'),
                    ('m-pref-24', 'au-mun', NULL, 'Prefeito Unico', 'Prefeito(a)', '2025-01-01', 'active', 2024, 'in_office', '2026-01-01T00:00:00Z');
                 INSERT INTO mandate_territory_votes (mandate_id, territory_id, election_year, nominal_votes, vote_share_ppm, source_name) VALUES
                    ('m-fed-1', 'br-pe-mun', 2022, 10000, 200000, 'TSE'),
                    ('m-fed-2', 'br-pe-mun', 2022, 10000, 200000, 'TSE'),
                    ('m-fed-3', 'br-pe-mun', 2022, 10000, 200000, 'TSE'),
                    ('m-fed-4', 'br-pe-mun', 2022, 10000, 200000, 'TSE'),
                    ('m-fed-5', 'br-pe-mun', 2022, 10000, 200000, 'TSE'),
                    ('m-pref-24', 'br-pe-mun', 2024, 90000, 1000000, 'TSE');
                 INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at) VALUES
                    ('br-pe-mun', 'capag_rcl_brl', 10_000_000_000, 'BRL', 2025, 'STN', '2026-01-01T00:00:00Z'),
                    ('br-pe-mun', 'emendas_cgu_pago_brl', 9_000_000_000, 'BRL', 2025, 'CGU', '2026-01-01T00:00:00Z');
                 INSERT INTO parliamentary_amendments (id, mandate_id, territory_id, policy_domain_code, fiscal_year, allocated_cents, paid_cents, purpose, source_name, updated_at) VALUES
                    ('am-bancada', 'm-fed-1', 'br-pe-mun', 'saude', 2025, 20_000_000, 20_000_000, 'Emenda de Bancada Estadual', 'CGU', '2026-01-01T00:00:00Z'),
                    ('am-pix', 'm-fed-1', 'br-pe-mun', 'saude', 2025, 2_000_000, 2_000_000, 'Emenda Individual - Transferencias Especiais', 'TransfereGov', '2026-01-01T00:00:00Z');
                 INSERT INTO fiscal_flow_edges (id, source_node_type, source_node_id, target_node_type, target_node_id, edge_kind, weight_cents, fiscal_year, territory_id, source_name, created_at) VALUES
                    ('fe-op', 'mandate', 'm-fed-1', 'territory', 'br-pe-mun', 'OpaqueGap', 2_000_000, 2025, 'br-pe-mun', 'TransfereGov', '2026-01-01T00:00:00Z');",
            )
            .expect("seed clientelism fixture");
        }

        let out = compute_clientelism_risk_json(&state, "br-pe-mun", Some(2025))
            .await
            .expect("compute clientelism risk");
        // Must select 2022 federal_deputy (HHI = 2000 < 2500), NOT 2024 Prefeito (10000)!
        assert_eq!(out["electoral_cycle_year"], 2022);
        assert_eq!(out["electoral_office_cohort"], "federal_deputy");
        assert_eq!(out["inputs"]["electoral_hhi_10000"], 2000);
        // Must count ONLY Emenda Pix + Individual (2_000_000 = 2% of 100M RCL), NOT Emenda de Bancada (20M) or total emendas_cgu_pago_brl (90M)!
        assert_eq!(out["inputs"]["emendas_pix_plus_individuais_cents"], 2_000_000);
        assert_eq!(out["discretionary_rcl_ratio_ppm"], 20_000);
        assert_eq!(out["high_discretionary_rcl_ratio"], false);
        assert_eq!(out["clientelism_risk_alert"], false);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
