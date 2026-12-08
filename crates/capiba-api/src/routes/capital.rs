#![forbid(unsafe_code)]

//! Capital Traceability routes (PNCP contracts, LOA, parliamentary amendments, QSA alerts)
//! and System 3* (high-value silence queue and field audits).

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use capiba_core::capital::{
    ClientelismRiskInput, HIGH_DISCRETIONARY_AMENDMENT_RCL_PPM, HIGH_ELECTORAL_HHI_10000,
    clientelism_risk_alert, evaluate_clientelism_risk, evaluate_stewardship_funder_cap,
};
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
    LoaQuery, QsaAlertsQuery, StewardshipAccountingReq,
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

async fn compute_clientelism_risk_json(
    state: &AppState,
    territory_id: &str,
    fiscal_year: Option<i64>,
) -> StoreResult<serde_json::Value> {
    let summary = state
        .oltp
        .summarize_fiscal_flow_edges(territory_id, fiscal_year)
        .await?;
    let div_contracts = state
        .oltp
        .list_contracts_with_audit_scoped(None, None, None, Some(territory_id), true)
        .await?;
    let amendments = state
        .oltp
        .list_parliamentary_amendments(Some(territory_id), None, fiscal_year, 500)
        .await?;

    let amendments_cents: i64 = amendments
        .iter()
        .map(|a| a.allocated_cents.max(a.paid_cents).max(0))
        .fold(0_i64, |acc, v| acc.saturating_add(v));

    let db = state.civic_sql_db()?;
    let tid_owned = territory_id.to_owned();
    let (hhi_10000, rcl_cents, emendas_fallback_cents, s3_div_audits) =
        tokio::task::spawn_blocking(move || -> StoreResult<(i64, i64, i64, i64)> {
            let latest_elec_yr = db
                .query_opt(
                    "SELECT MAX(election_year) FROM mandate_territory_votes WHERE territory_id = ?1",
                    &[SqlParam::from(tid_owned.as_str())],
                )?
                .and_then(|r| r.get_opt_i64(0).ok().flatten());
            let hhi = if let Some(yr) = latest_elec_yr {
                let rows = db.query_rows(
                    "SELECT nominal_votes, vote_share_ppm FROM mandate_territory_votes
                     WHERE territory_id = ?1 AND election_year = ?2",
                    &[SqlParam::from(tid_owned.as_str()), SqlParam::from(yr)],
                )?;
                let mut votes: Vec<i128> = Vec::with_capacity(rows.len());
                let mut shares: Vec<i128> = Vec::with_capacity(rows.len());
                for r in rows {
                    votes.push(i128::from(r.get_i64(0)?.max(0)));
                    shares.push(i128::from(r.get_i64(1)?.max(0)));
                }
                let total_votes: i128 = votes.iter().copied().sum();
                if total_votes > 0 {
                    let sum_sq: i128 = votes.iter().map(|&v| v * v).sum();
                    let hhi_val = (sum_sq * 10_000_i128) / (total_votes * total_votes);
                    i64::try_from(hhi_val.clamp(0, 10_000)).unwrap_or(10_000)
                } else {
                    let sum_share_sq: i128 = shares.iter().map(|&s| s * s).sum();
                    let hhi_val = sum_share_sq / 100_000_000_i128;
                    i64::try_from(hhi_val.clamp(0, 10_000)).unwrap_or(0)
                }
            } else {
                0
            };

            let rcl_x10k = db
                .query_opt(
                    "SELECT metric_value_x10000 FROM territory_indicators
                     WHERE territory_id = ?1 AND metric_key = 'capag_rcl_brl'
                     ORDER BY reference_year DESC LIMIT 1",
                    &[SqlParam::from(tid_owned.as_str())],
                )?
                .and_then(|r| r.get_i64(0).ok())
                .unwrap_or(0);
            let rcl_cents = (i128::from(rcl_x10k.max(0)) / 100_i128)
                .try_into()
                .unwrap_or(i64::MAX);

            let em_x10k = db
                .query_opt(
                    "SELECT metric_value_x10000 FROM territory_indicators
                     WHERE territory_id = ?1 AND metric_key = 'emendas_cgu_pago_brl'
                     ORDER BY reference_year DESC LIMIT 1",
                    &[SqlParam::from(tid_owned.as_str())],
                )?
                .and_then(|r| r.get_i64(0).ok())
                .unwrap_or(0);
            let em_cents = (i128::from(em_x10k.max(0)) / 100_i128)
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

            Ok((hhi, rcl_cents, em_cents, s3_cnt))
        })
        .await
        .map_err(|e| StoreError::BadRequest(format!("Erro ao calcular risco de clientelismo: {e}")))??;

    let emendas_cents = if amendments_cents > 0 {
        amendments_cents
    } else {
        emendas_fallback_cents
    };
    let has_opaque_gap = summary.opaque_gap_edges > 0;
    let has_s3star_divergence = s3_div_audits > 0 || !div_contracts.is_empty();

    let input = ClientelismRiskInput {
        electoral_hhi_10000: hhi_10000,
        emendas_pix_plus_individuais_cents: emendas_cents,
        rcl_cents,
        has_opaque_gap,
        has_s3star_divergence,
    };
    let assessment = evaluate_clientelism_risk(input);
    let alert_flag = clientelism_risk_alert(input);
    let (ratio_ppm, ratio_status) = match assessment.discretionary_rcl_ratio_ppm {
        CoddValue::Known(v) => (Some(v), "known"),
        CoddValue::ApplicableUnknown => (None, "applicable_unknown"),
        CoddValue::Inapplicable => (None, "inapplicable"),
        CoddValue::NotAskable => (None, "not_askable"),
    };

    Ok(serde_json::json!({
        "territory_id": territory_id,
        "fiscal_year": fiscal_year,
        "clientelism_risk_alert": alert_flag,
        "high_electoral_hhi": assessment.high_electoral_hhi,
        "high_discretionary_rcl_ratio": assessment.high_discretionary_rcl_ratio,
        "has_opaque_gap_or_s3star": assessment.has_opaque_gap_or_s3star,
        "discretionary_rcl_ratio_ppm": ratio_ppm,
        "discretionary_rcl_ratio_status": ratio_status,
        "inputs": {
            "electoral_hhi_10000": hhi_10000,
            "emendas_pix_plus_individuais_cents": emendas_cents,
            "rcl_cents": rcl_cents,
            "has_opaque_gap": has_opaque_gap,
            "has_s3star_divergence": has_s3star_divergence,
            "opaque_gap_edges_count": summary.opaque_gap_edges,
        },
        "thresholds": {
            "min_hhi_10000": HIGH_ELECTORAL_HHI_10000,
            "min_discretionary_rcl_ratio_ppm": HIGH_DISCRETIONARY_AMENDMENT_RCL_PPM,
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

/// `POST /api/stewardship/accounting`: records an immutable zero-PII stewardship accounting entry
/// enforcing Cláusula Pétrea I (`<= 5%` cumulative annual cap per funder).
pub async fn record_stewardship_accounting_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<StewardshipAccountingReq>,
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
    if body.contribution_cents <= 0
        || body.cumulative_funder_cents < body.contribution_cents
        || body.annual_budget_cents <= 0
    {
        return Err(StoreError::BadRequest(String::from(
            "Valores inválidos para contribuição, acumulado do financiador ou orçamento anual.",
        ))
        .into());
    }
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
        body.cumulative_funder_cents,
        body.annual_budget_cents,
    );
    if state.identity_store.is_some() {
        authorize_operator_or_citizen_async(
            &state,
            &headers,
            !state.operator_public_keys_hex.is_empty(),
            body.nonce.as_deref(),
            body.signature_hex.as_deref(),
            "stewardship-accounting",
            auth_msg.as_bytes(),
        )
        .await?;
    } else if !has_operator_headers(&headers)
        || verify_operator_headers_async(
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
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Assinatura de operador obrigatória nesta configuração de nó."),
        }
        .into());
    }

    let check = evaluate_stewardship_funder_cap(
        body.cumulative_funder_cents,
        body.annual_budget_cents,
    )
    .ok_or_else(|| {
        StoreError::BadRequest(String::from(
            "Falha ao avaliar teto da Cláusula Pétrea I sobre orçamento anual.",
        ))
    })?;
    if check.exceeds_cap {
        return Err(StoreError::BadRequest(format!(
            "Cláusula Pétrea I violada: participação do financiador atingiria {} ppm ({:.2}%), acima do teto máximo de {} ppm (5.00%).",
            check.funder_share_ppm,
            f64::from(check.funder_share_ppm as i32) / 10_000.0,
            check.max_allowed_ppm,
        ))
        .into());
    }

    let entity_id = format!("stewardship:{}:{}", body.fiscal_year, &funder_hash_hex[..16]);
    let payload = serde_json::json!({
        "funder_hash_hex": funder_hash_hex,
        "funder_label": funder_label,
        "fiscal_year": body.fiscal_year,
        "contribution_cents": body.contribution_cents,
        "cumulative_funder_cents": body.cumulative_funder_cents,
        "annual_budget_cents": body.annual_budget_cents,
        "funder_share_ppm": check.funder_share_ppm,
        "max_allowed_ppm": check.max_allowed_ppm,
        "clausula_petrea_compliant": true,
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
            "ledger_entry": LedgerEventApiOut::from(entry),
        })),
    ))
}
