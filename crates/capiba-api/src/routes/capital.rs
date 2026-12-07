#![forbid(unsafe_code)]

//! Rotas de Rastreabilidade do Capital (contratos PNCP, LOA, emendas parlamentares, alertas QSA)
//! e Sistema 3* (fila de silêncio de alto valor e vistorias presenciais).

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use capiba_core::sha256::sha256_hex;
use capiba_store::auth_repo::{
    current_epoch_day, verify_territorial_eligibility_pass_against_trusted,
};
use capiba_store::capital_repo::{
    ContractAuditOut, ContractTailQuantilesOut, EquivocationCertificateOut, LoaExecutionOut,
    ParliamentaryAmendmentOut, QsaRiskAlertOut, RecordFieldAuditInput,
    build_contract_tail_quantiles_from_indicators, extract_contract_year, s3star_action_scope,
    select_primary_tail_quantiles,
};
use capiba_store::error::StoreError;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::Deserialize;

use crate::dto::{
    AmendmentsQuery, AuditQueueQuery, EquivocationsQuery, FieldAuditReq, LedgerEventApiOut,
    LoaQuery, QsaAlertsQuery,
};
use crate::error::ApiResult;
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
