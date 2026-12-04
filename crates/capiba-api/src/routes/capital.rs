#![forbid(unsafe_code)]

//! Rotas de Rastreabilidade do Capital (contratos PNCP, LOA, emendas parlamentares, alertas QSA)
//! e Sistema 3* (fila de silêncio de alto valor e vistorias presenciais).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use capiba_core::sha256::sha256_hex;
use capiba_store::auth_repo::{
    check_territory_eligibility, current_epoch_day,
    verify_territorial_eligibility_pass_against_trusted,
};
use capiba_store::capital_repo::{
    ContractAuditOut, EquivocationCertificateOut, LoaExecutionOut, ParliamentaryAmendmentOut,
    QsaRiskAlertOut, RecordFieldAuditInput, evaluate_qsa_risk_alerts, get_loa_execution,
    get_silent_high_value_audit_queue_scoped, list_contracts_with_audit_scoped,
    list_equivocation_certificates, list_parliamentary_amendments,
    record_s3star_field_audit_or_quorum,
};
use capiba_store::db::Connection;
use capiba_store::error::StoreError;
use capiba_store::pqc::consume_capability;
use chrono::{DateTime, Duration as ChronoDuration, Utc};

use crate::dto::{
    AmendmentsQuery, AuditQueueQuery, ContractsQuery, EquivocationsQuery, FieldAuditReq,
    LedgerEventApiOut, LoaQuery, QsaAlertsQuery,
};
use crate::error::ApiResult;
use crate::security::{
    authorize_operator_or_citizen, has_operator_headers, header_str, verify_operator_headers,
};
use crate::state::{AppState, extract_session_token, require_citizen_sync, run_db, run_dual_db};
use crate::sync::emit_consumed_capability_outbox_event;

pub async fn capital_contracts_handler(
    State(state): State<AppState>,
    Query(q): Query<ContractsQuery>,
) -> ApiResult<Json<Vec<ContractAuditOut>>> {
    let items = run_db(&state, move |conn| {
        let mut results = list_contracts_with_audit_scoped(
            conn,
            q.contractor_id.as_deref(),
            q.authority_unit_id.as_deref(),
            q.policy_domain_code.as_deref(),
            q.territory_id.as_deref(),
            q.divergence_only,
        )?;
        if results.is_empty()
            && let Some(ref tid) = q.territory_id
        {
            let mun_ancestor: Option<String> = conn
                .query_row(
                    "WITH RECURSIVE anc(id, parent_id, level) AS (
                        SELECT id, parent_id, level FROM territories WHERE id = ?1
                        UNION ALL
                        SELECT t.id, t.parent_id, t.level
                        FROM territories t
                        JOIN anc a ON t.id = a.parent_id
                    )
                    SELECT id FROM anc WHERE level = 'municipality' LIMIT 1",
                    [tid],
                    |r| r.get(0),
                )
                .ok();
            if let Some(ref mid) = mun_ancestor
                && mid != tid
            {
                results = list_contracts_with_audit_scoped(
                    conn,
                    q.contractor_id.as_deref(),
                    q.authority_unit_id.as_deref(),
                    q.policy_domain_code.as_deref(),
                    Some(mid.as_str()),
                    q.divergence_only,
                )?;
            }
        }
        Ok(results)
    })
    .await?;
    Ok(Json(items))
}

pub async fn capital_loa_handler(
    State(state): State<AppState>,
    Query(q): Query<LoaQuery>,
) -> ApiResult<Json<Vec<LoaExecutionOut>>> {
    let items = run_db(&state, move |conn| {
        get_loa_execution(
            conn,
            q.territory_id.as_deref(),
            q.policy_domain_code.as_deref(),
            q.fiscal_year,
        )
    })
    .await?;
    Ok(Json(items))
}

pub async fn capital_amendments_handler(
    State(state): State<AppState>,
    Query(q): Query<AmendmentsQuery>,
) -> ApiResult<Json<Vec<ParliamentaryAmendmentOut>>> {
    let items = run_db(&state, move |conn| {
        list_parliamentary_amendments(
            conn,
            q.territory_id.as_deref(),
            q.policy_domain_code.as_deref(),
            q.fiscal_year,
            q.limit,
        )
    })
    .await?;
    Ok(Json(items))
}

pub async fn capital_qsa_alerts_handler(
    State(state): State<AppState>,
    Query(q): Query<QsaAlertsQuery>,
) -> ApiResult<Json<Vec<QsaRiskAlertOut>>> {
    let items = run_db(&state, move |conn| {
        evaluate_qsa_risk_alerts(conn, q.territory_id.as_deref())
    })
    .await?;
    Ok(Json(items))
}

pub async fn capital_equivocations_handler(
    State(state): State<AppState>,
    Query(q): Query<EquivocationsQuery>,
) -> ApiResult<Json<Vec<EquivocationCertificateOut>>> {
    let items = run_db(&state, move |conn| {
        list_equivocation_certificates(
            conn,
            q.entity_type.as_deref(),
            q.entity_id.as_deref(),
            q.territory_id.as_deref(),
        )
    })
    .await?;
    Ok(Json(items))
}

pub async fn audit_silent_queue_handler(
    State(state): State<AppState>,
    Query(q): Query<AuditQueueQuery>,
) -> ApiResult<Json<Vec<ContractAuditOut>>> {
    let limit = q.limit.clamp(1, 50);
    let items = run_db(&state, move |conn| {
        get_silent_high_value_audit_queue_scoped(conn, None, q.territory_id.as_deref(), limit)
    })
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
    let kp = Arc::clone(&state.keypair);
    let op_keys = state.operator_public_keys_hex.clone();
    let trusted_pks = state.trusted_idp_pubkeys.clone();
    let node_id = state.node_id.clone();
    let ed_seed = state.ed_signing_seed_bytes;
    let org_opt = body
        .community_org_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let can_avoid_identity_db = (org_opt.is_none() && body.eligibility_pass.is_some())
        || (org_opt.is_some() && has_operator_headers(&headers));

    let execute_audit = move |id_conn_opt: Option<&Connection>, pub_conn: &mut Connection| {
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

        if org_opt.is_none() {
            if let Some(ref pass) = body.eligibility_pass {
                let local_pk = kp.public_key_info();
                if !verify_territorial_eligibility_pass_against_trusted(&local_pk, &trusted_pks, pass)
                {
                    return Err(StoreError::Auth {
                        status: 401,
                        message: String::from("Passe territorial efêmero inválido."),
                    });
                }
                if (pass.epoch_day - current_epoch_day()).abs() > 1 {
                    return Err(StoreError::Auth {
                        status: 401,
                        message: String::from("Passe territorial efêmero expirado."),
                    });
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
                    });
                }
                let ephem = pass.ephemeral_pubkey_hex.trim().to_ascii_lowercase();
                if let Some(ref provided) = actor_pk
                    && provided != &ephem
                {
                    return Err(StoreError::Auth {
                        status: 401,
                        message: String::from(
                            "actor_pubkey_hex não corresponde ao passe territorial.",
                        ),
                    });
                }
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
                if !consume_capability(pub_conn, &cap_id, &expires_at)? {
                    return Err(StoreError::Auth {
                        status: 401,
                        message: String::from("Nonce S3* já utilizado (replay bloqueado)."),
                    });
                }
                let _ = emit_consumed_capability_outbox_event(
                    pub_conn,
                    &node_id,
                    &ed_seed,
                    &cap_id,
                    &expires_at,
                )?;
                if actor_pk.is_none() {
                    actor_pk = Some(ephem);
                }
            } else {
                let id_conn = id_conn_opt.ok_or_else(|| StoreError::Auth {
                    status: 403,
                    message: String::from("Sessão cidadã indisponível neste papel de nó."),
                })?;
                let citizen = require_citizen_sync(id_conn, token.as_deref())?;
                let elig = check_territory_eligibility(
                    id_conn,
                    pub_conn,
                    &citizen,
                    &body.territory_id,
                )?;
                if !elig.allowed {
                    return Err(StoreError::TerritoryNotEligible {
                        detail: elig.reason,
                        home_territory_id: citizen.home_territory_id,
                        home_rpa_id: citizen.home_rpa_id,
                        target_territory_id: body.territory_id.clone(),
                    });
                }
            }
        } else {
            let op_msg = format!(
                "capiba:s3star-osc:v1|{}|{}|{}",
                body.territory_id,
                org_opt.as_deref().unwrap_or(""),
                nonce.as_deref().unwrap_or("")
            );
            if let Some(id_conn) = id_conn_opt {
                authorize_operator_or_citizen(
                    id_conn,
                    pub_conn,
                    &headers,
                    &op_keys,
                    !op_keys.is_empty(),
                    nonce.as_deref(),
                    actor_sig.as_deref(),
                    "s3star-osc",
                    op_msg.as_bytes(),
                )?;
            } else if verify_operator_headers(
                pub_conn,
                &headers,
                &op_keys,
                nonce.as_deref(),
                actor_sig.as_deref(),
                "s3star-osc",
                op_msg.as_bytes(),
            )?
            .is_none()
            {
                return Err(StoreError::Auth {
                    status: 401,
                    message: String::from("Assinatura de operador obrigatória neste papel de nó."),
                });
            }
        }

        record_s3star_field_audit_or_quorum(
            pub_conn,
            &RecordFieldAuditInput {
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
            },
        )
    };

    let out = if can_avoid_identity_db {
        run_db(&state, move |pub_conn| execute_audit(None, pub_conn)).await?
    } else {
        run_dual_db(&state, move |id_conn, pub_conn| {
            execute_audit(Some(id_conn), pub_conn)
        })
        .await?
    };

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
        }
        Ok((StatusCode::CREATED, Json(body_val)))
    } else {
        let body_val = serde_json::json!({
            "sealed": false,
            "quorum_count": out.quorum_count,
            "quorum_required": out.quorum_required,
            "audit_id": serde_json::Value::Null,
            "message": format!(
                "Testemunho S3* registrado ({}/{} testemunhas independentes).",
                out.quorum_count, out.quorum_required
            ),
        });
        Ok((StatusCode::ACCEPTED, Json(body_val)))
    }
}
