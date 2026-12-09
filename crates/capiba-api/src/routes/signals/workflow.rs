#![forbid(unsafe_code)]

//! Anti-cosmetic resolution workflow handlers: authority response, community contestation,
//! escalation, confirmation, reopen (`REOPEN_LOG`), and append-only retraction.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::Json;
use axum::extract::{Path as AxumPath, State};
use axum::http::HeaderMap;
use capiba_core::cpf::pseudonymize_actor;
use capiba_core::sha256::sha256_hex;
use capiba_store::algedonia_repo::{
    CommunityAttestationInput, ReopenSignalInput, RetractSignalInput,
};
use capiba_store::auth_repo::{
    TerritorialEligibilityPass, current_epoch_day,
    verify_territorial_eligibility_pass_against_trusted,
};
use capiba_store::error::StoreError;
use capiba_store::pqc::verify_ed25519_strict_hex;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde_json::Value;

use crate::dto::{
    AuthorityResponseReq, ConfirmResolutionReq, ContestResponseReq, EscalateReq, LedgerEventApiOut,
    ReopenSignalReq, RetractSignalReq,
};
use crate::error::{ApiError, ApiResult};
use crate::security::{
    authorize_operator_or_citizen_async, has_operator_headers, header_str,
    require_scoped_pass_nullifier, verify_and_consume_ephemeral_pass_async,
    verify_operator_headers_async,
};
use crate::state::{AppState, extract_session_token, require_citizen_async};

use super::{MediatedAuthChallenge, unix_now_secs_u64, verify_mediated_entity_ed25519};

pub(super) fn extract_authority_pubkeys(channels: &Value) -> Vec<String> {
    let mut keys = Vec::new();
    for field in [
        "public_key_hex",
        "ed25519_public_key_hex",
        "ed25519_pubkey_hex",
        "public_key_pem",
    ] {
        if let Some(s) = channels.get(field).and_then(Value::as_str) {
            let clean = s.trim().to_ascii_lowercase();
            if clean.len() == 64 && clean.chars().all(|c| c.is_ascii_hexdigit()) {
                keys.push(clean);
            }
        }
    }
    keys
}

pub async fn respond_signal_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(signal_id): AxumPath<String>,
    Json(body): Json<AuthorityResponseReq>,
) -> ApiResult<Json<LedgerEventApiOut>> {
    let token = extract_session_token(&headers);
    let nonce = body
        .nonce
        .clone()
        .or_else(|| header_str(&headers, "x-capiba-nonce"));
    let body_sig = body.signature_hex.clone();
    let outbox_ctx = state.outbox_ctx();

    let channels = state
        .oltp
        .get_authority_channels(&body.authority_unit_id)
        .await?
        .ok_or_else(|| {
            StoreError::NotFound(format!("Autoridade inexistente: {}", body.authority_unit_id))
        })?;

    let canonical_msg = format!(
        "capiba:respond:v1|{}|{}|{}",
        signal_id,
        body.authority_unit_id,
        nonce.as_deref().unwrap_or("")
    );

    let auth_pk_hdr = header_str(&headers, "x-capiba-pubkey");
    let auth_sig_hdr = header_str(&headers, "x-capiba-signature").or_else(|| body_sig.clone());

    let req_response_kind = body
        .response_kind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(rk) = req_response_kind
        && !matches!(rk, "protocol_only" | "substantive_response")
    {
        return Err(StoreError::BadRequest(String::from(
            "response_kind deve ser 'protocol_only' ou 'substantive_response'.",
        ))
        .into());
    }

    let (verified_by_authority, is_authenticated_authority_or_operator) =
        if let Some(pk_raw) = auth_pk_hdr {
            let pk_norm = pk_raw.to_ascii_lowercase();
            let registered = extract_authority_pubkeys(&channels);
            if !registered.iter().any(|k| k == &pk_norm) {
                return Err(StoreError::Auth {
                    status: 403,
                    message: String::from(
                        "Chave pública informada não corresponde à autoridade registrada.",
                    ),
                }
                .into());
            }
            let nonce_val = nonce
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| StoreError::Auth {
                    status: 401,
                    message: String::from(
                        "Nonce obrigatório (x-capiba-nonce) para resposta da autoridade.",
                    ),
                })?;
            let sig_val = auth_sig_hdr
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| StoreError::Auth {
                    status: 401,
                    message: String::from("Assinatura Ed25519 da autoridade ausente."),
                })?;
            if !verify_ed25519_strict_hex(&pk_norm, canonical_msg.as_bytes(), sig_val) {
                return Err(StoreError::Auth {
                    status: 401,
                    message: String::from("Assinatura Ed25519 da autoridade inválida."),
                }
                .into());
            }
            let cap_id = sha256_hex(
                format!("respond-auth|{signal_id}|{pk_norm}|{nonce_val}").as_bytes(),
            );
            let expires_at = (Utc::now() + ChronoDuration::hours(24)).to_rfc3339();
            if !state
                .oltp
                .consume_capability(&cap_id, &expires_at, Some(&outbox_ctx))
                .await?
            {
                return Err(StoreError::Auth {
                    status: 401,
                    message: String::from("Nonce de resposta já utilizado (replay bloqueado)."),
                }
                .into());
            }
            (true, true)
        } else if verify_operator_headers_async(
            &state,
            &headers,
            nonce.as_deref(),
            body_sig.as_deref(),
            "respond",
            canonical_msg.as_bytes(),
        )
        .await?
        .is_some()
        {
            (body.verified_by_authority, true)
        } else {
            let _citizen = require_citizen_async(&state, token.as_deref()).await?;
            let proto_url = body
                .official_protocol_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let proto_ref = body
                .official_protocol_ref
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());

            if let Some(url) = proto_url
                && !capiba_etl::fase2::is_official_brazilian_domain(url)
            {
                return Err(StoreError::Auth {
                    status: 403,
                    message: String::from(
                        "official_protocol_url rejeitada: exige domínio oficial (.gov.br, .mp.br, .tc.br, .leg.br, .jus.br, .def.br).",
                    ),
                }
                .into());
            }

            let authority_has_official_domain = channels
                .get("dominio_validado")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || channels
                    .as_object()
                    .map(|obj| {
                        obj.values().any(|v| {
                            v.as_str()
                                .is_some_and(capiba_etl::fase2::is_official_brazilian_domain)
                        })
                    })
                    .unwrap_or(false);

            let has_verified_protocol = proto_url
                .is_some_and(capiba_etl::fase2::is_official_brazilian_domain)
                || proto_ref.is_some_and(capiba_etl::fase2::is_official_brazilian_domain)
                || (proto_ref.is_some() && authority_has_official_domain);

            if !has_verified_protocol {
                return Err(StoreError::Auth {
                    status: 403,
                    message: String::from(
                        "Resposta oficial requer assinatura Ed25519 da autoridade/operador ou referência de protocolo oficial verificada (.gov.br/.mp.br/.tc.br).",
                    ),
                }
                .into());
            }
            (false, false)
        };

    let explicit_ev = body
        .evidence_hash
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if req_response_kind == Some("protocol_only") && explicit_ev.is_some() {
        return Err(StoreError::BadRequest(String::from(
            "response_kind='protocol_only' não aceita evidence_hash; use 'substantive_response'.",
        ))
        .into());
    }
    let effective_evidence_hash: Option<String> = if !is_authenticated_authority_or_operator {
        if req_response_kind == Some("substantive_response") || explicit_ev.is_some() {
            return Err(StoreError::Auth {
                status: 403,
                message: String::from(
                    "Resposta substantiva que altera o SLA exige assinatura Ed25519 da autoridade ou operador; sessões cidadãs registram apenas 'protocol_only'.",
                ),
            }
            .into());
        }
        None
    } else {
        let ev = if req_response_kind == Some("protocol_only") {
            None
        } else {
            explicit_ev
        };
        if req_response_kind == Some("substantive_response") && ev.is_none() {
            return Err(StoreError::BadRequest(String::from(
                "response_kind='substantive_response' exige evidence_hash SHA-256 (64 hex).",
            ))
            .into());
        }
        ev
    };

    let entry = state
        .oltp
        .record_authority_response(
            &signal_id,
            &body.authority_unit_id,
            &body.summary,
            effective_evidence_hash.as_deref(),
            verified_by_authority,
            Some(&outbox_ctx),
        )
        .await?;
    Ok(Json(entry.into()))
}

#[allow(clippy::too_many_arguments)]
async fn run_community_contest_or_confirm(
    state: &AppState,
    headers: &HeaderMap,
    signal_id: &str,
    action_kind: &str,
    community_org_id: Option<&str>,
    contested_authority_id: Option<&str>,
    summary: &str,
    evidence_hash: Option<&str>,
    actor_pubkey_hex: Option<&str>,
    actor_signature_hex: Option<&str>,
    eligibility_pass: Option<&TerritorialEligibilityPass>,
    nonce: Option<&str>,
) -> capiba_store::error::StoreResult<Value> {
    let outbox_ctx = state.outbox_ctx();
    let org_opt = community_org_id
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let pk_opt = actor_pubkey_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let sig_opt = actor_signature_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    if eligibility_pass.is_some() || (pk_opt.is_some() && sig_opt.is_some()) || org_opt.is_none() {
        let sig_ctx = state.oltp.get_signal_routing_context(signal_id).await?;
        let sig_territory = sig_ctx.territory_id;
        let reporter_hash = sig_ctx.reporter_pseudonym_hash;
        let attest_scope = format!("attest:{signal_id}");

        let (resolved_pk, action_nullifier, actor_pep_declared) =
            if let Some(pass) = eligibility_pass {
                let local_pk = state.keypair.public_key_info();
                if !verify_territorial_eligibility_pass_against_trusted(
                    &local_pk,
                    &state.trusted_idp_pubkeys,
                    pass,
                ) {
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
                if pass.territory_id != sig_territory {
                    return Err(StoreError::TerritoryNotEligible {
                        detail: format!(
                            "Passe territorial emitido para '{}' não autoriza '{}'.",
                            pass.territory_id, sig_territory
                        ),
                        home_territory_id: pass.territory_id.clone(),
                        home_rpa_id: None,
                        target_territory_id: sig_territory.clone(),
                    });
                }
                let ephem = pass.ephemeral_pubkey_hex.trim().to_ascii_lowercase();
                if let Some(ref provided_pk) = pk_opt
                    && provided_pk != &ephem
                {
                    return Err(StoreError::Auth {
                        status: 401,
                        message: String::from(
                            "actor_pubkey_hex não corresponde à chave do passe territorial.",
                        ),
                    });
                }
                let ephem_territory_hash =
                    sha256_hex(format!("{ephem}:{sig_territory}").as_bytes());
                if ephem_territory_hash == reporter_hash {
                    return Err(StoreError::Conflict(String::from(
                        "Auto-testemunho do autor original é proibido.",
                    )));
                }
                let nullifier = require_scoped_pass_nullifier(pass, &attest_scope)?;
                let nonce_val = nonce
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| StoreError::Auth {
                        status: 401,
                        message: String::from("Nonce obrigatório para atestação com passe efêmero."),
                    })?;
                let cap_id = sha256_hex(
                    format!("attestation:{action_kind}|{signal_id}|{ephem}|{nonce_val}")
                        .as_bytes(),
                );
                let exp_ts = (pass.epoch_day.saturating_add(2)).saturating_mul(86_400);
                let expires_at = DateTime::from_timestamp(exp_ts, 0)
                    .unwrap_or_else(|| Utc::now() + ChronoDuration::hours(48))
                    .to_rfc3339();
                if !state
                    .oltp
                    .consume_capability(&cap_id, &expires_at, Some(&outbox_ctx))
                    .await?
                {
                    return Err(StoreError::Auth {
                        status: 401,
                        message: String::from("Nonce de atestação já utilizado (replay bloqueado)."),
                    });
                }
                (ephem, Some(nullifier), pass.actor_pep_declared)
            } else {
                let token = extract_session_token(headers);
                let citizen = require_citizen_async(state, token.as_deref()).await?;
                let pep_declared = citizen.is_publicly_exposed();
                let id_store = state.require_identity_store()?;
                let elig = id_store
                    .check_territory_eligibility(&citizen, &sig_territory)
                    .await?;
                if !elig.allowed {
                    return Err(StoreError::TerritoryNotEligible {
                        detail: elig.reason,
                        home_territory_id: citizen.home_territory_id,
                        home_rpa_id: citizen.home_rpa_id,
                        target_territory_id: sig_territory,
                    });
                }
                let session_author_hash =
                    pseudonymize_actor(&format!("acct:{}", citizen.id), &sig_territory, &state.salt);
                if session_author_hash == reporter_hash {
                    return Err(StoreError::Conflict(String::from(
                        "Auto-testemunho do autor original é proibido.",
                    )));
                }
                let nullifier = state.keypair.derive_action_nullifier_with_pepper(
                    state.nullifier_pepper(),
                    &citizen.id,
                    &attest_scope,
                );
                let pk = pk_opt.ok_or_else(|| {
                    StoreError::BadRequest(String::from(
                        "Informe actor_pubkey_hex e actor_signature_hex (ou community_org_id).",
                    ))
                })?;
                (pk, Some(nullifier), pep_declared)
            };

        let actor_sig = sig_opt.ok_or_else(|| StoreError::Auth {
            status: 401,
            message: String::from("Assinatura Ed25519 da testemunha obrigatória."),
        })?;
        let ephem_territory_hash = sha256_hex(format!("{resolved_pk}:{sig_territory}").as_bytes());
        if ephem_territory_hash == reporter_hash {
            return Err(StoreError::Conflict(String::from(
                "Auto-testemunho do autor original é proibido.",
            )));
        }
        let receipt = state
            .oltp
            .submit_community_attestation(
                &CommunityAttestationInput {
                    signal_id: signal_id.to_owned(),
                    action_kind: action_kind.to_owned(),
                    contested_authority_id: contested_authority_id.map(str::to_owned),
                    actor_pubkey_hex: resolved_pk,
                    actor_signature_hex: actor_sig,
                    summary: summary.to_owned(),
                    evidence_hash: evidence_hash.map(str::to_owned),
                    action_nullifier,
                    actor_pep_declared,
                },
                Some(&outbox_ctx),
            )
            .await?;
        Ok(serde_json::to_value(receipt)?)
    } else {
        let org_id = org_opt.unwrap_or("");
        let op_msg = format!(
            "capiba:osc-{action_kind}:v1|{}|{}|{}",
            signal_id,
            org_id,
            nonce.unwrap_or("")
        );
        let (profile, _pk_norm) = verify_mediated_entity_ed25519(
            state,
            headers,
            MediatedAuthChallenge {
                entity_id: org_id,
                body_pk: actor_pubkey_hex,
                nonce,
                sig_hex: actor_signature_hex,
                cap_prefix: if action_kind == "contest" {
                    "osc-contest"
                } else {
                    "osc-confirm"
                },
                canonical_msg: op_msg.as_bytes(),
            },
        )
        .await
        .map_err(|e| e.0)?;
        let eff_org_id = profile.entity_id.as_str();

        let entry = if action_kind == "contest" {
            let contested = contested_authority_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    StoreError::BadRequest(String::from(
                        "contested_authority_id obrigatório para contestação via OSC.",
                    ))
                })?;
            state
                .oltp
                .contest_authority_response(
                    signal_id,
                    eff_org_id,
                    contested,
                    summary,
                    evidence_hash,
                    Some(&outbox_ctx),
                )
                .await?
        } else {
            state
                .oltp
                .confirm_community_resolution(
                    signal_id,
                    eff_org_id,
                    summary,
                    evidence_hash,
                    Some(&outbox_ctx),
                )
                .await?
        };
        let mut out = serde_json::to_value(LedgerEventApiOut::from(entry))?;
        if let Some(obj) = out.as_object_mut() {
            let is_pending_quorum = obj
                .get("event_type")
                .and_then(|v| v.as_str())
                .is_some_and(|et| et == "resolution_confirm_quorum_pending");
            let channels_n = obj
                .get("payload")
                .and_then(|p| p.get("quorum_count"))
                .and_then(|v| v.as_u64())
                .unwrap_or(if is_pending_quorum { 1 } else { 2 });
            obj.insert(
                String::from("single_channel_j1_diagnostic"),
                serde_json::Value::Bool(channels_n < 2),
            );
            obj.insert(
                String::from("independent_channels_n"),
                serde_json::json!(channels_n),
            );
        }
        Ok(out)
    }
}

pub async fn contest_signal_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(signal_id): AxumPath<String>,
    Json(body): Json<ContestResponseReq>,
) -> ApiResult<Json<Value>> {
    let nonce = body
        .nonce
        .clone()
        .or_else(|| header_str(&headers, "x-capiba-nonce"));
    let out = run_community_contest_or_confirm(
        &state,
        &headers,
        &signal_id,
        "contest",
        body.community_org_id.as_deref(),
        body.contested_authority_id.as_deref(),
        &body.summary,
        body.evidence_hash.as_deref(),
        body.actor_pubkey_hex.as_deref(),
        body.actor_signature_hex.as_deref(),
        body.eligibility_pass.as_ref(),
        nonce.as_deref(),
    )
    .await?;
    Ok(Json(out))
}

pub async fn escalate_signal_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(signal_id): AxumPath<String>,
    Json(body): Json<EscalateReq>,
) -> ApiResult<Json<LedgerEventApiOut>> {
    let nonce = body
        .nonce
        .clone()
        .or_else(|| header_str(&headers, "x-capiba-nonce"));
    let sig_hex = body
        .signature_hex
        .clone()
        .or_else(|| header_str(&headers, "x-capiba-signature"));
    let sig_ctx = state.oltp.get_signal_routing_context(&signal_id).await?;
    let sig_territory = sig_ctx.territory_id;

    let msg = format!(
        "capiba:escalate:v1|{}|{}",
        signal_id,
        nonce.as_deref().unwrap_or("")
    );

    if let Some(ref pass) = body.eligibility_pass {
        let _ephem_pk = verify_and_consume_ephemeral_pass_async(
            &state,
            pass,
            &sig_territory,
            nonce.as_deref(),
            sig_hex.as_deref(),
            "escalate",
            msg.as_bytes(),
        )
        .await?;
    } else if !state.role.has_identity_db() && has_operator_headers(&headers) {
        if verify_operator_headers_async(
            &state,
            &headers,
            nonce.as_deref(),
            sig_hex.as_deref(),
            "escalate",
            msg.as_bytes(),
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
    } else {
        authorize_operator_or_citizen_async(
            &state,
            &headers,
            false,
            nonce.as_deref(),
            sig_hex.as_deref(),
            "escalate",
            msg.as_bytes(),
        )
        .await?;
    }

    let outbox_ctx = state.outbox_ctx();
    let entry = state
        .oltp
        .escalate_overdue_signal(&signal_id, &body.summary, Some(&outbox_ctx))
        .await?;
    Ok(Json(entry.into()))
}

pub async fn confirm_resolution_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(signal_id): AxumPath<String>,
    Json(body): Json<ConfirmResolutionReq>,
) -> ApiResult<Json<Value>> {
    let nonce = body
        .nonce
        .clone()
        .or_else(|| header_str(&headers, "x-capiba-nonce"));
    let out = run_community_contest_or_confirm(
        &state,
        &headers,
        &signal_id,
        "confirm_resolution",
        body.community_org_id.as_deref(),
        None,
        &body.summary,
        body.evidence_hash.as_deref(),
        body.actor_pubkey_hex.as_deref(),
        body.actor_signature_hex.as_deref(),
        body.eligibility_pass.as_ref(),
        nonce.as_deref(),
    )
    .await?;
    Ok(Json(out))
}

/// `POST /api/signals/{signal_id}/reopen` (`DEC-025` + `DEC-096`):
/// Attested reopen `resolved_confirmed -> reopened` with cooldown, new evidence + rationale,
/// quorum/signature, and mandatory mirroring into the immutable `CustodyLedger::REOPEN_LOG` tape.
pub async fn reopen_signal_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(signal_id): AxumPath<String>,
    Json(body): Json<ReopenSignalReq>,
) -> ApiResult<Json<Value>> {
    let nonce = body
        .nonce
        .clone()
        .or_else(|| header_str(&headers, "x-capiba-nonce"));
    let outbox_ctx = state.outbox_ctx();
    let org_opt = body
        .community_org_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let input = if let Some(ref oid) = org_opt {
        let op_msg = format!(
            "capiba:osc-reopen:v1|{}|{}|{}",
            signal_id,
            oid,
            nonce.as_deref().unwrap_or("")
        );
        if verify_operator_headers_async(
            &state,
            &headers,
            nonce.as_deref(),
            body.actor_signature_hex.as_deref(),
            "osc-reopen",
            op_msg.as_bytes(),
        )
        .await?
        .is_none()
        {
            let _ = verify_mediated_entity_ed25519(
                &state,
                &headers,
                MediatedAuthChallenge {
                    entity_id: oid,
                    body_pk: body.actor_pubkey_hex.as_deref(),
                    nonce: nonce.as_deref(),
                    sig_hex: body.actor_signature_hex.as_deref(),
                    cap_prefix: "osc-reopen",
                    canonical_msg: op_msg.as_bytes(),
                },
            )
            .await?;
        }
        ReopenSignalInput {
            signal_id: signal_id.clone(),
            summary: body.summary.clone(),
            evidence_hash: body.evidence_hash.clone(),
            community_org_id: Some(oid.clone()),
            actor_pubkey_hex: None,
            actor_signature_hex: None,
            action_nullifier: None,
            actor_pep_declared: false,
            cooldown_secs: None,
        }
    } else {
        let sig_ctx = state.oltp.get_signal_routing_context(&signal_id).await?;
        let sig_territory = sig_ctx.territory_id;
        let reporter_hash = sig_ctx.reporter_pseudonym_hash;
        let attest_scope = format!("attest:{signal_id}");
        let pk_opt = body
            .actor_pubkey_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let sig_opt = body
            .actor_signature_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let (resolved_pk, action_nullifier, actor_pep_declared) =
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
                if pass.territory_id != sig_territory {
                    return Err(StoreError::TerritoryNotEligible {
                        detail: format!(
                            "Passe territorial emitido para '{}' não autoriza '{}'.",
                            pass.territory_id, sig_territory
                        ),
                        home_territory_id: pass.territory_id.clone(),
                        home_rpa_id: None,
                        target_territory_id: sig_territory.clone(),
                    }
                    .into());
                }
                let ephem = pass.ephemeral_pubkey_hex.trim().to_ascii_lowercase();
                if let Some(ref provided_pk) = pk_opt
                    && provided_pk != &ephem
                {
                    return Err(StoreError::Auth {
                        status: 401,
                        message: String::from(
                            "actor_pubkey_hex não corresponde à chave do passe territorial.",
                        ),
                    }
                    .into());
                }
                let ephem_territory_hash =
                    sha256_hex(format!("{ephem}:{sig_territory}").as_bytes());
                if ephem_territory_hash == reporter_hash {
                    return Err(StoreError::Conflict(String::from(
                        "Auto-testemunho do autor original é proibido na reabertura.",
                    ))
                    .into());
                }
                let nullifier = require_scoped_pass_nullifier(pass, &attest_scope)?;
                let nonce_val = nonce
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| StoreError::Auth {
                        status: 401,
                        message: String::from(
                            "Nonce obrigatório para atestação de reabertura com passe efêmero.",
                        ),
                    })?;
                let cap_id = sha256_hex(
                    format!("attestation:reopen|{signal_id}|{ephem}|{nonce_val}").as_bytes(),
                );
                let exp_ts = (pass.epoch_day.saturating_add(2)).saturating_mul(86_400);
                let expires_at = DateTime::from_timestamp(exp_ts, 0)
                    .unwrap_or_else(|| Utc::now() + ChronoDuration::hours(48))
                    .to_rfc3339();
                if !state
                    .oltp
                    .consume_capability(&cap_id, &expires_at, Some(&outbox_ctx))
                    .await?
                {
                    return Err(StoreError::Auth {
                        status: 401,
                        message: String::from(
                            "Nonce de atestação de reabertura já utilizado (replay bloqueado).",
                        ),
                    }
                    .into());
                }
                (ephem, Some(nullifier), pass.actor_pep_declared)
            } else {
                let token = extract_session_token(&headers);
                let citizen = require_citizen_async(&state, token.as_deref()).await?;
                let pep_declared = citizen.is_publicly_exposed();
                let id_store = state.require_identity_store()?;
                let elig = id_store
                    .check_territory_eligibility(&citizen, &sig_territory)
                    .await?;
                if !elig.allowed {
                    return Err(StoreError::TerritoryNotEligible {
                        detail: elig.reason,
                        home_territory_id: citizen.home_territory_id,
                        home_rpa_id: citizen.home_rpa_id,
                        target_territory_id: sig_territory.clone(),
                    }
                    .into());
                }
                let session_author_hash =
                    pseudonymize_actor(&format!("acct:{}", citizen.id), &sig_territory, &state.salt);
                if session_author_hash == reporter_hash {
                    return Err(StoreError::Conflict(String::from(
                        "Auto-testemunho do autor original é proibido na reabertura.",
                    ))
                    .into());
                }
                let nullifier = state.keypair.derive_action_nullifier_with_pepper(
                    state.nullifier_pepper(),
                    &citizen.id,
                    &attest_scope,
                );
                let pk = pk_opt.ok_or_else(|| {
                    StoreError::BadRequest(String::from(
                        "Informe actor_pubkey_hex e actor_signature_hex (ou community_org_id).",
                    ))
                })?;
                (pk, Some(nullifier), pep_declared)
            };

        let actor_sig = sig_opt.ok_or_else(|| StoreError::Auth {
            status: 401,
            message: String::from("Assinatura Ed25519 da testemunha de reabertura obrigatória."),
        })?;
        ReopenSignalInput {
            signal_id: signal_id.clone(),
            summary: body.summary.clone(),
            evidence_hash: body.evidence_hash.clone(),
            community_org_id: None,
            actor_pubkey_hex: Some(resolved_pk),
            actor_signature_hex: Some(actor_sig),
            action_nullifier,
            actor_pep_declared,
            cooldown_secs: None,
        }
    };

    let precheck = state.oltp.precheck_reopen_signal(&input).await?;
    if !precheck.can_transition_now {
        let receipt = state.oltp.record_reopen_attestation_only(&input).await?;
        return Ok(Json(serde_json::to_value(receipt).map_err(StoreError::from)?));
    }

    if state.metrics.local_halt_active.load(Ordering::Acquire) {
        return Err(ApiError(StoreError::Conflict(String::from(
            "Reabertura em REOPEN_LOG bloqueada durante local_halt_active.",
        ))));
    }

    let now_ts = unix_now_secs_u64();
    let resolved_ts = DateTime::parse_from_rfc3339(&precheck.resolved_at)
        .ok()
        .and_then(|dt| u64::try_from(dt.timestamp().max(0)).ok())
        .unwrap_or(now_ts)
        .min(now_ts);
    let protocol_code = precheck.protocol_code.clone();
    let sid_owned = signal_id.clone();
    let rationale_str = format!(
        "signal={}|evidence_hash={}|rationale={}",
        signal_id,
        body.evidence_hash.trim().to_ascii_lowercase(),
        body.summary.trim()
    );
    let explicit_escrow = body.escrow_deposit;
    let custody = Arc::clone(&state.custody_ledger);
    let reopen_rec = tokio::task::spawn_blocking(move || -> Result<_, ApiError> {
        let map_custody_err = |e: capiba_federation::CustodyError| -> ApiError {
            use capiba_federation::CustodyError;
            match e {
                CustodyError::ZeroEscrow
                | CustodyError::EmptyRationale
                | CustodyError::ReopenPrecedesPriorSeal { .. }
                | CustodyError::InsufficientReopenEscrow { .. }
                | CustodyError::InvalidBitemporalOrder { .. }
                | CustodyError::MissingRecord(_) => {
                    ApiError(StoreError::BadRequest(e.to_string()))
                }
                other => ApiError(StoreError::Crypto(format!(
                    "Falha de custódia REOPEN_LOG: {other}"
                ))),
            }
        };
        let mut heads = custody.heads().map_err(map_custody_err)?;
        if heads.control_active_seq == 0 {
            let anchor_payload = format!(
                "capiba:signal-resolved-anchor:v1|signal_id={sid_owned}|protocol={protocol_code}"
            );
            custody
                .append_control(resolved_ts, now_ts, anchor_payload.as_bytes())
                .map_err(map_custody_err)?;
            heads = custody.heads().map_err(map_custody_err)?;
        }
        let prior_control_seq = heads.control_active_seq;
        let required_escrow = custody
            .next_min_escrow_for_control_seq(prior_control_seq)
            .map_err(map_custody_err)?;
        let escrow_deposit = explicit_escrow.unwrap_or(required_escrow);
        custody
            .append_counter_inductive_reopen(
                now_ts,
                now_ts,
                escrow_deposit,
                prior_control_seq,
                rationale_str.as_bytes(),
            )
            .map_err(map_custody_err)
    })
    .await
    .map_err(|e| ApiError(StoreError::Crypto(format!("Falha de tarefa Custódia: {e}"))))??;

    let seal_hex = hex::encode(reopen_rec.seal_hash);
    let receipt = state
        .oltp
        .commit_reopen_resolved_signal(
            &input,
            reopen_rec.seq,
            &seal_hex,
            reopen_rec.prior_control_seq,
            reopen_rec.escrow_deposit,
            Some(&outbox_ctx),
        )
        .await?;
    Ok(Json(serde_json::to_value(receipt).map_err(StoreError::from)?))
}

/// `POST /api/signals/{signal_id}/retract` (`DEC-048`):
/// Records an append-only retraction event by the original author or a verified OSC,
/// keeping signals already corroborated by the community alive and archiving uncorroborated signals.
pub async fn retract_signal_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(signal_id): AxumPath<String>,
    Json(body): Json<RetractSignalReq>,
) -> ApiResult<Json<Value>> {
    let nonce = body
        .nonce
        .clone()
        .or_else(|| header_str(&headers, "x-capiba-nonce"));
    let outbox_ctx = state.outbox_ctx();
    let sig_ctx = state.oltp.get_signal_routing_context(&signal_id).await?;

    let input = if let Some(ref oid) = body
        .community_org_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let op_msg = format!(
            "capiba:osc-retract:v1|{}|{}|{}",
            signal_id,
            oid,
            nonce.as_deref().unwrap_or("")
        );
        let (profile, pk_norm) = verify_mediated_entity_ed25519(
            &state,
            &headers,
            MediatedAuthChallenge {
                entity_id: oid,
                body_pk: body.actor_pubkey_hex.as_deref(),
                nonce: nonce.as_deref(),
                sig_hex: body.actor_signature_hex.as_deref(),
                cap_prefix: "osc-retract",
                canonical_msg: op_msg.as_bytes(),
            },
        )
        .await?;
        let mediated_pseudonym = sha256_hex(
            format!("mediated:{}:{}", profile.entity_id, sig_ctx.territory_id).as_bytes(),
        );
        let is_origin_or_corroborator = if sig_ctx.reporter_pseudonym_hash == mediated_pseudonym {
            true
        } else {
            let db = state.civic_sql_db()?;
            let sid_c = signal_id.clone();
            let eid_c = profile.entity_id.clone();
            let med_p_c = mediated_pseudonym.clone();
            tokio::task::spawn_blocking(move || -> capiba_store::error::StoreResult<bool> {
                let intake = db
                    .query_opt(
                        "SELECT COUNT(*) FROM authority_events
                         WHERE signal_id = ?1
                           AND event_kind = 'mediated_intake'
                           AND (community_org_id = ?2 OR authority_unit_id = ?2)",
                        &[
                            capiba_store::sql_db::SqlParam::from(sid_c.as_str()),
                            capiba_store::sql_db::SqlParam::from(eid_c.as_str()),
                        ],
                    )?
                    .and_then(|r| r.get_i64(0).ok())
                    .unwrap_or(0);
                if intake > 0 {
                    return Ok(true);
                }
                let corr = db
                    .query_opt(
                        "SELECT COUNT(*) FROM signal_corroborations
                         WHERE signal_id = ?1
                           AND (community_org_id = ?2 OR corroborator_ref_hash = ?3)",
                        &[
                            capiba_store::sql_db::SqlParam::from(sid_c.as_str()),
                            capiba_store::sql_db::SqlParam::from(eid_c.as_str()),
                            capiba_store::sql_db::SqlParam::from(med_p_c.as_str()),
                        ],
                    )?
                    .and_then(|r| r.get_i64(0).ok())
                    .unwrap_or(0);
                Ok(corr > 0)
            })
            .await
            .map_err(|e| {
                ApiError(StoreError::BadRequest(format!(
                    "Erro ao verificar vínculo da OSC com o sinal: {e}"
                )))
            })??
        };
        if !is_origin_or_corroborator {
            return Err(StoreError::Auth {
                status: 403,
                message: format!(
                    "Retratação recusada: a entidade '{}' não originou nem corroborou este sinal.",
                    profile.entity_id
                ),
            }
            .into());
        }
        RetractSignalInput {
            signal_id: signal_id.clone(),
            summary: body.summary,
            actor_kind: if profile.is_community_org {
                String::from("osc")
            } else {
                String::from("mediated_institutional")
            },
            community_org_id: Some(profile.entity_id),
            actor_ref_hash: Some(pk_norm),
            actor_nullifier: None,
        }
    } else {
        let actor_hash = if let Some(ref pass) = body.eligibility_pass {
            let nonce_str = nonce.as_deref().unwrap_or("");
            let msg = format!("capiba:retract:v1|{}|{}", signal_id, nonce_str);
            let ephem_pk = verify_and_consume_ephemeral_pass_async(
                &state,
                pass,
                &sig_ctx.territory_id,
                nonce.as_deref(),
                body.actor_signature_hex.as_deref(),
                "retract",
                msg.as_bytes(),
            )
            .await?;
            sha256_hex(format!("{}:{}", ephem_pk, sig_ctx.territory_id).as_bytes())
        } else {
            let token = extract_session_token(&headers);
            let citizen = require_citizen_async(&state, token.as_deref()).await?;
            pseudonymize_actor(
                &format!("acct:{}", citizen.id),
                &sig_ctx.territory_id,
                &state.salt,
            )
        };

        if actor_hash != sig_ctx.reporter_pseudonym_hash {
            return Err(StoreError::Auth {
                status: 403,
                message: String::from(
                    "Apenas o autor original ou OSC/entidade verificada pode registrar retratação.",
                ),
            }
            .into());
        }
        RetractSignalInput {
            signal_id: signal_id.clone(),
            summary: body.summary,
            actor_kind: String::from("author"),
            community_org_id: None,
            actor_ref_hash: Some(actor_hash),
            actor_nullifier: None,
        }
    };

    let receipt = state
        .oltp
        .retract_signal(&input, Some(&outbox_ctx))
        .await?;
    Ok(Json(serde_json::to_value(receipt).map_err(StoreError::from)?))
}
