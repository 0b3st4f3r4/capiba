#![forbid(unsafe_code)]

//! Rotas do Motor Algedônico: preview da Matriz 3D, submissão/listagem/detalhe de sinais,
//! sinais similares, corroboração, me-too, co-responsabilidade, dossiê PQC, pacote de
//! despacho oficial (Eixo F / Fala.BR) e fluxo anti-maquiagem (resposta/contestação/escalonamento/confirmação).

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use capiba_core::cpf::pseudonymize_actor;
use capiba_core::sha256::sha256_hex;
use capiba_store::algedonia_repo::{
    CommunityAttestationInput, MediatedEntityProfileOut, MediatedSignalInput, ReopenSignalInput,
    RetractSignalInput, SignalDetailOut, SignalReceiptOut, SignalSummaryOut, SubmitSignalInput,
};
use capiba_store::auth_repo::{
    TerritorialEligibilityPass, current_epoch_day,
    verify_territorial_eligibility_pass_against_trusted,
    verify_territorial_eligibility_pass_with_public_key,
};
use capiba_store::error::StoreError;
use capiba_store::geo_repo::parse_device_coords;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::pqc::{HybridPublicKeyInfo, HybridSignatureEnvelope, verify_ed25519_strict_hex};
use capiba_store::reputation_repo::{SimilarSignalOut, StructuralLoadOut};
use capiba_store::territory_repo::TopMandateOut;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::dto::{
    AddAuthorityReq, AuthorityResponseReq, ConfirmResolutionReq, ContestResponseReq,
    CorroborateReq, EscalateReq, LedgerEventApiOut, ListSignalsQuery, MeTooReq, PreviewRoutingReq,
    PreviewRoutingResp, ReopenSignalReq, RetractSignalReq, SimilarQuery, SubmitSignalReq,
};
use crate::error::{ApiError, ApiResult};
use crate::security::{
    authorize_operator_or_citizen_async, has_operator_headers, header_str,
    require_scoped_pass_nullifier, verify_and_consume_ephemeral_pass_async,
    verify_operator_headers_async,
};
use crate::state::{AppState, extract_session_token, require_citizen_async};

pub async fn preview_routing_handler(
    State(state): State<AppState>,
    Json(body): Json<PreviewRoutingReq>,
) -> ApiResult<Json<PreviewRoutingResp>> {
    let preview = state
        .oltp
        .preview_routing(
            &body.territory_id,
            body.facility_id.as_deref(),
            body.policy_domain_code.as_deref(),
            &body.demand_nature,
            body.federative_sphere.as_deref(),
        )
        .await?;
    Ok(Json(PreviewRoutingResp {
        territory_id: body.territory_id,
        facility_id: body.facility_id,
        policy_domain_code: preview.policy_domain_code,
        demand_nature: body.demand_nature,
        federative_sphere: preview.federative_sphere,
        managing_authority_id: preview.managing_authority_id,
        targets: preview.targets,
    }))
}

fn unix_now_secs_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

struct MediatedAuthChallenge<'a> {
    entity_id: &'a str,
    body_pk: Option<&'a str>,
    nonce: Option<&'a str>,
    sig_hex: Option<&'a str>,
    cap_prefix: &'a str,
    canonical_msg: &'a [u8],
}

async fn verify_mediated_entity_ed25519(
    state: &AppState,
    headers: &HeaderMap,
    challenge: MediatedAuthChallenge<'_>,
) -> ApiResult<(MediatedEntityProfileOut, String)> {
    let clean_id = challenge.entity_id.trim();
    if clean_id.is_empty() {
        return Err(StoreError::BadRequest(String::from(
            "mediated_entity_id é obrigatório.",
        ))
        .into());
    }
    let profile = state
        .oltp
        .get_mediated_entity_profile(clean_id)
        .await?
        .ok_or_else(|| {
            StoreError::NotFound(format!(
                "Entidade mediadora inexistente ou não elegível: {clean_id}"
            ))
        })?;
    if !profile.verified_active {
        return Err(StoreError::Auth {
            status: 403,
            message: format!("Entidade mediadora '{clean_id}' não está ativa/verificada."),
        }
        .into());
    }
    if profile.pubkeys_hex.is_empty() {
        return Err(StoreError::Auth {
            status: 403,
            message: format!(
                "Entidade mediadora '{clean_id}' sem chave Ed25519 registrada."
            ),
        }
        .into());
    }
    let pk_raw = challenge
        .body_pk
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| header_str(headers, "x-capiba-org-pubkey"))
        .or_else(|| header_str(headers, "x-capiba-pubkey"))
        .ok_or_else(|| StoreError::Auth {
            status: 401,
            message: String::from("Chave pública Ed25519 da entidade mediadora ausente."),
        })?;
    let pk_norm = pk_raw.trim().to_ascii_lowercase();
    if !profile.pubkeys_hex.iter().any(|k| k == &pk_norm) {
        return Err(StoreError::Auth {
            status: 403,
            message: format!(
                "Chave pública informada não corresponde à chave Ed25519 registrada de '{clean_id}'."
            ),
        }
        .into());
    }
    let nonce_val = challenge
        .nonce
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| StoreError::Auth {
            status: 401,
            message: String::from("Nonce obrigatório (x-capiba-nonce) para ação mediada."),
        })?;
    let eff_sig = challenge
        .sig_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| header_str(headers, "x-capiba-org-signature"))
        .or_else(|| header_str(headers, "x-capiba-signature"))
        .ok_or_else(|| StoreError::Auth {
            status: 401,
            message: String::from("Assinatura Ed25519 da entidade mediadora ausente."),
        })?;
    if !verify_ed25519_strict_hex(&pk_norm, challenge.canonical_msg, &eff_sig) {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Assinatura Ed25519 da entidade mediadora inválida."),
        }
        .into());
    }
    let cap_id = sha256_hex(
        format!("{}|{clean_id}|{pk_norm}|{nonce_val}", challenge.cap_prefix).as_bytes(),
    );
    let expires_at = (Utc::now() + ChronoDuration::hours(24)).to_rfc3339();
    let outbox_ctx = state.outbox_ctx();
    if !state
        .oltp
        .consume_capability(&cap_id, &expires_at, Some(&outbox_ctx))
        .await?
    {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Nonce de ação mediada já utilizado (replay bloqueado)."),
        }
        .into());
    }
    Ok((profile, pk_norm))
}

pub async fn create_signal_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<SubmitSignalReq>,
) -> ApiResult<(StatusCode, Json<SignalReceiptOut>)> {
    let token = extract_session_token(&headers);
    let nonce = body
        .nonce
        .clone()
        .or_else(|| header_str(&headers, "x-capiba-nonce"));
    let sig_hex = body
        .signature_hex
        .clone()
        .or_else(|| header_str(&headers, "x-capiba-signature"));
    let coords = match (body.device_lat, body.device_lon) {
        (Some(lat), Some(lon)) => Some(parse_device_coords(lat, lon, body.device_accuracy_m)?),
        _ => None,
    };

    let loc_ver = state
        .oltp
        .verify_device_in_territory(&body.territory_id, coords, body.facility_id.as_deref())
        .await?;

    if let Some(ref raw_med_id) = body.mediated_entity_id
        && !raw_med_id.trim().is_empty()
    {
        let med_id = raw_med_id.trim().to_owned();
        let nonce_str = nonce.as_deref().unwrap_or("");
        let msg = format!(
            "capiba:mediated-signal:v1|{}|{}|{}|{}",
            body.territory_id,
            med_id,
            nonce_str,
            sha256_hex(body.summary.as_bytes())
        );
        let (profile, pk_norm) = verify_mediated_entity_ed25519(
            &state,
            &headers,
            MediatedAuthChallenge {
                entity_id: &med_id,
                body_pk: body.actor_pubkey_hex.as_deref(),
                nonce: nonce.as_deref(),
                sig_hex: sig_hex.as_deref(),
                cap_prefix: "mediated-sig",
                canonical_msg: msg.as_bytes(),
            },
        )
        .await?;

        if let Some(claimed_kind) = body
            .mediated_entity_kind
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let norm_claimed = claimed_kind.to_ascii_lowercase().replace('-', "_");
            if norm_claimed != profile.entity_kind {
                return Err(StoreError::Auth {
                    status: 403,
                    message: format!(
                        "mediated_entity_kind '{norm_claimed}' não corresponde ao tipo registrado '{}'.",
                        profile.entity_kind
                    ),
                }
                .into());
            }
        }

        let signal_id = Uuid::new_v4().to_string();
        let pseudonym = sha256_hex(format!("mediated:{}:{}", profile.entity_id, body.territory_id).as_bytes());
        let outbox_ctx = state.outbox_ctx();
        let receipt = state
            .oltp
            .submit_mediated_signal(
                &MediatedSignalInput {
                    submit: SubmitSignalInput {
                        territory_id: body.territory_id.clone(),
                        summary: body.summary.clone(),
                        severity: body.severity,
                        reporter_pseudonym_hash: pseudonym,
                        reporter_pep_declared: false,
                        policy_domain_code: body.policy_domain_code,
                        demand_nature: body.demand_nature,
                        federative_sphere: body.federative_sphere,
                        facility_id: body.facility_id,
                        external_protocol_channel: body.external_protocol_channel,
                        external_protocol_code: body.external_protocol_code,
                        location_verification_status: String::from(loc_ver.status.as_code()),
                        preassigned_signal_id: Some(signal_id),
                        author_corroborate_nullifier: None,
                        author_attest_nullifier: None,
                    },
                    mediated_entity_id: profile.entity_id.clone(),
                    mediated_entity_kind: profile.entity_kind.clone(),
                    mediated_municipality_id: profile.municipality_id.clone(),
                    actor_pubkey_hex: pk_norm,
                    is_community_org: profile.is_community_org,
                },
                Some(&outbox_ctx),
            )
            .await?;

        let now_ts = unix_now_secs_u64();
        let custody_payload = format!(
            "capiba:mediated-signal-custody:v1|signal_id={}|entity_id={}|kind={}|ledger_seq={}",
            receipt.signal_id, profile.entity_id, profile.entity_kind, receipt.ledger_seq
        );
        let custody = Arc::clone(&state.custody_ledger);
        tokio::task::spawn_blocking(move || {
            custody.append_control(now_ts, now_ts, custody_payload.as_bytes())
        })
        .await
        .map_err(|e| ApiError(StoreError::Crypto(format!("Falha de tarefa Custódia: {e}"))))?
        .map_err(|e| {
            ApiError(StoreError::Crypto(format!(
                "Falha ao registrar custódia imutável de relato mediado: {e}"
            )))
        })?;

        return Ok((StatusCode::CREATED, Json(receipt)));
    }

    let (pseudonym, author_account_id, reporter_pep_declared) = if let Some(ref pass) = body.eligibility_pass {
        let nonce_str = nonce.as_deref().unwrap_or("");
        let msg = format!(
            "capiba:signal:v1|{}|{}|{}",
            body.territory_id,
            nonce_str,
            sha256_hex(body.summary.as_bytes())
        );
        let ephem_pk = verify_and_consume_ephemeral_pass_async(
            &state,
            pass,
            &body.territory_id,
            nonce.as_deref(),
            sig_hex.as_deref(),
            "signal",
            msg.as_bytes(),
        )
        .await?;
        let sealed = pass
            .author_handle_sealed
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| StoreError::Auth {
                status: 401,
                message: String::from("Passe territorial sem selo criptográfico de autoria."),
            })?;
        let acc_id = state.keypair.unseal_account_handle_with_pepper(
            state.nullifier_pepper(),
            sealed,
            &body.territory_id,
            &ephem_pk,
        );
        let must_unseal = verify_territorial_eligibility_pass_with_public_key(
            &state.keypair.public_key_info(),
            pass,
        ) || state.nullifier_pepper().is_some();
        if must_unseal && acc_id.is_none() {
            return Err(StoreError::Auth {
                status: 401,
                message: String::from("Selo criptográfico de autoria do passe territorial inválido."),
            }
            .into());
        }
        (
            sha256_hex(format!("{}:{}", ephem_pk, body.territory_id).as_bytes()),
            acc_id,
            pass.actor_pep_declared,
        )
    } else {
        let citizen = require_citizen_async(&state, token.as_deref()).await?;
        let pep_declared = citizen.is_publicly_exposed();
        let id_store = state.require_identity_store()?;
        let elig = id_store
            .check_territory_eligibility(&citizen, &body.territory_id)
            .await?;
        if !elig.allowed {
            let detail = if loc_ver.status.as_code() == "gps_outside_target" {
                format!("{} ({})", elig.reason, loc_ver.detail)
            } else {
                elig.reason
            };
            return Err(StoreError::TerritoryNotEligible {
                detail,
                home_territory_id: citizen.home_territory_id,
                home_rpa_id: citizen.home_rpa_id,
                target_territory_id: body.territory_id,
            }
            .into());
        }
        (
            pseudonymize_actor(&format!("acct:{}", citizen.id), &body.territory_id, &state.salt),
            Some(citizen.id),
            pep_declared,
        )
    };

    let signal_id = Uuid::new_v4().to_string();
    let author_corroborate_nullifier = author_account_id.as_deref().map(|acc_id| {
        state.keypair.derive_action_nullifier_with_pepper(
            state.nullifier_pepper(),
            acc_id,
            &format!("corroborate:{signal_id}"),
        )
    });
    let author_attest_nullifier = author_account_id.as_deref().map(|acc_id| {
        state.keypair.derive_action_nullifier_with_pepper(
            state.nullifier_pepper(),
            acc_id,
            &format!("attest:{signal_id}"),
        )
    });

    let outbox_ctx = state.outbox_ctx();
    let receipt = state
        .oltp
        .submit_signal(
            &SubmitSignalInput {
                territory_id: body.territory_id,
                summary: body.summary,
                severity: body.severity,
                reporter_pseudonym_hash: pseudonym,
                reporter_pep_declared,
                policy_domain_code: body.policy_domain_code,
                demand_nature: body.demand_nature,
                federative_sphere: body.federative_sphere,
                facility_id: body.facility_id,
                external_protocol_channel: body.external_protocol_channel,
                external_protocol_code: body.external_protocol_code,
                location_verification_status: String::from(loc_ver.status.as_code()),
                preassigned_signal_id: Some(signal_id),
                author_corroborate_nullifier,
                author_attest_nullifier,
            },
            Some(&outbox_ctx),
        )
        .await?;

    Ok((StatusCode::CREATED, Json(receipt)))
}

pub async fn list_signals_handler(
    State(state): State<AppState>,
    Query(q): Query<ListSignalsQuery>,
) -> ApiResult<(HeaderMap, Json<Vec<SignalSummaryOut>>)> {
    let limit = q.limit.unwrap_or(100).clamp(1, 200);
    let offset = if let Some(ref raw_cursor) = q.cursor {
        let trimmed = raw_cursor.trim();
        if trimmed.is_empty() {
            q.offset.unwrap_or(0)
        } else {
            trimmed.parse::<usize>().map_err(|_| {
                StoreError::BadRequest(String::from(
                    "cursor inválido: informe um deslocamento inteiro >= 0.",
                ))
            })?
        }
    } else {
        q.offset.unwrap_or(0)
    };
    let (items, total_count) = state
        .oltp
        .list_signals_page(
            q.territory_id.as_deref(),
            q.policy_domain_code.as_deref(),
            q.trust_tier.as_deref(),
            q.min_stage,
            limit,
            offset,
        )
        .await?;

    let mut headers = HeaderMap::new();
    let total_usize = usize::try_from(total_count.max(0)).unwrap_or(usize::MAX);
    if let Ok(v) = axum::http::HeaderValue::from_str(&total_count.to_string()) {
        headers.insert("x-capiba-total-count", v);
    }
    if let Ok(v) = axum::http::HeaderValue::from_str(&limit.to_string()) {
        headers.insert("x-capiba-limit", v);
    }
    if let Ok(v) = axum::http::HeaderValue::from_str(&offset.to_string()) {
        headers.insert("x-capiba-offset", v);
    }
    let next_off = offset.saturating_add(items.len());
    if next_off < total_usize
        && let Ok(v) = axum::http::HeaderValue::from_str(&next_off.to_string())
    {
        headers.insert("x-capiba-next-cursor", v);
    }

    Ok((headers, Json(items)))
}

pub async fn similar_signals_handler(
    State(state): State<AppState>,
    Query(q): Query<SimilarQuery>,
) -> ApiResult<Json<Vec<SimilarSignalOut>>> {
    let limit = q.limit.clamp(1, 20);
    let items = state
        .oltp
        .find_similar_open_signals(
            &q.territory_id,
            q.policy_domain_code.as_deref(),
            q.facility_id.as_deref(),
            limit,
        )
        .await?;
    Ok(Json(items))
}

pub async fn get_signal_detail_handler(
    State(state): State<AppState>,
    AxumPath(signal_id): AxumPath<String>,
) -> ApiResult<Json<SignalDetailOut>> {
    let detail = state.oltp.get_signal_detail(&signal_id).await?;
    Ok(Json(detail))
}

#[allow(clippy::too_many_arguments)]
async fn resolve_citizen_corroborate_actor(
    state: &AppState,
    eligibility_pass: Option<&TerritorialEligibilityPass>,
    token: Option<&str>,
    nonce: Option<&str>,
    sig_hex: Option<&str>,
    signal_id: &str,
    sig_territory: &str,
    reporter_hash: &str,
) -> ApiResult<(String, Option<String>, bool)> {
    let corr_scope = format!("corroborate:{signal_id}");
    if let Some(pass) = eligibility_pass {
        let local_pk = state.keypair.public_key_info();
        if !verify_territorial_eligibility_pass_against_trusted(
            &local_pk,
            &state.trusted_idp_pubkeys,
            pass,
        ) {
            return Err(StoreError::Auth {
                status: 401,
                message: String::from("Passe territorial efêmero com assinatura PQC inválida."),
            }
            .into());
        }
        let clean_ephem = pass.ephemeral_pubkey_hex.trim().to_ascii_lowercase();
        let ah = sha256_hex(format!("{clean_ephem}:{sig_territory}").as_bytes());
        if ah == reporter_hash {
            return Err(StoreError::Conflict(String::from(
                "Auto-corroboração do autor original não é permitida.",
            ))
            .into());
        }
        let nullifier = require_scoped_pass_nullifier(pass, &corr_scope)?;
        let nonce_str = nonce.unwrap_or("");
        let msg = format!("capiba:corroborate:v1|{}|{}", signal_id, nonce_str);
        let _ephem_pk = verify_and_consume_ephemeral_pass_async(
            state,
            pass,
            sig_territory,
            nonce,
            sig_hex,
            "corroborate",
            msg.as_bytes(),
        )
        .await?;
        Ok((ah, Some(nullifier), pass.actor_pep_declared))
    } else {
        let citizen = require_citizen_async(state, token).await?;
        let pep_declared = citizen.is_publicly_exposed();
        let id_store = state.require_identity_store()?;
        let elig = id_store
            .check_territory_eligibility(&citizen, sig_territory)
            .await?;
        if !elig.allowed {
            return Err(StoreError::TerritoryNotEligible {
                detail: elig.reason,
                home_territory_id: citizen.home_territory_id,
                home_rpa_id: citizen.home_rpa_id,
                target_territory_id: sig_territory.to_owned(),
            }
            .into());
        }
        let nullifier = state.keypair.derive_action_nullifier_with_pepper(
            state.nullifier_pepper(),
            &citizen.id,
            &corr_scope,
        );
        Ok((
            pseudonymize_actor(&format!("acct:{}", citizen.id), sig_territory, &state.salt),
            Some(nullifier),
            pep_declared,
        ))
    }
}

pub async fn corroborate_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(signal_id): AxumPath<String>,
    Json(body): Json<CorroborateReq>,
) -> ApiResult<Json<SignalReceiptOut>> {
    let token = extract_session_token(&headers);
    let nonce = body
        .nonce
        .clone()
        .or_else(|| header_str(&headers, "x-capiba-nonce"));
    let sig_hex = body
        .signature_hex
        .clone()
        .or_else(|| header_str(&headers, "x-capiba-signature"));
    let coords = match (body.device_lat, body.device_lon) {
        (Some(lat), Some(lon)) => Some(parse_device_coords(lat, lon, body.device_accuracy_m)?),
        _ => None,
    };

    let sig_ctx = state.oltp.get_signal_routing_context(&signal_id).await?;
    let sig_territory = sig_ctx.territory_id;
    let reporter_hash = sig_ctx.reporter_pseudonym_hash;

    let (actor_hash, action_nullifier, actor_pep_declared, eff_corr_type, eff_org_id) =
        if body.corroborator_type == "citizen" {
            let _ = state
                .oltp
                .verify_device_in_territory(&sig_territory, coords, None)
                .await?;
            let (ah, nul, pep) = resolve_citizen_corroborate_actor(
                &state,
                body.eligibility_pass.as_ref(),
                token.as_deref(),
                nonce.as_deref(),
                sig_hex.as_deref(),
                &signal_id,
                &sig_territory,
                &reporter_hash,
            )
            .await?;
            (ah, nul, pep, String::from("citizen"), None)
        } else if body.corroborator_type == "mediated_institutional"
            || body
                .mediated_entity_id
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
        {
            let entity_id = body
                .mediated_entity_id
                .as_deref()
                .or(body.community_org_id.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    StoreError::BadRequest(String::from(
                        "mediated_entity_id (ou community_org_id) obrigatório para corroboração institucional mediada.",
                    ))
                })?
                .to_owned();
            let nonce_str = nonce.as_deref().unwrap_or("");
            let msg = format!(
                "capiba:corroborate-mediated:v1|{}|{}|{}",
                signal_id, entity_id, nonce_str
            );
            let (profile, _pk_norm) = verify_mediated_entity_ed25519(
                &state,
                &headers,
                MediatedAuthChallenge {
                    entity_id: &entity_id,
                    body_pk: body.actor_pubkey_hex.as_deref(),
                    nonce: nonce.as_deref(),
                    sig_hex: sig_hex.as_deref(),
                    cap_prefix: "mediated-corr",
                    canonical_msg: msg.as_bytes(),
                },
            )
            .await?;
            let ah = sha256_hex(
                format!("mediated:{}:{}", profile.entity_id, sig_territory).as_bytes(),
            );
            (
                ah,
                None,
                false,
                String::from("mediated_institutional"),
                Some(profile.entity_id),
            )
        } else {
            let org_id = body
                .community_org_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("");
            let op_msg = format!(
                "capiba:corroborate-org:v1|{}|{}|{}",
                signal_id,
                org_id,
                nonce.as_deref().unwrap_or("")
            );
            if state.identity_store.is_some() {
                authorize_operator_or_citizen_async(
                    &state,
                    &headers,
                    !state.operator_public_keys_hex.is_empty(),
                    nonce.as_deref(),
                    sig_hex.as_deref(),
                    "corroborate-org",
                    op_msg.as_bytes(),
                )
                .await?;
            } else if !has_operator_headers(&headers)
                || verify_operator_headers_async(
                    &state,
                    &headers,
                    nonce.as_deref(),
                    sig_hex.as_deref(),
                    "corroborate-org",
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
            (
                pseudonymize_actor(&format!("org:{org_id}"), &sig_territory, &state.salt),
                None,
                false,
                body.corroborator_type.clone(),
                body.community_org_id.clone(),
            )
        };

    let outbox_ctx = state.outbox_ctx();
    let receipt = state
        .oltp
        .corroborate_signal(
            &signal_id,
            &eff_corr_type,
            &actor_hash,
            eff_org_id.as_deref(),
            body.note.as_deref(),
            action_nullifier.as_deref(),
            actor_pep_declared,
            Some(&outbox_ctx),
        )
        .await?;

    Ok(Json(receipt))
}

pub async fn me_too_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(signal_id): AxumPath<String>,
    body: Option<Json<MeTooReq>>,
) -> ApiResult<Json<SignalReceiptOut>> {
    let body = body.map(|j| j.0).unwrap_or_default();
    let token = extract_session_token(&headers);
    let nonce = body
        .nonce
        .clone()
        .or_else(|| header_str(&headers, "x-capiba-nonce"));
    let sig_hex = body
        .signature_hex
        .clone()
        .or_else(|| header_str(&headers, "x-capiba-signature"));
    let coords = match (body.device_lat, body.device_lon) {
        (Some(lat), Some(lon)) => Some(parse_device_coords(lat, lon, body.device_accuracy_m)?),
        _ => None,
    };

    let sig_ctx = state.oltp.get_signal_routing_context(&signal_id).await?;
    let sig_territory = sig_ctx.territory_id;
    let reporter_hash = sig_ctx.reporter_pseudonym_hash;
    let _ = state
        .oltp
        .verify_device_in_territory(&sig_territory, coords, None)
        .await?;

    let (actor_hash, action_nullifier, actor_pep_declared) = resolve_citizen_corroborate_actor(
        &state,
        body.eligibility_pass.as_ref(),
        token.as_deref(),
        nonce.as_deref(),
        sig_hex.as_deref(),
        &signal_id,
        &sig_territory,
        &reporter_hash,
    )
    .await?;

    let outbox_ctx = state.outbox_ctx();
    let receipt = state
        .oltp
        .corroborate_signal(
            &signal_id,
            "citizen",
            &actor_hash,
            None,
            body.note.as_deref(),
            action_nullifier.as_deref(),
            actor_pep_declared,
            Some(&outbox_ctx),
        )
        .await?;

    Ok(Json(receipt))
}

pub async fn add_authority_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(signal_id): AxumPath<String>,
    Json(body): Json<AddAuthorityReq>,
) -> ApiResult<(StatusCode, Json<LedgerEventApiOut>)> {
    let use_operator_only = !state.role.has_identity_db() && has_operator_headers(&headers);
    let nonce = header_str(&headers, "x-capiba-nonce");
    let msg = format!(
        "capiba:add-authority:v1|{}|{}|{}",
        signal_id,
        body.authority_unit_id,
        nonce.as_deref().unwrap_or("")
    );
    if use_operator_only {
        if verify_operator_headers_async(
            &state,
            &headers,
            nonce.as_deref(),
            None,
            "add-authority",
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
            None,
            "add-authority",
            msg.as_bytes(),
        )
        .await?;
    }

    let outbox_ctx = state.outbox_ctx();
    let entry = state
        .oltp
        .add_co_responsible_authority(
            &signal_id,
            &body.authority_unit_id,
            &body.raci_role,
            body.activation_stage,
            &body.added_by_org_id,
            &body.justification,
            Some(&outbox_ctx),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(entry.into())))
}

pub async fn issue_dossier_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(signal_id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let nonce = header_str(&headers, "x-capiba-nonce");
    let msg = format!(
        "capiba:dossier:v1|{}|{}",
        signal_id,
        nonce.as_deref().unwrap_or("")
    );
    authorize_operator_or_citizen_async(
        &state,
        &headers,
        false,
        nonce.as_deref(),
        None,
        "dossier",
        msg.as_bytes(),
    )
    .await?;
    let dossier = state
        .oltp
        .generate_verifiable_dossier(&signal_id, Some(Arc::clone(&state.keypair)))
        .await?;
    Ok(Json(dossier))
}

fn format_ppm_pct(ppm: Option<i64>) -> String {
    match ppm {
        Some(v) => format!("{}.{}% ({v} ppm)", v / 10_000, (v.abs() % 10_000) / 1_000),
        None => String::from("N/D"),
    }
}

fn format_anti_scapegoat_framing(load: &StructuralLoadOut) -> String {
    let v_struct_str = format_ppm_pct(load.v_struct_ppm);
    let v_op_str = format_ppm_pct(load.v_op_ppm);
    let diagnosis = match load.framing.as_str() {
        "structural_scarcity" => {
            "Escassez estrutural / subfinanciamento (`v_struct >= v_op`): a falha decorre de subdimensionamento orçamentário/rede (LOA, equipes e equipamentos), vedada a responsabilização simplista de servidores da ponta (cláusula anti-bode-expiatório)."
        }
        "operational_gap" => {
            "Déficit operacional/gerencial (`v_op > v_struct`): há dotação e capacidade estrutural mapeadas, porém baixa execução ou omissão administrativa na ponta gestora."
        }
        "balanced" => {
            "Carga equilibrada (`v_struct` e `v_op` abaixo do limiar crítico): a recorrência demanda apuração objetiva de SLA e resposta institucional."
        }
        _ => {
            "Carga estrutural em apuração (`framing = unknown`): dados completos de rede/LOA ainda em consolidação sem imputação arbitrária."
        }
    };
    format!(
        "- **Enquadramento Anti-Bode-Expiatório**: `{}` — {}  \n\
         - **Indicadores**: `v_struct` = {} | `v_op` = {} | Nível: {} (`{}`)  \n\
         - **Síntese Técnica**: {}",
        load.framing, diagnosis, v_struct_str, v_op_str, load.label, load.level, load.explanation
    )
}

fn format_top_legislators_section(top: &[TopMandateOut]) -> String {
    if top.is_empty() {
        return String::from(
            "- **Dados TSE Pendentes**: Votações nominais do TSE ainda não foram ingeridas para este território (`top_legislators = []`; sem atribuição sintética — execute `sync-tse-dump` ou consulte o Portal de Dados Abertos do TSE).",
        );
    }
    top.iter()
        .enumerate()
        .map(|(idx, m)| {
            let party = m.party_acronym.as_deref().unwrap_or("S/PARTIDO");
            let share = format_ppm_pct(Some(m.vote_share_ppm));
            format!(
                "{}. **{}** ({}) — {} | Território: {} | Eleição {} | {} votos nominais ({}) | Fonte: {}",
                idx + 1,
                m.holder_name,
                party,
                m.role_title,
                m.territory_name,
                m.election_year,
                m.nominal_votes,
                share,
                m.source_name
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[allow(clippy::too_many_arguments)]
fn build_legal_packs(
    detail: &SignalDetailOut,
    load: &StructuralLoadOut,
    top_legislators: &[TopMandateOut],
    target_names: &[String],
    judicial_names: &[String],
    ledger_seq: i64,
    ledger_hash: &str,
    digest_hex: &str,
    pk_info: &HybridPublicKeyInfo,
    sig_env: &HybridSignatureEnvelope,
) -> Value {
    let territory_label = detail
        .signal
        .territory_name
        .as_deref()
        .unwrap_or(&detail.signal.territory_id);
    let framing_block = format_anti_scapegoat_framing(load);
    let legislators_block = format_top_legislators_section(top_legislators);
    let targets_block = if target_names.is_empty() {
        String::from("- (Nenhum destinatário administrativo direto listado)")
    } else {
        target_names
            .iter()
            .map(|n| format!("- {n}"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let judicial_block = if judicial_names.is_empty() {
        String::from("- (Sem foro judicial de referência listado)")
    } else {
        judicial_names
            .iter()
            .map(|n| format!("- {n}"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let attestation_block = format!(
        "## Lastro Criptográfico e Corroboração Comunitária (Zero PII)\n\
         - **Protocolo / Sinal**: `{}` (`{}`)  \n\
         - **Corroborações**: {} total ({} cidadãos independentes, {} organizações comunitárias)  \n\
         - **Audit Ledger SHA-256**: seq `{}` | `entry_hash` = `{}`  \n\
         - **Resumo SHA-256 do Ofício**: `{}`  \n\
         - **Assinatura PQC Híbrida (`{}`)**: `fingerprint` = `{}`  \n\
         - **Envelope Combinado**: `{}`",
        detail.signal.protocol_code,
        detail.signal.id,
        detail.corroborations.total,
        detail.corroborations.citizens,
        detail.corroborations.community_orgs,
        ledger_seq,
        ledger_hash,
        digest_hex,
        pk_info.signature_scheme,
        pk_info.key_fingerprint_sha256,
        sig_env.combined_signature_hex,
    );

    let falabr_lai_markdown = format!(
        "# PEDIDO DE ACESSO À INFORMAÇÃO (LAI) & MANIFESTAÇÃO FALA.BR / CGU\n\n\
         **Canal Oficial**: https://falabr.cgu.gov.br/  \n\
         **Base Legal**: Art. 5º, XXXIII e Art. 37 da CF/88; Lei nº 12.527/2011 (LAI, arts. 10–11, prazo 20 dias).  \n\
         **Território**: {territory_label} (`{}`) | **Macrocampo LOA**: `{}` | **Gravidade**: {}/5\n\n\
         ## Objeto do Pedido (Zero PII)\n\
         {}\n\n\
         ## Quesitos Objetivos à Administração\n\
         1. Informar dotação autorizada, empenhada e paga na LOA vigente vinculada ao equipamento/política afetada.\n\
         2. Apresentar plano de recomposição ou cronograma de atendimento com responsável formal e prazo.\n\n\
         ## Diagnóstico Estrutural (`v_struct` vs `v_op`)\n\
         {framing_block}\n\n\
         ## Destinatários Competentes\n\
         {targets_block}\n\n\
         {attestation_block}\n",
        detail.signal.territory_id,
        detail.signal.policy_domain_code,
        detail.signal.severity,
        detail.signal.summary,
    );

    let mp_tce_defensoria_markdown = format!(
        "# REPRESENTAÇÃO AO MINISTÉRIO PÚBLICO, TRIBUNAL DE CONTAS E DEFENSORIA PÚBLICA\n\n\
         **Base Legal**: Arts. 70–71, 127, 129 e 134 da CF/88; Lei nº 7.347/1985 (ACP); Lei nº 8.069/1990 (ECA, quando aplicável).  \n\
         **Território**: {territory_label} (`{}`) | **Estágio**: {} | **Confiança**: `{}`\n\n\
         ## Fatos Sanitizados e Evidência Corroborada\n\
         {}\n\n\
         ## Enquadramento Estrutural vs Operacional (`v_struct` vs `v_op`)\n\
         {framing_block}\n\n\
         ## Órgãos Acionados & Foros de Referência\n\
         ### Destinatários Administrativos e de Controle\n\
         {targets_block}\n\n\
         ### Referências Judiciais / Garantidores\n\
         {judicial_block}\n\n\
         {attestation_block}\n",
        detail.signal.territory_id,
        detail.signal.current_escalation_stage,
        detail.signal.trust_tier,
        detail.signal.summary,
    );

    let acao_popular_minuta_markdown = format!(
        "# MINUTA DE AÇÃO POPULAR / LITÍGIO ESTRATÉGICO CÍVICO\n\n\
         **Fundamento Constitucional**: Art. 5º, LXXIII da CF/88 e Lei nº 4.717/1965 (Ação Popular) / Lei nº 7.347/1985.  \n\
         **Território**: {territory_label} (`{}`) | **Macrocampo LOA**: `{}`\n\n\
         ## 1. Dos Fatos e da Relevância Coletiva (Zero PII)\n\
         {}\n\n\
         ## 2. Da Prova de Lesividade / Omissão Estrutural (`v_struct` vs `v_op`)\n\
         {framing_block}\n\n\
         ## 3. Dos Requerimentos Preliminares\n\
         - Juntada integral da execução orçamentária (LOA) e contratos vinculados.\n\
         - Adoção de medidas estruturais corretivas sem punição indevida de agentes sem meios materiais.\n\n\
         {attestation_block}\n",
        detail.signal.territory_id,
        detail.signal.policy_domain_code,
        detail.signal.summary,
    );

    let top_legislators_notice_markdown = format!(
        "# NOTIFICAÇÃO CÍVICA AOS PARLAMENTARES MAIS VOTADOS NO TERRITÓRIO (TOP-3 TSE)\n\n\
         **Território**: {territory_label} (`{}`) | **Macrocampo LOA**: `{}` | **Gravidade**: {}/5\n\n\
         ## 1. Demanda Territorial Corroborada\n\
         {}\n\n\
         ## 2. Parlamentares Identificados no Território (Base TSE)\n\
         {legislators_block}\n\n\
         ## 3. Cobrança Orçamentária e Fiscalização (`v_struct` vs `v_op`)\n\
         {framing_block}\n\n\
         Solicita-se atuação legislativa (requerimento de informações, audiência pública e direcionamento de emendas/LOA) compatível com a natureza estrutural ou operacional diagnosticada.\n\n\
         {attestation_block}\n",
        detail.signal.territory_id,
        detail.signal.policy_domain_code,
        detail.signal.severity,
        detail.signal.summary,
    );

    json!({
        "falabr_lai_markdown": falabr_lai_markdown,
        "mp_tce_defensoria_markdown": mp_tce_defensoria_markdown,
        "acao_popular_minuta_markdown": acao_popular_minuta_markdown,
        "top_legislators_notice_markdown": top_legislators_notice_markdown,
    })
}

/// Gera pacote pronto para protocolo oficial (Eixo F): ofício formal fundamentado + canais
/// oficiais validados (.gov.br/.mp.br/.leg.br/.tc.br) + assinatura pós-quântica `ed25519+ml-dsa-65`
/// + pacotes jurídicos 1-touch com enquadramento anti-bode-expiatório (`v_struct` vs `v_op`) e Top-3 TSE.
pub async fn signal_dispatch_pack_handler(
    State(state): State<AppState>,
    AxumPath(signal_id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let ctx = state.oltp.get_signal_dispatch_context(&signal_id).await?;
    let detail = ctx.detail;
    let structural_load = ctx.structural_load;
    let top_legislators = ctx.top_legislators;

    let mut direct_targets = Vec::new();
    let mut judicial_refs = Vec::new();

    for t in &detail.targets {
        let channels = ctx
            .authority_channels
            .get(&t.authority_unit_id)
            .cloned()
            .unwrap_or_else(|| json!({}));
        let item = json!({
            "authority_unit_id": t.authority_unit_id,
            "authority_name": t.authority_name,
            "raci_role": t.raci_role,
            "activation_stage": t.activation_stage,
            "status": t.status,
            "official_channels": channels,
        });
        if t.status == "reference_only" {
            judicial_refs.push(item);
        } else {
            direct_targets.push(item);
        }
    }

    let target_names: Vec<String> = direct_targets
        .iter()
        .filter_map(|v| {
            v.get("authority_name")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect();
    let judicial_names: Vec<String> = judicial_refs
        .iter()
        .filter_map(|v| {
            v.get("authority_name")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect();
    let oficio_markdown = format!(
        "# OFÍCIO CÍVICO ALGEDÔNICO — PROTOCOLO CAPIBA\n\n\
         **ID do Sinal**: `{}`  \n\
         **Território**: {} (`{}`)  \n\
         **Macrocampo LOA**: `{}` | **Natureza**: `{}` | **Gravidade**: {}/5  \n\
         **Estágio Atual**: {} | **Nível de Confiança**: `{}` ({} corroborações)  \n\
         **Fundamentação Legal**: Art. 37 e Art. 227 da CF/88; Lei nº 12.527/2011 (LAI); Lei nº 8.069/1990 (ECA).\n\n\
         ## Síntese Sanitizada (Zero PII)\n{}\n\n\
         ## Destinatários Competentes (Matriz 3D)\n{}\n\n\
         ## Canal Federal Subsidiário\n- Fala.BR / CGU: https://falabr.cgu.gov.br/\n",
        detail.signal.id,
        detail
            .signal
            .territory_name
            .as_deref()
            .unwrap_or(&detail.signal.territory_id),
        detail.signal.territory_id,
        detail.signal.policy_domain_code,
        detail.signal.demand_nature,
        detail.signal.severity,
        detail.signal.current_escalation_stage,
        detail.signal.trust_tier,
        detail.corroborations.total,
        detail.signal.summary,
        target_names
            .iter()
            .map(|n| format!("- {n}"))
            .collect::<Vec<_>>()
            .join("\n"),
    );

    let digest_hex = hex::encode(capiba_core::sha256::sha256(oficio_markdown.as_bytes()));
    let sig_env = state.keypair.sign(digest_hex.as_bytes())?;
    let pk_info = state.keypair.public_key_info();
    let legal_packs = build_legal_packs(
        &detail,
        &structural_load,
        &top_legislators,
        &target_names,
        &judicial_names,
        ctx.ledger_seq,
        &ctx.ledger_hash,
        &digest_hex,
        &pk_info,
        &sig_env,
    );

    Ok(Json(json!({
        "signal_id": detail.signal.id,
        "territory_id": detail.signal.territory_id,
        "territory_name": detail.signal.territory_name,
        "falabr_url": "https://falabr.cgu.gov.br/",
        "direct_dispatch_targets": direct_targets,
        "reference_only_judicial_targets": judicial_refs,
        "oficio_markdown": oficio_markdown,
        "payload_sha256": digest_hex,
        "signature_scheme": pk_info.signature_scheme,
        "public_key_fingerprint": pk_info.key_fingerprint_sha256,
        "signature_hex": sig_env.combined_signature_hex,
        "signature_envelope": sig_env,
        "structural_load": structural_load,
        "top_legislators": top_legislators,
        "legal_packs": legal_packs,
        "generated_at": utc_now_iso(),
    })))
}

fn extract_authority_pubkeys(channels: &Value) -> Vec<String> {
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

        let (resolved_pk, action_nullifier, actor_pep_declared) = if let Some(pass) = eligibility_pass {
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
            let ephem_territory_hash = sha256_hex(format!("{ephem}:{sig_territory}").as_bytes());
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
                format!("attestation:{action_kind}|{signal_id}|{ephem}|{nonce_val}").as_bytes(),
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

        let actor_sig = sig_opt.ok_or_else(|| {
            StoreError::Auth {
                status: 401,
                message: String::from("Assinatura Ed25519 da testemunha obrigatória."),
            }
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
        if state.identity_store.is_some() {
            authorize_operator_or_citizen_async(
                state,
                headers,
                !state.operator_public_keys_hex.is_empty(),
                nonce,
                None,
                "osc-attest",
                op_msg.as_bytes(),
            )
            .await?;
        } else if !has_operator_headers(headers)
            || verify_operator_headers_async(
                state,
                headers,
                nonce,
                None,
                "osc-attest",
                op_msg.as_bytes(),
            )
            .await?
            .is_none()
        {
            return Err(StoreError::Auth {
                status: 401,
                message: String::from("Assinatura de operador obrigatória neste papel de nó."),
            });
        }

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
                    org_id,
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
                    org_id,
                    summary,
                    evidence_hash,
                    Some(&outbox_ctx),
                )
                .await?
        };
        let mut out = serde_json::to_value(LedgerEventApiOut::from(entry))?;
        if let Some(obj) = out.as_object_mut() {
            obj.insert(
                String::from("single_channel_j1_diagnostic"),
                serde_json::Value::Bool(true),
            );
            obj.insert(
                String::from("independent_channels_n"),
                serde_json::json!(1),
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
/// Reabertura atestada `resolved_confirmed -> reopened` com cooldown, nova evidência + rationale,
/// quórum/assinatura e espelhamento obrigatório na fita imutável `CustodyLedger::REOPEN_LOG`.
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
/// Registra evento append-only de retratação pelo autor original ou OSC verificada,
/// mantendo sinais já corroborados pela comunidade vivos e arquivando sinais sem corroboração.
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
        let (actor_kind, ref_hash) = if verify_operator_headers_async(
            &state,
            &headers,
            nonce.as_deref(),
            body.actor_signature_hex.as_deref(),
            "osc-retract",
            op_msg.as_bytes(),
        )
        .await?
        .is_some()
        {
            (String::from("operator"), None)
        } else {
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
            let _ = profile;
            (String::from("osc"), Some(pk_norm))
        };
        RetractSignalInput {
            signal_id: signal_id.clone(),
            summary: body.summary,
            actor_kind,
            community_org_id: Some((*oid).to_owned()),
            actor_ref_hash: ref_hash,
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
