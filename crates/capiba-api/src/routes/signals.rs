#![forbid(unsafe_code)]

//! Rotas do Motor Algedônico: preview da Matriz 3D, submissão/listagem/detalhe de sinais,
//! sinais similares, corroboração, me-too, co-responsabilidade, dossiê PQC, pacote de
//! despacho oficial (Eixo F / Fala.BR) e fluxo anti-maquiagem (resposta/contestação/escalonamento/confirmação).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use capiba_core::cpf::pseudonymize_actor;
use capiba_core::sha256::sha256_hex;
use capiba_store::algedonia_repo::{
    CommunityAttestationInput, SignalDetailOut, SignalReceiptOut, SignalSummaryOut,
    SubmitSignalInput, confirm_community_resolution, contest_authority_response,
    corroborate_signal, escalate_overdue_signal, generate_verifiable_dossier, get_signal_detail,
    list_signals, record_authority_response, submit_community_attestation, submit_signal,
};
use capiba_store::auth_repo::{
    TerritorialEligibilityPass, check_territory_eligibility, current_epoch_day,
    verify_territorial_eligibility_pass,
};
use capiba_store::error::StoreError;
use capiba_store::geo_repo::{parse_device_coords, verify_device_in_territory};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::pqc::{consume_capability, verify_ed25519_strict_hex};
use capiba_store::reputation_repo::{SimilarSignalOut, find_similar_open_signals};
use capiba_store::routing_repo::{
    add_co_responsible_authority, infer_dimensions_from_facility, resolve_matrix_targets,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rusqlite::OptionalExtension;
use serde_json::{Value, json};

use crate::dto::{
    AddAuthorityReq, AuthorityResponseReq, ConfirmResolutionReq, ContestResponseReq,
    CorroborateReq, EscalateReq, LedgerEventApiOut, ListSignalsQuery, MeTooReq, PreviewRoutingReq,
    PreviewRoutingResp, SimilarQuery, SubmitSignalReq,
};
use crate::error::ApiResult;
use crate::security::{
    authorize_operator_or_citizen, header_str, verify_and_consume_ephemeral_pass,
    verify_operator_headers,
};
use crate::state::{
    AppState, extract_session_token, require_citizen_sync, run_db, run_dual_db,
};

pub async fn preview_routing_handler(
    State(state): State<AppState>,
    Json(body): Json<PreviewRoutingReq>,
) -> ApiResult<Json<PreviewRoutingResp>> {
    let resp = run_db(&state, move |conn| {
        let (domain_code, sphere, managing_auth_id) = infer_dimensions_from_facility(
            conn,
            body.facility_id.as_deref(),
            body.policy_domain_code.as_deref(),
            body.federative_sphere.as_deref(),
        )?;
        let targets = resolve_matrix_targets(
            conn,
            &body.territory_id,
            &domain_code,
            &body.demand_nature,
            &sphere,
            managing_auth_id.as_deref(),
        )?;
        Ok(PreviewRoutingResp {
            territory_id: body.territory_id,
            facility_id: body.facility_id,
            policy_domain_code: domain_code,
            demand_nature: body.demand_nature,
            federative_sphere: sphere,
            managing_authority_id: managing_auth_id,
            targets,
        })
    })
    .await?;
    Ok(Json(resp))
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
    let salt = state.salt.clone();
    let kp = Arc::clone(&state.keypair);
    let coords = match (body.device_lat, body.device_lon) {
        (Some(lat), Some(lon)) => Some(parse_device_coords(lat, lon, body.device_accuracy_m)?),
        _ => None,
    };

    let receipt = run_dual_db(&state, move |id_conn, pub_conn| {
        let loc_ver = verify_device_in_territory(
            pub_conn,
            &body.territory_id,
            coords.as_ref(),
            body.facility_id.as_deref(),
        )?;

        let pseudonym = if let Some(ref pass) = body.eligibility_pass {
            let nonce_str = nonce.as_deref().unwrap_or("");
            let msg = format!(
                "capiba:signal:v1|{}|{}|{}",
                body.territory_id,
                nonce_str,
                sha256_hex(body.summary.as_bytes())
            );
            let ephem_pk = verify_and_consume_ephemeral_pass(
                pub_conn,
                kp.as_ref(),
                pass,
                &body.territory_id,
                nonce.as_deref(),
                sig_hex.as_deref(),
                "signal",
                msg.as_bytes(),
            )?;
            sha256_hex(format!("{}:{}", ephem_pk, body.territory_id).as_bytes())
        } else {
            let citizen = require_citizen_sync(id_conn, token.as_deref())?;
            let elig = check_territory_eligibility(
                id_conn,
                pub_conn,
                &citizen,
                &body.territory_id,
            )?;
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
                });
            }
            pseudonymize_actor(&format!("acct:{}", citizen.id), &body.territory_id, &salt)
        };

        submit_signal(
            pub_conn,
            &SubmitSignalInput {
                territory_id: body.territory_id,
                summary: body.summary,
                severity: body.severity,
                reporter_pseudonym_hash: pseudonym,
                policy_domain_code: body.policy_domain_code,
                demand_nature: body.demand_nature,
                federative_sphere: body.federative_sphere,
                facility_id: body.facility_id,
                external_protocol_channel: body.external_protocol_channel,
                external_protocol_code: body.external_protocol_code,
                location_verification_status: String::from(loc_ver.status.as_code()),
            },
            None,
        )
    })
    .await?;

    Ok((StatusCode::CREATED, Json(receipt)))
}

pub async fn list_signals_handler(
    State(state): State<AppState>,
    Query(q): Query<ListSignalsQuery>,
) -> ApiResult<Json<Vec<SignalSummaryOut>>> {
    let items = run_db(&state, move |conn| {
        list_signals(
            conn,
            q.territory_id.as_deref(),
            q.policy_domain_code.as_deref(),
            q.trust_tier.as_deref(),
            q.min_stage,
            100,
        )
    })
    .await?;
    Ok(Json(items))
}

pub async fn similar_signals_handler(
    State(state): State<AppState>,
    Query(q): Query<SimilarQuery>,
) -> ApiResult<Json<Vec<SimilarSignalOut>>> {
    let limit = q.limit.clamp(1, 20);
    let items = run_db(&state, move |conn| {
        find_similar_open_signals(
            conn,
            &q.territory_id,
            q.policy_domain_code.as_deref(),
            q.facility_id.as_deref(),
            limit,
        )
    })
    .await?;
    Ok(Json(items))
}

pub async fn get_signal_detail_handler(
    State(state): State<AppState>,
    AxumPath(signal_id): AxumPath<String>,
) -> ApiResult<Json<SignalDetailOut>> {
    let detail = run_db(&state, move |conn| get_signal_detail(conn, &signal_id)).await?;
    Ok(Json(detail))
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
    let salt = state.salt.clone();
    let kp = Arc::clone(&state.keypair);
    let op_keys = state.operator_public_keys_hex.clone();
    let coords = match (body.device_lat, body.device_lon) {
        (Some(lat), Some(lon)) => Some(parse_device_coords(lat, lon, body.device_accuracy_m)?),
        _ => None,
    };

    let receipt = run_dual_db(&state, move |id_conn, pub_conn| {
        let sig_territory: String = pub_conn
            .query_row(
                "SELECT territory_id FROM algedonic_signals WHERE id = ?1",
                [&signal_id],
                |r| r.get(0),
            )
            .map_err(|_| StoreError::NotFound(format!("Sinal inexistente: {signal_id}")))?;

        let actor_hash = if body.corroborator_type == "citizen" {
            let _ = verify_device_in_territory(pub_conn, &sig_territory, coords.as_ref(), None)?;
            if let Some(ref pass) = body.eligibility_pass {
                let msg = format!(
                    "capiba:corroborate:v1|{}|{}",
                    signal_id,
                    nonce.as_deref().unwrap_or("")
                );
                let ephem_pk = verify_and_consume_ephemeral_pass(
                    pub_conn,
                    kp.as_ref(),
                    pass,
                    &sig_territory,
                    nonce.as_deref(),
                    sig_hex.as_deref(),
                    "corroborate",
                    msg.as_bytes(),
                )?;
                sha256_hex(format!("{}:{}", ephem_pk, sig_territory).as_bytes())
            } else {
                let citizen = require_citizen_sync(id_conn, token.as_deref())?;
                let elig = check_territory_eligibility(
                    id_conn,
                    pub_conn,
                    &citizen,
                    &sig_territory,
                )?;
                if !elig.allowed {
                    return Err(StoreError::TerritoryNotEligible {
                        detail: elig.reason,
                        home_territory_id: citizen.home_territory_id,
                        home_rpa_id: citizen.home_rpa_id,
                        target_territory_id: sig_territory,
                    });
                }
                pseudonymize_actor(&format!("acct:{}", citizen.id), &sig_territory, &salt)
            }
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
            authorize_operator_or_citizen(
                id_conn,
                pub_conn,
                &headers,
                &op_keys,
                !op_keys.is_empty(),
                nonce.as_deref(),
                sig_hex.as_deref(),
                "corroborate-org",
                op_msg.as_bytes(),
            )?;
            pseudonymize_actor(&format!("org:{org_id}"), &sig_territory, &salt)
        };

        corroborate_signal(
            pub_conn,
            &signal_id,
            &body.corroborator_type,
            &actor_hash,
            body.community_org_id.as_deref(),
            body.note.as_deref(),
            None,
        )
    })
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
    let salt = state.salt.clone();
    let kp = Arc::clone(&state.keypair);
    let coords = match (body.device_lat, body.device_lon) {
        (Some(lat), Some(lon)) => Some(parse_device_coords(lat, lon, body.device_accuracy_m)?),
        _ => None,
    };

    let receipt = run_dual_db(&state, move |id_conn, pub_conn| {
        let sig_territory: String = pub_conn
            .query_row(
                "SELECT territory_id FROM algedonic_signals WHERE id = ?1",
                [&signal_id],
                |r| r.get(0),
            )
            .map_err(|_| StoreError::NotFound(format!("Sinal inexistente: {signal_id}")))?;
        let _ = verify_device_in_territory(pub_conn, &sig_territory, coords.as_ref(), None)?;

        let actor_hash = if let Some(ref pass) = body.eligibility_pass {
            let msg = format!(
                "capiba:corroborate:v1|{}|{}",
                signal_id,
                nonce.as_deref().unwrap_or("")
            );
            let ephem_pk = verify_and_consume_ephemeral_pass(
                pub_conn,
                kp.as_ref(),
                pass,
                &sig_territory,
                nonce.as_deref(),
                sig_hex.as_deref(),
                "corroborate",
                msg.as_bytes(),
            )?;
            sha256_hex(format!("{}:{}", ephem_pk, sig_territory).as_bytes())
        } else {
            let citizen = require_citizen_sync(id_conn, token.as_deref())?;
            let elig =
                check_territory_eligibility(id_conn, pub_conn, &citizen, &sig_territory)?;
            if !elig.allowed {
                return Err(StoreError::TerritoryNotEligible {
                    detail: elig.reason,
                    home_territory_id: citizen.home_territory_id,
                    home_rpa_id: citizen.home_rpa_id,
                    target_territory_id: sig_territory,
                });
            }
            pseudonymize_actor(&format!("acct:{}", citizen.id), &sig_territory, &salt)
        };

        corroborate_signal(
            pub_conn,
            &signal_id,
            "citizen",
            &actor_hash,
            None,
            body.note.as_deref(),
            None,
        )
    })
    .await?;

    Ok(Json(receipt))
}

pub async fn add_authority_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(signal_id): AxumPath<String>,
    Json(body): Json<AddAuthorityReq>,
) -> ApiResult<(StatusCode, Json<LedgerEventApiOut>)> {
    let op_keys = state.operator_public_keys_hex.clone();
    let entry = run_dual_db(&state, move |id_conn, pub_conn| {
        let nonce = header_str(&headers, "x-capiba-nonce");
        let msg = format!(
            "capiba:add-authority:v1|{}|{}|{}",
            signal_id,
            body.authority_unit_id,
            nonce.as_deref().unwrap_or("")
        );
        authorize_operator_or_citizen(
            id_conn,
            pub_conn,
            &headers,
            &op_keys,
            false,
            nonce.as_deref(),
            None,
            "add-authority",
            msg.as_bytes(),
        )?;
        add_co_responsible_authority(
            pub_conn,
            &signal_id,
            &body.authority_unit_id,
            &body.raci_role,
            body.activation_stage,
            &body.added_by_org_id,
            &body.justification,
        )
    })
    .await?;
    Ok((StatusCode::CREATED, Json(entry.into())))
}

pub async fn issue_dossier_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(signal_id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let kp = Arc::clone(&state.keypair);
    let op_keys = state.operator_public_keys_hex.clone();
    let dossier = run_dual_db(&state, move |id_conn, pub_conn| {
        let nonce = header_str(&headers, "x-capiba-nonce");
        let msg = format!(
            "capiba:dossier:v1|{}|{}",
            signal_id,
            nonce.as_deref().unwrap_or("")
        );
        authorize_operator_or_citizen(
            id_conn,
            pub_conn,
            &headers,
            &op_keys,
            false,
            nonce.as_deref(),
            None,
            "dossier",
            msg.as_bytes(),
        )?;
        generate_verifiable_dossier(pub_conn, &signal_id, Some(kp.as_ref()))
    })
    .await?;
    Ok(Json(dossier))
}

/// Gera pacote pronto para protocolo oficial (Eixo F): ofício formal fundamentado + canais
/// oficiais validados (.gov.br/.mp.br/.leg.br/.tc.br) + assinatura pós-quântica `ed25519+ml-dsa-65`.
pub async fn signal_dispatch_pack_handler(
    State(state): State<AppState>,
    AxumPath(signal_id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let kp = Arc::clone(&state.keypair);
    let pack = run_db(&state, move |conn| {
        let detail = get_signal_detail(conn, &signal_id)?;
        let mut direct_targets = Vec::new();
        let mut judicial_refs = Vec::new();

        for t in &detail.targets {
            let channels_raw: String = conn
                .query_row(
                    "SELECT official_channels_json FROM authority_units WHERE id = ?1",
                    [&t.authority_unit_id],
                    |r| r.get(0),
                )
                .unwrap_or_else(|_| String::from("{}"));
            let channels =
                serde_json::from_str::<Value>(&channels_raw).unwrap_or_else(|_| json!({}));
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
        let sig_env = kp.sign(digest_hex.as_bytes())?;
        let pk_info = kp.public_key_info();

        Ok(json!({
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
            "generated_at": utc_now_iso(),
        }))
    })
    .await?;
    Ok(Json(pack))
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
    let op_keys = state.operator_public_keys_hex.clone();
    let nonce = body
        .nonce
        .clone()
        .or_else(|| header_str(&headers, "x-capiba-nonce"));
    let body_sig = body.signature_hex.clone();

    let entry = run_dual_db(&state, move |id_conn, pub_conn| {
        let channels_raw: Option<String> = pub_conn
            .query_row(
                "SELECT official_channels_json FROM authority_units WHERE id = ?1",
                [&body.authority_unit_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(channels_raw) = channels_raw else {
            return Err(StoreError::NotFound(format!(
                "Autoridade inexistente: {}",
                body.authority_unit_id
            )));
        };
        let channels: Value =
            serde_json::from_str(&channels_raw).unwrap_or_else(|_| json!({}));

        let canonical_msg = format!(
            "capiba:respond:v1|{}|{}|{}",
            signal_id,
            body.authority_unit_id,
            nonce.as_deref().unwrap_or("")
        );

        let auth_pk_hdr = header_str(&headers, "x-capiba-pubkey");
        let auth_sig_hdr = header_str(&headers, "x-capiba-signature").or_else(|| body_sig.clone());

        let verified_by_authority = if let Some(pk_raw) = auth_pk_hdr {
            let pk_norm = pk_raw.to_ascii_lowercase();
            let registered = extract_authority_pubkeys(&channels);
            if !registered.iter().any(|k| k == &pk_norm) {
                return Err(StoreError::Auth {
                    status: 403,
                    message: String::from(
                        "Chave pública informada não corresponde à autoridade registrada.",
                    ),
                });
            }
            let nonce_val = nonce
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| StoreError::Auth {
                    status: 401,
                    message: String::from("Nonce obrigatório (x-capiba-nonce) para resposta da autoridade."),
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
                });
            }
            let cap_id =
                sha256_hex(format!("respond-auth|{signal_id}|{pk_norm}|{nonce_val}").as_bytes());
            let expires_at = (Utc::now() + ChronoDuration::hours(24)).to_rfc3339();
            if !consume_capability(pub_conn, &cap_id, &expires_at)? {
                return Err(StoreError::Auth {
                    status: 401,
                    message: String::from("Nonce de resposta já utilizado (replay bloqueado)."),
                });
            }
            true
        } else if verify_operator_headers(
            pub_conn,
            &headers,
            &op_keys,
            nonce.as_deref(),
            body_sig.as_deref(),
            "respond",
            canonical_msg.as_bytes(),
        )?
        .is_some()
        {
            body.verified_by_authority
        } else {
            let _citizen = require_citizen_sync(id_conn, token.as_deref())?;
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
                });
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
                });
            }
            false
        };

        record_authority_response(
            pub_conn,
            &signal_id,
            &body.authority_unit_id,
            &body.summary,
            body.evidence_hash.as_deref(),
            verified_by_authority,
        )
    })
    .await?;
    Ok(Json(entry.into()))
}

#[allow(clippy::too_many_arguments)]
fn run_community_contest_or_confirm(
    id_conn: &mut capiba_store::db::Connection,
    pub_conn: &mut capiba_store::db::Connection,
    headers: &HeaderMap,
    kp: &capiba_store::pqc::HybridKeypair,
    op_keys: &[String],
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
        let (sig_territory, reporter_hash): (String, String) = pub_conn
            .query_row(
                "SELECT territory_id, reporter_pseudonym_hash FROM algedonic_signals WHERE id = ?1",
                [signal_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|_| StoreError::NotFound(format!("Sinal inexistente: {signal_id}")))?;

        let resolved_pk = if let Some(pass) = eligibility_pass {
            if !verify_territorial_eligibility_pass(kp, pass) {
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
            if !consume_capability(pub_conn, &cap_id, &expires_at)? {
                return Err(StoreError::Auth {
                    status: 401,
                    message: String::from("Nonce de atestação já utilizado (replay bloqueado)."),
                });
            }
            ephem
        } else {
            let token = extract_session_token(headers);
            let citizen = require_citizen_sync(id_conn, token.as_deref())?;
            let elig =
                check_territory_eligibility(id_conn, pub_conn, &citizen, &sig_territory)?;
            if !elig.allowed {
                return Err(StoreError::TerritoryNotEligible {
                    detail: elig.reason,
                    home_territory_id: citizen.home_territory_id,
                    home_rpa_id: citizen.home_rpa_id,
                    target_territory_id: sig_territory,
                });
            }
            pk_opt.ok_or_else(|| {
                StoreError::BadRequest(String::from(
                    "Informe actor_pubkey_hex e actor_signature_hex (ou community_org_id).",
                ))
            })?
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
        let receipt = submit_community_attestation(
            pub_conn,
            &CommunityAttestationInput {
                signal_id: signal_id.to_owned(),
                action_kind: action_kind.to_owned(),
                contested_authority_id: contested_authority_id.map(str::to_owned),
                actor_pubkey_hex: resolved_pk,
                actor_signature_hex: actor_sig,
                summary: summary.to_owned(),
                evidence_hash: evidence_hash.map(str::to_owned),
            },
        )?;
        Ok(serde_json::to_value(receipt)?)
    } else {
        let org_id = org_opt.unwrap_or("");
        let op_msg = format!(
            "capiba:osc-{action_kind}:v1|{}|{}|{}",
            signal_id,
            org_id,
            nonce.unwrap_or("")
        );
        authorize_operator_or_citizen(
            id_conn,
            pub_conn,
            headers,
            op_keys,
            !op_keys.is_empty(),
            nonce,
            None,
            "osc-attest",
            op_msg.as_bytes(),
        )?;

        let entry = if action_kind == "contest" {
            let contested = contested_authority_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    StoreError::BadRequest(String::from(
                        "contested_authority_id obrigatório para contestação via OSC.",
                    ))
                })?;
            contest_authority_response(
                pub_conn,
                signal_id,
                org_id,
                contested,
                summary,
                evidence_hash,
            )?
        } else {
            confirm_community_resolution(pub_conn, signal_id, org_id, summary, evidence_hash)?
        };
        Ok(serde_json::to_value(LedgerEventApiOut::from(entry))?)
    }
}

pub async fn contest_signal_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(signal_id): AxumPath<String>,
    Json(body): Json<ContestResponseReq>,
) -> ApiResult<Json<Value>> {
    let kp = Arc::clone(&state.keypair);
    let op_keys = state.operator_public_keys_hex.clone();
    let nonce = body
        .nonce
        .clone()
        .or_else(|| header_str(&headers, "x-capiba-nonce"));
    let out = run_dual_db(&state, move |id_conn, pub_conn| {
        run_community_contest_or_confirm(
            id_conn,
            pub_conn,
            &headers,
            kp.as_ref(),
            &op_keys,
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
    })
    .await?;
    Ok(Json(out))
}

pub async fn escalate_signal_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(signal_id): AxumPath<String>,
    Json(body): Json<EscalateReq>,
) -> ApiResult<Json<LedgerEventApiOut>> {
    let kp = Arc::clone(&state.keypair);
    let op_keys = state.operator_public_keys_hex.clone();
    let nonce = body
        .nonce
        .clone()
        .or_else(|| header_str(&headers, "x-capiba-nonce"));
    let sig_hex = body
        .signature_hex
        .clone()
        .or_else(|| header_str(&headers, "x-capiba-signature"));

    let entry = run_dual_db(&state, move |id_conn, pub_conn| {
        let sig_territory: String = pub_conn
            .query_row(
                "SELECT territory_id FROM algedonic_signals WHERE id = ?1",
                [&signal_id],
                |r| r.get(0),
            )
            .map_err(|_| StoreError::NotFound(format!("Sinal inexistente: {signal_id}")))?;

        let msg = format!(
            "capiba:escalate:v1|{}|{}",
            signal_id,
            nonce.as_deref().unwrap_or("")
        );

        if let Some(ref pass) = body.eligibility_pass {
            verify_and_consume_ephemeral_pass(
                pub_conn,
                kp.as_ref(),
                pass,
                &sig_territory,
                nonce.as_deref(),
                sig_hex.as_deref(),
                "escalate",
                msg.as_bytes(),
            )?;
        } else {
            authorize_operator_or_citizen(
                id_conn,
                pub_conn,
                &headers,
                &op_keys,
                false,
                nonce.as_deref(),
                sig_hex.as_deref(),
                "escalate",
                msg.as_bytes(),
            )?;
        }

        escalate_overdue_signal(pub_conn, &signal_id, &body.summary)
    })
    .await?;
    Ok(Json(entry.into()))
}

pub async fn confirm_resolution_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(signal_id): AxumPath<String>,
    Json(body): Json<ConfirmResolutionReq>,
) -> ApiResult<Json<Value>> {
    let kp = Arc::clone(&state.keypair);
    let op_keys = state.operator_public_keys_hex.clone();
    let nonce = body
        .nonce
        .clone()
        .or_else(|| header_str(&headers, "x-capiba-nonce"));
    let out = run_dual_db(&state, move |id_conn, pub_conn| {
        run_community_contest_or_confirm(
            id_conn,
            pub_conn,
            &headers,
            kp.as_ref(),
            &op_keys,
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
    })
    .await?;
    Ok(Json(out))
}
