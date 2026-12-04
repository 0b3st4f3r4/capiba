#![forbid(unsafe_code)]

//! Rotas do Motor Algedônico: preview da Matriz 3D, submissão/listagem/detalhe de sinais,
//! sinais similares, corroboração, me-too, co-responsabilidade, dossiê PQC, pacote de
//! despacho oficial (Eixo F / Fala.BR) e fluxo anti-maquiagem (resposta/contestação/escalonamento/confirmação).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use capiba_core::cpf::pseudonymize_actor;
use capiba_store::algedonia_repo::{
    SignalDetailOut, SignalReceiptOut, SignalSummaryOut, SubmitSignalInput,
    confirm_community_resolution, contest_authority_response, corroborate_signal,
    escalate_overdue_signal, generate_verifiable_dossier, get_signal_detail, list_signals,
    record_authority_response, submit_signal,
};
use capiba_store::auth_repo::check_territory_eligibility;
use capiba_store::error::StoreError;
use capiba_store::geo_repo::{parse_device_coords, verify_device_in_territory};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::reputation_repo::{SimilarSignalOut, find_similar_open_signals};
use capiba_store::routing_repo::{
    add_co_responsible_authority, infer_dimensions_from_facility, resolve_matrix_targets,
};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::dto::{
    AddAuthorityReq, AuthorityResponseReq, ConfirmResolutionReq, ContestResponseReq,
    CorroborateReq, EscalateReq, LedgerEventApiOut, ListSignalsQuery, MeTooReq, PreviewRoutingReq,
    PreviewRoutingResp, SimilarQuery, SubmitSignalReq,
};
use crate::error::ApiResult;
use crate::state::{AppState, extract_bearer_token, require_citizen_sync, run_db};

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
    let token = extract_bearer_token(&headers);
    let salt = state.salt.clone();
    let coords = match (body.device_lat, body.device_lon) {
        (Some(lat), Some(lon)) => Some(parse_device_coords(lat, lon, body.device_accuracy_m)?),
        _ => None,
    };

    let receipt = run_db(&state, move |conn| {
        let citizen = require_citizen_sync(conn, token.as_deref())?;
        let loc_ver = verify_device_in_territory(
            conn,
            &body.territory_id,
            coords.as_ref(),
            body.facility_id.as_deref(),
        )?;
        let elig = check_territory_eligibility(conn, &citizen, &body.territory_id)?;
        if !elig.allowed && !loc_ver.matched {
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

        let pseudonym =
            pseudonymize_actor(&format!("acct:{}", citizen.id), &body.territory_id, &salt);
        submit_signal(
            conn,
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
    let token = extract_bearer_token(&headers);
    let salt = state.salt.clone();
    let coords = match (body.device_lat, body.device_lon) {
        (Some(lat), Some(lon)) => Some(parse_device_coords(lat, lon, body.device_accuracy_m)?),
        _ => None,
    };

    let receipt = run_db(&state, move |conn| {
        let sig_territory: String = conn
            .query_row(
                "SELECT territory_id FROM algedonic_signals WHERE id = ?1",
                [&signal_id],
                |r| r.get(0),
            )
            .map_err(|_| StoreError::NotFound(format!("Sinal inexistente: {signal_id}")))?;

        let raw_actor = if body.corroborator_type == "citizen" {
            let citizen = require_citizen_sync(conn, token.as_deref())?;
            let loc_ver =
                verify_device_in_territory(conn, &sig_territory, coords.as_ref(), None)?;
            let elig = check_territory_eligibility(conn, &citizen, &sig_territory)?;
            if !elig.allowed && !loc_ver.matched {
                return Err(StoreError::TerritoryNotEligible {
                    detail: elig.reason,
                    home_territory_id: citizen.home_territory_id,
                    home_rpa_id: citizen.home_rpa_id,
                    target_territory_id: sig_territory,
                });
            }
            format!("acct:{}", citizen.id)
        } else if let Some(ref oid) = body.community_org_id {
            format!("org:{oid}")
        } else {
            body.corroborator_id
                .unwrap_or_else(|| Uuid::new_v4().to_string())
        };

        let actor_hash = pseudonymize_actor(&raw_actor, &sig_territory, &salt);
        corroborate_signal(
            conn,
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
    let token = extract_bearer_token(&headers);
    let salt = state.salt.clone();
    let coords = match (body.device_lat, body.device_lon) {
        (Some(lat), Some(lon)) => Some(parse_device_coords(lat, lon, body.device_accuracy_m)?),
        _ => None,
    };

    let receipt = run_db(&state, move |conn| {
        let citizen = require_citizen_sync(conn, token.as_deref())?;
        let sig_territory: String = conn
            .query_row(
                "SELECT territory_id FROM algedonic_signals WHERE id = ?1",
                [&signal_id],
                |r| r.get(0),
            )
            .map_err(|_| StoreError::NotFound(format!("Sinal inexistente: {signal_id}")))?;

        let loc_ver = verify_device_in_territory(conn, &sig_territory, coords.as_ref(), None)?;
        let elig = check_territory_eligibility(conn, &citizen, &sig_territory)?;
        if !elig.allowed && !loc_ver.matched {
            return Err(StoreError::TerritoryNotEligible {
                detail: elig.reason,
                home_territory_id: citizen.home_territory_id,
                home_rpa_id: citizen.home_rpa_id,
                target_territory_id: sig_territory,
            });
        }
        let actor_hash =
            pseudonymize_actor(&format!("acct:{}", citizen.id), &sig_territory, &salt);
        corroborate_signal(
            conn,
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
    AxumPath(signal_id): AxumPath<String>,
    Json(body): Json<AddAuthorityReq>,
) -> ApiResult<(StatusCode, Json<LedgerEventApiOut>)> {
    let entry = run_db(&state, move |conn| {
        add_co_responsible_authority(
            conn,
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
    AxumPath(signal_id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let kp = Arc::clone(&state.keypair);
    let dossier = run_db(&state, move |conn| {
        generate_verifiable_dossier(conn, &signal_id, Some(kp.as_ref()))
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

pub async fn respond_signal_handler(
    State(state): State<AppState>,
    AxumPath(signal_id): AxumPath<String>,
    Json(body): Json<AuthorityResponseReq>,
) -> ApiResult<Json<LedgerEventApiOut>> {
    let entry = run_db(&state, move |conn| {
        record_authority_response(
            conn,
            &signal_id,
            &body.authority_unit_id,
            &body.summary,
            body.evidence_hash.as_deref(),
            body.verified_by_authority,
        )
    })
    .await?;
    Ok(Json(entry.into()))
}

pub async fn contest_signal_handler(
    State(state): State<AppState>,
    AxumPath(signal_id): AxumPath<String>,
    Json(body): Json<ContestResponseReq>,
) -> ApiResult<Json<LedgerEventApiOut>> {
    let entry = run_db(&state, move |conn| {
        contest_authority_response(
            conn,
            &signal_id,
            &body.community_org_id,
            &body.contested_authority_id,
            &body.summary,
            body.evidence_hash.as_deref(),
        )
    })
    .await?;
    Ok(Json(entry.into()))
}

pub async fn escalate_signal_handler(
    State(state): State<AppState>,
    AxumPath(signal_id): AxumPath<String>,
    Json(body): Json<EscalateReq>,
) -> ApiResult<Json<LedgerEventApiOut>> {
    let entry = run_db(&state, move |conn| {
        escalate_overdue_signal(conn, &signal_id, &body.summary)
    })
    .await?;
    Ok(Json(entry.into()))
}

pub async fn confirm_resolution_handler(
    State(state): State<AppState>,
    AxumPath(signal_id): AxumPath<String>,
    Json(body): Json<ConfirmResolutionReq>,
) -> ApiResult<Json<LedgerEventApiOut>> {
    let entry = run_db(&state, move |conn| {
        confirm_community_resolution(
            conn,
            &signal_id,
            &body.community_org_id,
            &body.summary,
            body.evidence_hash.as_deref(),
        )
    })
    .await?;
    Ok(Json(entry.into()))
}
