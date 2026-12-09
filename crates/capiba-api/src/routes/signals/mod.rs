#![forbid(unsafe_code)]

//! Algedonic Engine routes: 3D Matrix preview, signal submission/listing/detail,
//! similar signals, corroboration, me-too, co-responsibility, PQC dossier, official
//! dispatch pack (Axis F / Fala.BR), and anti-cosmetic resolution workflow
//! (response / contestation / escalation / confirmation / reopen / retract).

use axum::http::HeaderMap;
use capiba_core::sha256::sha256_hex;
use capiba_store::algedonia_repo::MediatedEntityProfileOut;
use capiba_store::error::StoreError;
use capiba_store::pqc::verify_ed25519_strict_hex;
use chrono::{Duration as ChronoDuration, Utc};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::ApiResult;
use crate::security::header_str;
use crate::state::AppState;

mod queries;
mod submit;
#[cfg(test)]
mod tests;
mod workflow;

pub use queries::{
    get_signal_detail_handler, issue_dossier_handler, list_signals_handler,
    signal_dispatch_pack_handler, similar_signals_handler,
};
pub(crate) use queries::find_sumula227_suppressed_ids_by_ids;
pub use submit::{
    add_authority_handler, corroborate_handler, create_signal_handler, me_too_handler,
    preview_routing_handler,
};
pub use workflow::{
    confirm_resolution_handler, contest_signal_handler, escalate_signal_handler,
    reopen_signal_handler, respond_signal_handler, retract_signal_handler,
};

pub(super) fn unix_now_secs_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(super) struct MediatedAuthChallenge<'a> {
    pub entity_id: &'a str,
    pub body_pk: Option<&'a str>,
    pub nonce: Option<&'a str>,
    pub sig_hex: Option<&'a str>,
    pub cap_prefix: &'a str,
    pub canonical_msg: &'a [u8],
}

pub(super) async fn verify_mediated_entity_ed25519(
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
    if !profile.pubkeys_hex.iter().any(|k| k == &pk_norm) {
        return Err(StoreError::Auth {
            status: 403,
            message: format!(
                "Chave pública informada não corresponde à chave Ed25519 registrada de '{clean_id}'."
            ),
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
