#![forbid(unsafe_code)]

//! Rotas do Audit Ledger encadeado SHA-256, checkpoints Merkle PQC e manifesto de âncoras.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use capiba_store::ledger_repo::{
    CheckpointProofBundle, LedgerCheckpointOut, create_signed_checkpoint, latest_checkpoint,
    verify_chain,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::dto::CreateCheckpointReq;
use crate::error::ApiResult;
use crate::scheduler::read_merkle_anchors;
use crate::security::{authorize_operator_or_citizen, header_str};
use crate::state::{AppState, run_db, run_dual_db};

#[derive(Deserialize, Default)]
pub struct LedgerVerifyQuery {
    pub full: Option<bool>,
}

pub async fn ledger_verify_handler(
    State(state): State<AppState>,
    Query(q): Query<LedgerVerifyQuery>,
) -> ApiResult<Json<Value>> {
    let cp = state.oltp.latest_checkpoint().await?;
    let proof_url = cp.as_ref().map(|c| format!("/api/ledger/proof/{}", c.id));
    if q.full == Some(true) {
        let res = state.oltp.verify_full_chain().await?;
        Ok(Json(json!({
            "valid": res.valid,
            "checked_entries": res.checked_entries,
            "delta_checked_entries": res.checked_entries,
            "verify_mode": "full",
            "last_entry_hash": res.last_entry_hash,
            "error": res.error,
            "latest_checkpoint": cp,
            "latest_checkpoint_proof_url": proof_url,
        })))
    } else {
        let res = state.oltp.verify_incremental_from_checkpoint().await?;
        Ok(Json(json!({
            "valid": res.valid,
            "checked_entries": res.checked_entries,
            "delta_checked_entries": res.delta_checked_entries,
            "verify_mode": res.verify_mode,
            "checkpoint_seq_end": res.checkpoint_seq_end,
            "last_entry_hash": res.last_entry_hash,
            "error": res.error,
            "latest_checkpoint": cp,
            "latest_checkpoint_proof_url": proof_url,
        })))
    }
}

pub async fn ledger_checkpoint_proof_handler(
    State(state): State<AppState>,
    AxumPath(checkpoint_id): AxumPath<i64>,
) -> ApiResult<Json<CheckpointProofBundle>> {
    let proof = state.oltp.get_checkpoint_proof(checkpoint_id).await?;
    Ok(Json(proof))
}

pub async fn ledger_checkpoint_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Option<Json<CreateCheckpointReq>>,
) -> ApiResult<(StatusCode, Json<LedgerCheckpointOut>)> {
    let anchor = body.and_then(|j| j.0.external_anchor_ref);
    let kp = Arc::clone(&state.keypair);
    let op_keys = state.operator_public_keys_hex.clone();
    let cp = run_dual_db(&state, move |id_conn, pub_conn| {
        let nonce = header_str(&headers, "x-capiba-nonce");
        let msg = format!(
            "capiba:checkpoint:v1|{}|{}",
            anchor.as_deref().unwrap_or(""),
            nonce.as_deref().unwrap_or("")
        );
        authorize_operator_or_citizen(
            id_conn,
            pub_conn,
            &headers,
            &op_keys,
            !op_keys.is_empty(),
            nonce.as_deref(),
            None,
            "checkpoint",
            msg.as_bytes(),
        )?;
        create_signed_checkpoint(pub_conn, anchor.as_deref(), Some(kp.as_ref()), None)
    })
    .await?;
    Ok((StatusCode::CREATED, Json(cp)))
}

pub async fn ledger_anchors_handler(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let kp = Arc::clone(&state.keypair);
    let anchor_path = state.scheduler.merkle_anchor_path.clone();
    let out = run_db(&state, move |conn| {
        let ver = verify_chain(conn)?;
        let cp = latest_checkpoint(conn)?;
        let anchors = read_merkle_anchors(&anchor_path, 50);
        let pub_info = kp.public_key_info();
        let cp_root = cp
            .as_ref()
            .map(|c| c.merkle_root.as_str())
            .unwrap_or(&ver.last_entry_hash);
        let cp_id = cp.as_ref().map(|c| c.id).unwrap_or(0);
        let manifest_msg = format!(
            "capiba:anchors_manifest:v1|valid={}|entries={}|last={}|cp={}|root={}|anchors={}",
            ver.valid,
            ver.checked_entries,
            ver.last_entry_hash,
            cp_id,
            cp_root,
            anchors.len(),
        );
        let manifest_sig = kp.sign(manifest_msg.as_bytes())?;
        Ok(json!({
            "signature_scheme": pub_info.signature_scheme,
            "public_key": pub_info,
            "ledger_valid": ver.valid,
            "ledger_entries": ver.checked_entries,
            "last_entry_hash": ver.last_entry_hash,
            "latest_checkpoint": cp,
            "anchor_file_path": anchor_path.display().to_string(),
            "anchors_count": anchors.len(),
            "anchors": anchors,
            "manifest_signed_message": manifest_msg,
            "manifest_signature": manifest_sig,
            "verification_instructions": [
                "1. Verifique public_key (ed25519+ml-dsa-65) comparando key_fingerprint_sha256 com GET /api/crypto/public-key.",
                "2. Valide manifest_signature sobre manifest_signed_message usando Ed25519 e ML-DSA-65.",
                "3. Para cada entrada em anchors[] (ou data/merkle_anchors.jsonl), valide signature_envelope sobre signed_message e confira merkle_root com GET /api/ledger/verify."
            ]
        }))
    })
    .await?;
    Ok(Json(out))
}
