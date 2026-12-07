#![forbid(unsafe_code)]

//! SHA-256 hash-chained Audit Ledger, PQC Merkle checkpoints, and anchor manifest routes.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use capiba_store::ledger_repo::{
    CheckpointProofBundle, LedgerCheckpointOut, verify_checkpoint_hybrid_sig_with_epochs,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::dto::CreateCheckpointReq;
use crate::error::ApiResult;
use crate::scheduler::read_merkle_anchors;
use crate::security::{authorize_operator_or_citizen_async, header_str};
use crate::state::AppState;

#[derive(Deserialize, Default)]
pub struct LedgerVerifyQuery {
    pub full: Option<bool>,
}

pub async fn ledger_verify_handler(
    State(state): State<AppState>,
    Query(q): Query<LedgerVerifyQuery>,
) -> ApiResult<Json<Value>> {
    let cp = state.oltp.latest_checkpoint().await?;
    let pqc_epochs = state.oltp.list_pqc_key_epochs().await.unwrap_or_default();
    let proof_url = cp.as_ref().map(|c| format!("/api/ledger/proof/{}", c.id));
    let sig_valid = cp
        .as_ref()
        .and_then(|c| verify_checkpoint_hybrid_sig_with_epochs(c, &state.keypair, &pqc_epochs));
    if q.full == Some(true) {
        let res = state.oltp.verify_full_chain().await?;
        let checkpoints = state.oltp.list_checkpoints(1000).await.unwrap_or_default();
        let latest_id = cp.as_ref().map(|c| c.id);
        let checked_checkpoints: Vec<&LedgerCheckpointOut> = if pqc_epochs.is_empty() {
            checkpoints.iter().rev().take(1).collect()
        } else {
            checkpoints
                .iter()
                .filter(|c| {
                    latest_id == Some(c.id)
                        || pqc_epochs.iter().any(|e| {
                            e.valid_from_seq <= c.seq_end
                                && e.valid_until_seq.is_none_or(|u| c.seq_end <= u)
                        })
                })
                .collect()
        };
        let all_checkpoints_valid = checked_checkpoints.iter().all(|c| {
            verify_checkpoint_hybrid_sig_with_epochs(c, &state.keypair, &pqc_epochs) != Some(false)
        });
        let effective_valid = res.valid && sig_valid != Some(false) && all_checkpoints_valid;
        let error = res.error.or_else(|| {
            (sig_valid == Some(false) || !all_checkpoints_valid)
                .then(|| String::from("Assinatura híbrida PQC do checkpoint inválida."))
        });
        Ok(Json(json!({
            "valid": effective_valid,
            "checked_entries": res.checked_entries,
            "delta_checked_entries": res.checked_entries,
            "verify_mode": "full",
            "last_entry_hash": res.last_entry_hash,
            "error": error,
            "checkpoint_signature_valid": sig_valid,
            "checkpoints_verified": checked_checkpoints.len(),
            "all_checkpoints_valid": all_checkpoints_valid,
            "pqc_key_epochs_count": pqc_epochs.len(),
            "latest_checkpoint": cp,
            "latest_checkpoint_proof_url": proof_url,
        })))
    } else {
        match (&cp, sig_valid) {
            (_, Some(false)) => Ok(Json(json!({
                "valid": false,
                "checked_entries": 0,
                "delta_checked_entries": 0,
                "verify_mode": "incremental_checkpoint_rejected",
                "checkpoint_seq_end": cp.as_ref().map(|c| c.seq_end),
                "last_entry_hash": Value::Null,
                "error": "Assinatura híbrida PQC do checkpoint inválida.",
                "checkpoint_signature_valid": false,
                "latest_checkpoint": cp,
                "latest_checkpoint_proof_url": proof_url,
            }))),
            (Some(_), Some(true)) => {
                let res = state.oltp.verify_incremental_from_checkpoint().await?;
                Ok(Json(json!({
                    "valid": res.valid,
                    "checked_entries": res.checked_entries,
                    "delta_checked_entries": res.delta_checked_entries,
                    "verify_mode": res.verify_mode,
                    "checkpoint_seq_end": res.checkpoint_seq_end,
                    "last_entry_hash": res.last_entry_hash,
                    "error": res.error,
                    "checkpoint_signature_valid": true,
                    "latest_checkpoint": cp,
                    "latest_checkpoint_proof_url": proof_url,
                })))
            }
            _ => {
                let res = state.oltp.verify_full_chain().await?;
                Ok(Json(json!({
                    "valid": res.valid,
                    "checked_entries": res.checked_entries,
                    "delta_checked_entries": res.checked_entries,
                    "verify_mode": "full_fallback_unsigned_or_missing_checkpoint",
                    "last_entry_hash": res.last_entry_hash,
                    "error": res.error,
                    "checkpoint_signature_valid": sig_valid,
                    "latest_checkpoint": cp,
                    "latest_checkpoint_proof_url": proof_url,
                })))
            }
        }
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
    let nonce = header_str(&headers, "x-capiba-nonce");
    let msg = format!(
        "capiba:checkpoint:v1|{}|{}",
        anchor.as_deref().unwrap_or(""),
        nonce.as_deref().unwrap_or("")
    );
    authorize_operator_or_citizen_async(
        &state,
        &headers,
        !state.operator_public_keys_hex.is_empty(),
        nonce.as_deref(),
        None,
        "checkpoint",
        msg.as_bytes(),
    )
    .await?;
    let cp = state
        .oltp
        .create_signed_checkpoint(anchor.as_deref(), Some(kp), None)
        .await?;
    Ok((StatusCode::CREATED, Json(cp)))
}

pub async fn ledger_anchors_handler(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let kp = Arc::clone(&state.keypair);
    let anchor_path = state.scheduler.merkle_anchor_path.clone();
    let ver = state.oltp.verify_full_chain().await?;
    let cp = state.oltp.latest_checkpoint().await?;
    let pqc_epochs = state.oltp.list_pqc_key_epochs().await.unwrap_or_default();
    let sig_valid = cp
        .as_ref()
        .and_then(|c| verify_checkpoint_hybrid_sig_with_epochs(c, &kp, &pqc_epochs));
    let effective_valid = ver.valid && sig_valid != Some(false);
    let anchors = read_merkle_anchors(&anchor_path, 50);
    let pub_info = kp.public_key_info();
    let cp_root = cp
        .as_ref()
        .map(|c| c.merkle_root.as_str())
        .unwrap_or(&ver.last_entry_hash);
    let cp_id = cp.as_ref().map(|c| c.id).unwrap_or(0);
    let manifest_msg = format!(
        "capiba:anchors_manifest:v1|valid={}|entries={}|last={}|cp={}|root={}|anchors={}",
        effective_valid,
        ver.checked_entries,
        ver.last_entry_hash,
        cp_id,
        cp_root,
        anchors.len(),
    );
    let manifest_sig = kp.sign(manifest_msg.as_bytes())?;
    Ok(Json(json!({
        "signature_scheme": pub_info.signature_scheme,
        "public_key": pub_info,
        "ledger_valid": effective_valid,
        "checkpoint_signature_valid": sig_valid,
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
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use capiba_store::pqc::HybridKeypair;
    use std::path::PathBuf;

    #[tokio::test]
    async fn dec150_s2_tampered_checkpoint_sig_fails_full_verify_and_anchors() {
        let tmp = std::env::temp_dir().join(format!(
            "capiba_ledger_route_dec150_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");
        let state = AppState::new_with_paths(
            tmp.join("pub.db"),
            tmp.join("id.db"),
            tmp.join("custody.redb"),
            tmp.join("static"),
            web_dir,
            String::from("test-salt"),
            String::from("test-pepper"),
            "test-seed-ledger-dec150",
        )
        .expect("AppState");

        let _ = state
            .oltp
            .append_event("test_ev", "br-pe-recife", &json!({"ok": true}), None)
            .await
            .expect("append");
        let wrong_kp = Arc::new(
            HybridKeypair::from_seed_material("wrong-signer-dec150-s2").expect("wrong kp"),
        );
        let _cp = state
            .oltp
            .create_signed_checkpoint(None, Some(wrong_kp), None)
            .await
            .expect("wrong-signed cp");

        let Json(full_ver) = ledger_verify_handler(
            State(state.clone()),
            Query(LedgerVerifyQuery { full: Some(true) }),
        )
        .await
        .map_err(|e| e.0)
        .expect("full verify");
        assert_eq!(full_ver["checkpoint_signature_valid"], false);
        assert_eq!(full_ver["valid"], false);

        let Json(anchors_ver) = ledger_anchors_handler(State(state))
            .await
            .map_err(|e| e.0)
            .expect("anchors");
        assert_eq!(anchors_ver["checkpoint_signature_valid"], false);
        assert_eq!(anchors_ver["ledger_valid"], false);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
