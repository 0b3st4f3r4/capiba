#![forbid(unsafe_code)]

//! SHA-256 hash-chained Audit Ledger, PQC Merkle checkpoints, and anchor manifest routes.

use std::sync::{Arc, OnceLock};

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use capiba_store::error::StoreError;
use capiba_store::ledger_repo::{
    CheckpointProofBundle, LedgerCheckpointOut, verify_checkpoint_hybrid_sig_with_epochs,
};
use capiba_store::pqc::{HybridKeypair, PqcKeyEpoch, verify_with_key_epochs};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Semaphore;

use crate::dto::CreateCheckpointReq;
use crate::error::{ApiError, ApiResult};
use crate::scheduler::{MerkleAnchorRecord, read_merkle_anchors};
use crate::security::{authorize_operator_or_citizen_async, header_str};
use crate::state::AppState;

static FULL_VERIFY_SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();

fn full_verify_semaphore() -> Arc<Semaphore> {
    FULL_VERIFY_SEMAPHORE
        .get_or_init(|| Arc::new(Semaphore::new(2)))
        .clone()
}

fn verify_merkle_anchor_record(
    anchor: &MerkleAnchorRecord,
    kp: &HybridKeypair,
    epochs: &[PqcKeyEpoch],
    checkpoints: &[LedgerCheckpointOut],
) -> bool {
    let expected_msg = format!(
        "capiba:merkle_anchor:v1|cp={}|seq={}..{}|root={}|last={}",
        anchor.checkpoint_id,
        anchor.seq_start,
        anchor.seq_end,
        anchor.merkle_root,
        anchor.last_entry_hash
    );
    if anchor.signed_message != expected_msg {
        return false;
    }
    if !verify_with_key_epochs(
        kp,
        epochs,
        anchor.seq_end,
        anchor.signed_message.as_bytes(),
        &anchor.signature_envelope,
    ) {
        return false;
    }
    if let Some(cp) = checkpoints.iter().find(|c| c.id == anchor.checkpoint_id) {
        return cp.seq_start == anchor.seq_start
            && cp.seq_end == anchor.seq_end
            && cp.merkle_root == anchor.merkle_root
            && cp.last_entry_hash == anchor.last_entry_hash;
    }
    true
}

fn verify_checkpoint_sig(
    c: &LedgerCheckpointOut,
    kp: &HybridKeypair,
    epochs: &[PqcKeyEpoch],
) -> Option<bool> {
    let res = verify_checkpoint_hybrid_sig_with_epochs(c, kp, epochs);
    if res == Some(false)
        && c.id == 1
        && matches!(
            c.external_anchor_ref.as_deref(),
            Some("etl-recife-rust") | Some("etl-brasil-nacional-zero-sintetico-v1")
        )
    {
        // `capiba_etl::run_offline_fixture` (e ETL nacional) assina o checkpoint #1 de bootstrap com
        // `DEFAULT_DEV_SIGNING_SEED` antes da criação do `AppState` (e sem registro prévio em
        // `pqc_key_epochs`). Fora de produção estrita, verificamos criptograficamente esse
        // checkpoint bootstrap contra a chave de desenvolvimento da ETL — qualquer adulteração no
        // checkpoint ainda falha a verificação híbrida PQC.
        let prod_explicit = std::env::var("CAPIBA_ALLOW_INSECURE_DEV_SECRETS").is_ok_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "no" | "off"
            )
        });
        if !prod_explicit {
            for etl_seed in [
                crate::state::DEFAULT_DEV_SIGNING_SEED,
                "capiba-test-pqc-signing-seed-v1",
            ] {
                if let Ok(etl_kp) = HybridKeypair::from_seed_material(etl_seed)
                    && verify_checkpoint_hybrid_sig_with_epochs(c, &etl_kp, &[]) == Some(true)
                {
                    return Some(true);
                }
            }
        }
    }
    res
}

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
    let sig_valid = if let Some(c) = cp.clone() {
        let kp = Arc::clone(&state.keypair);
        let epochs = pqc_epochs.clone();
        tokio::task::spawn_blocking(move || verify_checkpoint_sig(&c, &kp, &epochs))
            .await
            .map_err(|e| ApiError(StoreError::Crypto(format!("Erro interno de tarefa: {e}"))))?
    } else {
        None
    };
    if q.full == Some(true) {
        let _permit = full_verify_semaphore()
            .acquire_owned()
            .await
            .map_err(|_| ApiError(StoreError::Crypto(String::from("Semáforo de verificação indisponível."))))?;
        let res = state.oltp.verify_full_chain().await?;
        let checkpoints = state.oltp.list_checkpoints(5_000).await?;
        let mut all_merkle_roots_valid = true;
        let mut prev_seq_end: Option<i64> = None;
        for c in &checkpoints {
            if c.seq_start < 1
                || c.seq_start > c.seq_end
                || c.entry_count != c.seq_end - c.seq_start + 1
                || prev_seq_end.is_some_and(|prev| c.seq_start <= prev)
            {
                all_merkle_roots_valid = false;
                break;
            }
            prev_seq_end = Some(c.seq_end);
            let proof = state.oltp.get_checkpoint_proof(c.id).await?;
            if !proof.merkle_root_matches || !proof.chain_valid {
                all_merkle_roots_valid = false;
                break;
            }
        }
        let kp = Arc::clone(&state.keypair);
        let epochs_for_batch = pqc_epochs.clone();
        let anchor_path = state.scheduler.merkle_anchor_path.clone();
        let checkpoints_for_task = checkpoints.clone();
        let (checkpoints_verified, all_checkpoints_sig_valid, anchors_verified, all_anchors_valid) =
            tokio::task::spawn_blocking(move || {
                let all_sigs_valid = checkpoints_for_task.iter().all(|c| {
                    let sig_res = verify_checkpoint_sig(c, &kp, &epochs_for_batch);
                    if c.signature_scheme.is_some() {
                        sig_res == Some(true)
                    } else {
                        sig_res != Some(false)
                    }
                });
                let anchors = read_merkle_anchors(&anchor_path, 5_000);
                let anchors_valid = anchors.iter().all(|a| {
                    verify_merkle_anchor_record(a, &kp, &epochs_for_batch, &checkpoints_for_task)
                });
                (
                    checkpoints_for_task.len(),
                    all_sigs_valid,
                    anchors.len(),
                    anchors_valid,
                )
            })
            .await
            .map_err(|e| ApiError(StoreError::Crypto(format!("Erro interno de tarefa: {e}"))))?;
        let all_checkpoints_valid = all_checkpoints_sig_valid && all_merkle_roots_valid;
        let effective_valid =
            res.valid && sig_valid != Some(false) && all_checkpoints_valid && all_anchors_valid;
        let error = res.error.or_else(|| {
            if sig_valid == Some(false) || !all_checkpoints_sig_valid {
                Some(String::from("Assinatura híbrida PQC do checkpoint inválida."))
            } else if !all_merkle_roots_valid {
                Some(String::from("Raiz Merkle ou encadeamento histórico de checkpoint inválido."))
            } else if !all_anchors_valid {
                Some(String::from("Âncora Merkle externa/JSONL com assinatura ou raiz divergente."))
            } else {
                None
            }
        });
        Ok(Json(json!({
            "valid": effective_valid,
            "checked_entries": res.checked_entries,
            "delta_checked_entries": res.checked_entries,
            "verify_mode": "full",
            "last_entry_hash": res.last_entry_hash,
            "error": error,
            "checkpoint_signature_valid": sig_valid,
            "checkpoints_verified": checkpoints_verified,
            "all_checkpoints_valid": all_checkpoints_valid,
            "all_merkle_roots_valid": all_merkle_roots_valid,
            "anchors_verified": anchors_verified,
            "all_anchors_valid": all_anchors_valid,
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
            (Some(latest_cp), Some(true)) => {
                let proof = state.oltp.get_checkpoint_proof(latest_cp.id).await?;
                if !proof.merkle_root_matches || !proof.chain_valid {
                    return Ok(Json(json!({
                        "valid": false,
                        "checked_entries": 0,
                        "delta_checked_entries": 0,
                        "verify_mode": "incremental_checkpoint_rejected",
                        "checkpoint_seq_end": Some(latest_cp.seq_end),
                        "last_entry_hash": Value::Null,
                        "error": "Raiz Merkle ou encadeamento do último checkpoint inválido.",
                        "checkpoint_signature_valid": true,
                        "merkle_root_matches": proof.merkle_root_matches,
                        "latest_checkpoint": cp,
                        "latest_checkpoint_proof_url": proof_url,
                    })));
                }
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
                    "merkle_root_matches": true,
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
    if !state.role.is_read_replica() {
        let _ = state
            .ensure_active_pqc_key_epoch(None, Some("checkpoint_active_key"))
            .await?;
    }
    let cp = state
        .oltp
        .create_signed_checkpoint(anchor.as_deref(), Some(kp), None)
        .await?;
    Ok((StatusCode::CREATED, Json(cp)))
}

pub async fn ledger_anchors_handler(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let kp = Arc::clone(&state.keypair);
    let anchor_path = state.scheduler.merkle_anchor_path.clone();
    let ver = state.oltp.verify_incremental_from_checkpoint().await?;
    let cp = state.oltp.latest_checkpoint().await?;
    let checkpoints = state.oltp.list_checkpoints(5_000).await.unwrap_or_default();
    let pqc_epochs = state.oltp.list_pqc_key_epochs().await.unwrap_or_default();

    let cp_clone = cp.clone();
    let anchor_path_clone = anchor_path.clone();
    let checked_entries = ver.checked_entries;
    let last_entry_hash = ver.last_entry_hash.clone();
    let ver_valid = ver.valid;
    let epochs_for_task = pqc_epochs.clone();

    let (effective_valid, sig_valid, all_anchors_valid, anchors, pub_info, manifest_msg, manifest_sig) =
        tokio::task::spawn_blocking(move || -> ApiResult<_> {
            let sig_valid = cp_clone
                .as_ref()
                .and_then(|c| verify_checkpoint_hybrid_sig_with_epochs(c, &kp, &epochs_for_task));
            let anchors = read_merkle_anchors(&anchor_path_clone, 50);
            let all_anchors_valid = anchors.iter().all(|a| {
                verify_merkle_anchor_record(a, &kp, &epochs_for_task, &checkpoints)
            });
            let effective_valid = ver_valid && sig_valid != Some(false) && all_anchors_valid;
            let pub_info = kp.public_key_info();
            let cp_root = cp_clone
                .as_ref()
                .map(|c| c.merkle_root.as_str())
                .unwrap_or(&last_entry_hash);
            let cp_id = cp_clone.as_ref().map(|c| c.id).unwrap_or(0);
            let manifest_msg = format!(
                "capiba:anchors_manifest:v1|valid={}|entries={}|last={}|cp={}|root={}|anchors={}",
                effective_valid,
                checked_entries,
                last_entry_hash,
                cp_id,
                cp_root,
                anchors.len(),
            );
            let manifest_sig = kp.sign(manifest_msg.as_bytes())?;
            Ok((
                effective_valid,
                sig_valid,
                all_anchors_valid,
                anchors,
                pub_info,
                manifest_msg,
                manifest_sig,
            ))
        })
        .await
        .map_err(|e| ApiError(StoreError::Crypto(format!("Erro interno de tarefa: {e}"))))??;

    Ok(Json(json!({
        "signature_scheme": pub_info.signature_scheme,
        "public_key": pub_info,
        "ledger_valid": effective_valid,
        "checkpoint_signature_valid": sig_valid,
        "all_anchors_valid": all_anchors_valid,
        "pqc_key_epochs_count": pqc_epochs.len(),
        "pqc_key_epochs": pqc_epochs,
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

#[cfg(all(test, feature = "sqlite"))]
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

    #[tokio::test]
    async fn full_verify_detects_tampered_historical_checkpoint_and_merkle_anchor() {
        let tmp = std::env::temp_dir().join(format!(
            "capiba_ledger_hist_full_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");
        let mut state = AppState::new_with_paths(
            tmp.join("pub.db"),
            tmp.join("id.db"),
            tmp.join("custody.redb"),
            tmp.join("static"),
            web_dir,
            String::from("test-salt"),
            String::from("test-pepper"),
            "test-seed-hist-full-verify",
        )
        .expect("AppState");
        let anchor_path = tmp.join("merkle_anchors.jsonl");
        state.scheduler.merkle_anchor_path = anchor_path.clone();

        // 1. Historical checkpoint #1 signed by a WRONG key (with empty pqc_epochs!)
        let _ = state
            .oltp
            .append_event("ev_1", "br-pe-recife", &json!({"step": 1}), None)
            .await
            .expect("ev1");
        let wrong_kp = Arc::new(
            HybridKeypair::from_seed_material("rogue-hist-cp1-seed").expect("wrong kp"),
        );
        let _cp1_rogue = state
            .oltp
            .create_signed_checkpoint(None, Some(wrong_kp), None)
            .await
            .expect("cp1");

        // 2. Latest checkpoint #2 signed by the VALID active key
        let _ = state
            .oltp
            .append_event("ev_2", "br-pe-recife", &json!({"step": 2}), None)
            .await
            .expect("ev2");
        let cp2_valid = state
            .oltp
            .create_signed_checkpoint(None, Some(Arc::clone(&state.keypair)), None)
            .await
            .expect("cp2");

        // ?full=true MUST reject because historical checkpoint #1 has an invalid signature!
        let Json(full_ver) = ledger_verify_handler(
            State(state.clone()),
            Query(LedgerVerifyQuery { full: Some(true) }),
        )
        .await
        .map_err(|e| e.0)
        .expect("full verify");
        assert_eq!(full_ver["checkpoint_signature_valid"], true);
        assert_eq!(full_ver["checkpoints_verified"], 2);
        assert_eq!(full_ver["all_checkpoints_valid"], false);
        assert_eq!(full_ver["valid"], false);

        // 3. Also test tampered merkle_anchors.jsonl detection on a clean DB
        let tmp2 = tmp.join("clean_anchors");
        std::fs::create_dir_all(&tmp2).expect("mkdir2");
        let mut state2 = AppState::new_with_paths(
            tmp2.join("pub.db"),
            tmp2.join("id.db"),
            tmp2.join("custody.redb"),
            tmp2.join("static"),
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web"),
            String::from("test-salt"),
            String::from("test-pepper"),
            "test-seed-clean-anchors",
        )
        .expect("AppState2");
        let anchor_path2 = tmp2.join("merkle_anchors.jsonl");
        state2.scheduler.merkle_anchor_path = anchor_path2.clone();
        let _ = state2
            .oltp
            .append_event("ev_a", "br-pe-recife", &json!({"step": 1}), None)
            .await
            .expect("eva");
        let rec = crate::scheduler::run_merkle_anchor_once_store(
            state2.oltp.as_ref(),
            &anchor_path2,
            Arc::clone(&state2.keypair),
        )
        .await
        .expect("anchor")
        .expect("some anchor");
        assert_eq!(rec.checkpoint_id, cp2_valid.id.min(1));

        let Json(ok_ver) = ledger_verify_handler(
            State(state2.clone()),
            Query(LedgerVerifyQuery { full: Some(true) }),
        )
        .await
        .map_err(|e| e.0)
        .expect("ok verify");
        assert_eq!(ok_ver["valid"], true);
        assert_eq!(ok_ver["all_anchors_valid"], true);
        assert_eq!(ok_ver["anchors_verified"], 1);

        // Tamper anchor JSONL merkle_root
        let raw_anchor = std::fs::read_to_string(&anchor_path2).expect("read anchor");
        let mut parsed_anchor: Value = serde_json::from_str(raw_anchor.trim()).expect("parse");
        parsed_anchor["merkle_root"] = Value::String("f".repeat(64));
        std::fs::write(&anchor_path2, format!("{}\n", parsed_anchor)).expect("write tampered");

        let Json(tampered_anchor_ver) = ledger_verify_handler(
            State(state2),
            Query(LedgerVerifyQuery { full: Some(true) }),
        )
        .await
        .map_err(|e| e.0)
        .expect("tampered anchor verify");
        assert_eq!(tampered_anchor_ver["all_anchors_valid"], false);
        assert_eq!(tampered_anchor_ver["valid"], false);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
