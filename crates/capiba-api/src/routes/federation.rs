#![forbid(unsafe_code)]

//! Rotas da Federação Capiba: `HyParView` 2PC, custódia bitemporal `redb`,
//! cerimônias de limiar `FROST t-of-n` + `ML-DSA-65`, watchdog solar e `ForkManifest` pacífico.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use capiba_core::ledger::GENESIS_HASH;
use capiba_core::sha256::sha256;
use capiba_federation::{
    CeremonyKey, FederatedCheckpointEnvelope, FederationError, ForkManifest, PeerAnnouncement,
    SolarState, verify_federated_checkpoint,
};
use capiba_store::error::StoreError;
use capiba_store::ledger_repo::{append_event, create_signed_checkpoint, latest_checkpoint, verify_chain};
use ed25519_dalek::SigningKey;
use rusqlite::OptionalExtension;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::dto::{ForkManifestReq, FrostCeremonyApiReq};
use crate::error::{ApiError, ApiResult, federation_err_to_store};
use crate::security::{authorize_operator_or_citizen, header_str};
use crate::state::{AppState, FederationPeerRecord, run_db, run_dual_db};

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn solar_mode_str(state: SolarState) -> &'static str {
    match state {
        SolarState::Nominal => "nominal",
        SolarState::Caution => "caution",
        SolarState::Conserve => "conserve",
        SolarState::PreLvdShutdown => "pre_lvd_shutdown",
    }
}

fn decode_hex_32_store(raw: &str, field: &str) -> Result<[u8; 32], StoreError> {
    let bytes = hex::decode(raw.trim())
        .map_err(|e| StoreError::BadRequest(format!("{field} hexadecimal inválido: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| StoreError::BadRequest(format!("{field} deve ter exatamente 32 bytes (64 hex).")))
}

/// `GET /api/federation/status`: retorna estado do overlay HyParView, custódia bitemporal `redb`,
/// watchdog solar, configuração FROST e suporte a `ForkLocalLineage`.
pub async fn federation_status_handler(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let federation = Arc::clone(&state.federation);
    let custody_path = state.custody_path.display().to_string();

    let fed_json = tokio::task::spawn_blocking(move || -> Result<Value, ApiError> {
        let rt = federation
            .lock()
            .map_err(|_| ApiError(StoreError::Crypto(String::from("Mutex da federação corrompido."))))?;
        let (heads, tip_hash) = rt.custody_tip().map_err(ApiError::from)?;
        let active_peers: Vec<String> = rt.overlay.active_peers().into_iter().map(hex::encode).collect();
        let peers_list: Vec<&FederationPeerRecord> = rt.peers.values().collect();
        let solar_state = rt.solar_watchdog.state();

        Ok(json!({
            "hyparview": {
                "active_count": rt.overlay.active_len(),
                "passive_count": rt.overlay.passive_len(),
                "pending_stubs_count": rt.overlay.pending_stubs_count(),
                "active_locks_count": rt.overlay.active_locks_count(),
                "active_peers": active_peers,
                "peers": peers_list,
            },
            "custody": {
                "head_seq": heads.control_active_seq,
                "tip_hash": tip_hash,
                "control_active_seq": heads.control_active_seq,
                "control_total_sealed": heads.control_total_sealed,
                "contingency_active_seq": heads.contingency_active_seq,
                "contingency_total_sealed": heads.contingency_total_sealed,
                "reopen_total": heads.reopen_total,
                "custody_path": custody_path,
            },
            "solar_watchdog": {
                "mode": solar_mode_str(solar_state),
                "energy_kappa_scale_millionths": solar_state.energy_kappa_scale_millionths(),
            },
            "frost": {
                "threshold": rt.frost_threshold,
                "total_signers": rt.frost_total_signers,
                "scheme": "frost-ed25519+ml-dsa-65",
            },
            "fork_lineage": {
                "protocol": "ForkLocalLineage/r2-refuse",
                "peaceful_fork_supported": true,
                "delta_status_zero": true,
                "genesis_hash": GENESIS_HASH,
            },
        }))
    })
    .await
    .map_err(|e| ApiError(StoreError::BadRequest(format!("Erro interno de tarefa: {e}"))))??;

    Ok(Json(fed_json))
}

/// `POST /api/federation/peers/announce`: autenticado por operador (ou sessão em dev),
/// verifica `PeerAnnouncement::verify_strict()` e registra o par via 2PC no `HyParViewOverlay`.
pub async fn announce_peer_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<PeerAnnouncement>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let op_keys = state.operator_public_keys_hex.clone();
    let federation = Arc::clone(&state.federation);

    let out = run_dual_db(&state, move |id_conn, pub_conn| {
        let nonce = header_str(&headers, "x-capiba-nonce");
        let auth_msg = format!(
            "capiba:federation:announce:v1|{}|{}|{}",
            body.peer_id_hex.trim(),
            body.epoch,
            nonce.as_deref().unwrap_or(""),
        );
        authorize_operator_or_citizen(
            id_conn,
            pub_conn,
            &headers,
            &op_keys,
            !op_keys.is_empty(),
            nonce.as_deref(),
            None,
            "federation_peer_announce",
            auth_msg.as_bytes(),
        )?;

        let peer_id = body.verify_strict().map_err(federation_err_to_store)?;
        let peer_id_hex = hex::encode(peer_id);

        let mut rt = federation
            .lock()
            .map_err(|_| StoreError::Crypto(String::from("Mutex da federação corrompido.")))?;

        let proposal_id = rt.next_proposal_id;
        rt.next_proposal_id = rt.next_proposal_id.saturating_add(1);

        let displace = if rt.overlay.active_len() >= 16 && !rt.overlay.is_active(&peer_id) {
            rt.overlay
                .active_peers()
                .into_iter()
                .find(|p| *p != peer_id)
        } else {
            None
        };

        rt.overlay
            .propose_phase_a(proposal_id, peer_id, displace)
            .map_err(federation_err_to_store)?;

        if let Err(err) = rt.overlay.acquire_phase_b1_locks(proposal_id) {
            let _ = rt.overlay.abort_or_timeout(proposal_id);
            return Err(federation_err_to_store(err));
        }

        let local_voter = sha256(&rt.ed_seed);
        if let Err(err) = rt.overlay.vote_phase_b1(proposal_id, local_voter, true) {
            let _ = rt.overlay.abort_or_timeout(proposal_id);
            return Err(federation_err_to_store(err));
        }

        let committed = rt
            .overlay
            .commit_phase_b2(proposal_id, 1)
            .map_err(federation_err_to_store)?;
        if !committed {
            return Err(StoreError::Conflict(String::from(
                "Falha ao confirmar commit HyParView 2PC para anúncio de par.",
            )));
        }

        if let Some(d) = displace {
            let d_hex = hex::encode(d);
            if let Some(prev) = rt.peers.get_mut(&d_hex) {
                prev.view = String::from("passive");
            }
        }

        let view = if rt.overlay.is_active(&peer_id) {
            String::from("active")
        } else {
            String::from("passive")
        };

        rt.peers.insert(
            peer_id_hex.clone(),
            FederationPeerRecord {
                peer_id_hex: peer_id_hex.clone(),
                endpoint_url: body.endpoint_url.clone(),
                epoch: body.epoch,
                ed25519_public_key_hex: body.ed25519_public_key_hex.clone(),
                guardian_info: body.guardian_info.clone(),
                view: view.clone(),
            },
        );
        rt.metrics
            .anchors_active
            .store(rt.overlay.active_len() as u64, Ordering::Relaxed);
        rt.metrics
            .anchors_configured
            .store(rt.peers.len() as u64, Ordering::Relaxed);

        Ok(json!({
            "committed": true,
            "proposal_id": proposal_id,
            "peer_id_hex": peer_id_hex,
            "endpoint_url": body.endpoint_url,
            "epoch": body.epoch,
            "view": view,
            "active_count": rt.overlay.active_len(),
            "passive_count": rt.overlay.passive_len(),
            "pending_stubs_count": rt.overlay.pending_stubs_count(),
            "active_locks_count": rt.overlay.active_locks_count(),
        }))
    })
    .await?;

    Ok((StatusCode::CREATED, Json(out)))
}

/// `POST /api/federation/frost/ceremony`: autenticado por operador (ou sessão em dev),
/// executa cerimônia `FROST t-of-n` + `SingleUseNonceStore` + `CustodyLedger` 2PC
/// com assinatura híbrida `ML-DSA-65` sobre o checkpoint Merkle atual e persiste em `ledger_checkpoints`.
pub async fn frost_ceremony_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Option<Json<FrostCeremonyApiReq>>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let req = body.map(|j| j.0).unwrap_or_default();
    let op_keys = state.operator_public_keys_hex.clone();
    let kp = Arc::clone(&state.keypair);
    let federation = Arc::clone(&state.federation);

    let out = run_dual_db(&state, move |id_conn, pub_conn| {
        let nonce = header_str(&headers, "x-capiba-nonce");
        let scope = req
            .territory_scope
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("BR")
            .to_owned();
        let anchor_ref = req
            .external_anchor_ref
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let auth_msg = format!(
            "capiba:federation:frost:v1|{}|{}|{}",
            scope,
            anchor_ref.as_deref().unwrap_or(""),
            nonce.as_deref().unwrap_or(""),
        );
        authorize_operator_or_citizen(
            id_conn,
            pub_conn,
            &headers,
            &op_keys,
            !op_keys.is_empty(),
            nonce.as_deref(),
            None,
            "federation_frost",
            auth_msg.as_bytes(),
        )?;

        let mut rt = federation
            .lock()
            .map_err(|_| StoreError::Crypto(String::from("Mutex da federação corrompido.")))?;

        let threshold = req.threshold.unwrap_or(rt.frost_threshold);
        let total = req.total_signers.unwrap_or(rt.frost_total_signers);
        if threshold < 2 || total < threshold {
            return Err(StoreError::BadRequest(String::from(
                "Cerimônia FROST exige 2 <= threshold <= total_signers.",
            )));
        }

        let checkpoint_id = req
            .checkpoint_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("frost-cp-{}", Uuid::new_v4()));

        let assembly_id = match req.assembly_id_hex.as_deref() {
            Some(h) => decode_hex_32_store(h, "assembly_id_hex")?,
            None => sha256(b"capiba:frost-assembly:v1"),
        };
        let ucan_cid = match req.ucan_cid_hex.as_deref() {
            Some(h) => decode_hex_32_store(h, "ucan_cid_hex")?,
            None => sha256(format!("capiba:frost-ucan:v1|{scope}|{checkpoint_id}").as_bytes()),
        };

        let pair = (assembly_id, ucan_cid);
        let prev_attempt = rt.ceremony_attempts.get(&pair).copied().unwrap_or(0);
        let attempt = match req.attempt {
            Some(a) => {
                if a == 0 {
                    return Err(StoreError::BadRequest(String::from(
                        "attempt deve ser >= 1.",
                    )));
                }
                if a <= prev_attempt {
                    return Err(StoreError::Conflict(format!(
                        "Replay ou tentativa obsoleta bloqueada para ceremony_key (attempt={a} <= {prev_attempt})."
                    )));
                }
                a
            }
            None => prev_attempt.saturating_add(1),
        };
        let ceremony_key = CeremonyKey {
            assembly_id,
            ucan_cid,
            attempt,
        };

        let tx = pub_conn.transaction()?;
        let last_end: Option<i64> = tx
            .query_row("SELECT MAX(seq_end) FROM ledger_checkpoints", [], |r| r.get(0))
            .optional()?
            .flatten();
        let max_seq: Option<i64> = tx
            .query_row("SELECT MAX(seq) FROM audit_ledger", [], |r| r.get(0))
            .optional()?
            .flatten();
        let has_new_entries = max_seq.is_some_and(|m| m > last_end.unwrap_or(0));
        if !has_new_entries {
            append_event(
                &tx,
                "federated_frost_ceremony",
                &checkpoint_id,
                &json!({
                    "checkpoint_id": checkpoint_id,
                    "territory_scope": scope,
                    "threshold": threshold,
                    "total_signers": total,
                    "assembly_id_hex": hex::encode(assembly_id),
                    "ucan_cid_hex": hex::encode(ucan_cid),
                    "attempt": attempt,
                }),
                None,
            )?;
        }

        let cp = create_signed_checkpoint(&tx, anchor_ref.as_deref(), Some(kp.as_ref()), None)?;

        let now_ts = unix_now_secs();
        let envelope = FederatedCheckpointEnvelope::seal_and_sign_local(
            &checkpoint_id,
            &scope,
            &cp.merkle_root,
            u64::try_from(cp.seq_end.max(0)).unwrap_or(0),
            now_ts,
            now_ts,
            threshold,
            total,
            &rt.custody_ledger,
            ceremony_key,
            &rt.pqc_seed,
        )
        .map_err(federation_err_to_store)?;

        verify_federated_checkpoint(&envelope).map_err(federation_err_to_store)?;
        tx.commit()?;

        rt.ceremony_attempts.insert(pair, attempt);
        rt.metrics.redb_checkpoints_total.fetch_add(1, Ordering::Relaxed);

        let ver = verify_chain(pub_conn)?;
        let (heads, tip_hash) = rt.custody_tip().map_err(federation_err_to_store)?;

        Ok(json!({
            "envelope": envelope,
            "envelope_verified": true,
            "checkpoint": cp,
            "ledger_verification": {
                "valid": ver.valid,
                "checked_entries": ver.checked_entries,
                "last_entry_hash": ver.last_entry_hash,
                "error": ver.error,
            },
            "custody": {
                "head_seq": heads.control_active_seq,
                "tip_hash": tip_hash,
                "control_active_seq": heads.control_active_seq,
                "control_total_sealed": heads.control_total_sealed,
            },
        }))
    })
    .await?;

    Ok((StatusCode::CREATED, Json(out)))
}

/// `POST /api/federation/fork-manifest`: exporta manifesto assinado `ForkManifest` (`ForkLocalLineage`)
/// com hash gênese, cabeça do `audit_ledger`, raiz Merkle do checkpoint, cabeça de custódia `redb`
/// e chaves públicas de verificação para forks pacíficos sem aprisionamento (Cláusula Pétrea nº 4).
pub async fn fork_manifest_handler(
    State(state): State<AppState>,
    body: Option<Json<ForkManifestReq>>,
) -> ApiResult<Json<Value>> {
    let req = body.map(|j| j.0).unwrap_or_default();
    let kp = Arc::clone(&state.keypair);
    let federation = Arc::clone(&state.federation);

    let out = run_db(&state, move |conn| {
        let ver = verify_chain(conn)?;
        let cp = latest_checkpoint(conn)?;
        let checkpoint_merkle_root = cp
            .as_ref()
            .map(|c| c.merkle_root.clone())
            .unwrap_or_else(|| ver.last_entry_hash.clone());

        let rt = federation
            .lock()
            .map_err(|_| StoreError::Crypto(String::from("Mutex da federação corrompido.")))?;
        let (heads, tip_hash) = rt.custody_tip().map_err(federation_err_to_store)?;
        let parent_custody_seal_hash = if heads.control_active_seq == 0 {
            [0_u8; 32]
        } else {
            rt.custody_ledger
                .read_control(heads.control_active_seq)
                .map_err(|e| federation_err_to_store(FederationError::from(e)))?
                .seal_hash
        };

        let fork_id = req
            .fork_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("capiba-fork-{}", Uuid::new_v4()));
        let target_id = match req.target_id_hex.as_deref() {
            Some(h) => decode_hex_32_store(h, "target_id_hex")?,
            None => sha256(fork_id.as_bytes()),
        };
        let reason = req
            .reason
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| {
                String::from(
                    "Exportação pacífica de linhagem cívica (Cláusula Pétrea nº 4 / ForkLocalLineage).",
                )
            });
        let epoch = req.epoch.unwrap_or_else(unix_now_secs);

        let signing_key = SigningKey::from_bytes(&rt.ed_seed);
        let manifest = ForkManifest::sign(
            fork_id,
            target_id,
            &checkpoint_merkle_root,
            heads.control_active_seq,
            parent_custody_seal_hash,
            epoch,
            reason,
            &signing_key,
            Some(&rt.pqc_seed),
        )
        .map_err(federation_err_to_store)?;

        if req.apply_refusal {
            let _ = manifest
                .apply_peaceful_refusal(&rt.custody_ledger)
                .map_err(federation_err_to_store)?;
        } else {
            let _ = manifest.verify().map_err(federation_err_to_store)?;
        }

        let public_keys = kp.public_key_info();
        Ok(json!({
            "manifest": manifest,
            "verified": true,
            "genesis_hash": GENESIS_HASH,
            "ledger_head": {
                "seq": ver.checked_entries,
                "last_entry_hash": ver.last_entry_hash,
                "valid": ver.valid,
            },
            "checkpoint_merkle_root": checkpoint_merkle_root,
            "latest_checkpoint": cp,
            "custody_head": {
                "head_seq": heads.control_active_seq,
                "tip_hash": tip_hash,
                "control_active_seq": heads.control_active_seq,
                "control_total_sealed": heads.control_total_sealed,
            },
            "public_keys": public_keys,
        }))
    })
    .await?;

    Ok(Json(out))
}
