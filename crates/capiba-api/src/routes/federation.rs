#![forbid(unsafe_code)]

//! Rotas da Federação Capiba: `HyParView` 2PC, custódia bitemporal `redb`,
//! cerimônias de limiar `FROST t-of-n` + `ML-DSA-65`, watchdog solar e `ForkManifest` pacífico.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::extract::{Query, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use capiba_core::ledger::GENESIS_HASH;
use capiba_core::sha256::{sha256, sha256_hex};
use capiba_federation::{
    AllostaticCareLedger, BindingAxisTag, CeremonyKey, CoddStatusTag, ContestationRecord,
    EmergencyLease, FederatedCheckpointEnvelope, FederationError, ForkManifest, FrostRound1Request,
    FrostRound1Response, FrostRound2Request, FrostRound2Response, GuardianEpochState,
    GuardianNodeInfo, Level1Cue, LocalEmergencyController, PeerAnnouncement, RegimeTag,
    SignedEmergencyLease, SolarReading, SolarState, SuperCheckpointEnvelope,
    aggregate_and_verify_super_checkpoint, build_frost_signing_package,
    ceremony_attempt_key, guardian_frost_round1, guardian_frost_round2, run_distributed_dkg_epoch,
    verify_federated_checkpoint, verify_super_checkpoint,
};
use capiba_stoch::core::{
    Bounds, Capacity, ControlTape, Guards, HaltCause as StochHaltCause, Instrument, MissingSlot,
    Params, Regime as StochRegime, SCALE, State as StochState, Thresholds,
};
use capiba_stoch::crdt::{ExilePhase, JoinSemilattice, LeontiefEpochState, RehabLattice, RehabPolicy};
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::federation_sync_repo::{FederationOutboxEvent, FederationPeerRow};
use capiba_store::ledger_repo::utc_now_iso;
use ed25519_dalek::SigningKey;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::dto::{ForkManifestReq, FrostCeremonyApiReq};
use crate::error::{ApiError, ApiResult, federation_err_to_store};
use crate::mtls::{MtlsPeerIdentity, verify_inbound_mtls};
use crate::security::{
    authorize_operator_or_citizen_async, has_operator_headers, header_str,
    verify_operator_headers_async,
};
use crate::state::{AppState, FederationPeerRecord, MAX_CARE_LEDGER_KEY_LEN, MAX_CARE_LEDGER_KEYS};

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
    let use_operator_only = !state.role.has_identity_db() && has_operator_headers(&headers);
    let nonce = header_str(&headers, "x-capiba-nonce");
    let auth_msg = format!(
        "capiba:federation:announce:v1|{}|{}|{}",
        body.peer_id_hex.trim(),
        body.epoch,
        nonce.as_deref().unwrap_or(""),
    );
    if use_operator_only {
        if verify_operator_headers_async(
            &state,
            &headers,
            nonce.as_deref(),
            None,
            "federation_peer_announce",
            auth_msg.as_bytes(),
        )
        .await?
        .is_none()
        {
            return Err(ApiError(StoreError::Auth {
                status: 401,
                message: String::from("Assinatura de operador obrigatória neste papel de nó."),
            }));
        }
    } else {
        authorize_operator_or_citizen_async(
            &state,
            &headers,
            !state.operator_public_keys_hex.is_empty(),
            nonce.as_deref(),
            None,
            "federation_peer_announce",
            auth_msg.as_bytes(),
        )
        .await?;
    }

    let peer_id = body.verify_strict().map_err(federation_err_to_store)?;
    let peer_id_hex = hex::encode(peer_id);

    let (
        proposal_id,
        sync_node_id,
        sync_role,
        view,
        active_count,
        passive_count,
        pending_stubs_count,
        active_locks_count,
    ) = {
        let mut rt = state
            .federation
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
            return Err(ApiError(federation_err_to_store(err)));
        }

        let local_voter = sha256(&rt.ed_seed);
        if let Err(err) = rt.overlay.vote_phase_b1(proposal_id, local_voter, true) {
            let _ = rt.overlay.abort_or_timeout(proposal_id);
            return Err(ApiError(federation_err_to_store(err)));
        }

        let committed = rt
            .overlay
            .commit_phase_b2(proposal_id, 1)
            .map_err(federation_err_to_store)?;
        if !committed {
            return Err(ApiError(StoreError::Conflict(String::from(
                "Falha ao confirmar commit HyParView 2PC para anúncio de par.",
            ))));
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

        let sync_node_id = body
            .guardian_info
            .as_ref()
            .map(|g| g.node_id.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| peer_id_hex.clone());
        let sync_role = if body.guardian_info.is_some() {
            "frost_guardian"
        } else {
            "regional_s1"
        };
        (
            proposal_id,
            sync_node_id,
            sync_role,
            view,
            rt.overlay.active_len(),
            rt.overlay.passive_len(),
            rt.overlay.pending_stubs_count(),
            rt.overlay.active_locks_count(),
        )
    };

    state
        .oltp
        .upsert_federation_peer(&FederationPeerRow {
            node_id: sync_node_id.clone(),
            base_url: body.endpoint_url.clone(),
            role: String::from(sync_role),
            ed25519_pubkey_hex: body.ed25519_public_key_hex.trim().to_ascii_lowercase(),
            mtls_fingerprint: None,
            status: String::from("active"),
            last_seen_at: utc_now_iso(),
        })
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "committed": true,
            "proposal_id": proposal_id,
            "peer_id_hex": peer_id_hex,
            "sync_node_id": sync_node_id,
            "endpoint_url": body.endpoint_url,
            "epoch": body.epoch,
            "view": view,
            "active_count": active_count,
            "passive_count": passive_count,
            "pending_stubs_count": pending_stubs_count,
            "active_locks_count": active_locks_count,
        })),
    ))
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
    authorize_operator_or_citizen_async(
        &state,
        &headers,
        !state.operator_public_keys_hex.is_empty(),
        nonce.as_deref(),
        None,
        "federation_frost",
        auth_msg.as_bytes(),
    )
    .await?;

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
    let attempt_key = ceremony_attempt_key(&assembly_id, &ucan_cid);

    let (threshold, total, attempt) = {
        let rt = state
            .federation
            .lock()
            .map_err(|_| StoreError::Crypto(String::from("Mutex da federação corrompido.")))?;
        let threshold = req.threshold.unwrap_or(rt.frost_threshold);
        let total = req.total_signers.unwrap_or(rt.frost_total_signers);
        if threshold < 2 || total < threshold {
            return Err(ApiError(StoreError::BadRequest(String::from(
                "Cerimônia FROST exige 2 <= threshold <= total_signers.",
            ))));
        }
        let durable_prev = rt
            .custody_ledger
            .get_ceremony_attempt(&attempt_key)
            .map_err(|e| federation_err_to_store(FederationError::from(e)))?;
        let mem_prev = rt.ceremony_attempts.get(&pair).copied().unwrap_or(0);
        let prev_attempt = durable_prev.max(mem_prev);
        let attempt = match req.attempt {
            Some(a) => {
                if a == 0 {
                    return Err(ApiError(StoreError::BadRequest(String::from(
                        "attempt deve ser >= 1.",
                    ))));
                }
                if a <= prev_attempt {
                    return Err(ApiError(StoreError::Conflict(format!(
                        "Replay ou tentativa obsoleta bloqueada para ceremony_key (attempt={a} <= {prev_attempt})."
                    ))));
                }
                a
            }
            None => prev_attempt.saturating_add(1),
        };
        (threshold, total, attempt)
    };

    let ceremony_key = CeremonyKey {
        assembly_id,
        ucan_cid,
        attempt,
    };
    let envelope_slot: Arc<std::sync::Mutex<Option<FederatedCheckpointEnvelope>>> =
        Arc::new(std::sync::Mutex::new(None));
    let fed_for_hook = Arc::clone(&state.federation);
    let env_for_hook = Arc::clone(&envelope_slot);
    let scope_for_hook = scope.clone();
    let cpid_for_hook = checkpoint_id.clone();

    let cp = state
        .oltp
        .create_frost_checkpoint(
            &checkpoint_id,
            &scope,
            threshold,
            total,
            &hex::encode(assembly_id),
            &hex::encode(ucan_cid),
            attempt,
            anchor_ref.as_deref(),
            Arc::clone(&state.keypair),
            Some(Box::new(move |draft_cp| {
                let rt = fed_for_hook
                    .lock()
                    .map_err(|_| StoreError::Crypto(String::from("Mutex da federação corrompido.")))?;
                let now_ts = unix_now_secs();
                let envelope = FederatedCheckpointEnvelope::seal_and_sign_local(
                    &cpid_for_hook,
                    &scope_for_hook,
                    &draft_cp.merkle_root,
                    u64::try_from(draft_cp.seq_end.max(0)).unwrap_or(0),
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
                let mut slot = env_for_hook
                    .lock()
                    .map_err(|_| StoreError::Crypto(String::from("Mutex de envelope FROST corrompido.")))?;
                *slot = Some(envelope);
                Ok(())
            })),
        )
        .await?;

    let envelope = envelope_slot
        .lock()
        .map_err(|_| StoreError::Crypto(String::from("Mutex de envelope FROST corrompido.")))?
        .take()
        .ok_or_else(|| StoreError::Crypto(String::from("Envelope FROST ausente após commit.")))?;

    let (heads, tip_hash) = {
        let mut rt = state
            .federation
            .lock()
            .map_err(|_| StoreError::Crypto(String::from("Mutex da federação corrompido.")))?;
        let _ = rt
            .custody_ledger
            .advance_ceremony_attempt(&attempt_key, attempt)
            .map_err(|e| federation_err_to_store(FederationError::from(e)))?;
        rt.ceremony_attempts.insert(pair, attempt);
        rt.metrics.redb_checkpoints_total.fetch_add(1, Ordering::Relaxed);
        rt.custody_tip().map_err(federation_err_to_store)?
    };

    let ver = state.oltp.verify_full_chain().await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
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
        })),
    ))
}

/// `POST /api/federation/fork-manifest`: exporta manifesto assinado `ForkManifest` (`ForkLocalLineage`)
/// com hash gênese, cabeça do `audit_ledger`, raiz Merkle do checkpoint, cabeça de custódia `redb`
/// e chaves públicas de verificação para forks pacíficos sem aprisionamento (Cláusula Pétrea nº 4).
///
/// Exportação/leitura (`apply_refusal == false`) permanece aberta; gravar recusa durável
/// (`apply_refusal == true`) exige autenticação de operador (`require_operator = true`).
pub async fn fork_manifest_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Option<Json<ForkManifestReq>>,
) -> ApiResult<Json<Value>> {
    let req = body.map(|j| j.0).unwrap_or_default();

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
    let apply_refusal = req.apply_refusal;

    if apply_refusal {
        if state.role.is_read_replica() {
            return Err(ApiError(StoreError::Auth {
                status: 403,
                message: String::from(
                    "Nó ReadReplica (somente leitura) não pode gravar recusa na custódia local.",
                ),
            }));
        }
        let use_operator_only = !state.role.has_identity_db() && has_operator_headers(&headers);
        let nonce = header_str(&headers, "x-capiba-nonce");
        let auth_msg = format!(
            "capiba:federation:fork-refusal:v1|{}|{}|{}",
            fork_id,
            hex::encode(target_id),
            nonce.as_deref().unwrap_or(""),
        );
        if use_operator_only {
            if verify_operator_headers_async(
                &state,
                &headers,
                nonce.as_deref(),
                None,
                "federation_fork_refusal",
                auth_msg.as_bytes(),
            )
            .await?
            .is_none()
            {
                return Err(ApiError(StoreError::Auth {
                    status: 401,
                    message: String::from("Assinatura de operador obrigatória para recusa."),
                }));
            }
        } else {
            authorize_operator_or_citizen_async(
                &state,
                &headers,
                true,
                nonce.as_deref(),
                None,
                "federation_fork_refusal",
                auth_msg.as_bytes(),
            )
            .await?;
        }
    }

    let ver = state.oltp.verify_full_chain().await?;
    let cp = state.oltp.latest_checkpoint().await?;
    let checkpoint_merkle_root = cp
        .as_ref()
        .map(|c| c.merkle_root.clone())
        .unwrap_or_else(|| ver.last_entry_hash.clone());

    let (manifest, heads, tip_hash) = {
        let rt = state
            .federation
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

        if apply_refusal {
            let _ = manifest
                .apply_peaceful_refusal(&rt.custody_ledger)
                .map_err(federation_err_to_store)?;
        } else {
            let _ = manifest.verify().map_err(federation_err_to_store)?;
        }
        (manifest, heads, tip_hash)
    };

    let public_keys = state.keypair.public_key_info();
    Ok(Json(json!({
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
    })))
}

fn metrics_snapshot_json(s: capiba_federation::MetricsSnapshot) -> Value {
    json!({
        "redb_checkpoints_total": s.redb_checkpoints_total,
        "anchors_active": s.anchors_active,
        "anchors_configured": s.anchors_configured,
        "solar_kappa_scale_millionths": s.solar_kappa_scale_millionths,
        "fleet_brownout_ratio_millionths": s.fleet_brownout_ratio_millionths,
        "local_halt_triggers_total": s.local_halt_triggers_total,
        "local_halt_active": s.local_halt_active,
    })
}

/// `GET /api/federation/metrics`: exposição OpenMetrics 1.0 estritamente lock-free
/// a partir de `state.metrics` (`Arc<LockFreeMetrics>`, ZERO aquisição de `Mutex`).
pub async fn federation_metrics_handler(State(state): State<AppState>) -> Response {
    let body = state.metrics.render_openmetrics();
    (
        StatusCode::OK,
        [(CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        body,
    )
        .into_response()
}

fn epistemic_ppm_from_snapshot(snap: &capiba_federation::MetricsSnapshot) -> i64 {
    if snap.anchors_configured == 0 {
        return 0;
    }
    let ratio = snap
        .anchors_active
        .min(snap.anchors_configured)
        .saturating_mul(1_000_000)
        / snap.anchors_configured;
    i64::try_from(ratio).unwrap_or(1_000_000)
}

/// `GET /api/federation/cue`: resumo síncrono `Level1Cue` (<= 10 bits/s) da frota e
/// `LeontiefEpochState` lidos de forma lock-free a partir de `state.metrics`.
pub async fn federation_cue_handler(State(state): State<AppState>) -> Json<Value> {
    let snap = state.metrics.snapshot();
    let vital_ppm = i64::try_from(snap.solar_kappa_scale_millionths.min(1_000_000)).unwrap_or(1_000_000);
    let brownout_ppm = snap.fleet_brownout_ratio_millionths.min(1_000_000);
    let governance_ppm = i64::try_from(1_000_000_u64.saturating_sub(brownout_ppm)).unwrap_or(0);
    let epistemic_ppm = epistemic_ppm_from_snapshot(&snap);

    let epoch_state = LeontiefEpochState::new(
        snap.redb_checkpoints_total,
        epistemic_ppm,
        vital_ppm,
        governance_ppm,
    );

    let codd_status = if snap.anchors_configured == 0 {
        CoddStatusTag::ApplicableUnknown
    } else {
        CoddStatusTag::Known
    };

    let floor_ppm: i64 = 350_000;
    // Equivalente real ao antigo `Thresholds::new(350_000, 150_000)` (accept + band_width = 500_000).
    let interior_ppm: i64 = 500_000;

    let (regime, binding_axis, algedonic) = if snap.local_halt_active {
        (RegimeTag::AlgedonicHalt, BindingAxisTag::Vital, true)
    } else if snap.anchors_configured == 0 {
        // Avalia ausência total de âncoras antes de `vital_ppm == 0` para não mascarar quarentena epistêmica.
        (RegimeTag::Quarantine, BindingAxisTag::Epistemic, false)
    } else if vital_ppm == 0 {
        (RegimeTag::AlgedonicHalt, BindingAxisTag::Vital, true)
    } else if vital_ppm <= floor_ppm {
        (RegimeTag::InwardAction, BindingAxisTag::Vital, false)
    } else if governance_ppm <= floor_ppm {
        (RegimeTag::InwardAction, BindingAxisTag::Governance, false)
    } else if epistemic_ppm < interior_ppm
        || vital_ppm < interior_ppm
        || governance_ppm < interior_ppm
    {
        let axis = if vital_ppm <= governance_ppm && vital_ppm <= epistemic_ppm {
            BindingAxisTag::Vital
        } else if governance_ppm <= epistemic_ppm {
            BindingAxisTag::Governance
        } else {
            BindingAxisTag::Epistemic
        };
        (RegimeTag::ReversibleFractionalProbe, axis, false)
    } else {
        (RegimeTag::BufferedAction, BindingAxisTag::None, false)
    };

    let cue = Level1Cue {
        regime,
        binding_axis,
        algedonic,
        codd_status,
    };
    let packed = cue.pack();

    Json(json!({
        "node_id": state.node_id,
        "role": state.role.as_str(),
        "cue": {
            "regime": format!("{:?}", cue.regime),
            "binding_axis": format!("{:?}", cue.binding_axis),
            "algedonic": cue.algedonic,
            "codd_status": format!("{:?}", cue.codd_status),
            "packed_byte": packed,
            "bits_per_cue": 8,
            // P2-DOC (DEC-160): certifica largura de pacote síncrono (8 bits <= 10 bits/s a <= 1 cue/s),
            // não vazão global de requisições HTTP.
            "within_10bps_ceiling": Level1Cue::within_throughput_ceiling(1),
        },
        "leontief_epoch_state": {
            "epoch": epoch_state.epoch,
            "min_s_epi": epoch_state.min_s_epi,
            "min_s_vital": epoch_state.min_s_vital,
            "min_s_gov": epoch_state.min_s_gov,
            "leontief_floor": epoch_state.leontief_floor(),
        },
        "metrics": metrics_snapshot_json(snap),
    }))
}

fn emergency_lease_counts(ledger: &capiba_federation::CustodyLedger, now_epoch: u64) -> (usize, usize) {
    let Ok(leases) = EmergencyLease::list_from_custody(ledger) else {
        return (0, 0);
    };
    let active = leases.iter().filter(|l| l.is_active(now_epoch)).count();
    let expired = leases.iter().filter(|l| now_epoch >= l.sunset_epoch).count();
    (active, expired)
}

/// `GET /api/federation/audit-drilldown`: drilldown forense `Level2AuditDrilldown` e estado
/// do `AllostaticCareLedger` para auditoria fora de turno.
pub async fn federation_audit_drilldown_handler(State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let snap = state.metrics.snapshot();
    let federation = Arc::clone(&state.federation);
    let node_id = state.node_id.clone();

    let payload = tokio::task::spawn_blocking(move || -> Result<Value, ApiError> {
        let rt = federation
            .lock()
            .map_err(|_| ApiError(StoreError::Crypto(String::from("Mutex da federação corrompido."))))?;
        let (heads, tip_hash) = rt.custody_tip().map_err(ApiError::from)?;
        let care = rt.care_ledger;
        let care_breached = rt.any_care_floor_breached(200_000);
        let active_ledger_keys = rt.care_ledgers.len();
        let breached_ledger_keys_count = rt.breached_care_keys_count(200_000);
        let now_epoch = unix_now_secs();
        let (active_leases, expired_leases) = emergency_lease_counts(&rt.custody_ledger, now_epoch);

        // Leitura pontual isolada sem trajetória >= 2 passos mantém auditoria retrospectiva como Null (`CAP-49-5`, `DEC-025`).
        Ok(json!({
            "node_id": node_id,
            "level2_audit_drilldown": {
                "custody_heads": {
                    "control_active_seq": heads.control_active_seq,
                    "control_total_sealed": heads.control_total_sealed,
                    "contingency_active_seq": heads.contingency_active_seq,
                    "contingency_total_sealed": heads.contingency_total_sealed,
                    "reopen_total": heads.reopen_total,
                    "tip_hash": tip_hash,
                },
                "retrospective_audit": Value::Null,
                "retrospective_audit_status": "insufficient_trajectory_steps",
                "metrics": metrics_snapshot_json(snap),
            },
            "allostatic_care_ledger": {
                "w_allostatic": care.w_allostatic(),
                "s_vital_care": care.s_vital_care(),
                "vital_floor_breached": care_breached,
                "active_ledger_keys": active_ledger_keys,
                "breached_ledger_keys_count": breached_ledger_keys_count,
            },
            "emergency_leases": {
                "active": active_leases,
                "expired": expired_leases,
                "total": active_leases + expired_leases,
            },
        }))
    })
    .await
    .map_err(|e| ApiError(StoreError::BadRequest(format!("Erro interno de tarefa: {e}"))))??;

    Ok(Json(payload))
}

fn require_mtls_for_p3(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Option<MtlsPeerIdentity>, ApiError> {
    if !state.mtls.mtls_required && (state.security.trust_proxy || state.security.hsts_enabled) {
        return Err(ApiError(StoreError::Auth {
            status: 403,
            message: String::from(
                "Federação P3-P11 atrás de proxy/HTTPS exige CAPIBA_MTLS_REQUIRED=true (fail-closed).",
            ),
        }));
    }
    verify_inbound_mtls(&state.mtls, state.security.trust_proxy, headers).map_err(ApiError)
}

#[derive(Deserialize)]
pub struct FrostDkgInitApiReq {
    pub epoch: Option<u64>,
    pub threshold: Option<u16>,
    #[serde(default)]
    pub guardians: Vec<GuardianNodeInfo>,
    pub local_guardian_id: Option<u16>,
    pub deterministic_seed_hex: Option<String>,
    #[serde(default)]
    pub include_per_guardian_states: bool,
    pub epoch_state: Option<GuardianEpochState>,
}

/// `POST /api/federation/frost/dkg/init` (protegida por mTLS):
/// inicializa e sela chaves FROST DKG para uma época (`GUARDIAN_EPOCH_KEYS`) ou provisiona
/// `GuardianEpochState` recebido.
pub async fn frost_dkg_init_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<FrostDkgInitApiReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let peer = require_mtls_for_p3(&state, &headers)?;
    let federation = Arc::clone(&state.federation);

    let out = tokio::task::spawn_blocking(move || -> Result<Value, ApiError> {
        let rt = federation
            .lock()
            .map_err(|_| ApiError(StoreError::Crypto(String::from("Mutex da federação corrompido."))))?;

        if let Some(epoch_state) = req.epoch_state {
            epoch_state
                .save_to_custody(&rt.custody_ledger)
                .map_err(ApiError::from)?;
            return Ok(json!({
                "provisioned": true,
                "epoch": epoch_state.epoch,
                "threshold": epoch_state.threshold,
                "total_signers": epoch_state.total_signers,
                "local_guardian_id": epoch_state.local_guardian_id,
                "group_verifying_key_hex": epoch_state.group_verifying_key_hex,
                "mtls_peer": peer,
            }));
        }

        let epoch = req.epoch.ok_or_else(|| {
            ApiError(StoreError::BadRequest(String::from(
                "epoch obrigatório para run_distributed_dkg_epoch.",
            )))
        })?;
        let threshold = req.threshold.unwrap_or(rt.frost_threshold);
        let seed_opt = match req.deterministic_seed_hex.as_deref() {
            Some(h) if !h.trim().is_empty() => Some(decode_hex_32_store(h, "deterministic_seed_hex")?),
            _ => None,
        };
        let persist_ledger = req.local_guardian_id.map(|_| rt.custody_ledger.as_ref());
        let result = run_distributed_dkg_epoch(
            epoch,
            threshold,
            &req.guardians,
            req.local_guardian_id,
            persist_ledger,
            seed_opt,
        )
        .map_err(ApiError::from)?;

        let mut val = json!({
            "epoch": result.epoch,
            "threshold": result.threshold,
            "total_signers": result.total_signers,
            "group_verifying_key_hex": result.group_verifying_key_hex,
            "public_key_package_hex": result.public_key_package_hex,
            "guardians": result.guardians,
            "persisted_guardian_id": req.local_guardian_id,
            "mtls_peer": peer,
        });
        if req.include_per_guardian_states
            && let Some(obj) = val.as_object_mut()
        {
            obj.insert(
                String::from("per_guardian_states"),
                serde_json::to_value(&result.per_guardian_states)
                    .map_err(|e| ApiError(StoreError::Serialization(e)))?,
            );
        }
        Ok(val)
    })
    .await
    .map_err(|e| ApiError(StoreError::BadRequest(format!("Erro interno de tarefa: {e}"))))??;

    Ok((StatusCode::CREATED, Json(out)))
}

/// `POST /api/federation/frost/round1` (protegida por mTLS):
/// gera compromissos FROST Round-1 usando `GuardianEpochState` selado em `GUARDIAN_EPOCH_KEYS`.
pub async fn frost_round1_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<FrostRound1Request>,
) -> ApiResult<Json<FrostRound1Response>> {
    let _peer = require_mtls_for_p3(&state, &headers)?;
    let federation = Arc::clone(&state.federation);

    let resp = tokio::task::spawn_blocking(move || -> Result<FrostRound1Response, ApiError> {
        let mut rt = federation
            .lock()
            .map_err(|_| ApiError(StoreError::Crypto(String::from("Mutex da federação corrompido."))))?;
        let rt_ref = &mut *rt;
        guardian_frost_round1(&req, &rt_ref.custody_ledger, &mut rt_ref.nonce_store)
            .map_err(ApiError::from)
    })
    .await
    .map_err(|e| ApiError(StoreError::BadRequest(format!("Erro interno de tarefa: {e}"))))??;

    Ok(Json(resp))
}

/// `POST /api/federation/frost/round2` (protegida por mTLS):
/// queima atomicamente o UCAN/nonce em `SPENT_UCANS` com `Durability::Immediate` antes de emitir
/// a parcela Ed25519 FROST e a co-assinatura individual FIPS 204 `ML-DSA-65`.
pub async fn frost_round2_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<FrostRound2Request>,
) -> ApiResult<Json<FrostRound2Response>> {
    let _peer = require_mtls_for_p3(&state, &headers)?;
    let federation = Arc::clone(&state.federation);

    let resp = tokio::task::spawn_blocking(move || -> Result<FrostRound2Response, ApiError> {
        let mut rt = federation
            .lock()
            .map_err(|_| ApiError(StoreError::Crypto(String::from("Mutex da federação corrompido."))))?;
        let rt_ref = &mut *rt;
        guardian_frost_round2(
            &req,
            &rt_ref.custody_ledger,
            &mut rt_ref.nonce_store,
            &rt_ref.pqc_seed,
        )
        .map_err(ApiError::from)
    })
    .await
    .map_err(|e| ApiError(StoreError::BadRequest(format!("Erro interno de tarefa: {e}"))))??;

    Ok(Json(resp))
}

#[derive(Deserialize, Default)]
pub struct SuperCheckpointApiReq {
    pub checkpoint_id: Option<String>,
    pub epoch: Option<u64>,
    pub territory_scope: Option<String>,
    pub merkle_root_hex: Option<String>,
    pub ledger_seq: Option<u64>,
    pub valid_ts: Option<u64>,
    pub tx_ts: Option<u64>,
    pub ceremony_id_hex: Option<String>,
    pub assembly_id_hex: Option<String>,
    pub ucan_cid_hex: Option<String>,
    pub attempt: Option<u64>,
    pub draft: Option<SuperCheckpointEnvelope>,
    #[serde(default)]
    pub round1_responses: Vec<FrostRound1Response>,
    #[serde(default)]
    pub round2_responses: Vec<FrostRound2Response>,
    pub envelope: Option<SuperCheckpointEnvelope>,
}

/// `POST /api/federation/frost/super-checkpoint` (protegida por mTLS):
/// - Se receber `envelope`: verifica estritamente `SuperCheckpointEnvelope` (`FROST t-of-n` + `>= t` `ML-DSA-65`).
/// - Se receber `draft` + `round1_responses` + `round2_responses`: agrega e verifica `SuperCheckpointEnvelope`.
/// - Caso contrário: sela rascunho em `CONTROL_TAPE` (`prepare_draft`) e retorna `draft` + `canonical_message_hex`.
pub async fn frost_super_checkpoint_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SuperCheckpointApiReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let peer = require_mtls_for_p3(&state, &headers)?;
    let federation = Arc::clone(&state.federation);

    let (status, out) = tokio::task::spawn_blocking(move || -> Result<(StatusCode, Value), ApiError> {
        let rt = federation
            .lock()
            .map_err(|_| ApiError(StoreError::Crypto(String::from("Mutex da federação corrompido."))))?;

        if let Some(envelope) = req.envelope {
            let epoch_state = GuardianEpochState::load_from_custody(&rt.custody_ledger, envelope.epoch)
                .map_err(ApiError::from)?
                .ok_or_else(|| {
                    ApiError(StoreError::NotFound(format!(
                        "Época FROST {} não provisionada na custódia local.",
                        envelope.epoch
                    )))
                })?;
            verify_super_checkpoint(&envelope, &epoch_state).map_err(ApiError::from)?;
            return Ok((
                StatusCode::OK,
                json!({
                    "phase": "verified",
                    "verified": true,
                    "envelope": envelope,
                    "mtls_peer": peer,
                }),
            ));
        }

        if let Some(draft) = req.draft
            && !req.round2_responses.is_empty()
        {
            let epoch_state = GuardianEpochState::load_from_custody(&rt.custody_ledger, draft.epoch)
                .map_err(ApiError::from)?
                .ok_or_else(|| {
                    ApiError(StoreError::NotFound(format!(
                        "Época FROST {} não provisionada na custódia local.",
                        draft.epoch
                    )))
                })?;
            let canonical = draft.canonical_message();
            let (signing_package, _) =
                build_frost_signing_package(&req.round1_responses, &canonical)
                    .map_err(ApiError::from)?;
            let finalized = aggregate_and_verify_super_checkpoint(
                &draft,
                &epoch_state,
                &signing_package,
                &req.round2_responses,
                Some(rt.custody_ledger.as_ref()),
            )
            .map_err(ApiError::from)?;
            rt.metrics
                .redb_checkpoints_total
                .fetch_add(1, Ordering::Relaxed);
            return Ok((
                StatusCode::CREATED,
                json!({
                    "phase": "finalized",
                    "verified": true,
                    "envelope": finalized,
                    "mtls_peer": peer,
                }),
            ));
        }

        let epoch = req.epoch.ok_or_else(|| {
            ApiError(StoreError::BadRequest(String::from(
                "epoch obrigatório para preparar SuperCheckpointEnvelope.",
            )))
        })?;
        let epoch_state = GuardianEpochState::load_from_custody(&rt.custody_ledger, epoch)
            .map_err(ApiError::from)?
            .ok_or_else(|| {
                ApiError(StoreError::NotFound(format!(
                    "Época FROST {epoch} não provisionada na custódia local."
                )))
            })?;

        let now_ts = unix_now_secs();
        let valid_ts = req.valid_ts.unwrap_or(now_ts);
        let tx_ts = req.tx_ts.unwrap_or(now_ts);
        let checkpoint_id = req
            .checkpoint_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("super-cp-{}", Uuid::new_v4()));
        let territory_scope = req
            .territory_scope
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("BR")
            .to_owned();
        let merkle_root_hex = req
            .merkle_root_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| sha256_hex(checkpoint_id.as_bytes()));
        let ledger_seq = req.ledger_seq.unwrap_or(1);

        let ceremony_id = match req.ceremony_id_hex.as_deref() {
            Some(h) => decode_hex_32_store(h, "ceremony_id_hex")?,
            None => sha256(format!("ceremony:{checkpoint_id}").as_bytes()),
        };
        let assembly_id = match req.assembly_id_hex.as_deref() {
            Some(h) => decode_hex_32_store(h, "assembly_id_hex")?,
            None => sha256(b"capiba:frost-assembly:v1"),
        };
        let ucan_cid = match req.ucan_cid_hex.as_deref() {
            Some(h) => decode_hex_32_store(h, "ucan_cid_hex")?,
            None => sha256(format!("ucan:{checkpoint_id}").as_bytes()),
        };
        let attempt_key = ceremony_attempt_key(&assembly_id, &ucan_cid);
        let attempt = match req.attempt {
            Some(a) => rt
                .custody_ledger
                .advance_ceremony_attempt(&attempt_key, a)
                .map_err(|e| ApiError::from(FederationError::from(e)))?,
            None => rt
                .custody_ledger
                .increment_ceremony_attempt(&attempt_key)
                .map_err(|e| ApiError::from(FederationError::from(e)))?,
        };
        let ceremony_key = CeremonyKey {
            assembly_id,
            ucan_cid,
            attempt,
        };

        let draft = SuperCheckpointEnvelope::prepare_draft(
            checkpoint_id,
            &epoch_state,
            territory_scope,
            merkle_root_hex,
            ledger_seq,
            valid_ts,
            tx_ts,
            ceremony_id,
            ceremony_key,
            &rt.custody_ledger,
        )
        .map_err(ApiError::from)?;
        let canonical_message_hex = hex::encode(draft.canonical_message());

        if !req.round1_responses.is_empty() {
            let (_, signing_package_hex) =
                build_frost_signing_package(&req.round1_responses, &draft.canonical_message())
                    .map_err(ApiError::from)?;
            return Ok((
                StatusCode::OK,
                json!({
                    "phase": "draft_with_package",
                    "draft": draft,
                    "canonical_message_hex": canonical_message_hex,
                    "signing_package_hex": signing_package_hex,
                    "mtls_peer": peer,
                }),
            ));
        }

        Ok((
            StatusCode::OK,
            json!({
                "phase": "draft",
                "draft": draft,
                "canonical_message_hex": canonical_message_hex,
                "mtls_peer": peer,
            }),
        ))
    })
    .await
    .map_err(|e| ApiError(StoreError::BadRequest(format!("Erro interno de tarefa: {e}"))))??;

    Ok((status, Json(out)))
}

#[derive(Deserialize)]
pub struct EmergencyLeaseApiReq {
    pub action: Option<String>,
    pub signed_lease: Option<SignedEmergencyLease>,
    pub now_epoch: Option<u64>,
    pub lease_id_hex: Option<String>,
    pub new_sunset_epoch: Option<u64>,
    pub external_counter_sig_hex: Option<String>,
}

/// `POST /api/federation/emergency-lease` (protegida por mTLS):
/// registra, renova ou lista `EmergencyLease` constitucionais (separação de poderes
/// `external_forum_pk != custodian_pk`, `sunset_epoch > issued_epoch` e verificação Ed25519).
pub async fn emergency_lease_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<EmergencyLeaseApiReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let peer = require_mtls_for_p3(&state, &headers)?;
    let federation = Arc::clone(&state.federation);

    let (status, out) = tokio::task::spawn_blocking(move || -> Result<(StatusCode, Value), ApiError> {
        let rt = federation
            .lock()
            .map_err(|_| ApiError(StoreError::Crypto(String::from("Mutex da federação corrompido."))))?;
        let action = req.action.as_deref().unwrap_or("issue");
        let server_now = unix_now_secs();
        let now_epoch = req.now_epoch.map_or(server_now, |t| t.max(server_now));

        match action {
            "list" => {
                let leases = EmergencyLease::list_from_custody(&rt.custody_ledger)
                    .map_err(ApiError::from)?;
                Ok((
                    StatusCode::OK,
                    json!({
                        "leases": leases,
                        "now_epoch": now_epoch,
                        "mtls_peer": peer,
                    }),
                ))
            }
            "renew" => {
                let lease_id = decode_hex_32_store(
                    req.lease_id_hex.as_deref().unwrap_or(""),
                    "lease_id_hex",
                )?;
                let new_sunset = req.new_sunset_epoch.ok_or_else(|| {
                    ApiError(StoreError::BadRequest(String::from(
                        "new_sunset_epoch obrigatório para renovação.",
                    )))
                })?;
                let sig_bytes = hex::decode(
                    req.external_counter_sig_hex
                        .as_deref()
                        .unwrap_or("")
                        .trim(),
                )
                .map_err(|e| ApiError(StoreError::BadRequest(format!("external_counter_sig_hex inválido: {e}"))))?;
                let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
                    ApiError(StoreError::BadRequest(String::from(
                        "external_counter_sig_hex deve ter 64 bytes.",
                    )))
                })?;
                let mut lease = EmergencyLease::load_from_custody(&rt.custody_ledger, &lease_id)
                    .map_err(ApiError::from)?
                    .ok_or_else(|| {
                        ApiError(StoreError::NotFound(String::from(
                            "EmergencyLease não encontrado na custódia.",
                        )))
                    })?;
                if rt.metrics.local_halt_active.load(Ordering::Acquire)
                    || rt.solar_watchdog.state() == SolarState::PreLvdShutdown
                {
                    return Err(ApiError(StoreError::Conflict(String::from(
                        "Renovação de EmergencyLease bloqueada durante local_halt_active ou PreLvdShutdown.",
                    ))));
                }
                if rt.any_care_floor_breached(200_000) {
                    return Err(ApiError(StoreError::Conflict(String::from(
                        "Renovação de EmergencyLease bloqueada com piso vital alostático violado (AllostaticCareLedger).",
                    ))));
                }
                const MAX_LEASE_SPAN_SECS: u64 = 30 * 86_400;
                if new_sunset.saturating_sub(lease.issued_epoch) > MAX_LEASE_SPAN_SECS {
                    return Err(ApiError(StoreError::BadRequest(format!(
                        "Renovação de EmergencyLease excede o limite constitucional máximo de {MAX_LEASE_SPAN_SECS}s (30 dias)."
                    ))));
                }
                lease
                    .renew_at_and_persist(now_epoch, new_sunset, &sig_arr, &rt.custody_ledger)
                    .map_err(ApiError::from)?;
                Ok((
                    StatusCode::OK,
                    json!({
                        "renewed": true,
                        "lease": lease,
                        "is_active": lease.is_active(now_epoch),
                        "mtls_peer": peer,
                    }),
                ))
            }
            "issue" => {
                let signed = req.signed_lease.ok_or_else(|| {
                    ApiError(StoreError::BadRequest(String::from(
                        "signed_lease obrigatório para emissão.",
                    )))
                })?;
                signed.verify(Some(now_epoch)).map_err(ApiError::from)?;
                if rt.metrics.local_halt_active.load(Ordering::Acquire)
                    || rt.solar_watchdog.state() == SolarState::PreLvdShutdown
                {
                    return Err(ApiError(StoreError::Conflict(String::from(
                        "Emissão de EmergencyLease bloqueada durante local_halt_active ou PreLvdShutdown.",
                    ))));
                }
                if rt.any_care_floor_breached(200_000) {
                    return Err(ApiError(StoreError::Conflict(String::from(
                        "Emissão de EmergencyLease bloqueada com piso vital alostático violado (AllostaticCareLedger).",
                    ))));
                }
                const MAX_LEASE_SPAN_SECS: u64 = 30 * 86_400;
                const MIN_LEASE_COOLDOWN_SECS: u64 = 3_600;
                if signed.lease.sunset_epoch.saturating_sub(signed.lease.issued_epoch)
                    > MAX_LEASE_SPAN_SECS
                {
                    return Err(ApiError(StoreError::BadRequest(format!(
                        "Duração de EmergencyLease excede o limite constitucional máximo de {MAX_LEASE_SPAN_SECS}s (30 dias)."
                    ))));
                }
                let existing_leases = EmergencyLease::list_from_custody(&rt.custody_ledger)
                    .map_err(ApiError::from)?;
                for existing in &existing_leases {
                    if existing.is_active(server_now)
                        || existing.is_active(now_epoch)
                        || server_now < existing.sunset_epoch.saturating_add(MIN_LEASE_COOLDOWN_SECS)
                        || signed.lease.issued_epoch
                            < existing.sunset_epoch.saturating_add(MIN_LEASE_COOLDOWN_SECS)
                    {
                        return Err(ApiError(StoreError::Conflict(String::from(
                            "Sobreposição de EmergencyLease ou cooldown mínimo de 1h ainda não transcorrido.",
                        ))));
                    }
                }
                if signed.lease.issued_epoch > server_now.saturating_add(60) {
                    return Err(ApiError(StoreError::BadRequest(String::from(
                        "Pré-emissão futura de EmergencyLease rejeitada (issued_epoch excede server_now + 60s).",
                    ))));
                }
                signed
                    .lease
                    .issue_to_custody(&rt.custody_ledger)
                    .map_err(|e| match e {
                        FederationError::LeaseViolation(
                            "emergency lease already exists in custody",
                        ) => ApiError(StoreError::Conflict(e.to_string())),
                        other => ApiError::from(other),
                    })?;
                Ok((
                    StatusCode::CREATED,
                    json!({
                        "issued": true,
                        "lease": signed.lease,
                        "is_active": signed.lease.is_active(now_epoch),
                        "mtls_peer": peer,
                    }),
                ))
            }
            other => Err(ApiError(StoreError::BadRequest(format!(
                "Ação emergency-lease inválida '{other}'; esperado: issue | renew | list."
            )))),
        }
    })
    .await
    .map_err(|e| ApiError(StoreError::BadRequest(format!("Erro interno de tarefa: {e}"))))??;

    Ok((status, Json(out)))
}

#[derive(Deserialize, Default)]
pub struct CareLedgerApiReq {
    pub ledger_key: Option<String>,
    pub r0_care: Option<u64>,
    #[serde(default)]
    pub psi_t: u64,
    #[serde(default)]
    pub recovery_units: Option<u64>,
    pub floor_threshold: Option<u64>,
    pub wake_threshold: Option<u64>,
}

/// `POST /api/federation/care-ledger` (protegida por mTLS):
/// acumula desgaste alostático (`AllostaticCareLedger::record_shift_wear_and_persist`)
/// ou registra recuperação/descanso auditado (`record_rest_recovery_and_persist`, `CAP-47-3`)
/// e retorna avaliação de violação de piso vital (`vital_floor_breached`).
pub async fn care_ledger_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CareLedgerApiReq>,
) -> ApiResult<Json<Value>> {
    let peer = require_mtls_for_p3(&state, &headers)?;
    if req.psi_t > 0 && req.recovery_units.is_some_and(|r| r > 0) {
        return Err(ApiError(StoreError::BadRequest(String::from(
            "Informe psi_t ou recovery_units separadamente.",
        ))));
    }
    let federation = Arc::clone(&state.federation);

    let out = tokio::task::spawn_blocking(move || -> Result<Value, ApiError> {
        let mut rt = federation
            .lock()
            .map_err(|_| ApiError(StoreError::Crypto(String::from("Mutex da federação corrompido."))))?;
        let key = req
            .ledger_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_owned();
        if key.len() > MAX_CARE_LEDGER_KEY_LEN {
            return Err(ApiError(StoreError::BadRequest(format!(
                "ledger_key excede o limite máximo de {MAX_CARE_LEDGER_KEY_LEN} bytes."
            ))));
        }
        if !rt.care_ledgers.contains_key(&key) && rt.care_ledgers.len() >= MAX_CARE_LEDGER_KEYS {
            return Err(ApiError(StoreError::BadRequest(format!(
                "Número máximo de chaves de AllostaticCareLedger atingido ({MAX_CARE_LEDGER_KEYS})."
            ))));
        }
        let default_r0 = req.r0_care.unwrap_or(1_000_000);
        let floor_threshold = req.floor_threshold.unwrap_or(200_000);

        let mut ledger =
            AllostaticCareLedger::load_or_init_from_custody(&rt.custody_ledger, &key, default_r0)
                .map_err(ApiError::from)?;
        let eval = if let Some(recovery_units) = req.recovery_units.filter(|&r| r > 0) {
            let wake_threshold = req
                .wake_threshold
                .unwrap_or_else(|| floor_threshold.saturating_add(100_000));
            ledger
                .record_rest_recovery_and_persist(
                    &rt.custody_ledger,
                    &key,
                    recovery_units,
                    floor_threshold,
                    wake_threshold,
                )
                .map_err(ApiError::from)?
        } else {
            ledger
                .record_shift_wear_and_persist(&rt.custody_ledger, &key, req.psi_t, floor_threshold)
                .map_err(ApiError::from)?
        };
        rt.care_ledgers.insert(key.clone(), ledger);
        if key == "default" {
            rt.care_ledger = ledger;
        }
        Ok(json!({
            "ledger_key": key,
            "evaluation": eval,
            "mtls_peer": peer,
        }))
    })
    .await
    .map_err(|e| ApiError(StoreError::BadRequest(format!("Erro interno de tarefa: {e}"))))??;

    Ok(Json(out))
}

#[derive(Clone, Default, Deserialize)]
pub struct SolarReadingApiReq {
    pub voltage_scaled: i64,
    pub soc_scaled: i64,
    pub bus_powered: bool,
    pub valid_ts: Option<u64>,
    pub tx_ts: Option<u64>,
    pub fleet_brownout_ratio_millionths: Option<u64>,
    pub tts: Option<i64>,
    pub ttr_eff: Option<i64>,
    pub vital_floor_breached: Option<bool>,
    #[serde(default)]
    pub gov_corrupt: Option<bool>,
}

/// `POST /api/federation/solar/reading` (protegida por mTLS):
/// processa leitura solar via `SolarWatchdogEngine::step_reading` + avalia parada local
/// `LocalEmergencyController::evaluate_local_survival` (Regime III-B lock-free em brownouts).
pub async fn solar_reading_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SolarReadingApiReq>,
) -> ApiResult<Json<Value>> {
    let peer = require_mtls_for_p3(&state, &headers)?;
    let federation = Arc::clone(&state.federation);

    let out = tokio::task::spawn_blocking(move || -> Result<Value, ApiError> {
        let mut rt = federation
            .lock()
            .map_err(|_| ApiError(StoreError::Crypto(String::from("Mutex da federação corrompido."))))?;
        let now_ts = unix_now_secs();
        let valid_ts = req.valid_ts.unwrap_or(now_ts);
        let tx_ts = req.tx_ts.unwrap_or(now_ts);
        if req.voltage_scaled < 0
            || req.voltage_scaled > SCALE
            || req.soc_scaled < 0
            || req.soc_scaled > SCALE
        {
            return Err(ApiError(StoreError::BadRequest(format!(
                "Telemetria solar fora da faixa [0, {SCALE}]: voltage_scaled={}, soc_scaled={}.",
                req.voltage_scaled, req.soc_scaled
            ))));
        }
        if valid_ts > tx_ts {
            return Err(ApiError(StoreError::BadRequest(format!(
                "Timestamps bitemporais invertidos na leitura solar: valid_ts ({valid_ts}) > tx_ts ({tx_ts})."
            ))));
        }
        let reading = SolarReading {
            voltage_scaled: req.voltage_scaled,
            soc_scaled: req.soc_scaled,
            bus_powered: req.bus_powered,
        };
        let rt_ref = &mut *rt;
        let outcome = rt_ref
            .solar_watchdog
            .step_reading(
                reading,
                valid_ts,
                tx_ts,
                &rt_ref.custody_ledger,
                &rt_ref.metrics,
            )
            .map_err(ApiError::from)?;

        let care_breached = req.vital_floor_breached.unwrap_or(false)
            || rt_ref.any_care_floor_breached(200_000);
        let gov_corrupt = req.gov_corrupt.unwrap_or(false);
        let raw_vital = outcome.raw_vital_floor.clamp(0, SCALE);
        let ema_vital = outcome.ema_vital_floor.clamp(0, SCALE);
        let bounds_lo = raw_vital.min(ema_vital);
        let bounds_hi = raw_vital.max(ema_vital);
        let brownout = req
            .fleet_brownout_ratio_millionths
            .unwrap_or_else(|| {
                rt_ref
                    .metrics
                    .fleet_brownout_ratio_millionths
                    .load(Ordering::Relaxed)
            })
            .min(SCALE as u64);
        let kappa_ppm = outcome.energy_kappa_scale_millionths.clamp(0, SCALE);
        let reserve_ppm = i64::try_from((SCALE as u64).saturating_sub(brownout)).unwrap_or(0);
        let (tts, ttr_eff, clocks_missing) = if outcome.state == SolarState::PreLvdShutdown {
            (0, req.ttr_eff.unwrap_or(1).max(1), false)
        } else {
            match (req.tts, req.ttr_eff) {
                (Some(t_s), Some(t_r)) => (t_s, t_r, false),
                _ => (req.tts.unwrap_or(0), req.ttr_eff.unwrap_or(0), true),
            }
        };
        let params = Params::new(
            tts,
            ttr_eff,
            true,
            care_breached,
            false,
            gov_corrupt,
            Thresholds::new(200_000, 50_000),
        )
        .with_clocks_missing(clocks_missing);

        // Leitura solar mede apenas o subsistema vital local: nunca fabrica 6 sítios em SCALE.
        let sealed = StochState::seal(
            ControlTape::Attested,
            Bounds::new(bounds_lo, bounds_hi, 1, 0),
            Capacity::new(kappa_ppm.max(1), 0, reserve_ppm),
            Guards::new(Instrument::Incomplete(MissingSlot::T1)),
            params,
        )
        .map_err(|e| ApiError(StoreError::BadRequest(format!("Falha ao selar estado Stoch: {e:?}"))))?;

        let was_halt = rt_ref.metrics.local_halt_active.load(Ordering::Acquire);
        let prev_survival_and_gov = rt_ref.last_halt_was_survival_and_gov;
        let regime = LocalEmergencyController::evaluate_local_survival(
            &sealed,
            brownout,
            &rt_ref.metrics,
        )
        .map_err(|e| ApiError(StoreError::BadRequest(format!("Falha LocalEmergencyController: {e:?}"))))?;

        let (is_halt, halt_cause_str, is_survival_and_gov) = match regime {
            StochRegime::AlgedonicHalt { cause } => {
                let label = match cause {
                    StochHaltCause::SurvivalLatency => "survival_latency",
                    StochHaltCause::GovernanceChannel => "governance_channel",
                    StochHaltCause::IrreversibleProbeRefused => "irreversible_probe_refused",
                    StochHaltCause::SurvivalAndGovernance => "survival_and_governance",
                    StochHaltCause::LethalOmissionImpasse => "lethal_omission_impasse",
                };
                (
                    true,
                    Some(label),
                    cause == StochHaltCause::SurvivalAndGovernance,
                )
            }
            _ => (false, None, false),
        };

        let mut halt_docket_control_seq = None;
        if (!was_halt && is_halt) || (is_survival_and_gov && !prev_survival_and_gov) {
            let docket = format!(
                "capiba:halt-docket:v1|cause={}|gov_corrupt={gov_corrupt}|care_breached={care_breached}|solar={}|tts={tts}|ttr_eff={ttr_eff}",
                halt_cause_str.unwrap_or("unknown"),
                solar_mode_str(outcome.state),
            );
            let rec = rt_ref
                .custody_ledger
                .append_control(valid_ts, tx_ts, docket.as_bytes())
                .map_err(|e| ApiError::from(FederationError::Custody(e)))?;
            halt_docket_control_seq = Some(rec.seq);
        }
        rt_ref.last_halt_was_survival_and_gov = is_survival_and_gov;

        let (active_leases, expired_leases) = emergency_lease_counts(&rt_ref.custody_ledger, now_ts);

        Ok(json!({
            "watchdog": {
                "state": solar_mode_str(outcome.state),
                "raw_vital_floor": outcome.raw_vital_floor,
                "ema_vital_floor": outcome.ema_vital_floor,
                "energy_kappa_scale_millionths": outcome.energy_kappa_scale_millionths,
                "checkpoint_written": outcome.checkpoint_written,
            },
            "local_emergency": {
                "regime": format!("{regime:?}"),
                "algedonic_halt": is_halt,
                "halt_cause": halt_cause_str,
                "gov_corrupt": gov_corrupt,
                "halt_docket_control_seq": halt_docket_control_seq,
                "care_vital_floor_breached": care_breached,
                "partial_instrument": true,
                "fleet_brownout_ratio_millionths": brownout,
            },
            "emergency_leases": {
                "active": active_leases,
                "expired": expired_leases,
                "total": active_leases + expired_leases,
            },
            "mtls_peer": peer,
        }))
    })
    .await
    .map_err(|e| ApiError(StoreError::BadRequest(format!("Erro interno de tarefa: {e}"))))??;

    Ok(Json(out))
}

#[derive(Deserialize)]
pub struct RehabVoteInput {
    pub generation: Option<u64>,
    pub voter_hex: String,
    pub fraud_digest_hex: Option<String>,
    pub target_phase: Option<String>,
}

#[derive(Deserialize)]
pub struct RehabSnapshotInput {
    pub generation: u64,
    pub phase: String,
    #[serde(default)]
    pub quarantine_votes: Vec<RehabVoteInput>,
    #[serde(default)]
    pub advance_votes: Vec<RehabVoteInput>,
}

#[derive(Deserialize)]
pub struct LeontiefSnapshotInput {
    pub epoch: u64,
    pub min_s_epi: i64,
    pub min_s_vital: i64,
    pub min_s_gov: i64,
}

#[derive(Deserialize)]
pub struct S3StarReconcileApiReq {
    pub subject_id_hex: Option<String>,
    pub q_fraud: Option<usize>,
    pub q_rehab: Option<usize>,
    pub t_base_ticks: Option<u64>,
    pub observed_vigil_ticks: Option<u64>,
    #[serde(default)]
    pub rehab_snapshots: Vec<RehabSnapshotInput>,
    #[serde(default)]
    pub leontief_snapshots: Vec<LeontiefSnapshotInput>,
}

fn parse_exile_phase(raw: &str) -> StoreResult<ExilePhase> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "quarantined" => Ok(ExilePhase::Quarantined),
        "canary" => Ok(ExilePhase::Canary),
        "pharmacovigilance" => Ok(ExilePhase::Pharmacovigilance),
        "active" => Ok(ExilePhase::Active),
        other => Err(StoreError::BadRequest(format!(
            "Fase RehabLattice inválida '{other}'."
        ))),
    }
}

fn exile_phase_str(phase: ExilePhase) -> &'static str {
    match phase {
        ExilePhase::Quarantined => "quarantined",
        ExilePhase::Canary => "canary",
        ExilePhase::Pharmacovigilance => "pharmacovigilance",
        ExilePhase::Active => "active",
    }
}

/// `POST /api/federation/s3star/reconcile` (protegida por mTLS):
/// reconcilia semilatices `RehabLattice::join_with_policy` e `LeontiefEpochState::join`
/// entre nós S3*/federação de forma determinística e comutativa.
pub async fn s3star_reconcile_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<S3StarReconcileApiReq>,
) -> ApiResult<Json<Value>> {
    let peer = require_mtls_for_p3(&state, &headers)?;
    let subject_id = match req.subject_id_hex.as_deref() {
        Some(h) if !h.trim().is_empty() => decode_hex_32_store(h, "subject_id_hex")?,
        _ => [0_u8; 32],
    };
    let q_fraud = req.q_fraud.unwrap_or(2);
    let q_rehab = req.q_rehab.unwrap_or(3);
    let t_base_ticks = req.t_base_ticks.unwrap_or(10);
    if q_fraud < 2 {
        return Err(ApiError(StoreError::BadRequest(String::from(
            "q_fraud mínimo permitido na reconciliação S3* é 2.",
        ))));
    }
    if q_rehab <= q_fraud {
        return Err(ApiError(StoreError::BadRequest(format!(
            "q_rehab ({q_rehab}) deve ser estritamente maior que q_fraud ({q_fraud})."
        ))));
    }
    if t_base_ticks < 10 {
        return Err(ApiError(StoreError::BadRequest(String::from(
            "t_base_ticks mínimo permitido na reconciliação S3* é 10.",
        ))));
    }
    let policy = RehabPolicy::new(q_fraud, q_rehab, t_base_ticks)
        .map_err(|e| ApiError(StoreError::BadRequest(format!("RehabPolicy inválida: {e:?}"))))?
        .with_max_generations(Some(3));
    let vigil_ticks = req.observed_vigil_ticks.unwrap_or(0);

    let mut merged_rehab = RehabLattice::new_active_for(subject_id);
    for snap in &req.rehab_snapshots {
        let mut branch = if subject_id == [0_u8; 32] && snap.quarantine_votes.is_empty() {
            let phase = parse_exile_phase(&snap.phase)?;
            RehabLattice::at_state(snap.generation, phase)
        } else {
            RehabLattice::new_active_for(subject_id)
        };
        for qv in &snap.quarantine_votes {
            let voter = decode_hex_32_store(&qv.voter_hex, "voter_hex")?;
            let digest = match qv.fraud_digest_hex.as_deref() {
                Some(h) => decode_hex_32_store(h, "fraud_digest_hex")?,
                None => sha256(b"capiba:fraud:default"),
            };
            let _ = branch
                .vote_quarantine(&policy, voter, digest)
                .map_err(|e| ApiError(StoreError::BadRequest(format!("Voto quarentena inválido: {e:?}"))))?;
        }
        for av in &snap.advance_votes {
            let voter = decode_hex_32_store(&av.voter_hex, "voter_hex")?;
            let _ = branch
                .vote_advance(&policy, voter, vigil_ticks)
                .map_err(|e| ApiError(StoreError::BadRequest(format!("Voto reabilitação inválido: {e:?}"))))?;
        }
        merged_rehab
            .join_with_policy(&branch, &policy, vigil_ticks)
            .map_err(|e| ApiError(StoreError::BadRequest(format!("Falha ao reconciliar RehabLattice: {e:?}"))))?;
    }

    let leontief_merged = if let Some(first) = req.leontief_snapshots.first() {
        let mut acc = LeontiefEpochState::new(
            first.epoch,
            first.min_s_epi,
            first.min_s_vital,
            first.min_s_gov,
        );
        for item in req.leontief_snapshots.iter().skip(1) {
            let other = LeontiefEpochState::new(
                item.epoch,
                item.min_s_epi,
                item.min_s_vital,
                item.min_s_gov,
            );
            acc.join(&other);
        }
        Some(json!({
            "epoch": acc.epoch,
            "min_s_epi": acc.min_s_epi,
            "min_s_vital": acc.min_s_vital,
            "min_s_gov": acc.min_s_gov,
            "leontief_floor": acc.leontief_floor(),
        }))
    } else {
        None
    };

    Ok(Json(json!({
        "subject_id_hex": hex::encode(subject_id),
        "rehab_lattice": {
            "generation": merged_rehab.generation(),
            "phase": exile_phase_str(merged_rehab.phase()),
            "witness_weight": merged_rehab.witness_weight(1_000_000),
            "attested_fraud_count": merged_rehab.attested_fraud_count(),
        },
        "leontief_epoch_state": leontief_merged,
        "mtls_peer": peer,
    })))
}

#[derive(Deserialize, Default)]
pub struct FederationEventsQuery {
    pub since_seq: Option<i64>,
    pub limit: Option<usize>,
}

/// `GET /api/federation/events?since_seq=<n>` (protegida por mTLS):
/// exporta eventos assinados do outbox local (`federation_outbox_events`) para pull S2.
pub async fn federation_events_get_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<FederationEventsQuery>,
) -> ApiResult<Json<Value>> {
    let _peer = verify_inbound_mtls(&state.mtls, state.security.trust_proxy, &headers)?;
    let since_seq = q.since_seq.unwrap_or(0).max(0);
    let limit = q.limit.unwrap_or(200).clamp(1, 500);
    let node_id = state.node_id.clone();

    let events = state.oltp.fetch_outbox_since(since_seq, limit).await?;
    let next_seq = events.last().map(|e| e.seq).unwrap_or(since_seq);

    Ok(Json(json!({
        "node_id": node_id,
        "since_seq": since_seq,
        "next_seq": next_seq,
        "count": events.len(),
        "events": events,
    })))
}

#[derive(Deserialize)]
pub struct FederationEventsPushReq {
    #[serde(default)]
    pub events: Vec<FederationOutboxEvent>,
}

#[derive(Deserialize)]
struct ReceivedContestationWire {
    issuer_pk_hex: String,
    epoch: u64,
    target_seal_hash_hex: String,
    delta_status_zero: bool,
    statement: String,
    signature_hex: String,
}

fn verify_received_federated_governance_events(events: &[FederationOutboxEvent]) -> ApiResult<()> {
    for ev in events {
        match ev.event_type.as_str() {
            "fork_manifest" => {
                let manifest: ForkManifest =
                    serde_json::from_str(&ev.payload_json).map_err(StoreError::from)?;
                let _ = manifest.verify().map_err(federation_err_to_store)?;
            }
            "contestation_record" => {
                let wire: ReceivedContestationWire =
                    serde_json::from_str(&ev.payload_json).map_err(StoreError::from)?;
                let issuer_pk = decode_hex_32_store(&wire.issuer_pk_hex, "issuer_pk_hex")?;
                let target_seal_hash =
                    decode_hex_32_store(&wire.target_seal_hash_hex, "target_seal_hash_hex")?;
                let sig_bytes = hex::decode(wire.signature_hex.trim()).map_err(|e| {
                    StoreError::BadRequest(format!("signature_hex hexadecimal inválido: {e}"))
                })?;
                let signature: [u8; 64] = sig_bytes.try_into().map_err(|_| {
                    StoreError::BadRequest(String::from(
                        "signature_hex deve ter exatamente 64 bytes (128 hex).",
                    ))
                })?;
                let rec = ContestationRecord {
                    issuer_pk,
                    epoch: wire.epoch,
                    target_seal_hash,
                    delta_status_zero: wire.delta_status_zero,
                    statement: wire.statement.into_bytes(),
                    signature,
                };
                rec.verify().map_err(federation_err_to_store)?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// `POST /api/federation/events/push` (protegida por mTLS):
/// recebe lote de eventos S2 assinados, valida assinaturas contra `federation_peers`,
/// aplica fusão idempotente/CRDT/paraconsistente via `CivicOltpStore` e avança cursores.
pub async fn federation_events_push_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<FederationEventsPushReq>,
) -> ApiResult<Json<Value>> {
    let peer = verify_inbound_mtls(&state.mtls, state.security.trust_proxy, &headers)?;
    if state.role.is_read_replica() {
        return Err(ApiError(StoreError::Auth {
            status: 403,
            message: String::from("Nó ReadReplica não aceita push de escrita S2."),
        }));
    }

    verify_received_federated_governance_events(&req.events)?;

    let batch = state
        .oltp
        .apply_federated_events_batch(&req.events)
        .await?;

    Ok(Json(json!({
        "node_id": state.node_id,
        "received": req.events.len(),
        "applied_count": batch.applied_count,
        "equivocations_detected": batch.equivocations_detected,
        "outcomes": batch.outcomes,
        "mtls_peer": peer,
    })))
}

#[derive(Deserialize)]
pub struct ReopenLogApiReq {
    pub action: Option<String>,
    pub valid_ts: Option<u64>,
    pub tx_ts: Option<u64>,
    pub escrow_deposit: Option<u64>,
    pub prior_control_seq: Option<u64>,
    pub rationale: Option<String>,
}

/// `POST /api/federation/reopen-log` (protegida por mTLS P3):
/// registra ou lista entradas imutáveis e assinadas (HMAC-SHA256 + escrow) de `REOPEN_LOG`.
pub async fn reopen_log_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ReopenLogApiReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let peer = require_mtls_for_p3(&state, &headers)?;
    let federation = Arc::clone(&state.federation);

    let (status, out) = tokio::task::spawn_blocking(move || -> Result<(StatusCode, Value), ApiError> {
        let rt = federation
            .lock()
            .map_err(|_| ApiError(StoreError::Crypto(String::from("Mutex da federação corrompido."))))?;
        let map_reopen_custody_err = |e: capiba_federation::CustodyError| -> ApiError {
            use capiba_federation::CustodyError;
            match e {
                CustodyError::ZeroEscrow
                | CustodyError::EmptyRationale
                | CustodyError::ReopenPrecedesPriorSeal { .. }
                | CustodyError::InsufficientReopenEscrow { .. }
                | CustodyError::InvalidBitemporalOrder { .. }
                | CustodyError::MissingRecord(_) => ApiError(StoreError::BadRequest(e.to_string())),
                other => ApiError::from(FederationError::Custody(other)),
            }
        };
        let action = req.action.as_deref().unwrap_or("list");
        match action {
            "list" => {
                let heads = rt.custody_ledger.heads().map_err(map_reopen_custody_err)?;
                let mut entries = Vec::with_capacity(heads.reopen_total as usize);
                for seq in 1..=heads.reopen_total {
                    let rec = rt
                        .custody_ledger
                        .read_reopen(seq)
                        .map_err(map_reopen_custody_err)?;
                    entries.push(json!({
                        "seq": rec.seq,
                        "valid_ts": rec.valid_ts,
                        "tx_ts": rec.tx_ts,
                        "escrow_deposit": rec.escrow_deposit,
                        "prior_control_seq": rec.prior_control_seq,
                        "prior_control_hash": hex::encode(rec.prior_control_hash),
                        "prev_seq": rec.prev_seq,
                        "prev_hash": hex::encode(rec.prev_hash),
                        "rationale": String::from_utf8_lossy(&rec.rationale),
                        "seal_hash": hex::encode(rec.seal_hash),
                    }));
                }
                let next_min_escrow = match req.prior_control_seq {
                    Some(seq) if seq >= 1 => Some(
                        rt.custody_ledger
                            .next_min_escrow_for_control_seq(seq)
                            .map_err(map_reopen_custody_err)?,
                    ),
                    _ => None,
                };
                Ok((
                    StatusCode::OK,
                    json!({
                        "entries": entries,
                        "reopen_total": heads.reopen_total,
                        "next_min_escrow": next_min_escrow,
                        "mtls_peer": peer,
                    }),
                ))
            }
            "append" => {
                if rt.metrics.local_halt_active.load(Ordering::Acquire)
                    || rt.solar_watchdog.state() == SolarState::PreLvdShutdown
                {
                    return Err(ApiError(StoreError::Conflict(String::from(
                        "Registro em REOPEN_LOG bloqueado durante local_halt_active ou PreLvdShutdown.",
                    ))));
                }
                let now_ts = unix_now_secs();
                let valid_ts = req.valid_ts.unwrap_or(now_ts);
                let tx_ts = req.tx_ts.unwrap_or(now_ts);
                let escrow_deposit = req.escrow_deposit.unwrap_or(0);
                let prior_control_seq = req.prior_control_seq.unwrap_or(0);
                let rationale = req.rationale.as_deref().unwrap_or("").trim();
                let rec = rt
                    .custody_ledger
                    .append_counter_inductive_reopen(
                        valid_ts,
                        tx_ts,
                        escrow_deposit,
                        prior_control_seq,
                        rationale.as_bytes(),
                    )
                    .map_err(map_reopen_custody_err)?;
                let heads = rt.custody_ledger.heads().map_err(map_reopen_custody_err)?;
                let next_min_escrow = rt
                    .custody_ledger
                    .next_min_escrow_for_control_seq(prior_control_seq)
                    .map_err(map_reopen_custody_err)?;
                Ok((
                    StatusCode::CREATED,
                    json!({
                        "appended": true,
                        "reopen_total": heads.reopen_total,
                        "next_min_escrow": next_min_escrow,
                        "entry": {
                            "seq": rec.seq,
                            "valid_ts": rec.valid_ts,
                            "tx_ts": rec.tx_ts,
                            "escrow_deposit": rec.escrow_deposit,
                            "prior_control_seq": rec.prior_control_seq,
                            "prior_control_hash": hex::encode(rec.prior_control_hash),
                            "prev_seq": rec.prev_seq,
                            "prev_hash": hex::encode(rec.prev_hash),
                            "rationale": String::from_utf8_lossy(&rec.rationale),
                            "seal_hash": hex::encode(rec.seal_hash),
                        },
                        "mtls_peer": peer,
                    }),
                ))
            }
            other => Err(ApiError(StoreError::BadRequest(format!(
                "Ação reopen-log inválida '{other}'; esperado: append | list."
            )))),
        }
    })
    .await
    .map_err(|e| ApiError(StoreError::BadRequest(format!("Erro interno de tarefa: {e}"))))??;

    Ok((status, Json(out)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use std::path::PathBuf;

    fn make_test_state(tag: &str) -> (AppState, PathBuf) {
        let tmp = std::env::temp_dir().join(format!(
            "capiba_fed_route_test_{tag}_{}",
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
            "test-seed-for-federation-unit",
        )
        .expect("AppState");
        (state, tmp)
    }

    #[tokio::test]
    async fn federation_cue_uses_core_step_and_quarantines_unconfigured_anchors() {
        let (state, tmp) = make_test_state("cue");

        // Sem âncoras configuradas -> ApplicableUnknown -> Quarantine (não BufferedAction)
        let Json(cue_unconf) = federation_cue_handler(State(state.clone())).await;
        assert_eq!(cue_unconf["cue"]["codd_status"], "ApplicableUnknown");
        assert_eq!(cue_unconf["cue"]["regime"], "Quarantine");

        // Com âncoras configuradas e métricas nominais -> BufferedAction via core::step()
        state.metrics.anchors_configured.store(5, Ordering::Relaxed);
        state.metrics.anchors_active.store(5, Ordering::Relaxed);
        let Json(cue_nom) = federation_cue_handler(State(state.clone())).await;
        assert_eq!(cue_nom["cue"]["codd_status"], "Known");
        assert_eq!(cue_nom["cue"]["regime"], "BufferedAction");

        // Com 2/5 âncoras (400_000 < 500_000) -> ReversibleFractionalProbe
        state.metrics.anchors_active.store(2, Ordering::Relaxed);
        let Json(cue_probe) = federation_cue_handler(State(state.clone())).await;
        assert_eq!(cue_probe["cue"]["regime"], "ReversibleFractionalProbe");
        assert_eq!(cue_probe["cue"]["binding_axis"], "Epistemic");

        // Com parada local ativa -> AlgedonicHalt
        state.metrics.local_halt_active.store(true, Ordering::Relaxed);
        state.metrics.local_halt_triggers_total.store(1, Ordering::Relaxed);
        let Json(cue_halt) = federation_cue_handler(State(state.clone())).await;
        assert_eq!(cue_halt["cue"]["regime"], "AlgedonicHalt");
        assert_eq!(cue_halt["cue"]["algedonic"], true);

        // Após recuperação homeostática (active = false, âncoras 5/5), contador monotônico > 0 NÃO trava em Halt!
        state.metrics.local_halt_active.store(false, Ordering::Relaxed);
        state.metrics.anchors_active.store(5, Ordering::Relaxed);
        let Json(cue_recovered) = federation_cue_handler(State(state.clone())).await;
        assert_eq!(cue_recovered["cue"]["regime"], "BufferedAction");
        assert_eq!(cue_recovered["cue"]["algedonic"], false);
        assert_eq!(cue_recovered["metrics"]["local_halt_triggers_total"], 1);
        assert_eq!(cue_recovered["metrics"]["local_halt_active"], false);

        // Segundo disparo reativa Halt normalmente
        state.metrics.local_halt_active.store(true, Ordering::Relaxed);
        state.metrics.local_halt_triggers_total.store(2, Ordering::Relaxed);
        let Json(cue_second_halt) = federation_cue_handler(State(state)).await;
        assert_eq!(cue_second_halt["cue"]["regime"], "AlgedonicHalt");
        assert_eq!(cue_second_halt["cue"]["algedonic"], true);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn solar_reading_unlatches_cue_across_schmitt_recovery_and_retrigger() {
        let (mut state, tmp) = make_test_state("solar_unlatch");
        state.mtls.mtls_required = false;
        state.metrics.anchors_configured.store(5, Ordering::Relaxed);
        state.metrics.anchors_active.store(5, Ordering::Relaxed);

        let headers = HeaderMap::new();
        let low = SolarReadingApiReq {
            voltage_scaled: 0,
            soc_scaled: 100_000,
            bus_powered: false,
            valid_ts: None,
            tx_ts: None,
            fleet_brownout_ratio_millionths: Some(0),
            tts: None,
            ttr_eff: None,
            vital_floor_breached: Some(false),
            gov_corrupt: None,
        };
        let high = SolarReadingApiReq {
            voltage_scaled: 950_000,
            soc_scaled: 950_000,
            bus_powered: true,
            valid_ts: None,
            tx_ts: None,
            fleet_brownout_ratio_millionths: Some(0),
            tts: Some(100),
            ttr_eff: Some(10),
            vital_floor_breached: Some(false),
            gov_corrupt: None,
        };
        let mid_hold = SolarReadingApiReq {
            voltage_scaled: 180_000,
            soc_scaled: 180_000,
            bus_powered: true,
            valid_ts: None,
            tx_ts: None,
            fleet_brownout_ratio_millionths: Some(0),
            tts: None,
            ttr_eff: None,
            vital_floor_breached: Some(false),
            gov_corrupt: None,
        };

        // 1. Nominal
        let Json(c0) = federation_cue_handler(State(state.clone())).await;
        assert_eq!(c0["cue"]["regime"], "BufferedAction");

        // 2. Two low readings -> PreLvdShutdown -> Halt active (triggers = 1)
        let _ = solar_reading_handler(State(state.clone()), headers.clone(), Json(low.clone()))
            .await
            .map_err(|e| e.0)
            .expect("debounce low");
        let _ = solar_reading_handler(State(state.clone()), headers.clone(), Json(low.clone()))
            .await
            .map_err(|e| e.0)
            .expect("enter pre_lvd_shutdown");
        let Json(c1) = federation_cue_handler(State(state.clone())).await;
        assert_eq!(c1["cue"]["regime"], "AlgedonicHalt");
        assert_eq!(c1["metrics"]["local_halt_active"], true);
        assert_eq!(c1["metrics"]["local_halt_triggers_total"], 1);

        // 3. Schmitt hysteresis hold below lvd_recover keeps PreLvdShutdown -> Halt stays active
        let _ = solar_reading_handler(State(state.clone()), headers.clone(), Json(mid_hold))
            .await
            .map_err(|e| e.0)
            .expect("schmitt hold");
        let Json(c2) = federation_cue_handler(State(state.clone())).await;
        assert_eq!(c2["cue"]["regime"], "AlgedonicHalt");

        // 4. Recovery readings above lvd_recover -> exits PreLvdShutdown -> cue unlatches (triggers STILL >= 1)
        for _ in 0..8 {
            let _ = solar_reading_handler(State(state.clone()), headers.clone(), Json(high.clone()))
                .await
                .map_err(|e| e.0)
                .expect("recover solar");
        }
        let Json(c3) = federation_cue_handler(State(state.clone())).await;
        assert_ne!(
            c3["cue"]["regime"], "AlgedonicHalt",
            "cue must unlatch after solar watchdog recovery: {c3}"
        );
        assert_eq!(c3["metrics"]["local_halt_active"], false);
        assert!(c3["metrics"]["local_halt_triggers_total"].as_u64().unwrap() >= 1);

        // 5. Second brownout triggers Halt again
        let _ = solar_reading_handler(State(state.clone()), headers.clone(), Json(low.clone()))
            .await
            .map_err(|e| e.0)
            .expect("second debounce low");
        let _ = solar_reading_handler(State(state.clone()), headers, Json(low))
            .await
            .map_err(|e| e.0)
            .expect("re-enter pre_lvd_shutdown");
        let Json(c4) = federation_cue_handler(State(state)).await;
        assert_eq!(c4["cue"]["regime"], "AlgedonicHalt");
        assert_eq!(c4["metrics"]["local_halt_active"], true);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn solar_reading_reports_partial_regime_without_fabricating_six_sites() {
        let (mut state, tmp) = make_test_state("solar");
        state.mtls.mtls_required = false;

        let headers = HeaderMap::new();
        let req_nominal = SolarReadingApiReq {
            voltage_scaled: 950_000,
            soc_scaled: 950_000,
            bus_powered: true,
            valid_ts: None,
            tx_ts: None,
            fleet_brownout_ratio_millionths: Some(0),
            tts: Some(100),
            ttr_eff: Some(10),
            vital_floor_breached: Some(false),
            gov_corrupt: None,
        };
        let Json(nom_res) =
            solar_reading_handler(State(state.clone()), headers.clone(), Json(req_nominal))
                .await
                .map_err(|e| e.0)
                .expect("nominal solar reading");
        assert_eq!(nom_res["local_emergency"]["partial_instrument"], true);
        assert_eq!(nom_res["local_emergency"]["algedonic_halt"], false);
        assert!(
            nom_res["local_emergency"]["regime"]
                .as_str()
                .unwrap_or("")
                .starts_with("Quarantine"),
            "partial solar-only instrument must quarantine instead of fabricating 6 sites: {nom_res}"
        );

        let _ = std::fs::remove_dir_all(&tmp);

        let (mut lvd_state, lvd_tmp) = make_test_state("solar_lvd");
        lvd_state.mtls.mtls_required = false;
        let req_lvd = SolarReadingApiReq {
            voltage_scaled: 0,
            soc_scaled: 100_000,
            bus_powered: false,
            valid_ts: None,
            tx_ts: None,
            fleet_brownout_ratio_millionths: Some(750_000),
            tts: None,
            ttr_eff: None,
            vital_floor_breached: None,
            gov_corrupt: None,
        };
        let mut h2 = HeaderMap::new();
        h2.insert("x-test", HeaderValue::from_static("1"));
        let Json(lvd_res_1) = solar_reading_handler(State(lvd_state.clone()), h2.clone(), Json(req_lvd.clone()))
            .await
            .map_err(|e| e.0)
            .expect("first low solar reading debounces to conserve");
        assert_eq!(lvd_res_1["watchdog"]["state"], "conserve");

        let Json(lvd_res) = solar_reading_handler(
            State(lvd_state.clone()),
            h2.clone(),
            Json(req_lvd.clone()),
        )
        .await
            .map_err(|e| e.0)
            .expect("second consecutive low solar reading enters pre-lvd shutdown");
        assert_eq!(lvd_res["watchdog"]["state"], "pre_lvd_shutdown");
        assert_eq!(lvd_res["local_emergency"]["algedonic_halt"], true);
        assert_eq!(
            lvd_res["local_emergency"]["care_vital_floor_breached"],
            false
        );

        // DEC-144: Caller trying to suppress PreLvdShutdown via large req.tts must still halt
        let mut req_suppress = req_lvd.clone();
        req_suppress.tts = Some(999_999);
        req_suppress.ttr_eff = Some(10);
        let Json(sup_res) =
            solar_reading_handler(State(lvd_state.clone()), h2.clone(), Json(req_suppress))
                .await
                .map_err(|e| e.0)
                .expect("suppress attempt in pre-lvd");
        assert_eq!(sup_res["watchdog"]["state"], "pre_lvd_shutdown");
        assert_eq!(sup_res["local_emergency"]["algedonic_halt"], true);

        // DEC-131 & DEC-147: EmergencyLease refused during PreLvdShutdown/halt, span > 30d rejected, reopen-log works
        use ed25519_dalek::SigningKey;
        let now_ep = unix_now_secs();
        let cust_sk = SigningKey::from_bytes(&[71_u8; 32]);
        let forum_sk = SigningKey::from_bytes(&[72_u8; 32]);
        let lease_ok = EmergencyLease::new(
            [0x11_u8; 32],
            now_ep,
            now_ep + 300,
            1,
            cust_sk.verifying_key().to_bytes(),
            forum_sk.verifying_key().to_bytes(),
        )
        .expect("lease");
        let signed_ok = SignedEmergencyLease::sign(lease_ok, &cust_sk, &forum_sk).expect("sig");
        let err_halt = emergency_lease_handler(
            State(lvd_state.clone()),
            h2.clone(),
            Json(EmergencyLeaseApiReq {
                action: Some(String::from("issue")),
                signed_lease: Some(signed_ok),
                now_epoch: Some(now_ep),
                lease_id_hex: None,
                new_sunset_epoch: None,
                external_counter_sig_hex: None,
            }),
        )
        .await
        .expect_err("lease during PreLvdShutdown/halt must fail");
        assert!(matches!(err_halt.0, StoreError::Conflict(_)));

        let (reopen_state, reopen_tmp) = make_test_state("reopen_dec131");
        let rh = HeaderMap::new();
        let _ = reopen_state
            .federation
            .lock()
            .expect("lock")
            .custody_ledger
            .append_control(10, 10, b"ctrl-1")
            .expect("append control");
        let (st_app, Json(res_app)) = reopen_log_handler(
            State(reopen_state.clone()),
            rh.clone(),
            Json(ReopenLogApiReq {
                action: Some(String::from("append")),
                valid_ts: Some(100),
                tx_ts: Some(100),
                escrow_deposit: Some(500),
                prior_control_seq: Some(1),
                rationale: Some(String::from("DEC-131 audit test")),
            }),
        )
        .await
        .map_err(|e| e.0)
        .expect("reopen append");
        assert_eq!(st_app, StatusCode::CREATED);
        assert_eq!(res_app["reopen_total"], 1);
        let (st_lst, Json(res_lst)) = reopen_log_handler(
            State(reopen_state.clone()),
            rh,
            Json(ReopenLogApiReq {
                action: Some(String::from("list")),
                valid_ts: None,
                tx_ts: None,
                escrow_deposit: None,
                prior_control_seq: None,
                rationale: None,
            }),
        )
        .await
        .map_err(|e| e.0)
        .expect("reopen list");
        assert_eq!(st_lst, StatusCode::OK);
        assert_eq!(res_lst["reopen_total"], 1);
        assert_eq!(res_lst["entries"].as_array().unwrap().len(), 1);

        // DEC-147: > 30d lease span rejected; cooldown violation rejected on second lease
        let mut non_halt_state = reopen_state;
        non_halt_state.mtls.mtls_required = false;
        let lease_31d = EmergencyLease::new(
            [0x22_u8; 32],
            now_ep,
            now_ep + 31 * 86_400,
            1,
            cust_sk.verifying_key().to_bytes(),
            forum_sk.verifying_key().to_bytes(),
        )
        .expect("31d lease");
        let signed_31d = SignedEmergencyLease::sign(lease_31d, &cust_sk, &forum_sk).expect("sig");
        let err_span = emergency_lease_handler(
            State(non_halt_state.clone()),
            HeaderMap::new(),
            Json(EmergencyLeaseApiReq {
                action: Some(String::from("issue")),
                signed_lease: Some(signed_31d),
                now_epoch: Some(now_ep),
                lease_id_hex: None,
                new_sunset_epoch: None,
                external_counter_sig_hex: None,
            }),
        )
        .await
        .expect_err("31d span must fail");
        assert!(matches!(err_span.0, StoreError::BadRequest(_)));

        let lease_1 = EmergencyLease::new(
            [0x23_u8; 32],
            now_ep,
            now_ep + 600,
            1,
            cust_sk.verifying_key().to_bytes(),
            forum_sk.verifying_key().to_bytes(),
        )
        .expect("l1");
        let signed_1 = SignedEmergencyLease::sign(lease_1, &cust_sk, &forum_sk).expect("s1");
        let (st1, _) = emergency_lease_handler(
            State(non_halt_state.clone()),
            HeaderMap::new(),
            Json(EmergencyLeaseApiReq {
                action: Some(String::from("issue")),
                signed_lease: Some(signed_1),
                now_epoch: Some(now_ep),
                lease_id_hex: None,
                new_sunset_epoch: None,
                external_counter_sig_hex: None,
            }),
        )
        .await
        .map_err(|e| e.0)
        .expect("l1 ok");
        assert_eq!(st1, StatusCode::CREATED);

        let lease_2 = EmergencyLease::new(
            [0x24_u8; 32],
            now_ep + 700,
            now_ep + 1_200,
            1,
            cust_sk.verifying_key().to_bytes(),
            forum_sk.verifying_key().to_bytes(),
        )
        .expect("l2");
        let signed_2 = SignedEmergencyLease::sign(lease_2, &cust_sk, &forum_sk).expect("s2");
        let err_cd = emergency_lease_handler(
            State(non_halt_state),
            HeaderMap::new(),
            Json(EmergencyLeaseApiReq {
                action: Some(String::from("issue")),
                signed_lease: Some(signed_2),
                now_epoch: Some(now_ep + 750),
                lease_id_hex: None,
                new_sunset_epoch: None,
                external_counter_sig_hex: None,
            }),
        )
        .await
        .expect_err("cooldown breach must fail");
        assert!(matches!(err_cd.0, StoreError::Conflict(_)));

        let _ = std::fs::remove_dir_all(&reopen_tmp);
        let _ = std::fs::remove_dir_all(&lvd_tmp);
    }

    #[tokio::test]
    async fn wave7b_multikey_care_monotonic_or_halt_docket_future_lease_and_reopen_locks() {
        use ed25519_dalek::SigningKey;
        let (mut state, tmp) = make_test_state("wave7b_routes");
        state.mtls.mtls_required = false;
        let h = HeaderMap::new();

        // 1. Multi-key AllostaticCareLedger + Monotonic OR in solar_reading_handler + 409 lock on EmergencyLease + 3-phase recovery
        let Json(wear_res) = care_ledger_handler(
            State(state.clone()),
            h.clone(),
            Json(CareLedgerApiReq {
                ledger_key: Some(String::from("team-ops")),
                r0_care: Some(1_000_000),
                psi_t: 850_000,
                recovery_units: None,
                floor_threshold: Some(200_000),
                wake_threshold: None,
            }),
        )
        .await
        .map_err(|e| e.0)
        .expect("wear team-ops");
        assert_eq!(wear_res["ledger_key"], "team-ops");
        assert_eq!(wear_res["evaluation"]["vital_floor_breached"], true);

        let Json(drill) = federation_audit_drilldown_handler(State(state.clone()))
            .await
            .map_err(|e| e.0)
            .expect("drilldown");
        assert_eq!(drill["allostatic_care_ledger"]["vital_floor_breached"], true);
        assert!(drill["allostatic_care_ledger"]["active_ledger_keys"].as_u64().unwrap() >= 2);
        assert_eq!(drill["allostatic_care_ledger"]["breached_ledger_keys_count"], 1);

        let masked_solar = SolarReadingApiReq {
            voltage_scaled: 950_000,
            soc_scaled: 950_000,
            bus_powered: true,
            valid_ts: None,
            tx_ts: None,
            fleet_brownout_ratio_millionths: Some(0),
            tts: Some(100),
            ttr_eff: Some(10),
            vital_floor_breached: Some(false),
            gov_corrupt: None,
        };
        let Json(s_masked) = solar_reading_handler(State(state.clone()), h.clone(), Json(masked_solar.clone()))
            .await
            .map_err(|e| e.0)
            .expect("solar with Some(false) override attempt");
        assert_eq!(
            s_masked["local_emergency"]["care_vital_floor_breached"], true,
            "monotonic OR must keep breached floor across non-default key"
        );

        let now_ep = unix_now_secs();
        let cust_sk = SigningKey::from_bytes(&[81_u8; 32]);
        let forum_sk = SigningKey::from_bytes(&[82_u8; 32]);
        let blocked_lease = EmergencyLease::new(
            [0x31_u8; 32],
            now_ep,
            now_ep + 300,
            1,
            cust_sk.verifying_key().to_bytes(),
            forum_sk.verifying_key().to_bytes(),
        )
        .expect("lease");
        let signed_blocked = SignedEmergencyLease::sign(blocked_lease, &cust_sk, &forum_sk).expect("sig");
        let err_care_lease = emergency_lease_handler(
            State(state.clone()),
            h.clone(),
            Json(EmergencyLeaseApiReq {
                action: Some(String::from("issue")),
                signed_lease: Some(signed_blocked),
                now_epoch: Some(now_ep),
                lease_id_hex: None,
                new_sunset_epoch: None,
                external_counter_sig_hex: None,
            }),
        )
        .await
        .expect_err("lease blocked while care breached");
        assert!(matches!(err_care_lease.0, StoreError::Conflict(_)));

        // Recovery past wake_threshold (300_000) disarms breach for Phase 3
        let Json(rec_res) = care_ledger_handler(
            State(state.clone()),
            h.clone(),
            Json(CareLedgerApiReq {
                ledger_key: Some(String::from("team-ops")),
                r0_care: None,
                psi_t: 0,
                recovery_units: Some(300_000),
                floor_threshold: Some(200_000),
                wake_threshold: Some(300_000),
            }),
        )
        .await
        .map_err(|e| e.0)
        .expect("recover team-ops");
        assert_eq!(rec_res["evaluation"]["vital_floor_breached"], false);

        let Json(s_cleared) = solar_reading_handler(State(state.clone()), h.clone(), Json(masked_solar))
            .await
            .map_err(|e| e.0)
            .expect("solar after recovery");
        assert_eq!(s_cleared["local_emergency"]["care_vital_floor_breached"], false);

        // 2. Pure runtime future pre-issuance rejected with BadRequest
        let future_lease = EmergencyLease::new(
            [0x32_u8; 32],
            now_ep + 600,
            now_ep + 900,
            1,
            cust_sk.verifying_key().to_bytes(),
            forum_sk.verifying_key().to_bytes(),
        )
        .expect("future lease");
        let signed_future = SignedEmergencyLease::sign(future_lease, &cust_sk, &forum_sk).expect("sig");
        let err_future = emergency_lease_handler(
            State(state.clone()),
            h.clone(),
            Json(EmergencyLeaseApiReq {
                action: Some(String::from("issue")),
                signed_lease: Some(signed_future),
                now_epoch: Some(now_ep + 650),
                lease_id_hex: None,
                new_sunset_epoch: None,
                external_counter_sig_hex: None,
            }),
        )
        .await
        .expect_err("future issued_epoch rejected");
        assert!(matches!(err_future.0, StoreError::BadRequest(_)));

        // 3. Reopen log guards: empty rationale, escalating escrow, Conflict during local_halt_active (list still OK)
        {
            let rt = state.federation.lock().expect("lock");
            rt.custody_ledger
                .append_control(now_ep, now_ep, b"seal-before-reopen")
                .expect("append control");
        }
        let err_empty = reopen_log_handler(
            State(state.clone()),
            h.clone(),
            Json(ReopenLogApiReq {
                action: Some(String::from("append")),
                valid_ts: Some(now_ep + 10),
                tx_ts: Some(now_ep + 10),
                escrow_deposit: Some(1),
                prior_control_seq: Some(1),
                rationale: Some(String::from("   ")),
            }),
        )
        .await
        .expect_err("empty rationale rejected");
        assert!(matches!(err_empty.0, StoreError::BadRequest(_)));

        let (st_r1, Json(r1)) = reopen_log_handler(
            State(state.clone()),
            h.clone(),
            Json(ReopenLogApiReq {
                action: Some(String::from("append")),
                valid_ts: Some(now_ep + 10),
                tx_ts: Some(now_ep + 10),
                escrow_deposit: Some(1),
                prior_control_seq: Some(1),
                rationale: Some(String::from("First legitimate reopen")),
            }),
        )
        .await
        .map_err(|e| e.0)
        .expect("r1");
        assert_eq!(st_r1, StatusCode::CREATED);
        assert_eq!(r1["next_min_escrow"], 2);

        let err_under = reopen_log_handler(
            State(state.clone()),
            h.clone(),
            Json(ReopenLogApiReq {
                action: Some(String::from("append")),
                valid_ts: Some(now_ep + 20),
                tx_ts: Some(now_ep + 20),
                escrow_deposit: Some(1),
                prior_control_seq: Some(1),
                rationale: Some(String::from("Underpaid 2nd reopen")),
            }),
        )
        .await
        .expect_err("underpaid 2nd reopen rejected");
        assert!(matches!(err_under.0, StoreError::BadRequest(_)));

        // 4. Rising-edge T7 halt docket writes once to CONTROL_TAPE without corrupting CONTINGENCY_TAPE
        let heads_before = state.federation.lock().expect("lock").custody_ledger.heads().expect("heads");
        let halt_req = SolarReadingApiReq {
            voltage_scaled: 950_000,
            soc_scaled: 950_000,
            bus_powered: true,
            valid_ts: Some(now_ep + 30),
            tx_ts: Some(now_ep + 30),
            fleet_brownout_ratio_millionths: Some(0),
            tts: Some(5),
            ttr_eff: Some(20),
            vital_floor_breached: Some(false),
            gov_corrupt: Some(true),
        };
        let Json(halt_1) = solar_reading_handler(State(state.clone()), h.clone(), Json(halt_req.clone()))
            .await
            .map_err(|e| e.0)
            .expect("first halt docket");
        assert_eq!(halt_1["local_emergency"]["algedonic_halt"], true);
        assert_eq!(halt_1["local_emergency"]["halt_cause"], "survival_and_governance");
        assert_eq!(halt_1["local_emergency"]["gov_corrupt"], true);
        let docket_seq = halt_1["local_emergency"]["halt_docket_control_seq"].as_u64().expect("seq");

        let Json(halt_2) = solar_reading_handler(State(state.clone()), h.clone(), Json(halt_req))
            .await
            .map_err(|e| e.0)
            .expect("second identical halt");
        assert!(halt_2["local_emergency"]["halt_docket_control_seq"].is_null(), "steady state must not spam dockets");

        {
            let rt = state.federation.lock().expect("lock");
            let heads_after = rt.custody_ledger.heads().expect("heads after");
            assert_eq!(heads_after.control_active_seq, heads_before.control_active_seq + 1);
            assert_eq!(heads_after.contingency_active_seq, heads_before.contingency_active_seq);
            let ctrl = rt.custody_ledger.read_control(docket_seq).expect("read docket");
            assert!(String::from_utf8_lossy(&ctrl.payload).starts_with("capiba:halt-docket:v1|cause=survival_and_governance|"));
        }

        // During halt, reopen-log append returns 409 Conflict while list remains 200 OK
        let err_reopen_halt = reopen_log_handler(
            State(state.clone()),
            h.clone(),
            Json(ReopenLogApiReq {
                action: Some(String::from("append")),
                valid_ts: Some(now_ep + 40),
                tx_ts: Some(now_ep + 40),
                escrow_deposit: Some(4),
                prior_control_seq: Some(1),
                rationale: Some(String::from("Blocked during halt")),
            }),
        )
        .await
        .expect_err("reopen append blocked during halt");
        assert!(matches!(err_reopen_halt.0, StoreError::Conflict(_)));

        let (st_list_halt, _) = reopen_log_handler(
            State(state),
            h,
            Json(ReopenLogApiReq {
                action: Some(String::from("list")),
                valid_ts: None,
                tx_ts: None,
                escrow_deposit: None,
                prior_control_seq: Some(1),
                rationale: None,
            }),
        )
        .await
        .map_err(|e| e.0)
        .expect("list stays available during halt");
        assert_eq!(st_list_halt, StatusCode::OK);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn federation_push_verifies_fork_manifest_and_contestation_record_signatures() {
        use capiba_store::federation_sync_repo::{
            FederationPeerRow, NewOutboxEvent, enqueue_outbox_event, upsert_federation_peer,
        };
        use ed25519_dalek::Signer;

        let (mut state, tmp) = make_test_state("push_fork_contestation");
        state.mtls.mtls_required = false;

        let peer_sk = SigningKey::from_bytes(&[61u8; 32]);
        let peer_pk_hex = hex::encode(peer_sk.verifying_key().to_bytes());
        let conn = capiba_store::db::open_connection(&state.db_path).expect("open db");
        upsert_federation_peer(
            &conn,
            &FederationPeerRow {
                node_id: String::from("peer-a"),
                base_url: String::from("https://peer-a.example"),
                role: String::from("witness"),
                ed25519_pubkey_hex: peer_pk_hex,
                mtls_fingerprint: None,
                status: String::from("active"),
                last_seen_at: utc_now_iso(),
            },
        )
        .expect("register peer");

        let fork_sk = SigningKey::from_bytes(&[62u8; 32]);
        let target_id = sha256(b"fork-receiver-test");
        let mut manifest = ForkManifest::sign(
            "fork-rx-1",
            target_id,
            hex::encode([0x22u8; 32]),
            1,
            [0x33u8; 32],
            50,
            "Divergência verificável",
            &fork_sk,
            Some(&[63u8; 32]),
        )
        .expect("sign manifest");

        let valid_fork_ev = enqueue_outbox_event(
            &conn,
            &NewOutboxEvent {
                origin_node_id: String::from("peer-a"),
                event_id: Some(String::from("rx-fork-1")),
                event_type: String::from("fork_manifest"),
                entity_id: String::from("fork-rx-1"),
                natural_key: String::from("fork-rx-1"),
                payload_json: manifest.to_json().expect("json"),
                actor_proof_json: None,
                urgent: false,
                created_at: None,
            },
            Some(&peer_sk),
        )
        .expect("enq valid fork");

        let Json(push_ok) = federation_events_push_handler(
            State(state.clone()),
            HeaderMap::new(),
            Json(FederationEventsPushReq {
                events: vec![valid_fork_ev],
            }),
        )
        .await
        .map_err(|e| e.0)
        .expect("valid fork push succeeds");
        assert_eq!(push_ok["applied_count"], 1);

        // Tamper ML-DSA-65 field -> receiver MUST reject before applying
        manifest.ml_dsa_65_signature_hex = None;
        let bad_fork_ev = enqueue_outbox_event(
            &conn,
            &NewOutboxEvent {
                origin_node_id: String::from("peer-a"),
                event_id: Some(String::from("rx-fork-bad")),
                event_type: String::from("fork_manifest"),
                entity_id: String::from("fork-rx-bad"),
                natural_key: String::from("fork-rx-bad"),
                payload_json: serde_json::to_string(&manifest).expect("json"),
                actor_proof_json: None,
                urgent: false,
                created_at: None,
            },
            Some(&peer_sk),
        )
        .expect("enq bad fork");
        let err_bad_fork = federation_events_push_handler(
            State(state.clone()),
            HeaderMap::new(),
            Json(FederationEventsPushReq {
                events: vec![bad_fork_ev],
            }),
        )
        .await
        .map_err(|e| e.0)
        .expect_err("partial ML-DSA-65 ForkManifest must be rejected");
        assert!(!err_bad_fork.to_string().is_empty());

        // ContestationRecord receiver verification
        let cont_sk = SigningKey::from_bytes(&[64u8; 32]);
        let target_seal = [0x88u8; 32];
        let stmt = "Omissão material no fechamento de campo";
        let payload = ContestationRecord::signing_payload(77, &target_seal, stmt.as_bytes());
        let sig = cont_sk.sign(&payload).to_bytes();
        let valid_cont_ev = enqueue_outbox_event(
            &conn,
            &NewOutboxEvent {
                origin_node_id: String::from("peer-a"),
                event_id: Some(String::from("rx-cont-1")),
                event_type: String::from("contestation_record"),
                entity_id: String::from("cont-rx-1"),
                natural_key: String::from("cont-rx-1"),
                payload_json: json!({
                    "issuer_pk_hex": hex::encode(cont_sk.verifying_key().to_bytes()),
                    "epoch": 77,
                    "target_seal_hash_hex": hex::encode(target_seal),
                    "delta_status_zero": true,
                    "statement": stmt,
                    "signature_hex": hex::encode(sig),
                })
                .to_string(),
                actor_proof_json: None,
                urgent: false,
                created_at: None,
            },
            Some(&peer_sk),
        )
        .expect("enq cont");
        let Json(cont_ok) = federation_events_push_handler(
            State(state.clone()),
            HeaderMap::new(),
            Json(FederationEventsPushReq {
                events: vec![valid_cont_ev],
            }),
        )
        .await
        .map_err(|e| e.0)
        .expect("valid contestation push succeeds");
        assert_eq!(cont_ok["applied_count"], 1);

        drop(conn);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
