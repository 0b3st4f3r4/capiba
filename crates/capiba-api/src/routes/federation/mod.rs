#![forbid(unsafe_code)]

//! Capiba Federation routes: `HyParView` 2PC, bitemporal `redb` custody,
//! `FROST t-of-n` + `ML-DSA-65` threshold ceremonies, solar watchdog, and peaceful `ForkManifest`.

mod custody;
mod emergency;
mod frost;

#[cfg(all(test, feature = "sqlite"))]
mod tests;

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use capiba_core::ledger::GENESIS_HASH;
use capiba_core::sha256::sha256;
use capiba_federation::{
    BindingAxisTag, CoddStatusTag, EmergencyLease, Level1Cue, PeerAnnouncement, RegimeTag,
    SolarState,
};
use capiba_stoch::crdt::LeontiefEpochState;
use capiba_store::error::StoreError;
use capiba_store::federation_sync_repo::FederationPeerRow;
use capiba_store::ledger_repo::utc_now_iso;
use serde_json::{Value, json};

use crate::error::{ApiError, ApiResult, federation_err_to_store};
use crate::mtls::{MtlsPeerIdentity, verify_inbound_mtls};
use crate::security::{
    authorize_operator_or_citizen_async, has_operator_headers, header_str,
    verify_operator_headers_async,
};
use crate::state::{AppState, FederationPeerRecord};

pub use custody::{
    FederationEventsPushReq, FederationEventsQuery, LeontiefSnapshotInput, RehabSnapshotInput,
    RehabVoteInput, ReopenLogApiReq, S3StarReconcileApiReq, federation_events_get_handler,
    federation_events_push_handler, fork_manifest_handler, reopen_log_handler,
    s3star_reconcile_handler,
};
pub use emergency::{
    CareLedgerApiReq, EmergencyLeaseApiReq, SolarReadingApiReq, care_ledger_handler,
    emergency_lease_handler, solar_reading_handler,
};
pub use frost::{
    FrostDkgInitApiReq, SuperCheckpointApiReq, frost_ceremony_handler, frost_dkg_init_handler,
    frost_round1_handler, frost_round2_handler, frost_super_checkpoint_handler,
};

pub(super) fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(super) fn solar_mode_str(state: SolarState) -> &'static str {
    match state {
        SolarState::Nominal => "nominal",
        SolarState::Caution => "caution",
        SolarState::Conserve => "conserve",
        SolarState::PreLvdShutdown => "pre_lvd_shutdown",
    }
}

pub(super) fn decode_hex_32_store(raw: &str, field: &str) -> Result<[u8; 32], StoreError> {
    let bytes = hex::decode(raw.trim())
        .map_err(|e| StoreError::BadRequest(format!("{field} hexadecimal inválido: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| StoreError::BadRequest(format!("{field} deve ter exatamente 32 bytes (64 hex).")))
}

pub(super) fn require_mtls_for_p3(
    state: &AppState,
    peer_ip: Option<IpAddr>,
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
    verify_inbound_mtls(&state.mtls, &state.security, peer_ip, headers).map_err(ApiError)
}

pub(super) fn emergency_lease_counts(
    ledger: &capiba_federation::CustodyLedger,
    now_epoch: u64,
) -> (usize, usize) {
    let Ok(leases) = EmergencyLease::list_from_custody(ledger) else {
        return (0, 0);
    };
    let active = leases.iter().filter(|l| l.is_active(now_epoch)).count();
    let expired = leases.iter().filter(|l| now_epoch >= l.sunset_epoch).count();
    (active, expired)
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

/// `GET /api/federation/status`: returns HyParView overlay state, bitemporal `redb` custody,
/// solar watchdog, FROST configuration, and `ForkLocalLineage` support.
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

/// `POST /api/federation/peers/announce`: authenticated by operator (or session in dev),
/// verifies `PeerAnnouncement::verify_strict()`, and registers the peer via 2PC in `HyParViewOverlay`.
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

/// `GET /api/federation/metrics`: strictly lock-free OpenMetrics 1.0 exposition
/// from `state.metrics` (`Arc<LockFreeMetrics>`, ZERO `Mutex` acquisition).
pub async fn federation_metrics_handler(State(state): State<AppState>) -> Response {
    let body = state.metrics.render_openmetrics();
    (
        StatusCode::OK,
        [(CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        body,
    )
        .into_response()
}

/// `GET /api/federation/cue`: synchronous `Level1Cue` summary (<= 10 bits/s) of the fleet and
/// `LeontiefEpochState` read lock-free from `state.metrics`.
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
    // Real equivalent to the former `Thresholds::new(350_000, 150_000)` (accept + band_width = 500_000).
    let interior_ppm: i64 = 500_000;

    let (regime, binding_axis, algedonic) = if snap.local_halt_active {
        (RegimeTag::AlgedonicHalt, BindingAxisTag::Vital, true)
    } else if snap.anchors_configured == 0 {
        // Check complete absence of anchors before `vital_ppm == 0` so epistemic quarantine is not masked.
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
            // P2-DOC (DEC-160): certifies synchronous packet width (8 bits <= 10 bits/s at <= 1 cue/s),
            // not global HTTP request throughput.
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

/// `GET /api/federation/audit-drilldown`: `Level2AuditDrilldown` forensic drilldown and
/// `AllostaticCareLedger` state for out-of-band auditing.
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

        // Isolated point reading without >= 2-step trajectory keeps retrospective audit as Null (`CAP-49-5`, `DEC-025`).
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
