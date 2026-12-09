//! Peaceful fork manifest, S3* CRDT reconciliation, S2 federated event pull/push, and
//! bitemporal `REOPEN_LOG` custody handlers.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use capiba_core::ledger::GENESIS_HASH;
use capiba_core::sha256::sha256;
use capiba_federation::{ContestationRecord, FederationError, ForkManifest, SolarState};
use capiba_stoch::crdt::{ExilePhase, JoinSemilattice, LeontiefEpochState, RehabLattice, RehabPolicy};
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::federation_sync_repo::FederationOutboxEvent;
use ed25519_dalek::SigningKey;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::dto::ForkManifestReq;
use crate::error::{ApiError, ApiResult, federation_err_to_store};
use crate::mtls::verify_inbound_mtls;
use crate::security::{
    OptionalPeerIp, authorize_operator_or_citizen_async, has_operator_headers, header_str,
    verify_operator_headers_async,
};
use crate::state::AppState;

use super::{decode_hex_32_store, require_mtls_for_p3, unix_now_secs};

/// `POST /api/federation/fork-manifest`: exports signed `ForkManifest` (`ForkLocalLineage`)
/// with genesis hash, `audit_ledger` head, checkpoint Merkle root, `redb` custody head,
/// and verification public keys for peaceful non-lock-in forks (Entrenched Clause IV).
///
/// Export/read (`apply_refusal == false`) stays open; persisting durable refusal
/// (`apply_refusal == true`) requires operator authentication (`require_operator = true`).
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

    let ver = state.oltp.verify_incremental_from_checkpoint().await?;
    if apply_refusal && !state.role.is_read_replica() {
        let _ = state
            .ensure_active_pqc_key_epoch(None, Some("fork_manifest_refusal"))
            .await?;
    }
    let cp = state.oltp.latest_checkpoint().await?;
    let pqc_key_epochs = state.oltp.list_pqc_key_epochs().await.unwrap_or_default();
    let checkpoint_merkle_root = cp
        .as_ref()
        .map(|c| c.merkle_root.clone())
        .unwrap_or_else(|| ver.last_entry_hash.clone());

    let federation = Arc::clone(&state.federation);
    let cm_root_for_task = checkpoint_merkle_root.clone();
    let (manifest, heads, tip_hash) = tokio::task::spawn_blocking(move || -> ApiResult<_> {
        let rt = federation
            .lock()
            .map_err(|_| ApiError(StoreError::Crypto(String::from("Mutex da federação corrompido."))))?;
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
            &cm_root_for_task,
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
        Ok((manifest, heads, tip_hash))
    })
    .await
    .map_err(|e| ApiError(StoreError::Crypto(format!("Erro interno de tarefa: {e}"))))??;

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
        "pqc_key_epochs": pqc_key_epochs,
    })))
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

/// `POST /api/federation/s3star/reconcile` (protected by mTLS):
/// deterministically and commutatively reconciles `RehabLattice::join_with_policy` and
/// `LeontiefEpochState::join` semilattices across S3*/federation nodes.
pub async fn s3star_reconcile_handler(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    Json(req): Json<S3StarReconcileApiReq>,
) -> ApiResult<Json<Value>> {
    let peer = require_mtls_for_p3(&state, peer_ip, &headers)?;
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
            let digest = match qv.fraud_digest_hex.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(h) => decode_hex_32_store(h, "fraud_digest_hex")?,
                None => {
                    return Err(ApiError(StoreError::BadRequest(String::from(
                        "fraud_digest_hex obrigatório (32 bytes hex) em cada voto de quarentena S3*.",
                    ))));
                }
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

/// `GET /api/federation/events?since_seq=<n>` (protected by mTLS):
/// exports signed events from the local outbox (`federation_outbox_events`) for S2 pull.
pub async fn federation_events_get_handler(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    Query(q): Query<FederationEventsQuery>,
) -> ApiResult<Json<Value>> {
    let _peer = verify_inbound_mtls(&state.mtls, &state.security, peer_ip, &headers)?;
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

/// `POST /api/federation/events/push` (protected by mTLS):
/// receives a batch of signed S2 events, validates signatures against `federation_peers`,
/// applies idempotent/CRDT/paraconsistent merge via `CivicOltpStore`, and advances cursors.
pub async fn federation_events_push_handler(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    Json(req): Json<FederationEventsPushReq>,
) -> ApiResult<Json<Value>> {
    let peer = verify_inbound_mtls(&state.mtls, &state.security, peer_ip, &headers)?;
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

/// `POST /api/federation/reopen-log` (protected by P3 mTLS):
/// records or lists immutable, signed (HMAC-SHA256 + escrow) `REOPEN_LOG` entries.
pub async fn reopen_log_handler(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    Json(req): Json<ReopenLogApiReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let peer = require_mtls_for_p3(&state, peer_ip, &headers)?;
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
