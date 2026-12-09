//! FROST t-of-n threshold ceremony, distributed DKG, Round-1/Round-2, and SuperCheckpoint handlers.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use capiba_core::sha256::{sha256, sha256_hex};
use capiba_federation::{
    CeremonyKey, CheckpointGovernanceKind, CustodyHeads, FROST_QUOTA_COMMITTEE_SIZE,
    FROST_QUOTA_THRESHOLD, FederatedCheckpointEnvelope, FederationError, FrostRound1Request,
    FrostRound1Response, FrostRound2Request, FrostRound2Response, GuardianEpochState,
    GuardianNodeInfo, QuotaCommitteeRoster, QuorumEvaluationSummary, SeatRole,
    SuperCheckpointEnvelope, aggregate_and_verify_super_checkpoint, build_frost_signing_package,
    ceremony_attempt_key, guardian_frost_round1, guardian_frost_round2, run_distributed_dkg_epoch,
    run_distributed_dkg_epoch_with_quotas, verify_federated_checkpoint, verify_super_checkpoint,
    verify_super_checkpoint_with_quotas,
};
use capiba_store::error::StoreError;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::dto::FrostCeremonyApiReq;
use crate::error::{ApiError, ApiResult, federation_err_to_store};
use crate::security::{OptionalPeerIp, authorize_operator_or_citizen_async, header_str};
use crate::state::{AppState, FederationRuntime};

use super::{decode_hex_32_store, require_mtls_for_p3, unix_now_secs};

struct InFlightCeremonyGuard {
    federation: Arc<std::sync::Mutex<FederationRuntime>>,
    key: ([u8; 32], [u8; 32], u64),
}

impl Drop for InFlightCeremonyGuard {
    fn drop(&mut self) {
        let mut rt = self
            .federation
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        rt.in_flight_ceremonies.remove(&self.key);
    }
}

/// `POST /api/federation/frost/ceremony`: authenticated by operator (or session in dev),
/// executes `FROST t-of-n` + `SingleUseNonceStore` + `CustodyLedger` 2PC ceremony
/// with hybrid `ML-DSA-65` signature over the current Merkle checkpoint and persists to `ledger_checkpoints`.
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
        .map(str::to_owned)
        .or_else(|| {
            state
                .ha_nonce_config
                .anchor_store_backend
                .is_persistent_db()
                .then(|| {
                    format!(
                        "{}:merkle_anchors_log",
                        state.ha_nonce_config.anchor_store_backend.as_str()
                    )
                })
        });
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

    let assembly_id = match req
        .assembly_id_hex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(h) => decode_hex_32_store(h, "assembly_id_hex")?,
        None => {
            return Err(ApiError(StoreError::BadRequest(String::from(
                "assembly_id_hex obrigatório (32 bytes hex) para isolar domínio da cerimônia FROST.",
            ))));
        }
    };
    let ucan_cid = match req.ucan_cid_hex.as_deref() {
        Some(h) => decode_hex_32_store(h, "ucan_cid_hex")?,
        None => sha256(format!("capiba:frost-ucan:v1|{scope}|{checkpoint_id}").as_bytes()),
    };
    let pair = (assembly_id, ucan_cid);
    let attempt_key = ceremony_attempt_key(&assembly_id, &ucan_cid);

    let fed_stage1 = Arc::clone(&state.federation);
    let req_threshold = req
        .threshold
        .or_else(|| req.quota_committee.as_ref().map(|c| c.threshold));
    let req_total_signers = req
        .total_signers
        .or_else(|| req.quota_committee.as_ref().map(|c| c.total_signers));
    let req_attempt = req.attempt;
    let (threshold, total, attempt) =
        tokio::task::spawn_blocking(move || -> ApiResult<(u16, u16, u64)> {
            let mut rt = fed_stage1
                .lock()
                .map_err(|_| ApiError(StoreError::Crypto(String::from("Mutex da federação corrompido."))))?;
            let threshold = req_threshold.unwrap_or(rt.frost_threshold);
            let total = req_total_signers.unwrap_or(rt.frost_total_signers);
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
            let in_flight_prev = rt
                .in_flight_ceremonies
                .iter()
                .filter(|(a, u, _)| *a == assembly_id && *u == ucan_cid)
                .map(|(_, _, att)| *att)
                .max()
                .unwrap_or(0);
            let prev_attempt = durable_prev.max(mem_prev).max(in_flight_prev);
            let attempt = match req_attempt {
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
            if !rt
                .in_flight_ceremonies
                .insert((assembly_id, ucan_cid, attempt))
            {
                return Err(ApiError(StoreError::Conflict(format!(
                    "Cerimônia FROST já em andamento para ceremony_key (attempt={attempt})."
                ))));
            }
            Ok((threshold, total, attempt))
        })
        .await
        .map_err(|e| ApiError(StoreError::Crypto(format!("Erro interno de tarefa: {e}"))))??;

    let _in_flight_guard = InFlightCeremonyGuard {
        federation: Arc::clone(&state.federation),
        key: (assembly_id, ucan_cid, attempt),
    };

    let is_quota_committee = req.quota_committee.is_some()
        || (threshold == FROST_QUOTA_THRESHOLD
            && usize::from(total) == FROST_QUOTA_COMMITTEE_SIZE);
    let quota_plan = if is_quota_committee {
        let committee = req.quota_committee.ok_or_else(|| {
            ApiError(StoreError::BadRequest(String::from(
                "Cerimônia FROST 12-de-20 exige quota_committee validado (§8.2).",
            )))
        })?;
        if threshold != FROST_QUOTA_THRESHOLD
            || usize::from(total) != FROST_QUOTA_COMMITTEE_SIZE
        {
            return Err(ApiError(StoreError::BadRequest(String::from(
                "Comitê com cotas geopolíticas §8.2 exige exatamente threshold=12 e total_signers=20.",
            ))));
        }
        committee.validate().map_err(ApiError::from)?;
        let base_signers: Vec<u16> = match req.participating_signers {
            Some(ref s) => s.clone(),
            None => {
                let mut primaries: Vec<u16> = committee
                    .seats
                    .iter()
                    .filter(|s| s.seat_role == SeatRole::Primary)
                    .map(|s| s.guardian.frost_identifier)
                    .collect();
                primaries.sort_unstable();
                committee
                    .resolve_effective_signers(&primaries, &req.intra_macroregion_substitutions)
                    .map_err(ApiError::from)?
            }
        };
        let kind = req
            .checkpoint_kind
            .unwrap_or(CheckpointGovernanceKind::Routine);
        let _ = committee
            .evaluate_signing_quorum(&base_signers, &req.intra_macroregion_substitutions, kind)
            .map_err(ApiError::from)?;
        Some((committee, base_signers, req.intra_macroregion_substitutions, kind))
    } else {
        None
    };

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
        )
        .await?;

    let anchor_log = if state
        .ha_nonce_config
        .anchor_store_backend
        .is_persistent_db()
    {
        let payload_str = json!({
            "checkpoint_id": checkpoint_id,
            "territory_scope": scope,
            "threshold": threshold,
            "total_signers": total,
            "assembly_id_hex": hex::encode(assembly_id),
            "ucan_cid_hex": hex::encode(ucan_cid),
            "attempt": attempt,
        })
        .to_string();
        Some(
            state
                .oltp
                .record_merkle_anchor(
                    cp.id,
                    state.ha_nonce_config.anchor_store_backend.as_str(),
                    anchor_ref.as_deref(),
                    &payload_str,
                )
                .await?,
        )
    } else {
        None
    };

    let fed_stage3 = Arc::clone(&state.federation);
    let cp_id_s3 = checkpoint_id.clone();
    let scope_s3 = scope.clone();
    let merkle_root_s3 = cp.merkle_root.clone();
    let seq_end_s3 = cp.seq_end;
    let (envelope, heads, tip_hash) = tokio::task::spawn_blocking(
        move || -> ApiResult<(FederatedCheckpointEnvelope, CustodyHeads, String)> {
            let mut rt = fed_stage3
                .lock()
                .map_err(|_| ApiError(StoreError::Crypto(String::from("Mutex da federação corrompido."))))?;
            let ceremony_key = CeremonyKey {
                assembly_id,
                ucan_cid,
                attempt,
            };
            rt.nonce_store
                .consume_ceremony_nonce(ceremony_key, 1)
                .map_err(ApiError::from)?;
            let now_ts = unix_now_secs();
            let seq_u64 = u64::try_from(seq_end_s3.max(0)).unwrap_or(0);
            let envelope = if let Some((committee, signers, subs, kind)) = quota_plan {
                FederatedCheckpointEnvelope::seal_and_sign_with_quota(
                    &cp_id_s3,
                    &scope_s3,
                    &merkle_root_s3,
                    seq_u64,
                    now_ts,
                    now_ts,
                    &committee,
                    &signers,
                    &subs,
                    kind,
                    &rt.custody_ledger,
                    ceremony_key,
                    &rt.pqc_seed,
                )
                .map_err(federation_err_to_store)?
            } else {
                FederatedCheckpointEnvelope::seal_and_sign_local(
                    &cp_id_s3,
                    &scope_s3,
                    &merkle_root_s3,
                    seq_u64,
                    now_ts,
                    now_ts,
                    threshold,
                    total,
                    &rt.custody_ledger,
                    ceremony_key,
                    &rt.pqc_seed,
                )
                .map_err(federation_err_to_store)?
            };
            verify_federated_checkpoint(&envelope).map_err(federation_err_to_store)?;
            let _ = rt
                .custody_ledger
                .advance_ceremony_attempt(&attempt_key, attempt)
                .map_err(|e| federation_err_to_store(FederationError::from(e)))?;
            rt.record_ceremony_attempt(pair, attempt);
            rt.metrics
                .redb_checkpoints_total
                .fetch_add(1, Ordering::Relaxed);
            let (heads, tip_hash) = rt.custody_tip().map_err(federation_err_to_store)?;
            Ok((envelope, heads, tip_hash))
        },
    )
    .await
    .map_err(|e| ApiError(StoreError::Crypto(format!("Erro interno de tarefa: {e}"))))??;

    drop(_in_flight_guard);

    let ver = state.oltp.verify_full_chain().await?;
    let dkg_committee_root_sha256 = envelope.dkg_committee_root_sha256.clone();
    let committee_quota_sha256 = envelope.committee_quota_sha256.clone();
    let quota_validated = envelope.quota_attestation.is_some();

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "envelope": envelope,
            "envelope_verified": true,
            "quota_validated": quota_validated,
            "dkg_committee_root_sha256": dkg_committee_root_sha256,
            "committee_quota_sha256": committee_quota_sha256,
            "checkpoint": cp,
            "merkle_anchor_log": anchor_log,
            "ha_config": {
                "shared_nonce_store": state.ha_nonce_config.shared_nonce_store,
                "nonce_store_backend": state.ha_nonce_config.nonce_store_backend.as_str(),
                "anchor_store_backend": state.ha_nonce_config.anchor_store_backend.as_str(),
                "replicas": state.ha_nonce_config.replicas,
            },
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
    pub quota_committee: Option<QuotaCommitteeRoster>,
}

/// `POST /api/federation/frost/dkg/init` (protected by mTLS):
/// initializes and seals FROST DKG keys for an epoch (`GUARDIAN_EPOCH_KEYS`) or provisions
/// a received `GuardianEpochState`. Supports §8.2 `12-of-20` [`QuotaCommitteeRoster`] validation
/// emitting `dkg_committee_root_sha256` and `committee_quota_sha256`.
pub async fn frost_dkg_init_handler(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    Json(req): Json<FrostDkgInitApiReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let peer = require_mtls_for_p3(&state, peer_ip, &headers)?;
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

        let seed_opt = match req.deterministic_seed_hex.as_deref() {
            Some(h) if !h.trim().is_empty() => Some(decode_hex_32_store(h, "deterministic_seed_hex")?),
            _ => None,
        };
        let persist_ledger = req.local_guardian_id.map(|_| rt.custody_ledger.as_ref());

        let (result, dkg_committee_root_sha256, committee_quota_sha256) =
            if let Some(committee) = req.quota_committee {
                if let Some(ep) = req.epoch
                    && ep != committee.epoch
                {
                    return Err(ApiError(StoreError::BadRequest(format!(
                        "epoch ({ep}) diverge de quota_committee.epoch ({}).",
                        committee.epoch
                    ))));
                }
                if let Some(th) = req.threshold
                    && th != committee.threshold
                {
                    return Err(ApiError(StoreError::BadRequest(format!(
                        "threshold ({th}) diverge de quota_committee.threshold ({}).",
                        committee.threshold
                    ))));
                }
                let (res, dkg_root, quota_sha) = run_distributed_dkg_epoch_with_quotas(
                    &committee,
                    req.local_guardian_id,
                    persist_ledger,
                    seed_opt,
                )
                .map_err(ApiError::from)?;
                (res, Some(dkg_root), Some(quota_sha))
            } else {
                let epoch = req.epoch.ok_or_else(|| {
                    ApiError(StoreError::BadRequest(String::from(
                        "epoch obrigatório para run_distributed_dkg_epoch.",
                    )))
                })?;
                let threshold = req.threshold.unwrap_or(rt.frost_threshold);
                let res = run_distributed_dkg_epoch(
                    epoch,
                    threshold,
                    &req.guardians,
                    req.local_guardian_id,
                    persist_ledger,
                    seed_opt,
                )
                .map_err(ApiError::from)?;
                (res, None, None)
            };

        let mut val = json!({
            "epoch": result.epoch,
            "threshold": result.threshold,
            "total_signers": result.total_signers,
            "group_verifying_key_hex": result.group_verifying_key_hex,
            "public_key_package_hex": result.public_key_package_hex,
            "guardians": result.guardians,
            "persisted_guardian_id": req.local_guardian_id,
            "dkg_committee_root_sha256": dkg_committee_root_sha256,
            "committee_quota_sha256": committee_quota_sha256,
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

/// `POST /api/federation/frost/round1` (protected by mTLS):
/// generates FROST Round-1 commitments using `GuardianEpochState` sealed in `GUARDIAN_EPOCH_KEYS`.
pub async fn frost_round1_handler(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    Json(req): Json<FrostRound1Request>,
) -> ApiResult<Json<FrostRound1Response>> {
    let _peer = require_mtls_for_p3(&state, peer_ip, &headers)?;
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

/// `POST /api/federation/frost/round2` (protected by mTLS):
/// atomically burns UCAN/nonce in `SPENT_UCANS` with `Durability::Immediate` before issuing
/// the FROST Ed25519 share and individual FIPS 204 `ML-DSA-65` co-signature.
pub async fn frost_round2_handler(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    Json(req): Json<FrostRound2Request>,
) -> ApiResult<Json<FrostRound2Response>> {
    let _peer = require_mtls_for_p3(&state, peer_ip, &headers)?;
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
    pub quota_committee: Option<QuotaCommitteeRoster>,
    pub dkg_committee_root_sha256: Option<String>,
    pub committee_quota_sha256: Option<String>,
    #[serde(default)]
    pub intra_macroregion_substitutions: Vec<(u16, u16)>,
    pub checkpoint_kind: Option<CheckpointGovernanceKind>,
}

fn quorum_summary_json(s: &QuorumEvaluationSummary) -> Value {
    json!({
        "signer_count": s.signer_count,
        "macroregion_count": s.macroregion_count,
        "interior_signer_count": s.interior_signer_count,
        "non_oversight_signer_count": s.non_oversight_signer_count,
        "minority_class_count": s.minority_class_count,
    })
}

/// `POST /api/federation/frost/super-checkpoint` (protected by mTLS):
/// - If `envelope` is provided: strictly verifies `SuperCheckpointEnvelope` (`FROST t-of-n` + `>= t` `ML-DSA-65`,
///   and §8.2 `verify_super_checkpoint_with_quotas` when `12-of-20` or `quota_committee` is supplied).
/// - If `draft` + `round1_responses` + `round2_responses` are provided: aggregates and verifies `SuperCheckpointEnvelope`.
/// - Otherwise: seals draft onto `CONTROL_TAPE` (`prepare_draft`) and returns `draft` + `canonical_message_hex`.
pub async fn frost_super_checkpoint_handler(
    State(state): State<AppState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    Json(req): Json<SuperCheckpointApiReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let peer = require_mtls_for_p3(&state, peer_ip, &headers)?;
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
            let requires_quotas = req.quota_committee.is_some()
                || (envelope.threshold == FROST_QUOTA_THRESHOLD
                    && usize::from(envelope.total_signers) == FROST_QUOTA_COMMITTEE_SIZE);
            if requires_quotas {
                let committee = req.quota_committee.ok_or_else(|| {
                    ApiError(StoreError::BadRequest(String::from(
                        "SuperCheckpoint 12-de-20 exige quota_committee para verificação §8.2.",
                    )))
                })?;
                let dkg_root = req.dkg_committee_root_sha256.ok_or_else(|| {
                    ApiError(StoreError::BadRequest(String::from(
                        "SuperCheckpoint 12-de-20 exige dkg_committee_root_sha256.",
                    )))
                })?;
                let quota_sha = req.committee_quota_sha256.ok_or_else(|| {
                    ApiError(StoreError::BadRequest(String::from(
                        "SuperCheckpoint 12-de-20 exige committee_quota_sha256.",
                    )))
                })?;
                let summary = verify_super_checkpoint_with_quotas(
                    &envelope,
                    &epoch_state,
                    &committee,
                    &dkg_root,
                    &quota_sha,
                    &req.intra_macroregion_substitutions,
                    req.checkpoint_kind
                        .unwrap_or(CheckpointGovernanceKind::Routine),
                )
                .map_err(ApiError::from)?;
                return Ok((
                    StatusCode::OK,
                    json!({
                        "phase": "verified",
                        "verified": true,
                        "quota_verified": true,
                        "dkg_committee_root_sha256": dkg_root,
                        "committee_quota_sha256": quota_sha,
                        "quota_summary": quorum_summary_json(&summary),
                        "envelope": envelope,
                        "mtls_peer": peer,
                    }),
                ));
            }
            verify_super_checkpoint(&envelope, &epoch_state).map_err(ApiError::from)?;
            return Ok((
                StatusCode::OK,
                json!({
                    "phase": "verified",
                    "verified": true,
                    "quota_verified": false,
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

            let requires_quotas = req.quota_committee.is_some()
                || (finalized.threshold == FROST_QUOTA_THRESHOLD
                    && usize::from(finalized.total_signers) == FROST_QUOTA_COMMITTEE_SIZE);
            let (quota_verified, dkg_root_opt, quota_sha_opt, quota_summary_opt) =
                if requires_quotas {
                    let committee = req.quota_committee.ok_or_else(|| {
                        ApiError(StoreError::BadRequest(String::from(
                            "Finalização 12-de-20 exige quota_committee para verificação §8.2.",
                        )))
                    })?;
                    let dkg_root = match req.dkg_committee_root_sha256 {
                        Some(r) => r,
                        None => committee
                            .dkg_committee_root_sha256(&epoch_state.group_verifying_key_hex)
                            .map_err(ApiError::from)?,
                    };
                    let quota_sha = match req.committee_quota_sha256 {
                        Some(q) => q,
                        None => committee
                            .committee_quota_sha256()
                            .map_err(ApiError::from)?,
                    };
                    let summary = verify_super_checkpoint_with_quotas(
                        &finalized,
                        &epoch_state,
                        &committee,
                        &dkg_root,
                        &quota_sha,
                        &req.intra_macroregion_substitutions,
                        req.checkpoint_kind
                            .unwrap_or(CheckpointGovernanceKind::Routine),
                    )
                    .map_err(ApiError::from)?;
                    (
                        true,
                        Some(dkg_root),
                        Some(quota_sha),
                        Some(quorum_summary_json(&summary)),
                    )
                } else {
                    (false, None, None, None)
                };

            rt.metrics
                .redb_checkpoints_total
                .fetch_add(1, Ordering::Relaxed);
            return Ok((
                StatusCode::CREATED,
                json!({
                    "phase": "finalized",
                    "verified": true,
                    "quota_verified": quota_verified,
                    "dkg_committee_root_sha256": dkg_root_opt,
                    "committee_quota_sha256": quota_sha_opt,
                    "quota_summary": quota_summary_opt,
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

        let (dkg_root_opt, quota_sha_opt) = if let Some(committee) = req.quota_committee {
            committee.validate().map_err(ApiError::from)?;
            if committee.epoch != epoch_state.epoch
                || committee.threshold != epoch_state.threshold
                || committee.total_signers != epoch_state.total_signers
            {
                return Err(ApiError(StoreError::BadRequest(String::from(
                    "quota_committee diverge da época/threshold/total_signers provisionados.",
                ))));
            }
            let dkg_root = committee
                .dkg_committee_root_sha256(&epoch_state.group_verifying_key_hex)
                .map_err(ApiError::from)?;
            let quota_sha = committee
                .committee_quota_sha256()
                .map_err(ApiError::from)?;
            (Some(dkg_root), Some(quota_sha))
        } else {
            (None, None)
        };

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
        let assembly_id = match req
            .assembly_id_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(h) => decode_hex_32_store(h, "assembly_id_hex")?,
            None => {
                return Err(ApiError(StoreError::BadRequest(String::from(
                    "assembly_id_hex obrigatório (32 bytes hex) para isolar domínio da cerimônia FROST.",
                ))));
            }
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
                    "dkg_committee_root_sha256": dkg_root_opt,
                    "committee_quota_sha256": quota_sha_opt,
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
                "dkg_committee_root_sha256": dkg_root_opt,
                "committee_quota_sha256": quota_sha_opt,
                "mtls_peer": peer,
            }),
        ))
    })
    .await
    .map_err(|e| ApiError(StoreError::BadRequest(format!("Erro interno de tarefa: {e}"))))??;

    Ok((status, Json(out)))
}
