//! Ephemeral threshold governance using 3-round Feldman VSS DKG and 2-round
//! FROST Schnorr threshold signatures (`frost-ed25519` / RFC 9591).
//!
//! Enforces strict linear consumption of signing nonces bound to [`CeremonyKey`] inside
//! [`CustodyLedger`] prior to releasing round-two shares, separates self-verifying fraud
//! proofs from silent network timeouts, and rejects non-canonical / truncated / bit-flipped
//! 64-byte group signatures via `verify_strict`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use ed25519_dalek::{Signature as DalekSignature, VerifyingKey as DalekVerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::SerDes;
use frost_ed25519::keys::dkg::{part1, part2, part3, round1 as dkg_round1, round2 as dkg_round2};
use frost_ed25519::keys::{KeyPackage, PublicKeyPackage};
use frost_ed25519::rand_core::{CryptoRng, RngCore};
use frost_ed25519::round1::{self, SigningCommitments, SigningNonces};
use frost_ed25519::round2::{self, SignatureShare};
use frost_ed25519::{Identifier, Signature, SigningPackage, aggregate};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::custody::CustodyLedger;
use crate::error::FederationError;
use crate::protocol::GuardianNodeInfo;

const DOMAIN_CEREMONY_NONCE: &[u8] = b"stoch-host/frost-nonce-consumption/v1";

/// Maximum pending FROST Round-1 nonces held in RAM per map before FIFO eviction + zeroize.
pub const MAX_PENDING_NONCES: usize = 64;

/// Maximum monotonic ceremony attempt entries retained in RAM per map before bounded FIFO eviction.
/// Durable replay protection remains authoritative in [`CustodyLedger`].
pub const MAX_TRACKED_ATTEMPTS: usize = 4096;

/// Canonical tuple binding an ephemeral FROST ceremony nonce strictly to one attempt.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct CeremonyKey {
    /// Assembly or group session identifier.
    pub assembly_id: [u8; 32],
    /// Linear capability authorization identifier for this action.
    pub ucan_cid: [u8; 32],
    /// Strictly increasing retry attempt index within `(assembly_id, ucan_cid)`.
    pub attempt: u64,
}

impl CeremonyKey {
    /// Computes the collision-resistant 32-byte custody identifier stored in `SPENT_UCANS`
    /// prior to releasing any round-two signature share for `signer`.
    #[must_use]
    pub fn nonce_consumption_id(&self, signer: Identifier) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(DOMAIN_CEREMONY_NONCE);
        hasher.update(&self.assembly_id);
        hasher.update(&self.ucan_cid);
        hasher.update(&self.attempt.to_le_bytes());
        hasher.update(&signer.serialize());
        *hasher.finalize().as_bytes()
    }
}

/// Strictly single-use signing-nonce store preventing two-signature key extraction under
/// retries or power-loss flash rollbacks (`R0`).
#[derive(Default)]
pub struct SingleUseNonceStore {
    nonces: BTreeMap<CeremonyKey, SigningNonces>,
    nonce_order: VecDeque<CeremonyKey>,
    highest_attempt: BTreeMap<([u8; 32], [u8; 32]), u64>,
    highest_attempt_order: VecDeque<([u8; 32], [u8; 32])>,
    distributed_nonces: BTreeMap<([u8; 32], u16), (CeremonyKey, SigningNonces)>,
    distributed_order: VecDeque<([u8; 32], u16)>,
    distributed_highest_attempt: BTreeMap<([u8; 32], [u8; 32], u16), u64>,
    distributed_highest_attempt_order: VecDeque<([u8; 32], [u8; 32], u16)>,
}

impl SingleUseNonceStore {
    /// Creates an empty nonce store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Total pending Round-1 nonces currently resident in memory.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.nonces.len() + self.distributed_nonces.len()
    }

    fn evict_local_fifo_if_full(&mut self) {
        while self.nonces.len() >= MAX_PENDING_NONCES {
            if let Some(oldest) = self.nonce_order.pop_front() {
                if let Some(mut old) = self.nonces.remove(&oldest) {
                    old.zeroize();
                }
            } else if let Some((_, mut old)) = self.nonces.pop_first() {
                old.zeroize();
            } else {
                break;
            }
        }
        if self.nonce_order.len() >= MAX_PENDING_NONCES * 2 {
            let live = &self.nonces;
            self.nonce_order.retain(|k| live.contains_key(k));
        }
    }

    fn evict_distributed_fifo_if_full(&mut self) {
        while self.distributed_nonces.len() >= MAX_PENDING_NONCES {
            if let Some(oldest) = self.distributed_order.pop_front() {
                if let Some((_, mut old)) = self.distributed_nonces.remove(&oldest) {
                    old.zeroize();
                }
            } else if let Some((_, (_, mut old))) = self.distributed_nonces.pop_first() {
                old.zeroize();
            } else {
                break;
            }
        }
        if self.distributed_order.len() >= MAX_PENDING_NONCES * 2 {
            let live = &self.distributed_nonces;
            self.distributed_order.retain(|k| live.contains_key(k));
        }
    }

    fn record_local_attempt(&mut self, pair: ([u8; 32], [u8; 32]), attempt: u64) {
        if let Some(prev) = self.highest_attempt.get_mut(&pair) {
            *prev = (*prev).max(attempt);
            return;
        }
        let mut spins = self.highest_attempt_order.len();
        while self.highest_attempt.len() >= MAX_TRACKED_ATTEMPTS {
            if let Some(oldest) = self.highest_attempt_order.pop_front() {
                let has_pending = self
                    .nonces
                    .keys()
                    .any(|ck| (ck.assembly_id, ck.ucan_cid) == oldest);
                if has_pending && spins > 0 {
                    self.highest_attempt_order.push_back(oldest);
                    spins -= 1;
                    continue;
                }
                self.highest_attempt.remove(&oldest);
            } else if self.highest_attempt.pop_first().is_none() {
                break;
            }
        }
        self.highest_attempt.insert(pair, attempt);
        self.highest_attempt_order.push_back(pair);
        if self.highest_attempt_order.len() >= MAX_TRACKED_ATTEMPTS * 2 {
            let live = &self.highest_attempt;
            self.highest_attempt_order.retain(|k| live.contains_key(k));
        }
    }

    fn record_distributed_attempt(
        &mut self,
        attempt_key: ([u8; 32], [u8; 32], u16),
        attempt: u64,
    ) {
        if let Some(prev) = self.distributed_highest_attempt.get_mut(&attempt_key) {
            *prev = (*prev).max(attempt);
            return;
        }
        let mut spins = self.distributed_highest_attempt_order.len();
        while self.distributed_highest_attempt.len() >= MAX_TRACKED_ATTEMPTS {
            if let Some(oldest) = self.distributed_highest_attempt_order.pop_front() {
                let has_pending = self.distributed_nonces.values().any(|(ck, _)| {
                    (ck.assembly_id, ck.ucan_cid, oldest.2) == oldest
                });
                if has_pending && spins > 0 {
                    self.distributed_highest_attempt_order.push_back(oldest);
                    spins -= 1;
                    continue;
                }
                self.distributed_highest_attempt.remove(&oldest);
            } else if self.distributed_highest_attempt.pop_first().is_none() {
                break;
            }
        }
        self.distributed_highest_attempt.insert(attempt_key, attempt);
        self.distributed_highest_attempt_order.push_back(attempt_key);
        if self.distributed_highest_attempt_order.len() >= MAX_TRACKED_ATTEMPTS * 2 {
            let live = &self.distributed_highest_attempt;
            self.distributed_highest_attempt_order
                .retain(|k| live.contains_key(k));
        }
    }

    /// Generates and stores round-one commitments/nonces for a strictly increasing attempt.
    ///
    /// Rejects non-monotonic attempts and rejects ceremonies whose consumption marker already
    /// exists on `ledger` (e.g., after an `R0` rollback).
    pub fn commit_round1<R: RngCore + CryptoRng>(
        &mut self,
        ceremony: CeremonyKey,
        key_package: &KeyPackage,
        ledger: &CustodyLedger,
        rng: &mut R,
    ) -> Result<SigningCommitments, FederationError> {
        if ledger.is_r2_refused(&ceremony.ucan_cid)?
            || ledger.is_r2_refused(&ceremony.assembly_id)?
        {
            return Err(FederationError::ProtocolInvariant(
                "r2_refuse active: peaceful abstention without burning SPENT_UCANS",
            ));
        }
        let pair = (ceremony.assembly_id, ceremony.ucan_cid);
        if let Some(&prev) = self.highest_attempt.get(&pair)
            && ceremony.attempt <= prev
        {
            return Err(FederationError::NonceReplayRejected(ceremony));
        }
        let cid = ceremony.nonce_consumption_id(*key_package.identifier());
        if ledger.is_ucan_spent(&ceremony.ucan_cid)? || ledger.is_ucan_spent(&cid)? {
            return Err(FederationError::NonceReplayRejected(ceremony));
        }
        let (nonces, commitments) = round1::commit(key_package.signing_share(), rng);
        self.evict_local_fifo_if_full();
        self.record_local_attempt(pair, ceremony.attempt);
        self.nonces.insert(ceremony, nonces);
        self.nonce_order.push_back(ceremony);
        Ok(commitments)
    }

    /// Atomically removes the nonce from RAM, checks `r2_refuse`, produces the round-two
    /// signature share, commits its durable consumption token to `ledger` (`Durability::Immediate`)
    /// ONLY if signing succeeds, and zeroizes the consumed nonce buffer.
    pub fn consume_and_sign_round2(
        &mut self,
        ceremony: CeremonyKey,
        signing_package: &SigningPackage,
        key_package: &KeyPackage,
        ledger: &CustodyLedger,
    ) -> Result<SignatureShare, FederationError> {
        let mut nonces = self
            .nonces
            .remove(&ceremony)
            .ok_or(FederationError::NonceReplayRejected(ceremony))?;
        if ledger.is_r2_refused(&ceremony.ucan_cid)?
            || ledger.is_r2_refused(&ceremony.assembly_id)?
        {
            nonces.zeroize();
            return Err(FederationError::ProtocolInvariant(
                "r2_refuse active: peaceful abstention without burning SPENT_UCANS",
            ));
        }
        if ledger.is_ucan_spent(&ceremony.ucan_cid)? {
            nonces.zeroize();
            return Err(FederationError::NonceReplayRejected(ceremony));
        }
        Self::burn_ucan_and_sign(ceremony, nonces, signing_package, key_package, ledger)
    }

    /// Aborts a pending local Round-1 nonce in RAM (zeroizing it) without touching `SPENT_UCANS`.
    pub fn abort_local_round2(&mut self, ceremony: CeremonyKey) -> bool {
        if let Some(mut nonces) = self.nonces.remove(&ceremony) {
            nonces.zeroize();
            true
        } else {
            false
        }
    }

    /// Networked Round-1 commitment generator keyed by `(ceremony_id, guardian_id)` alongside
    /// strict monotonic attempt and durable `SPENT_UCANS` anti-replay enforcement.
    pub fn commit_distributed_round1<R: RngCore + CryptoRng>(
        &mut self,
        ceremony_id: [u8; 32],
        ceremony: CeremonyKey,
        guardian_id: u16,
        key_package: &KeyPackage,
        ledger: &CustodyLedger,
        rng: &mut R,
    ) -> Result<SigningCommitments, FederationError> {
        if ceremony.attempt == 0 {
            return Err(FederationError::ProtocolInvariant(
                "FROST ceremony attempt must be >= 1",
            ));
        }
        if ledger.is_r2_refused(&ceremony_id)?
            || ledger.is_r2_refused(&ceremony.ucan_cid)?
            || ledger.is_r2_refused(&ceremony.assembly_id)?
        {
            return Err(FederationError::ProtocolInvariant(
                "r2_refuse active: peaceful abstention without burning SPENT_UCANS",
            ));
        }
        if self
            .distributed_nonces
            .contains_key(&(ceremony_id, guardian_id))
        {
            return Err(FederationError::NonceReplayRejected(ceremony));
        }
        let attempt_key = (ceremony.assembly_id, ceremony.ucan_cid, guardian_id);
        if let Some(&prev) = self.distributed_highest_attempt.get(&attempt_key)
            && ceremony.attempt <= prev
        {
            return Err(FederationError::NonceReplayRejected(ceremony));
        }
        let nonce_cid = ceremony.nonce_consumption_id(*key_package.identifier());
        if ledger.is_ucan_spent(&ceremony.ucan_cid)? || ledger.is_ucan_spent(&nonce_cid)? {
            return Err(FederationError::NonceReplayRejected(ceremony));
        }
        let (nonces, commitments) = round1::commit(key_package.signing_share(), rng);
        self.evict_distributed_fifo_if_full();
        self.record_distributed_attempt(attempt_key, ceremony.attempt);
        self.distributed_nonces
            .insert((ceremony_id, guardian_id), (ceremony, nonces));
        self.distributed_order.push_back((ceremony_id, guardian_id));
        Ok(commitments)
    }

    /// Networked Round-2 signing: atomically consumes `(ceremony_id, guardian_id)` from RAM,
    /// verifies `r2_refuse` separation and the bound [`CeremonyKey`], computes the Round-2 share,
    /// burns its linear nonce marker in `SPENT_UCANS` (`Durability::Immediate`) ONLY if signing
    /// succeeds (never on abort/failure/refusal), and zeroizes the nonce buffer.
    pub fn consume_and_sign_distributed_round2(
        &mut self,
        ceremony_id: [u8; 32],
        ceremony: CeremonyKey,
        guardian_id: u16,
        signing_package: &SigningPackage,
        key_package: &KeyPackage,
        ledger: &CustodyLedger,
    ) -> Result<SignatureShare, FederationError> {
        let (bound_ceremony, mut nonces) = self
            .distributed_nonces
            .remove(&(ceremony_id, guardian_id))
            .ok_or(FederationError::NonceReplayRejected(ceremony))?;
        if bound_ceremony != ceremony {
            nonces.zeroize();
            return Err(FederationError::NonceReplayRejected(ceremony));
        }
        if ledger.is_r2_refused(&ceremony_id)?
            || ledger.is_r2_refused(&ceremony.ucan_cid)?
            || ledger.is_r2_refused(&ceremony.assembly_id)?
        {
            nonces.zeroize();
            return Err(FederationError::ProtocolInvariant(
                "r2_refuse active: peaceful abstention without burning SPENT_UCANS",
            ));
        }
        if ledger.is_ucan_spent(&ceremony.ucan_cid)? {
            nonces.zeroize();
            return Err(FederationError::NonceReplayRejected(ceremony));
        }
        Self::burn_ucan_and_sign(ceremony, nonces, signing_package, key_package, ledger)
    }

    /// Aborts a pending distributed Round-1 nonce in RAM (zeroizing it) without touching `SPENT_UCANS`.
    pub fn abort_distributed_round2(&mut self, ceremony_id: [u8; 32], guardian_id: u16) -> bool {
        if let Some((_, mut nonces)) = self.distributed_nonces.remove(&(ceremony_id, guardian_id)) {
            nonces.zeroize();
            true
        } else {
            false
        }
    }

    fn burn_ucan_and_sign(
        ceremony: CeremonyKey,
        mut nonces: SigningNonces,
        signing_package: &SigningPackage,
        key_package: &KeyPackage,
        ledger: &CustodyLedger,
    ) -> Result<SignatureShare, FederationError> {
        let cid = ceremony.nonce_consumption_id(*key_package.identifier());
        let share_res = round2::sign(signing_package, &nonces, key_package);
        nonces.zeroize();
        let share = share_res.map_err(|e| FederationError::FrostProtocol(e.to_string()))?;
        // Durable commit MUST succeed before emitting any round-two signature share,
        // and NEVER burns SPENT_UCANS when round2::sign fails/aborts.
        ledger.consume_ucan(&cid)?;
        Ok(share)
    }
}

impl Drop for SingleUseNonceStore {
    fn drop(&mut self) {
        while let Some((_, mut nonces)) = self.nonces.pop_first() {
            nonces.zeroize();
        }
        while let Some((_, (_, mut nonces))) = self.distributed_nonces.pop_first() {
            nonces.zeroize();
        }
        self.nonce_order.clear();
        self.highest_attempt_order.clear();
        self.distributed_order.clear();
        self.distributed_highest_attempt_order.clear();
    }
}

/// Self-verifying objective proof of Byzantine fraud in DKG or FROST round two.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SignedFraudProof {
    /// Invalid Feldman VSS commitment, proof of knowledge, or secret share during DKG.
    DkgCheater {
        /// Culprit identifier when determinable by share/PoK verification.
        culprit: Option<Identifier>,
        /// Protocol failure explanation.
        reason: String,
    },
    /// Invalid or tampered FROST round-two signature share emitted by `culprit`.
    FrostRound2Cheater {
        /// Offending signer identifier.
        culprit: Identifier,
        /// Ceremony tuple in which the invalid share was produced.
        ceremony: CeremonyKey,
        /// Verification failure explanation.
        reason: String,
    },
}

/// Result of aggregating round-two shares with strict fraud vs. silent-timeout separation.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SigningOutcome {
    /// Threshold quorum succeeded and produced a verified group signature.
    Aggregated(Signature),
    /// Independent verification caught an invalid share (`SignedFraudProof`), excluding silent drops.
    CheaterDetected(SignedFraudProof),
    /// Signing lacked threshold due solely to silent unresponsive peers (never treated as fraud).
    PeerTimeout {
        /// Peers that failed to deliver round-two shares within the ceremony deadline.
        timed_out: Vec<Identifier>,
    },
}

/// Sealed per-epoch guardian cryptographic state persisted in [`crate::custody::GUARDIAN_EPOCH_KEYS`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardianEpochState {
    /// Epoch number (`>= 0`).
    pub epoch: u64,
    /// Signing threshold `t` (`2 <= threshold <= total_signers`).
    pub threshold: u16,
    /// Committee size `n`.
    pub total_signers: u16,
    /// Local guardian's 1-based FROST participant identifier.
    pub local_guardian_id: u16,
    /// Hex-encoded serialized `frost_ed25519::keys::KeyPackage` for `local_guardian_id`.
    pub key_package_hex: String,
    /// Hex-encoded serialized shared `frost_ed25519::keys::PublicKeyPackage`.
    pub public_key_package_hex: String,
    /// Hex-encoded 32-byte FROST group Ed25519 verifying key.
    pub group_verifying_key_hex: String,
    /// Authorized committee guardians for this epoch (including ML-DSA-65 public keys).
    pub guardians: Vec<GuardianNodeInfo>,
}

impl fmt::Debug for GuardianEpochState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardianEpochState")
            .field("epoch", &self.epoch)
            .field("threshold", &self.threshold)
            .field("total_signers", &self.total_signers)
            .field("local_guardian_id", &self.local_guardian_id)
            .field("key_package_hex", &"[REDACTED]")
            .field("public_key_package_hex", &self.public_key_package_hex)
            .field("group_verifying_key_hex", &self.group_verifying_key_hex)
            .field("guardians", &self.guardians)
            .finish()
    }
}

impl Drop for GuardianEpochState {
    fn drop(&mut self) {
        self.key_package_hex.zeroize();
    }
}

impl GuardianEpochState {
    /// Decodes the local guardian's [`KeyPackage`].
    pub fn decode_key_package(&self) -> Result<KeyPackage, FederationError> {
        let mut bytes = hex::decode(self.key_package_hex.trim())
            .map_err(|e| FederationError::InvalidEncoding(format!("key_package_hex: {e}")))?;
        let res = KeyPackage::deserialize(&bytes)
            .map_err(|e| FederationError::FrostProtocol(format!("invalid KeyPackage: {e}")));
        bytes.zeroize();
        res
    }

    /// Decodes the shared committee [`PublicKeyPackage`].
    pub fn decode_public_key_package(&self) -> Result<PublicKeyPackage, FederationError> {
        let bytes = hex::decode(self.public_key_package_hex.trim()).map_err(|e| {
            FederationError::InvalidEncoding(format!("public_key_package_hex: {e}"))
        })?;
        PublicKeyPackage::deserialize(&bytes)
            .map_err(|e| FederationError::FrostProtocol(format!("invalid PublicKeyPackage: {e}")))
    }

    /// Looks up an active authorized guardian for this epoch and decodes its FIPS 204 ML-DSA-65
    /// public key and raw public key bytes.
    pub fn authorized_guardian_ml_dsa_pk(
        &self,
        guardian_id: u16,
    ) -> Result<(&GuardianNodeInfo, ml_dsa_65::PublicKey, Vec<u8>), FederationError> {
        let info = self
            .guardians
            .iter()
            .find(|g| g.frost_identifier == guardian_id && g.active)
            .ok_or(FederationError::PqcVerification(
                "guardian not authorized or inactive in epoch",
            ))?;
        let pk_hex = info.ml_dsa_65_public_key_hex.as_deref().ok_or(
            FederationError::PqcVerification("authorized guardian missing ML-DSA-65 public key"),
        )?;
        let pk_vec = hex::decode(pk_hex.trim()).map_err(|e| {
            FederationError::InvalidEncoding(format!("ml_dsa_65_public_key_hex: {e}"))
        })?;
        let pk_arr: [u8; ml_dsa_65::PK_LEN] = pk_vec
            .clone()
            .try_into()
            .map_err(|_| FederationError::PqcVerification("invalid ML-DSA-65 public key length"))?;
        let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
            .map_err(|_| FederationError::PqcVerification("malformed ML-DSA-65 public key"))?;
        Ok((info, pk, pk_vec))
    }

    /// Encrypts (HMAC-derived XOR keystream + HMAC tag) and persists this epoch state into
    /// `ledger` (`GUARDIAN_EPOCH_KEYS`) with 2PC + `Durability::Immediate`.
    pub fn save_to_custody(&self, ledger: &CustodyLedger) -> Result<(), FederationError> {
        let mut plaintext =
            serde_json::to_vec(self).map_err(|e| FederationError::Serialization(e.to_string()))?;
        let res = ledger.seal_guardian_epoch_blob(self.epoch, &plaintext);
        plaintext.zeroize();
        res.map_err(FederationError::from)
    }

    /// Loads, HMAC-verifies, and decrypts the [`GuardianEpochState`] for `epoch` from `ledger`.
    pub fn load_from_custody(
        ledger: &CustodyLedger,
        epoch: u64,
    ) -> Result<Option<Self>, FederationError> {
        match ledger.unseal_guardian_epoch_blob(epoch)? {
            Some(mut plaintext) => {
                let parsed: Result<Self, FederationError> = serde_json::from_slice(&plaintext)
                    .map_err(|e| FederationError::Serialization(e.to_string()));
                plaintext.zeroize();
                let state = parsed?;
                if state.epoch != epoch {
                    return Err(FederationError::FrostProtocol(
                        "persisted GuardianEpochState epoch mismatch".to_string(),
                    ));
                }
                Ok(Some(state))
            }
            None => Ok(None),
        }
    }

    /// Zeroizes sensitive hex key material held in memory.
    pub fn clear_secrets(&mut self) {
        self.key_package_hex.zeroize();
    }
}

/// Complete participant output from a 3-round Feldman VSS DKG execution.
pub struct DkgOutcome {
    /// Per-participant long-lived secret/public key share packages.
    pub key_packages: BTreeMap<Identifier, KeyPackage>,
    /// Shared group verifying package containing every participant share commitment.
    pub public_key_package: PublicKeyPackage,
}

/// Executes a genuine 3-round Feldman VSS distributed key generation across `1..=max_signers`.
pub fn run_dkg_3_rounds<R: RngCore + CryptoRng>(
    min_signers: u16,
    max_signers: u16,
    rng: &mut R,
) -> Result<DkgOutcome, FederationError> {
    if min_signers < 2 || max_signers < min_signers {
        return Err(FederationError::FrostProtocol(
            "FROST DKG requires 2 <= min_signers <= max_signers".to_string(),
        ));
    }

    let mut ids = Vec::with_capacity(usize::from(max_signers));
    for raw_id in 1..=max_signers {
        let id = Identifier::try_from(raw_id)
            .map_err(|e| FederationError::FrostProtocol(e.to_string()))?;
        ids.push(id);
    }

    run_dkg_for_identifiers(min_signers, &ids, rng)
}

/// Executes a genuine 3-round Feldman VSS distributed key generation across arbitrary unique
/// non-zero [`Identifier`]s.
pub fn run_dkg_for_identifiers<R: RngCore + CryptoRng>(
    min_signers: u16,
    ids: &[Identifier],
    rng: &mut R,
) -> Result<DkgOutcome, FederationError> {
    let max_signers = u16::try_from(ids.len()).map_err(|_| {
        FederationError::InvalidConfiguration("FROST committee size exceeds u16::MAX")
    })?;
    if min_signers < 2 || max_signers < min_signers {
        return Err(FederationError::FrostProtocol(
            "FROST DKG requires 2 <= min_signers <= max_signers".to_string(),
        ));
    }
    let unique: BTreeSet<Identifier> = ids.iter().copied().collect();
    if unique.len() != ids.len() {
        return Err(FederationError::FrostProtocol(
            "FROST DKG requires unique participant identifiers".to_string(),
        ));
    }

    // Round 1: each participant runs Feldman commitment + PoK generation.
    let mut r1_secrets: BTreeMap<Identifier, dkg_round1::SecretPackage> = BTreeMap::new();
    let mut r1_packages: BTreeMap<Identifier, dkg_round1::Package> = BTreeMap::new();
    for &id in ids {
        let (sec, pkg) = part1(id, max_signers, min_signers, &mut *rng)
            .map_err(|e| FederationError::FrostProtocol(e.to_string()))?;
        r1_secrets.insert(id, sec);
        r1_packages.insert(id, pkg);
    }

    // Round 2: each participant receives peers' Round-1 packages and emits encrypted/authenticated shares.
    let mut r2_secrets: BTreeMap<Identifier, dkg_round2::SecretPackage> = BTreeMap::new();
    let mut r2_inboxes: BTreeMap<Identifier, BTreeMap<Identifier, dkg_round2::Package>> =
        BTreeMap::new();
    for &id in ids {
        r2_inboxes.insert(id, BTreeMap::new());
    }
    for &sender in ids {
        let sec1 = r1_secrets
            .remove(&sender)
            .ok_or_else(|| FederationError::FrostProtocol("missing r1 secret".to_string()))?;
        let others_r1: BTreeMap<Identifier, dkg_round1::Package> = r1_packages
            .iter()
            .filter(|&(&k, _)| k != sender)
            .map(|(&k, v)| (k, v.clone()))
            .collect();
        let (sec2, pkgs_for_peers) =
            part2(sec1, &others_r1).map_err(|e| FederationError::FrostProtocol(e.to_string()))?;
        r2_secrets.insert(sender, sec2);
        for (recipient, pkg) in pkgs_for_peers {
            if let Some(inbox) = r2_inboxes.get_mut(&recipient) {
                inbox.insert(sender, pkg);
            }
        }
    }

    // Round 3: each participant verifies Feldman commitments & derives KeyPackage + PublicKeyPackage.
    let mut key_packages = BTreeMap::new();
    let mut group_public: Option<PublicKeyPackage> = None;
    for &id in ids {
        let sec2 = r2_secrets
            .get(&id)
            .ok_or_else(|| FederationError::FrostProtocol("missing r2 secret".to_string()))?;
        let others_r1: BTreeMap<Identifier, dkg_round1::Package> = r1_packages
            .iter()
            .filter(|&(&k, _)| k != id)
            .map(|(&k, v)| (k, v.clone()))
            .collect();
        let inbox = r2_inboxes
            .get(&id)
            .ok_or_else(|| FederationError::FrostProtocol("missing r2 inbox".to_string()))?;
        let (key_pkg, pub_pkg) = part3(sec2, &others_r1, inbox)
            .map_err(|e| FederationError::FrostProtocol(e.to_string()))?;
        key_packages.insert(id, key_pkg);
        if group_public.is_none() {
            group_public = Some(pub_pkg);
        }
    }

    let public_key_package = group_public
        .ok_or_else(|| FederationError::FrostProtocol("empty DKG output".to_string()))?;
    Ok(DkgOutcome {
        key_packages,
        public_key_package,
    })
}

/// Independently verifies and aggregates round-two signature shares for `ceremony`.
///
/// Missing committed signers yield [`SigningOutcome::PeerTimeout`] without emitting fraud;
/// invalid cryptographic shares return [`SigningOutcome::CheaterDetected`].
pub fn aggregate_with_independent_verification(
    ceremony: CeremonyKey,
    signing_package: &SigningPackage,
    signature_shares: &BTreeMap<Identifier, SignatureShare>,
    public_key_package: &PublicKeyPackage,
) -> Result<SigningOutcome, FederationError> {
    let expected: BTreeSet<Identifier> = signing_package
        .signing_commitments()
        .keys()
        .copied()
        .collect();
    let timed_out: Vec<Identifier> = expected
        .iter()
        .filter(|id| !signature_shares.contains_key(*id))
        .copied()
        .collect();
    if !timed_out.is_empty() {
        return Ok(SigningOutcome::PeerTimeout { timed_out });
    }

    match aggregate(signing_package, signature_shares, public_key_package) {
        Ok(sig) => Ok(SigningOutcome::Aggregated(sig)),
        Err(err) => {
            if let Some(culprit) = err.culprit() {
                Ok(SigningOutcome::CheaterDetected(
                    SignedFraudProof::FrostRound2Cheater {
                        culprit,
                        ceremony,
                        reason: err.to_string(),
                    },
                ))
            } else {
                Err(FederationError::FrostProtocol(err.to_string()))
            }
        }
    }
}

/// Verifies an encoded group Ed25519 signature strictly (`len == 64`, canonical scalar,
/// small-order point rejection, and FROST group key equation).
pub fn verify_group_signature(
    public_key_package: &PublicKeyPackage,
    message: &[u8],
    sig_bytes: &[u8],
) -> Result<(), FederationError> {
    let arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| FederationError::MalformedSignature)?;

    let frost_sig =
        Signature::deserialize(&arr).map_err(|_| FederationError::MalformedSignature)?;
    public_key_package
        .verifying_key()
        .verify(message, &frost_sig)
        .map_err(|_| FederationError::MalformedSignature)?;

    let vk_bytes_vec = public_key_package
        .verifying_key()
        .serialize()
        .map_err(|e| FederationError::FrostProtocol(e.to_string()))?;
    let vk_bytes: [u8; 32] = vk_bytes_vec
        .try_into()
        .map_err(|_| FederationError::MalformedSignature)?;
    let dalek_vk =
        DalekVerifyingKey::from_bytes(&vk_bytes).map_err(|_| FederationError::MalformedSignature)?;
    let dalek_sig = DalekSignature::from_bytes(&arr);
    dalek_vk
        .verify_strict(message, &dalek_sig)
        .map_err(|_| FederationError::MalformedSignature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::ChaCha20Rng;
    use rand_chacha::rand_core::SeedableRng;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn single_use_nonce_store_evicts_fifo_past_max_pending() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1);
        let dir = std::env::temp_dir().join(format!("capiba_frost_cap_{unique}"));
        let ledger = CustodyLedger::open_with_key(&dir, [0x77_u8; 32]).expect("open custody");
        let mut rng = ChaCha20Rng::from_seed([0x88_u8; 32]);
        let (shares, _) = frost_ed25519::keys::generate_with_dealer(
            3,
            2,
            frost_ed25519::keys::IdentifierList::Default,
            &mut rng,
        )
        .expect("dealer");
        let first_pkg = shares.into_values().next().expect("share");
        let key_pkg = KeyPackage::try_from(first_pkg).expect("keypkg");

        let mut store = SingleUseNonceStore::new();
        for i in 1..=(MAX_PENDING_NONCES as u64 + 10) {
            let key = CeremonyKey {
                assembly_id: [i.to_le_bytes()[0]; 32],
                ucan_cid: [1_u8; 32],
                attempt: i,
            };
            store
                .commit_round1(key, &key_pkg, &ledger, &mut rng)
                .expect("commit");
        }
        assert_eq!(store.pending_count(), MAX_PENDING_NONCES);
        // Oldest keys (1..=10) were FIFO-evicted and cannot be consumed in Round 2.
        let evicted = CeremonyKey {
            assembly_id: [1_u8; 32],
            ucan_cid: [1_u8; 32],
            attempt: 1,
        };
        assert!(!store.nonces.contains_key(&evicted));
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn single_use_nonce_store_bounds_highest_attempt_maps() {
        let mut store = SingleUseNonceStore::new();
        for i in 0..(MAX_TRACKED_ATTEMPTS as u64 + 128) {
            let bytes = i.to_le_bytes();
            let mut aid = [0_u8; 32];
            aid[..8].copy_from_slice(&bytes);
            store.record_local_attempt((aid, [0x22_u8; 32]), i + 1);
            store.record_distributed_attempt((aid, [0x22_u8; 32], 1), i + 1);
        }
        assert_eq!(store.highest_attempt.len(), MAX_TRACKED_ATTEMPTS);
        assert_eq!(store.distributed_highest_attempt.len(), MAX_TRACKED_ATTEMPTS);
        let first_evicted = [0_u8; 32];
        assert!(!store.highest_attempt.contains_key(&(first_evicted, [0x22_u8; 32])));
        assert!(
            !store
                .distributed_highest_attempt
                .contains_key(&(first_evicted, [0x22_u8; 32], 1))
        );
    }

    #[test]
    fn round2_failure_and_r2_refuse_never_burn_spent_ucans() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1);
        let dir = std::env::temp_dir().join(format!("capiba_frost_r2_noburn_{unique}"));
        let ledger = CustodyLedger::open_with_key(&dir, [0x55_u8; 32]).expect("open custody");
        let mut rng = ChaCha20Rng::from_seed([0x66_u8; 32]);
        let dkg = run_dkg_3_rounds(2, 3, &mut rng).expect("dkg");
        let id1 = Identifier::try_from(1_u16).expect("id1");
        let id2 = Identifier::try_from(2_u16).expect("id2");
        let id3 = Identifier::try_from(3_u16).expect("id3");
        let kp1 = dkg.key_packages.get(&id1).expect("kp1");
        let kp2 = dkg.key_packages.get(&id2).expect("kp2");
        let kp3 = dkg.key_packages.get(&id3).expect("kp3");

        let ceremony_id = [0xA1_u8; 32];
        let ceremony = CeremonyKey {
            assembly_id: [0xB2_u8; 32],
            ucan_cid: [0xC3_u8; 32],
            attempt: 1,
        };
        let mut store1 = SingleUseNonceStore::new();
        let mut store2 = SingleUseNonceStore::new();
        let mut store3 = SingleUseNonceStore::new();
        let _c1 = store1
            .commit_distributed_round1(ceremony_id, ceremony, 1, kp1, &ledger, &mut rng)
            .expect("r1 1");
        let c2 = store2
            .commit_distributed_round1(ceremony_id, ceremony, 2, kp2, &ledger, &mut rng)
            .expect("r1 2");
        let c3 = store3
            .commit_distributed_round1(ceremony_id, ceremony, 3, kp3, &ledger, &mut rng)
            .expect("r1 3");

        // SigningPackage omits id1 -> Round 2 for id1 fails WITHOUT burning SPENT_UCANS.
        let mut pkg_map = BTreeMap::new();
        pkg_map.insert(id2, c2);
        pkg_map.insert(id3, c3);
        let pkg_without_1 = SigningPackage::new(pkg_map, b"msg");
        let err = store1
            .consume_and_sign_distributed_round2(
                ceremony_id,
                ceremony,
                1,
                &pkg_without_1,
                kp1,
                &ledger,
            )
            .expect_err("omitted signer must fail round2");
        assert!(matches!(err, FederationError::FrostProtocol(_)));
        assert!(
            !ledger
                .is_ucan_spent(&ceremony.nonce_consumption_id(id1))
                .expect("spent check")
        );
        assert!(!ledger.is_ucan_spent(&ceremony.ucan_cid).expect("ucan check"));

        // Explicit abort_distributed_round2 clears RAM nonce without burning SPENT_UCANS.
        assert!(store2.abort_distributed_round2(ceremony_id, 2));
        assert!(
            !ledger
                .is_ucan_spent(&ceremony.nonce_consumption_id(id2))
                .expect("spent check 2")
        );

        // r2_refuse blocks Round 2 on id3 cleanly without burning SPENT_UCANS.
        ledger.refuse_r2_target(&ceremony.ucan_cid).expect("r2 refuse");
        let err_ref = store3
            .consume_and_sign_distributed_round2(
                ceremony_id,
                ceremony,
                3,
                &pkg_without_1,
                kp3,
                &ledger,
            )
            .expect_err("r2_refuse must block round2");
        assert!(matches!(err_ref, FederationError::ProtocolInvariant(_)));
        assert!(
            !ledger
                .is_ucan_spent(&ceremony.nonce_consumption_id(id3))
                .expect("spent check 3")
        );
        assert!(!ledger.is_ucan_spent(&ceremony.ucan_cid).expect("ucan unspent"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
