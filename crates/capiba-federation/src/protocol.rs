//! Serializable HTTP wire DTOs and verification helpers for Capiba federation.
//!
//! Connects FROST `t-of-n` threshold ceremonies, bitemporal `CustodyLedger` seals,
//! post-quantum `ML-DSA-65` hybrid references, strict `Ed25519` peer announcements,
//! and peaceful zero-lock-in [`ForkManifest`] lineage forks.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use capiba_core::sha256::{sha256, sha256_hex};
use ed25519_dalek::{
    Signature as DalekSignature, Signer as DalekSigner, SigningKey as DalekSigningKey,
    VerifyingKey as DalekVerifyingKey,
};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as PqcSigner, Verifier as PqcVerifier};
use frost_ed25519::round1::SigningCommitments;
use frost_ed25519::round2::SignatureShare;
use frost_ed25519::{Identifier, SigningPackage};
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;
use serde::{Deserialize, Serialize};

use crate::custody::CustodyLedger;
use crate::error::FederationError;
use crate::frost::{
    CeremonyKey, SigningOutcome, SingleUseNonceStore, aggregate_with_independent_verification,
    run_dkg_3_rounds, verify_group_signature,
};
use crate::governance::ForkLocalLineage;
use crate::hyparview::PeerId;

/// Context string matching `capiba-store::pqc::HYBRID_CONTEXT` for FIPS 204 ML-DSA-65 signatures.
pub const CAPIBA_PQC_CONTEXT: &[u8] = b"capiba-pqc-v1";

/// Serializable metadata describing a federated Capiba guardian node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardianNodeInfo {
    /// Stable node identifier slug or peer digest.
    pub node_id: String,
    /// Non-zero 1-based FROST participant identifier.
    pub frost_identifier: u16,
    /// Base HTTP/onion/mesh endpoint URL for federation RPCs.
    pub endpoint_url: String,
    /// Hex-encoded 32-byte Ed25519 verifying key.
    pub ed25519_public_key_hex: String,
    /// Optional hex-encoded FIPS 204 ML-DSA-65 public key for hybrid PQC attestation.
    pub ml_dsa_65_public_key_hex: Option<String>,
    /// Optional territorial jurisdiction / Brazilian UF code.
    pub region_uf: Option<String>,
    /// Whether this guardian is currently active in the signing rotation.
    pub active: bool,
}

/// Wire request initiating or describing a FROST `t-of-n` threshold signing ceremony.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrostCeremonyRequest {
    /// Hex-encoded 32-byte assembly or federation session identifier.
    pub assembly_id_hex: String,
    /// Hex-encoded 32-byte linear capability authorization (`UCAN`) digest.
    pub ucan_cid_hex: String,
    /// Strictly increasing retry attempt index within `(assembly_id, ucan_cid)`.
    pub attempt: u64,
    /// Signing threshold `t` (`2 <= threshold <= total_signers`).
    pub threshold: u16,
    /// Total committee size `n`.
    pub total_signers: u16,
    /// Hex-encoded canonical message payload to be threshold-signed.
    pub message_hex: String,
    /// Participating 1-based FROST signer identifiers.
    pub signer_identifiers: Vec<u16>,
}

impl FrostCeremonyRequest {
    /// Decodes `assembly_id_hex` and `ucan_cid_hex` into a typed [`CeremonyKey`].
    pub fn to_ceremony_key(&self) -> Result<CeremonyKey, FederationError> {
        Ok(CeremonyKey {
            assembly_id: decode_hex_32(&self.assembly_id_hex, "assembly_id_hex")?,
            ucan_cid: decode_hex_32(&self.ucan_cid_hex, "ucan_cid_hex")?,
            attempt: self.attempt,
        })
    }

    /// Decodes `message_hex` into raw payload bytes.
    pub fn decode_message(&self) -> Result<Vec<u8>, FederationError> {
        hex::decode(self.message_hex.trim())
            .map_err(|e| FederationError::InvalidEncoding(format!("message_hex: {e}")))
    }
}

/// Wire result emitted by a FROST `t-of-n` threshold signing ceremony.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrostCeremonyResult {
    /// Hex-encoded 32-byte assembly identifier.
    pub assembly_id_hex: String,
    /// Hex-encoded 32-byte linear `UCAN` identifier.
    pub ucan_cid_hex: String,
    /// Ceremony retry attempt index.
    pub attempt: u64,
    /// Signing threshold `t`.
    pub threshold: u16,
    /// Total DKG committee size `n`.
    pub total_signers: u16,
    /// Outcome status: `"aggregated"`, `"peer_timeout"`, or `"cheater_detected"`.
    pub status: String,
    /// Hex-encoded 32-byte FROST group Ed25519 verifying key.
    pub group_verifying_key_hex: String,
    /// Hex-encoded 64-byte FROST group Ed25519 signature when `status == "aggregated"`.
    pub group_signature_hex: Option<String>,
    /// Participating 1-based signer identifiers.
    pub participating_signers: Vec<u16>,
    /// Signer identifiers that timed out silently (never marked as Byzantine fraud).
    pub timed_out_signers: Vec<u16>,
    /// Objective fraud proof culprit identifier when `status == "cheater_detected"`.
    pub fraud_culprit: Option<u16>,
    /// Objective fraud proof explanation when `status == "cheater_detected"`.
    pub fraud_proof_reason: Option<String>,
    /// Custody `CONTROL_TAPE` sequence sealing this ceremony outcome, if recorded.
    pub custody_control_seq: Option<u64>,
}

/// Federated checkpoint envelope binding a FROST Ed25519 threshold signature,
/// a hybrid ML-DSA-65 signature/reference, and a bitemporal `CustodyLedger` tape sequence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FederatedCheckpointEnvelope {
    /// Unique checkpoint identifier.
    pub checkpoint_id: String,
    /// Territorial scope (`"BR"`, `"PE-2611606"`, etc.).
    pub territory_scope: String,
    /// Hex-encoded 32-byte SHA-256 Merkle root of the checkpointed ledger entries.
    pub merkle_root_hex: String,
    /// Monotonic audit ledger sequence covered by this checkpoint.
    pub ledger_seq: u64,
    /// Bitemporal world validity timestamp (`valid_ts <= tx_ts`).
    pub valid_ts: u64,
    /// Bitemporal archive transaction availability timestamp.
    pub tx_ts: u64,
    /// Sequence number on `CustodyLedger::CONTROL_TAPE` (`>= 1`).
    pub custody_tape_seq: u64,
    /// Hex-encoded 32-byte `HMAC-SHA256` seal hash of the `CONTROL_TAPE` entry.
    pub custody_seal_hash_hex: String,
    /// FROST quorum threshold `t`.
    pub threshold: u16,
    /// FROST committee total `n`.
    pub total_signers: u16,
    /// Hex-encoded 32-byte FROST group Ed25519 verifying key.
    pub frost_group_verifying_key_hex: String,
    /// Hex-encoded 64-byte FROST threshold Ed25519 signature over [`Self::canonical_message`].
    pub frost_group_signature_hex: String,
    /// Hex-encoded 32-byte SHA-256 key fingerprint of the hybrid ML-DSA-65 co-signer.
    pub ml_dsa_65_key_fingerprint_sha256: String,
    /// Hex-encoded ML-DSA-65 signature (full FIPS 204 signature or 32-byte signature ref digest).
    pub ml_dsa_65_signature_hex: String,
    /// Optional hex-encoded FIPS 204 ML-DSA-65 public key for standalone PQC verification.
    pub ml_dsa_65_public_key_hex: Option<String>,
}

impl FederatedCheckpointEnvelope {
    /// Builds the domain-separated canonical byte preimage signed by FROST and ML-DSA-65.
    #[must_use]
    pub fn canonical_message(&self) -> Vec<u8> {
        format!(
            "capiba:federated-checkpoint:v1|{}|{}|{}|{}|{}|{}|{}|{}|{}/{}",
            self.checkpoint_id,
            self.territory_scope,
            self.merkle_root_hex.trim(),
            self.ledger_seq,
            self.valid_ts,
            self.tx_ts,
            self.custody_tape_seq,
            self.custody_seal_hash_hex.trim(),
            self.threshold,
            self.total_signers,
        )
        .into_bytes()
    }

    /// Seals a checkpoint payload in `custody_ledger`, runs a local `threshold`-of-`total` FROST
    /// ceremony over [`Self::canonical_message`], and attaches a deterministic FIPS 204 ML-DSA-65
    /// hybrid signature derived from `pqc_seed`.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_and_sign_local(
        checkpoint_id: impl Into<String>,
        territory_scope: impl Into<String>,
        merkle_root_hex: impl Into<String>,
        ledger_seq: u64,
        valid_ts: u64,
        tx_ts: u64,
        threshold: u16,
        total: u16,
        custody_ledger: &CustodyLedger,
        ceremony_key: CeremonyKey,
        pqc_seed: &[u8; 32],
    ) -> Result<Self, FederationError> {
        if valid_ts > tx_ts {
            return Err(FederationError::ProtocolInvariant(
                "checkpoint valid_ts cannot exceed tx_ts",
            ));
        }
        let checkpoint_id = checkpoint_id.into();
        let territory_scope = territory_scope.into();
        let merkle_root_hex = merkle_root_hex.into();
        let _ = decode_hex_32(&merkle_root_hex, "merkle_root_hex")?;

        let custody_preimage = format!(
            "checkpoint:{checkpoint_id}|scope:{territory_scope}|root:{merkle_root_hex}|seq:{ledger_seq}"
        );
        let tape_rec =
            custody_ledger.append_control(valid_ts, tx_ts, custody_preimage.as_bytes())?;
        let custody_seal_hash_hex = hex::encode(tape_rec.seal_hash);

        let mut env = Self {
            checkpoint_id,
            territory_scope,
            merkle_root_hex,
            ledger_seq,
            valid_ts,
            tx_ts,
            custody_tape_seq: tape_rec.seq,
            custody_seal_hash_hex,
            threshold,
            total_signers: total,
            frost_group_verifying_key_hex: String::new(),
            frost_group_signature_hex: String::new(),
            ml_dsa_65_key_fingerprint_sha256: String::new(),
            ml_dsa_65_signature_hex: String::new(),
            ml_dsa_65_public_key_hex: None,
        };

        let msg = env.canonical_message();
        let ceremony = run_local_quorum_ceremony(
            threshold,
            total,
            &msg,
            custody_ledger,
            ceremony_key,
        )?;
        let frost_sig_hex = ceremony.group_signature_hex.ok_or_else(|| {
            FederationError::FrostProtocol("quorum ceremony did not yield signature".to_string())
        })?;
        env.frost_group_verifying_key_hex = ceremony.group_verifying_key_hex;
        env.frost_group_signature_hex = frost_sig_hex;

        let (pqc_pk, pqc_sk) = ml_dsa_65::KG::keygen_from_seed(pqc_seed);
        let pqc_pk_bytes = pqc_pk.into_bytes();
        let pqc_sig = pqc_sk
            .try_sign(&msg, CAPIBA_PQC_CONTEXT)
            .map_err(|e| FederationError::FrostProtocol(format!("ML-DSA-65 sign failed: {e}")))?;

        env.ml_dsa_65_key_fingerprint_sha256 = sha256_hex(&pqc_pk_bytes);
        env.ml_dsa_65_public_key_hex = Some(hex::encode(pqc_pk_bytes));
        env.ml_dsa_65_signature_hex = hex::encode(pqc_sig);

        verify_federated_checkpoint(&env)?;
        Ok(env)
    }

    /// Serializes this checkpoint envelope to canonical JSON.
    pub fn to_json(&self) -> Result<String, FederationError> {
        serde_json::to_string(self).map_err(|e| FederationError::Serialization(e.to_string()))
    }

    /// Deserializes a [`FederatedCheckpointEnvelope`] from JSON and verifies it strictly.
    pub fn from_json_verified(raw: &str) -> Result<Self, FederationError> {
        let env: Self = serde_json::from_str(raw)
            .map_err(|e| FederationError::Serialization(e.to_string()))?;
        verify_federated_checkpoint(&env)?;
        Ok(env)
    }
}

/// Signed peer announcement for `HyParView` federation discovery, strictly verified under Ed25519.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerAnnouncement {
    /// Hex-encoded 32-byte `HyParView` [`PeerId`].
    pub peer_id_hex: String,
    /// Public or overlay endpoint URL advertised by the peer.
    pub endpoint_url: String,
    /// Monotonic announcement epoch.
    pub epoch: u64,
    /// Optional guardian metadata published by this peer.
    pub guardian_info: Option<GuardianNodeInfo>,
    /// Hex-encoded 32-byte Ed25519 verifying key signing this announcement.
    pub ed25519_public_key_hex: String,
    /// Hex-encoded 64-byte strict Ed25519 signature over [`Self::signing_payload`].
    pub signature_hex: String,
}

impl PeerAnnouncement {
    /// Canonical domain-separated signing payload for strict Ed25519 verification.
    #[must_use]
    pub fn signing_payload(&self) -> Vec<u8> {
        format!(
            "capiba:peer-announcement:v1|{}|{}|{}|{}",
            self.peer_id_hex.trim(),
            self.endpoint_url,
            self.epoch,
            self.ed25519_public_key_hex.trim(),
        )
        .into_bytes()
    }

    /// Creates and strictly signs a [`PeerAnnouncement`] using `signing_key`.
    #[must_use]
    pub fn sign(
        peer_id: PeerId,
        endpoint_url: impl Into<String>,
        epoch: u64,
        guardian_info: Option<GuardianNodeInfo>,
        signing_key: &DalekSigningKey,
    ) -> Self {
        let mut announcement = Self {
            peer_id_hex: hex::encode(peer_id),
            endpoint_url: endpoint_url.into(),
            epoch,
            guardian_info,
            ed25519_public_key_hex: hex::encode(signing_key.verifying_key().to_bytes()),
            signature_hex: String::new(),
        };
        let payload = announcement.signing_payload();
        let sig = signing_key.sign(&payload);
        announcement.signature_hex = hex::encode(sig.to_bytes());
        announcement
    }

    /// Strictly verifies `ed25519_public_key_hex` + `signature_hex` (`verify_strict`),
    /// returning the validated 32-byte [`PeerId`].
    pub fn verify_strict(&self) -> Result<PeerId, FederationError> {
        if self.endpoint_url.trim().is_empty() {
            return Err(FederationError::ProtocolInvariant(
                "peer announcement endpoint_url cannot be empty",
            ));
        }
        let peer_id = decode_hex_32(&self.peer_id_hex, "peer_id_hex")?;
        verify_ed25519_strict_hex(
            &self.ed25519_public_key_hex,
            &self.signing_payload(),
            &self.signature_hex,
        )?;
        Ok(peer_id)
    }
}

/// Signed peaceful lineage fork manifest (`ForkLocalLineage`) guaranteeing zero-lock-in exit
/// with preserved archival continuity and zero Byzantine sanctions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForkManifest {
    /// Human-readable fork identifier.
    pub fork_id: String,
    /// Hex-encoded 32-byte target lineage/directive identifier refused via `r2-refuse`.
    pub target_id_hex: String,
    /// Hex-encoded 32-byte SHA-256 Merkle root of the parent ledger before forking.
    pub parent_merkle_root_hex: String,
    /// Parent `CustodyLedger` sequence anchored by this fork.
    pub parent_custody_seq: u64,
    /// Hex-encoded 32-byte `CustodyLedger` seal hash at `parent_custody_seq`.
    pub parent_custody_seal_hash_hex: String,
    /// Epoch in which the peaceful fork is declared.
    pub epoch: u64,
    /// Non-empty constitutional/technical rationale for peaceful exit.
    pub reason: String,
    /// Must be `true` (*Philoctetes* non-discounting guarantee: `delta = 0`).
    pub delta_status_zero: bool,
    /// Hex-encoded 32-byte Ed25519 verifying key of the fork declarant.
    pub issuer_ed25519_public_key_hex: String,
    /// Hex-encoded 64-byte strict Ed25519 signature over [`Self::signing_payload`].
    pub signature_hex: String,
    /// Optional hex-encoded FIPS 204 ML-DSA-65 public key.
    pub ml_dsa_65_public_key_hex: Option<String>,
    /// Optional hex-encoded FIPS 204 ML-DSA-65 signature over [`Self::signing_payload`].
    pub ml_dsa_65_signature_hex: Option<String>,
}

impl ForkManifest {
    /// Canonical domain-separated signing payload for [`ForkManifest`].
    #[must_use]
    pub fn signing_payload(&self) -> Vec<u8> {
        format!(
            "capiba:fork-manifest:v1|{}|{}|{}|{}|{}|{}|{}|{}",
            self.fork_id,
            self.target_id_hex.trim(),
            self.parent_merkle_root_hex.trim(),
            self.parent_custody_seq,
            self.parent_custody_seal_hash_hex.trim(),
            self.epoch,
            self.delta_status_zero,
            self.reason,
        )
        .into_bytes()
    }

    /// Constructs and signs a peaceful [`ForkManifest`] with Ed25519 (and optional ML-DSA-65).
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        fork_id: impl Into<String>,
        target_id: [u8; 32],
        parent_merkle_root_hex: impl Into<String>,
        parent_custody_seq: u64,
        parent_custody_seal_hash: [u8; 32],
        epoch: u64,
        reason: impl Into<String>,
        signing_key: &DalekSigningKey,
        pqc_seed: Option<&[u8; 32]>,
    ) -> Result<Self, FederationError> {
        let mut manifest = Self {
            fork_id: fork_id.into(),
            target_id_hex: hex::encode(target_id),
            parent_merkle_root_hex: parent_merkle_root_hex.into(),
            parent_custody_seq,
            parent_custody_seal_hash_hex: hex::encode(parent_custody_seal_hash),
            epoch,
            reason: reason.into(),
            delta_status_zero: true,
            issuer_ed25519_public_key_hex: hex::encode(signing_key.verifying_key().to_bytes()),
            signature_hex: String::new(),
            ml_dsa_65_public_key_hex: None,
            ml_dsa_65_signature_hex: None,
        };
        if manifest.fork_id.trim().is_empty() || manifest.reason.trim().is_empty() {
            return Err(FederationError::ProtocolInvariant(
                "fork_id and reason must be non-empty",
            ));
        }
        let _ = decode_hex_32(&manifest.parent_merkle_root_hex, "parent_merkle_root_hex")?;

        let payload = manifest.signing_payload();
        manifest.signature_hex = hex::encode(signing_key.sign(&payload).to_bytes());

        if let Some(seed) = pqc_seed {
            let (pqc_pk, pqc_sk) = ml_dsa_65::KG::keygen_from_seed(seed);
            let pqc_sig = pqc_sk.try_sign(&payload, CAPIBA_PQC_CONTEXT).map_err(|e| {
                FederationError::FrostProtocol(format!("ML-DSA-65 fork sign failed: {e}"))
            })?;
            manifest.ml_dsa_65_public_key_hex = Some(hex::encode(pqc_pk.into_bytes()));
            manifest.ml_dsa_65_signature_hex = Some(hex::encode(pqc_sig));
        }
        Ok(manifest)
    }

    /// Strictly verifies invariants, Ed25519 signature, and optional ML-DSA-65 signature,
    /// returning the parsed 32-byte `target_id`.
    pub fn verify(&self) -> Result<[u8; 32], FederationError> {
        if !self.delta_status_zero {
            return Err(FederationError::LeaseViolation(
                "fork manifest requires delta_status_zero=true",
            ));
        }
        if self.fork_id.trim().is_empty() || self.reason.trim().is_empty() {
            return Err(FederationError::ProtocolInvariant(
                "fork_id and reason must be non-empty",
            ));
        }
        let target_id = decode_hex_32(&self.target_id_hex, "target_id_hex")?;
        let _ = decode_hex_32(&self.parent_merkle_root_hex, "parent_merkle_root_hex")?;
        let _ = decode_hex_32(
            &self.parent_custody_seal_hash_hex,
            "parent_custody_seal_hash_hex",
        )?;

        let payload = self.signing_payload();
        verify_ed25519_strict_hex(
            &self.issuer_ed25519_public_key_hex,
            &payload,
            &self.signature_hex,
        )?;

        match (&self.ml_dsa_65_public_key_hex, &self.ml_dsa_65_signature_hex) {
            (Some(pk_hex), Some(sig_hex)) => {
                verify_ml_dsa_65_hex(pk_hex, &payload, sig_hex)?;
            }
            (None, None) => {}
            _ => {
                return Err(FederationError::PqcVerification(
                    "partial ML-DSA-65 fields on ForkManifest",
                ));
            }
        }
        Ok(target_id)
    }

    /// Verifies this manifest and persists a peaceful `r2-refuse` entry in `ledger`
    /// without consuming any `SPENT_UCANS` linear authorization token.
    pub fn apply_peaceful_refusal(&self, ledger: &CustodyLedger) -> Result<[u8; 32], FederationError> {
        let target_id = self.verify()?;
        ForkLocalLineage::r2_refuse(ledger, &target_id)?;
        Ok(target_id)
    }

    /// Serializes this peaceful fork manifest to JSON.
    pub fn to_json(&self) -> Result<String, FederationError> {
        serde_json::to_string(self).map_err(|e| FederationError::Serialization(e.to_string()))
    }

    /// Deserializes a [`ForkManifest`] from JSON and verifies its signatures and invariants.
    pub fn from_json_verified(raw: &str) -> Result<Self, FederationError> {
        let manifest: Self = serde_json::from_str(raw)
            .map_err(|e| FederationError::Serialization(e.to_string()))?;
        let _ = manifest.verify()?;
        Ok(manifest)
    }
}

/// Executes a full local `threshold`-of-`total` FROST ceremony (3-round DKG + 2-round signing)
/// bound to `ceremony_key` and `custody_ledger`, rejecting replays and recording an immutable
/// `CONTROL_TAPE` custody entry on success.
pub fn run_local_quorum_ceremony(
    threshold: u16,
    total: u16,
    message: &[u8],
    custody_ledger: &CustodyLedger,
    ceremony_key: CeremonyKey,
) -> Result<FrostCeremonyResult, FederationError> {
    if threshold < 2 || total < threshold {
        return Err(FederationError::FrostProtocol(
            "run_local_quorum_ceremony requires 2 <= threshold <= total".to_string(),
        ));
    }

    let mut rng = ChaCha20Rng::from_entropy();
    let dkg = run_dkg_3_rounds(threshold, total, &mut rng)?;

    let mut signer_ids = Vec::with_capacity(usize::from(threshold));
    for raw in 1..=threshold {
        let id = Identifier::try_from(raw)
            .map_err(|e| FederationError::FrostProtocol(e.to_string()))?;
        signer_ids.push(id);
    }

    let mut stores: BTreeMap<Identifier, SingleUseNonceStore> = BTreeMap::new();
    let mut commitments: BTreeMap<Identifier, SigningCommitments> = BTreeMap::new();
    for &id in &signer_ids {
        let mut store = SingleUseNonceStore::new();
        let pkg = dkg
            .key_packages
            .get(&id)
            .ok_or_else(|| FederationError::FrostProtocol("missing DKG key package".to_string()))?;
        let comm = store.commit_round1(ceremony_key, pkg, custody_ledger, &mut rng)?;
        stores.insert(id, store);
        commitments.insert(id, comm);
    }

    let signing_package = SigningPackage::new(commitments, message);
    let mut shares: BTreeMap<Identifier, SignatureShare> = BTreeMap::new();
    for &id in &signer_ids {
        let store = stores
            .get_mut(&id)
            .ok_or_else(|| FederationError::FrostProtocol("missing nonce store".to_string()))?;
        let pkg = dkg
            .key_packages
            .get(&id)
            .ok_or_else(|| FederationError::FrostProtocol("missing DKG key package".to_string()))?;
        let share = store.consume_and_sign_round2(ceremony_key, &signing_package, pkg, custody_ledger)?;
        shares.insert(id, share);
    }

    let vk_bytes = dkg
        .public_key_package
        .verifying_key()
        .serialize()
        .map_err(|e| FederationError::FrostProtocol(e.to_string()))?;
    let group_verifying_key_hex = hex::encode(&vk_bytes);
    let participating_signers: Vec<u16> = (1..=threshold).collect();

    let outcome = aggregate_with_independent_verification(
        ceremony_key,
        &signing_package,
        &shares,
        &dkg.public_key_package,
    )?;

    match outcome {
        SigningOutcome::Aggregated(sig) => {
            let sig_bytes = sig
                .serialize()
                .map_err(|e| FederationError::FrostProtocol(e.to_string()))?;
            verify_group_signature(&dkg.public_key_package, message, &sig_bytes)?;

            let now_ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let mut custody_payload = Vec::with_capacity(32 + sig_bytes.len());
            custody_payload.extend_from_slice(sha256(message).as_slice());
            custody_payload.extend_from_slice(&sig_bytes);
            let control_rec = custody_ledger.append_control(now_ts, now_ts, &custody_payload)?;

            Ok(FrostCeremonyResult {
                assembly_id_hex: hex::encode(ceremony_key.assembly_id),
                ucan_cid_hex: hex::encode(ceremony_key.ucan_cid),
                attempt: ceremony_key.attempt,
                threshold,
                total_signers: total,
                status: String::from("aggregated"),
                group_verifying_key_hex,
                group_signature_hex: Some(hex::encode(&sig_bytes)),
                participating_signers,
                timed_out_signers: Vec::new(),
                fraud_culprit: None,
                fraud_proof_reason: None,
                custody_control_seq: Some(control_rec.seq),
            })
        }
        SigningOutcome::PeerTimeout { timed_out } => Ok(FrostCeremonyResult {
            assembly_id_hex: hex::encode(ceremony_key.assembly_id),
            ucan_cid_hex: hex::encode(ceremony_key.ucan_cid),
            attempt: ceremony_key.attempt,
            threshold,
            total_signers: total,
            status: String::from("peer_timeout"),
            group_verifying_key_hex,
            group_signature_hex: None,
            participating_signers,
            timed_out_signers: timed_out
                .into_iter()
                .filter_map(|id| identifier_to_u16(&id))
                .collect(),
            fraud_culprit: None,
            fraud_proof_reason: None,
            custody_control_seq: None,
        }),
        SigningOutcome::CheaterDetected(proof) => {
            let (fraud_culprit, fraud_proof_reason) = match proof {
                crate::frost::SignedFraudProof::DkgCheater { culprit, reason } => {
                    (culprit.and_then(|id| identifier_to_u16(&id)), Some(reason))
                }
                crate::frost::SignedFraudProof::FrostRound2Cheater {
                    culprit, reason, ..
                } => (identifier_to_u16(&culprit), Some(reason)),
            };
            Ok(FrostCeremonyResult {
                assembly_id_hex: hex::encode(ceremony_key.assembly_id),
                ucan_cid_hex: hex::encode(ceremony_key.ucan_cid),
                attempt: ceremony_key.attempt,
                threshold,
                total_signers: total,
                status: String::from("cheater_detected"),
                group_verifying_key_hex,
                group_signature_hex: None,
                participating_signers,
                timed_out_signers: Vec::new(),
                fraud_culprit,
                fraud_proof_reason,
                custody_control_seq: None,
            })
        }
    }
}

/// Strictly verifies a [`FederatedCheckpointEnvelope`]:
/// - bitemporal ordering (`valid_ts <= tx_ts`), positive custody sequence & quorum bounds
/// - 32-byte hex formats for `merkle_root_hex`, `custody_seal_hash_hex`, `ml_dsa_65_key_fingerprint_sha256`
/// - strict Ed25519 verification (`verify_strict`) of the FROST threshold group signature
/// - ML-DSA-65 signature reference format and, if `ml_dsa_65_public_key_hex` is supplied, full
///   FIPS 204 ML-DSA-65 cryptographic verification against [`FederatedCheckpointEnvelope::canonical_message`].
pub fn verify_federated_checkpoint(
    envelope: &FederatedCheckpointEnvelope,
) -> Result<(), FederationError> {
    if envelope.checkpoint_id.trim().is_empty() || envelope.territory_scope.trim().is_empty() {
        return Err(FederationError::ProtocolInvariant(
            "checkpoint_id and territory_scope must be non-empty",
        ));
    }
    if envelope.valid_ts > envelope.tx_ts {
        return Err(FederationError::ProtocolInvariant(
            "invalid bitemporal checkpoint order: valid_ts > tx_ts",
        ));
    }
    if envelope.custody_tape_seq == 0 {
        return Err(FederationError::ProtocolInvariant(
            "custody_tape_seq must be >= 1",
        ));
    }
    if envelope.threshold < 2 || envelope.total_signers < envelope.threshold {
        return Err(FederationError::ProtocolInvariant(
            "checkpoint threshold requires 2 <= threshold <= total_signers",
        ));
    }

    let _ = decode_hex_32(&envelope.merkle_root_hex, "merkle_root_hex")?;
    let _ = decode_hex_32(&envelope.custody_seal_hash_hex, "custody_seal_hash_hex")?;
    let _ = decode_hex_32(
        &envelope.ml_dsa_65_key_fingerprint_sha256,
        "ml_dsa_65_key_fingerprint_sha256",
    )?;

    let canonical = envelope.canonical_message();
    verify_ed25519_strict_hex(
        &envelope.frost_group_verifying_key_hex,
        &canonical,
        &envelope.frost_group_signature_hex,
    )?;

    if let Some(pk_hex) = &envelope.ml_dsa_65_public_key_hex {
        let pk_bytes = hex::decode(pk_hex.trim())
            .map_err(|e| FederationError::InvalidEncoding(format!("ml_dsa_65_public_key_hex: {e}")))?;
        if sha256_hex(&pk_bytes) != envelope.ml_dsa_65_key_fingerprint_sha256.trim() {
            return Err(FederationError::PqcVerification(
                "ML-DSA-65 public key fingerprint mismatch",
            ));
        }
        verify_ml_dsa_65_hex(pk_hex, &canonical, &envelope.ml_dsa_65_signature_hex)?;
    } else {
        let sig_bytes = hex::decode(envelope.ml_dsa_65_signature_hex.trim()).map_err(|e| {
            FederationError::InvalidEncoding(format!("ml_dsa_65_signature_hex: {e}"))
        })?;
        if sig_bytes.len() != 32 && sig_bytes.len() != ml_dsa_65::SIG_LEN {
            return Err(FederationError::PqcVerification(
                "ML-DSA-65 signature/ref must be 32-byte digest or full FIPS 204 signature",
            ));
        }
    }

    Ok(())
}

fn verify_ed25519_strict_hex(
    pubkey_hex: &str,
    message: &[u8],
    sig_hex: &str,
) -> Result<(), FederationError> {
    let pk_arr = decode_hex_32(pubkey_hex, "ed25519_public_key_hex")?;
    let vk =
        DalekVerifyingKey::from_bytes(&pk_arr).map_err(|_| FederationError::MalformedSignature)?;
    let sig_arr = decode_hex_64(sig_hex, "ed25519_signature_hex")?;
    let sig = DalekSignature::from_bytes(&sig_arr);
    vk.verify_strict(message, &sig)
        .map_err(|_| FederationError::MalformedSignature)
}

fn verify_ml_dsa_65_hex(
    pubkey_hex: &str,
    message: &[u8],
    sig_hex: &str,
) -> Result<(), FederationError> {
    let pk_vec = hex::decode(pubkey_hex.trim())
        .map_err(|e| FederationError::InvalidEncoding(format!("ml_dsa_65_public_key_hex: {e}")))?;
    let pk_arr: [u8; ml_dsa_65::PK_LEN] = pk_vec
        .try_into()
        .map_err(|_| FederationError::PqcVerification("invalid ML-DSA-65 public key length"))?;
    let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
        .map_err(|_| FederationError::PqcVerification("malformed ML-DSA-65 public key"))?;

    let sig_vec = hex::decode(sig_hex.trim())
        .map_err(|e| FederationError::InvalidEncoding(format!("ml_dsa_65_signature_hex: {e}")))?;
    let sig_arr: [u8; ml_dsa_65::SIG_LEN] = sig_vec
        .try_into()
        .map_err(|_| FederationError::PqcVerification("invalid ML-DSA-65 signature length"))?;

    if !pk.verify(message, &sig_arr, CAPIBA_PQC_CONTEXT) {
        return Err(FederationError::PqcVerification(
            "ML-DSA-65 signature verification failed",
        ));
    }
    Ok(())
}

fn decode_hex_32(hex_str: &str, field: &str) -> Result<[u8; 32], FederationError> {
    let raw = hex::decode(hex_str.trim())
        .map_err(|e| FederationError::InvalidEncoding(format!("{field}: {e}")))?;
    raw.try_into()
        .map_err(|_| FederationError::InvalidEncoding(format!("{field} must be 32 bytes")))
}

fn decode_hex_64(hex_str: &str, field: &str) -> Result<[u8; 64], FederationError> {
    let raw = hex::decode(hex_str.trim())
        .map_err(|e| FederationError::InvalidEncoding(format!("{field}: {e}")))?;
    raw.try_into()
        .map_err(|_| FederationError::InvalidEncoding(format!("{field} must be 64 bytes")))
}

fn identifier_to_u16(id: &Identifier) -> Option<u16> {
    let bytes = id.serialize();
    // frost-ed25519 serializes scalars in little-endian 32-byte form for small integer IDs.
    if bytes.len() == 32 && bytes[2..].iter().all(|&b| b == 0) {
        Some(u16::from_le_bytes([bytes[0], bytes[1]]))
    } else {
        None
    }
}
