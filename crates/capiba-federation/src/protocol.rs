//! Serializable HTTP wire DTOs and verification helpers for Capiba federation.
//!
//! Connects FROST `t-of-n` threshold ceremonies, bitemporal `CustodyLedger` seals,
//! post-quantum `ML-DSA-65` hybrid references, strict `Ed25519` peer announcements,
//! and peaceful zero-lock-in [`ForkManifest`] lineage forks.

use std::collections::{BTreeMap, BTreeSet};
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
use zeroize::Zeroize;

use crate::custody::CustodyLedger;
use crate::error::FederationError;
use crate::frost::{
    CeremonyKey, GuardianEpochState, SigningOutcome, SingleUseNonceStore,
    aggregate_with_independent_verification, run_dkg_3_rounds, run_dkg_for_identifiers,
    verify_group_signature,
};
use crate::governance::ForkLocalLineage;
use crate::hyparview::PeerId;
use crate::quotas::{
    CheckpointGovernanceKind, CheckpointQuotaAttestation, FROST_QUOTA_COMMITTEE_SIZE,
    FROST_QUOTA_THRESHOLD, QuotaCommitteeRoster, QuorumEvaluationSummary,
    verify_quota_attestation_anchors,
};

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
    /// Optional §8.2 SHA-256 root digest of the 20-seat DKG committee (`dkg_committee_root_sha256`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dkg_committee_root_sha256: Option<String>,
    /// Optional §8.2 SHA-256 digest of the committee geopolitical & diversity quotas (`committee_quota_sha256`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committee_quota_sha256: Option<String>,
    /// Optional §8.2 committee roster and signer-quorum attestation verified by `verify_federated_checkpoint`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_attestation: Option<CheckpointQuotaAttestation>,
}

impl FederatedCheckpointEnvelope {
    /// Builds the domain-separated canonical byte preimage signed by FROST and ML-DSA-65.
    #[must_use]
    pub fn canonical_message(&self) -> Vec<u8> {
        let base = format!(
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
        );
        let Some(att) = &self.quota_attestation else {
            return base.into_bytes();
        };
        let dkg_root = self
            .dkg_committee_root_sha256
            .as_deref()
            .map(str::trim)
            .unwrap_or("");
        let quota_sha = self
            .committee_quota_sha256
            .as_deref()
            .map(str::trim)
            .unwrap_or("");
        let kind_tag = match att.checkpoint_kind {
            CheckpointGovernanceKind::Routine => String::from("routine"),
            CheckpointGovernanceKind::PolicyParamEpoch {
                policy_param_epoch,
                public_window_days,
            } => format!("policy:{policy_param_epoch}:{public_window_days}"),
        };
        let signers_csv = att
            .participating_signers
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let subs_csv = att
            .intra_macroregion_substitutions
            .iter()
            .map(|(p, a)| format!("{p}->{a}"))
            .collect::<Vec<_>>()
            .join(",");
        format!("{base}|quota:{dkg_root}|{quota_sha}|{kind_tag}|{signers_csv}|{subs_csv}")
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
            dkg_committee_root_sha256: None,
            committee_quota_sha256: None,
            quota_attestation: None,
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

    /// Seals a §8.2 `12-of-20` federated checkpoint in `custody_ledger`, validates `committee`
    /// geopolitical/diversity/anti-Sybil quotas, runs a genuine `12-of-20` FROST DKG + Round-1/2
    /// ceremony over `participating_signers` (including intra-macroregion `substitutions`),
    /// anchors `dkg_committee_root_sha256` and `committee_quota_sha256`, and verifies the
    /// combined quorum and signatures.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_and_sign_with_quota(
        checkpoint_id: impl Into<String>,
        territory_scope: impl Into<String>,
        merkle_root_hex: impl Into<String>,
        ledger_seq: u64,
        valid_ts: u64,
        tx_ts: u64,
        committee: &QuotaCommitteeRoster,
        participating_signers: &[u16],
        intra_macroregion_substitutions: &[(u16, u16)],
        checkpoint_kind: CheckpointGovernanceKind,
        custody_ledger: &CustodyLedger,
        ceremony_key: CeremonyKey,
        pqc_seed: &[u8; 32],
    ) -> Result<Self, FederationError> {
        if valid_ts > tx_ts {
            return Err(FederationError::ProtocolInvariant(
                "checkpoint valid_ts cannot exceed tx_ts",
            ));
        }
        committee.validate()?;
        let _ = committee.evaluate_signing_quorum(
            participating_signers,
            intra_macroregion_substitutions,
            checkpoint_kind,
        )?;

        let checkpoint_id = checkpoint_id.into();
        let territory_scope = territory_scope.into();
        let merkle_root_hex = merkle_root_hex.into();
        let _ = decode_hex_32(&merkle_root_hex, "merkle_root_hex")?;

        let mut all_ids = Vec::with_capacity(committee.seats.len());
        let mut sorted_seats = committee.seats.clone();
        sorted_seats.sort_by_key(|s| s.guardian.frost_identifier);
        for seat in &sorted_seats {
            all_ids.push(
                Identifier::try_from(seat.guardian.frost_identifier)
                    .map_err(|e| FederationError::FrostProtocol(e.to_string()))?,
            );
        }

        let mut rng = ChaCha20Rng::from_entropy();
        let dkg = run_dkg_for_identifiers(FROST_QUOTA_THRESHOLD, &all_ids, &mut rng)?;
        let vk_bytes = dkg
            .public_key_package
            .verifying_key()
            .serialize()
            .map_err(|e| FederationError::FrostProtocol(e.to_string()))?;
        let group_verifying_key_hex = hex::encode(&vk_bytes);

        let dkg_committee_root_sha256 =
            committee.dkg_committee_root_sha256(&group_verifying_key_hex)?;
        let committee_quota_sha256 = committee.committee_quota_sha256()?;

        let custody_preimage = format!(
            "checkpoint:{checkpoint_id}|scope:{territory_scope}|root:{merkle_root_hex}|seq:{ledger_seq}|dkg_root:{dkg_committee_root_sha256}|quota:{committee_quota_sha256}"
        );
        let tape_rec =
            custody_ledger.append_control(valid_ts, tx_ts, custody_preimage.as_bytes())?;

        let mut env = Self {
            checkpoint_id,
            territory_scope,
            merkle_root_hex,
            ledger_seq,
            valid_ts,
            tx_ts,
            custody_tape_seq: tape_rec.seq,
            custody_seal_hash_hex: hex::encode(tape_rec.seal_hash),
            threshold: FROST_QUOTA_THRESHOLD,
            total_signers: u16::try_from(FROST_QUOTA_COMMITTEE_SIZE)
                .map_err(|_| FederationError::InvalidConfiguration("committee size overflow"))?,
            frost_group_verifying_key_hex: group_verifying_key_hex,
            frost_group_signature_hex: String::new(),
            ml_dsa_65_key_fingerprint_sha256: String::new(),
            ml_dsa_65_signature_hex: String::new(),
            ml_dsa_65_public_key_hex: None,
            dkg_committee_root_sha256: Some(dkg_committee_root_sha256),
            committee_quota_sha256: Some(committee_quota_sha256),
            quota_attestation: Some(CheckpointQuotaAttestation {
                committee: committee.clone(),
                participating_signers: participating_signers.to_vec(),
                intra_macroregion_substitutions: intra_macroregion_substitutions.to_vec(),
                checkpoint_kind,
            }),
        };

        let msg = env.canonical_message();
        let mut signer_ids = Vec::with_capacity(participating_signers.len());
        for &raw in participating_signers {
            signer_ids.push(
                Identifier::try_from(raw)
                    .map_err(|e| FederationError::FrostProtocol(e.to_string()))?,
            );
        }

        let mut stores = BTreeMap::new();
        let mut commitments = BTreeMap::new();
        for &id in &signer_ids {
            let mut store = SingleUseNonceStore::new();
            let pkg = dkg.key_packages.get(&id).ok_or_else(|| {
                FederationError::FrostProtocol("missing DKG key package for quota signer".to_string())
            })?;
            let comm = store.commit_round1(ceremony_key, pkg, custody_ledger, &mut rng)?;
            stores.insert(id, store);
            commitments.insert(id, comm);
        }

        let signing_package = SigningPackage::new(commitments, &msg);
        let mut shares = BTreeMap::new();
        for &id in &signer_ids {
            let store = stores
                .get_mut(&id)
                .ok_or_else(|| FederationError::FrostProtocol("missing nonce store".to_string()))?;
            let pkg = dkg.key_packages.get(&id).ok_or_else(|| {
                FederationError::FrostProtocol("missing DKG key package for quota signer".to_string())
            })?;
            let share = store.consume_and_sign_round2(
                ceremony_key,
                &signing_package,
                pkg,
                custody_ledger,
            )?;
            shares.insert(id, share);
        }

        let outcome = aggregate_with_independent_verification(
            ceremony_key,
            &signing_package,
            &shares,
            &dkg.public_key_package,
        )?;
        let sig = match outcome {
            SigningOutcome::Aggregated(sig) => sig,
            SigningOutcome::PeerTimeout { timed_out } => {
                return Err(FederationError::FrostProtocol(format!(
                    "FROST quota ceremony timed out: {timed_out:?}"
                )));
            }
            SigningOutcome::CheaterDetected(proof) => {
                return Err(FederationError::FrostProtocol(format!(
                    "FROST quota ceremony fraud detected: {proof:?}"
                )));
            }
        };
        let sig_bytes = sig
            .serialize()
            .map_err(|e| FederationError::FrostProtocol(e.to_string()))?;
        verify_group_signature(&dkg.public_key_package, &msg, &sig_bytes)?;
        env.frost_group_signature_hex = hex::encode(sig_bytes);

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

    /// Verifies this checkpoint envelope and confirms its anchored `dkg_committee_root_sha256` and
    /// `committee_quota_sha256` match an externally trusted `expected_committee`.
    pub fn verify_against_committee(
        &self,
        expected_committee: &QuotaCommitteeRoster,
    ) -> Result<QuorumEvaluationSummary, FederationError> {
        verify_federated_checkpoint(self)?;
        let expected_dkg_root =
            expected_committee.dkg_committee_root_sha256(&self.frost_group_verifying_key_hex)?;
        let expected_quota_sha = expected_committee.committee_quota_sha256()?;
        let Some(att) = &self.quota_attestation else {
            return Err(FederationError::ProtocolInvariant(
                "checkpoint missing quota_attestation",
            ));
        };
        let Some(dkg_root) = &self.dkg_committee_root_sha256 else {
            return Err(FederationError::ProtocolInvariant(
                "checkpoint missing dkg_committee_root_sha256",
            ));
        };
        let Some(quota_sha) = &self.committee_quota_sha256 else {
            return Err(FederationError::ProtocolInvariant(
                "checkpoint missing committee_quota_sha256",
            ));
        };
        if !capiba_core::sha256::ct_eq(
            &decode_hex_32(dkg_root, "dkg_committee_root_sha256")?,
            &decode_hex_32(&expected_dkg_root, "expected_dkg_committee_root_sha256")?,
        ) {
            return Err(FederationError::ProtocolInvariant(
                "checkpoint dkg_committee_root_sha256 disagrees with trusted committee",
            ));
        }
        if !capiba_core::sha256::ct_eq(
            &decode_hex_32(quota_sha, "committee_quota_sha256")?,
            &decode_hex_32(&expected_quota_sha, "expected_committee_quota_sha256")?,
        ) {
            return Err(FederationError::ProtocolInvariant(
                "checkpoint committee_quota_sha256 disagrees with trusted committee",
            ));
        }
        verify_quota_attestation_anchors(
            att,
            dkg_root,
            quota_sha,
            &self.frost_group_verifying_key_hex,
        )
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

    let has_any_quota_field = envelope.dkg_committee_root_sha256.is_some()
        || envelope.committee_quota_sha256.is_some()
        || envelope.quota_attestation.is_some();
    let is_quota_committee_size = envelope.threshold == FROST_QUOTA_THRESHOLD
        && usize::from(envelope.total_signers) == FROST_QUOTA_COMMITTEE_SIZE;

    if has_any_quota_field || is_quota_committee_size {
        let dkg_root = envelope.dkg_committee_root_sha256.as_deref().ok_or(
            FederationError::ProtocolInvariant(
                "12-of-20 federated checkpoint requires dkg_committee_root_sha256 anchor",
            ),
        )?;
        let quota_sha = envelope.committee_quota_sha256.as_deref().ok_or(
            FederationError::ProtocolInvariant(
                "12-of-20 federated checkpoint requires committee_quota_sha256 anchor",
            ),
        )?;
        let attestation = envelope.quota_attestation.as_ref().ok_or(
            FederationError::ProtocolInvariant(
                "12-of-20 federated checkpoint requires quota_attestation",
            ),
        )?;
        if envelope.threshold != FROST_QUOTA_THRESHOLD
            || usize::from(envelope.total_signers) != FROST_QUOTA_COMMITTEE_SIZE
        {
            return Err(FederationError::ProtocolInvariant(
                "quota-anchored federated checkpoint requires threshold=12 and total_signers=20",
            ));
        }
        let _ = verify_quota_attestation_anchors(
            attestation,
            dkg_root,
            quota_sha,
            &envelope.frost_group_verifying_key_hex,
        )?;
    }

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

/// Result of an epoch-scoped distributed key generation ceremony containing the committee's
/// shared public package and each guardian's [`GuardianEpochState`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistributedDkgResult {
    /// Epoch number for which keys were generated.
    pub epoch: u64,
    /// Threshold `t` (`2 <= threshold <= total_signers`).
    pub threshold: u16,
    /// Total committee size `n`.
    pub total_signers: u16,
    /// Hex-encoded 32-byte FROST group Ed25519 verifying key.
    pub group_verifying_key_hex: String,
    /// Hex-encoded serialized shared `PublicKeyPackage`.
    pub public_key_package_hex: String,
    /// Authorized guardians for this epoch (sorted by `frost_identifier`).
    pub guardians: Vec<GuardianNodeInfo>,
    /// Per-guardian epoch key states ready for sealed persistence in `GUARDIAN_EPOCH_KEYS`.
    pub per_guardian_states: BTreeMap<u16, GuardianEpochState>,
}

impl DistributedDkgResult {
    /// Persists the [`GuardianEpochState`] for `guardian_id` into `custody_ledger`.
    pub fn persist_guardian_epoch(
        &self,
        custody_ledger: &CustodyLedger,
        guardian_id: u16,
    ) -> Result<(), FederationError> {
        let state = self
            .per_guardian_states
            .get(&guardian_id)
            .ok_or_else(|| {
                FederationError::FrostProtocol(format!(
                    "guardian_id {guardian_id} not present in DKG epoch {}",
                    self.epoch
                ))
            })?;
        state.save_to_custody(custody_ledger)
    }
}

/// Runs a 3-round Feldman VSS DKG ceremony for `epoch` across `guardians`, validates every
/// guardian's ML-DSA-65 public key, and optionally persists `local_guardian_id`'s sealed
/// [`GuardianEpochState`] into `custody_ledger` (`GUARDIAN_EPOCH_KEYS`).
pub fn run_distributed_dkg_epoch(
    epoch: u64,
    threshold: u16,
    guardians: &[GuardianNodeInfo],
    local_guardian_id: Option<u16>,
    custody_ledger: Option<&CustodyLedger>,
    deterministic_seed: Option<[u8; 32]>,
) -> Result<DistributedDkgResult, FederationError> {
    let total_signers = u16::try_from(guardians.len()).map_err(|_| {
        FederationError::InvalidConfiguration("guardian committee size exceeds u16::MAX")
    })?;
    if threshold < 2 || total_signers < threshold {
        return Err(FederationError::FrostProtocol(
            "distributed DKG requires 2 <= threshold <= guardians.len()".to_string(),
        ));
    }

    let mut sorted_guardians = guardians.to_vec();
    sorted_guardians.sort_by_key(|g| g.frost_identifier);

    let mut ids = Vec::with_capacity(sorted_guardians.len());
    let mut seen_ids = BTreeSet::new();
    for g in &sorted_guardians {
        if !g.active {
            return Err(FederationError::InvalidConfiguration(
                "distributed DKG epoch guardians must all be active",
            ));
        }
        if !seen_ids.insert(g.frost_identifier) {
            return Err(FederationError::InvalidConfiguration(
                "duplicate guardian frost_identifier in DKG epoch",
            ));
        }
        let pk_hex = g.ml_dsa_65_public_key_hex.as_deref().ok_or(
            FederationError::PqcVerification("DKG guardian missing ml_dsa_65_public_key_hex"),
        )?;
        let pk_vec = hex::decode(pk_hex.trim()).map_err(|e| {
            FederationError::InvalidEncoding(format!("ml_dsa_65_public_key_hex: {e}"))
        })?;
        let pk_arr: [u8; ml_dsa_65::PK_LEN] = pk_vec
            .try_into()
            .map_err(|_| FederationError::PqcVerification("invalid ML-DSA-65 public key length"))?;
        let _ = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
            .map_err(|_| FederationError::PqcVerification("malformed ML-DSA-65 public key"))?;
        let _ = decode_hex_32(&g.ed25519_public_key_hex, "ed25519_public_key_hex")?;

        let id = Identifier::try_from(g.frost_identifier)
            .map_err(|e| FederationError::FrostProtocol(e.to_string()))?;
        ids.push(id);
    }

    let mut rng = match deterministic_seed {
        Some(seed) => ChaCha20Rng::from_seed(seed),
        None => ChaCha20Rng::from_entropy(),
    };
    let dkg = run_dkg_for_identifiers(threshold, &ids, &mut rng)?;

    let pub_pkg_bytes = dkg
        .public_key_package
        .serialize()
        .map_err(|e| FederationError::FrostProtocol(e.to_string()))?;
    let public_key_package_hex = hex::encode(&pub_pkg_bytes);
    let group_vk_bytes = dkg
        .public_key_package
        .verifying_key()
        .serialize()
        .map_err(|e| FederationError::FrostProtocol(e.to_string()))?;
    let group_verifying_key_hex = hex::encode(&group_vk_bytes);

    let mut per_guardian_states = BTreeMap::new();
    for g in &sorted_guardians {
        let id = Identifier::try_from(g.frost_identifier)
            .map_err(|e| FederationError::FrostProtocol(e.to_string()))?;
        let key_pkg = dkg
            .key_packages
            .get(&id)
            .ok_or_else(|| FederationError::FrostProtocol("missing DKG key package".to_string()))?;
        let mut kp_bytes = key_pkg
            .serialize()
            .map_err(|e| FederationError::FrostProtocol(e.to_string()))?;
        let key_package_hex = hex::encode(&kp_bytes);
        kp_bytes.zeroize();

        let state = GuardianEpochState {
            epoch,
            threshold,
            total_signers,
            local_guardian_id: g.frost_identifier,
            key_package_hex,
            public_key_package_hex: public_key_package_hex.clone(),
            group_verifying_key_hex: group_verifying_key_hex.clone(),
            guardians: sorted_guardians.clone(),
        };
        per_guardian_states.insert(g.frost_identifier, state);
    }

    let result = DistributedDkgResult {
        epoch,
        threshold,
        total_signers,
        group_verifying_key_hex,
        public_key_package_hex,
        guardians: sorted_guardians,
        per_guardian_states,
    };

    if let Some(ledger) = custody_ledger {
        let gid = local_guardian_id.ok_or(FederationError::InvalidConfiguration(
            "local_guardian_id is required when persisting DKG epoch to custody_ledger",
        ))?;
        result.persist_guardian_epoch(ledger, gid)?;
    }

    Ok(result)
}

/// Networked FROST Round-1 request sent to a guardian node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrostRound1Request {
    /// DKG epoch whose sealed `KeyPackage` should be used.
    pub epoch: u64,
    /// Hex-encoded 32-byte unique ceremony session identifier.
    pub ceremony_id_hex: String,
    /// Hex-encoded 32-byte assembly or group session identifier.
    pub assembly_id_hex: String,
    /// Hex-encoded 32-byte linear `UCAN` capability digest.
    pub ucan_cid_hex: String,
    /// Strictly monotonic ceremony attempt index (`>= 1`).
    pub attempt: u64,
    /// Target guardian's 1-based FROST participant identifier.
    pub guardian_id: u16,
}

impl FrostRound1Request {
    /// Decodes the ceremony identifier and typed [`CeremonyKey`].
    pub fn to_ceremony_parts(&self) -> Result<([u8; 32], CeremonyKey), FederationError> {
        let ceremony_id = decode_hex_32(&self.ceremony_id_hex, "ceremony_id_hex")?;
        let key = CeremonyKey {
            assembly_id: decode_hex_32(&self.assembly_id_hex, "assembly_id_hex")?,
            ucan_cid: decode_hex_32(&self.ucan_cid_hex, "ucan_cid_hex")?,
            attempt: self.attempt,
        };
        Ok((ceremony_id, key))
    }
}

/// Networked FROST Round-1 response emitted by a guardian node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrostRound1Response {
    /// DKG epoch used.
    pub epoch: u64,
    /// Hex-encoded 32-byte unique ceremony session identifier.
    pub ceremony_id_hex: String,
    /// Responding guardian's 1-based FROST participant identifier.
    pub guardian_id: u16,
    /// Hex-encoded serialized `frost_ed25519::round1::SigningCommitments`.
    pub signing_commitments_hex: String,
}

/// Individual guardian post-quantum FIPS 204 ML-DSA-65 co-signature over a checkpoint message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardianMlDsaCosignature {
    /// Guardian's 1-based FROST participant identifier.
    pub guardian_id: u16,
    /// Guardian node identifier slug.
    pub node_id: String,
    /// Hex-encoded FIPS 204 ML-DSA-65 public key (`ml_dsa_65::PK_LEN` bytes).
    pub ml_dsa_65_public_key_hex: String,
    /// Hex-encoded SHA-256 fingerprint of the ML-DSA-65 public key.
    pub key_fingerprint_sha256: String,
    /// Hex-encoded FIPS 204 ML-DSA-65 signature (`ml_dsa_65::SIG_LEN` bytes) under [`CAPIBA_PQC_CONTEXT`].
    pub signature_hex: String,
}

/// Networked FROST Round-2 request delivering the aggregated signing commitments package and
/// canonical checkpoint message to a guardian node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrostRound2Request {
    /// DKG epoch whose sealed `KeyPackage` should be used.
    pub epoch: u64,
    /// Hex-encoded 32-byte ceremony identifier matching [`FrostRound1Request::ceremony_id_hex`].
    pub ceremony_id_hex: String,
    /// Hex-encoded 32-byte assembly or group session identifier.
    pub assembly_id_hex: String,
    /// Hex-encoded 32-byte linear `UCAN` capability digest.
    pub ucan_cid_hex: String,
    /// Strictly monotonic ceremony attempt index (`>= 1`).
    pub attempt: u64,
    /// Target guardian's 1-based FROST participant identifier.
    pub guardian_id: u16,
    /// Hex-encoded canonical message bytes to be signed by FROST and ML-DSA-65.
    pub message_hex: String,
    /// Hex-encoded serialized `frost_ed25519::SigningPackage`.
    pub signing_package_hex: String,
}

impl FrostRound2Request {
    /// Decodes the ceremony identifier and typed [`CeremonyKey`].
    pub fn to_ceremony_parts(&self) -> Result<([u8; 32], CeremonyKey), FederationError> {
        let ceremony_id = decode_hex_32(&self.ceremony_id_hex, "ceremony_id_hex")?;
        let key = CeremonyKey {
            assembly_id: decode_hex_32(&self.assembly_id_hex, "assembly_id_hex")?,
            ucan_cid: decode_hex_32(&self.ucan_cid_hex, "ucan_cid_hex")?,
            attempt: self.attempt,
        };
        Ok((ceremony_id, key))
    }
}

/// Networked FROST Round-2 response carrying the guardian's Ed25519 signature share and its
/// individual FIPS 204 ML-DSA-65 co-signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrostRound2Response {
    /// DKG epoch used.
    pub epoch: u64,
    /// Hex-encoded 32-byte ceremony identifier.
    pub ceremony_id_hex: String,
    /// Responding guardian's 1-based FROST participant identifier.
    pub guardian_id: u16,
    /// Hex-encoded serialized `frost_ed25519::round2::SignatureShare`.
    pub signature_share_hex: String,
    /// Guardian's individual FIPS 204 ML-DSA-65 co-signature over the checkpoint message.
    pub ml_dsa_cosignature: GuardianMlDsaCosignature,
}

/// Executes FROST Round-1 on a guardian node using its sealed [`GuardianEpochState`] in
/// `custody_ledger` and stores the single-use nonces in `nonce_store`.
pub fn guardian_frost_round1(
    req: &FrostRound1Request,
    custody_ledger: &CustodyLedger,
    nonce_store: &mut SingleUseNonceStore,
) -> Result<FrostRound1Response, FederationError> {
    let epoch_state = GuardianEpochState::load_from_custody(custody_ledger, req.epoch)?
        .ok_or_else(|| {
            FederationError::FrostProtocol(format!("DKG epoch {} not provisioned", req.epoch))
        })?;
    if epoch_state.local_guardian_id != req.guardian_id {
        return Err(FederationError::FrostProtocol(format!(
            "guardian_id mismatch: node owns {}, request asked for {}",
            epoch_state.local_guardian_id, req.guardian_id
        )));
    }
    let key_package = epoch_state.decode_key_package()?;
    let (ceremony_id, ceremony_key) = req.to_ceremony_parts()?;
    let mut rng = ChaCha20Rng::from_entropy();
    let commitments = nonce_store.commit_distributed_round1(
        ceremony_id,
        ceremony_key,
        req.guardian_id,
        &key_package,
        custody_ledger,
        &mut rng,
    )?;
    let comm_bytes = commitments
        .serialize()
        .map_err(|e| FederationError::FrostProtocol(e.to_string()))?;

    Ok(FrostRound1Response {
        epoch: req.epoch,
        ceremony_id_hex: hex::encode(ceremony_id),
        guardian_id: req.guardian_id,
        signing_commitments_hex: hex::encode(comm_bytes),
    })
}

/// Executes FROST Round-2 on a guardian node:
/// 1. Verifies epoch state, `SigningPackage` message binding, and registered ML-DSA-65 identity.
/// 2. Atomically burns the linear UCAN / single-use nonce token in `SPENT_UCANS` with
///    `Durability::Immediate` BEFORE computing the FROST signature share.
/// 3. Computes the guardian's individual FIPS 204 ML-DSA-65 co-signature over the same message.
pub fn guardian_frost_round2(
    req: &FrostRound2Request,
    custody_ledger: &CustodyLedger,
    nonce_store: &mut SingleUseNonceStore,
    guardian_pqc_seed: &[u8; 32],
) -> Result<FrostRound2Response, FederationError> {
    let epoch_state = GuardianEpochState::load_from_custody(custody_ledger, req.epoch)?
        .ok_or_else(|| {
            FederationError::FrostProtocol(format!("DKG epoch {} not provisioned", req.epoch))
        })?;
    if epoch_state.local_guardian_id != req.guardian_id {
        return Err(FederationError::FrostProtocol(format!(
            "guardian_id mismatch: node owns {}, request asked for {}",
            epoch_state.local_guardian_id, req.guardian_id
        )));
    }
    let (guardian_info, _, registered_pqc_pk) =
        epoch_state.authorized_guardian_ml_dsa_pk(req.guardian_id)?;
    let (pqc_pk, pqc_sk) = ml_dsa_65::KG::keygen_from_seed(guardian_pqc_seed);
    let pqc_pk_bytes = pqc_pk.into_bytes();
    if pqc_pk_bytes.as_slice() != registered_pqc_pk.as_slice() {
        return Err(FederationError::PqcVerification(
            "local guardian PQC seed does not match registered epoch ML-DSA-65 public key",
        ));
    }

    let (ceremony_id, ceremony_key) = req.to_ceremony_parts()?;
    let message = hex::decode(req.message_hex.trim())
        .map_err(|e| FederationError::InvalidEncoding(format!("message_hex: {e}")))?;
    let pkg_bytes = hex::decode(req.signing_package_hex.trim())
        .map_err(|e| FederationError::InvalidEncoding(format!("signing_package_hex: {e}")))?;
    let signing_package = SigningPackage::deserialize(&pkg_bytes)
        .map_err(|e| FederationError::FrostProtocol(format!("invalid SigningPackage: {e}")))?;
    if signing_package.message() != message.as_slice() {
        return Err(FederationError::ProtocolInvariant(
            "SigningPackage message differs from FrostRound2Request message_hex",
        ));
    }

    let key_package = epoch_state.decode_key_package()?;
    let share = nonce_store.consume_and_sign_distributed_round2(
        ceremony_id,
        ceremony_key,
        req.guardian_id,
        &signing_package,
        &key_package,
        custody_ledger,
    )?;

    let pqc_sig = pqc_sk
        .try_sign(&message, CAPIBA_PQC_CONTEXT)
        .map_err(|e| FederationError::FrostProtocol(format!("ML-DSA-65 cosign failed: {e}")))?;

    Ok(FrostRound2Response {
        epoch: req.epoch,
        ceremony_id_hex: hex::encode(ceremony_id),
        guardian_id: req.guardian_id,
        signature_share_hex: hex::encode(share.serialize()),
        ml_dsa_cosignature: GuardianMlDsaCosignature {
            guardian_id: req.guardian_id,
            node_id: guardian_info.node_id.clone(),
            ml_dsa_65_public_key_hex: hex::encode(pqc_pk_bytes),
            key_fingerprint_sha256: sha256_hex(&pqc_pk_bytes),
            signature_hex: hex::encode(pqc_sig),
        },
    })
}

/// Builds and hex-encodes a FROST [`SigningPackage`] from collected [`FrostRound1Response`]s.
pub fn build_frost_signing_package(
    responses: &[FrostRound1Response],
    message: &[u8],
) -> Result<(SigningPackage, String), FederationError> {
    if responses.is_empty() {
        return Err(FederationError::FrostProtocol(
            "cannot build SigningPackage from empty Round-1 responses".to_string(),
        ));
    }
    let mut commitments = BTreeMap::new();
    for resp in responses {
        let id = Identifier::try_from(resp.guardian_id)
            .map_err(|e| FederationError::FrostProtocol(e.to_string()))?;
        let raw = hex::decode(resp.signing_commitments_hex.trim()).map_err(|e| {
            FederationError::InvalidEncoding(format!("signing_commitments_hex: {e}"))
        })?;
        let comm = SigningCommitments::deserialize(&raw).map_err(|e| {
            FederationError::FrostProtocol(format!("invalid SigningCommitments: {e}"))
        })?;
        if commitments.insert(id, comm).is_some() {
            return Err(FederationError::ProtocolInvariant(
                "duplicate guardian commitment in Round-1 responses",
            ));
        }
    }
    let pkg = SigningPackage::new(commitments, message);
    let pkg_bytes = pkg
        .serialize()
        .map_err(|e| FederationError::FrostProtocol(e.to_string()))?;
    Ok((pkg, hex::encode(pkg_bytes)))
}

/// Multi-node PQC-hardened super-checkpoint envelope combining an aggregated FROST `t-of-n`
/// Ed25519 threshold signature with at least `t` distinct valid FIPS 204 ML-DSA-65 guardian
/// co-signatures for an authorized DKG epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuperCheckpointEnvelope {
    /// Unique checkpoint identifier.
    pub checkpoint_id: String,
    /// DKG epoch whose committee generated this super-checkpoint.
    pub epoch: u64,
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
    /// Hex-encoded 32-byte FROST ceremony session identifier.
    pub ceremony_id_hex: String,
    /// Hex-encoded 32-byte assembly identifier.
    pub assembly_id_hex: String,
    /// Hex-encoded 32-byte linear `UCAN` identifier.
    pub ucan_cid_hex: String,
    /// Monotonic ceremony attempt index (`>= 1`).
    pub attempt: u64,
    /// FROST quorum threshold `t`.
    pub threshold: u16,
    /// FROST committee size `n`.
    pub total_signers: u16,
    /// Participating 1-based guardian identifiers.
    pub participating_signers: Vec<u16>,
    /// Hex-encoded 32-byte FROST group Ed25519 verifying key.
    pub frost_group_verifying_key_hex: String,
    /// Hex-encoded 64-byte aggregated FROST Ed25519 signature over [`Self::canonical_message`].
    pub frost_group_signature_hex: String,
    /// Distinct guardian FIPS 204 ML-DSA-65 co-signatures (`len >= threshold`).
    pub guardian_cosignatures: Vec<GuardianMlDsaCosignature>,
}

impl SuperCheckpointEnvelope {
    /// Builds the domain-separated canonical byte preimage signed by both FROST and ML-DSA-65.
    #[must_use]
    pub fn canonical_message(&self) -> Vec<u8> {
        format!(
            "capiba:super-checkpoint:v1|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}/{}",
            self.checkpoint_id,
            self.epoch,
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

    /// Seals a checkpoint commitment onto `custody_ledger::CONTROL_TAPE` and constructs a draft
    /// [`SuperCheckpointEnvelope`] ready for multi-node Round-1/Round-2 signing over
    /// [`Self::canonical_message`].
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_draft(
        checkpoint_id: impl Into<String>,
        epoch_state: &GuardianEpochState,
        territory_scope: impl Into<String>,
        merkle_root_hex: impl Into<String>,
        ledger_seq: u64,
        valid_ts: u64,
        tx_ts: u64,
        ceremony_id: [u8; 32],
        ceremony_key: CeremonyKey,
        custody_ledger: &CustodyLedger,
    ) -> Result<Self, FederationError> {
        if valid_ts > tx_ts {
            return Err(FederationError::ProtocolInvariant(
                "super-checkpoint valid_ts cannot exceed tx_ts",
            ));
        }
        let checkpoint_id = checkpoint_id.into();
        let territory_scope = territory_scope.into();
        let merkle_root_hex = merkle_root_hex.into();
        if checkpoint_id.trim().is_empty() || territory_scope.trim().is_empty() {
            return Err(FederationError::ProtocolInvariant(
                "checkpoint_id and territory_scope must be non-empty",
            ));
        }
        let _ = decode_hex_32(&merkle_root_hex, "merkle_root_hex")?;

        let custody_preimage = format!(
            "super-checkpoint:{checkpoint_id}|epoch:{}|scope:{territory_scope}|root:{merkle_root_hex}|seq:{ledger_seq}",
            epoch_state.epoch
        );
        let tape_rec =
            custody_ledger.append_control(valid_ts, tx_ts, custody_preimage.as_bytes())?;

        Ok(Self {
            checkpoint_id,
            epoch: epoch_state.epoch,
            territory_scope,
            merkle_root_hex,
            ledger_seq,
            valid_ts,
            tx_ts,
            custody_tape_seq: tape_rec.seq,
            custody_seal_hash_hex: hex::encode(tape_rec.seal_hash),
            ceremony_id_hex: hex::encode(ceremony_id),
            assembly_id_hex: hex::encode(ceremony_key.assembly_id),
            ucan_cid_hex: hex::encode(ceremony_key.ucan_cid),
            attempt: ceremony_key.attempt,
            threshold: epoch_state.threshold,
            total_signers: epoch_state.total_signers,
            participating_signers: Vec::new(),
            frost_group_verifying_key_hex: epoch_state.group_verifying_key_hex.clone(),
            frost_group_signature_hex: String::new(),
            guardian_cosignatures: Vec::new(),
        })
    }

    /// Serializes this super-checkpoint envelope to JSON.
    pub fn to_json(&self) -> Result<String, FederationError> {
        serde_json::to_string(self).map_err(|e| FederationError::Serialization(e.to_string()))
    }

    /// Deserializes a [`SuperCheckpointEnvelope`] from JSON and strictly verifies it against
    /// `epoch_state`.
    pub fn from_json_verified(
        raw: &str,
        epoch_state: &GuardianEpochState,
    ) -> Result<Self, FederationError> {
        let env: Self = serde_json::from_str(raw)
            .map_err(|e| FederationError::Serialization(e.to_string()))?;
        verify_super_checkpoint(&env, epoch_state)?;
        Ok(env)
    }
}

/// Aggregates Round-2 FROST Ed25519 signature shares and `>= threshold` guardian ML-DSA-65
/// co-signatures into a finalized [`SuperCheckpointEnvelope`], verifies all cryptographic proofs,
/// and (when `custody_ledger` is supplied) atomically marks the ceremony UCAN spent.
pub fn aggregate_and_verify_super_checkpoint(
    draft: &SuperCheckpointEnvelope,
    epoch_state: &GuardianEpochState,
    signing_package: &SigningPackage,
    round2_responses: &[FrostRound2Response],
    custody_ledger: Option<&CustodyLedger>,
) -> Result<SuperCheckpointEnvelope, FederationError> {
    if draft.epoch != epoch_state.epoch {
        return Err(FederationError::ProtocolInvariant(
            "super-checkpoint epoch does not match GuardianEpochState",
        ));
    }
    if draft.threshold != epoch_state.threshold || draft.total_signers != epoch_state.total_signers
    {
        return Err(FederationError::ProtocolInvariant(
            "super-checkpoint threshold/total_signers mismatch with GuardianEpochState",
        ));
    }
    if draft.valid_ts > draft.tx_ts {
        return Err(FederationError::ProtocolInvariant(
            "invalid bitemporal super-checkpoint order: valid_ts > tx_ts",
        ));
    }
    if draft.custody_tape_seq == 0 {
        return Err(FederationError::ProtocolInvariant(
            "custody_tape_seq must be >= 1",
        ));
    }

    let canonical = draft.canonical_message();
    if signing_package.message() != canonical.as_slice() {
        return Err(FederationError::ProtocolInvariant(
            "SigningPackage message mismatch with SuperCheckpointEnvelope canonical_message",
        ));
    }

    let ceremony_id = decode_hex_32(&draft.ceremony_id_hex, "ceremony_id_hex")?;
    let assembly_id = decode_hex_32(&draft.assembly_id_hex, "assembly_id_hex")?;
    let ucan_cid = decode_hex_32(&draft.ucan_cid_hex, "ucan_cid_hex")?;
    let ceremony_key = CeremonyKey {
        assembly_id,
        ucan_cid,
        attempt: draft.attempt,
    };

    let mut shares = BTreeMap::new();
    let mut participating_signers = Vec::with_capacity(round2_responses.len());
    let mut guardian_cosignatures = Vec::with_capacity(round2_responses.len());

    for resp in round2_responses {
        if resp.epoch != draft.epoch {
            return Err(FederationError::ProtocolInvariant(
                "Round-2 response epoch mismatch",
            ));
        }
        let resp_cid = decode_hex_32(&resp.ceremony_id_hex, "ceremony_id_hex")?;
        if resp_cid != ceremony_id {
            return Err(FederationError::ProtocolInvariant(
                "Round-2 response ceremony_id mismatch",
            ));
        }
        if resp.ml_dsa_cosignature.guardian_id != resp.guardian_id {
            return Err(FederationError::ProtocolInvariant(
                "Round-2 response guardian_id mismatch with ML-DSA-65 cosignature",
            ));
        }
        let id = Identifier::try_from(resp.guardian_id)
            .map_err(|e| FederationError::FrostProtocol(e.to_string()))?;
        let share_bytes = hex::decode(resp.signature_share_hex.trim())
            .map_err(|e| FederationError::InvalidEncoding(format!("signature_share_hex: {e}")))?;
        let share = SignatureShare::deserialize(&share_bytes).map_err(|e| {
            FederationError::FrostProtocol(format!("invalid SignatureShare: {e}"))
        })?;
        if shares.insert(id, share).is_some() {
            return Err(FederationError::ProtocolInvariant(
                "duplicate guardian signature share in Round-2 responses",
            ));
        }
        participating_signers.push(resp.guardian_id);
        guardian_cosignatures.push(resp.ml_dsa_cosignature.clone());
    }

    let public_key_package = epoch_state.decode_public_key_package()?;
    let outcome = aggregate_with_independent_verification(
        ceremony_key,
        signing_package,
        &shares,
        &public_key_package,
    )?;

    let sig = match outcome {
        SigningOutcome::Aggregated(sig) => sig,
        SigningOutcome::PeerTimeout { timed_out } => {
            let missing: Vec<u16> = timed_out
                .into_iter()
                .filter_map(|id| identifier_to_u16(&id))
                .collect();
            return Err(FederationError::FrostProtocol(format!(
                "FROST Round-2 peer timeout from guardians {missing:?}"
            )));
        }
        SigningOutcome::CheaterDetected(proof) => {
            return Err(FederationError::FrostProtocol(format!(
                "FROST Round-2 Byzantine fraud detected: {proof:?}"
            )));
        }
    };

    let sig_bytes = sig
        .serialize()
        .map_err(|e| FederationError::FrostProtocol(e.to_string()))?;
    verify_group_signature(&public_key_package, &canonical, &sig_bytes)?;

    let mut finalized = draft.clone();
    finalized.participating_signers = participating_signers;
    finalized.frost_group_verifying_key_hex = epoch_state.group_verifying_key_hex.clone();
    finalized.frost_group_signature_hex = hex::encode(sig_bytes);
    finalized.guardian_cosignatures = guardian_cosignatures;

    verify_super_checkpoint(&finalized, epoch_state)?;

    if let Some(ledger) = custody_ledger {
        ledger.consume_ucan(&ucan_cid)?;
    }

    Ok(finalized)
}

/// Strictly verifies a [`SuperCheckpointEnvelope`] against an authorized [`GuardianEpochState`]:
/// - bitemporal ordering, positive custody sequence, and epoch/quorum metadata parity
/// - strict Ed25519 FROST group signature (`verify_strict`) over [`SuperCheckpointEnvelope::canonical_message`]
/// - at least `threshold` distinct valid FIPS 204 ML-DSA-65 co-signatures from active guardians
///   registered in `epoch_state.guardians` (matching both public key and SHA-256 fingerprint).
pub fn verify_super_checkpoint(
    envelope: &SuperCheckpointEnvelope,
    epoch_state: &GuardianEpochState,
) -> Result<(), FederationError> {
    if envelope.checkpoint_id.trim().is_empty() || envelope.territory_scope.trim().is_empty() {
        return Err(FederationError::ProtocolInvariant(
            "checkpoint_id and territory_scope must be non-empty",
        ));
    }
    if envelope.valid_ts > envelope.tx_ts {
        return Err(FederationError::ProtocolInvariant(
            "invalid bitemporal super-checkpoint order: valid_ts > tx_ts",
        ));
    }
    if envelope.custody_tape_seq == 0 {
        return Err(FederationError::ProtocolInvariant(
            "custody_tape_seq must be >= 1",
        ));
    }
    if envelope.threshold < 2 || envelope.total_signers < envelope.threshold {
        return Err(FederationError::ProtocolInvariant(
            "super-checkpoint threshold requires 2 <= threshold <= total_signers",
        ));
    }
    if envelope.epoch != epoch_state.epoch
        || envelope.threshold != epoch_state.threshold
        || envelope.total_signers != epoch_state.total_signers
    {
        return Err(FederationError::ProtocolInvariant(
            "super-checkpoint epoch or quorum parameters disagree with GuardianEpochState",
        ));
    }

    let _ = decode_hex_32(&envelope.merkle_root_hex, "merkle_root_hex")?;
    let _ = decode_hex_32(&envelope.custody_seal_hash_hex, "custody_seal_hash_hex")?;
    let _ = decode_hex_32(&envelope.ceremony_id_hex, "ceremony_id_hex")?;
    let _ = decode_hex_32(&envelope.assembly_id_hex, "assembly_id_hex")?;
    let _ = decode_hex_32(&envelope.ucan_cid_hex, "ucan_cid_hex")?;

    let expected_vk = decode_hex_32(
        &epoch_state.group_verifying_key_hex,
        "epoch_state.group_verifying_key_hex",
    )?;
    let env_vk = decode_hex_32(
        &envelope.frost_group_verifying_key_hex,
        "frost_group_verifying_key_hex",
    )?;
    if env_vk != expected_vk {
        return Err(FederationError::MalformedSignature);
    }

    let canonical = envelope.canonical_message();
    let public_key_package = epoch_state.decode_public_key_package()?;
    let sig_arr = decode_hex_64(&envelope.frost_group_signature_hex, "frost_group_signature_hex")?;
    verify_group_signature(&public_key_package, &canonical, &sig_arr)?;

    let mut seen_guardians = BTreeSet::new();
    for cosig in &envelope.guardian_cosignatures {
        if !seen_guardians.insert(cosig.guardian_id) {
            return Err(FederationError::PqcVerification(
                "duplicate guardian_id in SuperCheckpointEnvelope co-signatures",
            ));
        }
        let (_, authorized_pk, authorized_pk_bytes) =
            epoch_state.authorized_guardian_ml_dsa_pk(cosig.guardian_id)?;
        let presented_pk_bytes = hex::decode(cosig.ml_dsa_65_public_key_hex.trim()).map_err(|e| {
            FederationError::InvalidEncoding(format!("cosig.ml_dsa_65_public_key_hex: {e}"))
        })?;
        if presented_pk_bytes != authorized_pk_bytes {
            return Err(FederationError::PqcVerification(
                "guardian ML-DSA-65 public key does not match epoch registry",
            ));
        }
        if sha256_hex(&authorized_pk_bytes) != cosig.key_fingerprint_sha256.trim() {
            return Err(FederationError::PqcVerification(
                "guardian ML-DSA-65 public key fingerprint mismatch",
            ));
        }
        let sig_vec = hex::decode(cosig.signature_hex.trim()).map_err(|e| {
            FederationError::InvalidEncoding(format!("cosig.signature_hex: {e}"))
        })?;
        let sig_arr: [u8; ml_dsa_65::SIG_LEN] = sig_vec.try_into().map_err(|_| {
            FederationError::PqcVerification("invalid guardian ML-DSA-65 signature length")
        })?;
        if !authorized_pk.verify(&canonical, &sig_arr, CAPIBA_PQC_CONTEXT) {
            return Err(FederationError::PqcVerification(
                "guardian ML-DSA-65 co-signature verification failed",
            ));
        }
    }

    if seen_guardians.len() < usize::from(envelope.threshold) {
        return Err(FederationError::PqcVerification(
            "insufficient distinct valid ML-DSA-65 guardian co-signatures for threshold",
        ));
    }

    Ok(())
}

/// Runs a §8.2 `12-of-20` distributed DKG ceremony over a validated [`QuotaCommitteeRoster`],
/// returning `(DistributedDkgResult, dkg_committee_root_sha256, committee_quota_sha256)`.
pub fn run_distributed_dkg_epoch_with_quotas(
    committee: &QuotaCommitteeRoster,
    local_guardian_id: Option<u16>,
    custody_ledger: Option<&CustodyLedger>,
    deterministic_seed: Option<[u8; 32]>,
) -> Result<(DistributedDkgResult, String, String), FederationError> {
    committee.validate()?;
    let guardians = committee.guardian_nodes_sorted();
    let dkg = run_distributed_dkg_epoch(
        committee.epoch,
        committee.threshold,
        &guardians,
        local_guardian_id,
        custody_ledger,
        deterministic_seed,
    )?;
    let dkg_root = committee.dkg_committee_root_sha256(&dkg.group_verifying_key_hex)?;
    let quota_sha = committee.committee_quota_sha256()?;
    Ok((dkg, dkg_root, quota_sha))
}

/// Strictly verifies a [`SuperCheckpointEnvelope`] against both `epoch_state` and a §8.2
/// `12-of-20` [`QuotaCommitteeRoster`] (`dkg_committee_root_sha256`, `committee_quota_sha256`,
/// intra-macroregion substitution without re-DKG, and combined routine/`policy_param_epoch` quorum).
#[allow(clippy::too_many_arguments)]
pub fn verify_super_checkpoint_with_quotas(
    envelope: &SuperCheckpointEnvelope,
    epoch_state: &GuardianEpochState,
    committee: &QuotaCommitteeRoster,
    anchored_dkg_root_hex: &str,
    anchored_quota_sha_hex: &str,
    intra_macroregion_substitutions: &[(u16, u16)],
    checkpoint_kind: CheckpointGovernanceKind,
) -> Result<QuorumEvaluationSummary, FederationError> {
    verify_super_checkpoint(envelope, epoch_state)?;

    let cosigner_ids: BTreeSet<u16> = envelope
        .guardian_cosignatures
        .iter()
        .map(|c| c.guardian_id)
        .collect();
    let participating_ids: BTreeSet<u16> = envelope.participating_signers.iter().copied().collect();
    if cosigner_ids != participating_ids {
        return Err(FederationError::ProtocolInvariant(
            "SuperCheckpointEnvelope participating_signers must match guardian_cosignatures",
        ));
    }

    let attestation = CheckpointQuotaAttestation {
        committee: committee.clone(),
        participating_signers: envelope.participating_signers.clone(),
        intra_macroregion_substitutions: intra_macroregion_substitutions.to_vec(),
        checkpoint_kind,
    };
    verify_quota_attestation_anchors(
        &attestation,
        anchored_dkg_root_hex,
        anchored_quota_sha_hex,
        &envelope.frost_group_verifying_key_hex,
    )
}
