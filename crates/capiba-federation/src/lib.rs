//! Self-contained federation, FROST `t-of-n` threshold governance, `HyParView` 2PC membership,
//! peaceful lineage branching (`ForkLocalLineage`), solar energetic watchdog, and durable
//! bitemporal `redb` custody for Capiba.
//!
//! Ported directly from Stochology (`stoch-custody` and `stoch-host`) with zero path/git
//! dependency on the upstream repository, using `capiba-stoch` and `capiba-core`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(clippy::float_arithmetic)]
#![forbid(clippy::cast_possible_truncation)]

pub mod custody;
pub mod emergency;
pub mod error;
pub mod frost;
pub mod governance;
pub mod hyparview;
pub mod metrics;
pub mod protocol;
pub mod quotas;
pub mod shamir;
pub mod solar;

pub use capiba_stoch::disclosure::{
    BindingAxisTag, CoddStatusTag, Level1Cue, Level2AuditDrilldown, RegimeTag, RetrospectiveAudit,
};
pub use crate::custody::{
    CustodyBackupReceipt, CustodyError, CustodyHeads, CustodyKvBackend, CustodyLedger,
    CustodyReadOps, CustodyWriteOps, InMemoryCustodyBackend, RedbCustodyBackend, TapeRecord,
    ceremony_attempt_key,
};
pub use crate::emergency::LocalEmergencyController;
pub use crate::error::{FederationError, HostError};
pub use crate::frost::{
    CeremonyKey, DkgOutcome, GuardianEpochState, SignedFraudProof, SigningOutcome,
    SingleUseNonceStore, aggregate_with_independent_verification, run_dkg_3_rounds,
    run_dkg_for_identifiers, verify_group_signature,
};
pub use crate::governance::{
    AllostaticCareLedger, CareEvaluation, ContestationRecord, EmergencyLease, ForkLocalLineage,
    SignedEmergencyLease,
};
pub use crate::hyparview::{HyParViewOverlay, PeerId};
pub use crate::metrics::{LockFreeMetrics, MetricsSnapshot};
pub use crate::protocol::{
    CAPIBA_PQC_CONTEXT, DistributedDkgResult, FederatedCheckpointEnvelope, ForkManifest,
    FrostCeremonyRequest, FrostCeremonyResult, FrostRound1Request, FrostRound1Response,
    FrostRound2Request, FrostRound2Response, GuardianMlDsaCosignature, GuardianNodeInfo,
    PeerAnnouncement, SuperCheckpointEnvelope, aggregate_and_verify_super_checkpoint,
    build_frost_signing_package, guardian_frost_round1, guardian_frost_round2,
    run_distributed_dkg_epoch, run_distributed_dkg_epoch_with_quotas, run_local_quorum_ceremony,
    verify_federated_checkpoint, verify_super_checkpoint, verify_super_checkpoint_with_quotas,
};
pub use crate::quotas::{
    ALTERNATE_SEATS_PER_MACROREGION, AntiSybilDossier, CheckpointGovernanceKind,
    CheckpointQuotaAttestation, CommitteeChallengeRecord, FROST_QUOTA_COMMITTEE_SIZE,
    FROST_QUOTA_THRESHOLD, GuardianClass, MAX_OVERSIGHT_OR_UNION_SEATS,
    MAX_SEATS_PER_METROPOLITAN_REGION, MIN_CONTINUOUS_ACTIVITY_MONTHS, MIN_INTERIOR_SEATS,
    MIN_INTERIOR_UNIVERSITY_SEATS, MIN_QUORUM_CIVIL_INTERIOR_SIGNERS, MIN_QUORUM_MACROREGIONS,
    MIN_REGIONAL_ATTESTATIONS, MIN_ROUTINE_MINORITY_CLASSES, MIN_TERRITORIAL_MOVEMENT_SEATS,
    MIN_TRADITIONAL_PEOPLE_SEATS, MacroRegion, POLICY_PARAM_PUBLIC_WINDOW_MAX_DAYS,
    POLICY_PARAM_PUBLIC_WINDOW_MIN_DAYS, PRIMARY_SEATS_PER_MACROREGION,
    PUBLIC_CHALLENGE_WINDOW_DAYS, PUBLIC_CHALLENGE_WINDOW_SECS, PublicChallengeStatus,
    QuotaCommitteeRoster, QuotaGuardianSeat, QuorumEvaluationSummary,
    REQUIRED_POLICY_EPOCH_MINORITY_CLASSES, RegionalAttestation, SEATS_PER_MACROREGION,
    SYBIL_CROSS_CHECK_WINDOW_MONTHS, SeatGeography, SeatRole, SybilAffiliationRecord,
    verify_quota_attestation_anchors,
};
pub use crate::shamir::{
    PhysicalCustodyLocation, ShamirRecoveryOutcome, ShamirShare, ShamirThresholdScheme,
    reconstruct_secret_shamir, split_secret_shamir, verify_distinct_physical_locations,
};
pub use crate::solar::{SolarReading, SolarState, SolarWatchdogConfig, SolarWatchdogEngine};
