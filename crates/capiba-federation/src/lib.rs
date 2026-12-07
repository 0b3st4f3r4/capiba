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
    run_distributed_dkg_epoch, run_local_quorum_ceremony, verify_federated_checkpoint,
    verify_super_checkpoint,
};
pub use crate::solar::{SolarReading, SolarState, SolarWatchdogConfig, SolarWatchdogEngine};
