//! Deterministic Pure-TCB kernel of Capiba (`#![no_std]` + `alloc`, zero external dependencies).
//!
//! Compile-time enforced guarantees:
//! - `#![forbid(unsafe_code)]` and `#![deny(clippy::float_arithmetic)]` across the entire crate.
//! - [`cpf::RawCpf`] and [`geo::RawDeviceCoords`] are opaque types that do **not** implement
//!   `Debug`, `Display`, or `Clone`: logging or serializing a plaintext CPF or citizen GPS
//!   coordinates is a compile-time error.
//! - [`privacy::SanitizedSummary`] has no public constructor and can only be created via
//!   [`privacy::sanitize_signal_text`], forcing every report through the ECA/LGPD guardrail.
//! - Compiles natively for Linux/ARM and for `wasm32-unknown-unknown`.
//!
//! ```compile_fail
//! use capiba_core::cpf::RawCpf;
//! let cpf = RawCpf::parse("529.982.247-25").unwrap();
//! let _ = format!("{:?}", cpf);
//! ```
//!
//! ```compile_fail
//! use capiba_core::geo::RawDeviceCoords;
//! let coords = RawDeviceCoords::from_microdegrees(-8_050_000, -34_900_000, Some(25)).unwrap();
//! let _ = format!("{:?}", coords);
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

extern crate alloc;

pub mod algedonia;
pub mod capital;
pub mod civic_stoch;
pub mod cpf;
pub mod geo;
pub mod ledger;
pub mod participatory;
pub mod policy_params;
pub mod privacy;
pub mod regional;
pub mod reputation;
pub mod sha256;

pub use algedonia::{
    AuditCourtKind, CARCARA_TRUST_TIER, CONTRACT_SUBJECT_QUORUM_MIN_LOCATIONS,
    CONTRACT_SUBJECT_QUORUM_MIN_NULLIFIERS, CONTRACT_SUBJECT_QUORUM_MIN_WINDOW_SECS,
    CooptationBypassDecision, CooptationBypassInput, CorrespondingCollegiateKind,
    DEFAULT_CARCARA_TERM_VERSION, DualQuorumDecision, DualQuorumInput, MunicipalAuditCourt,
    SignalTargetSubjectKind, corresponding_collegiates_for_subject,
    evaluate_anti_sabotage_dual_quorum, evaluate_cooptation_bypass,
    is_contract_subject_suppressed_from_metrics, is_contract_subject_suppressed_pre_quorum,
    resolve_municipal_audit_court,
};
pub use capital::{
    ClientelismRiskAssessment, ClientelismRiskInput, ConsortiumHubCapture,
    DisbursementConnectorPending, FiscalEdgeKind, HIGH_DISCRETIONARY_AMENDMENT_RCL_PPM,
    HIGH_ELECTORAL_HHI_10000, HUB_CAPTURE_ALERT_PPM, REGULATOR_PARALLEL_GATE_MIN_S3_DIVERGENCES,
    REGULATOR_PARALLEL_GATE_SLA_DAYS, RegulatoryInertiaInput, RegulatoryInertiaMetrics,
    clientelism_risk_alert, compute_regulatory_inertia_metrics, evaluate_clientelism_risk,
    evaluate_clientelism_risk_with_thresholds, evaluate_consortium_hub_capture,
    evaluate_contract_audit_with_connector, hub_capture_ratio_ppm, resolve_disbursement_state,
    should_trigger_regulator_parallel_gate,
};
pub use participatory::{
    FieldProtocolSafetyAudit, FieldSafetyViolationKind, LOCALIZED_VOICE_MIN_COMPREHENSION_PPM,
    LocalizedVoiceFallbackDirective, MIN_LOW_EDUCATION_SAMPLE_SIZE,
    MIN_PARTICIPATORY_SAMPLE_SIZE, MIN_UNLINKED_RESIDENTS_RATIO_PPM, MacroRegionCode,
    ParticipatoryEvaluationReport, ParticipatorySessionRecord, ParticipatoryWave,
    StopTheLineReason, TASK1_MIN_COMPLETION_PPM, TASKS_2_TO_4_MIN_COMPLETION_PPM,
    evaluate_participatory_validation,
};
pub use policy_params::{
    CapitalPolicyParams, DEFAULT_POLICY_EPOCH, LakehouseDiagnosticsPolicyParams,
    LakehouseGraphRiskPolicyParams, POLICY_PARAMS_SCHEMA_VERSION, PolicyParamError, PolicyParams,
    RegionalPolicyParams, ReputationPolicyParams,
};
pub use regional::{
    DidComparisonLevel, DidLevelResult, DidStratumKey, DidUnitObservation,
    INTERSECTIONAL_MIN_EVENTS, INTERSECTIONAL_MIN_POPULATION, IntersectionalEquitySummary,
    IntersectionalGroupPool, IntersectionalScaleLevel, IntersectionalStratumInput,
    PopulationSizeTier, RCL_TIER_3K_CENTS, RCL_TIER_5K_CENTS, RCL_TIER_8K_CENTS, RclPerCapitaTier,
    ThreeLevelDidResult, compute_intersectional_equity_summary, compute_level_stratified_did,
    compute_sanitation_gap_ppm, compute_three_level_stratified_did, historical_ibge_codd_status,
    resolve_intersectional_pool,
};

/// Thin compatibility shim re-exporting [`civic_stoch`] / [`capiba_stoch::core`] /
/// [`capiba_stoch::math::paraconsistent`] for downstream callers (`capiba-api`).
pub mod harness {
    pub use crate::civic_stoch::{
        AxialReadings, Axis, AxisReading, Bounds, Budget, ControlTape, Diagnosis, DiagnosisView,
        FdeState, Filter1Claim, GuardSite, HARNESS_SCALE, HaltCause, HarnessError, Instrument,
        LocalConsistency, Regime, Score, SealedState, SealedTranscript, Thresholds,
        UnparsableReason, Verdict, accept, axial_readings_from_sites, compute_harness_receipt_hash,
        observe_turn, probe_fraction, step,
    };
}
