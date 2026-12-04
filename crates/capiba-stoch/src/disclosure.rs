//! Two-level disclosure interface keeping synchronous operator cues strictly within 10 bits/s
//! while relegating forensic ledger drilldowns to off-shift inspection (`#![no_std]` + `alloc`).
//!
//! Ported from `stochology/crates/host-workspace/stoch-host/src/disclosure.rs` with zero external
//! dependencies and zero floating-point arithmetic.

use core::fmt;

use crate::core::{Axis, Diagnosis, DiagnosisView, Regime, Score};
use crate::math::CoddValue;

/// Errors raised when decoding or validating compact disclosure cues.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DisclosureError {
    /// Malformed packed Level-1 cue bits.
    InvalidCueEncoding(&'static str),
}

impl fmt::Display for DisclosureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCueEncoding(msg) => write!(f, "invalid Level-1 cue byte: {msg}"),
        }
    }
}

/// Compact 3-bit regime discriminant matching `capiba_stoch::core::Regime::tag()`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum RegimeTag {
    /// Regime I buffered action (`0`).
    BufferedAction = 0,
    /// Regime II fractional probe (`1`).
    ReversibleFractionalProbe = 1,
    /// Inward margin-recovery action (`2`).
    InwardAction = 2,
    /// Quarantine on missing reading (`3`).
    Quarantine = 3,
    /// Regime III-B algedonic halt (`4`).
    AlgedonicHalt = 4,
    /// No action (`5`).
    NoAction = 5,
}

impl RegimeTag {
    /// Maps a live [`Regime`] to its 3-bit display tag.
    #[must_use]
    pub const fn from_regime(regime: &Regime) -> Self {
        match regime {
            Regime::BufferedAction => Self::BufferedAction,
            Regime::ReversibleFractionalProbe { .. } => Self::ReversibleFractionalProbe,
            Regime::InwardAction { .. } => Self::InwardAction,
            Regime::Quarantine { .. } => Self::Quarantine,
            Regime::AlgedonicHalt { .. } => Self::AlgedonicHalt,
            Regime::NoAction => Self::NoAction,
        }
    }

    fn from_bits(bits: u8) -> Result<Self, DisclosureError> {
        match bits {
            0 => Ok(Self::BufferedAction),
            1 => Ok(Self::ReversibleFractionalProbe),
            2 => Ok(Self::InwardAction),
            3 => Ok(Self::Quarantine),
            4 => Ok(Self::AlgedonicHalt),
            5 => Ok(Self::NoAction),
            _ => Err(DisclosureError::InvalidCueEncoding("invalid 3-bit regime tag")),
        }
    }
}

/// Compact 2-bit axis discriminant (`0..=3`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum BindingAxisTag {
    /// No axis currently named (`0`).
    None = 0,
    /// Epistemic margin (`1`).
    Epistemic = 1,
    /// Vital margin (`2`).
    Vital = 2,
    /// Institutional governance margin (`3`).
    Governance = 3,
}

impl BindingAxisTag {
    /// Encodes an optional [`Axis`].
    #[must_use]
    pub const fn from_option(axis: Option<Axis>) -> Self {
        match axis {
            None => Self::None,
            Some(Axis::Epistemic) => Self::Epistemic,
            Some(Axis::Vital) => Self::Vital,
            Some(Axis::Governance) => Self::Governance,
        }
    }

    fn from_bits(bits: u8) -> Result<Self, DisclosureError> {
        match bits {
            0 => Ok(Self::None),
            1 => Ok(Self::Epistemic),
            2 => Ok(Self::Vital),
            3 => Ok(Self::Governance),
            _ => Err(DisclosureError::InvalidCueEncoding("invalid 2-bit binding axis")),
        }
    }
}

/// Compact 2-bit Codd relational intake discriminant (`0..=3`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum CoddStatusTag {
    /// Known scalar observation (`0`).
    Known = 0,
    /// Applicable yet unobserved / unpowered `A-mark` (`1`).
    ApplicableUnknown = 1,
    /// Inapplicable `I-mark` (`2`).
    Inapplicable = 2,
    /// Pre-schema excluded (`3`).
    NotAskable = 3,
}

impl CoddStatusTag {
    /// Classifies a [`CoddValue`] into its 2-bit tag.
    #[must_use]
    pub const fn from_codd(val: CoddValue) -> Self {
        match val {
            CoddValue::Known(_) => Self::Known,
            CoddValue::ApplicableUnknown => Self::ApplicableUnknown,
            CoddValue::Inapplicable => Self::Inapplicable,
            CoddValue::NotAskable => Self::NotAskable,
        }
    }

    fn from_bits(bits: u8) -> Result<Self, DisclosureError> {
        match bits {
            0 => Ok(Self::Known),
            1 => Ok(Self::ApplicableUnknown),
            2 => Ok(Self::Inapplicable),
            3 => Ok(Self::NotAskable),
            _ => Err(DisclosureError::InvalidCueEncoding("invalid 2-bit Codd status")),
        }
    }
}

/// Level 1 synchronous operator cue packed into 1 byte (`8 bits/cue`, strictly within
/// the `10 bits/s` deliberate-attention ceiling at cue rates `<= 1 cue/s`).
///
/// Bit layout (`LSB -> MSB`):
/// - bits `0..=2`: `regime` (3 bits)
/// - bits `3..=4`: `binding_axis` (2 bits)
/// - bit  `5`:     `algedonic` flag (1 bit)
/// - bits `6..=7`: `codd_status` (2 bits)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Level1Cue {
    /// Step regime tag.
    pub regime: RegimeTag,
    /// Binding / stressed axis indicator.
    pub binding_axis: BindingAxisTag,
    /// High-priority algedonic bypass indicator.
    pub algedonic: bool,
    /// Intake telemetry null-semantics indicator.
    pub codd_status: CoddStatusTag,
}

impl Level1Cue {
    /// Returns `true` iff emitting one 8-bit cue at `cues_per_sec` stays within
    /// the `10 bits/s` synchronous human deliberation ceiling (`8 * cues_per_sec <= 10`).
    #[must_use]
    pub const fn within_throughput_ceiling(cues_per_sec: u32) -> bool {
        cues_per_sec.saturating_mul(8) <= 10
    }

    /// Packs the cue into exactly 8 bits (`1` byte), well within the `10 bits/s` ceiling at `<= 1 cue/s`.
    #[must_use]
    pub const fn pack(self) -> u8 {
        (self.regime as u8 & 0b111)
            | (((self.binding_axis as u8) & 0b11) << 3)
            | (if self.algedonic { 1 << 5 } else { 0 })
            | (((self.codd_status as u8) & 0b11) << 6)
    }

    /// Decodes an 8-bit packed cue back into validated enums.
    pub fn unpack(byte: u8) -> Result<Self, DisclosureError> {
        let regime = RegimeTag::from_bits(byte & 0b111)?;
        let binding_axis = BindingAxisTag::from_bits((byte >> 3) & 0b11)?;
        let algedonic = ((byte >> 5) & 0b1) == 1;
        let codd_status = CoddStatusTag::from_bits((byte >> 6) & 0b11)?;
        Ok(Self {
            regime,
            binding_axis,
            algedonic,
            codd_status,
        })
    }
}

/// Authenticated custody tape head summary for off-shift Level-2 drilldown.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct CustodyHeads {
    /// Active head sequence on `CONTROL_TAPE` (rewound by `rollback_r0`).
    pub control_active_seq: u64,
    /// Total immutable records written to `CONTROL_TAPE`.
    pub control_total_sealed: u64,
    /// Active head sequence on `CONTINGENCY_TAPE` (rewound by `rollback_r0`).
    pub contingency_active_seq: u64,
    /// Total immutable records written to `CONTINGENCY_TAPE`.
    pub contingency_total_sealed: u64,
    /// Total immutable records written to `REOPEN_LOG`.
    pub reopen_total: u64,
}

/// Consistent point-in-time copy of host/observability counters for off-shift reporting.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct MetricsSnapshot {
    /// Durable checkpoints recorded.
    pub redb_checkpoints_total: u64,
    /// Active peers / witnesses observed.
    pub anchors_active: u64,
    /// Total configured peers / witnesses.
    pub anchors_configured: u64,
    /// Current conductance / capacity scale in millionths.
    pub solar_kappa_scale_millionths: u64,
    /// Total `R0` rollbacks.
    pub r0_rollbacks_total: u64,
    /// Total post-signature faults caught.
    pub hsm_fault_injections_total: u64,
    /// Total object-capability firewall violations rejected.
    pub ocap_violations_total: u64,
    /// Fleet brownout ratio in millionths.
    pub fleet_brownout_ratio_millionths: u64,
    /// Local autonomous survival halt triggers.
    pub local_halt_triggers_total: u64,
}

/// Strictly ex-post retrospective audit envelope wrapping `capiba_stoch::core::DiagnosisView`.
///
/// Implements no conversion into `core::State`, `core::Bounds`, or `core::Params`, enforcing at
/// the type level that retrospective co-diagnostic folds never drive live `State::seal` actions.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RetrospectiveAudit {
    view: DiagnosisView,
}

impl RetrospectiveAudit {
    /// Captures a read-only retrospective audit from a completed trajectory [`Diagnosis`].
    #[must_use]
    pub fn from_diagnosis(diagnosis: &Diagnosis) -> Self {
        Self {
            view: diagnosis.observe(),
        }
    }

    /// Weakest binding axis named by the completed trajectory fold, or `None` if poisoned.
    #[must_use]
    pub const fn binding_axis(&self) -> Option<Axis> {
        self.view.binding_axis
    }

    /// Whether the trajectory crossed its physical ruin barrier.
    #[must_use]
    pub const fn is_absorbed(&self) -> bool {
        self.view.absorbed
    }

    /// Ex-post reception-basin perimeter reading (`theta_basin`).
    #[must_use]
    pub const fn theta_basin(&self) -> Score {
        self.view.theta_basin
    }

    /// Returns a copy of the underlying read-only [`DiagnosisView`].
    #[must_use]
    pub const fn view(&self) -> DiagnosisView {
        self.view
    }
}

/// Level 2 off-shift diagnostic drilldown strictly separated from synchronous live triage.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Level2AuditDrilldown {
    /// Authenticated custody tape head summary.
    pub custody_heads: CustodyHeads,
    /// Retrospective ex-post triad/basin audit view.
    pub retrospective_audit: RetrospectiveAudit,
    /// Lock-free host metrics snapshot.
    pub metrics: MetricsSnapshot,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{diagnose, HaltCause, StepReading, Trajectory};

    #[test]
    fn level1_cue_packs_and_unpacks_within_10_bps_ceiling() {
        assert!(Level1Cue::within_throughput_ceiling(0));
        assert!(Level1Cue::within_throughput_ceiling(1));
        assert!(!Level1Cue::within_throughput_ceiling(2));

        let cue = Level1Cue {
            regime: RegimeTag::from_regime(&Regime::AlgedonicHalt {
                cause: HaltCause::SurvivalLatency,
            }),
            binding_axis: BindingAxisTag::from_option(Some(Axis::Vital)),
            algedonic: true,
            codd_status: CoddStatusTag::from_codd(CoddValue::ApplicableUnknown),
        };
        let packed = cue.pack();
        let unpacked = Level1Cue::unpack(packed).expect("valid cue");
        assert_eq!(unpacked, cue);
    }

    #[test]
    fn level1_cue_rejects_invalid_regime_tag() {
        let err = Level1Cue::unpack(0b0000_0111).unwrap_err();
        assert_eq!(
            err,
            DisclosureError::InvalidCueEncoding("invalid 3-bit regime tag")
        );
    }

    #[test]
    fn level2_audit_drilldown_wraps_diagnosis_cleanly() {
        let steps = [StepReading::new(
            Score::Present(700_000),
            Score::Present(400_000),
            Score::Present(800_000),
            Score::Present(650_000),
            false,
            500,
        )];
        let diag = diagnose(&Trajectory::seal(&steps));
        let audit = RetrospectiveAudit::from_diagnosis(&diag);
        assert_eq!(audit.binding_axis(), Some(Axis::Vital));
        assert!(!audit.is_absorbed());
        assert_eq!(audit.theta_basin(), Score::Present(650_000));

        let drilldown = Level2AuditDrilldown {
            custody_heads: CustodyHeads::default(),
            retrospective_audit: audit,
            metrics: MetricsSnapshot::default(),
        };
        assert_eq!(drilldown.retrospective_audit.binding_axis(), Some(Axis::Vital));
    }
}
