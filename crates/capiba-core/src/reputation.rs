//! Anti-Shadow 4D Observability & Non-Compensatory Reputation (Leontief Floor).
//!
//! 100% integer fixed-point arithmetic (`SCALE = 1_000_000`, zero float):
//! - Prevents average-based masking (Leontief Floor)
//! - Prevents shadow zones above the floor (`axis_verdicts`, `shadow_masking_risk`, `spread_ppm`)
//! - Prevents silent degradation (`rapid_degradation_alert` via temporal derivative Δ)
//! - Strictly distinguishes `Missing != 0` (`CoddValue::ApplicableUnknown` and `InsufficientData`)

use alloc::vec::Vec;
use capiba_stoch::math::epistemic::{compose_design_effects, effective_sample};
use capiba_stoch::math::{CoddValue, UNIT, integer_root_i64};

use crate::policy_params::ReputationPolicyParams;

pub const SCALE: i64 = 1_000_000;
pub const INTERIOR_THRESHOLD_PPM: i64 = 750_000;
pub const BOUNDARY_THRESHOLD_PPM: i64 = 450_000;
pub const SHADOW_SPREAD_THRESHOLD_PPM: i64 = 300_000;
pub const RAPID_DROP_THRESHOLD_PPM: i64 = 150_000;
pub const DEFAULT_MIN_QUORUM: i64 = 3;

/// Explicit opacity penalty per `entity_omission_verified` (12.0 percentage points).
pub const OPACITY_PENALTY_PER_OMISSION_PPM: i64 = 120_000;
/// Maximum ceiling for explicit opacity penalty (60.0 percentage points).
pub const MAX_OPACITY_PENALTY_PPM: i64 = 600_000;
/// Classification bands for the Official Outcome & Transparency Index.
pub const STRONG_OUTCOMES_THRESHOLD_PPM: i64 = 750_000;
pub const MODERATE_OUTCOMES_THRESHOLD_PPM: i64 = 500_000;
/// Upper critical limit for infant mortality (40.00 deaths per 1,000 live births -> 0 ppm).
pub const INFANT_MORTALITY_CRITICAL_X100: i64 = 4_000;
/// Normative PNE (Goal 7) target for IDEB Early Years (`6.0` in tenths = `60`).
pub const PNE_IDEB_EARLY_YEARS_TARGET_X10: i64 = 60;
/// Normative PNE (Goal 7) target for IDEB Late Years (`5.5` in tenths = `55`).
pub const PNE_IDEB_LATE_YEARS_TARGET_X10: i64 = 55;
/// Deprecated PT-BR alias for [`PNE_IDEB_EARLY_YEARS_TARGET_X10`].
#[deprecated(note = "Use PNE_IDEB_EARLY_YEARS_TARGET_X10")]
pub const PNE_IDEB_ANOS_INICIAIS_TARGET_X10: i64 = PNE_IDEB_EARLY_YEARS_TARGET_X10;
/// Deprecated PT-BR alias for [`PNE_IDEB_LATE_YEARS_TARGET_X10`].
#[deprecated(note = "Use PNE_IDEB_LATE_YEARS_TARGET_X10")]
pub const PNE_IDEB_ANOS_FINAIS_TARGET_X10: i64 = PNE_IDEB_LATE_YEARS_TARGET_X10;
/// Normative target for SUS/CNES public health facility coverage (25.00 per 100k pop. -> SCALE).
pub const CNES_TARGET_PER_100K_X100: i64 = 2_500;
/// Normative target for public schools/daycare coverage (20.00 per 10k youth ages 0–17 -> SCALE).
pub const SCHOOLS_TARGET_PER_10K_YOUTH_X100: i64 = 2_000;
/// Normative target for public culture and sports spaces (10.00 per 100k pop. -> SCALE).
pub const CULTURAL_SPORTS_TARGET_PER_100K_X100: i64 = 1_000;
/// Normative target for Primary Health Care (ESF) teams per 10k pop. (2.50 teams/10k -> 250).
pub const ESF_TEAMS_TARGET_PER_10K_X100: i64 = 250;
/// Normative target for SUS hospital beds per 1k pop. (2.50 beds/1k -> 250).
pub const SUS_BEDS_TARGET_PER_1K_X100: i64 = 250;
/// Population threshold below which hospital inpatient care is normally regionalized via `sus_cir`.
pub const SMALL_MUNICIPALITY_POP_THRESHOLD: i64 = 20_000;
/// Normative target for CNES ambulatory weekly hours per 10k pop. (200.00 h/10k -> 20_000).
pub const CNES_AMBULATORY_HOURS_TARGET_PER_10K_X100: i64 = 20_000;
/// Normative target for basic education enrollment rate vs. youth ages 0–17 (85.00% -> 8_500).
pub const ENROLLED_TARGET_PER_100_YOUTH_X100: i64 = 8_500;
/// Base-year per-capita LOA budget floor for `v_struct` (R$ 500.00/hab -> 50_000 cents).
pub const STRUCTURAL_LOA_FLOOR_PER_CAPITA_CENTS_BASE: i64 = 50_000;
/// Calibration constant for adaptive epistemic uncertainty `hw = 5_000_000 / sqrt(n_eff)`
/// (`n_eff = 10_000` -> `50_000 ppm`; `< 5k` -> `> 50_000 ppm`; `> 200k` -> `< 50_000 ppm`).
pub const ADAPTIVE_HW_NUMERATOR_PPM: i64 = 5_000_000;
pub const ADAPTIVE_HW_MIN_PPM: i64 = 5_000;
pub const ADAPTIVE_HW_MAX_PPM: i64 = 150_000;

/// Computes the adaptive uncertainty band half-width in `ppm` proportional to `1 / sqrt(n_eff)`,
/// reusing `compose_design_effects` and `effective_sample` from `capiba-stoch::math::epistemic`
/// in strictly float-free integer arithmetic (`EVO-B14`).
#[must_use]
pub fn adaptive_uncertainty_half_width_ppm(n_obs: i64, design_effects: &[i64]) -> i64 {
    adaptive_uncertainty_half_width_ppm_with_params(
        n_obs,
        design_effects,
        &ReputationPolicyParams::default(),
    )
}

#[must_use]
pub fn adaptive_uncertainty_half_width_ppm_with_params(
    n_obs: i64,
    design_effects: &[i64],
    params: &ReputationPolicyParams,
) -> i64 {
    let deff = if design_effects.is_empty() {
        UNIT
    } else {
        compose_design_effects(design_effects).unwrap_or(UNIT)
    };
    let n_eff = effective_sample(n_obs.max(1), deff).unwrap_or(1).max(1);
    let sqrt_n = integer_root_i64(n_eff).unwrap_or(1).max(1);
    let min_hw = params.adaptive_hw_min_ppm.max(1);
    let max_hw = params.adaptive_hw_max_ppm.max(min_hw);
    (params.adaptive_hw_numerator_ppm / sqrt_n).clamp(min_hw, max_hw)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReputationVerdict {
    InsufficientData,
    Interior,
    Boundary,
    Collapse,
}

impl ReputationVerdict {
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::InsufficientData => "insufficient_data",
            Self::Interior => "interior",
            Self::Boundary => "boundary",
            Self::Collapse => "collapse",
        }
    }

    pub const fn label_pt(self) -> &'static str {
        match self {
            Self::InsufficientData => "Dados insuficientes",
            Self::Interior => "Regular",
            Self::Boundary => "Em Alerta",
            Self::Collapse => "Crítico",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReputationAxis {
    ResolutionConfirmed,
    SlaCompliance,
    ResponseIntegrity,
}

impl ReputationAxis {
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::ResolutionConfirmed => "resolution_confirmed",
            Self::SlaCompliance => "sla_compliance",
            Self::ResponseIntegrity => "response_integrity",
        }
    }

    pub const fn label_pt(self) -> &'static str {
        match self {
            Self::ResolutionConfirmed => "Resolução Confirmada em Campo",
            Self::SlaCompliance => "Cumprimento de Prazo (SLA)",
            Self::ResponseIntegrity => "Integridade da Resposta (Anti-Maquiagem)",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TemporalDeltas {
    pub resolution_confirmed_ppm: Option<i64>,
    pub sla_compliance_ppm: Option<i64>,
    pub response_integrity_ppm: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReputationInput {
    pub total_signals: i64,
    pub eligible_signals: i64,
    pub open_signals: i64,
    pub confirmed_resolutions: i64,
    pub responses_total: i64,
    pub contested_responses: i64,
    pub overdue_or_escalated: i64,
    pub min_quorum: i64,
    pub deltas: TemporalDeltas,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReputationMetrics {
    pub total_signals: i64,
    pub eligible_signals: i64,
    pub open_signals: i64,
    pub confirmed_resolutions: i64,
    pub responses_total: i64,
    pub contested_responses: i64,
    pub overdue_or_escalated: i64,
    pub open_within_sla_signals: i64,
    pub resolution_confirmed_ppm: Option<i64>,
    /// Uncensored (Peterson/Manski) upper bound of confirmed resolution including within-SLA signals.
    pub resolution_confirmed_upper_ppm: Option<i64>,
    pub sla_compliance_ppm: Option<i64>,
    pub response_integrity_ppm: Option<i64>,
    pub leontief_floor_ppm: Option<i64>,
    pub binding_axis: Option<ReputationAxis>,
    pub verdict: ReputationVerdict,
    pub min_quorum: i64,
    pub resolution_verdict: ReputationVerdict,
    pub sla_verdict: ReputationVerdict,
    pub integrity_verdict: ReputationVerdict,
    pub spread_ppm: Option<i64>,
    pub degraded_non_binding_axes: Vec<ReputationAxis>,
    pub shadow_masking_risk: bool,
    pub deltas: TemporalDeltas,
    pub rapid_degradation_alert: bool,
}

impl ReputationMetrics {
    /// 4-state Codd representation of response integrity (`responses_total == 0` -> `ApplicableUnknown`).
    #[must_use]
    pub const fn response_integrity_codd(&self) -> CoddValue {
        match self.response_integrity_ppm {
            Some(v) => CoddValue::Known(v),
            None => CoddValue::ApplicableUnknown,
        }
    }
}

fn classify_axis(
    ppm: Option<i64>,
    eligible: i64,
    min_quorum: i64,
    params: &ReputationPolicyParams,
) -> ReputationVerdict {
    let Some(val) = ppm else {
        return ReputationVerdict::InsufficientData;
    };
    if eligible < min_quorum {
        return ReputationVerdict::InsufficientData;
    }
    if val >= params.interior_threshold_ppm {
        ReputationVerdict::Interior
    } else if val >= params.boundary_threshold_ppm {
        ReputationVerdict::Boundary
    } else {
        ReputationVerdict::Collapse
    }
}

/// Converts `ppm` (`0..=1_000_000`) to tenths of a percentage point (`0..=1000`, e.g., `755` = `75.5%`).
pub const fn ppm_to_tenths_pct(ppm: i64) -> i64 {
    (ppm + 500) / 1_000
}

pub fn compute_anti_shadow_reputation(input: ReputationInput) -> ReputationMetrics {
    compute_anti_shadow_reputation_with_params(input, &ReputationPolicyParams::default())
}

pub fn compute_anti_shadow_reputation_with_params(
    input: ReputationInput,
    params: &ReputationPolicyParams,
) -> ReputationMetrics {
    let rapid_drop = [
        input.deltas.resolution_confirmed_ppm,
        input.deltas.sla_compliance_ppm,
        input.deltas.response_integrity_ppm,
    ]
    .into_iter()
    .flatten()
    .any(|d| d <= -params.rapid_drop_threshold_ppm);

    if input.eligible_signals <= 0 {
        return ReputationMetrics {
            total_signals: input.total_signals,
            eligible_signals: 0,
            open_signals: input.open_signals,
            confirmed_resolutions: input.confirmed_resolutions,
            responses_total: input.responses_total,
            contested_responses: input.contested_responses,
            overdue_or_escalated: input.overdue_or_escalated,
            open_within_sla_signals: 0,
            resolution_confirmed_ppm: None,
            resolution_confirmed_upper_ppm: None,
            sla_compliance_ppm: None,
            response_integrity_ppm: None,
            leontief_floor_ppm: None,
            binding_axis: None,
            verdict: ReputationVerdict::InsufficientData,
            min_quorum: input.min_quorum,
            resolution_verdict: ReputationVerdict::InsufficientData,
            sla_verdict: ReputationVerdict::InsufficientData,
            integrity_verdict: ReputationVerdict::InsufficientData,
            spread_ppm: None,
            degraded_non_binding_axes: Vec::new(),
            shadow_masking_risk: false,
            deltas: input.deltas,
            rapid_degradation_alert: rapid_drop,
        };
    }

    let eligible = input.eligible_signals;
    let confirmed = input.confirmed_resolutions.clamp(0, eligible);
    let overdue_pos = input.overdue_or_escalated.max(0);
    let open_within_sla_signals = (eligible - confirmed - overdue_pos)
        .max(0)
        .min(input.open_signals.max(0));
    let on_time = (eligible - overdue_pos).max(0);

    let res_ppm = confirmed.saturating_mul(SCALE) / eligible;
    let res_upper_ppm = confirmed
        .saturating_add(open_within_sla_signals)
        .min(eligible)
        .saturating_mul(SCALE)
        / eligible;
    let sla_ppm = on_time.saturating_mul(SCALE) / eligible;
    // Strict Codd semantics: without official responses (`responses_total <= 0`), the axis is
    // `ApplicableUnknown` (`None`), NEVER synthetic 100% (`SCALE`).
    let int_ppm = if input.responses_total > 0 {
        let uncontested = (input.responses_total - input.contested_responses.max(0)).max(0);
        Some(uncontested.saturating_mul(SCALE) / input.responses_total)
    } else {
        None
    };

    let mut present_axes = Vec::with_capacity(3);
    present_axes.push((ReputationAxis::ResolutionConfirmed, res_ppm));
    present_axes.push((ReputationAxis::SlaCompliance, sla_ppm));
    if let Some(int_val) = int_ppm {
        present_axes.push((ReputationAxis::ResponseIntegrity, int_val));
    }

    let mut binding_axis = present_axes[0].0;
    let mut floor_ppm = present_axes[0].1;
    let mut max_ppm = present_axes[0].1;
    for &(ax, val) in &present_axes[1..] {
        if val < floor_ppm {
            floor_ppm = val;
            binding_axis = ax;
        }
        if val > max_ppm {
            max_ppm = val;
        }
    }

    let spread_ppm = max_ppm - floor_ppm;
    let mut degraded_non_binding = Vec::new();
    for &(ax, val) in &present_axes {
        if ax != binding_axis && val < params.interior_threshold_ppm {
            degraded_non_binding.push(ax);
        }
    }

    let shadow_masking_risk = eligible >= input.min_quorum
        && (!degraded_non_binding.is_empty()
            || (spread_ppm >= params.shadow_spread_threshold_ppm && rapid_drop));

    let raw_verdict = classify_axis(Some(floor_ppm), eligible, input.min_quorum, params);
    let uncensored_collapse = sla_ppm < params.boundary_threshold_ppm
        || int_ppm.is_some_and(|v| v < params.boundary_threshold_ppm);
    // Normative Decision 2-A + Peterson Right-Censoring (`44:189-190`, `DEC-075`):
    // - without an official response (`int_ppm == None`), never emit `Interior`;
    // - if no uncensored axis collapsed (`sla_ppm >= 50%` and `int_ppm` uncollapsed),
    //   straddling `[res_ppm, sla_ppm]` around 50% due to within-SLA open signals caps `Collapse` to `Boundary`.
    let peterson_straddle_boundary = raw_verdict == ReputationVerdict::Collapse
        && !uncensored_collapse
        && open_within_sla_signals > 0
        && res_ppm < params.boundary_threshold_ppm
        && res_upper_ppm >= params.boundary_threshold_ppm;
    let verdict = if (int_ppm.is_none() && raw_verdict == ReputationVerdict::Interior)
        || peterson_straddle_boundary
    {
        ReputationVerdict::Boundary
    } else {
        raw_verdict
    };

    ReputationMetrics {
        total_signals: input.total_signals,
        eligible_signals: eligible,
        open_signals: input.open_signals,
        confirmed_resolutions: confirmed,
        responses_total: input.responses_total,
        contested_responses: input.contested_responses,
        overdue_or_escalated: input.overdue_or_escalated,
        open_within_sla_signals,
        resolution_confirmed_ppm: Some(res_ppm),
        resolution_confirmed_upper_ppm: Some(res_upper_ppm),
        sla_compliance_ppm: Some(sla_ppm),
        response_integrity_ppm: int_ppm,
        leontief_floor_ppm: Some(floor_ppm),
        binding_axis: Some(binding_axis),
        verdict,
        min_quorum: input.min_quorum,
        resolution_verdict: {
            let raw_res = classify_axis(Some(res_ppm), eligible, input.min_quorum, params);
            if peterson_straddle_boundary && raw_res == ReputationVerdict::Collapse {
                ReputationVerdict::Boundary
            } else {
                raw_res
            }
        },
        sla_verdict: classify_axis(Some(sla_ppm), eligible, input.min_quorum, params),
        integrity_verdict: classify_axis(int_ppm, input.responses_total, input.min_quorum, params),
        spread_ppm: Some(spread_ppm),
        degraded_non_binding_axes: degraded_non_binding,
        shadow_masking_risk,
        deltas: input.deltas,
        rapid_degradation_alert: rapid_drop,
    }
}

/// LOA budget function record for the materiality rule (`>= 5%` of total authorized budget).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoaFunctionExecution {
    pub code: alloc::string::String,
    pub authorized_cents: i64,
    pub paid_cents: i64,
    pub is_vital: bool,
}

/// Summary of a single budget function (exposed in the UI even when `< 5%`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoaFunctionSummary {
    pub code: alloc::string::String,
    pub authorized_cents: i64,
    pub paid_cents: i64,
    pub execution_ppm: i64,
    pub budget_share_ppm: i64,
    pub is_vital: bool,
    pub is_material: bool,
}

/// Materiality diagnosis of LOA execution (`DEC-014`):
/// - `worst_loa_function` exposes the lowest-execution function (even if residual `< 5%`) for transparency.
/// - `material_vital_floor_ppm` and `material_vital_alert` consider only vital functions with `>= 5%`
///   of total authorized budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoaMaterialityReport {
    pub total_authorized_cents: i64,
    pub worst_loa_function: Option<LoaFunctionSummary>,
    pub material_vital_floor_ppm: Option<i64>,
    pub material_vital_alert: bool,
    pub fragmented_vital_loa_sum_ppm: i64,
    pub fragmented_vital_loa_alert: bool,
}

/// Evaluates LOA execution by function, separating full transparency from the `>= 5%` materiality rule (`DEC-014`).
#[must_use]
pub fn compute_loa_material_floor(functions: &[LoaFunctionExecution]) -> LoaMaterialityReport {
    let total_authorized_cents: i128 = functions
        .iter()
        .filter(|f| f.authorized_cents > 0)
        .map(|f| i128::from(f.authorized_cents))
        .sum();
    if total_authorized_cents <= 0 {
        return LoaMaterialityReport {
            total_authorized_cents: 0,
            worst_loa_function: None,
            material_vital_floor_ppm: None,
            material_vital_alert: false,
            fragmented_vital_loa_sum_ppm: 0,
            fragmented_vital_loa_alert: false,
        };
    }

    let mut worst_loa_function: Option<LoaFunctionSummary> = None;
    let mut material_vital_floor_ppm: Option<i64> = None;
    let mut fragmented_vital_auth: i128 = 0;
    let mut fragmented_vital_paid: i128 = 0;

    for f in functions {
        if f.authorized_cents <= 0 {
            continue;
        }
        let auth = i128::from(f.authorized_cents);
        let paid = i128::from(f.paid_cents.max(0));
        let execution_ppm = i64::try_from((paid * i128::from(SCALE)) / auth)
            .unwrap_or(SCALE)
            .clamp(0, SCALE);
        let budget_share_ppm = i64::try_from((auth * i128::from(SCALE)) / total_authorized_cents)
            .unwrap_or(SCALE)
            .clamp(0, SCALE);
        // >= 5% of total authorized budget (exact float-free: auth * 20 >= total)
        let is_material = auth.saturating_mul(20) >= total_authorized_cents;

        let candidate = LoaFunctionSummary {
            code: f.code.clone(),
            authorized_cents: f.authorized_cents,
            paid_cents: f.paid_cents,
            execution_ppm,
            budget_share_ppm,
            is_vital: f.is_vital,
            is_material,
        };

        let replace_worst = match &worst_loa_function {
            None => true,
            Some(cur) => candidate.execution_ppm < cur.execution_ppm,
        };
        if replace_worst {
            worst_loa_function = Some(candidate);
        }

        if f.is_vital && is_material {
            material_vital_floor_ppm = Some(match material_vital_floor_ppm {
                Some(cur) if cur <= execution_ppm => cur,
                _ => execution_ppm,
            });
        } else if f.is_vital && !is_material {
            fragmented_vital_auth += auth;
            fragmented_vital_paid += paid;
        }
    }

    let fragmented_vital_loa_sum_ppm = i64::try_from((fragmented_vital_auth * i128::from(SCALE)) / total_authorized_cents)
        .unwrap_or(SCALE)
        .clamp(0, SCALE);
    let fragmented_vital_exec_ppm = if fragmented_vital_auth > 0 {
        i64::try_from((fragmented_vital_paid * i128::from(SCALE)) / fragmented_vital_auth)
            .unwrap_or(SCALE)
            .clamp(0, SCALE)
    } else {
        SCALE
    };
    let fragmented_vital_loa_alert =
        fragmented_vital_auth.saturating_mul(20) >= total_authorized_cents
            && fragmented_vital_exec_ppm < MODERATE_OUTCOMES_THRESHOLD_PPM;

    let material_vital_alert =
        material_vital_floor_ppm.is_some_and(|v| v < MODERATE_OUTCOMES_THRESHOLD_PPM);
    LoaMaterialityReport {
        total_authorized_cents: i64::try_from(total_authorized_cents).unwrap_or(i64::MAX),
        worst_loa_function,
        material_vital_floor_ppm,
        material_vital_alert,
        fragmented_vital_loa_sum_ppm,
        fragmented_vital_loa_alert,
    }
}

/// Joint uncertainty band for a Nuclear Triad axis used for minimum propagation (`08:232`, `DEC-041`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AxisBand {
    pub axis: &'static str,
    pub lo_ppm: i64,
    pub hi_ppm: i64,
    pub floor_breached: bool,
}

/// Interval diagnosis of the Leontief fold under uncertainty or cross-axis overlap (`DEC-041`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriadBandDiagnosis {
    pub min_lo_ppm: Option<i64>,
    pub min_hi_ppm: Option<i64>,
    pub binding_axis_inconclusive: bool,
    pub tied_or_overlapping_axes: Vec<&'static str>,
    pub independently_breached_axes: Vec<&'static str>,
    pub inverted_axes: Vec<&'static str>,
}

/// Propagates `[min lo_k, min hi_k]` bands without hiding overlap, inversion, or lowering individual floors (`DEC-041`, `DEC-157`).
#[must_use]
pub fn evaluate_triad_bands(bands: &[AxisBand]) -> TriadBandDiagnosis {
    if bands.is_empty() {
        return TriadBandDiagnosis {
            min_lo_ppm: None,
            min_hi_ppm: None,
            binding_axis_inconclusive: false,
            tied_or_overlapping_axes: Vec::new(),
            independently_breached_axes: Vec::new(),
            inverted_axes: Vec::new(),
        };
    }

    let mut inverted_axes = Vec::new();
    let mut breached = Vec::new();
    for b in bands {
        if b.lo_ppm > b.hi_ppm {
            inverted_axes.push(b.axis);
        }
        if b.floor_breached {
            breached.push(b.axis);
        }
    }

    if !inverted_axes.is_empty() {
        let valid_min_hi = bands
            .iter()
            .filter(|b| b.lo_ppm <= b.hi_ppm)
            .map(|b| b.hi_ppm)
            .min();
        let overlapping: Vec<&'static str> = bands
            .iter()
            .filter(|b| b.lo_ppm > b.hi_ppm || valid_min_hi.is_some_and(|mh| b.lo_ppm <= mh))
            .map(|b| b.axis)
            .collect();
        return TriadBandDiagnosis {
            min_lo_ppm: None,
            min_hi_ppm: None,
            binding_axis_inconclusive: true,
            tied_or_overlapping_axes: overlapping,
            independently_breached_axes: breached,
            inverted_axes,
        };
    }

    let mut min_lo = i64::MAX;
    let mut min_hi = i64::MAX;
    for b in bands {
        min_lo = min_lo.min(b.lo_ppm);
        min_hi = min_hi.min(b.hi_ppm);
    }

    // Every axis whose lower bound falls into `[min_lo, min_hi]` may be the true minimum.
    let overlapping: Vec<&'static str> = bands
        .iter()
        .filter(|b| b.lo_ppm <= min_hi)
        .map(|b| b.axis)
        .collect();
    let binding_axis_inconclusive = overlapping.len() >= 2;

    TriadBandDiagnosis {
        min_lo_ppm: Some(min_lo),
        min_hi_ppm: Some(min_hi),
        binding_axis_inconclusive,
        tied_or_overlapping_axes: overlapping,
        independently_breached_axes: breached,
        inverted_axes,
    }
}

/// 100% integer input for the 2nd Transparent Index (Official Outcomes & Transparency).
///
/// Zero Synthetic Data Policy + 4-state Codd:
/// - `pending_connectors`, `unavailable_sources`, `measured_zero_sources`, and
///   `inapplicable_sources` NEVER penalize the public entity.
/// - Only `entity_omissions_verified` generates an explicit opacity penalty.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OfficialOutcomeInput {
    /// IDEB early years (0.0..=10.0) in tenths (e.g., 5.5 -> 55).
    pub ideb_anos_iniciais_x10: Option<i64>,
    /// IDEB late years (0.0..=10.0) in tenths (e.g., 4.9 -> 49).
    pub ideb_anos_finais_x10: Option<i64>,
    /// Normative INEP/PNE target for IDEB early years in tenths (e.g., 60 = 6.0; None uses 10.0).
    pub ideb_anos_iniciais_target_x10: Option<i64>,
    /// Normative INEP/PNE target for IDEB late years in tenths (e.g., 55 = 5.5; None uses 10.0).
    pub ideb_anos_finais_target_x10: Option<i64>,
    /// Infant mortality rate (deaths per 1,000 live births) in hundredths (e.g., 10.93 -> 1093).
    pub infant_mortality_x100: Option<i64>,
    /// Multi-year Empirical Bayes pooled/shrunk infant mortality in hundredths for `< 100` live births (`EVO-B14`).
    pub infant_mortality_smoothed_x100: Option<i64>,
    /// Signals low sample stability (< 100 live births), suppressing false critical
    /// infant-mortality alerts caused by small-municipality point volatility unless multi-year
    /// Bayesian-shrunk evidence is available.
    pub small_live_births_lt_100: bool,
    /// Adequate sanitation (%) in tenths (e.g., 79.4% -> 794).
    pub sanitation_pct_x10: Option<i64>,
    /// Literacy rate (%) in tenths (e.g., 94.5% -> 945).
    pub literacy_pct_x10: Option<i64>,
    /// LOA budget execution (paid/authorized) in ppm (`0..=1_000_000`).
    pub loa_execution_ppm: Option<i64>,
    /// Public SUS/CNES health facility coverage per 100k population in hundredths (25.00 -> 2500).
    pub cnes_per_100k_x100: Option<i64>,
    /// Primary Care (ESF) teams per 10k population in hundredths (2.50 -> 250).
    pub esf_teams_per_10k_x100: Option<i64>,
    /// SUS beds per 1k population in hundredths (2.50 -> 250).
    pub sus_beds_per_1k_x100: Option<i64>,
    /// CNES weekly ambulatory hours per 10k population in hundredths (200.00 -> 20_000).
    pub cnes_ambulatory_hours_per_10k_x100: Option<i64>,
    /// Public schools/daycare coverage per 10k youth (ages 0–17) in hundredths (20.00 -> 2000).
    pub schools_per_10k_youth_x100: Option<i64>,
    /// Basic education enrolled students per 100 youth (ages 0–17) in hundredths (85.00% -> 8_500).
    pub enrolled_per_100_youth_x100: Option<i64>,
    /// Auditable official provenance coverage in ppm (zero penalty for `pending`/`unavailable`).
    pub official_provenance_coverage_ppm: Option<i64>,
    /// PNCP contract transparency in ppm (`SCALE` if ingested/measured zero, `None` if pending).
    pub pncp_transparency_ppm: Option<i64>,
    /// Public culture & sports spaces per 100k population in hundredths (10.00 -> 1000).
    pub cultural_sports_per_100k_x100: Option<i64>,
    /// Official sources actually ingested.
    pub ingested_sources: u32,
    /// Verified public-entity omissions (sole source of opacity penalty).
    pub entity_omissions_verified: u32,
    /// Bureaucratic capacity-constrained gaps (`< 20k`, transition year, 1-cycle delay): NEVER penalized.
    pub capacity_constrained_gaps: u32,
    /// Connectors still pending in Capiba (never penalize the entity).
    pub pending_connectors: u32,
    /// External sources temporarily unavailable (never penalize the entity).
    pub unavailable_sources: u32,
    /// Sources legitimately measured with value zero (`0 != missing`, never penalize).
    pub measured_zero_sources: u32,
    /// Structurally inapplicable sources (`CoddValue::Inapplicable`, never penalize).
    pub inapplicable_sources: u32,
}

/// Deterministic output of the 2nd Transparent Index (Official Outcomes & Transparency).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfficialOutcomeScore {
    pub base_outcome_ppm: Option<i64>,
    pub opacity_penalty_ppm: i64,
    pub final_score_ppm: Option<i64>,
    pub audited_metrics_count: u32,
    pub not_audited_sources_count: u32,
    pub opacity_alert: bool,
    pub verdict_code: &'static str,
    pub binding_axis: Option<&'static str>,
    pub binding_axis_inconclusive: bool,
    /// `true` only when all three axes share anchored OLC calibration (`Ch. 41 §6`).
    pub olc_calibrated: bool,
    pub s_vital_ppm: Option<i64>,
    pub s_epi_ppm: Option<i64>,
    pub s_gov_ppm: Option<i64>,
    /// Official source provenance coverage kept strictly decoupled from `s_epi_ppm` (`EVO-B15`).
    pub provenance_coverage_ppm: Option<i64>,
    /// Unaggregated native shortfalls against the moderate floor (`500_000` ppm) per axis (`Ch. 41 §6`).
    pub vital_shortfall_ppm: Option<i64>,
    pub epistemic_shortfall_ppm: Option<i64>,
    pub governance_shortfall_ppm: Option<i64>,
    pub critical_vital_alert: bool,
    pub capacity_support_needed: bool,
}

impl OfficialOutcomeScore {
    pub fn verdict_label_pt(&self) -> &'static str {
        official_outcome_verdict_label_pt(self.verdict_code)
    }
}

pub fn official_outcome_verdict_label_pt(code: &str) -> &'static str {
    match code {
        "strong_outcomes" => "Resultados Oficiais Fortes",
        "moderate_outcomes" => "Resultados Oficiais Moderados",
        "critical_outcomes" => "Resultados Oficiais Críticos",
        "opacity_penalized" => "Penalizado por Opacidade Verificada",
        "not_audited" => "Não Auditado (Sem Métricas Oficiais)",
        _ => "Não Auditado",
    }
}

fn min_present<I: IntoIterator<Item = Option<i64>>>(items: I) -> Option<i64> {
    let mut best: Option<i64> = None;
    for val in items.into_iter().flatten() {
        best = Some(match best {
            Some(cur) if cur <= val => cur,
            _ => val,
        });
    }
    best
}

/// Regionalized SUS CIR (`sus_cir`) hospital context for small municipalities (`< 20_000` hab).
///
/// Small municipalities under `20_000` inhabitants routinely deliver inpatient care via a
/// pactuated microregional SUS CIR (`Comissão Intergestores Regional`) referral network rather
/// than maintaining local hospital beds (`cnes_leitos_sus = 0`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SusCirHospitalContext {
    /// Total municipal population in integer residents.
    pub population_total: Option<i64>,
    /// `true` when the municipality is linked to a pactuated `sus_cir` hospital network.
    pub sus_cir_pactuated: bool,
    /// Regionalized `sus_cir` hospital beds per 1k population in hundredths (`2.50 -> 250`).
    pub cir_sus_beds_per_1k_x100: Option<i64>,
}

/// Computes the 2nd Transparent Index (Official Outcomes & Transparency) in 100% integer arithmetic
/// via a Leontief fold across 3 non-compensable axes (`vital`, `epistemic`, `governance`).
///
/// Rules:
/// 1. Normalizes each present real indicator to `0..=SCALE` (`1_000_000`).
/// 2. `s_vital_ppm` = minimum of present vital indicators (`infant_mortality`, `sanitation`, `cnes_per_100k`).
/// 3. `s_epi_ppm` = minimum of present epistemic indicators (`ideb_early_years`, `ideb_late_years`, `literacy`, `schools_per_10k_youth`, `official_provenance_coverage`).
/// 4. `s_gov_ppm` = `min(loa_execution, ...) - opacity_penalty_ppm` (clamped `>= 0`).
///    If no governance indicator is audited, `s_gov_ppm` remains `None` (no synthetic data)
///    and the penalty is applied explicitly to `final_score_ppm` without erasing `vital` and `epistemic`.
/// 5. Non-collapsible co-diagnosis: `opacity_alert == true` NEVER overwrites `"critical_outcomes"`
///    when `final_score_ppm < MODERATE_OUTCOMES_THRESHOLD_PPM` or `critical_vital_alert == true`.
pub fn compute_official_outcome_index(input: &OfficialOutcomeInput) -> OfficialOutcomeScore {
    compute_official_outcome_index_with_cir(input, &SusCirHospitalContext::default())
}

/// Computes the 2nd Transparent Index respecting the regionalized `sus_cir` hospital network
/// for municipalities `< 20_000` inhabitants (avoiding false critical vital alerts when
/// hospital care is pactuated via microregion/CIR).
pub fn compute_official_outcome_index_with_cir(
    input: &OfficialOutcomeInput,
    cir_ctx: &SusCirHospitalContext,
) -> OfficialOutcomeScore {
    compute_official_outcome_index_with_cir_and_params(
        input,
        cir_ctx,
        &ReputationPolicyParams::default(),
    )
}

/// Versioned-policy variant of [`compute_official_outcome_index_with_cir`].
pub fn compute_official_outcome_index_with_cir_and_params(
    input: &OfficialOutcomeInput,
    cir_ctx: &SusCirHospitalContext,
    params: &ReputationPolicyParams,
) -> OfficialOutcomeScore {
    let mut count: u32 = 0;

    let ideb_early_norm = input.ideb_anos_iniciais_x10.map(|v| {
        count = count.saturating_add(1);
        match input.ideb_anos_iniciais_target_x10.filter(|&t| t > 0) {
            Some(target) => (v.clamp(0, target).saturating_mul(SCALE)) / target,
            None => v.clamp(0, 100).saturating_mul(SCALE / 100),
        }
    });
    let ideb_late_norm = input.ideb_anos_finais_x10.map(|v| {
        count = count.saturating_add(1);
        match input.ideb_anos_finais_target_x10.filter(|&t| t > 0) {
            Some(target) => (v.clamp(0, target).saturating_mul(SCALE)) / target,
            None => v.clamp(0, 100).saturating_mul(SCALE / 100),
        }
    });
    let effective_mort_x100 = if input.small_live_births_lt_100 {
        input.infant_mortality_smoothed_x100
    } else {
        input.infant_mortality_x100
    };
    let mort_norm = effective_mort_x100.map(|v| {
        count = count.saturating_add(1);
        let crit = params.infant_mortality_critical_x100.max(1);
        let clamped = v.clamp(0, crit);
        (crit - clamped).saturating_mul(SCALE) / crit
    });
    let sanitation_norm = input.sanitation_pct_x10.map(|v| {
        count = count.saturating_add(1);
        v.clamp(0, 1_000).saturating_mul(SCALE / 1_000)
    });
    let literacy_norm = input.literacy_pct_x10.map(|v| {
        count = count.saturating_add(1);
        v.clamp(0, 1_000).saturating_mul(SCALE / 1_000)
    });
    let loa_norm = input.loa_execution_ppm.map(|v| {
        count = count.saturating_add(1);
        v.clamp(0, SCALE)
    });
    let mut norm_cap = |val_opt: Option<i64>, target: i64| -> Option<i64> {
        val_opt.map(|v| {
            count = count.saturating_add(1);
            let safe_target = target.max(1);
            let num = i128::from(v.clamp(0, safe_target)).saturating_mul(i128::from(SCALE));
            i64::try_from(num / i128::from(safe_target)).unwrap_or(SCALE)
        })
    };
    let esf_norm = norm_cap(input.esf_teams_per_10k_x100, params.esf_teams_target_per_10k_x100);
    let small_mun_cir_regionalized = cir_ctx.sus_cir_pactuated
        && cir_ctx
            .population_total
            .is_some_and(|pop| pop > 0 && pop < params.small_municipality_pop_threshold);
    let effective_sus_beds_x100 = if small_mun_cir_regionalized {
        match (input.sus_beds_per_1k_x100, cir_ctx.cir_sus_beds_per_1k_x100) {
            (Some(local), Some(cir)) => Some(local.max(cir)),
            (None, Some(cir)) => Some(cir),
            // Local inpatient bed count == 0 in a <20k municipality with pactuated sus_cir
            // is structurally inapplicable locally rather than a vital collapse.
            (Some(0), None) => None,
            (Some(local), None) => Some(local),
            (None, None) => None,
        }
    } else {
        input.sus_beds_per_1k_x100
    };
    let beds_norm = norm_cap(effective_sus_beds_x100, params.sus_beds_target_per_1k_x100);
    let amb_norm = norm_cap(
        input.cnes_ambulatory_hours_per_10k_x100,
        params.cnes_ambulatory_hours_target_per_10k_x100,
    );
    let health_capacity_norm = min_present([esf_norm, beds_norm, amb_norm]);
    let cnes_norm = if health_capacity_norm.is_none() {
        norm_cap(input.cnes_per_100k_x100, params.cnes_target_per_100k_x100)
    } else {
        None
    };
    let health_net_norm = health_capacity_norm.or(cnes_norm);

    let enrolled_norm = norm_cap(
        input.enrolled_per_100_youth_x100,
        params.enrolled_target_per_100_youth_x100,
    );
    let schools_norm = if enrolled_norm.is_none() {
        norm_cap(
            input.schools_per_10k_youth_x100,
            params.schools_target_per_10k_youth_x100,
        )
    } else {
        None
    };
    let edu_net_norm = enrolled_norm.or(schools_norm);
    // Provenance coverage stays in the epistemic transparency channel (`provenance_coverage_ppm`)
    // and never alters `s_epi_ppm` educational construct validity (`EVO-B15`).
    let provenance_coverage_ppm = input.official_provenance_coverage_ppm.map(|v| v.clamp(0, SCALE));
    // `pncp_transparency_ppm` (binary 1M/None) and `cultural_sports_per_100k_x100` (sparse
    // collaborative `mapas_culturais` registry) stay in diagnostics/provenance only so they never
    // distort `s_gov_ppm` or fabricate 100% governance when LOA is absent.
    let _pncp_diag = input.pncp_transparency_ppm;
    let _cultural_diag = input.cultural_sports_per_100k_x100;

    let opacity_penalty_ppm = i64::from(input.entity_omissions_verified)
        .saturating_mul(params.opacity_penalty_per_omission_ppm)
        .clamp(0, params.max_opacity_penalty_ppm);
    let opacity_alert = input.entity_omissions_verified > 0;
    let not_audited_sources_count = input
        .pending_connectors
        .saturating_add(input.unavailable_sources);

    let s_vital_ppm = min_present([mort_norm, sanitation_norm, health_net_norm]);
    let s_epi_ppm = min_present([
        ideb_early_norm,
        ideb_late_norm,
        literacy_norm,
        edu_net_norm,
    ]);
    let base_gov_ppm = loa_norm;
    let s_gov_ppm = base_gov_ppm.map(|gov| gov.saturating_sub(opacity_penalty_ppm).max(0));

    let base_outcome_ppm = min_present([s_vital_ppm, s_epi_ppm, base_gov_ppm]);

    // Post-opacity Leontief fold over present axes.
    // If LOA is absent and opacity_penalty_ppm > 0, apply the penalty explicitly
    // to the minimum of present axes without fabricating synthetic LOA.
    let mut binding_axis: Option<&'static str> = None;
    let mut final_min: Option<i64> = None;
    let mut tied_min_axes: usize = 0;
    for (axis_name, axis_val) in [
        ("vital", s_vital_ppm),
        ("epistemic", s_epi_ppm),
        ("governance", s_gov_ppm),
    ] {
        if let Some(val) = axis_val {
            match final_min {
                Some(cur) if cur < val => {}
                Some(cur) if cur == val => {
                    tied_min_axes += 1;
                }
                _ => {
                    final_min = Some(val);
                    binding_axis = Some(axis_name);
                    tied_min_axes = 1;
                }
            }
        }
    }
    let binding_axis_inconclusive = tied_min_axes >= 2;

    let final_score_ppm = if base_gov_ppm.is_none() && opacity_penalty_ppm > 0 {
        final_min.map(|m| m.saturating_sub(opacity_penalty_ppm).max(0))
    } else {
        final_min
    };

    let critical_vital_alert =
        s_vital_ppm.is_some_and(|v| v < params.moderate_outcomes_threshold_ppm);

    let is_critical = critical_vital_alert
        || final_score_ppm.is_some_and(|score| score < params.moderate_outcomes_threshold_ppm);

    let verdict_code = if is_critical {
        "critical_outcomes"
    } else if opacity_alert {
        "opacity_penalized"
    } else if let Some(score) = final_score_ppm {
        if score >= params.strong_outcomes_threshold_ppm {
            "strong_outcomes"
        } else if score >= params.moderate_outcomes_threshold_ppm {
            "moderate_outcomes"
        } else {
            "critical_outcomes"
        }
    } else {
        "not_audited"
    };

    let shortfall_ppm = |axis_opt: Option<i64>| {
        axis_opt.map(|v| (params.moderate_outcomes_threshold_ppm - v).max(0))
    };

    OfficialOutcomeScore {
        base_outcome_ppm,
        opacity_penalty_ppm,
        final_score_ppm,
        audited_metrics_count: count,
        not_audited_sources_count,
        opacity_alert,
        verdict_code,
        binding_axis,
        binding_axis_inconclusive,
        olc_calibrated: false,
        s_vital_ppm,
        s_epi_ppm,
        s_gov_ppm,
        provenance_coverage_ppm,
        vital_shortfall_ppm: shortfall_ppm(s_vital_ppm),
        epistemic_shortfall_ppm: shortfall_ppm(s_epi_ppm),
        governance_shortfall_ppm: shortfall_ppm(s_gov_ppm),
        critical_vital_alert,
        capacity_support_needed: input.capacity_constrained_gaps > 0,
    }
}

/// 100% integer input (float-free, 4-state Codd) for the Structural Load Seal.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StructuralLoadInput {
    /// Residents per Tutelary Council in hundredths (`100_000.0` -> `10_000_000`).
    pub hab_por_ct_x100: Option<i64>,
    /// Protection network coverage in hundredths of % (`65.0%` -> `6_500`).
    pub cobertura_pct_x100: Option<i64>,
    /// Total territory population in integer residents (`> 0`).
    pub population_total: Option<i64>,
    /// Known public facilities count (`None` if Axis B is not ingested and count is 0).
    pub facilities_count: Option<i64>,
    /// LOA authorized budget in integer cents (`> 0`).
    pub loa_authorized_cents: Option<i64>,
    /// LOA paid budget in integer cents.
    pub loa_paid_cents: Option<i64>,
    /// Cumulative IPCA deflation factor `ipca(loa_year) / ipca(base_year)` in `ppm` (`SCALE = 1_000_000`).
    /// Adjusts [`STRUCTURAL_LOA_FLOOR_PER_CAPITA_CENTS_BASE`] into nominal `loa_year` reais (`EVO-B15`).
    pub loa_floor_ipca_factor_ppm: Option<i64>,
}

/// Deterministic integer output for the Structural Load Seal (`v_struct` × `v_op`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StructuralLoadMetrics {
    pub level: &'static str,
    pub framing: &'static str,
    pub v_struct_ppm: Option<i64>,
    pub v_op_ppm: Option<i64>,
    pub facilities_per_100k_x100: Option<i64>,
    pub loa_execution_ppm: Option<i64>,
    pub loa_authorized_per_capita_cents: Option<i64>,
    /// IPCA-deflated LOA per-capita budget expressed in base-year real cents when factor is available.
    pub loa_real_per_capita_cents: Option<i64>,
}

/// Computes `v_struct` and `v_op` in fixed-point (`SCALE = 1_000_000`, zero float),
/// strictly preserving `None` (Codd `ApplicableUnknown`) when LOA or Axis B
/// has not yet been ingested.
#[must_use]
pub fn compute_structural_load_metrics(input: &StructuralLoadInput) -> StructuralLoadMetrics {
    compute_structural_load_metrics_with_params(input, &ReputationPolicyParams::default())
}

/// Versioned-policy variant of [`compute_structural_load_metrics`].
#[must_use]
pub fn compute_structural_load_metrics_with_params(
    input: &StructuralLoadInput,
    params: &ReputationPolicyParams,
) -> StructuralLoadMetrics {
    let loa_execution_ppm = match (input.loa_authorized_cents, input.loa_paid_cents) {
        (Some(auth), Some(paid)) if auth > 0 => {
            let num = i128::from(paid.max(0)).saturating_mul(i128::from(SCALE));
            let exec = i64::try_from(num / i128::from(auth)).unwrap_or(SCALE);
            Some(exec.clamp(0, SCALE))
        }
        _ => None,
    };
    let v_op_ppm = loa_execution_ppm.map(|exec| (SCALE - exec).clamp(0, SCALE));

    let loa_authorized_per_capita_cents = match (input.loa_authorized_cents, input.population_total)
    {
        (Some(auth), Some(pop)) if auth > 0 && pop > 0 => Some(auth / pop),
        _ => None,
    };

    // Pilot branch (CONANDA / protection network): exact integer arithmetic
    if input.hab_por_ct_x100.is_some() || input.cobertura_pct_x100.is_some() {
        let mut v_struct: i64 = 0;
        if let Some(h) = input.hab_por_ct_x100
            && h > 10_000_000
        {
            let ratio = (i128::from(h - 10_000_000) * 500_000) / 10_000_000;
            v_struct = v_struct.max(i64::try_from(ratio).unwrap_or(SCALE));
        }
        if let Some(c) = input.cobertura_pct_x100
            && c < 10_000
        {
            let gap = i128::from(10_000 - c) * 100;
            v_struct = v_struct.max(i64::try_from(gap).unwrap_or(SCALE));
        }
        v_struct = v_struct.clamp(0, SCALE);
        let framing = if v_struct >= 400_000 && v_struct >= v_op_ppm.unwrap_or(0) {
            "structural_scarcity"
        } else if v_op_ppm.is_some_and(|vo| vo >= 400_000) {
            "operational_gap"
        } else {
            "balanced"
        };
        let level = if input.hab_por_ct_x100.is_some_and(|v| v > 18_000_000)
            || input.cobertura_pct_x100.is_some_and(|v| v < 4_000)
        {
            "severe_underfunding"
        } else if input.hab_por_ct_x100.is_some_and(|v| v > 12_000_000)
            || input.cobertura_pct_x100.is_some_and(|v| v < 6_500)
        {
            "high_load"
        } else {
            "normal"
        };
        return StructuralLoadMetrics {
            level,
            framing,
            v_struct_ppm: Some(v_struct),
            v_op_ppm,
            facilities_per_100k_x100: None,
            loa_execution_ppm,
            loa_authorized_per_capita_cents,
            loa_real_per_capita_cents: None,
        };
    }

    let loa_real_per_capita_cents = match (
        loa_authorized_per_capita_cents,
        input.loa_floor_ipca_factor_ppm,
    ) {
        (Some(pc), Some(f)) if f > 0 => Some(
            i64::try_from((i128::from(pc) * i128::from(SCALE)) / i128::from(f)).unwrap_or(pc),
        ),
        _ => None,
    };

    // National branch: strict Codd — without known facilities or per-capita LOA -> v_struct_ppm = None
    let facilities_per_100k_x100 = match (input.facilities_count, input.population_total) {
        (Some(fc), Some(pop)) if pop > 0 => {
            let num = i128::from(fc.max(0)).saturating_mul(10_000_000);
            Some(i64::try_from(num / i128::from(pop)).unwrap_or(i64::MAX))
        }
        _ => None,
    };

    let mut v_struct_opt: Option<i64> = None;
    let cnes_target = params.cnes_target_per_100k_x100.max(1);
    if let Some(rate_x100) = facilities_per_100k_x100 {
        let scarcity = if rate_x100 < cnes_target {
            let num = i128::from(cnes_target - rate_x100) * i128::from(SCALE);
            i64::try_from(num / i128::from(cnes_target))
                .unwrap_or(SCALE)
                .clamp(0, SCALE)
        } else {
            0
        };
        v_struct_opt = Some(scarcity);
    }
    let base_loa_floor = params.structural_loa_floor_per_capita_cents_base.max(1);
    let effective_floor_cents = match input.loa_floor_ipca_factor_ppm {
        Some(f) if f > 0 => i64::try_from(
            (i128::from(base_loa_floor) * i128::from(f)) / i128::from(SCALE),
        )
        .unwrap_or(base_loa_floor)
        .max(1),
        _ => base_loa_floor,
    };
    if let Some(auth_pc_cents) = loa_authorized_per_capita_cents {
        let budget_scarcity = if auth_pc_cents < effective_floor_cents {
            let num = i128::from(effective_floor_cents - auth_pc_cents) * i128::from(SCALE);
            i64::try_from(num / i128::from(effective_floor_cents))
                .unwrap_or(SCALE)
                .clamp(0, SCALE)
        } else {
            0
        };
        v_struct_opt = Some(v_struct_opt.map_or(budget_scarcity, |prev| prev.max(budget_scarcity)));
    }

    if v_struct_opt.is_none() && v_op_ppm.is_none() {
        return StructuralLoadMetrics {
            level: "unknown",
            framing: "unknown",
            v_struct_ppm: None,
            v_op_ppm: None,
            facilities_per_100k_x100,
            loa_execution_ppm,
            loa_authorized_per_capita_cents,
            loa_real_per_capita_cents,
        };
    }

    let framing = if v_struct_opt.is_some_and(|vs| vs >= 400_000 && vs >= v_op_ppm.unwrap_or(0)) {
        "structural_scarcity"
    } else if v_op_ppm.is_some_and(|vo| vo >= 400_000) {
        "operational_gap"
    } else {
        "balanced"
    };

    let level = if v_struct_opt.is_some_and(|v| v >= 700_000) {
        "severe_underfunding"
    } else if v_struct_opt.is_some_and(|v| v >= 400_000)
        || v_op_ppm.is_some_and(|v| v >= 400_000)
    {
        "high_load"
    } else {
        "normal"
    };

    StructuralLoadMetrics {
        level,
        framing,
        v_struct_ppm: v_struct_opt,
        v_op_ppm,
        facilities_per_100k_x100,
        loa_execution_ppm,
        loa_authorized_per_capita_cents,
        loa_real_per_capita_cents,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anti_shadow_catches_non_binding_degradation_and_rapid_drop() {
        let m = compute_anti_shadow_reputation(ReputationInput {
            total_signals: 10,
            eligible_signals: 10,
            open_signals: 8,
            confirmed_resolutions: 2,
            responses_total: 4,
            contested_responses: 2,
            overdue_or_escalated: 1,
            min_quorum: 3,
            deltas: TemporalDeltas::default(),
        });
        assert_eq!(m.open_within_sla_signals, 7);
        assert_eq!(m.verdict, ReputationVerdict::Boundary);
        assert_eq!(m.binding_axis, Some(ReputationAxis::ResolutionConfirmed));
        assert_eq!(m.integrity_verdict, ReputationVerdict::Boundary);
        assert!(m.shadow_masking_risk);
        assert_eq!(
            m.degraded_non_binding_axes,
            alloc::vec![ReputationAxis::ResponseIntegrity]
        );
        assert_eq!(m.spread_ppm, Some(700_000));

        // Without open signals within SLA (remaining closed without resolution), uncensored collapse fires.
        let closed_collapse = compute_anti_shadow_reputation(ReputationInput {
            total_signals: 10,
            eligible_signals: 10,
            open_signals: 0,
            confirmed_resolutions: 2,
            responses_total: 4,
            contested_responses: 2,
            overdue_or_escalated: 1,
            min_quorum: 3,
            deltas: TemporalDeltas::default(),
        });
        assert_eq!(closed_collapse.open_within_sla_signals, 0);
        assert_eq!(closed_collapse.verdict, ReputationVerdict::Collapse);
        assert!(closed_collapse.shadow_masking_risk);
        assert_eq!(closed_collapse.spread_ppm, Some(700_000));

        let drop = compute_anti_shadow_reputation(ReputationInput {
            total_signals: 8,
            eligible_signals: 8,
            open_signals: 1,
            confirmed_resolutions: 7,
            responses_total: 8,
            contested_responses: 1,
            overdue_or_escalated: 1,
            min_quorum: 3,
            deltas: TemporalDeltas {
                resolution_confirmed_ppm: Some(-200_000),
                sla_compliance_ppm: Some(0),
                response_integrity_ppm: Some(0),
            },
        });
        assert_eq!(drop.verdict, ReputationVerdict::Interior);
        assert!(drop.rapid_degradation_alert);
    }

    #[test]
    fn anti_shadow_treats_zero_responses_as_codd_applicable_unknown() {
        let m = compute_anti_shadow_reputation(ReputationInput {
            total_signals: 5,
            eligible_signals: 5,
            open_signals: 2,
            confirmed_resolutions: 4,
            responses_total: 0,
            contested_responses: 0,
            overdue_or_escalated: 0,
            min_quorum: 3,
            deltas: TemporalDeltas::default(),
        });
        assert_eq!(m.response_integrity_ppm, None);
        assert_eq!(m.response_integrity_codd(), CoddValue::ApplicableUnknown);
        assert_eq!(m.integrity_verdict, ReputationVerdict::InsufficientData);
        // Leontief floor over present axes: min(800_000, 1_000_000) = 800_000,
        // but Normative Decision 2-A caps ceiling at Boundary while responses_total == 0 (A-mark).
        assert_eq!(m.leontief_floor_ppm, Some(800_000));
        assert_eq!(m.binding_axis, Some(ReputationAxis::ResolutionConfirmed));
        assert_eq!(m.spread_ppm, Some(200_000));
        assert_eq!(m.verdict, ReputationVerdict::Boundary);

        // When there is a real collapse (< 450_000) with zero responses, preserve Collapse (do not mask)
        let collapsed = compute_anti_shadow_reputation(ReputationInput {
            total_signals: 5,
            eligible_signals: 5,
            open_signals: 4,
            confirmed_resolutions: 1,
            responses_total: 0,
            contested_responses: 0,
            overdue_or_escalated: 3,
            min_quorum: 3,
            deltas: TemporalDeltas::default(),
        });
        assert_eq!(collapsed.verdict, ReputationVerdict::Collapse);
    }

    #[test]
    fn structural_load_metrics_respects_codd_and_zero_float() {
        // Without Axis B ingested and without LOA -> everything unknown/None (never v_struct=100% or v_op=0)
        let missing_all = compute_structural_load_metrics(&StructuralLoadInput {
            population_total: Some(100_000),
            facilities_count: None,
            loa_authorized_cents: None,
            loa_paid_cents: None,
            ..StructuralLoadInput::default()
        });
        assert_eq!(missing_all.level, "unknown");
        assert_eq!(missing_all.framing, "unknown");
        assert_eq!(missing_all.v_struct_ppm, None);
        assert_eq!(missing_all.v_op_ppm, None);

        // Axis B ingested with 0 facilities and no LOA -> v_struct known, v_op stays None
        let axis_b_zero_only = compute_structural_load_metrics(&StructuralLoadInput {
            population_total: Some(160_000),
            facilities_count: Some(0),
            loa_authorized_cents: None,
            loa_paid_cents: None,
            ..StructuralLoadInput::default()
        });
        assert_eq!(axis_b_zero_only.level, "severe_underfunding");
        assert_eq!(axis_b_zero_only.v_struct_ppm, Some(1_000_000));
        assert_eq!(axis_b_zero_only.v_op_ppm, None);

        // Pilot branch without LOA -> v_struct known and v_op = None (never Some(0))
        let pilot_no_loa = compute_structural_load_metrics(&StructuralLoadInput {
            hab_por_ct_x100: Some(15_000_000),
            cobertura_pct_x100: Some(8_000),
            ..StructuralLoadInput::default()
        });
        assert_eq!(pilot_no_loa.level, "high_load");
        assert_eq!(pilot_no_loa.v_struct_ppm, Some(250_000));
        assert_eq!(pilot_no_loa.v_op_ppm, None);
    }

    #[test]
    fn official_outcome_never_penalizes_pending_unavailable_zero_or_inapplicable() {
        let clean = compute_official_outcome_index(&OfficialOutcomeInput {
            ideb_anos_iniciais_x10: Some(80),
            ideb_anos_finais_x10: Some(76),
            infant_mortality_x100: Some(800),
            sanitation_pct_x10: Some(850),
            literacy_pct_x10: Some(950),
            loa_execution_ppm: Some(800_000),
            ingested_sources: 6,
            entity_omissions_verified: 0,
            pending_connectors: 0,
            unavailable_sources: 0,
            measured_zero_sources: 0,
            inapplicable_sources: 0,
            ..OfficialOutcomeInput::default()
        });
        let with_gaps = compute_official_outcome_index(&OfficialOutcomeInput {
            ideb_anos_iniciais_x10: Some(80),
            ideb_anos_finais_x10: Some(76),
            infant_mortality_x100: Some(800),
            sanitation_pct_x10: Some(850),
            literacy_pct_x10: Some(950),
            loa_execution_ppm: Some(800_000),
            ingested_sources: 6,
            entity_omissions_verified: 0,
            pending_connectors: 10,
            unavailable_sources: 5,
            measured_zero_sources: 3,
            inapplicable_sources: 4,
            ..OfficialOutcomeInput::default()
        });

        assert_eq!(with_gaps.opacity_penalty_ppm, 0);
        assert!(!with_gaps.opacity_alert);
        assert_eq!(with_gaps.base_outcome_ppm, clean.base_outcome_ppm);
        assert_eq!(with_gaps.final_score_ppm, clean.final_score_ppm);
        assert_eq!(with_gaps.verdict_code, clean.verdict_code);
        assert_eq!(with_gaps.verdict_code, "strong_outcomes");
        assert_eq!(with_gaps.s_vital_ppm, Some(800_000));
        assert_eq!(with_gaps.s_epi_ppm, Some(760_000));
        assert_eq!(with_gaps.s_gov_ppm, Some(800_000));
        assert_eq!(with_gaps.binding_axis, Some("epistemic"));
        assert!(!with_gaps.critical_vital_alert);
        assert_eq!(with_gaps.audited_metrics_count, 6);
        assert_eq!(with_gaps.not_audited_sources_count, 15);
    }

    #[test]
    fn official_outcome_leontief_fold_prevents_compensatory_masking_and_co_diagnoses_opacity() {
        // Case 1: High IDEB/literacy/LOA, but critical infant mortality -> NO compensation and opacity does NOT overwrite!
        let critical_with_opacity = compute_official_outcome_index(&OfficialOutcomeInput {
            ideb_anos_iniciais_x10: Some(85),
            ideb_anos_finais_x10: Some(80),
            infant_mortality_x100: Some(2800), // (4000-2800)/4000 = 300_000 ppm (< 500_000)
            sanitation_pct_x10: Some(900),
            literacy_pct_x10: Some(950),
            loa_execution_ppm: Some(900_000),
            ingested_sources: 6,
            entity_omissions_verified: 2, // 240_000 ppm opacity penalty
            ..OfficialOutcomeInput::default()
        });
        assert_eq!(critical_with_opacity.s_vital_ppm, Some(300_000));
        assert_eq!(critical_with_opacity.s_epi_ppm, Some(800_000));
        assert_eq!(critical_with_opacity.s_gov_ppm, Some(660_000));
        assert_eq!(critical_with_opacity.final_score_ppm, Some(300_000));
        assert_eq!(critical_with_opacity.binding_axis, Some("vital"));
        assert!(critical_with_opacity.critical_vital_alert);
        assert!(critical_with_opacity.opacity_alert);
        assert_eq!(critical_with_opacity.verdict_code, "critical_outcomes");

        // Case 2: Strong outcomes, but 1 verified omission degrades governance without becoming critical -> opacity_penalized
        let healthy_with_opacity = compute_official_outcome_index(&OfficialOutcomeInput {
            ideb_anos_iniciais_x10: Some(80),
            ideb_anos_finais_x10: Some(78),
            infant_mortality_x100: Some(800),
            sanitation_pct_x10: Some(850),
            literacy_pct_x10: Some(950),
            loa_execution_ppm: Some(800_000),
            ingested_sources: 6,
            entity_omissions_verified: 1,
            ..OfficialOutcomeInput::default()
        });
        assert_eq!(healthy_with_opacity.s_gov_ppm, Some(680_000));
        assert_eq!(healthy_with_opacity.final_score_ppm, Some(680_000));
        assert_eq!(healthy_with_opacity.binding_axis, Some("governance"));
        assert!(!healthy_with_opacity.critical_vital_alert);
        assert!(healthy_with_opacity.opacity_alert);
        assert_eq!(healthy_with_opacity.verdict_code, "opacity_penalized");

        // Case 3: Absent LOA + opacity > 0 does not erase s_vital_ppm / s_epi_ppm
        let missing_loa_with_opacity = compute_official_outcome_index(&OfficialOutcomeInput {
            infant_mortality_x100: Some(1000), // 750_000
            sanitation_pct_x10: Some(800),     // 800_000 -> vital = 750_000
            literacy_pct_x10: Some(900),       // epi = 900_000
            loa_execution_ppm: None,
            entity_omissions_verified: 1, // -120_000 -> final = 630_000
            ..OfficialOutcomeInput::default()
        });
        assert_eq!(missing_loa_with_opacity.s_vital_ppm, Some(750_000));
        assert_eq!(missing_loa_with_opacity.s_epi_ppm, Some(900_000));
        assert_eq!(missing_loa_with_opacity.s_gov_ppm, None);
        assert_eq!(missing_loa_with_opacity.base_outcome_ppm, Some(750_000));
        assert_eq!(missing_loa_with_opacity.final_score_ppm, Some(630_000));
        assert!(missing_loa_with_opacity.opacity_alert);
        assert_eq!(missing_loa_with_opacity.verdict_code, "opacity_penalized");
    }

    #[test]
    fn official_outcome_zero_synthetic_when_all_metrics_missing() {
        let empty = compute_official_outcome_index(&OfficialOutcomeInput {
            pending_connectors: 10,
            unavailable_sources: 5,
            ..OfficialOutcomeInput::default()
        });
        assert_eq!(empty.base_outcome_ppm, None);
        assert_eq!(empty.final_score_ppm, None);
        assert_eq!(empty.opacity_penalty_ppm, 0);
        assert_eq!(empty.audited_metrics_count, 0);
        assert_eq!(empty.not_audited_sources_count, 15);
        assert!(!empty.opacity_alert);
        assert_eq!(empty.binding_axis, None);
        assert_eq!(empty.s_vital_ppm, None);
        assert_eq!(empty.s_epi_ppm, None);
        assert_eq!(empty.s_gov_ppm, None);
        assert!(!empty.critical_vital_alert);
        assert_eq!(empty.verdict_code, "not_audited");

        let missing_with_omission = compute_official_outcome_index(&OfficialOutcomeInput {
            entity_omissions_verified: 2,
            pending_connectors: 4,
            ..OfficialOutcomeInput::default()
        });
        assert_eq!(missing_with_omission.base_outcome_ppm, None);
        assert_eq!(missing_with_omission.final_score_ppm, None);
        assert_eq!(
            missing_with_omission.opacity_penalty_ppm,
            2 * OPACITY_PENALTY_PER_OMISSION_PPM
        );
        assert!(missing_with_omission.opacity_alert);
        assert_eq!(missing_with_omission.verdict_code, "opacity_penalized");
    }

    #[test]
    fn official_outcome_verdict_bands_and_mortality_direction() {
        let low_mort = compute_official_outcome_index(&OfficialOutcomeInput {
            infant_mortality_x100: Some(800),
            ..OfficialOutcomeInput::default()
        });
        let high_mort = compute_official_outcome_index(&OfficialOutcomeInput {
            infant_mortality_x100: Some(2800),
            ..OfficialOutcomeInput::default()
        });
        assert!(low_mort.final_score_ppm > high_mort.final_score_ppm);
        assert_eq!(low_mort.verdict_code, "strong_outcomes");
        assert!(!low_mort.critical_vital_alert);
        assert_eq!(high_mort.verdict_code, "critical_outcomes");
        assert!(high_mort.critical_vital_alert);

        let moderate = compute_official_outcome_index(&OfficialOutcomeInput {
            ideb_anos_iniciais_x10: Some(60),
            sanitation_pct_x10: Some(600),
            ..OfficialOutcomeInput::default()
        });
        assert_eq!(moderate.base_outcome_ppm, Some(600_000));
        assert_eq!(moderate.verdict_code, "moderate_outcomes");
    }

    #[test]
    fn extended_three_surfaces_respect_leontief_and_codd_non_compensation() {
        let low_cnes_high_sanitation = compute_official_outcome_index(&OfficialOutcomeInput {
            infant_mortality_x100: Some(800),  // 800_000
            sanitation_pct_x10: Some(950),     // 950_000
            cnes_per_100k_x100: Some(1_000),   // 10.0/100k -> 400_000 (< 500_000!)
            ideb_anos_iniciais_x10: Some(80),  // 800_000
            schools_per_10k_youth_x100: Some(2_000), // 1_000_000
            official_provenance_coverage_ppm: Some(900_000),
            loa_execution_ppm: Some(850_000),
            pncp_transparency_ppm: Some(1_000_000),
            cultural_sports_per_100k_x100: Some(1_000), // 1_000_000
            ..OfficialOutcomeInput::default()
        });
        assert_eq!(low_cnes_high_sanitation.s_vital_ppm, Some(400_000));
        assert_eq!(low_cnes_high_sanitation.s_epi_ppm, Some(800_000));
        assert_eq!(low_cnes_high_sanitation.s_gov_ppm, Some(850_000));
        assert!(low_cnes_high_sanitation.critical_vital_alert);
        assert_eq!(low_cnes_high_sanitation.binding_axis, Some("vital"));
        assert_eq!(low_cnes_high_sanitation.verdict_code, "critical_outcomes");
        assert_eq!(low_cnes_high_sanitation.audited_metrics_count, 6);
        assert_eq!(low_cnes_high_sanitation.provenance_coverage_ppm, Some(900_000));

        // Varying API provenance coverage must never depress or inflate educational `s_epi_ppm` (`EVO-B15`).
        let low_prov = compute_official_outcome_index(&OfficialOutcomeInput {
            ideb_anos_iniciais_x10: Some(80),
            official_provenance_coverage_ppm: Some(100_000),
            ..OfficialOutcomeInput::default()
        });
        let high_prov = compute_official_outcome_index(&OfficialOutcomeInput {
            ideb_anos_iniciais_x10: Some(80),
            official_provenance_coverage_ppm: Some(950_000),
            ..OfficialOutcomeInput::default()
        });
        assert_eq!(low_prov.s_epi_ppm, high_prov.s_epi_ppm);
        assert_eq!(low_prov.s_epi_ppm, Some(800_000));
        assert_eq!(low_prov.provenance_coverage_ppm, Some(100_000));

        // Sparse cultural registry does not drag down s_gov_ppm, and binary PNCP without LOA does not fabricate 100%.
        let low_culture_keeps_loa_gov = compute_official_outcome_index(&OfficialOutcomeInput {
            infant_mortality_x100: Some(800),
            ideb_anos_iniciais_x10: Some(80),
            loa_execution_ppm: Some(900_000),
            pncp_transparency_ppm: Some(1_000_000),
            cultural_sports_per_100k_x100: Some(150),
            ..OfficialOutcomeInput::default()
        });
        assert_eq!(low_culture_keeps_loa_gov.s_gov_ppm, Some(900_000));
        assert_eq!(low_culture_keeps_loa_gov.s_vital_ppm, Some(800_000));
        assert_eq!(low_culture_keeps_loa_gov.s_epi_ppm, Some(800_000));
        assert_eq!(low_culture_keeps_loa_gov.verdict_code, "strong_outcomes");

        let pncp_without_loa = compute_official_outcome_index(&OfficialOutcomeInput {
            infant_mortality_x100: Some(800),
            ideb_anos_iniciais_x10: Some(80),
            loa_execution_ppm: None,
            pncp_transparency_ppm: Some(1_000_000),
            ..OfficialOutcomeInput::default()
        });
        assert_eq!(
            pncp_without_loa.s_gov_ppm, None,
            "binary pncp_transparency_ppm without LOA must not fabricate 100% governance"
        );

        // Low sample stability (<100 live births) suppresses false mortality critical_vital_alert
        let small_births_suppressed = compute_official_outcome_index(&OfficialOutcomeInput {
            infant_mortality_x100: Some(3_000), // 30/1k from minimal sample
            small_live_births_lt_100: true,
            sanitation_pct_x10: Some(850),
            ..OfficialOutcomeInput::default()
        });
        assert!(!small_births_suppressed.critical_vital_alert);
        assert_eq!(small_births_suppressed.s_vital_ppm, Some(850_000));

        // Even with <100 live births, critical sanitation still triggers critical_vital_alert
        let small_births_low_san = compute_official_outcome_index(&OfficialOutcomeInput {
            infant_mortality_x100: Some(3_000),
            small_live_births_lt_100: true,
            sanitation_pct_x10: Some(300),
            ..OfficialOutcomeInput::default()
        });
        assert!(small_births_low_san.critical_vital_alert);
        assert_eq!(small_births_low_san.s_vital_ppm, Some(300_000));
    }

    #[test]
    fn integrity_verdict_uses_responses_total_not_signals_quorum() {
        let rep = compute_anti_shadow_reputation(ReputationInput {
            total_signals: 5,
            eligible_signals: 5,
            open_signals: 4,
            confirmed_resolutions: 0,
            responses_total: 1,
            contested_responses: 1,
            overdue_or_escalated: 0,
            min_quorum: 3,
            deltas: TemporalDeltas::default(),
        });
        assert_eq!(rep.response_integrity_ppm, Some(0));
        assert_eq!(
            rep.integrity_verdict,
            ReputationVerdict::InsufficientData,
            "1 response below min_quorum=3 must not emit integrity Collapse"
        );
    }

    #[test]
    fn loa_materiality_threshold_ignores_sub_5pct_rubric_for_collapse() {
        let report = compute_loa_material_floor(&[
            LoaFunctionExecution {
                code: alloc::string::String::from("10-Saúde"),
                authorized_cents: 96_000_000,
                paid_cents: 80_000_000, // 83.3%
                is_vital: true,
            },
            LoaFunctionExecution {
                code: alloc::string::String::from("08-Assistência Social"),
                authorized_cents: 4_000_000, // 4% (< 5%)
                paid_cents: 400_000,         // 10%
                is_vital: true,
            },
        ]);
        assert!(!report.material_vital_alert);
        assert_eq!(report.material_vital_floor_ppm, Some(833_333));
        let worst = report.worst_loa_function.expect("worst loa function");
        assert_eq!(worst.code, "08-Assistência Social");
        assert!(!worst.is_material);

        let material_report = compute_loa_material_floor(&[
            LoaFunctionExecution {
                code: alloc::string::String::from("10-Saúde"),
                authorized_cents: 90_000_000,
                paid_cents: 81_000_000,
                is_vital: true,
            },
            LoaFunctionExecution {
                code: alloc::string::String::from("08-Assistência Social"),
                authorized_cents: 10_000_000, // 10% (>= 5%)
                paid_cents: 2_000_000,        // 20%
                is_vital: true,
            },
        ]);
        assert!(material_report.material_vital_alert);
        assert_eq!(material_report.material_vital_floor_ppm, Some(200_000));
    }

    #[test]
    fn triad_band_overlap_sets_inconclusive_without_hiding_floor_breaches() {
        let diag = evaluate_triad_bands(&[
            AxisBand {
                axis: "epistemic",
                lo_ppm: 400_000,
                hi_ppm: 700_000,
                floor_breached: true,
            },
            AxisBand {
                axis: "vital",
                lo_ppm: 200_000,
                hi_ppm: 500_000,
                floor_breached: true,
            },
            AxisBand {
                axis: "governance",
                lo_ppm: 600_000,
                hi_ppm: 800_000,
                floor_breached: false,
            },
        ]);
        assert_eq!(diag.min_lo_ppm, Some(200_000));
        assert_eq!(diag.min_hi_ppm, Some(500_000));
        assert!(diag.binding_axis_inconclusive);
        assert_eq!(diag.tied_or_overlapping_axes, alloc::vec!["epistemic", "vital"]);
        assert_eq!(diag.independently_breached_axes, alloc::vec!["epistemic", "vital"]);
        assert!(diag.inverted_axes.is_empty());
    }

    #[test]
    fn inverted_triad_band_is_quarantined_without_hiding_floor_breaches() {
        let diag = evaluate_triad_bands(&[
            AxisBand {
                axis: "epistemic",
                lo_ppm: 700_000,
                hi_ppm: 400_000,
                floor_breached: true,
            },
            AxisBand {
                axis: "vital",
                lo_ppm: 300_000,
                hi_ppm: 600_000,
                floor_breached: true,
            },
            AxisBand {
                axis: "governance",
                lo_ppm: 750_000,
                hi_ppm: 850_000,
                floor_breached: false,
            },
        ]);
        assert_eq!(diag.min_lo_ppm, None);
        assert_eq!(diag.min_hi_ppm, None);
        assert!(diag.binding_axis_inconclusive);
        assert_eq!(diag.inverted_axes, alloc::vec!["epistemic"]);
        assert_eq!(diag.tied_or_overlapping_axes, alloc::vec!["epistemic", "vital"]);
        assert_eq!(diag.independently_breached_axes, alloc::vec!["epistemic", "vital"]);
    }

    #[test]
    fn ideb_target_anchor_scales_against_pne_or_municipal_target() {
        let pne_scaled = compute_official_outcome_index(&OfficialOutcomeInput {
            ideb_anos_iniciais_x10: Some(58),
            ideb_anos_iniciais_target_x10: Some(PNE_IDEB_EARLY_YEARS_TARGET_X10),
            ..OfficialOutcomeInput::default()
        });
        assert_eq!(pne_scaled.s_epi_ppm, Some(966_666));
        assert_eq!(pne_scaled.verdict_code, "strong_outcomes");

        let exceeded_target = compute_official_outcome_index(&OfficialOutcomeInput {
            ideb_anos_iniciais_x10: Some(65),
            ideb_anos_iniciais_target_x10: Some(PNE_IDEB_EARLY_YEARS_TARGET_X10),
            ..OfficialOutcomeInput::default()
        });
        assert_eq!(exceeded_target.s_epi_ppm, Some(SCALE));
    }

    #[test]
    fn official_outcome_discloses_uncalibrated_olc_and_native_shortfalls() {
        let score = compute_official_outcome_index(&OfficialOutcomeInput {
            sanitation_pct_x10: Some(350),   // 350_000 -> shortfall 150_000
            literacy_pct_x10: Some(620),     // 620_000 -> shortfall 0
            loa_execution_ppm: Some(410_000), // 410_000 -> shortfall 90_000
            ..OfficialOutcomeInput::default()
        });
        assert!(!score.olc_calibrated);
        assert_eq!(score.vital_shortfall_ppm, Some(150_000));
        assert_eq!(score.epistemic_shortfall_ppm, Some(0));
        assert_eq!(score.governance_shortfall_ppm, Some(90_000));
    }

    #[test]
    fn peterson_right_censoring_bounds_straddle_to_boundary_without_false_collapse() {
        let within_sla = compute_anti_shadow_reputation(ReputationInput {
            total_signals: 5,
            eligible_signals: 5,
            open_signals: 5,
            confirmed_resolutions: 0,
            responses_total: 0,
            contested_responses: 0,
            overdue_or_escalated: 0,
            min_quorum: 3,
            deltas: TemporalDeltas::default(),
        });
        assert_eq!(within_sla.resolution_confirmed_ppm, Some(0));
        assert_eq!(within_sla.resolution_confirmed_upper_ppm, Some(SCALE));
        assert_eq!(within_sla.sla_compliance_ppm, Some(SCALE));
        assert_eq!(within_sla.open_within_sla_signals, 5);
        assert_eq!(within_sla.verdict, ReputationVerdict::Boundary);
        assert_eq!(within_sla.resolution_verdict, ReputationVerdict::Boundary);

        // When SLA expires (>50% overdue), true collapse fires as expected.
        let expired = compute_anti_shadow_reputation(ReputationInput {
            total_signals: 5,
            eligible_signals: 5,
            open_signals: 5,
            confirmed_resolutions: 0,
            responses_total: 0,
            contested_responses: 0,
            overdue_or_escalated: 4,
            min_quorum: 3,
            deltas: TemporalDeltas::default(),
        });
        assert_eq!(expired.sla_compliance_ppm, Some(200_000));
        assert_eq!(expired.open_within_sla_signals, 1);
        assert_eq!(expired.verdict, ReputationVerdict::Collapse);
    }

    #[test]
    fn adaptive_hw_scales_inversely_with_sqrt_n_eff_and_deff() {
        let small = adaptive_uncertainty_half_width_ppm(3_000, &[UNIT]);
        let anchor = adaptive_uncertainty_half_width_ppm(10_000, &[UNIT]);
        let large = adaptive_uncertainty_half_width_ppm(250_000, &[UNIT]);
        assert!(small > 50_000, "<5k pop must have hw > 50_000 ppm, got {small}");
        assert_eq!(anchor, 50_000);
        assert!(large < 50_000, ">200k pop must have hw < 50_000 ppm, got {large}");

        let noisy = adaptive_uncertainty_half_width_ppm(10_000, &[1_250_000, 1_250_000]);
        assert!(noisy > anchor, "composed DEFF > 1 must widen uncertainty band");
    }

    #[test]
    fn capacity_metrics_and_smoothed_mortality_work_in_integer_tcb() {
        let with_smoothed = compute_official_outcome_index(&OfficialOutcomeInput {
            infant_mortality_x100: Some(3_000),
            infant_mortality_smoothed_x100: Some(1_200),
            small_live_births_lt_100: true,
            sanitation_pct_x10: Some(900),
            esf_teams_per_10k_x100: Some(250),
            sus_beds_per_1k_x100: Some(250),
            cnes_ambulatory_hours_per_10k_x100: Some(20_000),
            cnes_per_100k_x100: Some(500), // consolidated network, fewer buildings
            enrolled_per_100_youth_x100: Some(8_500),
            schools_per_10k_youth_x100: Some(400),
            ideb_anos_iniciais_x10: Some(80),
            official_provenance_coverage_ppm: Some(200_000),
            ..OfficialOutcomeInput::default()
        });
        // (4000 - 1200) / 4000 = 700_000 ppm (does not drop to None when smoothed is provided)
        assert_eq!(with_smoothed.s_vital_ppm, Some(700_000));
        assert_eq!(with_smoothed.s_epi_ppm, Some(800_000));
        assert_eq!(with_smoothed.provenance_coverage_ppm, Some(200_000));
    }

    #[test]
    fn structural_load_deflates_budget_floor_with_ipca_factor() {
        let y2020 = compute_structural_load_metrics(&StructuralLoadInput {
            population_total: Some(100_000),
            facilities_count: Some(30),
            loa_authorized_cents: Some(5_000_000_000), // R$ 500/hab nominal in 2020
            loa_paid_cents: Some(4_500_000_000),
            loa_floor_ipca_factor_ppm: Some(1_000_000),
            ..StructuralLoadInput::default()
        });
        let y2024_nominal_same_real = compute_structural_load_metrics(&StructuralLoadInput {
            population_total: Some(100_000),
            facilities_count: Some(30),
            loa_authorized_cents: Some(6_400_000_000), // R$ 640/hab nominal in 2024 (+28% IPCA)
            loa_paid_cents: Some(5_760_000_000),
            loa_floor_ipca_factor_ppm: Some(1_280_000),
            ..StructuralLoadInput::default()
        });
        let y2024_eroded = compute_structural_load_metrics(&StructuralLoadInput {
            population_total: Some(100_000),
            facilities_count: Some(30),
            loa_authorized_cents: Some(5_000_000_000), // R$ 500/hab nominal in 2024 -> eroded!
            loa_paid_cents: Some(4_500_000_000),
            loa_floor_ipca_factor_ppm: Some(1_280_000),
            ..StructuralLoadInput::default()
        });
        assert_eq!(y2020.v_struct_ppm, Some(0));
        assert_eq!(y2024_nominal_same_real.v_struct_ppm, Some(0));
        assert_eq!(y2024_nominal_same_real.loa_real_per_capita_cents, Some(50_000));
        assert!(y2024_eroded.v_struct_ppm.unwrap_or(0) > 200_000);
        assert!(y2024_eroded.loa_real_per_capita_cents.unwrap_or(0) < 40_000);
    }

    #[test]
    fn capacity_constrained_gaps_do_not_penalize_and_fragmented_loa_is_flagged() {
        let out = compute_official_outcome_index(&OfficialOutcomeInput {
            loa_execution_ppm: Some(800_000),
            sanitation_pct_x10: Some(800),
            ideb_anos_iniciais_x10: Some(80),
            capacity_constrained_gaps: 2,
            entity_omissions_verified: 0,
            ..OfficialOutcomeInput::default()
        });
        assert!(out.capacity_support_needed);
        assert_eq!(out.opacity_penalty_ppm, 0);
        assert!(!out.opacity_alert);
        assert_eq!(out.final_score_ppm, Some(800_000));

        let frag = compute_loa_material_floor(&[
            LoaFunctionExecution {
                code: alloc::string::String::from("04"),
                authorized_cents: 94_000,
                paid_cents: 94_000,
                is_vital: false,
            },
            LoaFunctionExecution {
                code: alloc::string::String::from("10"),
                authorized_cents: 3_000,
                paid_cents: 600,
                is_vital: true,
            },
            LoaFunctionExecution {
                code: alloc::string::String::from("17"),
                authorized_cents: 3_000,
                paid_cents: 600,
                is_vital: true,
            },
        ]);
        assert_eq!(frag.fragmented_vital_loa_sum_ppm, 60_000);
        assert!(frag.fragmented_vital_loa_alert);
    }

    #[test]
    fn small_municipality_lt_20k_respects_regionalized_sus_cir_hospital_network() {
        let base_small_input = OfficialOutcomeInput {
            infant_mortality_x100: Some(800),               // 800_000
            sanitation_pct_x10: Some(850),                  // 850_000
            esf_teams_per_10k_x100: Some(250),              // 1_000_000
            sus_beds_per_1k_x100: Some(0),                  // 0 local hospital beds
            cnes_ambulatory_hours_per_10k_x100: Some(20_000), // 1_000_000
            ideb_anos_iniciais_x10: Some(80),               // 800_000
            loa_execution_ppm: Some(850_000),               // 850_000
            ..OfficialOutcomeInput::default()
        };

        // 1. Without sus_cir pactuation (or >= 20k hab), 0 local beds produces vital collapse = 0.
        let unpactuated = compute_official_outcome_index_with_cir(
            &base_small_input,
            &SusCirHospitalContext {
                population_total: Some(12_000),
                sus_cir_pactuated: false,
                cir_sus_beds_per_1k_x100: None,
            },
        );
        assert_eq!(unpactuated.s_vital_ppm, Some(0));
        assert!(unpactuated.critical_vital_alert);
        assert_eq!(unpactuated.verdict_code, "critical_outcomes");

        let large_mun = compute_official_outcome_index_with_cir(
            &base_small_input,
            &SusCirHospitalContext {
                population_total: Some(25_000),
                sus_cir_pactuated: true,
                cir_sus_beds_per_1k_x100: Some(250),
            },
        );
        assert_eq!(large_mun.s_vital_ppm, Some(0));
        assert!(large_mun.critical_vital_alert);

        // 2. < 20k with pactuated sus_cir + regional beds uses CIR hospital capacity without punishing local 0.
        let cir_covered = compute_official_outcome_index_with_cir(
            &base_small_input,
            &SusCirHospitalContext {
                population_total: Some(12_000),
                sus_cir_pactuated: true,
                cir_sus_beds_per_1k_x100: Some(250), // 2.50 beds/1k in CIR microregion
            },
        );
        assert_eq!(cir_covered.s_vital_ppm, Some(800_000));
        assert!(!cir_covered.critical_vital_alert);
        assert_eq!(cir_covered.verdict_code, "strong_outcomes");

        // 3. < 20k with pactuated sus_cir but CIR beds not separately ingested yet keeps local 0 inapplicable
        //    and relies on primary care (ESF + ambulatory) instead of punishing to 0.
        let cir_inapplicable_local = compute_official_outcome_index_with_cir(
            &base_small_input,
            &SusCirHospitalContext {
                population_total: Some(12_000),
                sus_cir_pactuated: true,
                cir_sus_beds_per_1k_x100: None,
            },
        );
        assert_eq!(cir_inapplicable_local.s_vital_ppm, Some(800_000));
        assert!(!cir_inapplicable_local.critical_vital_alert);
        assert_eq!(cir_inapplicable_local.verdict_code, "strong_outcomes");

        // 4. If the CIR regional hospital network itself has severe bed deficit (e.g. 0.50/1k -> 200_000 ppm),
        //    the real regional deficit is surfaced honestly.
        let cir_deficit = compute_official_outcome_index_with_cir(
            &base_small_input,
            &SusCirHospitalContext {
                population_total: Some(12_000),
                sus_cir_pactuated: true,
                cir_sus_beds_per_1k_x100: Some(50),
            },
        );
        assert_eq!(cir_deficit.s_vital_ppm, Some(200_000));
        assert!(cir_deficit.critical_vital_alert);
    }
}
