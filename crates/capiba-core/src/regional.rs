//! Pure `#![no_std]` integer multi-scale aggregation & adaptive algedonic kernel.
//!
//! Zero floating-point arithmetic (`SCALE = 1_000_000`, `i128` accumulators).
//! Preserves Codd 4-state semantics, Manski MNAR tail gating, intra-regional
//! Leontief floor, exact ratio-of-sums, Kish DEFF, Simpson reversal detection,
//! and adaptive `Level1Cue` projection (`<= 10 bits/s`).

use alloc::vec::Vec;
use capiba_stoch::disclosure::{BindingAxisTag, CoddStatusTag, Level1Cue, RegimeTag};
use capiba_stoch::math::epistemic::effective_sample;
use capiba_stoch::math::paraconsistent::FdeState;
use capiba_stoch::math::{CoddValue, ScaleKind, UNIT, integer_root, kish_design_effect};

pub const SCALE: i64 = 1_000_000;
pub const BASE_COLLAPSE_TERRITORY_PPM: i64 = 20_000;
pub const BASE_COLLAPSE_ENTITY_PPM: i64 = 10_000;
pub const POP_EXPOSURE_ENTER_PPM: i64 = 100_000;
pub const POP_EXPOSURE_EXIT_PPM: i64 = 50_000;
pub const HUB_DEPENDENCY_ENTER_PPM: i64 = 250_000;
pub const COVERAGE_KNOWN_FLOOR_PPM: i64 = 800_000;
pub const COVERAGE_TAIL_FLOOR_PPM: i64 = 900_000;
pub const BOUNDARY_FLOOR_PPM: i64 = 450_000;
pub const INTERIOR_FLOOR_PPM: i64 = 750_000;
pub const SIMPSON_THRESHOLD_PPM: i64 = 500_000;
pub const PROVISIONAL_MANIFEST_MARGIN_PPM: i64 = 50_000;
/// Minimum population floor before intersectional rates automatically escalate to RGI/RGInt.
pub const INTERSECTIONAL_MIN_POPULATION: i64 = 5_000;
/// Minimum event count floor before intersectional rates automatically escalate to RGI/RGInt.
pub const INTERSECTIONAL_MIN_EVENTS: i64 = 5;
/// RCL per-capita tier cutoffs in cents/inhabitant (`R$ 3k`, `R$ 5k`, `R$ 8k`).
pub const RCL_TIER_3K_CENTS: i64 = 300_000;
pub const RCL_TIER_5K_CENTS: i64 = 500_000;
pub const RCL_TIER_8K_CENTS: i64 = 800_000;

/// Canonical aggregation mode for territorial rollups (prevents silent clamping or scale distortion).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricAggregationMode {
    /// Exact ratio of summed extensive numerators and denominators across leaves.
    RatioOfSums {
        numerator_key: &'static str,
        denominator_key: &'static str,
        unit_multiplier_ppm: i64,
        clamp_to_unit: bool,
    },
    /// Intensive index weighted by an extensive base key with declared `x10_000` domain scale.
    WeightedIntensiveIndex {
        domain_max_x10000: i64,
        weight_key: &'static str,
        fallback_weight_key: &'static str,
        clamp_to_unit: bool,
    },
    /// Extensive additive total across leaves.
    ExtensiveSum {
        unit_scale_x10000: i64,
        missing_is_measured_zero_if_ingested: bool,
    },
}

/// Canonical aggregation specification for a registered territorial metric.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetricAggregationSpec {
    pub metric_code: &'static str,
    pub scale_kind: ScaleKind,
    pub mode: MetricAggregationMode,
    pub domain_scale_x10k: i64,
    pub clamp_to_unit: bool,
    pub missing_is_measured_zero_if_source_ingested: bool,
}

impl MetricAggregationSpec {
    /// Returns `true` iff this specification's measurement scale permits cardinal aggregation.
    #[must_use]
    pub const fn permits_aggregation(self) -> bool {
        self.scale_kind.permits_arithmetic_mean()
    }
}

/// Canonical catalog of registered territorial rollup metrics.
///
/// Ordinal/nominal metrics (such as `capag_nota_score`) and unregistered codes are
/// intentionally excluded so rollups fail closed instead of silently clamping raw values.
pub const CANONICAL_METRIC_AGGREGATION_SPECS: &[MetricAggregationSpec] = &[
    MetricAggregationSpec {
        metric_code: "saneamento_adequado_pct",
        scale_kind: ScaleKind::Ratio,
        mode: MetricAggregationMode::WeightedIntensiveIndex {
            domain_max_x10000: 1_000_000,
            weight_key: "domicilios_ocupados",
            fallback_weight_key: "populacao_total",
            clamp_to_unit: true,
        },
        domain_scale_x10k: 1_000_000,
        clamp_to_unit: true,
        missing_is_measured_zero_if_source_ingested: false,
    },
    MetricAggregationSpec {
        metric_code: "sinisa_agua_atendimento_pop_pct",
        scale_kind: ScaleKind::Ratio,
        mode: MetricAggregationMode::WeightedIntensiveIndex {
            domain_max_x10000: 1_000_000,
            weight_key: "populacao_total",
            fallback_weight_key: "populacao_total",
            clamp_to_unit: true,
        },
        domain_scale_x10k: 1_000_000,
        clamp_to_unit: true,
        missing_is_measured_zero_if_source_ingested: false,
    },
    MetricAggregationSpec {
        metric_code: "sinisa_esgoto_atendimento_pop_pct",
        scale_kind: ScaleKind::Ratio,
        mode: MetricAggregationMode::WeightedIntensiveIndex {
            domain_max_x10000: 1_000_000,
            weight_key: "populacao_total",
            fallback_weight_key: "populacao_total",
            clamp_to_unit: true,
        },
        domain_scale_x10k: 1_000_000,
        clamp_to_unit: true,
        missing_is_measured_zero_if_source_ingested: false,
    },
    MetricAggregationSpec {
        metric_code: "inep_escolas_esgoto_pct",
        scale_kind: ScaleKind::Ratio,
        mode: MetricAggregationMode::WeightedIntensiveIndex {
            domain_max_x10000: 1_000_000,
            weight_key: "inep_escolas_total",
            fallback_weight_key: "populacao_total",
            clamp_to_unit: true,
        },
        domain_scale_x10k: 1_000_000,
        clamp_to_unit: true,
        missing_is_measured_zero_if_source_ingested: false,
    },
    MetricAggregationSpec {
        metric_code: "idhm",
        scale_kind: ScaleKind::IntervalScale,
        mode: MetricAggregationMode::WeightedIntensiveIndex {
            domain_max_x10000: 10_000,
            weight_key: "populacao_total",
            fallback_weight_key: "populacao_total",
            clamp_to_unit: true,
        },
        domain_scale_x10k: 10_000,
        clamp_to_unit: true,
        missing_is_measured_zero_if_source_ingested: false,
    },
    MetricAggregationSpec {
        metric_code: "indice_gini",
        scale_kind: ScaleKind::Ratio,
        mode: MetricAggregationMode::WeightedIntensiveIndex {
            domain_max_x10000: 10_000,
            weight_key: "populacao_total",
            fallback_weight_key: "populacao_total",
            clamp_to_unit: true,
        },
        domain_scale_x10k: 10_000,
        clamp_to_unit: true,
        missing_is_measured_zero_if_source_ingested: false,
    },
    MetricAggregationSpec {
        metric_code: "ideb_anos_iniciais",
        scale_kind: ScaleKind::IntervalScale,
        mode: MetricAggregationMode::WeightedIntensiveIndex {
            domain_max_x10000: 100_000,
            weight_key: "inep_matriculas_basica",
            fallback_weight_key: "populacao_total",
            clamp_to_unit: true,
        },
        domain_scale_x10k: 100_000,
        clamp_to_unit: true,
        missing_is_measured_zero_if_source_ingested: false,
    },
    MetricAggregationSpec {
        metric_code: "ideb_anos_finais",
        scale_kind: ScaleKind::IntervalScale,
        mode: MetricAggregationMode::WeightedIntensiveIndex {
            domain_max_x10000: 100_000,
            weight_key: "inep_matriculas_basica",
            fallback_weight_key: "populacao_total",
            clamp_to_unit: true,
        },
        domain_scale_x10k: 100_000,
        clamp_to_unit: true,
        missing_is_measured_zero_if_source_ingested: false,
    },
    MetricAggregationSpec {
        metric_code: "taxa_mortalidade_infantil",
        scale_kind: ScaleKind::Ratio,
        mode: MetricAggregationMode::RatioOfSums {
            numerator_key: "sim_obitos_infantis",
            denominator_key: "sinasc_nascidos_vivos",
            unit_multiplier_ppm: 1_000_000,
            clamp_to_unit: false,
        },
        domain_scale_x10k: 1_000_000,
        clamp_to_unit: false,
        missing_is_measured_zero_if_source_ingested: false,
    },
    MetricAggregationSpec {
        metric_code: "pnae_agricultura_familiar_pct",
        scale_kind: ScaleKind::Ratio,
        mode: MetricAggregationMode::RatioOfSums {
            numerator_key: "pnae_valor_agricultura_familiar_brl",
            denominator_key: "pnae_valor_transferido_brl",
            unit_multiplier_ppm: 1_000_000,
            clamp_to_unit: false,
        },
        domain_scale_x10k: 1_000_000,
        clamp_to_unit: false,
        missing_is_measured_zero_if_source_ingested: false,
    },
    MetricAggregationSpec {
        metric_code: "anatel_sombra_digital_flag",
        scale_kind: ScaleKind::Ratio,
        mode: MetricAggregationMode::RatioOfSums {
            numerator_key: "pop_sombra",
            denominator_key: "populacao_total",
            unit_multiplier_ppm: 1_000_000,
            clamp_to_unit: true,
        },
        domain_scale_x10k: 10_000,
        clamp_to_unit: true,
        missing_is_measured_zero_if_source_ingested: false,
    },
    MetricAggregationSpec {
        metric_code: "populacao_total",
        scale_kind: ScaleKind::Ratio,
        mode: MetricAggregationMode::ExtensiveSum {
            unit_scale_x10000: 10_000,
            missing_is_measured_zero_if_ingested: false,
        },
        domain_scale_x10k: 10_000,
        clamp_to_unit: false,
        missing_is_measured_zero_if_source_ingested: false,
    },
    MetricAggregationSpec {
        metric_code: "mte_lista_suja_empregadores_total",
        scale_kind: ScaleKind::Ratio,
        mode: MetricAggregationMode::ExtensiveSum {
            unit_scale_x10000: 10_000,
            missing_is_measured_zero_if_ingested: true,
        },
        domain_scale_x10k: 10_000,
        clamp_to_unit: false,
        missing_is_measured_zero_if_source_ingested: true,
    },
    MetricAggregationSpec {
        metric_code: "emendas_cgu_pago_brl",
        scale_kind: ScaleKind::Ratio,
        mode: MetricAggregationMode::ExtensiveSum {
            unit_scale_x10000: 10_000,
            missing_is_measured_zero_if_ingested: true,
        },
        domain_scale_x10k: 10_000,
        clamp_to_unit: false,
        missing_is_measured_zero_if_source_ingested: true,
    },
];

/// Looks up the canonical aggregation specification for a metric code.
///
/// Rejects ordinal/nominal metrics (e.g., `capag_nota_score`) and unregistered codes by returning `None`.
#[must_use]
pub fn lookup_metric_aggregation_spec(metric_code: &str) -> Option<MetricAggregationSpec> {
    let trimmed = metric_code.trim();
    if trimmed.is_empty() {
        return None;
    }
    CANONICAL_METRIC_AGGREGATION_SPECS
        .iter()
        .copied()
        .find(|spec| spec.metric_code.eq_ignore_ascii_case(trimmed) && spec.permits_aggregation())
}

/// Canonical table of recent Brazilian municipal emancipation years by 7-digit IBGE code.
pub const EMANCIPATION_YEAR_BY_IBGE: &[(&str, i64)] = &[
    ("5101837", 2025), // Boa Esperança do Norte (MT)
    ("1504752", 2013), // Mojuí dos Campos (PA)
    ("5006275", 2013), // Paraíso das Águas (MS)
    ("4212650", 2013), // Pescaria Brava (SC)
    ("4314548", 2013), // Pinto Bandeira (RS)
    ("4220000", 2013), // Balneário Rincão (SC)
];

/// Returns the municipal emancipation year for known post-2010 emancipated IBGE municipalities.
#[must_use]
pub fn emancipation_year_for_ibge(ibge_code: &str) -> Option<i64> {
    let code = ibge_code.trim();
    EMANCIPATION_YEAR_BY_IBGE
        .iter()
        .find_map(|&(ibge, year)| (ibge == code).then_some(year))
}

/// Returns `true` when `valid_year` precedes the official emancipation year of `ibge_code`.
#[must_use]
pub fn is_pre_emancipation_for_ibge(ibge_code: &str, valid_year: i64) -> bool {
    emancipation_year_for_ibge(ibge_code).is_some_and(|year| valid_year < year)
}

/// Returns `CoddStatusTag::NotAskable` whenever `valid_year` precedes the official emancipation
/// year of `ibge_code`, and `CoddStatusTag::Known` otherwise.
#[must_use]
pub fn historical_ibge_codd_status(ibge_code: &str, valid_year: i64) -> CoddStatusTag {
    if is_pre_emancipation_for_ibge(ibge_code, valid_year) {
        CoddStatusTag::NotAskable
    } else {
        CoddStatusTag::Known
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegionalScopeKind {
    Municipality,
    ImmediateRegion,
    IntermediateRegion,
    State,
    Macroregion,
    Country,
    TransversalMesh,
    ConcessionOrEntity,
}

impl RegionalScopeKind {
    #[must_use]
    pub const fn default_p0_ppm(self) -> i64 {
        match self {
            Self::ConcessionOrEntity => BASE_COLLAPSE_ENTITY_PPM,
            _ => BASE_COLLAPSE_TERRITORY_PPM,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChildMetricObservation {
    pub child_index: usize,
    pub population: i64,
    pub num: CoddValue,
    pub den: CoddValue,
    pub vital_collapsed: bool,
    pub epistemic_stressed: bool,
    pub leontief_floor_ppm: CoddValue,
    pub fde: FdeState,
    pub lpa2v_mu: i64,
    pub lpa2v_lambda: i64,
    pub is_pre_emancipation: bool,
    pub external_hub_dependency_ppm: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerritorialAggregateEnvelope {
    pub n_total: i64,
    pub n_known: i64,
    pub n_applicable_unknown: i64,
    pub n_inapplicable: i64,
    pub n_not_askable: i64,
    pub eligible_universe: i64,
    pub coverage_ppm: i64,
    pub num_sum_i128: i128,
    pub den_sum_i128: i128,
    pub ratio_ppm: CoddValue,
    pub p10_ppm: CoddValue,
    pub p50_ppm: CoddValue,
    pub p90_ppm: CoddValue,
    pub min_ppm: CoddValue,
    pub max_ppm: CoddValue,
    pub worst_child_index: Option<usize>,
    pub best_child_index: Option<usize>,
    pub tail_mnar_saturated: bool,
    pub intra_regional_leontief_floor_ppm: CoddValue,
    pub binding_child_index: Option<usize>,
    pub gini_intra_ppm: CoddValue,
    pub kish_deff_ppm: i64,
    pub n_eff: i64,
    pub simpson_reversal_alert: bool,
    pub coverage_regression_alert: bool,
    pub fde: FdeState,
    pub lpa2v_mu: i64,
    pub lpa2v_lambda: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdaptiveAlgedonicInput {
    pub scope: RegionalScopeKind,
    pub p0_ppm: i64,
    pub prev_algedonic: bool,
    pub hysteresis_streak_epochs: i64,
    pub algedonic_rgi_cluster: bool,
    pub algedonic_uf_count: i64,
    pub corporate_contagion_verified: bool,
    pub overdetermined_units: i64,
    pub binding_axis: BindingAxisTag,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdaptiveAlgedonicDecision {
    pub k_enter: i64,
    pub k_exit: i64,
    pub k_vit: i64,
    pub s_pop_ppm_lower: i64,
    pub algedonic_global: bool,
    pub algedonic_interior: bool,
    pub algedonic_hub_contagion: bool,
    pub algedonic: bool,
    pub next_hysteresis_streak_epochs: i64,
    pub codd_status: CoddStatusTag,
    pub regime: RegimeTag,
    pub level1_cue: Level1Cue,
}

#[inline]
const fn div_ceil_pos(num: i128, den: i128) -> i128 {
    if num <= 0 {
        0
    } else {
        (num + den - 1) / den
    }
}

/// Sublinear integer entry threshold `K_enter(N_elig)` (`3-sigma` above `p0`).
#[must_use]
pub fn compute_k_enter(n_elig: i64, p0_ppm: i64) -> i64 {
    if n_elig <= 0 {
        return 0;
    }
    if n_elig == 1 {
        return 1;
    }
    let scale = i128::from(SCALE);
    let n = i128::from(n_elig);
    let p0 = i128::from(p0_ppm.clamp(1, SCALE - 1));
    let mu_ppm = n * p0;
    let var_scaled = n * p0 * (scale - p0);
    let sigma_ppm = integer_root(var_scaled).unwrap_or(0);
    let k = div_ceil_pos(mu_ppm + 3 * sigma_ppm, scale);
    i64::try_from(k).unwrap_or(i64::MAX).max(2)
}

/// Hysteresis exit threshold `K_exit(N_elig)` (`1-sigma` above `p0`, `>= 1` for `n >= 2`).
#[must_use]
pub fn compute_k_exit(n_elig: i64, p0_ppm: i64, k_enter: i64) -> i64 {
    if n_elig <= 1 {
        return 0;
    }
    let scale = i128::from(SCALE);
    let n = i128::from(n_elig);
    let p0 = i128::from(p0_ppm.clamp(1, SCALE - 1));
    let mu_ppm = n * p0;
    let var_scaled = n * p0 * (scale - p0);
    let sigma_ppm = integer_root(var_scaled).unwrap_or(0);
    let raw_exit = (mu_ppm + sigma_ppm) / scale;
    let clamped = i64::try_from(raw_exit).unwrap_or(0).max(1);
    clamped.min(k_enter.saturating_sub(1).max(0))
}

#[must_use]
fn exact_quantile_sorted(sorted: &[i64], num_pct: i64, den_pct: i64) -> CoddValue {
    if sorted.is_empty() {
        return CoddValue::ApplicableUnknown;
    }
    let idx = ((sorted.len() - 1) as i128 * i128::from(num_pct)) / i128::from(den_pct);
    let idx = usize::try_from(idx).unwrap_or(0).min(sorted.len() - 1);
    CoddValue::Known(sorted[idx])
}

/// Computes exact integer Gini across non-negative child values in `0..=SCALE`.
#[must_use]
fn compute_gini_intra_ppm(sorted_nonneg: &[i64]) -> CoddValue {
    let n = sorted_nonneg.len();
    if n < 2 {
        return CoddValue::Known(0);
    }
    let total: i128 = sorted_nonneg.iter().map(|&v| i128::from(v.max(0))).sum();
    if total <= 0 {
        return CoddValue::Known(0);
    }
    let n_i128 = n as i128;
    let mut weighted: i128 = 0;
    for (idx, &val) in sorted_nonneg.iter().enumerate() {
        let rank_coeff = 2 * (idx as i128 + 1) - n_i128 - 1;
        weighted += rank_coeff * i128::from(val.max(0));
    }
    let gini = (weighted * i128::from(SCALE)) / (n_i128 * total);
    CoddValue::Known(i64::try_from(gini).unwrap_or(SCALE).clamp(0, SCALE))
}

#[inline]
const fn is_eligible_observation(obs: &ChildMetricObservation) -> bool {
    if obs.is_pre_emancipation {
        return false;
    }
    match (obs.num, obs.den) {
        (CoddValue::NotAskable, _)
        | (_, CoddValue::NotAskable)
        | (CoddValue::Inapplicable, _)
        | (_, CoddValue::Inapplicable) => false,
        (CoddValue::Known(_), CoddValue::Known(d)) if d <= 0 => false,
        _ => true,
    }
}

/// Aggregates child observations directly from atomic leaves without float arithmetic.
#[must_use]
pub fn compute_territorial_aggregate_envelope(
    children: &[ChildMetricObservation],
    prev_coverage_ppm: Option<i64>,
) -> TerritorialAggregateEnvelope {
    let n_total = i64::try_from(children.len()).unwrap_or(i64::MAX);
    let mut n_known: i64 = 0;
    let mut n_applicable_unknown: i64 = 0;
    let mut n_inapplicable: i64 = 0;
    let mut n_not_askable: i64 = 0;

    let mut num_sum: i128 = 0;
    let mut den_sum: i128 = 0;
    let mut child_ratios: Vec<(i64, usize)> = Vec::new();
    let mut pop_weights: Vec<i64> = Vec::new();

    let mut leontief_floor: Option<(i64, usize)> = None;
    let mut fde = FdeState::Neither;
    let mut lpa_mu_sum: i128 = 0;
    let mut lpa_lam_sum: i128 = 0;
    let mut lpa_count: i128 = 0;

    for obs in children {
        if obs.is_pre_emancipation {
            n_not_askable += 1;
            continue;
        }
        match (obs.num, obs.den) {
            (CoddValue::NotAskable, _) | (_, CoddValue::NotAskable) => {
                n_not_askable += 1;
            }
            (CoddValue::Inapplicable, _) | (_, CoddValue::Inapplicable) => {
                n_inapplicable += 1;
            }
            (CoddValue::Known(n_val), CoddValue::Known(d_val)) if d_val > 0 => {
                n_known += 1;
                num_sum += i128::from(n_val);
                den_sum += i128::from(d_val);
                let ratio_i128 = (i128::from(n_val) * i128::from(SCALE)) / i128::from(d_val);
                let ratio_ppm = i64::try_from(ratio_i128).unwrap_or(SCALE).clamp(0, SCALE);
                child_ratios.push((ratio_ppm, obs.child_index));
                if obs.population > 0 {
                    pop_weights.push(obs.population);
                }
                fde = fde.info_join(obs.fde);
                lpa_mu_sum += i128::from(obs.lpa2v_mu.clamp(0, UNIT));
                lpa_lam_sum += i128::from(obs.lpa2v_lambda.clamp(0, UNIT));
                lpa_count += 1;
            }
            (CoddValue::Known(_), CoddValue::Known(_)) => {
                // Known denominator == 0 makes ratio structurally inapplicable
                n_inapplicable += 1;
            }
            _ => {
                // Blackout rule: eligible ApplicableUnknown children still participate in
                // paraconsistent FDE info-join and LPA2v evidence accumulation.
                n_applicable_unknown += 1;
                fde = fde.info_join(obs.fde);
                lpa_mu_sum += i128::from(obs.lpa2v_mu.clamp(0, UNIT));
                lpa_lam_sum += i128::from(obs.lpa2v_lambda.clamp(0, UNIT));
                lpa_count += 1;
            }
        }

        if let CoddValue::Known(floor_val) = obs.leontief_floor_ppm {
            match leontief_floor {
                Some((cur, _)) if cur <= floor_val => {}
                _ => leontief_floor = Some((floor_val, obs.child_index)),
            }
        }
    }

    let eligible_universe = (n_total - n_inapplicable - n_not_askable).max(0);
    let coverage_ppm = if eligible_universe > 0 {
        let cov = (i128::from(n_known) * i128::from(SCALE)) / i128::from(eligible_universe);
        i64::try_from(cov).unwrap_or(SCALE).clamp(0, SCALE)
    } else {
        0
    };

    let ratio_ppm = if n_known > 0 && den_sum > 0 {
        let r = (num_sum * i128::from(SCALE)) / den_sum;
        CoddValue::Known(i64::try_from(r).unwrap_or(SCALE).clamp(0, SCALE))
    } else if eligible_universe == 0 {
        CoddValue::NotAskable
    } else {
        CoddValue::ApplicableUnknown
    };

    // Manski MNAR tail gate: >10% ApplicableUnknown in eligible universe
    let tail_mnar_saturated =
        eligible_universe > 0 && i128::from(n_applicable_unknown) * 10 > i128::from(eligible_universe);

    child_ratios.sort_by_key(|&(r, idx)| (r, idx));
    let sorted_vals: Vec<i64> = child_ratios.iter().map(|&(r, _)| r).collect();
    let p50_ppm = exact_quantile_sorted(&sorted_vals, 50, 100);
    let (p10_ppm, p90_ppm) = if tail_mnar_saturated {
        (CoddValue::ApplicableUnknown, CoddValue::ApplicableUnknown)
    } else {
        (
            exact_quantile_sorted(&sorted_vals, 10, 100),
            exact_quantile_sorted(&sorted_vals, 90, 100),
        )
    };
    let (min_ppm, worst_child_index) = child_ratios
        .first()
        .map_or((CoddValue::ApplicableUnknown, None), |&(v, idx)| {
            (CoddValue::Known(v), Some(idx))
        });
    let (max_ppm, best_child_index) = child_ratios
        .last()
        .map_or((CoddValue::ApplicableUnknown, None), |&(v, idx)| {
            (CoddValue::Known(v), Some(idx))
        });

    let gini_intra_ppm = if sorted_vals.is_empty() {
        CoddValue::ApplicableUnknown
    } else {
        compute_gini_intra_ppm(&sorted_vals)
    };

    let kish_deff_ppm = if pop_weights.is_empty() {
        UNIT
    } else {
        kish_design_effect(&pop_weights).unwrap_or(UNIT)
    };
    let n_eff = effective_sample(n_known.max(0), kish_deff_ppm).unwrap_or(n_known.max(0));

    let simpson_reversal_alert = match (ratio_ppm, p50_ppm) {
        (CoddValue::Known(w), CoddValue::Known(med)) => {
            (w < SIMPSON_THRESHOLD_PPM) != (med < SIMPSON_THRESHOLD_PPM)
        }
        _ => false,
    };

    // Trigger coverage regression alert on BOTH step thresholds: 90% (MNAR tail gate) and 80% (Codd Known floor).
    let coverage_regression_alert = eligible_universe > 0
        && prev_coverage_ppm.is_some_and(|prev| {
            (prev >= COVERAGE_TAIL_FLOOR_PPM && coverage_ppm < COVERAGE_TAIL_FLOOR_PPM)
                || (prev >= COVERAGE_KNOWN_FLOOR_PPM && coverage_ppm < COVERAGE_KNOWN_FLOOR_PPM)
        });

    let (intra_regional_leontief_floor_ppm, binding_child_index) = match leontief_floor {
        Some((v, idx)) => (CoddValue::Known(v), Some(idx)),
        None => (CoddValue::ApplicableUnknown, None),
    };

    let (lpa2v_mu, lpa2v_lambda) = if lpa_count > 0 {
        (
            i64::try_from(lpa_mu_sum / lpa_count).unwrap_or(0),
            i64::try_from(lpa_lam_sum / lpa_count).unwrap_or(0),
        )
    } else {
        (0, 0)
    };

    TerritorialAggregateEnvelope {
        n_total,
        n_known,
        n_applicable_unknown,
        n_inapplicable,
        n_not_askable,
        eligible_universe,
        coverage_ppm,
        num_sum_i128: num_sum,
        den_sum_i128: den_sum,
        ratio_ppm,
        p10_ppm,
        p50_ppm,
        p90_ppm,
        min_ppm,
        max_ppm,
        worst_child_index,
        best_child_index,
        tail_mnar_saturated,
        intra_regional_leontief_floor_ppm,
        binding_child_index,
        gini_intra_ppm,
        kish_deff_ppm,
        n_eff,
        simpson_reversal_alert,
        coverage_regression_alert,
        fde,
        lpa2v_mu,
        lpa2v_lambda,
    }
}

/// Evaluates adaptive multi-scale algedonic triggers and projects an 8-bit `Level1Cue`.
#[must_use]
pub fn evaluate_adaptive_algedonic(
    children: &[ChildMetricObservation],
    envelope: &TerritorialAggregateEnvelope,
    input: &AdaptiveAlgedonicInput,
) -> AdaptiveAlgedonicDecision {
    let n_elig = envelope.eligible_universe;
    let p0 = if input.p0_ppm > 0 {
        input.p0_ppm
    } else {
        input.scope.default_p0_ppm()
    };

    let k_enter = compute_k_enter(n_elig, p0);
    let k_exit = compute_k_exit(n_elig, p0, k_enter);

    let mut k_vit: i64 = 0;
    let mut pop_elig: i128 = 0;
    let mut pop_vit: i128 = 0;
    let mut hub_contagion = false;
    let mut observed_overdetermined: i64 = 0;

    for obs in children {
        if !is_eligible_observation(obs) {
            continue;
        }
        let w = i128::from(obs.population.max(0));
        pop_elig += w;
        if obs.fde == FdeState::Both {
            observed_overdetermined += 1;
        }
        // Blackout rule: eligible children (including ApplicableUnknown) always propagate
        // vital collapse and hub contagion so omitting official data cannot silence an alarm.
        if obs.vital_collapsed {
            k_vit += 1;
            pop_vit += w;
            if obs.external_hub_dependency_ppm >= HUB_DEPENDENCY_ENTER_PPM {
                hub_contagion = true;
            }
        }
    }

    let s_pop_ppm_lower = if pop_elig > 0 {
        let ratio = (pop_vit * i128::from(SCALE)) / pop_elig;
        i64::try_from(ratio).unwrap_or(SCALE).clamp(0, SCALE)
    } else {
        0
    };

    // Primate-pole decoupling (exclude hubs > 25% of Pop_elig)
    let mut n_interior: i64 = 0;
    let mut k_vit_interior: i64 = 0;
    let mut pop_interior: i128 = 0;
    let mut pop_vit_interior: i128 = 0;
    let mut has_primate = false;

    if n_elig >= 2 && pop_elig > 0 {
        for obs in children {
            if !is_eligible_observation(obs) {
                continue;
            }
            let w = i128::from(obs.population.max(0));
            if w * 4 > pop_elig {
                has_primate = true;
            } else {
                n_interior += 1;
                pop_interior += w;
                if obs.vital_collapsed {
                    k_vit_interior += 1;
                    pop_vit_interior += w;
                }
            }
        }
    }

    let algedonic_interior = if has_primate && n_interior > 0 {
        let k_enter_int = compute_k_enter(n_interior, p0);
        let s_pop_int = if pop_interior > 0 {
            let r = (pop_vit_interior * i128::from(SCALE)) / pop_interior;
            i64::try_from(r).unwrap_or(SCALE).clamp(0, SCALE)
        } else {
            0
        };
        k_vit_interior >= k_enter_int || s_pop_int >= POP_EXPOSURE_ENTER_PPM
    } else {
        false
    };

    let unit_trigger = n_elig > 0 && k_vit >= k_enter;
    let pop_trigger = s_pop_ppm_lower >= POP_EXPOSURE_ENTER_PPM;
    let corp_trigger =
        matches!(input.scope, RegionalScopeKind::ConcessionOrEntity) && k_vit >= 1 && input.corporate_contagion_verified;

    let algedonic_global = unit_trigger || pop_trigger || corp_trigger;

    let raw_enter = match input.scope {
        RegionalScopeKind::Country => algedonic_global || input.algedonic_uf_count >= 2,
        RegionalScopeKind::State | RegionalScopeKind::Macroregion => {
            algedonic_global || algedonic_interior || input.algedonic_rgi_cluster
        }
        RegionalScopeKind::ImmediateRegion
        | RegionalScopeKind::IntermediateRegion
        | RegionalScopeKind::TransversalMesh => algedonic_global || hub_contagion,
        RegionalScopeKind::Municipality | RegionalScopeKind::ConcessionOrEntity => algedonic_global,
    };

    let all_below_exit = k_vit <= k_exit
        && s_pop_ppm_lower <= POP_EXPOSURE_EXIT_PPM
        && !hub_contagion
        && !algedonic_interior
        && !input.algedonic_rgi_cluster
        && !corp_trigger;

    let (algedonic, next_hysteresis_streak_epochs) = if raw_enter {
        (true, 0)
    } else if input.prev_algedonic {
        if all_below_exit {
            let next_streak = input.hysteresis_streak_epochs.saturating_add(1);
            if next_streak >= 1 {
                (false, next_streak)
            } else {
                (true, next_streak)
            }
        } else {
            (true, 0)
        }
    } else {
        (false, 0)
    };

    // Decoupled from `tail_mnar_saturated` (90%): `coverage >= 800_000` stays `Known`,
    // while `tail_mnar_saturated` only suppresses `p10_ppm`/`p90_ppm` and elevates at most
    // to `ReversibleFractionalProbe` without dropping to `Quarantine`.
    let codd_status = if n_elig == 0 {
        CoddStatusTag::NotAskable
    } else if envelope.coverage_ppm >= COVERAGE_KNOWN_FLOOR_PPM {
        CoddStatusTag::Known
    } else {
        CoddStatusTag::ApplicableUnknown
    };

    let manski_lower_bound_breached =
        (n_elig > 0 && k_vit >= k_enter) || s_pop_ppm_lower >= POP_EXPOSURE_ENTER_PPM;

    let effective_overdetermined = input.overdetermined_units.max(observed_overdetermined);
    let overdetermined = effective_overdetermined >= k_enter.max(1);

    // Strict precedence: Quarantine > AlgedonicHalt under low coverage unless Manski lower bound breached
    let regime = if n_elig >= 2 && codd_status != CoddStatusTag::Known {
        if manski_lower_bound_breached && algedonic {
            RegimeTag::AlgedonicHalt
        } else {
            RegimeTag::Quarantine
        }
    } else if algedonic {
        RegimeTag::AlgedonicHalt
    } else if codd_status != CoddStatusTag::Known || overdetermined {
        RegimeTag::Quarantine
    } else {
        let floor_low = matches!(
            envelope.intra_regional_leontief_floor_ppm,
            CoddValue::Known(v) if v < BOUNDARY_FLOOR_PPM
        );
        let p10_low = matches!(envelope.p10_ppm, CoddValue::Known(v) if v < BOUNDARY_FLOOR_PPM);
        let p10_mid = matches!(envelope.p10_ppm, CoddValue::Known(v) if v < INTERIOR_FLOOR_PPM);
        if floor_low || p10_low {
            RegimeTag::InwardAction
        } else if p10_mid || envelope.simpson_reversal_alert || envelope.tail_mnar_saturated {
            RegimeTag::ReversibleFractionalProbe
        } else {
            RegimeTag::NoAction
        }
    };

    let final_algedonic = algedonic && regime == RegimeTag::AlgedonicHalt;
    let level1_cue = Level1Cue {
        regime,
        binding_axis: input.binding_axis,
        algedonic: final_algedonic,
        codd_status,
    };

    AdaptiveAlgedonicDecision {
        k_enter,
        k_exit,
        k_vit,
        s_pop_ppm_lower,
        algedonic_global,
        algedonic_interior,
        algedonic_hub_contagion: hub_contagion,
        algedonic: final_algedonic,
        next_hysteresis_streak_epochs,
        codd_status,
        regime,
        level1_cue,
    }
}

/// Scale at which an intersectional `(num, den)` pool satisfied the privacy & stability gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum IntersectionalScaleLevel {
    Municipality,
    ImmediateRegion,
    IntermediateRegion,
    SuppressedInsufficientPool,
}

impl IntersectionalScaleLevel {
    #[must_use]
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Municipality => "municipality",
            Self::ImmediateRegion => "immediate_region",
            Self::IntermediateRegion => "intermediate_region",
            Self::SuppressedInsufficientPool => "suppressed_insufficient_pool",
        }
    }
}

/// Raw integer numerator/denominator and universe size for a demographic or spatial stratum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntersectionalGroupPool {
    pub population: i64,
    pub event_count: i64,
    pub num: i64,
    pub den: i64,
}

impl IntersectionalGroupPool {
    #[must_use]
    pub const fn meets_privacy_and_stability_gate(self) -> bool {
        self.population >= INTERSECTIONAL_MIN_POPULATION
            && self.event_count >= INTERSECTIONAL_MIN_EVENTS
            && self.den > 0
            && self.num >= 0
    }
}

/// Stratum input with municipal observation and optional RGI / RGInt escalation pools.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntersectionalStratumInput {
    pub municipal: IntersectionalGroupPool,
    pub rgi: Option<IntersectionalGroupPool>,
    pub rgint: Option<IntersectionalGroupPool>,
}

/// Summary of intersectional equity and intraurban sanitation gaps (`+0` DAG edges).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntersectionalEquitySummary {
    pub intersectional_floor_ppm: CoddValue,
    pub equity_gap_ppm: CoddValue,
    pub resolved_scale: IntersectionalScaleLevel,
    pub escalated_strata_count: usize,
    pub suppressed_strata_count: usize,
    pub intra_mun_sanitation_gap_ppm: CoddValue,
    pub favela_sanitation_gap_ppm: CoddValue,
}

/// Automatically escalates `(num, den)` from Municipality -> RGI -> RGInt when `< 5_000` hab or `< 5` events.
#[must_use]
pub const fn resolve_intersectional_pool(
    municipal: IntersectionalGroupPool,
    rgi: Option<IntersectionalGroupPool>,
    rgint: Option<IntersectionalGroupPool>,
) -> (Option<IntersectionalGroupPool>, IntersectionalScaleLevel) {
    if municipal.meets_privacy_and_stability_gate() {
        return (Some(municipal), IntersectionalScaleLevel::Municipality);
    }
    if let Some(rgi_pool) = rgi
        && rgi_pool.meets_privacy_and_stability_gate()
    {
        return (Some(rgi_pool), IntersectionalScaleLevel::ImmediateRegion);
    }
    if let Some(rgint_pool) = rgint
        && rgint_pool.meets_privacy_and_stability_gate()
    {
        return (Some(rgint_pool), IntersectionalScaleLevel::IntermediateRegion);
    }
    (None, IntersectionalScaleLevel::SuppressedInsufficientPool)
}

/// Computes non-negative sanitation gap (`higher - lower`) in `ppm` preserving Codd 4-state semantics.
#[must_use]
pub const fn compute_sanitation_gap_ppm(higher_ppm: CoddValue, lower_ppm: CoddValue) -> CoddValue {
    match (higher_ppm, lower_ppm) {
        (CoddValue::NotAskable, _) | (_, CoddValue::NotAskable) => CoddValue::NotAskable,
        (CoddValue::Inapplicable, _) | (_, CoddValue::Inapplicable) => CoddValue::Inapplicable,
        (CoddValue::Known(hi), CoddValue::Known(lo)) => {
            let diff = hi.saturating_sub(lo);
            if diff > 0 {
                CoddValue::Known(diff)
            } else {
                CoddValue::Known(0)
            }
        }
        _ => CoddValue::ApplicableUnknown,
    }
}

/// Computes [`IntersectionalEquitySummary`] across demographic/spatial strata with automatic
/// RGI/RGInt escalation when `< 5_000` hab or `< 5` events at municipal level.
#[must_use]
pub fn compute_intersectional_equity_summary(
    strata: &[IntersectionalStratumInput],
    intra_mun_sanitation_gap_ppm: CoddValue,
    favela_sanitation_gap_ppm: CoddValue,
) -> IntersectionalEquitySummary {
    let mut min_ratio: Option<i64> = None;
    let mut max_ratio: Option<i64> = None;
    let mut resolved_count: usize = 0;
    let mut escalated_strata_count: usize = 0;
    let mut suppressed_strata_count: usize = 0;
    let mut highest_scale = IntersectionalScaleLevel::Municipality;

    for stratum in strata {
        let (pool_opt, scale) =
            resolve_intersectional_pool(stratum.municipal, stratum.rgi, stratum.rgint);
        if scale > highest_scale {
            highest_scale = scale;
        }
        match pool_opt {
            Some(pool) => {
                if scale != IntersectionalScaleLevel::Municipality {
                    escalated_strata_count += 1;
                }
                let ratio_i128 =
                    (i128::from(pool.num) * i128::from(SCALE)) / i128::from(pool.den);
                let ratio_ppm = i64::try_from(ratio_i128).unwrap_or(SCALE).clamp(0, SCALE);
                resolved_count += 1;
                min_ratio = Some(match min_ratio {
                    Some(cur) if cur <= ratio_ppm => cur,
                    _ => ratio_ppm,
                });
                max_ratio = Some(match max_ratio {
                    Some(cur) if cur >= ratio_ppm => cur,
                    _ => ratio_ppm,
                });
            }
            None => {
                suppressed_strata_count += 1;
            }
        }
    }

    let resolved_scale = if strata.is_empty() || resolved_count == 0 {
        IntersectionalScaleLevel::SuppressedInsufficientPool
    } else {
        highest_scale
    };

    let intersectional_floor_ppm = match min_ratio {
        Some(v) => CoddValue::Known(v),
        None => CoddValue::ApplicableUnknown,
    };

    let equity_gap_ppm = if strata.len() < 2 {
        CoddValue::Inapplicable
    } else if resolved_count >= 2 {
        match (max_ratio, min_ratio) {
            (Some(hi), Some(lo)) => CoddValue::Known(hi.saturating_sub(lo)),
            _ => CoddValue::ApplicableUnknown,
        }
    } else {
        CoddValue::ApplicableUnknown
    };

    IntersectionalEquitySummary {
        intersectional_floor_ppm,
        equity_gap_ppm,
        resolved_scale,
        escalated_strata_count,
        suppressed_strata_count,
        intra_mun_sanitation_gap_ppm,
        favela_sanitation_gap_ppm,
    }
}

/// Standardized IBGE municipal population-size tier for DiD stratification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PopulationSizeTier {
    Under20k,
    From20kTo100k,
    From100kTo500k,
    Over500k,
}

impl PopulationSizeTier {
    #[must_use]
    pub const fn classify(population: i64) -> Option<Self> {
        if population <= 0 {
            return None;
        }
        if population < 20_000 {
            Some(Self::Under20k)
        } else if population < 100_000 {
            Some(Self::From20kTo100k)
        } else if population < 500_000 {
            Some(Self::From100kTo500k)
        } else {
            Some(Self::Over500k)
        }
    }

    #[must_use]
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Under20k => "<20k",
            Self::From20kTo100k => "20k-100k",
            Self::From100kTo500k => "100k-500k",
            Self::Over500k => ">500k",
        }
    }
}

/// Standardized municipal RCL per-capita tier (in cents/inhabitant) for DiD stratification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RclPerCapitaTier {
    Under3kBrl,
    From3kTo5kBrl,
    From5kTo8kBrl,
    Over8kBrl,
}

impl RclPerCapitaTier {
    #[must_use]
    pub const fn classify(rcl_per_capita_cents: i64) -> Option<Self> {
        if rcl_per_capita_cents < 0 {
            return None;
        }
        if rcl_per_capita_cents < RCL_TIER_3K_CENTS {
            Some(Self::Under3kBrl)
        } else if rcl_per_capita_cents < RCL_TIER_5K_CENTS {
            Some(Self::From3kTo5kBrl)
        } else if rcl_per_capita_cents < RCL_TIER_8K_CENTS {
            Some(Self::From5kTo8kBrl)
        } else {
            Some(Self::Over8kBrl)
        }
    }

    #[must_use]
    pub fn from_totals(rcl_cents: i64, population: i64) -> Option<Self> {
        if rcl_cents < 0 || population <= 0 {
            return None;
        }
        let per_cap = i64::try_from(i128::from(rcl_cents) / i128::from(population)).ok()?;
        Self::classify(per_cap)
    }

    #[must_use]
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Under3kBrl => "<3k_brl",
            Self::From3kTo5kBrl => "3k-5k_brl",
            Self::From5kTo8kBrl => "5k-8k_brl",
            Self::Over8kBrl => ">8k_brl",
        }
    }
}

/// Joint stratification key `(population_size_tier, rcl_per_capita_tier)` for DiD peer matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DidStratumKey {
    pub population_size_tier: PopulationSizeTier,
    pub rcl_per_capita_tier: RclPerCapitaTier,
}

impl DidStratumKey {
    #[must_use]
    pub fn from_population_and_rcl(population: i64, rcl_cents: i64) -> Option<Self> {
        Some(Self {
            population_size_tier: PopulationSizeTier::classify(population)?,
            rcl_per_capita_tier: RclPerCapitaTier::from_totals(rcl_cents, population)?,
        })
    }
}

/// Pre/post observation for a treated or control municipality in pure integer `ppm` (`SCALE = 1_000_000`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DidUnitObservation {
    pub population: i64,
    pub rcl_cents: i64,
    pub pre_ppm: CoddValue,
    pub post_ppm: CoddValue,
}

impl DidUnitObservation {
    #[must_use]
    pub fn stratum(&self) -> Option<DidStratumKey> {
        DidStratumKey::from_population_and_rcl(self.population, self.rcl_cents)
    }

    /// Constructs a [`DidUnitObservation`] from raw pre/post `(num, den)` counts scaled to `SCALE = 1_000_000` in `i128`.
    #[must_use]
    pub fn from_ratios(
        population: i64,
        rcl_cents: i64,
        pre_num: CoddValue,
        pre_den: CoddValue,
        post_num: CoddValue,
        post_den: CoddValue,
    ) -> Self {
        let scale_pair = |num: CoddValue, den: CoddValue| -> CoddValue {
            match (num, den) {
                (CoddValue::NotAskable, _) | (_, CoddValue::NotAskable) => CoddValue::NotAskable,
                (CoddValue::Inapplicable, _) | (_, CoddValue::Inapplicable) => {
                    CoddValue::Inapplicable
                }
                (CoddValue::Known(n), CoddValue::Known(d)) if d > 0 => {
                    let scaled = (i128::from(n) * i128::from(SCALE)) / i128::from(d);
                    CoddValue::Known(i64::try_from(scaled).unwrap_or(i64::MAX))
                }
                (CoddValue::Known(_), CoddValue::Known(_)) => CoddValue::Inapplicable,
                _ => CoddValue::ApplicableUnknown,
            }
        };
        Self {
            population,
            rcl_cents,
            pre_ppm: scale_pair(pre_num, pre_den),
            post_ppm: scale_pair(post_num, post_den),
        }
    }
}

/// Three comparison levels for stratified Difference-in-Differences.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DidComparisonLevel {
    Regional,
    State,
    National,
}

impl DidComparisonLevel {
    #[must_use]
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Regional => "regional",
            Self::State => "state",
            Self::National => "national",
        }
    }
}

/// Integer `i128` Difference-in-Differences outcome for one comparison level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DidLevelResult {
    pub level: DidComparisonLevel,
    pub stratum: Option<DidStratumKey>,
    pub control_peers_count: usize,
    pub target_delta_ppm: CoddValue,
    pub control_delta_ppm: CoddValue,
    pub did_estimate_ppm: CoddValue,
    pub did_weighted_estimate_ppm: CoddValue,
}

/// Three-level (`Regional`, `State`, `National`) stratified DiD output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreeLevelDidResult {
    pub stratum: Option<DidStratumKey>,
    pub regional: DidLevelResult,
    pub state: DidLevelResult,
    pub national: DidLevelResult,
}

/// Computes single-level Difference-in-Differences in `i128` (`SCALE = 1_000_000`),
/// strictly matching peers on `(population_size_tier, rcl_per_capita_tier)`.
#[must_use]
pub fn compute_level_stratified_did(
    level: DidComparisonLevel,
    target: &DidUnitObservation,
    peers: &[DidUnitObservation],
    min_peers: usize,
) -> DidLevelResult {
    let stratum = target.stratum();
    let target_delta_i128 = match (target.pre_ppm, target.post_ppm) {
        (CoddValue::Known(pre), CoddValue::Known(post)) => {
            Some(i128::from(post).saturating_sub(i128::from(pre)))
        }
        _ => None,
    };
    let target_delta_ppm = target_delta_i128
        .and_then(|d| i64::try_from(d).ok())
        .map_or(CoddValue::ApplicableUnknown, CoddValue::Known);

    let (Some(target_stratum), Some(target_d)) = (stratum, target_delta_i128) else {
        return DidLevelResult {
            level,
            stratum,
            control_peers_count: 0,
            target_delta_ppm,
            control_delta_ppm: CoddValue::ApplicableUnknown,
            did_estimate_ppm: CoddValue::ApplicableUnknown,
            did_weighted_estimate_ppm: CoddValue::ApplicableUnknown,
        };
    };

    let mut count: usize = 0;
    let mut delta_sum: i128 = 0;
    let mut w_sum: i128 = 0;
    let mut w_delta_sum: i128 = 0;

    for peer in peers {
        if peer.stratum() != Some(target_stratum) {
            continue;
        }
        if let (CoddValue::Known(pre), CoddValue::Known(post)) = (peer.pre_ppm, peer.post_ppm) {
            let d = i128::from(post).saturating_sub(i128::from(pre));
            count += 1;
            delta_sum = delta_sum.saturating_add(d);
            let w = i128::from(peer.population.max(0));
            w_sum = w_sum.saturating_add(w);
            w_delta_sum = w_delta_sum.saturating_add(w.saturating_mul(d));
        }
    }

    let min_required = min_peers.max(1);
    if count < min_required {
        return DidLevelResult {
            level,
            stratum: Some(target_stratum),
            control_peers_count: count,
            target_delta_ppm,
            control_delta_ppm: CoddValue::ApplicableUnknown,
            did_estimate_ppm: CoddValue::ApplicableUnknown,
            did_weighted_estimate_ppm: CoddValue::ApplicableUnknown,
        };
    }

    let count_i128 = count as i128;
    let control_delta_i128 = delta_sum / count_i128;
    let did_unweighted_i128 =
        (target_d.saturating_mul(count_i128).saturating_sub(delta_sum)) / count_i128;
    let did_weighted_i128 = if w_sum > 0 {
        (target_d.saturating_mul(w_sum).saturating_sub(w_delta_sum)) / w_sum
    } else {
        did_unweighted_i128
    };

    DidLevelResult {
        level,
        stratum: Some(target_stratum),
        control_peers_count: count,
        target_delta_ppm,
        control_delta_ppm: i64::try_from(control_delta_i128)
            .map_or(CoddValue::ApplicableUnknown, CoddValue::Known),
        did_estimate_ppm: i64::try_from(did_unweighted_i128)
            .map_or(CoddValue::ApplicableUnknown, CoddValue::Known),
        did_weighted_estimate_ppm: i64::try_from(did_weighted_i128)
            .map_or(CoddValue::ApplicableUnknown, CoddValue::Known),
    }
}

/// Computes 3-level (`Regional`, `State`, `National`) Difference-in-Differences in `i128`
/// (`SCALE = 1_000_000`) stratified by `(population_size_tier, rcl_per_capita_tier)`.
#[must_use]
pub fn compute_three_level_stratified_did(
    target: &DidUnitObservation,
    regional_peers: &[DidUnitObservation],
    state_peers: &[DidUnitObservation],
    national_peers: &[DidUnitObservation],
    min_peers: usize,
) -> ThreeLevelDidResult {
    let stratum = target.stratum();
    ThreeLevelDidResult {
        stratum,
        regional: compute_level_stratified_did(
            DidComparisonLevel::Regional,
            target,
            regional_peers,
            min_peers,
        ),
        state: compute_level_stratified_did(
            DidComparisonLevel::State,
            target,
            state_peers,
            min_peers,
        ),
        national: compute_level_stratified_did(
            DidComparisonLevel::National,
            target,
            national_peers,
            min_peers,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_obs(
        idx: usize,
        pop: i64,
        known: bool,
        num: i64,
        den: i64,
        vital_collapsed: bool,
    ) -> ChildMetricObservation {
        ChildMetricObservation {
            child_index: idx,
            population: pop,
            num: if known {
                CoddValue::Known(num)
            } else {
                CoddValue::ApplicableUnknown
            },
            den: if known {
                CoddValue::Known(den)
            } else {
                CoddValue::ApplicableUnknown
            },
            vital_collapsed,
            epistemic_stressed: false,
            leontief_floor_ppm: if known {
                CoddValue::Known((num * SCALE) / den.max(1))
            } else {
                CoddValue::ApplicableUnknown
            },
            fde: if known {
                FdeState::True
            } else {
                FdeState::Neither
            },
            lpa2v_mu: if known { 800_000 } else { 0 },
            lpa2v_lambda: if known { 100_000 } else { 0 },
            is_pre_emancipation: false,
            external_hub_dependency_ppm: 0,
        }
    }

    #[test]
    fn adaptive_thresholds_match_all_8_validated_cases() {
        let cases = [
            (1, BASE_COLLAPSE_TERRITORY_PPM, 1, 0),
            (6, BASE_COLLAPSE_ENTITY_PPM, 2, 1),
            (15, BASE_COLLAPSE_TERRITORY_PPM, 2, 1),
            (80, BASE_COLLAPSE_ENTITY_PPM, 4, 1),
            (185, BASE_COLLAPSE_TERRITORY_PPM, 10, 5),
            (853, BASE_COLLAPSE_TERRITORY_PPM, 30, 21),
            (1794, BASE_COLLAPSE_TERRITORY_PPM, 54, 41),
            (5571, BASE_COLLAPSE_TERRITORY_PPM, 143, 121),
        ];
        for (n, p0, expected_enter, expected_exit) in cases {
            let enter = compute_k_enter(n, p0);
            let exit = compute_k_exit(n, p0, enter);
            assert_eq!(enter, expected_enter, "k_enter mismatch for n={n}, p0={p0}");
            assert_eq!(exit, expected_exit, "k_exit mismatch for n={n}, p0={p0}");
        }
    }

    #[test]
    fn pe_counterexample_low_coverage_stays_in_quarantine() {
        // PE = 185 eligible municipalities, only 10 measured, 2 collapsed
        let mut children = Vec::with_capacity(185);
        for i in 0..185 {
            let known = i < 10;
            let collapsed = i < 2;
            children.push(make_obs(i, 50_000, known, if collapsed { 200 } else { 800 }, 1000, collapsed));
        }
        let env = compute_territorial_aggregate_envelope(&children, Some(900_000));
        assert!(env.tail_mnar_saturated);
        assert!(env.coverage_regression_alert);
        assert_eq!(env.coverage_ppm, (10 * SCALE) / 185);

        let decision = evaluate_adaptive_algedonic(
            &children,
            &env,
            &AdaptiveAlgedonicInput {
                scope: RegionalScopeKind::State,
                p0_ppm: BASE_COLLAPSE_TERRITORY_PPM,
                prev_algedonic: false,
                hysteresis_streak_epochs: 0,
                algedonic_rgi_cluster: false,
                algedonic_uf_count: 0,
                corporate_contagion_verified: false,
                overdetermined_units: 0,
                binding_axis: BindingAxisTag::Vital,
            },
        );
        assert_eq!(decision.k_enter, 10);
        assert_eq!(decision.k_vit, 2);
        assert!(!decision.algedonic);
        assert_eq!(decision.regime, RegimeTag::Quarantine);
        assert_eq!(decision.codd_status, CoddStatusTag::ApplicableUnknown);
    }

    #[test]
    fn primate_capital_does_not_hide_interior_collapse() {
        // 15 municipalities: #0 is a primate capital (>25% pop) that is healthy,
        // while 2 interior municipalities collapse.
        let mut children = Vec::with_capacity(15);
        children.push(make_obs(0, 1_000_000, true, 900, 1000, false));
        for i in 1..15 {
            let collapsed = i <= 2;
            children.push(make_obs(i, 30_000, true, if collapsed { 200 } else { 850 }, 1000, collapsed));
        }
        let env = compute_territorial_aggregate_envelope(&children, None);
        let decision = evaluate_adaptive_algedonic(
            &children,
            &env,
            &AdaptiveAlgedonicInput {
                scope: RegionalScopeKind::State,
                p0_ppm: BASE_COLLAPSE_TERRITORY_PPM,
                prev_algedonic: false,
                hysteresis_streak_epochs: 0,
                algedonic_rgi_cluster: false,
                algedonic_uf_count: 0,
                corporate_contagion_verified: false,
                overdetermined_units: 0,
                binding_axis: BindingAxisTag::Vital,
            },
        );
        assert!(decision.algedonic_interior);
        assert!(decision.algedonic);
        assert_eq!(decision.regime, RegimeTag::AlgedonicHalt);
    }

    #[test]
    fn pre_emancipation_excluded_from_eligible_universe() {
        let mut obs0 = make_obs(0, 10_000, false, 0, 0, false);
        obs0.is_pre_emancipation = true;
        let obs1 = make_obs(1, 20_000, true, 800, 1000, false);
        let env = compute_territorial_aggregate_envelope(&[obs0, obs1], None);
        assert_eq!(env.n_total, 2);
        assert_eq!(env.n_not_askable, 1);
        assert_eq!(env.eligible_universe, 1);
        assert_eq!(env.coverage_ppm, SCALE);
        assert!(!env.tail_mnar_saturated);
    }

    #[test]
    fn hysteresis_prevents_chattering_between_exit_and_enter() {
        // 15 equal municipalities -> k_enter=2, k_exit=1, but 1/15 = 66_666 ppm > 50_000 exit band,
        // so prev_algedonic=true stays latched without chattering.
        let mut children = Vec::with_capacity(15);
        for i in 0..15 {
            let collapsed = i == 0;
            children.push(make_obs(i, 20_000, true, if collapsed { 200 } else { 850 }, 1000, collapsed));
        }
        let env = compute_territorial_aggregate_envelope(&children, None);
        let d_hold = evaluate_adaptive_algedonic(
            &children,
            &env,
            &AdaptiveAlgedonicInput {
                scope: RegionalScopeKind::ImmediateRegion,
                p0_ppm: BASE_COLLAPSE_TERRITORY_PPM,
                prev_algedonic: true,
                hysteresis_streak_epochs: 0,
                algedonic_rgi_cluster: false,
                algedonic_uf_count: 0,
                corporate_contagion_verified: false,
                overdetermined_units: 0,
                binding_axis: BindingAxisTag::Vital,
            },
        );
        assert!(d_hold.algedonic);
        assert_eq!(d_hold.next_hysteresis_streak_epochs, 0);

        // When the single collapsed municipality also falls below 50_000 ppm pop share, exit completes.
        children[0].population = 10_000;
        let env_exit = compute_territorial_aggregate_envelope(&children, None);
        let d_exit = evaluate_adaptive_algedonic(
            &children,
            &env_exit,
            &AdaptiveAlgedonicInput {
                scope: RegionalScopeKind::ImmediateRegion,
                p0_ppm: BASE_COLLAPSE_TERRITORY_PPM,
                prev_algedonic: true,
                hysteresis_streak_epochs: 0,
                algedonic_rgi_cluster: false,
                algedonic_uf_count: 0,
                corporate_contagion_verified: false,
                overdetermined_units: 0,
                binding_axis: BindingAxisTag::Vital,
            },
        );
        assert!(!d_exit.algedonic);
        assert_eq!(d_exit.next_hysteresis_streak_epochs, 1);
    }

    #[test]
    fn coverage_80_to_90_decoupled_from_quarantine_and_regression_fires_on_both_steps() {
        // 20 eligible municipalities, 17 known (85% = 850_000 ppm):
        // coverage >= 800_000 -> codd_status = Known, tail_mnar_saturated = true (>10% missing),
        // p10/p90 suppressed to ApplicableUnknown, regime = ReversibleFractionalProbe (NOT Quarantine).
        let mut children = Vec::with_capacity(20);
        for i in 0..20 {
            children.push(make_obs(i, 20_000, i < 17, 850, 1000, false));
        }

        // Regression across 90% step (95% -> 85%) fires coverage_regression_alert.
        let env_from_95 = compute_territorial_aggregate_envelope(&children, Some(950_000));
        assert_eq!(env_from_95.coverage_ppm, 850_000);
        assert!(env_from_95.tail_mnar_saturated);
        assert!(env_from_95.coverage_regression_alert);
        assert_eq!(env_from_95.ratio_ppm, CoddValue::Known(850_000));
        assert_eq!(env_from_95.p50_ppm, CoddValue::Known(850_000));
        assert_eq!(env_from_95.p10_ppm, CoddValue::ApplicableUnknown);
        assert_eq!(env_from_95.p90_ppm, CoddValue::ApplicableUnknown);

        // Staying inside [80%, 90%) without crossing either step does not alert.
        let env_within_band = compute_territorial_aggregate_envelope(&children, Some(880_000));
        assert!(!env_within_band.coverage_regression_alert);

        let decision_85 = evaluate_adaptive_algedonic(
            &children,
            &env_from_95,
            &AdaptiveAlgedonicInput {
                scope: RegionalScopeKind::ImmediateRegion,
                p0_ppm: BASE_COLLAPSE_TERRITORY_PPM,
                prev_algedonic: false,
                hysteresis_streak_epochs: 0,
                algedonic_rgi_cluster: false,
                algedonic_uf_count: 0,
                corporate_contagion_verified: false,
                overdetermined_units: 0,
                binding_axis: BindingAxisTag::Vital,
            },
        );
        assert_eq!(decision_85.codd_status, CoddStatusTag::Known);
        assert_eq!(decision_85.regime, RegimeTag::ReversibleFractionalProbe);

        // Regression across 80% step (85% -> 75%) fires alert and drops to Quarantine.
        let mut children_75 = Vec::with_capacity(20);
        for i in 0..20 {
            children_75.push(make_obs(i, 20_000, i < 15, 850, 1000, false));
        }
        let env_75 = compute_territorial_aggregate_envelope(&children_75, Some(850_000));
        assert_eq!(env_75.coverage_ppm, 750_000);
        assert!(env_75.tail_mnar_saturated);
        assert!(env_75.coverage_regression_alert);
        let decision_75 = evaluate_adaptive_algedonic(
            &children_75,
            &env_75,
            &AdaptiveAlgedonicInput {
                scope: RegionalScopeKind::ImmediateRegion,
                p0_ppm: BASE_COLLAPSE_TERRITORY_PPM,
                prev_algedonic: false,
                hysteresis_streak_epochs: 0,
                algedonic_rgi_cluster: false,
                algedonic_uf_count: 0,
                corporate_contagion_verified: false,
                overdetermined_units: 0,
                binding_axis: BindingAxisTag::Vital,
            },
        );
        assert_eq!(decision_75.codd_status, CoddStatusTag::ApplicableUnknown);
        assert_eq!(decision_75.regime, RegimeTag::Quarantine);
    }

    #[test]
    fn blackout_applicable_unknown_propagates_fde_lpa2v_vital_collapse_interior_and_hub_contagion() {
        // 15 eligible municipalities: #0 is a healthy primate capital (>25% pop),
        // #1 and #2 are interior municipalities in statistical blackout (`ApplicableUnknown`)
        // experiencing vital collapse + FdeState::Both + external hub dependency.
        // Plus #15 is pre-emancipation and #16 is Inapplicable (must stay excluded).
        let mut children = Vec::with_capacity(17);
        children.push(make_obs(0, 1_000_000, true, 900, 1000, false));
        for i in 1..15 {
            if i <= 2 {
                let mut blackout = make_obs(i, 30_000, false, 0, 0, true);
                blackout.fde = FdeState::Both;
                blackout.lpa2v_mu = 0;
                blackout.lpa2v_lambda = UNIT;
                blackout.external_hub_dependency_ppm = HUB_DEPENDENCY_ENTER_PPM;
                children.push(blackout);
            } else {
                children.push(make_obs(i, 30_000, true, 850, 1000, false));
            }
        }
        let mut pre_emanc = make_obs(15, 500_000, false, 0, 0, true);
        pre_emanc.is_pre_emancipation = true;
        pre_emanc.fde = FdeState::Both;
        children.push(pre_emanc);

        let mut inapp = make_obs(16, 500_000, false, 0, 0, true);
        inapp.num = CoddValue::Inapplicable;
        inapp.den = CoddValue::Inapplicable;
        inapp.fde = FdeState::Both;
        children.push(inapp);

        let env = compute_territorial_aggregate_envelope(&children, None);
        assert_eq!(env.eligible_universe, 15);
        assert_eq!(env.n_known, 13);
        assert_eq!(env.n_applicable_unknown, 2);
        assert_eq!(env.n_not_askable, 1);
        assert_eq!(env.n_inapplicable, 1);
        assert_eq!(env.fde, FdeState::Both);
        // 13 known (mu=800k, lam=100k) + 2 blackout (mu=0, lam=1_000k) over 15 eligible
        assert_eq!(env.lpa2v_mu, (13 * 800_000) / 15);
        assert_eq!(env.lpa2v_lambda, (13 * 100_000 + 2 * UNIT) / 15);

        let decision = evaluate_adaptive_algedonic(
            &children,
            &env,
            &AdaptiveAlgedonicInput {
                scope: RegionalScopeKind::State,
                p0_ppm: BASE_COLLAPSE_TERRITORY_PPM,
                prev_algedonic: false,
                hysteresis_streak_epochs: 0,
                algedonic_rgi_cluster: false,
                algedonic_uf_count: 0,
                corporate_contagion_verified: false,
                overdetermined_units: 0,
                binding_axis: BindingAxisTag::Vital,
            },
        );
        assert_eq!(decision.k_vit, 2);
        assert!(decision.s_pop_ppm_lower > 0);
        assert!(decision.algedonic_interior);
        assert!(decision.algedonic_hub_contagion);
        assert!(decision.algedonic);
        assert_eq!(decision.regime, RegimeTag::AlgedonicHalt);
    }

    #[test]
    fn metric_aggregation_spec_catalog_and_emancipation_years_are_canonical() {
        let saneamento = lookup_metric_aggregation_spec("saneamento_adequado_pct").expect("saneamento");
        assert_eq!(saneamento.domain_scale_x10k, 1_000_000);
        assert!(matches!(
            saneamento.mode,
            MetricAggregationMode::WeightedIntensiveIndex {
                domain_max_x10000: 1_000_000,
                weight_key: "domicilios_ocupados",
                ..
            }
        ));

        for code in [
            "sinisa_agua_atendimento_pop_pct",
            "sinisa_esgoto_atendimento_pop_pct",
            "inep_escolas_esgoto_pct",
        ] {
            let spec = lookup_metric_aggregation_spec(code).expect(code);
            assert_eq!(spec.domain_scale_x10k, 1_000_000);
            assert!(spec.clamp_to_unit);
            assert!(spec.permits_aggregation());
        }

        for code in ["idhm", "indice_gini"] {
            let spec = lookup_metric_aggregation_spec(code).expect(code);
            assert_eq!(spec.domain_scale_x10k, 10_000);
            assert!(matches!(
                spec.mode,
                MetricAggregationMode::WeightedIntensiveIndex {
                    domain_max_x10000: 10_000,
                    ..
                }
            ));
        }

        for code in ["ideb_anos_iniciais", "ideb_anos_finais"] {
            let spec = lookup_metric_aggregation_spec(code).expect(code);
            assert_eq!(spec.domain_scale_x10k, 100_000);
            assert!(matches!(
                spec.mode,
                MetricAggregationMode::WeightedIntensiveIndex {
                    domain_max_x10000: 100_000,
                    weight_key: "inep_matriculas_basica",
                    ..
                }
            ));
        }

        let mort = lookup_metric_aggregation_spec("taxa_mortalidade_infantil").expect("mort");
        assert!(!mort.clamp_to_unit);
        assert!(matches!(
            mort.mode,
            MetricAggregationMode::RatioOfSums {
                numerator_key: "sim_obitos_infantis",
                denominator_key: "sinasc_nascidos_vivos",
                clamp_to_unit: false,
                ..
            }
        ));

        let pnae = lookup_metric_aggregation_spec("pnae_agricultura_familiar_pct").expect("pnae");
        assert!(!pnae.clamp_to_unit);
        assert!(matches!(
            pnae.mode,
            MetricAggregationMode::RatioOfSums {
                clamp_to_unit: false,
                ..
            }
        ));

        let sombra = lookup_metric_aggregation_spec("anatel_sombra_digital_flag").expect("sombra");
        assert!(sombra.clamp_to_unit);
        assert!(matches!(
            sombra.mode,
            MetricAggregationMode::RatioOfSums {
                clamp_to_unit: true,
                ..
            }
        ));

        let pop = lookup_metric_aggregation_spec("populacao_total").expect("pop");
        assert!(!pop.missing_is_measured_zero_if_source_ingested);
        assert!(matches!(pop.mode, MetricAggregationMode::ExtensiveSum { .. }));

        let mte = lookup_metric_aggregation_spec("mte_lista_suja_empregadores_total").expect("mte");
        assert!(mte.missing_is_measured_zero_if_source_ingested);
        assert!(matches!(
            mte.mode,
            MetricAggregationMode::ExtensiveSum {
                missing_is_measured_zero_if_ingested: true,
                ..
            }
        ));

        let emendas = lookup_metric_aggregation_spec("emendas_cgu_pago_brl").expect("emendas");
        assert!(emendas.missing_is_measured_zero_if_source_ingested);

        // Ordinal and unknown metrics must be rejected
        assert!(lookup_metric_aggregation_spec("capag_nota_score").is_none());
        assert!(lookup_metric_aggregation_spec("cobertura_esgotamento").is_none());
        assert!(lookup_metric_aggregation_spec("metric_desconhecida").is_none());
        assert!(lookup_metric_aggregation_spec("").is_none());

        // Canonical emancipation years
        assert_eq!(emancipation_year_for_ibge("5101837"), Some(2025));
        assert!(is_pre_emancipation_for_ibge("5101837", 2024));
        assert!(!is_pre_emancipation_for_ibge("5101837", 2025));
        assert_eq!(
            historical_ibge_codd_status("5101837", 2024),
            CoddStatusTag::NotAskable
        );
        assert_eq!(
            historical_ibge_codd_status("5101837", 2025),
            CoddStatusTag::Known
        );
        for code_2013 in ["1504752", "5006275", "4212650", "4314548", "4220000"] {
            assert_eq!(emancipation_year_for_ibge(code_2013), Some(2013));
            assert!(is_pre_emancipation_for_ibge(code_2013, 2012));
            assert!(!is_pre_emancipation_for_ibge(code_2013, 2013));
            assert_eq!(
                historical_ibge_codd_status(code_2013, 2012),
                CoddStatusTag::NotAskable
            );
            assert_eq!(
                historical_ibge_codd_status(code_2013, 2013),
                CoddStatusTag::Known
            );
        }
        assert_eq!(emancipation_year_for_ibge("2611606"), None);
        assert_eq!(
            historical_ibge_codd_status("2611606", 2010),
            CoddStatusTag::Known
        );
    }

    #[test]
    fn intersectional_equity_escalates_below_5k_pop_or_5_events_to_rgi_and_rgint() {
        // Municipality has >= 5_000 hab & >= 5 events in stratum 0,
        // but < 5 events in stratum 1 -> stratum 1 escalates to RGI.
        let strata = [
            IntersectionalStratumInput {
                municipal: IntersectionalGroupPool {
                    population: 50_000,
                    event_count: 100,
                    num: 80,
                    den: 100,
                },
                rgi: None,
                rgint: None,
            },
            IntersectionalStratumInput {
                municipal: IntersectionalGroupPool {
                    population: 8_000,
                    event_count: 3, // < 5 events -> must escalate!
                    num: 1,
                    den: 3,
                },
                rgi: Some(IntersectionalGroupPool {
                    population: 40_000,
                    event_count: 20,
                    num: 10,
                    den: 20, // 500_000 ppm
                }),
                rgint: None,
            },
        ];

        let intra_gap = compute_sanitation_gap_ppm(
            CoddValue::Known(920_000),
            CoddValue::Known(610_000),
        );
        let favela_gap = compute_sanitation_gap_ppm(
            CoddValue::Known(880_000),
            CoddValue::Known(430_000),
        );

        let summary = compute_intersectional_equity_summary(&strata, intra_gap, favela_gap);
        assert_eq!(summary.resolved_scale, IntersectionalScaleLevel::ImmediateRegion);
        assert_eq!(summary.escalated_strata_count, 1);
        assert_eq!(summary.suppressed_strata_count, 0);
        assert_eq!(summary.intersectional_floor_ppm, CoddValue::Known(500_000));
        assert_eq!(summary.equity_gap_ppm, CoddValue::Known(300_000));
        assert_eq!(summary.intra_mun_sanitation_gap_ppm, CoddValue::Known(310_000));
        assert_eq!(summary.favela_sanitation_gap_ppm, CoddValue::Known(450_000));

        // When municipal population < 5_000 and RGI also < 5_000, escalates all the way to RGInt.
        let small_mun = [IntersectionalStratumInput {
            municipal: IntersectionalGroupPool {
                population: 3_200,
                event_count: 12,
                num: 6,
                den: 12,
            },
            rgi: Some(IntersectionalGroupPool {
                population: 4_800,
                event_count: 18,
                num: 9,
                den: 18,
            }),
            rgint: Some(IntersectionalGroupPool {
                population: 120_000,
                event_count: 200,
                num: 150,
                den: 200,
            }),
        }];
        let rgint_summary = compute_intersectional_equity_summary(
            &small_mun,
            CoddValue::ApplicableUnknown,
            CoddValue::Inapplicable,
        );
        assert_eq!(rgint_summary.resolved_scale, IntersectionalScaleLevel::IntermediateRegion);
        assert_eq!(rgint_summary.escalated_strata_count, 1);
        assert_eq!(rgint_summary.intersectional_floor_ppm, CoddValue::Known(750_000));
        assert_eq!(rgint_summary.equity_gap_ppm, CoddValue::Inapplicable);

        // If neither RGI nor RGInt meets thresholds, suppress cleanly (ApplicableUnknown).
        let suppressed_mun = [IntersectionalStratumInput {
            municipal: IntersectionalGroupPool {
                population: 2_000,
                event_count: 2,
                num: 1,
                den: 2,
            },
            rgi: None,
            rgint: None,
        }];
        let sup_summary = compute_intersectional_equity_summary(
            &suppressed_mun,
            CoddValue::ApplicableUnknown,
            CoddValue::ApplicableUnknown,
        );
        assert_eq!(
            sup_summary.resolved_scale,
            IntersectionalScaleLevel::SuppressedInsufficientPool
        );
        assert_eq!(sup_summary.suppressed_strata_count, 1);
        assert_eq!(sup_summary.intersectional_floor_ppm, CoddValue::ApplicableUnknown);
    }

    #[test]
    fn three_level_stratified_did_uses_i128_and_strict_pop_rcl_tiers() {
        // Target: pop 40k (20k-100k), RCL/hab R$ 4.000 (3k-5k_brl).
        // Pre=500_000, Post=650_000 -> target delta = +150_000 ppm.
        let target = DidUnitObservation {
            population: 40_000,
            rcl_cents: 40_000 * 400_000,
            pre_ppm: CoddValue::Known(500_000),
            post_ppm: CoddValue::Known(650_000),
        };
        let expected_stratum = Some(DidStratumKey {
            population_size_tier: PopulationSizeTier::From20kTo100k,
            rcl_per_capita_tier: RclPerCapitaTier::From3kTo5kBrl,
        });
        assert_eq!(target.stratum(), expected_stratum);

        // Matching peers vs mismatched peers (different pop tier or different RCL tier).
        let same_stratum_p1 = DidUnitObservation {
            population: 30_000,
            rcl_cents: 30_000 * 350_000,
            pre_ppm: CoddValue::Known(500_000),
            post_ppm: CoddValue::Known(550_000), // +50_000
        };
        let same_stratum_p2 = DidUnitObservation {
            population: 60_000,
            rcl_cents: 60_000 * 450_000,
            pre_ppm: CoddValue::Known(520_000),
            post_ppm: CoddValue::Known(540_000), // +20_000
        };
        let diff_rcl_peer = DidUnitObservation {
            population: 50_000,
            rcl_cents: 50_000 * 900_000, // >8k_brl (mismatched!)
            pre_ppm: CoddValue::Known(400_000),
            post_ppm: CoddValue::Known(900_000),
        };
        let diff_pop_peer = DidUnitObservation {
            population: 200_000, // 100k-500k (mismatched!)
            rcl_cents: 200_000 * 400_000,
            pre_ppm: CoddValue::Known(400_000),
            post_ppm: CoddValue::Known(800_000),
        };
        let incomplete_peer = DidUnitObservation {
            population: 50_000,
            rcl_cents: 50_000 * 400_000,
            pre_ppm: CoddValue::Known(500_000),
            post_ppm: CoddValue::ApplicableUnknown,
        };

        let regional = [same_stratum_p1, diff_rcl_peer];
        let state = [same_stratum_p1, same_stratum_p2, diff_pop_peer, incomplete_peer];
        let national = [
            same_stratum_p1,
            same_stratum_p2,
            DidUnitObservation::from_ratios(
                50_000,
                50_000 * 400_000,
                CoddValue::Known(400),
                CoddValue::Known(1000),
                CoddValue::Known(480),
                CoddValue::Known(1000), // +80_000
            ),
        ];

        // With min_peers = 2: regional has only 1 matching peer -> ApplicableUnknown; state & national compute!
        let res = compute_three_level_stratified_did(&target, &regional, &state, &national, 2);
        assert_eq!(res.stratum, expected_stratum);
        assert_eq!(res.regional.control_peers_count, 1);
        assert_eq!(res.regional.did_estimate_ppm, CoddValue::ApplicableUnknown);

        // State: peers = {+50k (pop 30k), +20k (pop 60k)}
        // unweighted control delta = (50_000 + 20_000)/2 = 35_000 -> DiD = 150_000 - 35_000 = 115_000
        // weighted control delta = (30k*50k + 60k*20k)/90k = 2_700M/90k = 30_000 -> DiD = 120_000
        assert_eq!(res.state.control_peers_count, 2);
        assert_eq!(res.state.target_delta_ppm, CoddValue::Known(150_000));
        assert_eq!(res.state.control_delta_ppm, CoddValue::Known(35_000));
        assert_eq!(res.state.did_estimate_ppm, CoddValue::Known(115_000));
        assert_eq!(res.state.did_weighted_estimate_ppm, CoddValue::Known(120_000));

        // National: peers = {+50k, +20k, +80k} -> unweighted ctrl = 50_000 -> DiD = 100_000
        assert_eq!(res.national.control_peers_count, 3);
        assert_eq!(res.national.control_delta_ppm, CoddValue::Known(50_000));
        assert_eq!(res.national.did_estimate_ppm, CoddValue::Known(100_000));
    }
}
