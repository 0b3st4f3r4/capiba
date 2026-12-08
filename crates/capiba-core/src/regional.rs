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
use capiba_stoch::math::{CoddValue, UNIT, integer_root, kish_design_effect};

pub const SCALE: i64 = 1_000_000;
pub const BASE_COLLAPSE_TERRITORY_PPM: i64 = 20_000;
pub const BASE_COLLAPSE_ENTITY_PPM: i64 = 10_000;
pub const POP_EXPOSURE_ENTER_PPM: i64 = 100_000;
pub const POP_EXPOSURE_EXIT_PPM: i64 = 50_000;
pub const HUB_DEPENDENCY_ENTER_PPM: i64 = 250_000;
pub const COVERAGE_KNOWN_FLOOR_PPM: i64 = 800_000;
pub const BOUNDARY_FLOOR_PPM: i64 = 450_000;
pub const INTERIOR_FLOOR_PPM: i64 = 750_000;
pub const SIMPSON_THRESHOLD_PPM: i64 = 500_000;
pub const PROVISIONAL_MANIFEST_MARGIN_PPM: i64 = 50_000;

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
                n_applicable_unknown += 1;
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

    let coverage_regression_alert =
        prev_coverage_ppm.is_some_and(|prev| prev >= COVERAGE_KNOWN_FLOOR_PPM)
            && eligible_universe > 0
            && coverage_ppm < COVERAGE_KNOWN_FLOOR_PPM;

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

    for obs in children {
        if obs.is_pre_emancipation
            || matches!(obs.num, CoddValue::Inapplicable | CoddValue::NotAskable)
            || matches!(obs.den, CoddValue::Inapplicable | CoddValue::NotAskable)
        {
            continue;
        }
        let w = i128::from(obs.population.max(0));
        pop_elig += w;
        if matches!(obs.num, CoddValue::Known(_))
            && matches!(obs.den, CoddValue::Known(d) if d > 0)
            && obs.vital_collapsed
        {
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
            if obs.is_pre_emancipation
                || matches!(obs.num, CoddValue::Inapplicable | CoddValue::NotAskable)
                || matches!(obs.den, CoddValue::Inapplicable | CoddValue::NotAskable)
            {
                continue;
            }
            let w = i128::from(obs.population.max(0));
            if w * 4 > pop_elig {
                has_primate = true;
            } else {
                n_interior += 1;
                pop_interior += w;
                if matches!(obs.num, CoddValue::Known(_))
                    && matches!(obs.den, CoddValue::Known(d) if d > 0)
                    && obs.vital_collapsed
                {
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

    let codd_status = if n_elig == 0 {
        CoddStatusTag::NotAskable
    } else if envelope.coverage_ppm >= COVERAGE_KNOWN_FLOOR_PPM && !envelope.tail_mnar_saturated {
        CoddStatusTag::Known
    } else {
        CoddStatusTag::ApplicableUnknown
    };

    let manski_lower_bound_breached =
        (n_elig > 0 && k_vit >= k_enter) || s_pop_ppm_lower >= POP_EXPOSURE_ENTER_PPM;

    let overdetermined = input.overdetermined_units >= k_enter.max(1);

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
        } else if p10_mid || envelope.simpson_reversal_alert {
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
}
