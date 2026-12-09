//! National comparative intelligence across municipalities and aggregated overview of the 27 Brazilian states (UFs).

use std::collections::{BTreeMap, HashMap, HashSet};

#[cfg(feature = "sqlite")]
use capiba_core::reputation::DEFAULT_MIN_QUORUM;
use capiba_stoch::math::{epistemic, kish_design_effect};
#[cfg(feature = "sqlite")]
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[cfg(feature = "sqlite")]
use crate::capital_repo::evaluate_qsa_risk_alerts;
use crate::error::{StoreError, StoreResult};
#[cfg(feature = "sqlite")]
use crate::ledger_repo::utc_now_iso;
use crate::official_index::{
    EpistemicBlindSpotOut, OfficialOutcomeBundle, OfficialOutcomeIndexOut,
};
#[cfg(feature = "sqlite")]
use crate::official_index::compute_official_outcome_bundle;
use crate::regional_repo::uf_id_to_macroregion_id;
use crate::reputation_repo::ReputationMetricsOut;
#[cfg(feature = "sqlite")]
use crate::reputation_repo::{compute_metrics_for_signals, signal_ids_for_entity};

pub(crate) const COMPARISON_SCALE_PPM: i128 = 1_000_000;

/// Exact half-away-from-zero integer division in `i128` (`den > 0`).
#[inline]
pub(crate) fn round_div_i128(num: i128, den: i128) -> i128 {
    if den <= 0 {
        return 0;
    }
    if num >= 0 {
        (num + den / 2) / den
    } else {
        -(((-num) + den / 2) / den)
    }
}

/// Projects an exact `x10000` integer fixed-point value to 2-decimal `f64` strictly at the DTO boundary.
#[inline]
pub(crate) fn x10000_to_2dp_f64(v_x10000: i128) -> f64 {
    let x100 = round_div_i128(v_x10000, 100);
    (x100 as f64) / 100.0
}

#[inline]
pub(crate) fn cents_to_2dp_f64(cents: i128) -> f64 {
    (cents as f64) / 100.0
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StateMetricSummaryOut {
    pub measured_municipalities: i64,
    pub median: Option<f64>,
    #[serde(default)]
    pub median_x10000: Option<i64>,
    #[serde(default)]
    pub p05: Option<f64>,
    #[serde(default)]
    pub p95: Option<f64>,
    pub min: Option<f64>,
    pub max: Option<f64>,
    pub worst_municipality_id: Option<String>,
    pub worst_municipality_name: Option<String>,
    pub best_municipality_id: Option<String>,
    pub best_municipality_name: Option<String>,
    pub unweighted_mean: Option<f64>,
    #[serde(default)]
    pub unweighted_mean_x10000: Option<i64>,
    pub population_weighted_mean: Option<f64>,
    #[serde(default)]
    pub population_weighted_mean_x10000: Option<i64>,
    pub population_weighted_n: i64,
    #[serde(default)]
    pub kish_deff_ppm: Option<i64>,
    #[serde(default)]
    pub kish_effective_n: Option<i64>,
    #[serde(default)]
    pub min_reference_year: Option<i64>,
    #[serde(default)]
    pub max_reference_year: Option<i64>,
    #[serde(default)]
    pub mixed_vintages: bool,
    #[serde(default)]
    pub total_municipalities: Option<i64>,
    #[serde(default)]
    pub coverage_ppm: Option<i64>,
    #[serde(default)]
    pub tail_p05_p95_mnar_saturated: bool,
}

/// Computes median, real min..max extremes, vintages, and population-weighted mean (`DEC-015`).
#[allow(dead_code)]
pub(crate) fn summarize_state_metric_with_years(
    samples: &[(String, String, f64, Option<f64>)],
    years: Option<&[i64]>,
) -> Option<StateMetricSummaryOut> {
    summarize_state_metric_with_years_and_total(samples, years, None)
}

/// Variant with `total_municipalities` to compute `coverage_ppm` and MNAR saturation of `p05`/`p95` (`DEC-138`).
pub(crate) fn summarize_state_metric_with_years_and_total(
    samples: &[(String, String, f64, Option<f64>)],
    years: Option<&[i64]>,
    total_municipalities: Option<i64>,
) -> Option<StateMetricSummaryOut> {
    let i128_samples: Vec<(String, String, i128, Option<i128>)> = samples
        .iter()
        .filter(|(_, _, v, _)| v.is_finite())
        .map(|(id, name, v, pop)| {
            let v_x10k = (v * 10_000.0).round() as i128;
            let pop_i = pop
                .filter(|p| p.is_finite() && *p > 0.0)
                .map(|p| (p.round() as i128).max(1));
            (id.clone(), name.clone(), v_x10k, pop_i)
        })
        .collect();
    summarize_state_metric_i128(&i128_samples, years, total_municipalities)
}

/// Zero-float `i128` state metric aggregator (`value_x10000`, integer `population`).
/// All quantiles, unweighted mean, population-weighted Hajek mean, Kish DEFF, and coverage
/// calculations run purely in `i128`; `Option<f64>` fields are serialized at the final boundary only.
pub(crate) fn summarize_state_metric_i128(
    samples: &[(String, String, i128, Option<i128>)],
    years: Option<&[i64]>,
    total_municipalities: Option<i64>,
) -> Option<StateMetricSummaryOut> {
    let mut valid: Vec<(&str, &str, i128, Option<i128>)> = samples
        .iter()
        .map(|(id, name, v_x10k, pop)| (id.as_str(), name.as_str(), *v_x10k, *pop))
        .collect();
    if valid.is_empty() {
        return None;
    }
    valid.sort_by(|a, b| a.2.cmp(&b.2).then_with(|| a.0.cmp(b.0)));

    let n = valid.len();
    let median_x10k = if n % 2 == 1 {
        valid[n / 2].2
    } else {
        round_div_i128(valid[n / 2 - 1].2 + valid[n / 2].2, 2)
    };
    let (p05, p95) = if n >= 20 {
        let idx_p05 = ((n * 5).div_ceil(100)).saturating_sub(1).min(n - 1);
        let idx_p95 = ((n * 95).div_ceil(100)).saturating_sub(1).min(n - 1);
        (
            Some(x10000_to_2dp_f64(valid[idx_p05].2)),
            Some(x10000_to_2dp_f64(valid[idx_p95].2)),
        )
    } else {
        (None, None)
    };
    let sum_x10k: i128 = valid.iter().map(|r| r.2).sum();
    let n_i128 = i128::try_from(n).unwrap_or(1).max(1);
    let unweighted_mean_x10k = round_div_i128(sum_x10k, n_i128);

    let mut w_sum_x10k: i128 = 0;
    let mut p_sum: i128 = 0;
    let mut w_n = 0_i64;
    let mut pop_weights: Vec<i64> = Vec::new();
    for &(_, _, v_x10k, pop_opt) in &valid {
        if let Some(pop_i) = pop_opt.filter(|&p| p > 0) {
            w_sum_x10k = w_sum_x10k.saturating_add(v_x10k.saturating_mul(pop_i));
            p_sum = p_sum.saturating_add(pop_i);
            w_n += 1;
            pop_weights.push(i64::try_from(pop_i).unwrap_or(i64::MAX).max(1));
        }
    }
    let population_weighted_mean_x10k = (p_sum > 0).then(|| round_div_i128(w_sum_x10k, p_sum));
    let (kish_deff_ppm, kish_effective_n) = if !pop_weights.is_empty() {
        match kish_design_effect(&pop_weights) {
            Ok(deff) => {
                let eff_n = epistemic::effective_sample(w_n, deff).ok();
                (Some(deff), eff_n)
            }
            Err(_) => (None, None),
        }
    } else {
        (None, None)
    };

    let worst = valid[0];
    let best = valid[n - 1];
    let (min_reference_year, max_reference_year, mixed_vintages) = match years {
        Some(ys) if !ys.is_empty() => {
            let min_y = ys.iter().copied().min();
            let max_y = ys.iter().copied().max();
            (min_y, max_y, min_y != max_y || ys.len() != samples.len())
        }
        _ => (None, None, false),
    };
    let measured_mun = n as i64;
    let (total_mun_out, coverage_ppm, tail_p05_p95_mnar_saturated) =
        match total_municipalities.filter(|&t| t > 0) {
            Some(total) => {
                let cov = ((measured_mun.saturating_mul(1_000_000)) / total).clamp(0, 1_000_000);
                // With >= 5% of municipalities unmeasured (`measured * 20 <= total * 19`),
                // tail quantiles p05/p95 are non-identified under MNAR (Manski).
                let sat = measured_mun.saturating_mul(20) <= total.saturating_mul(19);
                (Some(total), Some(cov), sat)
            }
            None => (None, None, false),
        };
    Some(StateMetricSummaryOut {
        measured_municipalities: measured_mun,
        median: Some(x10000_to_2dp_f64(median_x10k)),
        median_x10000: i64::try_from(median_x10k).ok(),
        p05,
        p95,
        min: Some(x10000_to_2dp_f64(worst.2)),
        max: Some(x10000_to_2dp_f64(best.2)),
        worst_municipality_id: Some(String::from(worst.0)),
        worst_municipality_name: Some(String::from(worst.1)),
        best_municipality_id: Some(String::from(best.0)),
        best_municipality_name: Some(String::from(best.1)),
        unweighted_mean: Some(x10000_to_2dp_f64(unweighted_mean_x10k)),
        unweighted_mean_x10000: i64::try_from(unweighted_mean_x10k).ok(),
        population_weighted_mean: population_weighted_mean_x10k.map(x10000_to_2dp_f64),
        population_weighted_mean_x10000: population_weighted_mean_x10k
            .and_then(|v| i64::try_from(v).ok()),
        population_weighted_n: w_n,
        kish_deff_ppm,
        kish_effective_n,
        min_reference_year,
        max_reference_year,
        mixed_vintages,
        total_municipalities: total_mun_out,
        coverage_ppm,
        tail_p05_p95_mnar_saturated,
    })
}

/// Standardized IBGE population-size tier classification and per-capita normalization (`Cap. 39`).
pub(crate) fn classify_population_size_tier(pop: i64) -> &'static str {
    if pop < 20_000 {
        "<20k"
    } else if pop < 100_000 {
        "20k-100k"
    } else if pop < 500_000 {
        "100k-500k"
    } else {
        ">500k"
    }
}

/// Standardized municipal RCL per-capita fiscal-capacity tier (integer centavos per inhabitant).
pub fn classify_rcl_per_capita_tier(rcl_per_capita_cents: i128) -> &'static str {
    if rcl_per_capita_cents < 350_000 {
        "<3.5k"
    } else if rcl_per_capita_cents < 600_000 {
        "3.5k-6k"
    } else if rcl_per_capita_cents < 1_000_000 {
        "6k-10k"
    } else {
        ">10k"
    }
}

/// Computes integer RCL per capita in centavos purely with `i128`.
#[must_use]
pub fn compute_rcl_per_capita_cents_i128(rcl_cents: i128, population_total: i64) -> Option<i128> {
    if population_total <= 0 || rcl_cents <= 0 {
        return None;
    }
    Some(round_div_i128(rcl_cents, i128::from(population_total)))
}

pub(crate) struct ComparisonScaleControls {
    pub population_total: Option<i64>,
    pub population_size_tier: Option<String>,
    pub loa_paid_per_capita_cents: Option<i64>,
    pub loa_paid_per_capita_brl: Option<f64>,
    pub rcl_per_capita_cents: Option<i64>,
    pub rcl_per_capita_tier: Option<String>,
    pub indicator_vintages: BTreeMap<String, i64>,
}

pub(crate) fn build_comparison_scale_controls(
    idx: &OfficialOutcomeIndexOut,
    loa_paid_brl: Option<f64>,
) -> ComparisonScaleControls {
    let pop = idx.indicators.population_total.filter(|&p| p > 0);
    let tier = pop.map(|p| String::from(classify_population_size_tier(p)));
    let loa_paid_pc_cents = match (loa_paid_brl, pop) {
        (Some(paid), Some(p))
            if paid.is_finite() && p > 0 && idx.indicators.loa_execution_ppm.is_some() =>
        {
            let paid_cents = (paid * 100.0).round() as i128;
            let pc_cents = round_div_i128(paid_cents, i128::from(p));
            i64::try_from(pc_cents).ok()
        }
        _ => None,
    };
    let loa_paid_pc_brl = loa_paid_pc_cents.map(|c| cents_to_2dp_f64(i128::from(c)));
    let rcl_brl_opt = idx.fiscal_solvency.as_ref().and_then(|fs| fs.capag_rcl_brl);
    let rcl_pc_cents = match (rcl_brl_opt, pop) {
        (Some(rcl_brl), Some(p)) if rcl_brl.is_finite() && rcl_brl > 0.0 && p > 0 => {
            let rcl_cents = (rcl_brl * 100.0).round() as i128;
            compute_rcl_per_capita_cents_i128(rcl_cents, p).and_then(|c| i64::try_from(c).ok())
        }
        _ => None,
    };
    let rcl_tier =
        rcl_pc_cents.map(|c| String::from(classify_rcl_per_capita_tier(i128::from(c))));
    let vintages = idx
        .indicators
        .indicator_vintages
        .iter()
        .map(|(k, v)| (k.clone(), v.reference_year))
        .collect();
    ComparisonScaleControls {
        population_total: pop,
        population_size_tier: tier,
        loa_paid_per_capita_cents: loa_paid_pc_cents,
        loa_paid_per_capita_brl: loa_paid_pc_brl,
        rcl_per_capita_cents: rcl_pc_cents,
        rcl_per_capita_tier: rcl_tier,
        indicator_vintages: vintages,
    }
}

pub(crate) fn state_data_status_label(ingested: i64, measured_zero: i64) -> String {
    if ingested > 0 || measured_zero > 0 {
        String::from("Auditado")
    } else {
        String::from("Não ingerido")
    }
}

/// Builds per-state (UF) summaries (`ideb_anos_iniciais`, `ideb_anos_finais`, `renda_domiciliar_per_capita_brl`)
/// from `(state_id, mun_id, mun_name, metric_key, value_x10000, reference_year)` rows.
#[allow(clippy::type_complexity)]
pub(crate) fn build_all_state_metric_summaries_with_years(
    rows: &[(String, String, String, String, i64, Option<i64>)],
) -> (
    HashMap<String, StateMetricSummaryOut>,
    HashMap<String, StateMetricSummaryOut>,
    HashMap<String, StateMetricSummaryOut>,
) {
    let empty_totals = HashMap::new();
    build_all_state_metric_summaries_with_years_and_totals(rows, &empty_totals)
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ExtendedStateMetricSummaries {
    pub ideb_early: HashMap<String, StateMetricSummaryOut>,
    pub ideb_late: HashMap<String, StateMetricSummaryOut>,
    pub income: HashMap<String, StateMetricSummaryOut>,
    pub gini: HashMap<String, StateMetricSummaryOut>,
    pub sanitation: HashMap<String, StateMetricSummaryOut>,
    pub infant_mortality: HashMap<String, StateMetricSummaryOut>,
}

pub(crate) type StateMetricInputRow = (String, String, String, String, i64, Option<i64>);
type RawStateSampleI128 = (String, String, i128, Option<i64>);
type RawStateBucketsI128 = HashMap<String, Vec<RawStateSampleI128>>;

/// Builds per-state (UF) summaries purely in `i128` including inequality (Gini), sanitation,
/// and infant mortality (`EVO-C06`).
pub(crate) fn build_extended_state_metric_summaries_with_totals(
    rows: &[StateMetricInputRow],
    totals_by_state: &HashMap<String, i64>,
) -> ExtendedStateMetricSummaries {
    let mut pop_by_mun: HashMap<String, i128> = HashMap::new();
    let mut ideb_early_raw: RawStateBucketsI128 = HashMap::new();
    let mut ideb_late_raw: RawStateBucketsI128 = HashMap::new();
    let mut income_raw: RawStateBucketsI128 = HashMap::new();
    let mut gini_raw: RawStateBucketsI128 = HashMap::new();
    let mut sanitation_raw: RawStateBucketsI128 = HashMap::new();
    let mut mortality_raw: RawStateBucketsI128 = HashMap::new();

    for (state_id, mun_id, mun_name, key, val_x10000, ref_yr) in rows {
        let val_i128 = i128::from(*val_x10000);
        let bucket = match key.as_str() {
            "populacao_total" => {
                if val_i128 > 0 {
                    let pop = round_div_i128(val_i128, 10_000).max(1);
                    pop_by_mun.insert(mun_id.clone(), pop);
                }
                continue;
            }
            "ideb_anos_iniciais" => &mut ideb_early_raw,
            "ideb_anos_finais" => &mut ideb_late_raw,
            "renda_domiciliar_per_capita_brl" => &mut income_raw,
            "adh_gini" => &mut gini_raw,
            "saneamento_adequado_pct" => &mut sanitation_raw,
            "taxa_mortalidade_infantil" => &mut mortality_raw,
            _ => continue,
        };
        bucket
            .entry(state_id.clone())
            .or_default()
            .push((mun_id.clone(), mun_name.clone(), val_i128, *ref_yr));
    }

    let enrich_and_summarize = |metric_code: &str,
                              raw_map: RawStateBucketsI128|
     -> HashMap<String, StateMetricSummaryOut> {
        let mut out = HashMap::new();
        if !capiba_core::regional::classify_metric_scale_kind(metric_code).permits_arithmetic_mean()
        {
            return out;
        }
        let allow_simple_mean =
            capiba_core::regional::permits_simple_arithmetic_mean(metric_code);
        for (sid, vec) in raw_map {
            let yrs: Vec<i64> = vec.iter().filter_map(|(_, _, _, y)| *y).collect();
            let samples: Vec<(String, String, i128, Option<i128>)> = vec
                .into_iter()
                .map(|(mid, mname, v_x10k, _)| {
                    let pop = pop_by_mun.get(&mid).copied();
                    (mid, mname, v_x10k, pop)
                })
                .collect();
            let yr_slice = (!yrs.is_empty()).then_some(yrs.as_slice());
            let total_mun = totals_by_state.get(&sid).copied();
            if let Some(mut summary) = summarize_state_metric_i128(&samples, yr_slice, total_mun) {
                if !allow_simple_mean {
                    // Gini / IDHM are non-additive intensive indices: veto simple arithmetic mean
                    // while retaining population-weighted mean, median, extremes, and coverage.
                    summary.unweighted_mean = None;
                    summary.unweighted_mean_x10000 = None;
                }
                out.insert(sid, summary);
            }
        }
        out
    };

    ExtendedStateMetricSummaries {
        ideb_early: enrich_and_summarize("ideb_anos_iniciais", ideb_early_raw),
        ideb_late: enrich_and_summarize("ideb_anos_finais", ideb_late_raw),
        income: enrich_and_summarize("renda_domiciliar_per_capita_brl", income_raw),
        gini: enrich_and_summarize("adh_gini", gini_raw),
        sanitation: enrich_and_summarize("saneamento_adequado_pct", sanitation_raw),
        infant_mortality: enrich_and_summarize("taxa_mortalidade_infantil", mortality_raw),
    }
}

#[allow(clippy::type_complexity)]
pub(crate) fn build_all_state_metric_summaries_with_years_and_totals(
    rows: &[(String, String, String, String, i64, Option<i64>)],
    totals_by_state: &HashMap<String, i64>,
) -> (
    HashMap<String, StateMetricSummaryOut>,
    HashMap<String, StateMetricSummaryOut>,
    HashMap<String, StateMetricSummaryOut>,
) {
    let ext = build_extended_state_metric_summaries_with_totals(rows, totals_by_state);
    (ext.ideb_early, ext.ideb_late, ext.income)
}

/// Builds per-state (UF) summaries (`ideb_anos_iniciais`, `renda_domiciliar_per_capita_brl`).
#[allow(clippy::type_complexity, dead_code)]
pub(crate) fn build_state_metric_summaries_with_years(
    rows: &[(String, String, String, String, i64, Option<i64>)],
) -> (
    HashMap<String, StateMetricSummaryOut>,
    HashMap<String, StateMetricSummaryOut>,
) {
    let (early, _late, income) = build_all_state_metric_summaries_with_years(rows);
    (early, income)
}

pub(crate) fn parse_uf_from_meta(meta_raw: Option<&str>, fallback_id: Option<&str>) -> String {
    if let Some(raw) = meta_raw
        && let Ok(v) = serde_json::from_str::<Value>(raw)
        && let Some(uf) = v.get("uf").and_then(Value::as_str)
        && !uf.trim().is_empty()
    {
        return uf.trim().to_uppercase();
    }
    if let Some(fid) = fallback_id
        && let Some(rest) = fid.strip_prefix("br-")
    {
        let code = rest.split('-').next().unwrap_or(rest);
        if code.len() == 2 && code.chars().all(|c| c.is_ascii_alphabetic()) {
            return code.to_uppercase();
        }
    }
    String::from("BR")
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PeerGroupBenchmarkOut {
    pub tier: String,
    pub scope: String,
    pub peer_count: i64,
    pub ideb_early_median: Option<f64>,
    pub ideb_early_p25: Option<f64>,
    pub ideb_early_p75: Option<f64>,
    pub sanitation_median: Option<f64>,
    pub mortality_median: Option<f64>,
    pub income_median: Option<f64>,
    #[serde(default)]
    pub rcl_per_capita_tier: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MunicipalityComparisonItem {
    pub id: String,
    pub name: String,
    pub uf: String,
    pub ibge_code: Option<String>,
    pub civic_responsiveness_score: Option<f64>,
    pub civic_responsiveness_verdict: String,
    pub civic_responsiveness_verdict_label: String,
    pub signals_count: i64,
    pub official_outcome_index: OfficialOutcomeIndexOut,
    pub ideb_early_years: Option<f64>,
    pub ideb_late_years: Option<f64>,
    pub infant_mortality_rate: Option<f64>,
    pub adequate_sanitation_pct: Option<f64>,
    pub literacy_rate_pct: Option<f64>,
    pub household_per_capita_income_brl: Option<f64>,
    pub pib_per_capita_brl: Option<f64>,
    pub loa_authorized_brl: Option<f64>,
    pub loa_paid_brl: Option<f64>,
    pub pncp_contracts_count: i64,
    pub amendments_count: i64,
    pub qsa_alerts_count: i64,
    pub facilities_count: i64,
    pub ingested_sources: u32,
    pub measured_zero_sources: u32,
    pub inapplicable_sources: u32,
    pub entity_omissions_verified: u32,
    pub pending_connectors: u32,
    #[serde(default)]
    pub unavailable_sources: u32,
    #[serde(default)]
    pub data_status_label: String,
    #[serde(default)]
    pub source_statuses: std::collections::BTreeMap<String, String>,
    pub epistemic_blind_spot: Option<EpistemicBlindSpotOut>,
    #[serde(default)]
    pub population_total: Option<i64>,
    #[serde(default)]
    pub population_size_tier: Option<String>,
    #[serde(default)]
    pub loa_paid_per_capita_brl: Option<f64>,
    #[serde(default)]
    pub loa_paid_per_capita_cents: Option<i64>,
    #[serde(default)]
    pub rcl_per_capita_cents: Option<i64>,
    #[serde(default)]
    pub rcl_per_capita_tier: Option<String>,
    #[serde(default)]
    pub indicator_vintages: BTreeMap<String, i64>,
    #[serde(default)]
    pub peer_group: Option<PeerGroupBenchmarkOut>,
    #[serde(default)]
    pub comparability_warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateOverviewOut {
    pub state_id: String,
    pub uf: String,
    pub name: String,
    pub total_municipalities: i64,
    pub active_municipalities: i64,
    pub facilities_count: i64,
    pub avg_ideb_early_years: Option<f64>,
    #[serde(default)]
    pub avg_ideb_late_years: Option<f64>,
    pub avg_per_capita_income_brl: Option<f64>,
    #[serde(default)]
    pub ideb_early_years_summary: Option<StateMetricSummaryOut>,
    #[serde(default)]
    pub ideb_late_years_summary: Option<StateMetricSummaryOut>,
    #[serde(default)]
    pub per_capita_income_summary: Option<StateMetricSummaryOut>,
    #[serde(default)]
    pub gini_summary: Option<StateMetricSummaryOut>,
    #[serde(default)]
    pub sanitation_summary: Option<StateMetricSummaryOut>,
    #[serde(default)]
    pub infant_mortality_summary: Option<StateMetricSummaryOut>,
    pub ingested_sources: i64,
    pub entity_omissions_verified: i64,
    #[serde(default)]
    pub measured_zero_sources: i64,
    #[serde(default)]
    pub inapplicable_sources: i64,
    #[serde(default)]
    pub pending_connectors: i64,
    #[serde(default)]
    pub unavailable_sources: i64,
    #[serde(default)]
    pub data_status_label: String,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn assemble_municipality_comparison_item(
    id: String,
    name: String,
    uf: String,
    ibge_code: Option<String>,
    rep_metrics: ReputationMetricsOut,
    bundle: OfficialOutcomeBundle,
    pncp_contracts_count: i64,
    amendments_count: i64,
    qsa_alerts_count: i64,
    facilities_count: i64,
) -> MunicipalityComparisonItem {
    let data_status_label = state_data_status_label(
        i64::from(bundle.index.ingested_sources),
        i64::from(bundle.index.measured_zero_sources),
    );
    let ComparisonScaleControls {
        population_total,
        population_size_tier,
        loa_paid_per_capita_cents,
        loa_paid_per_capita_brl,
        rcl_per_capita_cents,
        rcl_per_capita_tier,
        indicator_vintages,
    } = build_comparison_scale_controls(&bundle.index, bundle.loa_paid_brl);
    let ind = &bundle.index.indicators;
    MunicipalityComparisonItem {
        id,
        name,
        uf,
        ibge_code,
        civic_responsiveness_score: rep_metrics.leontief_floor_pct,
        civic_responsiveness_verdict: rep_metrics.verdict,
        civic_responsiveness_verdict_label: rep_metrics.verdict_label,
        signals_count: rep_metrics.total_signals,
        ideb_early_years: ind.ideb_early_years,
        ideb_late_years: ind.ideb_late_years,
        infant_mortality_rate: ind.infant_mortality_rate,
        adequate_sanitation_pct: ind.adequate_sanitation_pct,
        literacy_rate_pct: ind.literacy_rate_pct,
        household_per_capita_income_brl: ind.household_per_capita_income_brl,
        pib_per_capita_brl: ind.pib_per_capita_brl,
        loa_authorized_brl: bundle.loa_authorized_brl,
        loa_paid_brl: bundle.loa_paid_brl,
        pncp_contracts_count,
        amendments_count,
        qsa_alerts_count,
        facilities_count,
        ingested_sources: bundle.index.ingested_sources,
        measured_zero_sources: bundle.index.measured_zero_sources,
        inapplicable_sources: bundle.index.inapplicable_sources,
        entity_omissions_verified: bundle.index.entity_omissions_verified,
        pending_connectors: bundle.index.pending_connectors,
        unavailable_sources: bundle.index.unavailable_sources,
        data_status_label,
        source_statuses: bundle.source_statuses,
        epistemic_blind_spot: bundle.index.epistemic_blind_spot.clone(),
        official_outcome_index: bundle.index,
        population_total,
        population_size_tier,
        loa_paid_per_capita_brl,
        loa_paid_per_capita_cents,
        rcl_per_capita_cents,
        rcl_per_capita_tier,
        indicator_vintages,
        peer_group: None,
        comparability_warnings: Vec::new(),
    }
}

fn median_and_quartiles_i128(vals_x10000: &[i128]) -> (Option<i128>, Option<i128>, Option<i128>) {
    if vals_x10000.is_empty() {
        return (None, None, None);
    }
    let mut clean: Vec<i128> = vals_x10000.to_vec();
    clean.sort_unstable();
    let n = clean.len();
    let median = if n % 2 == 1 {
        clean[n / 2]
    } else {
        round_div_i128(clean[n / 2 - 1] + clean[n / 2], 2)
    };
    let p25 = clean[((n * 25).div_ceil(100)).saturating_sub(1).min(n - 1)];
    let p75 = clean[((n * 75).div_ceil(100)).saturating_sub(1).min(n - 1)];
    (Some(median), Some(p25), Some(p75))
}

fn tier_ordinal(tier: &str) -> Option<u8> {
    match tier {
        "<20k" => Some(0),
        "20k-100k" => Some(1),
        "100k-500k" => Some(2),
        ">500k" => Some(3),
        _ => None,
    }
}

/// Computes IBGE population-size (and RCL per capita) peer-group benchmarks purely in `i128`
/// and attaches asymmetry/vintage warnings across compared municipalities (`EVO-C06`).
pub(crate) fn attach_peer_groups_and_warnings(
    items: &mut [MunicipalityComparisonItem],
    mun_metric_rows: &[(String, String, String, i64)],
) {
    #[derive(Default)]
    struct MunPeerSampleI128 {
        uf: String,
        pop: Option<i64>,
        rcl_cents: Option<i128>,
        ideb_early_x10k: Option<i128>,
        sanitation_x10k: Option<i128>,
        mortality_x10k: Option<i128>,
        income_x10k: Option<i128>,
    }

    let mut by_mun: HashMap<String, MunPeerSampleI128> = HashMap::new();
    for (mun_id, uf, key, val_x10000) in mun_metric_rows {
        let entry = by_mun.entry(mun_id.clone()).or_insert_with(|| MunPeerSampleI128 {
            uf: uf.clone(),
            ..MunPeerSampleI128::default()
        });
        if entry.uf == "BR" && uf != "BR" {
            entry.uf = uf.clone();
        }
        let val_i128 = i128::from(*val_x10000);
        match key.as_str() {
            "populacao_total" if *val_x10000 > 0 => {
                entry.pop = i64::try_from(round_div_i128(val_i128, 10_000)).ok();
            }
            "capag_rcl_brl" if *val_x10000 > 0 => {
                entry.rcl_cents = Some(round_div_i128(val_i128, 100));
            }
            "ideb_anos_iniciais" => entry.ideb_early_x10k = Some(val_i128),
            "saneamento_adequado_pct" => entry.sanitation_x10k = Some(val_i128),
            "taxa_mortalidade_infantil" => entry.mortality_x10k = Some(val_i128),
            "renda_domiciliar_per_capita_brl" => entry.income_x10k = Some(val_i128),
            _ => {}
        }
    }

    let mut by_uf_tier: HashMap<(String, &'static str), Vec<&MunPeerSampleI128>> = HashMap::new();
    let mut by_nat_tier: HashMap<&'static str, Vec<&MunPeerSampleI128>> = HashMap::new();
    let mut by_nat_bivariate: HashMap<(&'static str, &'static str), Vec<&MunPeerSampleI128>> =
        HashMap::new();
    for sample in by_mun.values() {
        if let Some(pop) = sample.pop.filter(|&p| p >= 100) {
            let tier = classify_population_size_tier(pop);
            by_uf_tier
                .entry((sample.uf.clone(), tier))
                .or_default()
                .push(sample);
            by_nat_tier.entry(tier).or_default().push(sample);
            if let Some(rcl_cents) = sample.rcl_cents
                && let Some(rcl_pc) = compute_rcl_per_capita_cents_i128(rcl_cents, pop)
            {
                let rcl_tier = classify_rcl_per_capita_tier(rcl_pc);
                by_nat_bivariate
                    .entry((tier, rcl_tier))
                    .or_default()
                    .push(sample);
            }
        }
    }

    for item in items.iter_mut() {
        let Some(ref tier_str) = item.population_size_tier else {
            continue;
        };
        let uf_key = (item.uf.clone(), tier_str.as_str());
        let (scope, peers_opt): (String, Option<&Vec<&MunPeerSampleI128>>) =
            if let Some(ref rcl_t) = item.rcl_per_capita_tier
                && let Some(biv_peers) = by_nat_bivariate.get(&(tier_str.as_str(), rcl_t.as_str()))
                && biv_peers.len() >= 3
            {
                (
                    format!("Brasil ({tier_str} · RCL {rcl_t})"),
                    Some(biv_peers),
                )
            } else if let Some(uf_peers) = by_uf_tier.get(&uf_key)
                && uf_peers.len() >= 3
            {
                (format!("UF {} ({})", item.uf, tier_str), Some(uf_peers))
            } else {
                (
                    format!("Brasil ({tier_str})"),
                    by_nat_tier.get(tier_str.as_str()),
                )
            };
        if let Some(peers) = peers_opt
            && !peers.is_empty()
        {
            let idebs: Vec<i128> = peers.iter().filter_map(|p| p.ideb_early_x10k).collect();
            let sans: Vec<i128> = peers.iter().filter_map(|p| p.sanitation_x10k).collect();
            let morts: Vec<i128> = peers.iter().filter_map(|p| p.mortality_x10k).collect();
            let incs: Vec<i128> = peers.iter().filter_map(|p| p.income_x10k).collect();
            let (ideb_med, ideb_p25, ideb_p75) = median_and_quartiles_i128(&idebs);
            let (san_med, _, _) = median_and_quartiles_i128(&sans);
            let (mort_med, _, _) = median_and_quartiles_i128(&morts);
            let (inc_med, _, _) = median_and_quartiles_i128(&incs);
            item.peer_group = Some(PeerGroupBenchmarkOut {
                tier: tier_str.clone(),
                scope,
                peer_count: peers.len() as i64,
                ideb_early_median: ideb_med.map(x10000_to_2dp_f64),
                ideb_early_p25: ideb_p25.map(x10000_to_2dp_f64),
                ideb_early_p75: ideb_p75.map(x10000_to_2dp_f64),
                sanitation_median: san_med.map(x10000_to_2dp_f64),
                mortality_median: mort_med.map(x10000_to_2dp_f64),
                income_median: inc_med.map(x10000_to_2dp_f64),
                rcl_per_capita_tier: item.rcl_per_capita_tier.clone(),
            });
        }
    }

    if items.len() < 2 {
        return;
    }

    let mut shared_warnings: Vec<String> = Vec::new();
    let tiered: Vec<(&str, u8)> = items
        .iter()
        .filter_map(|i| {
            i.population_size_tier
                .as_deref()
                .and_then(|t| tier_ordinal(t).map(|ord| (t, ord)))
        })
        .collect();
    if let (Some((min_t, min_ord)), Some((max_t, max_ord))) = (
        tiered.iter().min_by_key(|t| t.1),
        tiered.iter().max_by_key(|t| t.1),
    ) && max_ord.saturating_sub(*min_ord) >= 2
    {
        shared_warnings.push(format!(
            "Assimetria severa de porte populacional ({min_t} vs {max_t}, >= 2 faixas IBGE): comparar preferencialmente com as medianas do grupo de pares."
        ));
    }

    let mut vintage_keys: BTreeMap<&str, BTreeMap<i64, Vec<&str>>> = BTreeMap::new();
    for item in items.iter() {
        for (k, yr) in &item.indicator_vintages {
            vintage_keys
                .entry(k.as_str())
                .or_default()
                .entry(*yr)
                .or_default()
                .push(item.name.as_str());
        }
    }
    let mut mismatched_vintages = Vec::new();
    for (k, yr_map) in vintage_keys {
        if yr_map.len() > 1
            && let (Some((min_y, _)), Some((max_y, _))) =
                (yr_map.iter().next(), yr_map.iter().next_back())
        {
            mismatched_vintages.push(format!("{k} ({min_y} vs {max_y})"));
        }
    }
    if !mismatched_vintages.is_empty() {
        shared_warnings.push(format!(
            "Defasagem de ano-base entre municípios comparados em: {}.",
            mismatched_vintages.join(", ")
        ));
    }

    if !shared_warnings.is_empty() {
        for item in items.iter_mut() {
            item.comparability_warnings = shared_warnings.clone();
        }
    }
}

/// Compares 1..N municipalities side-by-side with both transparent indices, official indicators,
/// LOA execution, PNCP contracts, amendments, QSA alerts, facilities, and provenance.
#[cfg(feature = "sqlite")]
pub fn compare_municipalities(
    conn: &Connection,
    territory_ids: &[String],
) -> StoreResult<Vec<MunicipalityComparisonItem>> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut unique_ids: Vec<String> = Vec::new();
    for raw in territory_ids {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && seen.insert(String::from(trimmed)) {
            unique_ids.push(String::from(trimmed));
        }
    }
    if unique_ids.is_empty() {
        return Ok(Vec::new());
    }

    let now_str = utc_now_iso();
    let mut out = Vec::with_capacity(unique_ids.len());

    struct MunicipalityRow {
        id: String,
        parent_id: Option<String>,
        name: String,
        ibge_code: Option<String>,
        meta_raw: Option<String>,
    }

    for tid in unique_ids {
        let row: Option<MunicipalityRow> = conn
            .query_row(
                "SELECT id, parent_id, name, ibge_code, metadata_json
                 FROM territories
                 WHERE id = ?1",
                [&tid],
                |r| {
                    Ok(MunicipalityRow {
                        id: r.get(0)?,
                        parent_id: r.get(1)?,
                        name: r.get(2)?,
                        ibge_code: r.get(3)?,
                        meta_raw: r.get(4)?,
                    })
                },
            )
            .optional()?;
        let Some(MunicipalityRow {
            id,
            parent_id,
            name,
            ibge_code,
            meta_raw,
        }) = row
        else {
            return Err(StoreError::NotFound(format!(
                "Município inexistente: {tid}"
            )));
        };

        let mut uf = parse_uf_from_meta(meta_raw.as_deref(), parent_id.as_deref());
        if uf == "BR"
            && let Some(ref pid) = parent_id
        {
            let pmeta: Option<String> = conn
                .query_row(
                    "SELECT metadata_json FROM territories WHERE id = ?1",
                    [pid],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();
            uf = parse_uf_from_meta(pmeta.as_deref(), Some(pid.as_str()));
        }

        let sids = signal_ids_for_entity(conn, "territory", &id)?;
        let rep_metrics: ReputationMetricsOut =
            compute_metrics_for_signals(conn, &sids, &now_str, DEFAULT_MIN_QUORUM, true, None)?
                .into();

        let bundle = compute_official_outcome_bundle(conn, &id)?;
        let active_fac_filter = crate::official_index::sqlite_active_facilities_filter(conn, None)?;
        let counts_sql = format!(
            "WITH RECURSIVE territory_subtree(id, depth) AS (
                SELECT id, 0 FROM territories WHERE id = ?1
                UNION ALL
                SELECT t.id, s.depth + 1 FROM territories t JOIN territory_subtree s ON t.parent_id = s.id WHERE s.depth < 16
             )
             SELECT
                (SELECT COUNT(*) FROM public_contracts WHERE territory_id IN (SELECT id FROM territory_subtree)),
                (SELECT COUNT(*) FROM parliamentary_amendments WHERE territory_id IN (SELECT id FROM territory_subtree)),
                (SELECT COUNT(*) FROM public_facilities WHERE territory_id IN (SELECT id FROM territory_subtree) AND {active_fac_filter})"
        );
        let (pncp_contracts_count, amendments_count, facilities_count): (i64, i64, i64) =
            conn.query_row(&counts_sql, [&id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;

        let qsa_alerts_count = evaluate_qsa_risk_alerts(conn, Some(&id))?.len() as i64;

        out.push(assemble_municipality_comparison_item(
            id,
            name,
            uf,
            ibge_code,
            rep_metrics,
            bundle,
            pncp_contracts_count,
            amendments_count,
            qsa_alerts_count,
            facilities_count,
        ));
    }

    let mut peer_stmt = conn.prepare(
        "SELECT m.id, COALESCE(m.parent_id, ''), ranked.metric_key, ranked.metric_value_x10000
         FROM (
             SELECT territory_id, metric_key, metric_value_x10000,
                    ROW_NUMBER() OVER (
                        PARTITION BY territory_id, metric_key
                        ORDER BY reference_year DESC, updated_at DESC, id DESC
                    ) AS rn
             FROM territory_indicators
             WHERE metric_key IN (
                 'populacao_total', 'capag_rcl_brl', 'ideb_anos_iniciais', 'saneamento_adequado_pct',
                 'taxa_mortalidade_infantil', 'renda_domiciliar_per_capita_brl'
             )
         ) ranked
         JOIN territories m ON m.id = ranked.territory_id AND m.level = 'municipality'
         WHERE ranked.rn = 1",
    )?;
    let peer_rows: Vec<(String, String, String, i64)> = peer_stmt
        .query_map([], |r| {
            let pid: String = r.get(1)?;
            let uf = parse_uf_from_meta(None, (!pid.is_empty()).then_some(pid.as_str()));
            Ok((r.get(0)?, uf, r.get(2)?, r.get(3)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    attach_peer_groups_and_warnings(&mut out, &peer_rows);

    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DidStratumKey {
    pub population_size_tier: String,
    pub rcl_per_capita_tier: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DidObservationInput {
    pub territory_id: String,
    pub uf: String,
    pub population_total: i64,
    pub rcl_cents: i128,
    pub is_treated: bool,
    pub pre_value_x10000: i128,
    pub post_value_x10000: i128,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DidLevelEstimateOut {
    pub level: u8,
    pub scope_label: String,
    pub control_count: usize,
    pub control_mean_delta_x10000: Option<i64>,
    pub att_x10000: Option<i64>,
    pub att_ppm: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standard_error_x10000: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standard_error_ppm: Option<i64>,
    pub identified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DidThreeLevelResult {
    pub territory_id: String,
    pub metric_key: String,
    #[serde(default)]
    pub scale_kind: String,
    #[serde(default)]
    pub vintages_aligned: bool,
    pub stratum: DidStratumKey,
    pub treated_delta_x10000: i64,
    pub level_1_state: DidLevelEstimateOut,
    pub level_2_macroregion: DidLevelEstimateOut,
    pub level_3_national: DidLevelEstimateOut,
    pub selected_level: Option<u8>,
    pub selected_att_x10000: Option<i64>,
    pub selected_att_ppm: Option<i64>,
}

fn summarize_did_level(
    level: u8,
    scope_label: String,
    treated_pre_x10k: i128,
    treated_delta_x10k: i128,
    controls: &[&DidObservationInput],
) -> DidLevelEstimateOut {
    if controls.is_empty() {
        return DidLevelEstimateOut {
            level,
            scope_label,
            control_count: 0,
            control_mean_delta_x10000: None,
            att_x10000: None,
            att_ppm: None,
            standard_error_x10000: None,
            standard_error_ppm: None,
            identified: false,
        };
    }
    let ctrl_deltas: Vec<i128> = controls
        .iter()
        .map(|c| c.post_value_x10000.saturating_sub(c.pre_value_x10000))
        .collect();
    let n = i128::try_from(controls.len()).unwrap_or(1).max(1);
    let delta_sum: i128 = ctrl_deltas.iter().copied().sum();
    let ctrl_mean = round_div_i128(delta_sum, n);
    let att_x10k = treated_delta_x10k.saturating_sub(ctrl_mean);
    let att_ppm = if treated_pre_x10k != 0 {
        i64::try_from(round_div_i128(
            att_x10k.saturating_mul(COMPARISON_SCALE_PPM),
            treated_pre_x10k.abs(),
        ))
        .ok()
    } else {
        i64::try_from(att_x10k.saturating_mul(100)).ok()
    };
    let standard_error_x10000 =
        capiba_core::regional::compute_did_att_and_se_i128(treated_delta_x10k, &ctrl_deltas)
            .and_then(|(_, se)| se);
    let standard_error_ppm = standard_error_x10000.and_then(|se| {
        let se_i128 = i128::from(se);
        if treated_pre_x10k != 0 {
            i64::try_from(round_div_i128(
                se_i128.saturating_mul(COMPARISON_SCALE_PPM),
                treated_pre_x10k.abs(),
            ))
            .ok()
        } else {
            i64::try_from(se_i128.saturating_mul(100)).ok()
        }
    });
    DidLevelEstimateOut {
        level,
        scope_label,
        control_count: controls.len(),
        control_mean_delta_x10000: i64::try_from(ctrl_mean).ok(),
        att_x10000: i64::try_from(att_x10k).ok(),
        att_ppm,
        standard_error_x10000,
        standard_error_ppm,
        identified: !controls.is_empty(),
    }
}

/// Pure zero-float `i128` 3-level Difference-in-Differences estimator stratified strictly by
/// `(population_size_tier, rcl_per_capita_tier)`:
/// - Level 1: untreated peers in the same UF (`state`) & stratum
/// - Level 2: untreated peers in the same IBGE macroregion & stratum
/// - Level 3: untreated peers nationwide (`Brasil`) & stratum
pub fn compute_did_3_level_stratified_i128(
    treated_territory_id: &str,
    metric_key: &str,
    observations: &[DidObservationInput],
) -> StoreResult<DidThreeLevelResult> {
    let scale = capiba_core::regional::validate_did_metric_scale(metric_key)
        .map_err(|msg| StoreError::BadRequest(format!("{msg}: '{metric_key}'")))?;
    let treated = observations
        .iter()
        .find(|o| o.territory_id == treated_territory_id)
        .ok_or_else(|| {
            StoreError::NotFound(format!(
                "Observação DiD ausente para o município tratado '{treated_territory_id}'."
            ))
        })?;
    let treated_rcl_pc =
        compute_rcl_per_capita_cents_i128(treated.rcl_cents, treated.population_total).ok_or_else(
            || {
                StoreError::BadRequest(format!(
                    "População ou RCL ausente/inválida para estratificação DiD em '{treated_territory_id}'."
                ))
            },
        )?;
    let pop_tier = classify_population_size_tier(treated.population_total);
    let rcl_tier = classify_rcl_per_capita_tier(treated_rcl_pc);
    let treated_macro = uf_id_to_macroregion_id(&treated.uf.to_ascii_lowercase());
    let treated_delta_i128 = treated
        .post_value_x10000
        .saturating_sub(treated.pre_value_x10000);

    let same_stratum_controls: Vec<&DidObservationInput> = observations
        .iter()
        .filter(|o| {
            !o.is_treated
                && o.territory_id != treated.territory_id
                && o.population_total > 0
                && classify_population_size_tier(o.population_total) == pop_tier
                && compute_rcl_per_capita_cents_i128(o.rcl_cents, o.population_total)
                    .is_some_and(|pc| classify_rcl_per_capita_tier(pc) == rcl_tier)
        })
        .collect();

    let l1_controls: Vec<&DidObservationInput> = same_stratum_controls
        .iter()
        .copied()
        .filter(|o| o.uf.eq_ignore_ascii_case(&treated.uf))
        .collect();
    let l2_controls: Vec<&DidObservationInput> = same_stratum_controls
        .iter()
        .copied()
        .filter(|o| {
            treated_macro.is_some()
                && uf_id_to_macroregion_id(&o.uf.to_ascii_lowercase()) == treated_macro
        })
        .collect();

    let level_1_state = summarize_did_level(
        1,
        format!("UF {} ({pop_tier} · RCL {rcl_tier})", treated.uf.to_uppercase()),
        treated.pre_value_x10000,
        treated_delta_i128,
        &l1_controls,
    );
    let level_2_macroregion = summarize_did_level(
        2,
        format!(
            "Macrorregião {} ({pop_tier} · RCL {rcl_tier})",
            treated_macro.unwrap_or("N/D")
        ),
        treated.pre_value_x10000,
        treated_delta_i128,
        &l2_controls,
    );
    let level_3_national = summarize_did_level(
        3,
        format!("Brasil ({pop_tier} · RCL {rcl_tier})"),
        treated.pre_value_x10000,
        treated_delta_i128,
        &same_stratum_controls,
    );

    let chosen = [&level_1_state, &level_2_macroregion, &level_3_national]
        .into_iter()
        .find(|lvl| lvl.control_count >= 3)
        .or_else(|| {
            [&level_1_state, &level_2_macroregion, &level_3_national]
                .into_iter()
                .find(|lvl| lvl.identified)
        });

    Ok(DidThreeLevelResult {
        territory_id: String::from(treated_territory_id),
        metric_key: String::from(metric_key),
        scale_kind: format!("{scale:?}"),
        vintages_aligned: true,
        stratum: DidStratumKey {
            population_size_tier: String::from(pop_tier),
            rcl_per_capita_tier: String::from(rcl_tier),
        },
        treated_delta_x10000: i64::try_from(treated_delta_i128).unwrap_or(0),
        selected_level: chosen.map(|l| l.level),
        selected_att_x10000: chosen.and_then(|l| l.att_x10000),
        selected_att_ppm: chosen.and_then(|l| l.att_ppm),
        level_1_state,
        level_2_macroregion,
        level_3_national,
    })
}

/// Evaluates 3-level DiD stratified by `(population_size_tier, rcl_per_capita_tier)` directly
/// from SQLite `territory_indicators` for `metric_key` strictly matching `pre_year` and `post_year`.
#[cfg(feature = "sqlite")]
pub fn evaluate_did_3_level_for_municipality(
    conn: &Connection,
    territory_id: &str,
    metric_key: &str,
    pre_year: i64,
    post_year: i64,
    treated_territory_ids: &[String],
) -> StoreResult<DidThreeLevelResult> {
    let _ = capiba_core::regional::validate_did_metric_scale(metric_key)
        .map_err(|msg| StoreError::BadRequest(format!("{msg}: '{metric_key}'")))?;
    let codd_filter = if crate::territory_repo::sqlite_territory_indicators_has_codd_tag(conn) {
        " AND COALESCE(ti.codd_tag, 0) = 0"
    } else {
        ""
    };
    let sql = format!(
        "SELECT m.id, COALESCE(m.metadata_json, ''), COALESCE(m.parent_id, ''),
                ti.metric_key, ti.reference_year, ti.metric_value_x10000
         FROM territories m
         JOIN territory_indicators ti ON ti.territory_id = m.id
         WHERE m.level = 'municipality'
           AND (
               ti.metric_key IN ('populacao_total', 'capag_rcl_brl')
               OR (ti.metric_key = ?1 AND ti.reference_year IN (?2, ?3))
           )
           AND ti.reference_year <= ?3{codd_filter}
         ORDER BY m.id ASC, ti.metric_key ASC, ti.reference_year DESC, ti.updated_at DESC, ti.id DESC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let raw_rows: Vec<(String, String, String, String, i64, i64)> = stmt
        .query_map(rusqlite::params![metric_key, pre_year, post_year], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let observations = assemble_did_observations_from_rows(
        territory_id,
        metric_key,
        pre_year,
        post_year,
        treated_territory_ids,
        &raw_rows,
    );
    compute_did_3_level_stratified_i128(territory_id, metric_key, &observations)
}

#[derive(Default)]
struct RawMunDidAcc {
    uf: String,
    pop: Option<i64>,
    rcl_cents: Option<i128>,
    pre_val: Option<i128>,
    post_val: Option<i128>,
}

pub(crate) fn assemble_did_observations_from_rows(
    treated_territory_id: &str,
    metric_key: &str,
    pre_year: i64,
    post_year: i64,
    treated_territory_ids: &[String],
    raw_rows: &[(String, String, String, String, i64, i64)],
) -> Vec<DidObservationInput> {
    let mut treated_set: HashSet<&str> = treated_territory_ids.iter().map(String::as_str).collect();
    treated_set.insert(treated_territory_id);
    let mut map: BTreeMap<String, RawMunDidAcc> = BTreeMap::new();

    for (mun_id, meta, parent_id, key, ref_year, val_x10k) in raw_rows {
        let acc = map.entry(mun_id.clone()).or_insert_with(|| RawMunDidAcc {
            uf: parse_uf_from_meta(Some(meta.as_str()), (!parent_id.is_empty()).then_some(parent_id.as_str())),
            ..RawMunDidAcc::default()
        });
        let val_i128 = i128::from(*val_x10k);
        if key == "populacao_total" && acc.pop.is_none() && val_i128 > 0 {
            acc.pop = i64::try_from(round_div_i128(val_i128, 10_000)).ok();
        } else if key == "capag_rcl_brl" && acc.rcl_cents.is_none() && val_i128 > 0 {
            acc.rcl_cents = Some(round_div_i128(val_i128, 100));
        } else if key == metric_key {
            // Strict vintage alignment: only exact `pre_year` and `post_year` safras enter DiD.
            if *ref_year == pre_year && acc.pre_val.is_none() {
                acc.pre_val = Some(val_i128);
            } else if *ref_year == post_year && acc.post_val.is_none() {
                acc.post_val = Some(val_i128);
            }
        }
    }

    let mut out = Vec::new();
    for (tid, acc) in map {
        if let (Some(pop), Some(rcl_cents), Some(pre_val), Some(post_val)) =
            (acc.pop, acc.rcl_cents, acc.pre_val, acc.post_val)
        {
            out.push(DidObservationInput {
                is_treated: treated_set.contains(tid.as_str()),
                territory_id: tid,
                uf: acc.uf,
                population_total: pop,
                rcl_cents,
                pre_value_x10000: pre_val,
                post_value_x10000: post_val,
            });
        }
    }
    out
}

/// Fast aggregated overview (GROUP BY) of the 27 Brazilian states (UFs) for the interactive map.
#[cfg(feature = "sqlite")]
pub fn get_states_overview(conn: &Connection) -> StoreResult<Vec<StateOverviewOut>> {
    // 1. States + total and active municipality counts
    let mut state_stmt = conn.prepare(
        "SELECT s.id, s.name, s.metadata_json,
                COUNT(m.id) AS total_mun,
                COALESCE(SUM(CASE
                    WHEN m.id IS NOT NULL
                     AND EXISTS (SELECT 1 FROM authority_territories at WHERE at.territory_id = m.id)
                    THEN 1 ELSE 0
                END), 0) AS active_mun
         FROM territories s
         LEFT JOIN territories m ON m.parent_id = s.id AND m.level = 'municipality'
         WHERE s.level = 'state'
         GROUP BY s.id, s.name, s.metadata_json
         ORDER BY s.name ASC",
    )?;

    struct StateBaseRow {
        id: String,
        name: String,
        meta_raw: Option<String>,
        total_mun: i64,
        active_mun: i64,
    }
    let states: Vec<StateBaseRow> = state_stmt
        .query_map([], |r| {
            Ok(StateBaseRow {
                id: r.get(0)?,
                name: r.get(1)?,
                meta_raw: r.get(2)?,
                total_mun: r.get(3)?,
                active_mun: r.get(4)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    if states.is_empty() {
        return Ok(Vec::new());
    }

    // 2. In-memory lookup maps to climb subregions/neighborhoods -> municipality -> state (UF)
    let mut mun_to_state: HashMap<String, String> = HashMap::new();
    {
        let mut s = conn.prepare(
            "SELECT id, parent_id FROM territories WHERE level = 'municipality' AND parent_id IS NOT NULL",
        )?;
        for row in s
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .flatten()
        {
            mun_to_state.insert(row.0, row.1);
        }
    }

    let mut sub_to_mun: HashMap<String, String> = HashMap::new();
    {
        let mut s = conn.prepare(
            "SELECT id, parent_id FROM territories WHERE level = 'rpa_or_district' AND parent_id IS NOT NULL",
        )?;
        for row in s
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .flatten()
        {
            sub_to_mun.insert(row.0, row.1);
        }
    }

    // 3. Public facilities aggregated per state (covering municipal and submunicipal links; filters active INEP schools)
    let mut fac_by_state: HashMap<String, i64> = HashMap::new();
    {
        let active_fac_f =
            crate::official_index::sqlite_active_facilities_filter(conn, Some("f"))?;
        let fac_sql = format!(
            "SELECT t.id, t.level, t.parent_id, COUNT(*)
             FROM public_facilities f
             JOIN territories t ON t.id = f.territory_id
             WHERE {active_fac_f}
             GROUP BY t.id, t.level, t.parent_id"
        );
        let mut s = conn.prepare(&fac_sql)?;
        for row in s
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            })?
            .flatten()
        {
            let state_id = match row.1.as_str() {
                "state" => Some(row.0),
                "municipality" => mun_to_state.get(&row.0).cloned(),
                "rpa_or_district" => row
                    .2
                    .as_deref()
                    .and_then(|pid| mun_to_state.get(pid).cloned()),
                _ => row.2.as_deref().and_then(|pid| {
                    let mun = sub_to_mun.get(pid).map(String::as_str).unwrap_or(pid);
                    mun_to_state.get(mun).cloned()
                }),
            };
            if let Some(sid) = state_id {
                *fac_by_state.entry(sid).or_insert(0) += row.3;
            }
        }
    }

    // 4. Means, medians, min..max extremes, vintages, and population-weighted mean per state (`DEC-015`, `Cap. 39`)
    let codd_filter = if crate::territory_repo::sqlite_territory_indicators_has_codd_tag(conn) {
        " AND COALESCE(codd_tag, 0) = 0"
    } else {
        ""
    };
    let indicator_rows: Vec<(String, String, String, String, i64, Option<i64>)> = {
        let sql = format!(
            "SELECT m.parent_id, m.id, m.name, ranked.metric_key, ranked.metric_value_x10000, ranked.reference_year
             FROM (
                 SELECT territory_id, metric_key, metric_value_x10000, reference_year,
                        ROW_NUMBER() OVER (
                            PARTITION BY territory_id, metric_key
                            ORDER BY reference_year DESC, updated_at DESC, id DESC
                        ) AS rn
                 FROM territory_indicators
                 WHERE metric_key IN (
                     'ideb_anos_iniciais', 'ideb_anos_finais', 'renda_domiciliar_per_capita_brl',
                     'populacao_total', 'adh_gini', 'saneamento_adequado_pct', 'taxa_mortalidade_infantil'
                 ){codd_filter}
             ) ranked
             JOIN territories m ON m.id = ranked.territory_id AND m.level = 'municipality'
             WHERE ranked.rn = 1 AND m.parent_id IS NOT NULL"
        );
        let mut s = conn.prepare(&sql)?;
        let rows: Vec<_> = s
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };
    let totals_by_state: HashMap<String, i64> = states
        .iter()
        .map(|st| (st.id.clone(), st.total_mun))
        .collect();
    let ext_summaries =
        build_extended_state_metric_summaries_with_totals(&indicator_rows, &totals_by_state);

    // 5. Official provenance aggregated per state (state + its municipalities) without confusing pending with 0 (`DEC-031`)
    let mut ingested_by_state: HashMap<String, i64> = HashMap::new();
    let mut zero_by_state: HashMap<String, i64> = HashMap::new();
    let mut inapp_by_state: HashMap<String, i64> = HashMap::new();
    let mut omissions_by_state: HashMap<String, i64> = HashMap::new();
    let mut pending_by_state: HashMap<String, i64> = HashMap::new();
    let mut unavail_by_state: HashMap<String, i64> = HashMap::new();
    {
        let mut s = conn.prepare(
            "SELECT t.id, t.level, t.parent_id, p.status, COUNT(*)
             FROM territory_data_provenance p
             JOIN territories t ON t.id = p.territory_id
             GROUP BY t.id, t.level, t.parent_id, p.status",
        )?;
        for row in s
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            })?
            .flatten()
        {
            let state_id = match row.1.as_str() {
                "state" => Some(row.0),
                "municipality" => row.2.or_else(|| mun_to_state.get(&row.0).cloned()),
                _ => None,
            };
            if let Some(sid) = state_id {
                match row.3.as_str() {
                    "ingested" => *ingested_by_state.entry(sid).or_insert(0) += row.4,
                    "measured_zero" => *zero_by_state.entry(sid).or_insert(0) += row.4,
                    "inapplicable" => *inapp_by_state.entry(sid).or_insert(0) += row.4,
                    "entity_omission_verified" => {
                        *omissions_by_state.entry(sid).or_insert(0) += row.4;
                    }
                    "connector_pending" => *pending_by_state.entry(sid).or_insert(0) += row.4,
                    "source_unavailable" => *unavail_by_state.entry(sid).or_insert(0) += row.4,
                    _ => {}
                }
            }
        }
    }

    let mut out = Vec::with_capacity(states.len());
    for st in states {
        let uf = parse_uf_from_meta(st.meta_raw.as_deref(), Some(&st.id));
        let facilities_count = fac_by_state.get(&st.id).copied().unwrap_or(0);
        let ideb_early_years_summary = ext_summaries.ideb_early.get(&st.id).cloned();
        let ideb_late_years_summary = ext_summaries.ideb_late.get(&st.id).cloned();
        let per_capita_income_summary = ext_summaries.income.get(&st.id).cloned();
        let gini_summary = ext_summaries.gini.get(&st.id).cloned();
        let sanitation_summary = ext_summaries.sanitation.get(&st.id).cloned();
        let infant_mortality_summary = ext_summaries.infant_mortality.get(&st.id).cloned();
        let avg_ideb_early_years = ideb_early_years_summary
            .as_ref()
            .and_then(|s| s.unweighted_mean);
        let avg_ideb_late_years = ideb_late_years_summary
            .as_ref()
            .and_then(|s| s.unweighted_mean);
        let avg_per_capita_income_brl = per_capita_income_summary
            .as_ref()
            .and_then(|s| s.unweighted_mean);
        let ingested_sources = ingested_by_state.get(&st.id).copied().unwrap_or(0);
        let measured_zero_sources = zero_by_state.get(&st.id).copied().unwrap_or(0);
        let inapplicable_sources = inapp_by_state.get(&st.id).copied().unwrap_or(0);
        let entity_omissions_verified = omissions_by_state.get(&st.id).copied().unwrap_or(0);
        let pending_connectors = pending_by_state.get(&st.id).copied().unwrap_or(0);
        let unavailable_sources = unavail_by_state.get(&st.id).copied().unwrap_or(0);
        let data_status_label =
            state_data_status_label(ingested_sources, measured_zero_sources);

        out.push(StateOverviewOut {
            state_id: st.id,
            uf,
            name: st.name,
            total_municipalities: st.total_mun,
            active_municipalities: st.active_mun,
            facilities_count,
            avg_ideb_early_years,
            avg_ideb_late_years,
            avg_per_capita_income_brl,
            ideb_early_years_summary,
            ideb_late_years_summary,
            per_capita_income_summary,
            gini_summary,
            sanitation_summary,
            infant_mortality_summary,
            ingested_sources,
            entity_omissions_verified,
            measured_zero_sources,
            inapplicable_sources,
            pending_connectors,
            unavailable_sources,
            data_status_label,
        });
    }

    Ok(out)
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;

    #[test]
    fn state_summary_and_scale_controls_expose_population_tiers_and_vintages() {
        assert_eq!(classify_population_size_tier(15_000), "<20k");
        assert_eq!(classify_population_size_tier(50_000), "20k-100k");
        assert_eq!(classify_population_size_tier(250_000), "100k-500k");
        assert_eq!(classify_population_size_tier(1_600_000), ">500k");

        let rows = vec![
            (
                String::from("br-pe"),
                String::from("m1"),
                String::from("Mun A"),
                String::from("ideb_anos_iniciais"),
                52_000,
                Some(2023),
            ),
            (
                String::from("br-pe"),
                String::from("m2"),
                String::from("Mun B"),
                String::from("ideb_anos_iniciais"),
                60_000,
                Some(2021),
            ),
            (
                String::from("br-pe"),
                String::from("m1"),
                String::from("Mun A"),
                String::from("ideb_anos_finais"),
                49_000,
                Some(2023),
            ),
        ];
        let (ideb, ideb_finais, _) = build_all_state_metric_summaries_with_years(&rows);
        assert_eq!(ideb_finais.get("br-pe").and_then(|s| s.unweighted_mean), Some(4.9));
        let pe = ideb.get("br-pe").expect("pe summary");
        assert_eq!(pe.min_reference_year, Some(2021));
        assert_eq!(pe.max_reference_year, Some(2023));
        assert!(pe.mixed_vintages);

        // Hajek with extreme heterogeneity (e.g. metropolis x small municipality) exposes DEFF_Kish > 1 and n_eff << n (`DEC-079`)
        let skewed = vec![
            (String::from("m1"), String::from("Metrópole"), 60.0, Some(10_000_000.0)),
            (String::from("m2"), String::from("Pequeno A"), 40.0, Some(1_000.0)),
            (String::from("m3"), String::from("Pequeno B"), 42.0, Some(1_000.0)),
            (String::from("m4"), String::from("Pequeno C"), 44.0, Some(1_000.0)),
        ];
        let summary = summarize_state_metric_with_years(&skewed, None).expect("skewed summary");
        assert_eq!(summary.population_weighted_n, 4);
        assert!(summary.kish_deff_ppm.is_some_and(|d| d > 3_000_000));
        assert_eq!(summary.kish_effective_n, Some(1));
        assert_eq!(summary.p05, None);
        assert_eq!(summary.p95, None);

        // P05/P95 remain suppressed for n < 20 (e.g. RR=15, AP=16) and exposed for n >= 20 (`CAP-46-1`)
        let small_uf: Vec<(String, String, f64, Option<f64>)> = (1..=19)
            .map(|i| (format!("m{i}"), format!("Mun {i}"), i as f64, Some(10_000.0)))
            .collect();
        let small_summary =
            summarize_state_metric_with_years(&small_uf, None).expect("small uf summary");
        assert_eq!(small_summary.measured_municipalities, 19);
        assert_eq!(small_summary.p05, None);
        assert_eq!(small_summary.p95, None);

        let full_uf: Vec<(String, String, f64, Option<f64>)> = (1..=100)
            .map(|i| (format!("m{i}"), format!("Mun {i}"), i as f64, Some(10_000.0)))
            .collect();
        let full_summary =
            summarize_state_metric_with_years(&full_uf, None).expect("full uf summary");
        assert_eq!(full_summary.measured_municipalities, 100);
        assert_eq!(full_summary.p05, Some(5.0));
        assert_eq!(full_summary.p95, Some(95.0));
        assert!(full_summary.min.unwrap() <= full_summary.p05.unwrap());
        assert!(full_summary.p05.unwrap() <= full_summary.median.unwrap());
        assert!(full_summary.median.unwrap() <= full_summary.p95.unwrap());
        assert!(full_summary.p95.unwrap() <= full_summary.max.unwrap());

        // DEC-138: Manski MNAR tail saturation with exact `measured * 20 <= total * 19`
        let sat_95 = summarize_state_metric_with_years_and_total(&full_uf[..95], None, Some(100))
            .expect("95/100 summary");
        assert_eq!(sat_95.total_municipalities, Some(100));
        assert_eq!(sat_95.coverage_ppm, Some(950_000));
        assert!(sat_95.tail_p05_p95_mnar_saturated);

        let ok_96 = summarize_state_metric_with_years_and_total(&full_uf[..96], None, Some(100))
            .expect("96/100 summary");
        assert_eq!(ok_96.total_municipalities, Some(100));
        assert_eq!(ok_96.coverage_ppm, Some(960_000));
        assert!(!ok_96.tail_p05_p95_mnar_saturated);
    }

    #[test]
    fn did_3_level_stratified_by_population_and_rcl_runs_zero_float_i128() {
        assert_eq!(classify_rcl_per_capita_tier(250_000), "<3.5k");
        assert_eq!(classify_rcl_per_capita_tier(450_000), "3.5k-6k");
        assert_eq!(classify_rcl_per_capita_tier(750_000), "6k-10k");
        assert_eq!(classify_rcl_per_capita_tier(1_250_000), ">10k");

        // Treated municipality in PE: 50k pop (tier "20k-100k"), R$4000/hab RCL (tier "3.5k-6k")
        // IDEB pre=4.0 (40_000), post=5.2 (52_000) -> treated delta = +12_000
        let obs = vec![
            DidObservationInput {
                territory_id: String::from("m-treated"),
                uf: String::from("PE"),
                population_total: 50_000,
                rcl_cents: 50_000 * 400_000, // R$4000/hab
                is_treated: true,
                pre_value_x10000: 40_000,
                post_value_x10000: 52_000,
            },
            // Same stratum control in PE (L1 + L2 + L3): delta = +4_000
            DidObservationInput {
                territory_id: String::from("m-pe-ctrl"),
                uf: String::from("PE"),
                population_total: 45_000,
                rcl_cents: 45_000 * 420_000,
                is_treated: false,
                pre_value_x10000: 41_000,
                post_value_x10000: 45_000,
            },
            // Same stratum control in BA (Nordeste macroregion L2 + L3): delta = +6_000
            DidObservationInput {
                territory_id: String::from("m-ba-ctrl"),
                uf: String::from("BA"),
                population_total: 60_000,
                rcl_cents: 60_000 * 380_000,
                is_treated: false,
                pre_value_x10000: 40_000,
                post_value_x10000: 46_000,
            },
            // Same stratum control in PR (Nacional L3 only): delta = +2_000
            DidObservationInput {
                territory_id: String::from("m-pr-ctrl"),
                uf: String::from("PR"),
                population_total: 55_000,
                rcl_cents: 55_000 * 500_000,
                is_treated: false,
                pre_value_x10000: 42_000,
                post_value_x10000: 44_000,
            },
            // Different RCL stratum in PE (>10k): must be EXCLUDED from all 3 levels!
            DidObservationInput {
                territory_id: String::from("m-pe-rich-excluded"),
                uf: String::from("PE"),
                population_total: 50_000,
                rcl_cents: 50_000 * 1_500_000,
                is_treated: false,
                pre_value_x10000: 40_000,
                post_value_x10000: 90_000,
            },
        ];

        let res = compute_did_3_level_stratified_i128("m-treated", "ideb_anos_iniciais", &obs)
            .expect("did");
        assert_eq!(res.stratum.population_size_tier, "20k-100k");
        assert_eq!(res.stratum.rcl_per_capita_tier, "3.5k-6k");
        assert_eq!(res.treated_delta_x10000, 12_000);
        // L1 (PE): 1 control, mean delta = 4000 -> ATT = +8000 (200_000 ppm)
        assert_eq!(res.level_1_state.control_count, 1);
        assert_eq!(res.level_1_state.att_x10000, Some(8_000));
        assert_eq!(res.level_1_state.att_ppm, Some(200_000));
        // L2 (Macro NE = PE + BA): 2 controls, mean delta = 5000 -> ATT = +7000
        assert_eq!(res.level_2_macroregion.control_count, 2);
        assert_eq!(res.level_2_macroregion.att_x10000, Some(7_000));
        // L3 (Brasil = PE + BA + PR): 3 controls (rich PE excluded), mean delta = 4000 -> ATT = +8000
        assert_eq!(res.level_3_national.control_count, 3);
        assert_eq!(res.level_3_national.att_x10000, Some(8_000));
        // Selects L3 because L3 is the finest level with >= 3 stratum-matched controls
        assert_eq!(res.selected_level, Some(3));
        assert_eq!(res.selected_att_x10000, Some(8_000));
        assert_eq!(res.scale_kind, "IntervalScale");
        assert!(res.vintages_aligned);
        assert_eq!(res.level_1_state.standard_error_x10000, None);
        // L3 deltas: {4000, 6000, 2000} -> mean = 4000 -> SE = sqrt((0 + 2000^2 + 2000^2)/(3*2)) = sqrt(1_333_333) = 1154
        assert_eq!(res.level_3_national.standard_error_x10000, Some(1_154));

        // Typed ScaleKind gate: reject ordinal/nominal DiD
        assert!(compute_did_3_level_stratified_i128("m-treated", "capag", &obs).is_err());
        assert!(compute_did_3_level_stratified_i128("m-treated", "infodengue", &obs).is_err());
        assert!(compute_did_3_level_stratified_i128("m-treated", "bioma", &obs).is_err());
    }

    #[test]
    fn extended_state_summary_vetoes_simple_mean_of_gini_and_aligns_did_vintages() {
        let rows = vec![
            (
                String::from("br-pe"),
                String::from("m1"),
                String::from("M1"),
                String::from("populacao_total"),
                1_000_000_000, // 100k hab
                Some(2022),
            ),
            (
                String::from("br-pe"),
                String::from("m2"),
                String::from("M2"),
                String::from("populacao_total"),
                100_000_000, // 10k hab
                Some(2022),
            ),
            (
                String::from("br-pe"),
                String::from("m1"),
                String::from("M1"),
                String::from("adh_gini"),
                5_000,
                Some(2010),
            ),
            (
                String::from("br-pe"),
                String::from("m2"),
                String::from("M2"),
                String::from("adh_gini"),
                6_000,
                Some(2010),
            ),
        ];
        let ext = build_extended_state_metric_summaries_with_totals(&rows, &HashMap::new());
        let pe_gini = ext.gini.get("br-pe").expect("gini summary");
        assert_eq!(pe_gini.unweighted_mean, None);
        assert_eq!(pe_gini.unweighted_mean_x10000, None);
        assert!(pe_gini.population_weighted_mean.is_some());

        // Vintage alignment: peer with unaligned year (2010/2021) MUST NOT enter 2022->2024 DiD
        let raw_rows = vec![
            (
                String::from("m-tr"),
                String::from(r#"{"uf":"PE"}"#),
                String::from("br-pe"),
                String::from("populacao_total"),
                2022,
                500_000_000,
            ),
            (
                String::from("m-tr"),
                String::from(r#"{"uf":"PE"}"#),
                String::from("br-pe"),
                String::from("capag_rcl_brl"),
                2024,
                2_000_000_000_000,
            ),
            (
                String::from("m-tr"),
                String::from(r#"{"uf":"PE"}"#),
                String::from("br-pe"),
                String::from("saneamento_adequado_pct"),
                2022,
                400_000,
            ),
            (
                String::from("m-tr"),
                String::from(r#"{"uf":"PE"}"#),
                String::from("br-pe"),
                String::from("saneamento_adequado_pct"),
                2024,
                550_000,
            ),
            (
                String::from("m-misaligned"),
                String::from(r#"{"uf":"PE"}"#),
                String::from("br-pe"),
                String::from("populacao_total"),
                2022,
                500_000_000,
            ),
            (
                String::from("m-misaligned"),
                String::from(r#"{"uf":"PE"}"#),
                String::from("br-pe"),
                String::from("capag_rcl_brl"),
                2024,
                2_000_000_000_000,
            ),
            (
                String::from("m-misaligned"),
                String::from(r#"{"uf":"PE"}"#),
                String::from("br-pe"),
                String::from("saneamento_adequado_pct"),
                2010, // wrong pre vintage!
                300_000,
            ),
            (
                String::from("m-misaligned"),
                String::from(r#"{"uf":"PE"}"#),
                String::from("br-pe"),
                String::from("saneamento_adequado_pct"),
                2024,
                700_000,
            ),
        ];
        let obs = assemble_did_observations_from_rows(
            "m-tr",
            "saneamento_adequado_pct",
            2022,
            2024,
            &[],
            &raw_rows,
        );
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].territory_id, "m-tr");
    }
}
