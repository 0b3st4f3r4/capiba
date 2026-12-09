//! Official Outcomes & Transparency Index (IBGE/INEP/SIM indicators, LOA budget execution, CAPAG, and provenance).

use std::collections::{BTreeMap, HashMap};

#[allow(deprecated)]
use capiba_core::reputation::{
    AxisBand, LoaFunctionExecution, MODERATE_OUTCOMES_THRESHOLD_PPM, OfficialOutcomeInput,
    OfficialOutcomeScore, PNE_IDEB_ANOS_FINAIS_TARGET_X10, PNE_IDEB_ANOS_INICIAIS_TARGET_X10,
    SCALE, STRONG_OUTCOMES_THRESHOLD_PPM, SusCirHospitalContext,
    adaptive_uncertainty_half_width_ppm, compute_loa_material_floor,
    compute_official_outcome_index_with_cir, evaluate_triad_bands,
};
#[cfg(feature = "sqlite")]
use rusqlite::{Connection, OptionalExtension, params, params_from_iter};
use serde::{Deserialize, Serialize};

use crate::comparison_repo::classify_population_size_tier;
#[cfg(feature = "sqlite")]
use crate::error::StoreResult;
use crate::reputation_repo::ppm_to_pct_opt;
#[cfg(feature = "sqlite")]
use crate::routing_repo::get_territory_ancestry;

/// Official indicator keys queried to compose the 2nd Transparent Index and fiscal co-indicator.
pub(crate) const OFFICIAL_INDICATOR_KEYS: &[&str] = &[
    "ideb_anos_iniciais",
    "ideb_anos_finais",
    "meta_ideb_anos_iniciais",
    "meta_ideb_anos_finais",
    "taxa_mortalidade_infantil",
    "saneamento_adequado_pct",
    "taxa_alfabetizacao_pct",
    "renda_domiciliar_per_capita_brl",
    "pib_per_capita_brl",
    "populacao_total",
    "populacao_0_17",
    "nascidos_vivos",
    "sinasc_nascidos_vivos",
    "registro_civil_nascidos_vivos",
    "inep_matriculas_basica",
    "qt_mat_bas",
    "cnes_leitos_sus",
    "leitos_sus",
    "cnes_equipes_esf",
    "esf_equipes",
    "equipes_esf",
    "cnes_carga_horaria_amb_h",
    "capag_nota_score",
    "capag_rcl_brl",
    "capag_indicador_1_endividamento",
    "capag_indicador_2_poupanca",
    "capag_indicador_3_liquidez",
    "capag_ind1_endividamento",
    "capag_ind2_poupanca",
    "capag_ind3_liquidez",
    "transferencias_correntes_brl",
    "tesouro_fpm_transferido_brl",
    "tesouro_fundeb_transferido_brl",
    "emendas_cgu_transf_especial_empenhado_brl",
    "emendas_cgu_transf_especial_pago_brl",
    "rgf_despesa_pessoal_rcl_pct",
    "rgf_dcl_rcl_pct",
    "siconfi_dca_caixa_equivalentes_brl",
    "siconfi_dca_passivo_circulante_brl",
    "adh_gini",
    "adh_idhm",
    "populacao_quilombola",
    "populacao_quilombola_pct",
    "populacao_indigena",
    "populacao_indigena_pct",
    "favelas_comunidades_urbanas_qtd",
    "mte_lista_suja_empregadores_total",
    "mte_lista_suja_trabalhadores_resgatados",
    "tse_eleitos_mulheres_pct",
    "tse_eleitos_negros_indigenas_pct",
    "tse_doadores_pj_hhi",
];

pub(crate) fn cents_to_brl(cents: i64) -> f64 {
    ((cents as f64) / 100.0 * 100.0).round() / 100.0
}

fn round_2dp(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

/// Checks whether a Portaria MOG 42/1999 budget function code corresponds to a vital area (`DEC-014`).
pub fn is_vital_loa_function(code: &str) -> bool {
    let prefix = code
        .trim()
        .split(['-', ' ', '_'])
        .next()
        .unwrap_or("")
        .trim();
    let norm = if prefix.len() == 1 && prefix.chars().all(|c| c.is_ascii_digit()) {
        format!("0{prefix}")
    } else {
        prefix.to_owned()
    };
    matches!(norm.as_str(), "06" | "08" | "10" | "12" | "16" | "17")
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LoaFunctionOut {
    pub code: String,
    pub authorized_brl: f64,
    pub paid_brl: f64,
    pub execution_ppm: i64,
    pub execution_pct: f64,
    pub budget_share_ppm: i64,
    pub budget_share_pct: f64,
    pub is_vital: bool,
    pub is_material: bool,
    pub budget_basis: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IndicatorVintageOut {
    pub reference_year: i64,
    pub is_provisional: bool,
    #[serde(default)]
    pub reference_period: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FiscalSolvencyOut {
    pub capag_grade: Option<String>,
    pub capag_scale_kind: String,
    pub capag_rcl_brl: Option<f64>,
    pub capag_ind1_endividamento: Option<f64>,
    pub capag_ind2_savings: Option<f64>,
    pub capag_ind3_liquidity: Option<f64>,
    pub amendments_latest_fy: Option<i64>,
    pub amendments_allocated_brl: Option<f64>,
    pub transfers_plus_amendments_to_rcl_pct: Option<f64>,
    pub soft_budget_dependency_alert: bool,
    #[serde(default)]
    pub constitutional_transfers_brl: Option<f64>,
    #[serde(default)]
    pub constitutional_transfers_to_rcl_pct: Option<f64>,
    #[serde(default)]
    pub discretionary_amendments_to_rcl_pct: Option<f64>,
    #[serde(default)]
    pub emendas_pix_brl: Option<f64>,
    #[serde(default)]
    pub emendas_pix_to_rcl_pct: Option<f64>,
    #[serde(default)]
    pub capag_rcl_reference_year: Option<i64>,
    #[serde(default)]
    pub transfers_reference_year: Option<i64>,
    #[serde(default)]
    pub mixed_fiscal_vintages: bool,
    #[serde(default)]
    pub rgf_personnel_expense_rcl_pct: Option<f64>,
    #[serde(default)]
    pub rgf_dcl_rcl_pct: Option<f64>,
    #[serde(default)]
    pub siconfi_dca_cash_equivalents_brl: Option<f64>,
    #[serde(default)]
    pub siconfi_dca_current_liabilities_brl: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OfficialOutcomeIndicatorsOut {
    pub ideb_early_years: Option<f64>,
    pub ideb_late_years: Option<f64>,
    pub infant_mortality_rate: Option<f64>,
    pub adequate_sanitation_pct: Option<f64>,
    pub literacy_rate_pct: Option<f64>,
    pub household_per_capita_income_brl: Option<f64>,
    pub pib_per_capita_brl: Option<f64>,
    pub loa_execution_ppm: Option<i64>,
    pub loa_execution_pct: Option<f64>,
    pub cnes_per_100k: Option<f64>,
    pub schools_per_10k_youth: Option<f64>,
    pub official_provenance_coverage_pct: Option<f64>,
    pub pncp_transparency_pct: Option<f64>,
    pub cultural_sports_per_100k: Option<f64>,
    #[serde(default)]
    pub loa_budget_basis: Option<String>,
    #[serde(default)]
    pub loa_fiscal_year: Option<i64>,
    #[serde(default)]
    pub worst_loa_function: Option<LoaFunctionOut>,
    #[serde(default)]
    pub loa_material_vital_floor_ppm: Option<i64>,
    #[serde(default)]
    pub loa_material_vital_alert: bool,
    #[serde(default)]
    pub ideb_early_years_target: Option<f64>,
    #[serde(default)]
    pub ideb_late_years_target: Option<f64>,
    #[serde(default)]
    pub ideb_anchor_basis: Option<String>,
    #[serde(default)]
    pub population_total: Option<i64>,
    #[serde(default)]
    pub population_0_17: Option<i64>,
    #[serde(default)]
    pub live_births_n: Option<i64>,
    #[serde(default)]
    pub cnes_facilities_n: i64,
    #[serde(default)]
    pub school_facilities_n: i64,
    #[serde(default)]
    pub cultural_sports_facilities_n: i64,
    #[serde(default)]
    pub signals_n: i64,
    #[serde(default)]
    pub enrolled_students_basic_n: Option<i64>,
    #[serde(default)]
    pub sus_beds_n: Option<i64>,
    #[serde(default)]
    pub esf_teams_n: Option<i64>,
    #[serde(default)]
    pub cnes_ambulatory_hours: Option<f64>,
    #[serde(default)]
    pub infant_mortality_smoothed_rate: Option<f64>,
    #[serde(default)]
    pub infant_mortality_pooled_years_n: Option<u32>,
    #[serde(default)]
    pub vital_uncertainty_hw_ppm: Option<i64>,
    #[serde(default)]
    pub epistemic_uncertainty_hw_ppm: Option<i64>,
    #[serde(default)]
    pub governance_uncertainty_hw_ppm: Option<i64>,
    #[serde(default)]
    pub low_stability_flags: Vec<String>,
    #[serde(default)]
    pub indicator_vintages: BTreeMap<String, IndicatorVintageOut>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TerritorialEquityContextOut {
    pub adh_gini: Option<f64>,
    pub adh_idhm: Option<f64>,
    pub quilombola_population_n: Option<i64>,
    pub quilombola_population_pct: Option<f64>,
    pub indigenous_population_n: Option<i64>,
    pub indigenous_population_pct: Option<f64>,
    pub favelas_urban_communities_n: Option<i64>,
    pub mte_dirty_list_employers_n: Option<i64>,
    pub mte_rescued_workers_n: Option<i64>,
    pub elected_women_pct: Option<f64>,
    pub elected_black_indigenous_pct: Option<f64>,
    pub pj_donors_hhi_10000: Option<i64>,
    #[serde(default)]
    pub equity_attention_markers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpistemicBlindSpotOut {
    pub warning: bool,
    pub reason_code: String,
    pub label: String,
    pub detail: String,
    pub signals_count: i64,
    pub official_vulnerability_markers: u64,
    #[serde(default)]
    pub structural_vulnerability_lower_bound: i64,
    #[serde(default)]
    pub estimator_kind: String,
    pub chao2_total_lower_bound: i64,
    pub unobserved_lower_bound: i64,
    pub meng_abs_bias_ppm: Option<i64>,
    pub debiased_level_ppm: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfficialOutcomeIndexOut {
    pub base_outcome_ppm: Option<i64>,
    pub base_outcome_pct: Option<f64>,
    pub opacity_penalty_ppm: i64,
    pub opacity_penalty_pct: f64,
    pub final_score_ppm: Option<i64>,
    pub final_score_pct: Option<f64>,
    pub audited_metrics_count: u32,
    pub ingested_sources: u32,
    pub measured_zero_sources: u32,
    pub inapplicable_sources: u32,
    pub entity_omissions_verified: u32,
    pub pending_connectors: u32,
    pub unavailable_sources: u32,
    pub not_audited_sources_count: u32,
    #[serde(default)]
    pub capacity_support_needed: bool,
    pub opacity_alert: bool,
    pub verdict_code: String,
    pub verdict_label: String,
    pub binding_axis: Option<String>,
    #[serde(default)]
    pub binding_axis_inconclusive: bool,
    #[serde(default)]
    pub olc_calibrated: bool,
    #[serde(default)]
    pub tied_or_overlapping_axes: Vec<String>,
    #[serde(default)]
    pub independently_breached_axes: Vec<String>,
    /// Purely informational diagnostic band (`±50_000 ppm`) around administrative cutoffs
    /// `MODERATE_OUTCOMES_THRESHOLD_PPM` (`500_000`) and `STRONG_OUTCOMES_THRESHOLD_PPM` (`750_000`).
    /// Never overrides verdicts nor triggers automatic halts (`CAP-46-3`).
    #[serde(default)]
    pub threshold_penumbra_axes: Vec<String>,
    #[serde(default)]
    pub truncated_sources: Vec<String>,
    #[serde(default)]
    pub fiscal_solvency: Option<FiscalSolvencyOut>,
    pub s_vital_ppm: Option<i64>,
    pub s_epi_ppm: Option<i64>,
    pub s_gov_ppm: Option<i64>,
    pub s_vital_pct: Option<f64>,
    pub s_epi_pct: Option<f64>,
    pub s_gov_pct: Option<f64>,
    #[serde(default)]
    pub vital_shortfall_ppm: Option<i64>,
    #[serde(default)]
    pub epistemic_shortfall_ppm: Option<i64>,
    #[serde(default)]
    pub governance_shortfall_ppm: Option<i64>,
    pub critical_vital_alert: bool,
    pub epistemic_blind_spot: Option<EpistemicBlindSpotOut>,
    #[serde(default)]
    pub territorial_equity: Option<TerritorialEquityContextOut>,
    pub zero_synthetic_policy: bool,
    pub indicators: OfficialOutcomeIndicatorsOut,
}

pub(crate) struct OfficialOutcomeBundle {
    pub(crate) index: OfficialOutcomeIndexOut,
    pub(crate) loa_authorized_brl: Option<f64>,
    pub(crate) loa_paid_brl: Option<f64>,
    pub(crate) source_statuses: BTreeMap<String, String>,
}

#[derive(Default)]
pub(crate) struct ProvenanceCounts {
    pub(crate) ingested_sources: u32,
    pub(crate) measured_zero_sources: u32,
    pub(crate) inapplicable_sources: u32,
    pub(crate) entity_omissions_verified: u32,
    pub(crate) pending_connectors: u32,
    pub(crate) unavailable_sources: u32,
}

#[derive(Clone, Debug)]
pub(crate) struct RawIndicatorValue {
    pub(crate) value_x10000: i64,
    pub(crate) reference_year: i64,
    pub(crate) is_provisional: bool,
    pub(crate) reference_period: Option<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct SourceProvenanceInfo {
    pub(crate) status: String,
    pub(crate) is_truncated: bool,
    pub(crate) is_provisional: bool,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct LatestLoaSummary {
    pub(crate) fiscal_year: Option<i64>,
    pub(crate) authorized_brl: Option<f64>,
    pub(crate) paid_brl: Option<f64>,
    pub(crate) total_execution_ppm: Option<i64>,
    pub(crate) budget_basis: Option<String>,
    pub(crate) is_provisional: bool,
    pub(crate) functions: Vec<(String, i64, i64, String)>,
}

#[derive(Default)]
pub(crate) struct OfficialBundleInputs {
    pub(crate) raw_indicators: BTreeMap<String, RawIndicatorValue>,
    pub(crate) loa: LatestLoaSummary,
    pub(crate) amendments_latest_fy: Option<i64>,
    pub(crate) amendments_allocated_cents: Option<i64>,
    pub(crate) prov: ProvenanceCounts,
    pub(crate) prov_by_source: BTreeMap<String, SourceProvenanceInfo>,
    pub(crate) cnes_count: i64,
    pub(crate) school_count: i64,
    pub(crate) cultural_count: i64,
    pub(crate) blind_spot_signals_count: i64,
    pub(crate) blind_spot_facilities_count: i64,
    pub(crate) blind_spot_pop_total_x10000: Option<i64>,
    pub(crate) blind_spot_axis_b_ingested: i64,
    pub(crate) blind_spot_axis_b_truncated: i64,
    pub(crate) mortality_multiyear_series: Vec<(i64, i64)>,
    pub(crate) peer_prior_infant_mortality_x100: Option<i64>,
}

/// Computes Poisson-Gamma Empirical Bayes posterior infant mortality (`x100` deaths per 1k live births)
/// over 3–5 recent years shrunk toward the peer-group prior when `live_births_n < 100` (`EVO-B14`).
#[must_use]
pub fn empirical_bayes_infant_mortality_x100(
    series: &[(i64, i64)],
    peer_prior_x100: Option<i64>,
    prior_births_weight: i64,
) -> Option<i64> {
    let window: Vec<(i64, i64)> = series
        .iter()
        .copied()
        .filter(|&(rate, births)| rate >= 0 && births > 0)
        .take(5)
        .collect();
    if window.len() < 3 {
        return None;
    }
    let total_births: i128 = window.iter().map(|(_, b)| i128::from(*b)).sum();
    if total_births <= 0 {
        return None;
    }
    let obs_weighted: i128 = window
        .iter()
        .map(|&(rate, births)| i128::from(rate) * i128::from(births))
        .sum();
    let div_round_nonneg = |num: i128, den: i128| -> i64 {
        if num <= 0 || den <= 0 {
            return 0;
        }
        i64::try_from((num + den / 2) / den).unwrap_or(i64::MAX).max(0)
    };
    if let Some(prior) = peer_prior_x100
        && prior >= 0
        && prior_births_weight > 0
    {
        let w = i128::from(prior_births_weight);
        let num = i128::from(prior) * w + obs_weighted;
        let den = w + total_births;
        return Some(div_round_nonneg(num, den));
    }
    if total_births >= 100 {
        return Some(div_round_nonneg(obs_weighted, total_births));
    }
    None
}

pub fn extract_mortality_multiyear_series(rows: &[(String, i64, i64)]) -> Vec<(i64, i64)> {
    let div_round = |v: i64, d: i64| -> i64 { (v + v.signum() * (d / 2)) / d };
    #[derive(Default)]
    struct YearAcc {
        rate_x10000: Option<i64>,
        sinasc_x10000: Option<i64>,
        nascidos_x10000: Option<i64>,
        reg_civil_x10000: Option<i64>,
    }
    let mut by_year: BTreeMap<i64, YearAcc> = BTreeMap::new();
    for (key, val_x10000, yr) in rows {
        let entry = by_year.entry(*yr).or_default();
        match key.as_str() {
            "taxa_mortalidade_infantil" => {
                entry.rate_x10000.get_or_insert(*val_x10000);
            }
            "sinasc_nascidos_vivos" => {
                entry.sinasc_x10000.get_or_insert(*val_x10000);
            }
            "nascidos_vivos" => {
                entry.nascidos_x10000.get_or_insert(*val_x10000);
            }
            "registro_civil_nascidos_vivos" => {
                entry.reg_civil_x10000.get_or_insert(*val_x10000);
            }
            _ => {}
        }
    }
    by_year
        .into_iter()
        .rev()
        .filter_map(|(_, acc)| {
            let rate = div_round(acc.rate_x10000?, 100);
            let births_x10000 = acc
                .sinasc_x10000
                .or(acc.nascidos_x10000)
                .or(acc.reg_civil_x10000)?;
            let births = (births_x10000 + 5_000) / 10_000;
            (rate >= 0 && births > 0).then_some((rate, births))
        })
        .take(5)
        .collect()
}

pub fn select_peer_mortality_prior_x100(
    target_pop: Option<i64>,
    peers: &[(Option<i64>, i64)],
) -> Option<i64> {
    let div_round = |v: i64, d: i64| -> i64 { (v + v.signum() * (d / 2)) / d };
    let target_tier = target_pop.map(classify_population_size_tier);
    let mut tier_vals: Vec<i64> = Vec::new();
    let mut all_vals: Vec<i64> = Vec::new();
    for &(peer_pop_opt, rate_x10000) in peers {
        if rate_x10000 < 0 {
            continue;
        }
        let rate_x100 = div_round(rate_x10000, 100);
        all_vals.push(rate_x100);
        if let (Some(tt), Some(pp)) = (target_tier, peer_pop_opt)
            && pp > 0
            && classify_population_size_tier(pp) == tt
        {
            tier_vals.push(rate_x100);
        }
    }
    let chosen = if tier_vals.len() >= 3 {
        &mut tier_vals
    } else {
        &mut all_vals
    };
    if chosen.is_empty() {
        return None;
    }
    chosen.sort_unstable();
    let mid = chosen.len() / 2;
    if chosen.len() % 2 == 1 {
        Some(chosen[mid])
    } else {
        Some((chosen[mid - 1] + chosen[mid]) / 2)
    }
}

/// Resolves the indicator inheritance chain capped at the municipality level, plus the
/// reference territory for LOA budget execution and official source provenance.
#[cfg(feature = "sqlite")]
fn resolve_territory_indicator_chain(
    conn: &Connection,
    territory_id: &str,
) -> StoreResult<(Vec<String>, String)> {
    let ancestry = get_territory_ancestry(conn, territory_id)
        .unwrap_or_else(|_| vec![String::from(territory_id)]);

    let mut indicator_chain: Vec<String> = Vec::new();
    let mut municipality_tid: Option<String> = None;
    for anc in &ancestry {
        let lvl: Option<String> = conn
            .query_row(
                "SELECT level FROM territories WHERE id = ?1",
                [anc],
                |r| r.get(0),
            )
            .optional()?;
        indicator_chain.push(anc.clone());
        if lvl.as_deref() == Some("municipality") {
            municipality_tid = Some(anc.clone());
            break;
        }
    }
    if indicator_chain.is_empty() {
        indicator_chain.push(String::from(territory_id));
    }
    let prov_and_loa_tid = municipality_tid.unwrap_or_else(|| String::from(territory_id));
    Ok((indicator_chain, prov_and_loa_tid))
}

#[cfg(feature = "sqlite")]
fn load_territory_official_indicators(
    conn: &Connection,
    indicator_chain: &[String],
) -> StoreResult<BTreeMap<String, RawIndicatorValue>> {
    let mut raw_indicators: BTreeMap<String, RawIndicatorValue> = BTreeMap::new();
    let ph = vec!["?"; OFFICIAL_INDICATOR_KEYS.len()].join(",");
    let codd_filter = if crate::territory_repo::sqlite_territory_indicators_has_codd_tag(conn) {
        " AND COALESCE(codd_tag, 0) = 0"
    } else {
        ""
    };
    let sql = format!(
        "SELECT metric_key, metric_value_x10000, reference_year,
                COALESCE(is_provisional, 0), reference_period
         FROM territory_indicators
         WHERE territory_id = ?
           AND metric_key IN ({ph}){codd_filter}
         ORDER BY reference_year DESC, updated_at DESC, id DESC"
    );
    let mut ind_stmt = conn.prepare(&sql)?;
    for tid in indicator_chain {
        let mut bind: Vec<rusqlite::types::Value> =
            Vec::with_capacity(1 + OFFICIAL_INDICATOR_KEYS.len());
        bind.push(rusqlite::types::Value::Text(tid.clone()));
        for &k in OFFICIAL_INDICATOR_KEYS {
            bind.push(rusqlite::types::Value::Text(String::from(k)));
        }
        let rows = ind_stmt.query_map(params_from_iter(bind.iter()), |r| {
            Ok((
                r.get::<_, String>(0)?,
                RawIndicatorValue {
                    value_x10000: r.get(1)?,
                    reference_year: r.get(2)?,
                    is_provisional: r.get::<_, i64>(3)? != 0,
                    reference_period: r.get(4)?,
                },
            ))
        })?;
        for row in rows {
            let (k, v) = row?;
            raw_indicators.entry(k).or_insert(v);
        }
    }
    Ok(raw_indicators)
}

/// Deterministic ordering shared (SQLite/PostgreSQL) to select the latest closed LOA fiscal year
/// with measured execution before falling back to provisional bimesters.
pub fn effective_loa_row_execution(
    basis: &str,
    paid_c: i64,
    liquidated_c: i64,
) -> (i64, &'static str) {
    if basis == "loa_authorized" {
        if paid_c > 0 {
            (paid_c, "loa_authorized")
        } else if liquidated_c > 0 {
            (liquidated_c, "loa_authorized_liquidated")
        } else {
            (0, "loa_authorized")
        }
    } else {
        (paid_c.max(0), "dca_committed")
    }
}

pub(crate) fn summarize_loa_execution_rows(
    fy: i64,
    rows: Vec<(String, i64, i64, i64, String, bool)>,
) -> LatestLoaSummary {
    let mut total_auth = 0_i64;
    let mut total_paid = 0_i64;
    let mut any_loa_authorized = false;
    let mut any_loa_liquidated_fallback = false;
    let mut all_dca_committed = !rows.is_empty();
    let mut any_provisional = false;
    // Sum by `loa_function_code` after resolving each row individually, avoiding
    // distortion when mixed bases (`dca_committed` + `loa_authorized`) coexist within the same function.
    let mut by_code: BTreeMap<String, (i64, i64, &'static str)> = BTreeMap::new();

    for (code, auth_c, paid_c, liq_c, basis, is_prov) in rows {
        any_provisional |= is_prov;
        // RREO Annex 02 (`loa_authorized`) without paid or liquidated (`paid == 0 && liq == 0`) is A-mark
        // (unmeasured), never 0% execution nor a poison pill on the mixed material floor.
        if basis == "loa_authorized" && paid_c <= 0 && liq_c <= 0 {
            all_dca_committed = false;
            any_loa_authorized = true;
            continue;
        }
        let auth_pos = auth_c.max(0);
        let (eff_paid_c, eff_basis) = effective_loa_row_execution(&basis, paid_c, liq_c);
        let paid_pos = eff_paid_c.max(0);
        total_auth = total_auth.saturating_add(auth_pos);
        total_paid = total_paid.saturating_add(paid_pos);
        if eff_basis != "dca_committed" {
            all_dca_committed = false;
            any_loa_authorized = true;
            if eff_basis == "loa_authorized_liquidated" {
                any_loa_liquidated_fallback = true;
            }
        }
        by_code
            .entry(code)
            .and_modify(|(a, p, b)| {
                *a = a.saturating_add(auth_pos);
                *p = p.saturating_add(paid_pos);
                if *b != eff_basis {
                    *b = "mixed_basis";
                }
            })
            .or_insert((auth_pos, paid_pos, eff_basis));
    }

    let mut functions: Vec<(String, i64, i64, String)> = by_code
        .into_iter()
        .map(|(code, (a, p, b))| (code, a, p, String::from(b)))
        .collect();
    functions.sort_by(|x, y| y.1.cmp(&x.1).then_with(|| x.0.cmp(&y.0)));

    let summary_basis = if all_dca_committed {
        "dca_committed"
    } else if any_loa_liquidated_fallback {
        "loa_authorized_liquidated"
    } else {
        "loa_authorized"
    };

    // Provisional bimesters (`B1..B5`) or RREO with neither paid nor liquidated (`Codd A-mark`)
    // must not crush the annual normative floor `S_gov` with partial/0% execution.
    let exec_ppm = if any_provisional
        || total_auth <= 0
        || (any_loa_authorized && total_paid <= 0)
    {
        None
    } else {
        let ratio = (i128::from(total_paid) * i128::from(SCALE)) / i128::from(total_auth);
        Some(i64::try_from(ratio).unwrap_or(SCALE).clamp(0, SCALE))
    };

    LatestLoaSummary {
        fiscal_year: Some(fy),
        authorized_brl: Some(cents_to_brl(total_auth)),
        paid_brl: Some(cents_to_brl(total_paid)),
        total_execution_ppm: exec_ppm,
        budget_basis: Some(String::from(summary_basis)),
        is_provisional: any_provisional,
        functions,
    }
}

#[cfg(feature = "sqlite")]
fn load_latest_loa_execution(conn: &Connection, territory_id: &str) -> StoreResult<LatestLoaSummary> {
    let latest_fy: Option<i64> = conn
        .query_row(
            "SELECT fiscal_year
             FROM budget_execution_loa
             WHERE territory_id = ?1
             GROUP BY fiscal_year
             ORDER BY
                CASE WHEN MAX(COALESCE(is_provisional, 0)) = 0
                      AND (COALESCE(SUM(paid_cents), 0) > 0 OR COALESCE(SUM(liquidated_cents), 0) > 0)
                     THEN 0 ELSE 1 END ASC,
                CASE WHEN COALESCE(SUM(paid_cents), 0) > 0 OR COALESCE(SUM(liquidated_cents), 0) > 0
                     THEN 0 ELSE 1 END ASC,
                fiscal_year DESC
             LIMIT 1",
            [territory_id],
            |r| r.get(0),
        )
        .optional()?;

    let Some(fy) = latest_fy else {
        return Ok(LatestLoaSummary::default());
    };

    let mut stmt = conn.prepare(
        "SELECT loa_function_code,
                COALESCE(authorized_cents, 0),
                COALESCE(paid_cents, 0),
                COALESCE(liquidated_cents, 0),
                COALESCE(budget_basis, 'dca_committed'),
                COALESCE(is_provisional, 0)
         FROM budget_execution_loa
         WHERE territory_id = ?1 AND fiscal_year = ?2
         ORDER BY authorized_cents DESC, loa_function_code ASC",
    )?;
    let rows = stmt
        .query_map(params![territory_id, fy], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)? != 0,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    Ok(summarize_loa_execution_rows(fy, rows))
}

#[cfg(feature = "sqlite")]
fn load_territory_provenance_counts(
    conn: &Connection,
    territory_id: &str,
) -> StoreResult<ProvenanceCounts> {
    let mut counts = ProvenanceCounts::default();
    let mut pstmt = conn.prepare(
        "SELECT status, COUNT(*)
         FROM territory_data_provenance
         WHERE territory_id = ?1
         GROUP BY status",
    )?;
    let rows = pstmt.query_map([territory_id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
    })?;
    for row in rows {
        let (status, cnt) = row?;
        let c = u32::try_from(cnt.max(0)).unwrap_or(u32::MAX);
        match status.as_str() {
            "ingested" => counts.ingested_sources = c,
            "measured_zero" => counts.measured_zero_sources = c,
            "inapplicable" => counts.inapplicable_sources = c,
            "entity_omission_verified" => counts.entity_omissions_verified = c,
            "connector_pending" => counts.pending_connectors = c,
            "source_unavailable" | "unavailable" => counts.unavailable_sources = c,
            _ => {}
        }
    }
    Ok(counts)
}

pub(crate) fn build_epistemic_blind_spot_from_counts(
    signals_count: i64,
    facilities_count: i64,
    pop_total_x10000: Option<i64>,
    axis_b_ingested: i64,
    axis_b_truncated: i64,
    score: &OfficialOutcomeScore,
    prov: &ProvenanceCounts,
) -> Option<EpistemicBlindSpotOut> {
    let mut vuln_markers: u64 = 0;
    if score.critical_vital_alert {
        vuln_markers += 2;
    }
    if score
        .s_epi_ppm
        .is_some_and(|v| v < MODERATE_OUTCOMES_THRESHOLD_PPM)
    {
        vuln_markers += 1;
    }
    if score
        .s_gov_ppm
        .is_some_and(|v| v < MODERATE_OUTCOMES_THRESHOLD_PPM)
    {
        vuln_markers += 1;
    }
    if prov.entity_omissions_verified > 0 {
        vuln_markers += u64::from(prov.entity_omissions_verified);
    }
    if axis_b_truncated == 0
        && let Some(pop_x10000) = pop_total_x10000
        && (facilities_count > 0 || axis_b_ingested > 0)
    {
        let pop = (pop_x10000 + 5_000) / 10_000;
        if pop >= 5_000 {
            let fac_per_100k_x100 = (facilities_count.saturating_mul(10_000_000)) / pop;
            if fac_per_100k_x100 < 1_000 {
                vuln_markers += 1;
            }
        }
    }

    if signals_count == 0 && vuln_markers > 0 {
        let vuln_i64 = i64::try_from(vuln_markers).unwrap_or(i64::MAX);

        return Some(EpistemicBlindSpotOut {
            warning: true,
            reason_code: String::from("high_vulnerability_zero_signals_blind_spot"),
            label: String::from("Alerta de Ponto Cego Estrutural (Zero Sinais Cívicos)"),
            detail: format!(
                "Território apresenta {vuln_markers} marcador(es) oficiais determinísticos de alta vulnerabilidade/opacidade e 0 sinais cívicos (contagem de marcadores oficiais — não é estimador Chao2; viés de Meng não estimável sem imputação sintética). O silêncio epistêmico não indica ausência de falhas."
            ),
            signals_count,
            official_vulnerability_markers: vuln_markers,
            structural_vulnerability_lower_bound: vuln_i64,
            estimator_kind: String::from("official_vulnerability_markers_not_chao2"),
            chao2_total_lower_bound: vuln_i64,
            unobserved_lower_bound: vuln_i64.max(1),
            meng_abs_bias_ppm: None,
            debiased_level_ppm: score.final_score_ppm,
        });
    }

    // `structural_vulnerability_lower_bound` strictly measures official markers (never mixing scales with `signals_count`, `DEC-079`).
    let vuln_i64 = i64::try_from(vuln_markers).unwrap_or(i64::MAX);
    Some(EpistemicBlindSpotOut {
        warning: false,
        reason_code: String::from("none"),
        label: String::from("Sem alerta de silêncio epistêmico"),
        detail: String::from(
            "Sem combinação crítica de alta vulnerabilidade oficial com zero sinais (marcadores determinísticos oficiais).",
        ),
        signals_count,
        official_vulnerability_markers: vuln_markers,
        structural_vulnerability_lower_bound: vuln_i64,
        estimator_kind: String::from("official_vulnerability_markers_not_chao2"),
        chao2_total_lower_bound: vuln_i64,
        unobserved_lower_bound: 0,
        meng_abs_bias_ppm: None,
        debiased_level_ppm: score.final_score_ppm,
    })
}

#[cfg(feature = "sqlite")]
fn load_territory_provenance_by_source(
    conn: &Connection,
    territory_id: &str,
) -> StoreResult<BTreeMap<String, SourceProvenanceInfo>> {
    let mut map = BTreeMap::new();
    let mut stmt = conn.prepare(
        "SELECT source_code, status, COALESCE(is_truncated, 0), COALESCE(is_provisional, 0)
         FROM territory_data_provenance
         WHERE territory_id = ?1",
    )?;
    let rows = stmt.query_map([territory_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            SourceProvenanceInfo {
                status: r.get(1)?,
                is_truncated: r.get::<_, i64>(2)? != 0,
                is_provisional: r.get::<_, i64>(3)? != 0,
            },
        ))
    })?;
    for row in rows {
        let (code, info) = row?;
        map.insert(code, info);
    }
    Ok(map)
}

#[cfg(feature = "sqlite")]
pub(crate) fn sqlite_public_facilities_has_metadata(conn: &Connection) -> StoreResult<bool> {
    let mut pragma = conn.prepare("PRAGMA table_info(public_facilities)")?;
    let cols: Vec<String> = pragma
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(cols.iter().any(|c| c == "metadata_json"))
}

/// SQLite predicate to keep only active facilities (excluding INEP schools/daycares marked
/// `paralisada`/`extinta`, while keeping UBS/CAPS/cultural spaces and legacy schemas without `metadata_json`).
#[cfg(feature = "sqlite")]
pub fn sqlite_active_facilities_filter(
    conn: &Connection,
    table_alias: Option<&str>,
) -> StoreResult<String> {
    if !sqlite_public_facilities_has_metadata(conn)? {
        return Ok(String::from("1=1"));
    }
    let col_type = match table_alias {
        Some(a) => format!("{a}.facility_type"),
        None => String::from("facility_type"),
    };
    let col_meta = match table_alias {
        Some(a) => format!("{a}.metadata_json"),
        None => String::from("metadata_json"),
    };
    Ok(format!(
        "({col_type} NOT IN ('school', 'daycare') OR COALESCE(CASE WHEN json_valid({col_meta}) THEN json_extract({col_meta}, '$.operational_status') END, 'ativa') NOT IN ('paralisada', 'extinta'))"
    ))
}

#[cfg(feature = "sqlite")]
fn load_facility_counts_by_surface(
    conn: &Connection,
    territory_id: &str,
) -> StoreResult<(i64, i64, i64)> {
    let has_metadata_col = sqlite_public_facilities_has_metadata(conn)?;
    let school_expr = if has_metadata_col {
        "COALESCE(SUM(CASE
            WHEN facility_type IN ('school', 'daycare')
             AND COALESCE(
                 CASE WHEN json_valid(metadata_json) THEN json_extract(metadata_json, '$.operational_status') END,
                 'ativa'
             ) NOT IN ('paralisada', 'extinta')
            THEN 1 ELSE 0 END), 0)"
    } else {
        "COALESCE(SUM(CASE WHEN facility_type IN ('school', 'daycare') THEN 1 ELSE 0 END), 0)"
    };
    let sql = format!(
        "WITH RECURSIVE territory_subtree(id, depth) AS (
            SELECT id, 0 FROM territories WHERE id = ?1
            UNION ALL
            SELECT t.id, s.depth + 1 FROM territories t JOIN territory_subtree s ON t.parent_id = s.id WHERE s.depth < 16
         )
         SELECT
            COALESCE(SUM(CASE WHEN facility_type IN ('ubs', 'caps', 'hospital_or_upa') THEN 1 ELSE 0 END), 0),
            {school_expr},
            COALESCE(SUM(CASE WHEN facility_type IN ('cultural_space', 'sports_space') THEN 1 ELSE 0 END), 0)
         FROM public_facilities
         WHERE territory_id IN (SELECT id FROM territory_subtree)"
    );
    conn.query_row(&sql, [territory_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .map_err(Into::into)
}

fn build_fiscal_solvency(
    raw_indicators: &BTreeMap<String, RawIndicatorValue>,
    amendments_latest_fy: Option<i64>,
    amendments_allocated_cents: Option<i64>,
) -> Option<FiscalSolvencyOut> {
    let x10000_to_f64 = |v: i64| (v as f64) / 10_000.0;

    // DEC-040(b): strictly ordinal CAPAG scale — exact discrete grades only (40000/30000/20000/10000),
    // never cardinal rounding or numeric averaging.
    let capag_grade = raw_indicators.get("capag_nota_score").and_then(|r| {
        match r.value_x10000 {
            40_000 => Some(String::from("A")),
            30_000 => Some(String::from("B")),
            20_000 => Some(String::from("C")),
            10_000 => Some(String::from("D")),
            _ => None,
        }
    });
    let capag_rcl_entry = raw_indicators.get("capag_rcl_brl");
    let capag_rcl_brl = capag_rcl_entry.map(|r| x10000_to_f64(r.value_x10000));
    let capag_rcl_reference_year = capag_rcl_entry.map(|r| r.reference_year);
    let capag_ind1 = raw_indicators
        .get("capag_indicador_1_endividamento")
        .or_else(|| raw_indicators.get("capag_ind1_endividamento"))
        .map(|r| x10000_to_f64(r.value_x10000));
    let capag_ind2 = raw_indicators
        .get("capag_indicador_2_poupanca")
        .or_else(|| raw_indicators.get("capag_ind2_poupanca"))
        .map(|r| x10000_to_f64(r.value_x10000));
    let capag_ind3 = raw_indicators
        .get("capag_indicador_3_liquidez")
        .or_else(|| raw_indicators.get("capag_ind3_liquidez"))
        .map(|r| x10000_to_f64(r.value_x10000));
    let (transfers_brl, transfers_reference_year) = match raw_indicators.get("transferencias_correntes_brl") {
        Some(r) => (Some(x10000_to_f64(r.value_x10000)), Some(r.reference_year)),
        None => {
            let fpm = raw_indicators.get("tesouro_fpm_transferido_brl");
            let fundeb = raw_indicators.get("tesouro_fundeb_transferido_brl");
            let tr_yr = match (fpm, fundeb) {
                (Some(a), Some(b)) => Some(a.reference_year.max(b.reference_year)),
                (Some(a), None) => Some(a.reference_year),
                (None, Some(b)) => Some(b.reference_year),
                (None, None) => None,
            };
            let tr_val = match (fpm, fundeb) {
                (Some(a), Some(b)) => {
                    Some(round_2dp(x10000_to_f64(a.value_x10000) + x10000_to_f64(b.value_x10000)))
                }
                (Some(a), None) => Some(round_2dp(x10000_to_f64(a.value_x10000))),
                (None, Some(b)) => Some(round_2dp(x10000_to_f64(b.value_x10000))),
                (None, None) => None,
            };
            (tr_val, tr_yr)
        }
    };
    let amendments_allocated_brl = amendments_allocated_cents.map(cents_to_brl);
    let emendas_pix_brl = raw_indicators
        .get("emendas_cgu_transf_especial_empenhado_brl")
        .or_else(|| raw_indicators.get("emendas_cgu_transf_especial_pago_brl"))
        .map(|r| round_2dp(x10000_to_f64(r.value_x10000)));
    let rgf_personnel_entry = raw_indicators.get("rgf_despesa_pessoal_rcl_pct");
    let rgf_dcl_entry = raw_indicators.get("rgf_dcl_rcl_pct");
    let dca_cash_entry = raw_indicators.get("siconfi_dca_caixa_equivalentes_brl");
    let dca_liabilities_entry = raw_indicators.get("siconfi_dca_passivo_circulante_brl");
    let rgf_personnel_expense_rcl_pct = rgf_personnel_entry.map(|r| x10000_to_f64(r.value_x10000));
    let rgf_dcl_rcl_pct = rgf_dcl_entry.map(|r| x10000_to_f64(r.value_x10000));
    let siconfi_dca_cash_equivalents_brl = dca_cash_entry.map(|r| x10000_to_f64(r.value_x10000));
    let siconfi_dca_current_liabilities_brl =
        dca_liabilities_entry.map(|r| x10000_to_f64(r.value_x10000));

    let has_any = capag_grade.is_some()
        || capag_rcl_brl.is_some()
        || capag_ind1.is_some()
        || capag_ind2.is_some()
        || capag_ind3.is_some()
        || transfers_brl.is_some()
        || amendments_allocated_brl.is_some()
        || emendas_pix_brl.is_some()
        || rgf_personnel_expense_rcl_pct.is_some()
        || rgf_dcl_rcl_pct.is_some()
        || siconfi_dca_cash_equivalents_brl.is_some()
        || siconfi_dca_current_liabilities_brl.is_some();
    if !has_any {
        return None;
    }

    let mut fiscal_years = Vec::with_capacity(7);
    if let Some(y) = amendments_latest_fy {
        fiscal_years.push(y);
    }
    if let Some(y) = transfers_reference_year {
        fiscal_years.push(y);
    }
    if let Some(y) = capag_rcl_reference_year {
        fiscal_years.push(y);
    }
    for entry in [
        rgf_personnel_entry,
        rgf_dcl_entry,
        dca_cash_entry,
        dca_liabilities_entry,
    ]
    .into_iter()
    .flatten()
    {
        fiscal_years.push(entry.reference_year);
    }
    let mixed_fiscal_vintages = fiscal_years
        .first()
        .is_some_and(|first| fiscal_years.iter().any(|y| y != first));

    let constitutional_transfers_to_rcl_pct = match (capag_rcl_brl, transfers_brl) {
        (Some(rcl), Some(tr)) if rcl > 0.0 => Some(round_2dp((tr / rcl) * 100.0)),
        _ => None,
    };
    let discretionary_amendments_to_rcl_pct = match (capag_rcl_brl, amendments_allocated_brl) {
        (Some(rcl), Some(am)) if rcl > 0.0 => Some(round_2dp((am / rcl) * 100.0)),
        _ => None,
    };
    let emendas_pix_to_rcl_pct = match (capag_rcl_brl, emendas_pix_brl) {
        (Some(rcl), Some(pix)) if rcl > 0.0 => Some(round_2dp((pix / rcl) * 100.0)),
        _ => None,
    };
    let transfers_plus_amendments_to_rcl_pct = match capag_rcl_brl {
        Some(rcl) if rcl > 0.0 && (amendments_allocated_brl.is_some() || transfers_brl.is_some()) => {
            let num = amendments_allocated_brl.unwrap_or(0.0) + transfers_brl.unwrap_or(0.0);
            Some(round_2dp((num / rcl) * 100.0))
        }
        _ => None,
    };
    // CF/88 (arts. 159 e 212-A): FPM/FUNDEB mandatory transfers are descriptive; soft-budget
    // dependency alerts reflect discretionary parliamentary amendments / Emendas Pix only (`EVO-B15`).
    let soft_budget_dependency_alert =
        discretionary_amendments_to_rcl_pct.is_some_and(|pct| pct >= 15.0)
            || emendas_pix_to_rcl_pct.is_some_and(|pct| pct >= 10.0);

    Some(FiscalSolvencyOut {
        capag_grade,
        capag_scale_kind: String::from("ordinal"),
        capag_rcl_brl,
        capag_ind1_endividamento: capag_ind1,
        capag_ind2_savings: capag_ind2,
        capag_ind3_liquidity: capag_ind3,
        amendments_latest_fy,
        amendments_allocated_brl,
        transfers_plus_amendments_to_rcl_pct,
        soft_budget_dependency_alert,
        constitutional_transfers_brl: transfers_brl,
        constitutional_transfers_to_rcl_pct,
        discretionary_amendments_to_rcl_pct,
        emendas_pix_brl,
        emendas_pix_to_rcl_pct,
        capag_rcl_reference_year,
        transfers_reference_year,
        mixed_fiscal_vintages,
        rgf_personnel_expense_rcl_pct,
        rgf_dcl_rcl_pct,
        siconfi_dca_cash_equivalents_brl,
        siconfi_dca_current_liabilities_brl,
    })
}

#[allow(dead_code)]
pub(crate) fn assemble_official_outcome_bundle(
    inputs: OfficialBundleInputs,
) -> OfficialOutcomeBundle {
    assemble_official_outcome_bundle_with_cir(inputs, &SusCirHospitalContext::default())
}

pub(crate) fn assemble_official_outcome_bundle_with_cir(
    inputs: OfficialBundleInputs,
    cir_ctx: &SusCirHospitalContext,
) -> OfficialOutcomeBundle {
    let raw = &inputs.raw_indicators;
    let raw_val = |k: &str| raw.get(k).map(|r| r.value_x10000);
    let raw_is_prov = |k: &str| raw.get(k).is_some_and(|r| r.is_provisional);
    let div_round = |v: i64, d: i64| -> i64 { (v + v.signum() * (d / 2)) / d };

    let ideb_early_x10000 = raw_val("ideb_anos_iniciais").filter(|&v| v >= 0);
    let ideb_late_x10000 = raw_val("ideb_anos_finais").filter(|&v| v >= 0);
    let infant_mort_x10000 = raw_val("taxa_mortalidade_infantil").filter(|&v| v >= 0);
    let sanitation_pct_x10000 = raw_val("saneamento_adequado_pct").filter(|&v| v >= 0);
    let literacy_pct_x10000 = raw_val("taxa_alfabetizacao_pct").filter(|&v| v >= 0);
    let income_pc_x10000 = raw_val("renda_domiciliar_per_capita_brl");
    let pib_pc_x10000 = raw_val("pib_per_capita_brl");

    // Reject corrupted targets (< 1.0 = 10_000) falling back to PNE Goal 7 (`DEC-041`).
    let target_early_x10000 = raw_val("meta_ideb_anos_iniciais").filter(|&v| v >= 10_000);
    let target_late_x10000 = raw_val("meta_ideb_anos_finais").filter(|&v| v >= 10_000);
    #[allow(deprecated)]
    let ideb_early_target_x10 = target_early_x10000
        .map(|v| div_round(v, 1_000).max(10))
        .unwrap_or(PNE_IDEB_ANOS_INICIAIS_TARGET_X10);
    #[allow(deprecated)]
    let ideb_late_target_x10 = target_late_x10000
        .map(|v| div_round(v, 1_000).max(10))
        .unwrap_or(PNE_IDEB_ANOS_FINAIS_TARGET_X10);
    let early_present = ideb_early_x10000.is_some();
    let late_present = ideb_late_x10000.is_some();
    let early_custom = early_present && target_early_x10000.is_some();
    let late_custom = late_present && target_late_x10000.is_some();
    let ideb_anchor_basis = match (
        early_present || late_present,
        early_custom || late_custom,
        (!early_present || early_custom) && (!late_present || late_custom),
    ) {
        (false, _, _) => None,
        (true, false, _) => Some(String::from("pne_meta_7_national")),
        (true, true, true) => Some(String::from("inep_municipal_target")),
        (true, true, false) => Some(String::from("mixed_municipal_and_pne_meta_7")),
    };

    let pop_total = raw_val("populacao_total")
        .map(|v| (v + 5_000) / 10_000)
        .filter(|&p| p >= 100);
    let pop_youth = raw_val("populacao_0_17")
        .map(|v| (v + 5_000) / 10_000)
        .filter(|&p| p >= 100);
    let live_births_n = raw_val("sinasc_nascidos_vivos")
        .or_else(|| raw_val("nascidos_vivos"))
        .or_else(|| raw_val("registro_civil_nascidos_vivos"))
        .map(|v| (v + 5_000) / 10_000)
        .filter(|&n| n >= 0);
    let enrolled_students_basic_n = raw_val("inep_matriculas_basica")
        .or_else(|| raw_val("qt_mat_bas"))
        .map(|v| (v + 5_000) / 10_000)
        .filter(|&n| n >= 0);
    let sus_beds_n = raw_val("cnes_leitos_sus")
        .or_else(|| raw_val("leitos_sus"))
        .map(|v| (v + 5_000) / 10_000)
        .filter(|&n| n >= 0);
    let esf_teams_n = raw_val("cnes_equipes_esf")
        .or_else(|| raw_val("esf_equipes"))
        .or_else(|| raw_val("equipes_esf"))
        .map(|v| (v + 5_000) / 10_000)
        .filter(|&n| n >= 0);

    let mut truncated_sources: Vec<String> = inputs
        .prov_by_source
        .iter()
        .filter(|(_, info)| info.is_truncated)
        .map(|(code, _)| code.clone())
        .collect();
    truncated_sources.sort();

    let is_source_audited_untruncated = |src: &str| -> bool {
        inputs.prov_by_source.get(src).is_some_and(|info| {
            matches!(info.status.as_str(), "ingested" | "measured_zero") && !info.is_truncated
        })
    };

    let cnes_per_100k_x100 = if let Some(pop) = pop_total
        && is_source_audited_untruncated("cnes_datasus")
    {
        Some((i128::from(inputs.cnes_count.max(0)) * 10_000_000 / i128::from(pop)) as i64)
    } else {
        None
    };

    let schools_per_10k_youth_x100 = if let Some(youth) = pop_youth
        && is_source_audited_untruncated("inep_censo_escolar")
    {
        Some((i128::from(inputs.school_count.max(0)) * 1_000_000 / i128::from(youth)) as i64)
    } else {
        None
    };

    let cultural_sports_per_100k_x100 = if let Some(pop) = pop_total
        && is_source_audited_untruncated("mapas_culturais")
    {
        Some((i128::from(inputs.cultural_count.max(0)) * 10_000_000 / i128::from(pop)) as i64)
    } else {
        None
    };

    let pncp_transparency_ppm = is_source_audited_untruncated("pncp_contracts").then_some(SCALE);

    let truncated_audited = u32::try_from(
        inputs
            .prov_by_source
            .values()
            .filter(|info| {
                info.is_truncated && matches!(info.status.as_str(), "ingested" | "measured_zero")
            })
            .count(),
    )
    .unwrap_or(0);
    let audited_ok_total = inputs
        .prov
        .ingested_sources
        .saturating_add(inputs.prov.measured_zero_sources)
        .saturating_add(inputs.prov.inapplicable_sources);
    let audited_ok = audited_ok_total.saturating_sub(truncated_audited);
    // Include truncated and down/unavailable portals in the provenance denominator so outages
    // or partial scrapes never produce a false 100% coverage readout.
    let prov_denom = audited_ok_total
        .saturating_add(inputs.prov.entity_omissions_verified)
        .saturating_add(inputs.prov.unavailable_sources);
    let official_provenance_coverage_ppm = if prov_denom >= 3 {
        Some((i64::from(audited_ok).saturating_mul(SCALE)) / i64::from(prov_denom))
    } else {
        None
    };

    // Evaluate LOA by function (`DEC-014`): residual functions (< 5%) go to `worst_loa_function`,
    // while only material vital functions (>= 5%) enforce the material floor in `s_gov_ppm`.
    let loa_basis_by_code: BTreeMap<String, String> = inputs
        .loa
        .functions
        .iter()
        .map(|(code, _, _, basis)| (code.clone(), basis.clone()))
        .collect();
    let loa_execs: Vec<LoaFunctionExecution> = inputs
        .loa
        .functions
        .iter()
        .map(|(code, auth, paid, _)| LoaFunctionExecution {
            code: code.clone(),
            authorized_cents: *auth,
            paid_cents: *paid,
            is_vital: is_vital_loa_function(code),
        })
        .collect();
    let loa_report = if inputs.loa.is_provisional || inputs.loa.total_execution_ppm.is_none() {
        compute_loa_material_floor(&[])
    } else {
        compute_loa_material_floor(&loa_execs)
    };
    let worst_loa_function = loa_report.worst_loa_function.map(|w| LoaFunctionOut {
        budget_basis: loa_basis_by_code
            .get(&w.code)
            .cloned()
            .unwrap_or_else(|| String::from("dca_committed")),
        code: w.code,
        authorized_brl: cents_to_brl(w.authorized_cents),
        paid_brl: cents_to_brl(w.paid_cents),
        execution_ppm: w.execution_ppm,
        execution_pct: ppm_to_pct_opt(Some(w.execution_ppm)).unwrap_or(0.0),
        budget_share_ppm: w.budget_share_ppm,
        budget_share_pct: ppm_to_pct_opt(Some(w.budget_share_ppm)).unwrap_or(0.0),
        is_vital: w.is_vital,
        is_material: w.is_material,
    });
    let effective_loa_ppm = if inputs.loa.is_provisional {
        None
    } else {
        match (
            inputs.loa.total_execution_ppm,
            loa_report.material_vital_floor_ppm,
        ) {
            (Some(tot), Some(mv)) => Some(tot.min(mv)),
            (tot, _) => tot,
        }
    };

    let esf_teams_per_10k_x100 = match (esf_teams_n, pop_total) {
        (Some(esf), Some(pop)) if esf >= 0 && pop > 0 => {
            i64::try_from((i128::from(esf) * 1_000_000) / i128::from(pop)).ok()
        }
        _ => None,
    };
    let sus_beds_per_1k_x100 = match (sus_beds_n, pop_total) {
        (Some(beds), Some(pop)) if beds >= 0 && pop > 0 => {
            i64::try_from((i128::from(beds) * 100_000) / i128::from(pop)).ok()
        }
        _ => None,
    };
    let amb_hours_x10000 = raw_val("cnes_carga_horaria_amb_h").filter(|&v| v >= 0);
    let cnes_ambulatory_hours_per_10k_x100 = match (amb_hours_x10000, pop_total) {
        (Some(amb), Some(pop)) if pop > 0 => {
            i64::try_from((i128::from(amb) * 100) / i128::from(pop)).ok()
        }
        _ => None,
    };
    let enrolled_per_100_youth_x100 = match (enrolled_students_basic_n, pop_youth) {
        (Some(enr), Some(y)) if enr >= 0 && y > 0 => {
            i64::try_from((i128::from(enr) * 10_000) / i128::from(y)).ok()
        }
        _ => None,
    };

    let small_births = live_births_n.is_some_and(|b| b < 100);
    let infant_mortality_smoothed_x100 = if small_births {
        empirical_bayes_infant_mortality_x100(
            &inputs.mortality_multiyear_series,
            inputs.peer_prior_infant_mortality_x100,
            100,
        )
    } else {
        None
    };
    let infant_mortality_pooled_years_n = (small_births && infant_mortality_smoothed_x100.is_some())
        .then(|| u32::try_from(inputs.mortality_multiyear_series.len().min(5)).unwrap_or(5));

    let siconfi_loa_delayed_small_mun = pop_total.is_some_and(|p| p < 20_000)
        && inputs
            .prov_by_source
            .get("siconfi_loa")
            .is_some_and(|s| {
                matches!(
                    s.status.as_str(),
                    "source_unavailable" | "entity_omission_verified"
                )
            });
    let capacity_constrained_gaps = u32::from(siconfi_loa_delayed_small_mun);
    let core_input = OfficialOutcomeInput {
        ideb_anos_iniciais_x10: ideb_early_x10000.map(|v| div_round(v, 1_000)),
        ideb_anos_finais_x10: ideb_late_x10000.map(|v| div_round(v, 1_000)),
        ideb_anos_iniciais_target_x10: Some(ideb_early_target_x10),
        ideb_anos_finais_target_x10: Some(ideb_late_target_x10),
        infant_mortality_x100: infant_mort_x10000.map(|v| div_round(v, 100)),
        infant_mortality_smoothed_x100,
        small_live_births_lt_100: small_births,
        sanitation_pct_x10: sanitation_pct_x10000.map(|v| div_round(v, 1_000)),
        literacy_pct_x10: literacy_pct_x10000.map(|v| div_round(v, 1_000)),
        loa_execution_ppm: effective_loa_ppm,
        cnes_per_100k_x100,
        esf_teams_per_10k_x100,
        sus_beds_per_1k_x100,
        cnes_ambulatory_hours_per_10k_x100,
        schools_per_10k_youth_x100,
        enrolled_per_100_youth_x100,
        official_provenance_coverage_ppm,
        pncp_transparency_ppm,
        cultural_sports_per_100k_x100,
        ingested_sources: inputs.prov.ingested_sources,
        entity_omissions_verified: inputs.prov.entity_omissions_verified,
        capacity_constrained_gaps,
        pending_connectors: inputs.prov.pending_connectors,
        unavailable_sources: inputs.prov.unavailable_sources,
        measured_zero_sources: inputs.prov.measured_zero_sources,
        inapplicable_sources: inputs.prov.inapplicable_sources,
    };

    let mut effective_cir_ctx = *cir_ctx;
    if effective_cir_ctx.population_total.is_none() {
        effective_cir_ctx.population_total = pop_total;
    }
    let score = compute_official_outcome_index_with_cir(&core_input, &effective_cir_ctx);
    let territorial_equity = build_territorial_equity_context(raw);
    let epistemic_blind_spot = enrich_blind_spot_with_equity(
        build_epistemic_blind_spot_from_counts(
            inputs.blind_spot_signals_count,
            inputs.blind_spot_facilities_count,
            inputs.blind_spot_pop_total_x10000,
            inputs.blind_spot_axis_b_ingested,
            inputs.blind_spot_axis_b_truncated,
            &score,
            &inputs.prov,
        ),
        territorial_equity.as_ref(),
    );

    let mut low_stability_flags = Vec::new();
    if pop_total.is_some_and(|p| p < 5_000) {
        low_stability_flags.push(String::from("small_population_lt_5k"));
    }
    if small_births {
        low_stability_flags.push(String::from("small_live_births_lt_100"));
    }
    if inputs.blind_spot_signals_count < 10 {
        low_stability_flags.push(String::from("small_signal_cluster_lt_10"));
    }

    let small_pop = pop_total.is_some_and(|p| p < 5_000);
    let cnes_flagged = inputs
        .prov_by_source
        .get("cnes_datasus")
        .is_some_and(|p| p.is_provisional || p.is_truncated);
    let inep_flagged = inputs
        .prov_by_source
        .get("inep_censo_escolar")
        .is_some_and(|p| p.is_provisional || p.is_truncated);
    let pncp_flagged = inputs
        .prov_by_source
        .get("pncp_contracts")
        .is_some_and(|p| p.is_provisional || p.is_truncated);

    let vital_uncertain = small_pop
        || small_births
        || raw_is_prov("taxa_mortalidade_infantil")
        || raw_is_prov("saneamento_adequado_pct")
        || cnes_flagged;
    let epi_uncertain = small_pop
        || raw_is_prov("ideb_anos_iniciais")
        || raw_is_prov("ideb_anos_finais")
        || raw_is_prov("taxa_alfabetizacao_pct")
        || inep_flagged;
    let gov_uncertain = small_pop
        || inputs.loa.is_provisional
        || inputs.loa.budget_basis.as_deref() == Some("dca_committed")
        || pncp_flagged;

    let mut vital_deffs: Vec<i64> = Vec::new();
    if raw_is_prov("taxa_mortalidade_infantil") {
        vital_deffs.push(1_250_000);
    }
    if raw_is_prov("saneamento_adequado_pct") {
        vital_deffs.push(1_250_000);
    }
    if cnes_flagged {
        vital_deffs.push(1_250_000);
    }
    if vital_deffs.is_empty() {
        vital_deffs.push(1_000_000);
    }

    let mut epi_deffs: Vec<i64> = Vec::new();
    if raw_is_prov("ideb_anos_iniciais") {
        epi_deffs.push(1_250_000);
    }
    if raw_is_prov("ideb_anos_finais") {
        epi_deffs.push(1_250_000);
    }
    if raw_is_prov("taxa_alfabetizacao_pct") {
        epi_deffs.push(1_250_000);
    }
    if inep_flagged {
        epi_deffs.push(1_250_000);
    }
    if epi_deffs.is_empty() {
        epi_deffs.push(1_000_000);
    }

    let mut gov_deffs: Vec<i64> = Vec::new();
    if inputs.loa.is_provisional {
        gov_deffs.push(1_250_000);
    }
    if inputs.loa.budget_basis.as_deref() == Some("dca_committed") {
        gov_deffs.push(1_250_000);
    }
    if pncp_flagged {
        gov_deffs.push(1_250_000);
    }
    if gov_deffs.is_empty() {
        gov_deffs.push(1_000_000);
    }

    let vital_n = if small_births {
        live_births_n.filter(|&b| b > 0).or(pop_total).unwrap_or(10_000)
    } else {
        pop_total.unwrap_or(10_000)
    };
    let epi_n = enrolled_students_basic_n
        .filter(|&n| n > 0)
        .or(pop_youth)
        .or(pop_total)
        .unwrap_or(10_000);
    let gov_n = pop_total.unwrap_or(10_000);

    let vital_hw_adaptive = adaptive_uncertainty_half_width_ppm(vital_n, &vital_deffs);
    let epi_hw_adaptive = adaptive_uncertainty_half_width_ppm(epi_n, &epi_deffs);
    let gov_hw_adaptive = adaptive_uncertainty_half_width_ppm(gov_n, &gov_deffs);

    let mut bands = Vec::with_capacity(3);
    if let Some(v) = score.s_vital_ppm {
        let hw = if vital_uncertain { vital_hw_adaptive } else { 0 };
        bands.push(AxisBand {
            axis: "vital",
            lo_ppm: v.saturating_sub(hw).max(0),
            hi_ppm: v.saturating_add(hw).min(SCALE),
            floor_breached: v < MODERATE_OUTCOMES_THRESHOLD_PPM,
        });
    }
    if let Some(e) = score.s_epi_ppm {
        let hw = if epi_uncertain { epi_hw_adaptive } else { 0 };
        bands.push(AxisBand {
            axis: "epistemic",
            lo_ppm: e.saturating_sub(hw).max(0),
            hi_ppm: e.saturating_add(hw).min(SCALE),
            floor_breached: e < MODERATE_OUTCOMES_THRESHOLD_PPM,
        });
    }
    if let Some(g) = score.s_gov_ppm {
        let hw = if gov_uncertain { gov_hw_adaptive } else { 0 };
        bands.push(AxisBand {
            axis: "governance",
            lo_ppm: g.saturating_sub(hw).max(0),
            hi_ppm: g.saturating_add(hw).min(SCALE),
            floor_breached: g < MODERATE_OUTCOMES_THRESHOLD_PPM,
        });
    }
    let band_diag = evaluate_triad_bands(&bands);
    let binding_axis_inconclusive =
        score.binding_axis_inconclusive || band_diag.binding_axis_inconclusive;
    let tied_or_overlapping_axes: Vec<String> = band_diag
        .tied_or_overlapping_axes
        .into_iter()
        .map(String::from)
        .collect();
    let independently_breached_axes: Vec<String> = band_diag
        .independently_breached_axes
        .into_iter()
        .map(String::from)
        .collect();
    let threshold_penumbra_axes = collect_threshold_penumbra_axes(
        score.s_vital_ppm,
        score.s_epi_ppm,
        score.s_gov_ppm,
    );

    let indicator_vintages: BTreeMap<String, IndicatorVintageOut> = raw
        .iter()
        .map(|(k, v)| {
            (
                k.clone(),
                IndicatorVintageOut {
                    reference_year: v.reference_year,
                    is_provisional: v.is_provisional,
                    reference_period: v.reference_period.clone(),
                },
            )
        })
        .collect();

    let fiscal_solvency = build_fiscal_solvency(
        raw,
        inputs.amendments_latest_fy,
        inputs.amendments_allocated_cents,
    );

    let x10000_to_f64 = |opt: Option<i64>| opt.map(|v| (v as f64) / 10_000.0);
    let index = OfficialOutcomeIndexOut {
        base_outcome_ppm: score.base_outcome_ppm,
        base_outcome_pct: ppm_to_pct_opt(score.base_outcome_ppm),
        opacity_penalty_ppm: score.opacity_penalty_ppm,
        opacity_penalty_pct: ppm_to_pct_opt(Some(score.opacity_penalty_ppm)).unwrap_or(0.0),
        final_score_ppm: score.final_score_ppm,
        final_score_pct: ppm_to_pct_opt(score.final_score_ppm),
        audited_metrics_count: score.audited_metrics_count,
        ingested_sources: inputs.prov.ingested_sources,
        measured_zero_sources: inputs.prov.measured_zero_sources,
        inapplicable_sources: inputs.prov.inapplicable_sources,
        entity_omissions_verified: inputs.prov.entity_omissions_verified,
        pending_connectors: inputs.prov.pending_connectors,
        unavailable_sources: inputs.prov.unavailable_sources,
        not_audited_sources_count: score.not_audited_sources_count,
        capacity_support_needed: score.capacity_support_needed,
        opacity_alert: score.opacity_alert,
        verdict_code: String::from(score.verdict_code),
        verdict_label: String::from(score.verdict_label_pt()),
        binding_axis: score.binding_axis.map(String::from),
        binding_axis_inconclusive,
        olc_calibrated: score.olc_calibrated,
        tied_or_overlapping_axes,
        independently_breached_axes,
        threshold_penumbra_axes,
        truncated_sources,
        fiscal_solvency,
        s_vital_ppm: score.s_vital_ppm,
        s_epi_ppm: score.s_epi_ppm,
        s_gov_ppm: score.s_gov_ppm,
        s_vital_pct: ppm_to_pct_opt(score.s_vital_ppm),
        s_epi_pct: ppm_to_pct_opt(score.s_epi_ppm),
        s_gov_pct: ppm_to_pct_opt(score.s_gov_ppm),
        vital_shortfall_ppm: score.vital_shortfall_ppm,
        epistemic_shortfall_ppm: score.epistemic_shortfall_ppm,
        governance_shortfall_ppm: score.governance_shortfall_ppm,
        critical_vital_alert: score.critical_vital_alert,
        epistemic_blind_spot,
        territorial_equity,
        zero_synthetic_policy: true,
        indicators: OfficialOutcomeIndicatorsOut {
            ideb_early_years: x10000_to_f64(ideb_early_x10000),
            ideb_late_years: x10000_to_f64(ideb_late_x10000),
            infant_mortality_rate: x10000_to_f64(infant_mort_x10000),
            adequate_sanitation_pct: x10000_to_f64(sanitation_pct_x10000),
            literacy_rate_pct: x10000_to_f64(literacy_pct_x10000),
            household_per_capita_income_brl: x10000_to_f64(income_pc_x10000),
            pib_per_capita_brl: x10000_to_f64(pib_pc_x10000),
            loa_execution_ppm: effective_loa_ppm,
            loa_execution_pct: ppm_to_pct_opt(effective_loa_ppm),
            cnes_per_100k: cnes_per_100k_x100.map(|v| (v as f64) / 100.0),
            schools_per_10k_youth: schools_per_10k_youth_x100.map(|v| (v as f64) / 100.0),
            official_provenance_coverage_pct: ppm_to_pct_opt(official_provenance_coverage_ppm),
            pncp_transparency_pct: ppm_to_pct_opt(pncp_transparency_ppm),
            cultural_sports_per_100k: cultural_sports_per_100k_x100.map(|v| (v as f64) / 100.0),
            loa_budget_basis: inputs.loa.budget_basis,
            loa_fiscal_year: inputs.loa.fiscal_year,
            worst_loa_function,
            loa_material_vital_floor_ppm: loa_report.material_vital_floor_ppm,
            loa_material_vital_alert: loa_report.material_vital_alert,
            ideb_early_years_target: ideb_early_x10000
                .map(|_| (ideb_early_target_x10 as f64) / 10.0),
            ideb_late_years_target: ideb_late_x10000
                .map(|_| (ideb_late_target_x10 as f64) / 10.0),
            ideb_anchor_basis,
            population_total: pop_total,
            population_0_17: pop_youth,
            live_births_n,
            cnes_facilities_n: inputs.cnes_count,
            school_facilities_n: inputs.school_count,
            cultural_sports_facilities_n: inputs.cultural_count,
            signals_n: inputs.blind_spot_signals_count,
            enrolled_students_basic_n,
            sus_beds_n,
            esf_teams_n,
            cnes_ambulatory_hours: x10000_to_f64(raw_val("cnes_carga_horaria_amb_h")),
            infant_mortality_smoothed_rate: infant_mortality_smoothed_x100
                .map(|v| round_2dp((v as f64) / 100.0)),
            infant_mortality_pooled_years_n,
            vital_uncertainty_hw_ppm: score.s_vital_ppm.map(|_| vital_hw_adaptive),
            epistemic_uncertainty_hw_ppm: score.s_epi_ppm.map(|_| epi_hw_adaptive),
            governance_uncertainty_hw_ppm: score.s_gov_ppm.map(|_| gov_hw_adaptive),
            low_stability_flags,
            indicator_vintages,
        },
    };

    let source_statuses: BTreeMap<String, String> = inputs
        .prov_by_source
        .iter()
        .map(|(k, v)| (k.clone(), v.status.clone()))
        .collect();

    OfficialOutcomeBundle {
        index,
        loa_authorized_brl: inputs.loa.authorized_brl,
        loa_paid_brl: inputs.loa.paid_brl,
        source_statuses,
    }
}

/// Purely informational diagnostic of proximity (`±50_000 ppm`) to administrative cutoffs
/// `500_000` and `750_000` (`CAP-46-3`); never alters `verdict_code` or triggers `AlgedonicHalt`.
fn collect_threshold_penumbra_axes(
    s_vital_ppm: Option<i64>,
    s_epi_ppm: Option<i64>,
    s_gov_ppm: Option<i64>,
) -> Vec<String> {
    const THRESHOLD_PENUMBRA_HALF_WIDTH_PPM: i64 = 50_000;
    let mut out = Vec::new();
    for (axis, val_opt) in [
        ("vital", s_vital_ppm),
        ("epistemic", s_epi_ppm),
        ("governance", s_gov_ppm),
    ] {
        let Some(v) = val_opt else {
            continue;
        };
        if (v - MODERATE_OUTCOMES_THRESHOLD_PPM).abs() <= THRESHOLD_PENUMBRA_HALF_WIDTH_PPM {
            out.push(format!("{axis}:moderate_500k"));
        }
        if (v - STRONG_OUTCOMES_THRESHOLD_PPM).abs() <= THRESHOLD_PENUMBRA_HALF_WIDTH_PPM {
            out.push(format!("{axis}:strong_750k"));
        }
    }
    out
}

pub(crate) type UfMortalityPeersMap = HashMap<String, Vec<(String, Option<i64>, i64)>>;

#[cfg(feature = "sqlite")]
pub(crate) fn load_all_uf_mortality_peers_sqlite(
    conn: &Connection,
) -> StoreResult<UfMortalityPeersMap> {
    let codd_filter = if crate::territory_repo::sqlite_territory_indicators_has_codd_tag(conn) {
        " AND COALESCE(codd_tag, 0) = 0"
    } else {
        ""
    };
    let peer_map_sql = format!(
        "SELECT t.parent_id, t.id, ranked.metric_key, ranked.metric_value_x10000
         FROM (
             SELECT territory_id, metric_key, metric_value_x10000,
                    ROW_NUMBER() OVER (
                        PARTITION BY territory_id, metric_key
                        ORDER BY reference_year DESC, id DESC
                    ) AS rn
             FROM territory_indicators
             WHERE metric_key IN ('populacao_total', 'taxa_mortalidade_infantil'){codd_filter}
         ) ranked
         JOIN territories t ON t.id = ranked.territory_id
         WHERE t.level = 'municipality'
           AND t.parent_id IS NOT NULL
           AND ranked.rn = 1"
    );
    let mut stmt = conn.prepare(&peer_map_sql)?;
    let mut by_mun: HashMap<(String, String), (Option<i64>, Option<i64>)> = HashMap::new();
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let parent_id: String = r.get(0)?;
        let tid: String = r.get(1)?;
        let mkey: String = r.get(2)?;
        let val: i64 = r.get(3)?;
        let entry = by_mun.entry((parent_id, tid)).or_insert((None, None));
        if mkey == "populacao_total" {
            entry.0 = Some((val + 5_000) / 10_000);
        } else if mkey == "taxa_mortalidade_infantil" {
            entry.1 = Some(val);
        }
    }
    let mut out: UfMortalityPeersMap = HashMap::new();
    for ((parent_id, tid), (pop_opt, mort_opt)) in by_mun {
        if let Some(mort) = mort_opt {
            out.entry(parent_id)
                .or_default()
                .push((tid, pop_opt, mort));
        }
    }
    Ok(out)
}

#[cfg(feature = "sqlite")]
pub(crate) fn load_sus_cir_hospital_context_sqlite(
    conn: &Connection,
    municipality_tid: &str,
    pop_total: Option<i64>,
) -> StoreResult<SusCirHospitalContext> {
    let tables_count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master
         WHERE type = 'table' AND name IN ('territory_meshes', 'territory_memberships')",
        [],
        |r| r.get(0),
    )?;
    if tables_count < 2 {
        return Ok(SusCirHospitalContext {
            population_total: pop_total,
            sus_cir_pactuated: false,
            cir_sus_beds_per_1k_x100: None,
        });
    }

    let mut grp_stmt = conn.prepare(
        "SELECT DISTINCT m.mesh_id, m.parent_territory_id
         FROM territory_memberships m
         JOIN territory_meshes tm ON tm.mesh_id = m.mesh_id
         WHERE m.child_territory_id = ?1
           AND (tm.mesh_id = 'sus_cir' OR tm.mesh_kind = 'sus_cir')
           AND (m.valid_to IS NULL OR m.valid_to = '')
         ORDER BY m.mesh_id ASC, m.parent_territory_id ASC",
    )?;
    let groups: Vec<(String, String)> = grp_stmt
        .query_map([municipality_tid], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    if groups.is_empty() {
        return Ok(SusCirHospitalContext {
            population_total: pop_total,
            sus_cir_pactuated: false,
            cir_sus_beds_per_1k_x100: None,
        });
    }

    let codd_filter = if crate::territory_repo::sqlite_territory_indicators_has_codd_tag(conn) {
        " AND COALESCE(codd_tag, 0) = 0"
    } else {
        ""
    };
    let latest_metric_sql = format!(
        "SELECT metric_value_x10000
         FROM territory_indicators
         WHERE territory_id = ?1 AND metric_key = ?2{codd_filter}
         ORDER BY reference_year DESC, updated_at DESC, id DESC
         LIMIT 1"
    );
    let mut metric_stmt = conn.prepare(&latest_metric_sql)?;
    let mut members_stmt = conn.prepare(
        "SELECT DISTINCT child_territory_id
         FROM territory_memberships
         WHERE mesh_id = ?1 AND parent_territory_id = ?2
           AND (valid_to IS NULL OR valid_to = '')",
    )?;

    let mut best_cir_beds_per_1k_x100: Option<i64> = None;
    for (mesh_id, parent_tid) in &groups {
        let member_ids: Vec<String> = members_stmt
            .query_map(params![mesh_id, parent_tid], |r| r.get(0))?
            .collect::<Result<Vec<_>, _>>()?;

        let mut total_cir_pop: i128 = 0;
        let mut total_cir_beds: i128 = 0;
        let mut other_members_with_beds: usize = 0;

        for mid in &member_ids {
            let m_pop = metric_stmt
                .query_row(params![mid, "populacao_total"], |r| r.get::<_, i64>(0))
                .optional()?
                .map(|v| (v + 5_000) / 10_000)
                .filter(|&p| p >= 100);
            if let Some(p) = m_pop {
                total_cir_pop += i128::from(p);
            }

            let m_beds = metric_stmt
                .query_row(params![mid, "cnes_leitos_sus"], |r| r.get::<_, i64>(0))
                .optional()?
                .or(
                    metric_stmt
                        .query_row(params![mid, "leitos_sus"], |r| r.get::<_, i64>(0))
                        .optional()?,
                )
                .map(|v| (v + 5_000) / 10_000)
                .filter(|&b| b >= 0);
            if let Some(b) = m_beds {
                total_cir_beds += i128::from(b);
                if mid != municipality_tid {
                    other_members_with_beds += 1;
                }
            }
        }

        let group_rate = if other_members_with_beds > 0 && total_cir_pop > 0 {
            i64::try_from((total_cir_beds * 100_000) / total_cir_pop).ok()
        } else {
            let parent_beds = metric_stmt
                .query_row(params![parent_tid, "cnes_leitos_sus"], |r| r.get::<_, i64>(0))
                .optional()?
                .or(
                    metric_stmt
                        .query_row(params![parent_tid, "leitos_sus"], |r| r.get::<_, i64>(0))
                        .optional()?,
                )
                .map(|v| (v + 5_000) / 10_000)
                .filter(|&b| b >= 0);
            let parent_pop = metric_stmt
                .query_row(params![parent_tid, "populacao_total"], |r| r.get::<_, i64>(0))
                .optional()?
                .map(|v| (v + 5_000) / 10_000)
                .filter(|&p| p >= 100);
            match (parent_beds, parent_pop.map(i128::from).or((total_cir_pop > 0).then_some(total_cir_pop))) {
                (Some(b), Some(p)) if p > 0 => i64::try_from((i128::from(b) * 100_000) / p).ok(),
                _ => None,
            }
        };

        if let Some(r) = group_rate {
            best_cir_beds_per_1k_x100 = Some(best_cir_beds_per_1k_x100.map_or(r, |prev| prev.max(r)));
        }
    }

    Ok(SusCirHospitalContext {
        population_total: pop_total,
        sus_cir_pactuated: true,
        cir_sus_beds_per_1k_x100: best_cir_beds_per_1k_x100,
    })
}

#[cfg(feature = "sqlite")]
pub(crate) fn compute_official_outcome_bundle(
    conn: &Connection,
    territory_id: &str,
) -> StoreResult<OfficialOutcomeBundle> {
    compute_official_outcome_bundle_with_peers(conn, territory_id, None)
}

#[cfg(feature = "sqlite")]
pub(crate) fn compute_official_outcome_bundle_with_peers(
    conn: &Connection,
    territory_id: &str,
    peer_map: Option<&UfMortalityPeersMap>,
) -> StoreResult<OfficialOutcomeBundle> {
    let (indicator_chain, prov_and_loa_tid) =
        resolve_territory_indicator_chain(conn, territory_id)?;

    let raw_indicators = load_territory_official_indicators(conn, &indicator_chain)?;

    // LOA execution for the latest available fiscal year in the municipality
    let loa = load_latest_loa_execution(conn, &prov_and_loa_tid)?;

    let amendments_row: Option<(i64, i64)> = conn
        .query_row(
            "SELECT fiscal_year, COALESCE(SUM(allocated_cents), 0)
             FROM parliamentary_amendments
             WHERE territory_id = ?1
             GROUP BY fiscal_year
             ORDER BY fiscal_year DESC
             LIMIT 1",
            [&prov_and_loa_tid],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (amendments_latest_fy, amendments_allocated_cents) = match amendments_row {
        Some((fy, cents)) => (Some(fy), Some(cents)),
        None => (None, None),
    };

    // Official source provenance counts and per-source details (Zero Synthetic Data Policy)
    let prov = load_territory_provenance_counts(conn, &prov_and_loa_tid)?;
    let prov_by_source = load_territory_provenance_by_source(conn, &prov_and_loa_tid)?;
    let (cnes_count, school_count, cultural_count) =
        load_facility_counts_by_surface(conn, territory_id)?;

    let (signals_count, facilities_count): (i64, i64) = conn.query_row(
        "WITH RECURSIVE territory_subtree(id, depth) AS (
            SELECT id, 0 FROM territories WHERE id = ?1
            UNION ALL
            SELECT t.id, s.depth + 1 FROM territories t JOIN territory_subtree s ON t.parent_id = s.id WHERE s.depth < 16
         )
         SELECT
            (SELECT COUNT(*) FROM algedonic_signals WHERE territory_id IN (SELECT id FROM territory_subtree)),
            (SELECT COUNT(*) FROM public_facilities WHERE territory_id IN (SELECT id FROM territory_subtree))",
        [&prov_and_loa_tid],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;

    let pop_total_x10000 = raw_indicators.get("populacao_total").map(|r| r.value_x10000);
    let (axis_b_ingested, axis_b_truncated): (i64, i64) = conn.query_row(
        "SELECT
            COALESCE(SUM(CASE WHEN status IN ('ingested', 'measured_zero') THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN COALESCE(is_truncated, 0) != 0 THEN 1 ELSE 0 END), 0)
         FROM territory_data_provenance
         WHERE territory_id = ?1 AND axis_code = 'B'",
        [&prov_and_loa_tid],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;

    let codd_filter = if crate::territory_repo::sqlite_territory_indicators_has_codd_tag(conn) {
        " AND COALESCE(codd_tag, 0) = 0"
    } else {
        ""
    };
    let mort_sql = format!(
        "SELECT metric_key, metric_value_x10000, reference_year
         FROM territory_indicators
         WHERE territory_id = ?1
           AND metric_key IN ('taxa_mortalidade_infantil', 'sinasc_nascidos_vivos', 'nascidos_vivos', 'registro_civil_nascidos_vivos'){codd_filter}
         ORDER BY reference_year DESC, updated_at DESC, id DESC"
    );
    let mut mort_stmt = conn.prepare(&mort_sql)?;
    let mort_rows: Vec<(String, i64, i64)> = mort_stmt
        .query_map([&prov_and_loa_tid], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mortality_multiyear_series = extract_mortality_multiyear_series(&mort_rows);

    let uf_parent_opt: Option<String> = conn
        .query_row(
            "SELECT parent_id FROM territories WHERE id = ?1",
            [&prov_and_loa_tid],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    let target_pop = pop_total_x10000.map(|v| (v + 5_000) / 10_000).filter(|&p| p > 0);
    let peer_prior_infant_mortality_x100 = if let Some(ref uf_tid) = uf_parent_opt
        && mortality_multiyear_series.len() >= 3
    {
        if let Some(pm) = peer_map {
            let peer_rows: Vec<(Option<i64>, i64)> = pm
                .get(uf_tid)
                .map(|v| {
                    v.iter()
                        .filter(|(tid, _, _)| tid != &prov_and_loa_tid)
                        .map(|&(_, pop, mort)| (pop, mort))
                        .collect()
                })
                .unwrap_or_default();
            select_peer_mortality_prior_x100(target_pop, &peer_rows)
        } else {
            let peer_sql = format!(
                "SELECT
                    (SELECT ti_pop.metric_value_x10000 FROM territory_indicators ti_pop
                     WHERE ti_pop.territory_id = t.id AND ti_pop.metric_key = 'populacao_total'{codd_filter}
                     ORDER BY ti_pop.reference_year DESC, ti_pop.id DESC LIMIT 1) AS pop_x10000,
                    (SELECT ti_m.metric_value_x10000 FROM territory_indicators ti_m
                     WHERE ti_m.territory_id = t.id AND ti_m.metric_key = 'taxa_mortalidade_infantil'{codd_filter}
                     ORDER BY ti_m.reference_year DESC, ti_m.id DESC LIMIT 1) AS mort_x10000
                 FROM territories t
                 WHERE t.parent_id = ?1 AND t.level = 'municipality' AND t.id != ?2"
            );
            let mut peer_stmt = conn.prepare(&peer_sql)?;
            let peer_rows: Vec<(Option<i64>, i64)> = peer_stmt
                .query_map(params![uf_tid, &prov_and_loa_tid], |r| {
                    let p_opt: Option<i64> = r.get(0)?;
                    let m_opt: Option<i64> = r.get(1)?;
                    Ok((p_opt.map(|p| (p + 5_000) / 10_000), m_opt))
                })?
                .filter_map(|res| match res {
                    Ok((p, Some(m))) => Some(Ok((p, m))),
                    Ok((_, None)) => None,
                    Err(e) => Some(Err(e)),
                })
                .collect::<Result<Vec<_>, _>>()?;
            select_peer_mortality_prior_x100(target_pop, &peer_rows)
        }
    } else {
        None
    };

    let cir_ctx = load_sus_cir_hospital_context_sqlite(conn, &prov_and_loa_tid, target_pop)?;

    Ok(assemble_official_outcome_bundle_with_cir(
        OfficialBundleInputs {
            raw_indicators,
            loa,
            amendments_latest_fy,
            amendments_allocated_cents,
            prov,
            prov_by_source,
            cnes_count,
            school_count,
            cultural_count,
            blind_spot_signals_count: signals_count,
            blind_spot_facilities_count: facilities_count,
            blind_spot_pop_total_x10000: pop_total_x10000,
            blind_spot_axis_b_ingested: axis_b_ingested,
            blind_spot_axis_b_truncated: axis_b_truncated,
            mortality_multiyear_series,
            peer_prior_infant_mortality_x100,
        },
        &cir_ctx,
    ))
}

#[cfg(feature = "sqlite")]
pub fn evaluate_official_outcome_index(
    conn: &Connection,
    territory_id: Option<&str>,
) -> StoreResult<Option<OfficialOutcomeIndexOut>> {
    evaluate_official_outcome_index_with_peers(conn, territory_id, None)
}

#[cfg(feature = "sqlite")]
pub(crate) fn evaluate_official_outcome_index_with_peers(
    conn: &Connection,
    territory_id: Option<&str>,
    peer_map: Option<&UfMortalityPeersMap>,
) -> StoreResult<Option<OfficialOutcomeIndexOut>> {
    let Some(tid) = territory_id.filter(|s| !s.trim().is_empty()) else {
        return Ok(None);
    };
    let exists: Option<String> = conn
        .query_row("SELECT id FROM territories WHERE id = ?1", [tid], |r| {
            r.get(0)
        })
        .optional()?;
    if exists.is_none() {
        return Ok(None);
    }
    Ok(Some(
        compute_official_outcome_bundle_with_peers(conn, tid, peer_map)?.index,
    ))
}

fn build_territorial_equity_context(
    raw: &BTreeMap<String, RawIndicatorValue>,
) -> Option<TerritorialEquityContextOut> {
    let val = |k: &str| raw.get(k).map(|r| r.value_x10000);
    let to_ratio_opt = |k: &str| val(k).map(|v| round_2dp((v as f64) / 10_000.0));
    let to_count_opt = |k: &str| val(k).map(|v| (v + 5_000) / 10_000);
    let adh_gini = val("adh_gini").map(|v| ((v as f64) / 10_000.0 * 1000.0).round() / 1000.0);
    let adh_idhm = val("adh_idhm").map(|v| ((v as f64) / 10_000.0 * 1000.0).round() / 1000.0);
    let quilombola_population_n = to_count_opt("populacao_quilombola");
    let quilombola_population_pct = to_ratio_opt("populacao_quilombola_pct");
    let indigenous_population_n = to_count_opt("populacao_indigena");
    let indigenous_population_pct = to_ratio_opt("populacao_indigena_pct");
    let favelas_urban_communities_n = to_count_opt("favelas_comunidades_urbanas_qtd");
    let mte_dirty_list_employers_n = to_count_opt("mte_lista_suja_empregadores_total");
    let mte_rescued_workers_n = to_count_opt("mte_lista_suja_trabalhadores_resgatados");
    let elected_women_pct = to_ratio_opt("tse_eleitos_mulheres_pct");
    let elected_black_indigenous_pct = to_ratio_opt("tse_eleitos_negros_indigenas_pct");
    let pj_donors_hhi_10000 = to_count_opt("tse_doadores_pj_hhi").map(|h| h.clamp(0, 10_000));

    let any_present = adh_gini.is_some()
        || adh_idhm.is_some()
        || quilombola_population_n.is_some()
        || quilombola_population_pct.is_some()
        || indigenous_population_n.is_some()
        || indigenous_population_pct.is_some()
        || favelas_urban_communities_n.is_some()
        || mte_dirty_list_employers_n.is_some()
        || mte_rescued_workers_n.is_some()
        || elected_women_pct.is_some()
        || elected_black_indigenous_pct.is_some()
        || pj_donors_hhi_10000.is_some();
    if !any_present {
        return None;
    }

    let mut markers = Vec::new();
    if quilombola_population_n.is_some_and(|n| n > 0) {
        markers.push(String::from("populacao_quilombola_presente"));
    }
    if indigenous_population_n.is_some_and(|n| n > 0) {
        markers.push(String::from("populacao_indigena_presente"));
    }
    if favelas_urban_communities_n.is_some_and(|n| n > 0) {
        markers.push(String::from("favelas_comunidades_urbanas_presentes"));
    }
    if adh_gini.is_some_and(|g| g >= 0.55) {
        markers.push(String::from("alta_desigualdade_gini_ge_0_55"));
    }
    if adh_idhm.is_some_and(|i| i < 0.60) {
        markers.push(String::from("idhm_baixo_lt_0_60"));
    }
    if mte_dirty_list_employers_n.is_some_and(|e| e > 0)
        || mte_rescued_workers_n.is_some_and(|w| w > 0)
    {
        markers.push(String::from("mte_lista_suja_autuacoes"));
    }

    Some(TerritorialEquityContextOut {
        adh_gini,
        adh_idhm,
        quilombola_population_n,
        quilombola_population_pct,
        indigenous_population_n,
        indigenous_population_pct,
        favelas_urban_communities_n,
        mte_dirty_list_employers_n,
        mte_rescued_workers_n,
        elected_women_pct,
        elected_black_indigenous_pct,
        pj_donors_hhi_10000,
        equity_attention_markers: markers,
    })
}

fn enrich_blind_spot_with_equity(
    blind_spot: Option<EpistemicBlindSpotOut>,
    equity: Option<&TerritorialEquityContextOut>,
) -> Option<EpistemicBlindSpotOut> {
    let mut bs = blind_spot?;
    let Some(eq) = equity else {
        return Some(bs);
    };
    if eq.equity_attention_markers.is_empty() {
        return Some(bs);
    }
    let extra = eq.equity_attention_markers.len() as u64;
    bs.official_vulnerability_markers = bs.official_vulnerability_markers.saturating_add(extra);
    let vuln_i64 = i64::try_from(bs.official_vulnerability_markers).unwrap_or(i64::MAX);
    bs.structural_vulnerability_lower_bound = vuln_i64;
    bs.chao2_total_lower_bound = vuln_i64;
    if bs.signals_count == 0 {
        bs.warning = true;
        if bs.reason_code == "none" {
            bs.reason_code = String::from("equity_vulnerability_zero_signals_blind_spot");
            bs.label = String::from("Alerta de Ponto Cego Socioespacial (Zero Sinais Cívicos)");
        }
        bs.unobserved_lower_bound = vuln_i64.max(1);
        let markers_str = eq.equity_attention_markers.join(", ");
        bs.detail = format!(
            "{} Marcadores de equidade/vulnerabilidade territorial ({extra}): {markers_str}.",
            bs.detail
        );
    }
    Some(bs)
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;

    #[test]
    fn loa_rreo_without_dca_uses_liquidated_and_prefers_closed_year_over_provisional() {
        let conn = Connection::open_in_memory().expect("mem sqlite");
        conn.execute_batch(
            "CREATE TABLE territories (id TEXT PRIMARY KEY, parent_id TEXT, name TEXT, level TEXT);
             CREATE TABLE territory_indicators (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                territory_id TEXT, metric_key TEXT, metric_value_x10000 INTEGER,
                reference_year INTEGER, is_provisional INTEGER, reference_period TEXT, updated_at TEXT
             );
             CREATE TABLE budget_execution_loa (
                territory_id TEXT, policy_domain_code TEXT, fiscal_year INTEGER,
                loa_function_code TEXT, authorized_cents INTEGER, paid_cents INTEGER,
                liquidated_cents INTEGER DEFAULT 0, budget_basis TEXT DEFAULT 'dca_committed',
                is_provisional INTEGER DEFAULT 0
             );
             CREATE TABLE parliamentary_amendments (territory_id TEXT, fiscal_year INTEGER, allocated_cents INTEGER);
             CREATE TABLE territory_data_provenance (territory_id TEXT, source_code TEXT, status TEXT, axis_code TEXT, is_truncated INTEGER DEFAULT 0, is_provisional INTEGER DEFAULT 0);
             CREATE TABLE public_facilities (id TEXT, territory_id TEXT, facility_type TEXT);
             CREATE TABLE algedonic_signals (id TEXT, territory_id TEXT);
             INSERT INTO territories VALUES ('br-pe-mun', 'br-pe', 'Mun Teste', 'municipality');
             INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, reference_year, is_provisional, reference_period, updated_at) VALUES
                ('br-pe-mun', 'capag_rcl_brl', 1000000000, 2023, 0, '2023', '2026-01-01T00:00:00Z'),
                ('br-pe-mun', 'transferencias_correntes_brl', 400000000, 2025, 0, '2025', '2026-01-01T00:00:00Z');
             INSERT INTO budget_execution_loa (territory_id, policy_domain_code, fiscal_year, loa_function_code, authorized_cents, paid_cents, liquidated_cents, budget_basis, is_provisional) VALUES
                ('br-pe-mun', 'saude', 2025, '10', 10000000, 0, 8500000, 'loa_authorized', 0),
                ('br-pe-mun', 'saude', 2026, '10', 10000000, 0, 1200000, 'loa_authorized', 1);",
        )
        .expect("seed sql");

        let idx = evaluate_official_outcome_index(&conn, Some("br-pe-mun"))
            .expect("eval ok")
            .expect("eval some");
        // Prefers closed 2025 (with 85% liquidated fallback) over provisional 2026-B1!
        assert_eq!(idx.indicators.loa_fiscal_year, Some(2025));
        assert_eq!(idx.indicators.loa_budget_basis.as_deref(), Some("loa_authorized_liquidated"));
        assert_eq!(idx.indicators.loa_execution_ppm, Some(850_000));
        assert_eq!(idx.s_gov_ppm, Some(850_000));
        assert!(!idx.olc_calibrated);
        let fs = idx.fiscal_solvency.expect("fiscal solvency");
        assert!(fs.mixed_fiscal_vintages);
        assert_eq!(fs.capag_rcl_reference_year, Some(2023));
        assert_eq!(fs.transfers_reference_year, Some(2025));

        // If only provisional B1 exists, do not collapse s_gov_ppm to 0% / critical_outcomes
        conn.execute("DELETE FROM budget_execution_loa WHERE fiscal_year = 2025", [])
            .unwrap();
        let idx_prov = evaluate_official_outcome_index(&conn, Some("br-pe-mun"))
            .expect("eval prov ok")
            .expect("eval prov some");
        assert_eq!(idx_prov.indicators.loa_fiscal_year, Some(2026));
        assert_eq!(idx_prov.s_gov_ppm, None);

        // Billion-scale (> R$ 100 bi = 10^13 cents) without overflow + unexecuted RREO A-mark row ignored
        let sp_scale = summarize_loa_execution_rows(
            2025,
            vec![
                (String::from("10"), 6_000_000_000_000, 0, 5_100_000_000_000, String::from("loa_authorized"), false),
                (String::from("12"), 6_000_000_000_000, 5_100_000_000_000, 5_100_000_000_000, String::from("dca_committed"), false),
                (String::from("10"), 1_000_000, 0, 0, String::from("loa_authorized"), false),
            ],
        );
        assert_eq!(sp_scale.total_execution_ppm, Some(850_000));
        assert_eq!(sp_scale.functions.len(), 2);
        assert_eq!(sp_scale.functions[0].3, "loa_authorized_liquidated");
        assert_eq!(sp_scale.functions[1].3, "dca_committed");

        // Mixed rows in the same function (`loa_authorized` + `dca_committed`) are flagged `"mixed_basis"`
        let mixed_fn = summarize_loa_execution_rows(
            2025,
            vec![
                (String::from("10"), 6_000_000_000_000, 0, 5_100_000_000_000, String::from("loa_authorized"), false),
                (String::from("10"), 6_000_000_000_000, 5_100_000_000_000, 5_100_000_000_000, String::from("dca_committed"), false),
            ],
        );
        assert_eq!(mixed_fn.total_execution_ppm, Some(850_000));
        assert_eq!(mixed_fn.functions[0].3, "mixed_basis");

        // `build_epistemic_blind_spot_from_counts` must not mix `signals_count` into marker scaling (`DEC-079`).
        let prov_ok = ProvenanceCounts {
            entity_omissions_verified: 1,
            ..Default::default()
        };
        let score_ok = OfficialOutcomeScore {
            base_outcome_ppm: Some(idx.base_outcome_ppm.unwrap_or(800_000)),
            opacity_penalty_ppm: idx.opacity_penalty_ppm,
            final_score_ppm: idx.final_score_ppm,
            audited_metrics_count: idx.audited_metrics_count,
            not_audited_sources_count: idx.not_audited_sources_count,
            opacity_alert: idx.opacity_alert,
            verdict_code: "moderate_outcomes",
            binding_axis: Some("vital"),
            binding_axis_inconclusive: idx.binding_axis_inconclusive,
            olc_calibrated: idx.olc_calibrated,
            s_vital_ppm: idx.s_vital_ppm,
            s_epi_ppm: idx.s_epi_ppm,
            s_gov_ppm: idx.s_gov_ppm,
            provenance_coverage_ppm: Some(900_000),
            vital_shortfall_ppm: idx.vital_shortfall_ppm,
            epistemic_shortfall_ppm: idx.epistemic_shortfall_ppm,
            governance_shortfall_ppm: idx.governance_shortfall_ppm,
            critical_vital_alert: true,
            capacity_support_needed: false,
        };
        let bs = build_epistemic_blind_spot_from_counts(
            25,
            100,
            Some(500_000_000),
            1,
            0,
            &score_ok,
            &prov_ok,
        )
        .expect("blind spot");
        assert!(!bs.warning);
        assert_eq!(bs.official_vulnerability_markers, 3);
        assert_eq!(bs.structural_vulnerability_lower_bound, 3);
        assert_eq!(bs.chao2_total_lower_bound, 3);

        // `CAP-46-3`: diagnostic penumbra ±50_000 ppm around 500k and 750k (without altering verdict)
        let penumbra = collect_threshold_penumbra_axes(Some(490_000), Some(900_000), Some(760_000));
        assert_eq!(
            penumbra,
            vec![
                String::from("vital:moderate_500k"),
                String::from("governance:strong_750k"),
            ]
        );
        let far = collect_threshold_penumbra_axes(Some(200_000), Some(900_000), Some(620_000));
        assert!(far.is_empty());
    }

    #[test]
    fn facility_counts_exclude_paralisada_and_extinta_schools_while_keeping_legacy_json() {
        let conn = rusqlite::Connection::open_in_memory().expect("in-memory sqlite");
        conn.execute_batch(
            "CREATE TABLE territories (id TEXT PRIMARY KEY, parent_id TEXT);
             CREATE TABLE public_facilities (id TEXT PRIMARY KEY, territory_id TEXT, facility_type TEXT, metadata_json TEXT);
             INSERT INTO territories (id, parent_id) VALUES ('t1', NULL);
             INSERT INTO public_facilities VALUES
               ('s1', 't1', 'school', '{\"operational_status\":\"ativa\"}'),
               ('s2', 't1', 'daycare', '{}'),
               ('s3', 't1', 'school', '{\"operational_status\":\"paralisada\"}'),
               ('s4', 't1', 'daycare', '{\"operational_status\":\"extinta\"}'),
               ('u1', 't1', 'ubs', '{\"operational_status\":\"extinta\"}'),
               ('c1', 't1', 'cultural_space', '{}');",
        )
        .expect("seed");
        let (health, schools, cultural) = load_facility_counts_by_surface(&conn, "t1").expect("counts");
        assert_eq!(health, 1);
        assert_eq!(schools, 2, "only ativa + legacy empty metadata schools must be counted");
        assert_eq!(cultural, 1);
    }

    #[test]
    fn build_fiscal_solvency_exposes_rgf_dca_without_capag_and_flags_mixed_vintages() {
        let mut raw = BTreeMap::new();
        raw.insert(
            String::from("rgf_despesa_pessoal_rcl_pct"),
            RawIndicatorValue {
                value_x10000: 482_500,
                reference_year: 2024,
                is_provisional: false,
                reference_period: None,
            },
        );
        raw.insert(
            String::from("siconfi_dca_caixa_equivalentes_brl"),
            RawIndicatorValue {
                value_x10000: 15_000_000_000,
                reference_year: 2025,
                is_provisional: false,
                reference_period: None,
            },
        );
        let solv = build_fiscal_solvency(&raw, None, None).expect("rgf/dca without capag");
        assert_eq!(solv.capag_grade, None);
        assert_eq!(solv.rgf_personnel_expense_rcl_pct, Some(48.25));
        assert_eq!(solv.siconfi_dca_cash_equivalents_brl, Some(1_500_000.0));
        assert!(solv.mixed_fiscal_vintages);
    }

    #[test]
    fn empirical_bayes_pools_small_births_and_scales_adaptive_hw() {
        assert_eq!(
            empirical_bayes_infant_mortality_x100(&[(1500, 40), (1200, 40)], Some(1000), 100),
            None,
            "requires at least 3 annual observations"
        );
        // 3 years x 40 births = 120 births @ avg 2000 (20.0/1k), shrunk toward peer prior 1000 (10.0/1k, w=100)
        // (1000*100 + 2000*120) / 220 = 340_000 / 220 = 1545
        assert_eq!(
            empirical_bayes_infant_mortality_x100(
                &[(2000, 40), (2000, 40), (2000, 40)],
                Some(1000),
                100
            ),
            Some(1545)
        );

        let small_bundle = assemble_official_outcome_bundle(OfficialBundleInputs {
            raw_indicators: BTreeMap::from([
                (
                    String::from("populacao_total"),
                    RawIndicatorValue {
                        value_x10000: 30_000_000, // 3_000 hab
                        reference_year: 2024,
                        is_provisional: false,
                        reference_period: None,
                    },
                ),
                (
                    String::from("sinasc_nascidos_vivos"),
                    RawIndicatorValue {
                        value_x10000: 400_000, // 40 nascidos vivos (< 100)
                        reference_year: 2024,
                        is_provisional: false,
                        reference_period: None,
                    },
                ),
                (
                    String::from("taxa_mortalidade_infantil"),
                    RawIndicatorValue {
                        value_x10000: 250_000, // 25.00
                        reference_year: 2024,
                        is_provisional: false,
                        reference_period: None,
                    },
                ),
            ]),
            mortality_multiyear_series: vec![(2000, 40), (1600, 40), (1400, 40)],
            peer_prior_infant_mortality_x100: Some(1000),
            ..Default::default()
        });
        assert!(small_bundle.index.s_vital_ppm.is_some());
        assert_eq!(small_bundle.index.indicators.infant_mortality_pooled_years_n, Some(3));
        assert!(small_bundle.index.indicators.infant_mortality_smoothed_rate.is_some());
        assert!(
            small_bundle
                .index
                .indicators
                .vital_uncertainty_hw_ppm
                .is_some_and(|hw| hw > 50_000)
        );

        let large_bundle = assemble_official_outcome_bundle(OfficialBundleInputs {
            raw_indicators: BTreeMap::from([(
                String::from("populacao_total"),
                RawIndicatorValue {
                    value_x10000: 2_500_000_000, // 250_000 hab
                    reference_year: 2024,
                    is_provisional: false,
                    reference_period: None,
                },
            ),
            (
                String::from("saneamento_adequado_pct"),
                RawIndicatorValue {
                    value_x10000: 850_000,
                    reference_year: 2024,
                    is_provisional: false,
                    reference_period: None,
                },
            )]),
            ..Default::default()
        });
        assert!(
            large_bundle
                .index
                .indicators
                .vital_uncertainty_hw_ppm
                .is_some_and(|hw| hw < 50_000)
        );
    }

    #[test]
    fn mandatory_fpm_fundeb_45pct_with_1pct_emendas_pix_never_triggers_discretionary_alert() {
        let mut raw = BTreeMap::new();
        raw.insert(
            String::from("capag_rcl_brl"),
            RawIndicatorValue {
                value_x10000: 1_000_000_000_000, // R$ 100M
                reference_year: 2025,
                is_provisional: false,
                reference_period: None,
            },
        );
        raw.insert(
            String::from("tesouro_fpm_transferido_brl"),
            RawIndicatorValue {
                value_x10000: 300_000_000_000, // R$ 30M (30% RCL)
                reference_year: 2025,
                is_provisional: false,
                reference_period: None,
            },
        );
        raw.insert(
            String::from("tesouro_fundeb_transferido_brl"),
            RawIndicatorValue {
                value_x10000: 150_000_000_000, // R$ 15M (15% RCL -> 45% mandatory)
                reference_year: 2025,
                is_provisional: false,
                reference_period: None,
            },
        );
        raw.insert(
            String::from("emendas_cgu_transf_especial_pago_brl"),
            RawIndicatorValue {
                value_x10000: 10_000_000_000, // R$ 1M (1% RCL Emendas Pix)
                reference_year: 2025,
                is_provisional: false,
                reference_period: None,
            },
        );
        let fs = build_fiscal_solvency(&raw, Some(2025), Some(100_000_000)).expect("solvency");
        assert_eq!(fs.constitutional_transfers_to_rcl_pct, Some(45.0));
        assert_eq!(fs.emendas_pix_to_rcl_pct, Some(1.0));
        assert!(!fs.soft_budget_dependency_alert);
    }

    #[test]
    fn territorial_equity_triggers_blind_spot_attention_without_mutating_triad() {
        let mut base = BTreeMap::new();
        base.insert(
            String::from("populacao_total"),
            RawIndicatorValue {
                value_x10000: 250_000_000,
                reference_year: 2022,
                is_provisional: false,
                reference_period: None,
            },
        );
        base.insert(
            String::from("taxa_mortalidade_infantil"),
            RawIndicatorValue {
                value_x10000: 120_000,
                reference_year: 2024,
                is_provisional: false,
                reference_period: None,
            },
        );
        base.insert(
            String::from("ideb_anos_iniciais"),
            RawIndicatorValue {
                value_x10000: 62_000,
                reference_year: 2023,
                is_provisional: false,
                reference_period: None,
            },
        );

        let mut with_equity = base.clone();
        with_equity.insert(
            String::from("populacao_quilombola"),
            RawIndicatorValue {
                value_x10000: 12_500_000, // 1250 pessoas
                reference_year: 2022,
                is_provisional: false,
                reference_period: None,
            },
        );
        with_equity.insert(
            String::from("adh_idhm"),
            RawIndicatorValue {
                value_x10000: 5_400, // 0.54
                reference_year: 2010,
                is_provisional: false,
                reference_period: None,
            },
        );
        with_equity.insert(
            String::from("tse_eleitos_mulheres_pct"),
            RawIndicatorValue {
                value_x10000: 333_333, // 33.33%
                reference_year: 2024,
                is_provisional: false,
                reference_period: None,
            },
        );

        let mk_inputs = |raw| OfficialBundleInputs {
            raw_indicators: raw,
            cnes_count: 10,
            school_count: 12,
            cultural_count: 4,
            blind_spot_signals_count: 0,
            blind_spot_facilities_count: 20,
            blind_spot_pop_total_x10000: Some(250_000_000),
            blind_spot_axis_b_ingested: 1,
            blind_spot_axis_b_truncated: 0,
            ..Default::default()
        };

        let baseline = assemble_official_outcome_bundle(mk_inputs(base));
        let enriched = assemble_official_outcome_bundle(mk_inputs(with_equity));

        assert_eq!(baseline.index.s_vital_ppm, enriched.index.s_vital_ppm);
        assert_eq!(baseline.index.s_epi_ppm, enriched.index.s_epi_ppm);
        assert_eq!(baseline.index.s_gov_ppm, enriched.index.s_gov_ppm);
        assert_eq!(baseline.index.final_score_ppm, enriched.index.final_score_ppm);

        let eq = enriched
            .index
            .territorial_equity
            .as_ref()
            .expect("territorial_equity populated");
        assert_eq!(eq.quilombola_population_n, Some(1250));
        assert_eq!(eq.adh_idhm, Some(0.54));
        assert_eq!(eq.elected_women_pct, Some(33.33));
        assert!(eq.equity_attention_markers.contains(&String::from("populacao_quilombola_presente")));
        assert!(eq.equity_attention_markers.contains(&String::from("idhm_baixo_lt_0_60")));

        let bs = enriched
            .index
            .epistemic_blind_spot
            .as_ref()
            .expect("blind spot present");
        assert!(bs.warning);
        assert!(bs.official_vulnerability_markers >= 2);
        assert_eq!(bs.reason_code, "equity_vulnerability_zero_signals_blind_spot");
    }

    #[test]
    fn p0_pending_connectors_never_trigger_capacity_support_needed_without_small_mun_loa_delay() {
        let mut raw = BTreeMap::new();
        raw.insert(
            String::from("populacao_total"),
            RawIndicatorValue {
                value_x10000: 15_000_000_000, // 1.5M hab
                reference_year: 2024,
                is_provisional: false,
                reference_period: None,
            },
        );
        let big_city = assemble_official_outcome_bundle(OfficialBundleInputs {
            raw_indicators: raw,
            prov: ProvenanceCounts {
                ingested_sources: 5,
                pending_connectors: 4,
                ..Default::default()
            },
            ..Default::default()
        });
        assert_eq!(big_city.index.pending_connectors, 4);
        assert!(!big_city.index.capacity_support_needed);

        let mut small_raw = BTreeMap::new();
        small_raw.insert(
            String::from("populacao_total"),
            RawIndicatorValue {
                value_x10000: 120_000_000, // 12k hab (< 20k)
                reference_year: 2024,
                is_provisional: false,
                reference_period: None,
            },
        );
        let mut prov_by_source = BTreeMap::new();
        prov_by_source.insert(
            String::from("siconfi_loa"),
            SourceProvenanceInfo {
                status: String::from("source_unavailable"),
                is_truncated: false,
                is_provisional: false,
            },
        );
        let small_city = assemble_official_outcome_bundle(OfficialBundleInputs {
            raw_indicators: small_raw,
            prov_by_source,
            ..Default::default()
        });
        assert!(small_city.index.capacity_support_needed);
    }

    #[test]
    fn prov_denom_includes_unavailable_and_truncated_sources_avoiding_false_100_pct() {
        let mut prov_by_source = BTreeMap::new();
        prov_by_source.insert(
            String::from("cnes_datasus"),
            SourceProvenanceInfo {
                status: String::from("ingested"),
                is_truncated: true,
                is_provisional: false,
            },
        );
        let bundle = assemble_official_outcome_bundle(OfficialBundleInputs {
            prov: ProvenanceCounts {
                ingested_sources: 3, // 2 non-truncated + 1 truncated
                unavailable_sources: 2,
                ..Default::default()
            },
            prov_by_source,
            ..Default::default()
        });
        // audited_ok = 3 - 1 = 2; prov_denom = 3 + 2 = 5 -> 40.0%, NOT 100%!
        assert_eq!(bundle.index.indicators.official_provenance_coverage_pct, Some(40.0));
    }

    #[test]
    fn small_municipality_lt_20k_with_zero_local_beds_hydrates_sus_cir_context() {
        let conn = Connection::open_in_memory().expect("mem sqlite");
        crate::db::init_schema(&conn).expect("init schema");
        conn.execute_batch(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
                ('br', NULL, 'country', 'Brasil', '76', '2026-01-01T00:00:00Z'),
                ('br-pe', 'br', 'state', 'Pernambuco', '26', '2026-01-01T00:00:00Z'),
                ('br-pe-small-cir', 'br-pe', 'municipality', 'Ingazeira', '2607109', '2026-01-01T00:00:00Z'),
                ('br-pe-polo-cir', 'br-pe', 'municipality', 'Afogados da Ingazeira', '2600104', '2026-01-01T00:00:00Z'),
                ('cir-pe-10', NULL, 'health_region', 'X GERES - Afogados', '26010', '2026-01-01T00:00:00Z');
             INSERT INTO territory_meshes (mesh_id, mesh_kind, vintage_year, valid_from, is_exact_partition, source_name, created_at) VALUES
                ('sus_cir', 'sus_cir', 2025, '2025-01-01', 0, 'DATASUS CIR', '2026-01-01T00:00:00Z');
             INSERT INTO territory_memberships (mesh_id, parent_territory_id, child_territory_id, valid_from) VALUES
                ('sus_cir', 'cir-pe-10', 'br-pe-small-cir', '2025-01-01'),
                ('sus_cir', 'cir-pe-10', 'br-pe-polo-cir', '2025-01-01');
             INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at) VALUES
                ('br-pe-small-cir', 'populacao_total', 50000000, 'hab', 2024, 'IBGE', '2026-01-01T00:00:00Z'),
                ('br-pe-small-cir', 'cnes_leitos_sus', 0, 'leitos', 2025, 'CNES', '2026-01-01T00:00:00Z'),
                ('br-pe-small-cir', 'saneamento_adequado_pct', 850000, '%', 2024, 'SNIS', '2026-01-01T00:00:00Z'),
                ('br-pe-polo-cir', 'populacao_total', 350000000, 'hab', 2024, 'IBGE', '2026-01-01T00:00:00Z'),
                ('br-pe-polo-cir', 'cnes_leitos_sus', 1000000, 'leitos', 2025, 'CNES', '2026-01-01T00:00:00Z');",
        )
        .expect("seed sus_cir");

        let idx = evaluate_official_outcome_index(&conn, Some("br-pe-small-cir"))
            .expect("eval ok")
            .expect("eval some");
        assert!(
            !idx.critical_vital_alert,
            "<20k hab with 0 local beds covered by pactuated sus_cir (100 beds / 40k pop = 2.50/1k) must NOT trigger critical vital collapse"
        );
        assert!(
            idx.s_vital_ppm.is_some_and(|v| v >= 800_000),
            "expected healthy regionalized vital score, got {:?}",
            idx.s_vital_ppm
        );
    }
}
