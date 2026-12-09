//! Versioned, fail-closed analytical policy parameters (`policy_param_epoch` §8.2).
//!
//! Pure `#![no_std]` + `alloc`, zero external dependencies, zero floating-point arithmetic.
//! Constitutional invariants (`STEWARDSHIP_MAX_SINGLE_FUNDER_PPM`, LGPD/k-anonymity floors,
//! and FROST 12-of-20 quorum rules) are enforced as non-relaxable bounds or kept immutable.

use alloc::format;
use alloc::string::{String, ToString};
use core::fmt;

use crate::capital::{
    DEFAULT_S3STAR_SPOT_CHECK_RATE_PPM, HIGH_AMENDMENT_RATIO_PPM,
    HIGH_DISCRETIONARY_AMENDMENT_RCL_PPM, HIGH_ELECTORAL_HHI_10000, HIGH_PAID_RATIO_PPM,
    HIGH_VALUE_SILENCE_CENTS, HUB_CAPTURE_ALERT_PPM, MIN_CONTRACTS_FOR_CONCENTRATION,
    MIN_HIGH_VALUE_SILENCE_CENTS, REGULATOR_PARALLEL_GATE_MIN_S3_DIVERGENCES,
    REGULATOR_PARALLEL_GATE_SLA_DAYS,
};
use crate::regional::{
    BASE_COLLAPSE_ENTITY_PPM, BASE_COLLAPSE_TERRITORY_PPM, BOUNDARY_FLOOR_PPM,
    COVERAGE_KNOWN_FLOOR_PPM, COVERAGE_TAIL_FLOOR_PPM, HUB_DEPENDENCY_ENTER_PPM,
    INTERIOR_FLOOR_PPM, INTERSECTIONAL_MIN_EVENTS, INTERSECTIONAL_MIN_POPULATION,
    POP_EXPOSURE_ENTER_PPM, POP_EXPOSURE_EXIT_PPM, PROVISIONAL_MANIFEST_MARGIN_PPM,
    RCL_TIER_3K_CENTS, RCL_TIER_5K_CENTS, RCL_TIER_8K_CENTS, SIMPSON_THRESHOLD_PPM,
};
use crate::reputation::{
    ADAPTIVE_HW_MAX_PPM, ADAPTIVE_HW_MIN_PPM, ADAPTIVE_HW_NUMERATOR_PPM, BOUNDARY_THRESHOLD_PPM,
    CNES_AMBULATORY_HOURS_TARGET_PER_10K_X100, CNES_TARGET_PER_100K_X100,
    CULTURAL_SPORTS_TARGET_PER_100K_X100, DEFAULT_MIN_QUORUM, ENROLLED_TARGET_PER_100_YOUTH_X100,
    ESF_TEAMS_TARGET_PER_10K_X100, INFANT_MORTALITY_CRITICAL_X100, INTERIOR_THRESHOLD_PPM,
    MAX_OPACITY_PENALTY_PPM, MODERATE_OUTCOMES_THRESHOLD_PPM, OPACITY_PENALTY_PER_OMISSION_PPM,
    PNE_IDEB_EARLY_YEARS_TARGET_X10, PNE_IDEB_LATE_YEARS_TARGET_X10, RAPID_DROP_THRESHOLD_PPM,
    SCALE, SCHOOLS_TARGET_PER_10K_YOUTH_X100, SHADOW_SPREAD_THRESHOLD_PPM,
    SMALL_MUNICIPALITY_POP_THRESHOLD, STRONG_OUTCOMES_THRESHOLD_PPM,
    STRUCTURAL_LOA_FLOOR_PER_CAPITA_CENTS_BASE, SUS_BEDS_TARGET_PER_1K_X100,
};
use crate::sha256::sha256_hex;

pub const POLICY_PARAMS_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_POLICY_EPOCH: u64 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyParamError {
    SyntaxError {
        line: usize,
        detail: String,
    },
    UnknownSection {
        line: usize,
        section: String,
    },
    UnknownKey {
        line: usize,
        section: String,
        key: String,
    },
    InvalidInteger {
        line: usize,
        key: String,
        raw: String,
    },
    ValidationFailed(String),
}

impl fmt::Display for PolicyParamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SyntaxError { line, detail } => {
                write!(f, "policy-params.toml linha {line}: erro de sintaxe ({detail})")
            }
            Self::UnknownSection { line, section } => {
                write!(f, "policy-params.toml linha {line}: seção desconhecida '[{section}]'")
            }
            Self::UnknownKey { line, section, key } => {
                if section.is_empty() {
                    write!(f, "policy-params.toml linha {line}: chave desconhecida '{key}' na raiz")
                } else {
                    write!(
                        f,
                        "policy-params.toml linha {line}: chave desconhecida '{key}' em '[{section}]'"
                    )
                }
            }
            Self::InvalidInteger { line, key, raw } => {
                write!(
                    f,
                    "policy-params.toml linha {line}: inteiro inválido para '{key}': '{raw}'"
                )
            }
            Self::ValidationFailed(msg) => {
                write!(f, "policy-params.toml falhou na validação: {msg}")
            }
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ReputationPolicyParams {
    pub interior_threshold_ppm: i64,
    pub boundary_threshold_ppm: i64,
    pub shadow_spread_threshold_ppm: i64,
    pub rapid_drop_threshold_ppm: i64,
    pub default_min_quorum: i64,
    pub opacity_penalty_per_omission_ppm: i64,
    pub max_opacity_penalty_ppm: i64,
    pub strong_outcomes_threshold_ppm: i64,
    pub moderate_outcomes_threshold_ppm: i64,
    pub infant_mortality_critical_x100: i64,
    pub pne_ideb_early_years_target_x10: i64,
    pub pne_ideb_late_years_target_x10: i64,
    pub cnes_target_per_100k_x100: i64,
    pub schools_target_per_10k_youth_x100: i64,
    pub cultural_sports_target_per_100k_x100: i64,
    pub esf_teams_target_per_10k_x100: i64,
    pub sus_beds_target_per_1k_x100: i64,
    pub small_municipality_pop_threshold: i64,
    pub cnes_ambulatory_hours_target_per_10k_x100: i64,
    pub enrolled_target_per_100_youth_x100: i64,
    pub structural_loa_floor_per_capita_cents_base: i64,
    pub adaptive_hw_numerator_ppm: i64,
    pub adaptive_hw_min_ppm: i64,
    pub adaptive_hw_max_ppm: i64,
}

impl Default for ReputationPolicyParams {
    fn default() -> Self {
        Self {
            interior_threshold_ppm: INTERIOR_THRESHOLD_PPM,
            boundary_threshold_ppm: BOUNDARY_THRESHOLD_PPM,
            shadow_spread_threshold_ppm: SHADOW_SPREAD_THRESHOLD_PPM,
            rapid_drop_threshold_ppm: RAPID_DROP_THRESHOLD_PPM,
            default_min_quorum: DEFAULT_MIN_QUORUM,
            opacity_penalty_per_omission_ppm: OPACITY_PENALTY_PER_OMISSION_PPM,
            max_opacity_penalty_ppm: MAX_OPACITY_PENALTY_PPM,
            strong_outcomes_threshold_ppm: STRONG_OUTCOMES_THRESHOLD_PPM,
            moderate_outcomes_threshold_ppm: MODERATE_OUTCOMES_THRESHOLD_PPM,
            infant_mortality_critical_x100: INFANT_MORTALITY_CRITICAL_X100,
            pne_ideb_early_years_target_x10: PNE_IDEB_EARLY_YEARS_TARGET_X10,
            pne_ideb_late_years_target_x10: PNE_IDEB_LATE_YEARS_TARGET_X10,
            cnes_target_per_100k_x100: CNES_TARGET_PER_100K_X100,
            schools_target_per_10k_youth_x100: SCHOOLS_TARGET_PER_10K_YOUTH_X100,
            cultural_sports_target_per_100k_x100: CULTURAL_SPORTS_TARGET_PER_100K_X100,
            esf_teams_target_per_10k_x100: ESF_TEAMS_TARGET_PER_10K_X100,
            sus_beds_target_per_1k_x100: SUS_BEDS_TARGET_PER_1K_X100,
            small_municipality_pop_threshold: SMALL_MUNICIPALITY_POP_THRESHOLD,
            cnes_ambulatory_hours_target_per_10k_x100: CNES_AMBULATORY_HOURS_TARGET_PER_10K_X100,
            enrolled_target_per_100_youth_x100: ENROLLED_TARGET_PER_100_YOUTH_X100,
            structural_loa_floor_per_capita_cents_base:
                STRUCTURAL_LOA_FLOOR_PER_CAPITA_CENTS_BASE,
            adaptive_hw_numerator_ppm: ADAPTIVE_HW_NUMERATOR_PPM,
            adaptive_hw_min_ppm: ADAPTIVE_HW_MIN_PPM,
            adaptive_hw_max_ppm: ADAPTIVE_HW_MAX_PPM,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RegionalPolicyParams {
    pub base_collapse_territory_ppm: i64,
    pub base_collapse_entity_ppm: i64,
    pub pop_exposure_enter_ppm: i64,
    pub pop_exposure_exit_ppm: i64,
    pub hub_dependency_enter_ppm: i64,
    pub coverage_known_floor_ppm: i64,
    pub coverage_tail_floor_ppm: i64,
    pub boundary_floor_ppm: i64,
    pub interior_floor_ppm: i64,
    pub simpson_threshold_ppm: i64,
    pub provisional_manifest_margin_ppm: i64,
    pub intersectional_min_population: i64,
    pub intersectional_min_events: i64,
    pub rcl_tier_3k_cents: i64,
    pub rcl_tier_5k_cents: i64,
    pub rcl_tier_8k_cents: i64,
}

impl Default for RegionalPolicyParams {
    fn default() -> Self {
        Self {
            base_collapse_territory_ppm: BASE_COLLAPSE_TERRITORY_PPM,
            base_collapse_entity_ppm: BASE_COLLAPSE_ENTITY_PPM,
            pop_exposure_enter_ppm: POP_EXPOSURE_ENTER_PPM,
            pop_exposure_exit_ppm: POP_EXPOSURE_EXIT_PPM,
            hub_dependency_enter_ppm: HUB_DEPENDENCY_ENTER_PPM,
            coverage_known_floor_ppm: COVERAGE_KNOWN_FLOOR_PPM,
            coverage_tail_floor_ppm: COVERAGE_TAIL_FLOOR_PPM,
            boundary_floor_ppm: BOUNDARY_FLOOR_PPM,
            interior_floor_ppm: INTERIOR_FLOOR_PPM,
            simpson_threshold_ppm: SIMPSON_THRESHOLD_PPM,
            provisional_manifest_margin_ppm: PROVISIONAL_MANIFEST_MARGIN_PPM,
            intersectional_min_population: INTERSECTIONAL_MIN_POPULATION,
            intersectional_min_events: INTERSECTIONAL_MIN_EVENTS,
            rcl_tier_3k_cents: RCL_TIER_3K_CENTS,
            rcl_tier_5k_cents: RCL_TIER_5K_CENTS,
            rcl_tier_8k_cents: RCL_TIER_8K_CENTS,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CapitalPolicyParams {
    pub high_paid_ratio_ppm: i64,
    pub high_amendment_ratio_ppm: i64,
    pub high_value_silence_cents: i64,
    pub min_high_value_silence_cents: i64,
    pub min_contracts_for_concentration: usize,
    pub default_s3star_spot_check_rate_ppm: i64,
    pub high_electoral_hhi_10000: i64,
    pub high_discretionary_amendment_rcl_ppm: i64,
    pub hub_capture_alert_ppm: i64,
    pub regulator_parallel_gate_min_s3_divergences: i64,
    pub regulator_parallel_gate_sla_days: i64,
}

impl Default for CapitalPolicyParams {
    fn default() -> Self {
        Self {
            high_paid_ratio_ppm: HIGH_PAID_RATIO_PPM,
            high_amendment_ratio_ppm: HIGH_AMENDMENT_RATIO_PPM,
            high_value_silence_cents: HIGH_VALUE_SILENCE_CENTS,
            min_high_value_silence_cents: MIN_HIGH_VALUE_SILENCE_CENTS,
            min_contracts_for_concentration: MIN_CONTRACTS_FOR_CONCENTRATION,
            default_s3star_spot_check_rate_ppm: DEFAULT_S3STAR_SPOT_CHECK_RATE_PPM,
            high_electoral_hhi_10000: HIGH_ELECTORAL_HHI_10000,
            high_discretionary_amendment_rcl_ppm: HIGH_DISCRETIONARY_AMENDMENT_RCL_PPM,
            hub_capture_alert_ppm: HUB_CAPTURE_ALERT_PPM,
            regulator_parallel_gate_min_s3_divergences: REGULATOR_PARALLEL_GATE_MIN_S3_DIVERGENCES,
            regulator_parallel_gate_sla_days: REGULATOR_PARALLEL_GATE_SLA_DAYS,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LakehouseDiagnosticsPolicyParams {
    pub spot_check_rate_ppm: i64,
    pub bunching_min_quorum: usize,
    pub bunching_alert_share_ppm: i64,
    pub national_municipality_universe: usize,
    pub moulton_default_icc_ppm: i64,
    pub ebh_alpha_ppm: i64,
}

impl Default for LakehouseDiagnosticsPolicyParams {
    fn default() -> Self {
        Self {
            spot_check_rate_ppm: 50_000,
            bunching_min_quorum: 20,
            bunching_alert_share_ppm: 700_000,
            national_municipality_universe: 5_571,
            moulton_default_icc_ppm: 100_000,
            ebh_alpha_ppm: 50_000,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct LakehouseGraphRiskPolicyParams {
    pub high_paid_ratio_ppm: i64,
    pub high_amendment_ratio_ppm: i64,
    pub min_corroborated_signals: i64,
}

impl Default for LakehouseGraphRiskPolicyParams {
    fn default() -> Self {
        Self {
            high_paid_ratio_ppm: HIGH_PAID_RATIO_PPM,
            high_amendment_ratio_ppm: HIGH_AMENDMENT_RATIO_PPM,
            min_corroborated_signals: 2,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PolicyParams {
    pub schema_version: u32,
    pub policy_epoch: u64,
    pub reputation: ReputationPolicyParams,
    pub regional: RegionalPolicyParams,
    pub capital: CapitalPolicyParams,
    pub lakehouse_diagnostics: LakehouseDiagnosticsPolicyParams,
    pub lakehouse_graph_risk: LakehouseGraphRiskPolicyParams,
}

impl Default for PolicyParams {
    fn default() -> Self {
        Self {
            schema_version: POLICY_PARAMS_SCHEMA_VERSION,
            policy_epoch: DEFAULT_POLICY_EPOCH,
            reputation: ReputationPolicyParams::default(),
            regional: RegionalPolicyParams::default(),
            capital: CapitalPolicyParams::default(),
            lakehouse_diagnostics: LakehouseDiagnosticsPolicyParams::default(),
            lakehouse_graph_risk: LakehouseGraphRiskPolicyParams::default(),
        }
    }
}

fn fail_val(msg: &str) -> PolicyParamError {
    PolicyParamError::ValidationFailed(msg.to_string())
}

impl PolicyParams {
    pub fn validate(&self) -> Result<(), PolicyParamError> {
        if self.schema_version != POLICY_PARAMS_SCHEMA_VERSION {
            return Err(PolicyParamError::ValidationFailed(format!(
                "schema_version={} não suportado (esperado {})",
                self.schema_version, POLICY_PARAMS_SCHEMA_VERSION
            )));
        }
        if self.policy_epoch == 0 {
            return Err(fail_val("policy_epoch deve ser >= 1"));
        }

        let r = &self.reputation;
        if !(0 < r.boundary_threshold_ppm
            && r.boundary_threshold_ppm < r.interior_threshold_ppm
            && r.interior_threshold_ppm <= SCALE)
        {
            return Err(fail_val(
                "reputation: exige 0 < boundary_threshold_ppm < interior_threshold_ppm <= 1_000_000",
            ));
        }
        if !(0 < r.shadow_spread_threshold_ppm && r.shadow_spread_threshold_ppm <= SCALE) {
            return Err(fail_val(
                "reputation: shadow_spread_threshold_ppm deve estar em 1..=1_000_000",
            ));
        }
        if !(0 < r.rapid_drop_threshold_ppm && r.rapid_drop_threshold_ppm <= SCALE) {
            return Err(fail_val(
                "reputation: rapid_drop_threshold_ppm deve estar em 1..=1_000_000",
            ));
        }
        if r.default_min_quorum < 3 {
            return Err(fail_val(
                "reputation: default_min_quorum não pode ser < 3 (piso constitucional anti-Sybil/k-anonimato)",
            ));
        }
        if !(0 < r.opacity_penalty_per_omission_ppm
            && r.opacity_penalty_per_omission_ppm <= r.max_opacity_penalty_ppm
            && r.max_opacity_penalty_ppm <= SCALE)
        {
            return Err(fail_val(
                "reputation: exige 0 < opacity_penalty_per_omission_ppm <= max_opacity_penalty_ppm <= 1_000_000",
            ));
        }
        if !(0 < r.moderate_outcomes_threshold_ppm
            && r.moderate_outcomes_threshold_ppm < r.strong_outcomes_threshold_ppm
            && r.strong_outcomes_threshold_ppm <= SCALE)
        {
            return Err(fail_val(
                "reputation: exige 0 < moderate_outcomes_threshold_ppm < strong_outcomes_threshold_ppm <= 1_000_000",
            ));
        }
        if r.adaptive_hw_numerator_ppm <= 0
            || !(0 < r.adaptive_hw_min_ppm
                && r.adaptive_hw_min_ppm <= r.adaptive_hw_max_ppm
                && r.adaptive_hw_max_ppm <= SCALE)
        {
            return Err(fail_val(
                "reputation: adaptive_hw_* inválido (numerator > 0 e 0 < min <= max <= 1_000_000)",
            ));
        }
        if r.infant_mortality_critical_x100 <= 0
            || r.pne_ideb_early_years_target_x10 <= 0
            || r.pne_ideb_late_years_target_x10 <= 0
            || r.cnes_target_per_100k_x100 <= 0
            || r.schools_target_per_10k_youth_x100 <= 0
            || r.cultural_sports_target_per_100k_x100 <= 0
            || r.esf_teams_target_per_10k_x100 <= 0
            || r.sus_beds_target_per_1k_x100 <= 0
            || r.small_municipality_pop_threshold <= 0
            || r.cnes_ambulatory_hours_target_per_10k_x100 <= 0
            || r.enrolled_target_per_100_youth_x100 <= 0
            || r.structural_loa_floor_per_capita_cents_base <= 0
        {
            return Err(fail_val(
                "reputation: todas as metas normativas devem ser estritamente positivas (> 0)",
            ));
        }

        let reg = &self.regional;
        if !(0 < reg.base_collapse_territory_ppm && reg.base_collapse_territory_ppm <= SCALE) {
            return Err(fail_val(
                "regional: base_collapse_territory_ppm deve estar em 1..=1_000_000",
            ));
        }
        if !(0 < reg.base_collapse_entity_ppm && reg.base_collapse_entity_ppm <= SCALE) {
            return Err(fail_val(
                "regional: base_collapse_entity_ppm deve estar em 1..=1_000_000",
            ));
        }
        if !(0 < reg.pop_exposure_exit_ppm
            && reg.pop_exposure_exit_ppm < reg.pop_exposure_enter_ppm
            && reg.pop_exposure_enter_ppm <= SCALE)
        {
            return Err(fail_val(
                "regional: exige 0 < pop_exposure_exit_ppm < pop_exposure_enter_ppm <= 1_000_000",
            ));
        }
        if !(0 < reg.hub_dependency_enter_ppm && reg.hub_dependency_enter_ppm <= SCALE) {
            return Err(fail_val(
                "regional: hub_dependency_enter_ppm deve estar em 1..=1_000_000",
            ));
        }
        if !(0 < reg.coverage_known_floor_ppm
            && reg.coverage_known_floor_ppm <= reg.coverage_tail_floor_ppm
            && reg.coverage_tail_floor_ppm <= SCALE)
        {
            return Err(fail_val(
                "regional: exige 0 < coverage_known_floor_ppm <= coverage_tail_floor_ppm <= 1_000_000",
            ));
        }
        if !(0 < reg.boundary_floor_ppm
            && reg.boundary_floor_ppm < reg.interior_floor_ppm
            && reg.interior_floor_ppm <= SCALE)
        {
            return Err(fail_val(
                "regional: exige 0 < boundary_floor_ppm < interior_floor_ppm <= 1_000_000",
            ));
        }
        if !(0 < reg.simpson_threshold_ppm && reg.simpson_threshold_ppm <= SCALE) {
            return Err(fail_val(
                "regional: simpson_threshold_ppm deve estar em 1..=1_000_000",
            ));
        }
        if !(0 < reg.provisional_manifest_margin_ppm
            && reg.provisional_manifest_margin_ppm <= SCALE)
        {
            return Err(fail_val(
                "regional: provisional_manifest_margin_ppm deve estar em 1..=1_000_000",
            ));
        }
        if reg.intersectional_min_population < 5_000 {
            return Err(fail_val(
                "regional: intersectional_min_population não pode ser < 5_000 (piso LGPD/small-cell)",
            ));
        }
        if reg.intersectional_min_events < 5 {
            return Err(fail_val(
                "regional: intersectional_min_events não pode ser < 5 (piso LGPD/k-anonimato)",
            ));
        }
        if !(0 < reg.rcl_tier_3k_cents
            && reg.rcl_tier_3k_cents < reg.rcl_tier_5k_cents
            && reg.rcl_tier_5k_cents < reg.rcl_tier_8k_cents)
        {
            return Err(fail_val(
                "regional: exige 0 < rcl_tier_3k_cents < rcl_tier_5k_cents < rcl_tier_8k_cents",
            ));
        }

        let cap = &self.capital;
        if !(0 < cap.high_paid_ratio_ppm && cap.high_paid_ratio_ppm <= SCALE) {
            return Err(fail_val(
                "capital: high_paid_ratio_ppm deve estar em 1..=1_000_000",
            ));
        }
        if !(0 < cap.high_amendment_ratio_ppm && cap.high_amendment_ratio_ppm <= SCALE) {
            return Err(fail_val(
                "capital: high_amendment_ratio_ppm deve estar em 1..=1_000_000",
            ));
        }
        if !(0 < cap.min_high_value_silence_cents
            && cap.min_high_value_silence_cents <= cap.high_value_silence_cents)
        {
            return Err(fail_val(
                "capital: exige 0 < min_high_value_silence_cents <= high_value_silence_cents",
            ));
        }
        if cap.min_contracts_for_concentration < 3 {
            return Err(fail_val(
                "capital: min_contracts_for_concentration deve ser >= 3",
            ));
        }
        if !(0 <= cap.default_s3star_spot_check_rate_ppm
            && cap.default_s3star_spot_check_rate_ppm <= SCALE)
        {
            return Err(fail_val(
                "capital: default_s3star_spot_check_rate_ppm deve estar em 0..=1_000_000",
            ));
        }
        if !(0 < cap.high_electoral_hhi_10000 && cap.high_electoral_hhi_10000 <= 10_000) {
            return Err(fail_val(
                "capital: high_electoral_hhi_10000 deve estar em 1..=10_000",
            ));
        }
        if !(0 < cap.high_discretionary_amendment_rcl_ppm
            && cap.high_discretionary_amendment_rcl_ppm <= SCALE)
        {
            return Err(fail_val(
                "capital: high_discretionary_amendment_rcl_ppm deve estar em 1..=1_000_000",
            ));
        }
        if !(0 < cap.hub_capture_alert_ppm && cap.hub_capture_alert_ppm <= SCALE) {
            return Err(fail_val(
                "capital: hub_capture_alert_ppm deve estar em 1..=1_000_000",
            ));
        }
        if cap.regulator_parallel_gate_min_s3_divergences < 1 {
            return Err(fail_val(
                "capital: regulator_parallel_gate_min_s3_divergences deve ser >= 1",
            ));
        }
        if cap.regulator_parallel_gate_sla_days < 1 {
            return Err(fail_val(
                "capital: regulator_parallel_gate_sla_days deve ser >= 1",
            ));
        }

        let ld = &self.lakehouse_diagnostics;
        if !(0 <= ld.spot_check_rate_ppm && ld.spot_check_rate_ppm <= SCALE) {
            return Err(fail_val(
                "lakehouse_diagnostics: spot_check_rate_ppm deve estar em 0..=1_000_000",
            ));
        }
        if ld.bunching_min_quorum < 5 {
            return Err(fail_val(
                "lakehouse_diagnostics: bunching_min_quorum não pode ser < 5 (piso Codd)",
            ));
        }
        if !(0 < ld.bunching_alert_share_ppm && ld.bunching_alert_share_ppm <= SCALE) {
            return Err(fail_val(
                "lakehouse_diagnostics: bunching_alert_share_ppm deve estar em 1..=1_000_000",
            ));
        }
        if ld.national_municipality_universe < 1 {
            return Err(fail_val(
                "lakehouse_diagnostics: national_municipality_universe deve ser >= 1",
            ));
        }
        if !(0 <= ld.moulton_default_icc_ppm && ld.moulton_default_icc_ppm <= SCALE) {
            return Err(fail_val(
                "lakehouse_diagnostics: moulton_default_icc_ppm deve estar em 0..=1_000_000",
            ));
        }
        if !(0 < ld.ebh_alpha_ppm && ld.ebh_alpha_ppm <= 200_000) {
            return Err(fail_val(
                "lakehouse_diagnostics: ebh_alpha_ppm deve estar em 1..=200_000",
            ));
        }

        let lg = &self.lakehouse_graph_risk;
        if !(0 < lg.high_paid_ratio_ppm && lg.high_paid_ratio_ppm <= SCALE) {
            return Err(fail_val(
                "lakehouse_graph_risk: high_paid_ratio_ppm deve estar em 1..=1_000_000",
            ));
        }
        if !(0 < lg.high_amendment_ratio_ppm && lg.high_amendment_ratio_ppm <= SCALE) {
            return Err(fail_val(
                "lakehouse_graph_risk: high_amendment_ratio_ppm deve estar em 1..=1_000_000",
            ));
        }
        if lg.min_corroborated_signals < 1 {
            return Err(fail_val(
                "lakehouse_graph_risk: min_corroborated_signals deve ser >= 1",
            ));
        }

        Ok(())
    }

    pub fn canonical_repr(&self) -> String {
        let r = &self.reputation;
        let reg = &self.regional;
        let c = &self.capital;
        let ld = &self.lakehouse_diagnostics;
        let lg = &self.lakehouse_graph_risk;
        format!(
            "capiba:policy-params:v1\n\
             schema_version={}\n\
             policy_epoch={}\n\
             reputation.interior_threshold_ppm={}\n\
             reputation.boundary_threshold_ppm={}\n\
             reputation.shadow_spread_threshold_ppm={}\n\
             reputation.rapid_drop_threshold_ppm={}\n\
             reputation.default_min_quorum={}\n\
             reputation.opacity_penalty_per_omission_ppm={}\n\
             reputation.max_opacity_penalty_ppm={}\n\
             reputation.strong_outcomes_threshold_ppm={}\n\
             reputation.moderate_outcomes_threshold_ppm={}\n\
             reputation.infant_mortality_critical_x100={}\n\
             reputation.pne_ideb_early_years_target_x10={}\n\
             reputation.pne_ideb_late_years_target_x10={}\n\
             reputation.cnes_target_per_100k_x100={}\n\
             reputation.schools_target_per_10k_youth_x100={}\n\
             reputation.cultural_sports_target_per_100k_x100={}\n\
             reputation.esf_teams_target_per_10k_x100={}\n\
             reputation.sus_beds_target_per_1k_x100={}\n\
             reputation.small_municipality_pop_threshold={}\n\
             reputation.cnes_ambulatory_hours_target_per_10k_x100={}\n\
             reputation.enrolled_target_per_100_youth_x100={}\n\
             reputation.structural_loa_floor_per_capita_cents_base={}\n\
             reputation.adaptive_hw_numerator_ppm={}\n\
             reputation.adaptive_hw_min_ppm={}\n\
             reputation.adaptive_hw_max_ppm={}\n\
             regional.base_collapse_territory_ppm={}\n\
             regional.base_collapse_entity_ppm={}\n\
             regional.pop_exposure_enter_ppm={}\n\
             regional.pop_exposure_exit_ppm={}\n\
             regional.hub_dependency_enter_ppm={}\n\
             regional.coverage_known_floor_ppm={}\n\
             regional.coverage_tail_floor_ppm={}\n\
             regional.boundary_floor_ppm={}\n\
             regional.interior_floor_ppm={}\n\
             regional.simpson_threshold_ppm={}\n\
             regional.provisional_manifest_margin_ppm={}\n\
             regional.intersectional_min_population={}\n\
             regional.intersectional_min_events={}\n\
             regional.rcl_tier_3k_cents={}\n\
             regional.rcl_tier_5k_cents={}\n\
             regional.rcl_tier_8k_cents={}\n\
             capital.high_paid_ratio_ppm={}\n\
             capital.high_amendment_ratio_ppm={}\n\
             capital.high_value_silence_cents={}\n\
             capital.min_high_value_silence_cents={}\n\
             capital.min_contracts_for_concentration={}\n\
             capital.default_s3star_spot_check_rate_ppm={}\n\
             capital.high_electoral_hhi_10000={}\n\
             capital.high_discretionary_amendment_rcl_ppm={}\n\
             capital.hub_capture_alert_ppm={}\n\
             capital.regulator_parallel_gate_min_s3_divergences={}\n\
             capital.regulator_parallel_gate_sla_days={}\n\
             lakehouse_diagnostics.spot_check_rate_ppm={}\n\
             lakehouse_diagnostics.bunching_min_quorum={}\n\
             lakehouse_diagnostics.bunching_alert_share_ppm={}\n\
             lakehouse_diagnostics.national_municipality_universe={}\n\
             lakehouse_diagnostics.moulton_default_icc_ppm={}\n\
             lakehouse_diagnostics.ebh_alpha_ppm={}\n\
             lakehouse_graph_risk.high_paid_ratio_ppm={}\n\
             lakehouse_graph_risk.high_amendment_ratio_ppm={}\n\
             lakehouse_graph_risk.min_corroborated_signals={}\n",
            self.schema_version,
            self.policy_epoch,
            r.interior_threshold_ppm,
            r.boundary_threshold_ppm,
            r.shadow_spread_threshold_ppm,
            r.rapid_drop_threshold_ppm,
            r.default_min_quorum,
            r.opacity_penalty_per_omission_ppm,
            r.max_opacity_penalty_ppm,
            r.strong_outcomes_threshold_ppm,
            r.moderate_outcomes_threshold_ppm,
            r.infant_mortality_critical_x100,
            r.pne_ideb_early_years_target_x10,
            r.pne_ideb_late_years_target_x10,
            r.cnes_target_per_100k_x100,
            r.schools_target_per_10k_youth_x100,
            r.cultural_sports_target_per_100k_x100,
            r.esf_teams_target_per_10k_x100,
            r.sus_beds_target_per_1k_x100,
            r.small_municipality_pop_threshold,
            r.cnes_ambulatory_hours_target_per_10k_x100,
            r.enrolled_target_per_100_youth_x100,
            r.structural_loa_floor_per_capita_cents_base,
            r.adaptive_hw_numerator_ppm,
            r.adaptive_hw_min_ppm,
            r.adaptive_hw_max_ppm,
            reg.base_collapse_territory_ppm,
            reg.base_collapse_entity_ppm,
            reg.pop_exposure_enter_ppm,
            reg.pop_exposure_exit_ppm,
            reg.hub_dependency_enter_ppm,
            reg.coverage_known_floor_ppm,
            reg.coverage_tail_floor_ppm,
            reg.boundary_floor_ppm,
            reg.interior_floor_ppm,
            reg.simpson_threshold_ppm,
            reg.provisional_manifest_margin_ppm,
            reg.intersectional_min_population,
            reg.intersectional_min_events,
            reg.rcl_tier_3k_cents,
            reg.rcl_tier_5k_cents,
            reg.rcl_tier_8k_cents,
            c.high_paid_ratio_ppm,
            c.high_amendment_ratio_ppm,
            c.high_value_silence_cents,
            c.min_high_value_silence_cents,
            c.min_contracts_for_concentration,
            c.default_s3star_spot_check_rate_ppm,
            c.high_electoral_hhi_10000,
            c.high_discretionary_amendment_rcl_ppm,
            c.hub_capture_alert_ppm,
            c.regulator_parallel_gate_min_s3_divergences,
            c.regulator_parallel_gate_sla_days,
            ld.spot_check_rate_ppm,
            ld.bunching_min_quorum,
            ld.bunching_alert_share_ppm,
            ld.national_municipality_universe,
            ld.moulton_default_icc_ppm,
            ld.ebh_alpha_ppm,
            lg.high_paid_ratio_ppm,
            lg.high_amendment_ratio_ppm,
            lg.min_corroborated_signals,
        )
    }

    pub fn canonical_hash_hex(&self) -> String {
        sha256_hex(self.canonical_repr().as_bytes())
    }

    pub fn parse_toml(raw: &str) -> Result<Self, PolicyParamError> {
        let mut params = Self::default();
        let clean = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
        let mut section = String::new();

        for (idx, raw_line) in clean.lines().enumerate() {
            let line_no = idx + 1;
            let stripped = strip_toml_comment(raw_line).trim();
            if stripped.is_empty() {
                continue;
            }
            if let Some(after_open) = stripped.strip_prefix('[') {
                let Some(close_idx) = after_open.find(']') else {
                    return Err(PolicyParamError::SyntaxError {
                        line: line_no,
                        detail: String::from("cabeçalho de seção sem ']'"),
                    });
                };
                let trailing = after_open[close_idx + 1..].trim();
                if !trailing.is_empty() {
                    return Err(PolicyParamError::SyntaxError {
                        line: line_no,
                        detail: format!("conteúdo inesperado após ']': '{trailing}'"),
                    });
                }
                let sec_name = after_open[..close_idx].trim().to_ascii_lowercase();
                if !matches!(
                    sec_name.as_str(),
                    "reputation"
                        | "regional"
                        | "capital"
                        | "lakehouse_diagnostics"
                        | "lakehouse_graph_risk"
                ) {
                    return Err(PolicyParamError::UnknownSection {
                        line: line_no,
                        section: sec_name,
                    });
                }
                section = sec_name;
                continue;
            }

            let Some((raw_key, raw_val)) = stripped.split_once('=') else {
                return Err(PolicyParamError::SyntaxError {
                    line: line_no,
                    detail: String::from("esperado 'chave = valor'"),
                });
            };
            let key = raw_key.trim();
            let val_str = raw_val.trim();
            if key.is_empty() || val_str.is_empty() {
                return Err(PolicyParamError::SyntaxError {
                    line: line_no,
                    detail: String::from("chave ou valor vazio"),
                });
            }

            params.apply_kv(line_no, &section, key, val_str)?;
        }

        params.validate()?;
        Ok(params)
    }

    fn apply_kv(
        &mut self,
        line: usize,
        section: &str,
        key: &str,
        raw_val: &str,
    ) -> Result<(), PolicyParamError> {
        match (section, key) {
            ("", "schema_version") => {
                self.schema_version = parse_toml_u32(line, key, raw_val)?;
            }
            ("", "policy_epoch") => {
                self.policy_epoch = parse_toml_u64(line, key, raw_val)?;
            }

            ("reputation", "interior_threshold_ppm") => {
                self.reputation.interior_threshold_ppm = parse_toml_i64(line, key, raw_val)?;
            }
            ("reputation", "boundary_threshold_ppm") => {
                self.reputation.boundary_threshold_ppm = parse_toml_i64(line, key, raw_val)?;
            }
            ("reputation", "shadow_spread_threshold_ppm") => {
                self.reputation.shadow_spread_threshold_ppm = parse_toml_i64(line, key, raw_val)?;
            }
            ("reputation", "rapid_drop_threshold_ppm") => {
                self.reputation.rapid_drop_threshold_ppm = parse_toml_i64(line, key, raw_val)?;
            }
            ("reputation", "default_min_quorum") => {
                self.reputation.default_min_quorum = parse_toml_i64(line, key, raw_val)?;
            }
            ("reputation", "opacity_penalty_per_omission_ppm") => {
                self.reputation.opacity_penalty_per_omission_ppm =
                    parse_toml_i64(line, key, raw_val)?;
            }
            ("reputation", "max_opacity_penalty_ppm") => {
                self.reputation.max_opacity_penalty_ppm = parse_toml_i64(line, key, raw_val)?;
            }
            ("reputation", "strong_outcomes_threshold_ppm") => {
                self.reputation.strong_outcomes_threshold_ppm =
                    parse_toml_i64(line, key, raw_val)?;
            }
            ("reputation", "moderate_outcomes_threshold_ppm") => {
                self.reputation.moderate_outcomes_threshold_ppm =
                    parse_toml_i64(line, key, raw_val)?;
            }
            ("reputation", "infant_mortality_critical_x100") => {
                self.reputation.infant_mortality_critical_x100 =
                    parse_toml_i64(line, key, raw_val)?;
            }
            ("reputation", "pne_ideb_early_years_target_x10") => {
                self.reputation.pne_ideb_early_years_target_x10 =
                    parse_toml_i64(line, key, raw_val)?;
            }
            ("reputation", "pne_ideb_late_years_target_x10") => {
                self.reputation.pne_ideb_late_years_target_x10 =
                    parse_toml_i64(line, key, raw_val)?;
            }
            ("reputation", "cnes_target_per_100k_x100") => {
                self.reputation.cnes_target_per_100k_x100 = parse_toml_i64(line, key, raw_val)?;
            }
            ("reputation", "schools_target_per_10k_youth_x100") => {
                self.reputation.schools_target_per_10k_youth_x100 =
                    parse_toml_i64(line, key, raw_val)?;
            }
            ("reputation", "cultural_sports_target_per_100k_x100") => {
                self.reputation.cultural_sports_target_per_100k_x100 =
                    parse_toml_i64(line, key, raw_val)?;
            }
            ("reputation", "esf_teams_target_per_10k_x100") => {
                self.reputation.esf_teams_target_per_10k_x100 =
                    parse_toml_i64(line, key, raw_val)?;
            }
            ("reputation", "sus_beds_target_per_1k_x100") => {
                self.reputation.sus_beds_target_per_1k_x100 = parse_toml_i64(line, key, raw_val)?;
            }
            ("reputation", "small_municipality_pop_threshold") => {
                self.reputation.small_municipality_pop_threshold =
                    parse_toml_i64(line, key, raw_val)?;
            }
            ("reputation", "cnes_ambulatory_hours_target_per_10k_x100") => {
                self.reputation.cnes_ambulatory_hours_target_per_10k_x100 =
                    parse_toml_i64(line, key, raw_val)?;
            }
            ("reputation", "enrolled_target_per_100_youth_x100") => {
                self.reputation.enrolled_target_per_100_youth_x100 =
                    parse_toml_i64(line, key, raw_val)?;
            }
            ("reputation", "structural_loa_floor_per_capita_cents_base") => {
                self.reputation.structural_loa_floor_per_capita_cents_base =
                    parse_toml_i64(line, key, raw_val)?;
            }
            ("reputation", "adaptive_hw_numerator_ppm") => {
                self.reputation.adaptive_hw_numerator_ppm = parse_toml_i64(line, key, raw_val)?;
            }
            ("reputation", "adaptive_hw_min_ppm") => {
                self.reputation.adaptive_hw_min_ppm = parse_toml_i64(line, key, raw_val)?;
            }
            ("reputation", "adaptive_hw_max_ppm") => {
                self.reputation.adaptive_hw_max_ppm = parse_toml_i64(line, key, raw_val)?;
            }

            ("regional", "base_collapse_territory_ppm") => {
                self.regional.base_collapse_territory_ppm = parse_toml_i64(line, key, raw_val)?;
            }
            ("regional", "base_collapse_entity_ppm") => {
                self.regional.base_collapse_entity_ppm = parse_toml_i64(line, key, raw_val)?;
            }
            ("regional", "pop_exposure_enter_ppm") => {
                self.regional.pop_exposure_enter_ppm = parse_toml_i64(line, key, raw_val)?;
            }
            ("regional", "pop_exposure_exit_ppm") => {
                self.regional.pop_exposure_exit_ppm = parse_toml_i64(line, key, raw_val)?;
            }
            ("regional", "hub_dependency_enter_ppm") => {
                self.regional.hub_dependency_enter_ppm = parse_toml_i64(line, key, raw_val)?;
            }
            ("regional", "coverage_known_floor_ppm") => {
                self.regional.coverage_known_floor_ppm = parse_toml_i64(line, key, raw_val)?;
            }
            ("regional", "coverage_tail_floor_ppm") => {
                self.regional.coverage_tail_floor_ppm = parse_toml_i64(line, key, raw_val)?;
            }
            ("regional", "boundary_floor_ppm") => {
                self.regional.boundary_floor_ppm = parse_toml_i64(line, key, raw_val)?;
            }
            ("regional", "interior_floor_ppm") => {
                self.regional.interior_floor_ppm = parse_toml_i64(line, key, raw_val)?;
            }
            ("regional", "simpson_threshold_ppm") => {
                self.regional.simpson_threshold_ppm = parse_toml_i64(line, key, raw_val)?;
            }
            ("regional", "provisional_manifest_margin_ppm") => {
                self.regional.provisional_manifest_margin_ppm =
                    parse_toml_i64(line, key, raw_val)?;
            }
            ("regional", "intersectional_min_population") => {
                self.regional.intersectional_min_population = parse_toml_i64(line, key, raw_val)?;
            }
            ("regional", "intersectional_min_events") => {
                self.regional.intersectional_min_events = parse_toml_i64(line, key, raw_val)?;
            }
            ("regional", "rcl_tier_3k_cents") => {
                self.regional.rcl_tier_3k_cents = parse_toml_i64(line, key, raw_val)?;
            }
            ("regional", "rcl_tier_5k_cents") => {
                self.regional.rcl_tier_5k_cents = parse_toml_i64(line, key, raw_val)?;
            }
            ("regional", "rcl_tier_8k_cents") => {
                self.regional.rcl_tier_8k_cents = parse_toml_i64(line, key, raw_val)?;
            }

            ("capital", "high_paid_ratio_ppm") => {
                self.capital.high_paid_ratio_ppm = parse_toml_i64(line, key, raw_val)?;
            }
            ("capital", "high_amendment_ratio_ppm") => {
                self.capital.high_amendment_ratio_ppm = parse_toml_i64(line, key, raw_val)?;
            }
            ("capital", "high_value_silence_cents") => {
                self.capital.high_value_silence_cents = parse_toml_i64(line, key, raw_val)?;
            }
            ("capital", "min_high_value_silence_cents") => {
                self.capital.min_high_value_silence_cents = parse_toml_i64(line, key, raw_val)?;
            }
            ("capital", "min_contracts_for_concentration") => {
                self.capital.min_contracts_for_concentration =
                    parse_toml_usize(line, key, raw_val)?;
            }
            ("capital", "default_s3star_spot_check_rate_ppm") => {
                self.capital.default_s3star_spot_check_rate_ppm =
                    parse_toml_i64(line, key, raw_val)?;
            }
            ("capital", "high_electoral_hhi_10000") => {
                self.capital.high_electoral_hhi_10000 = parse_toml_i64(line, key, raw_val)?;
            }
            ("capital", "high_discretionary_amendment_rcl_ppm") => {
                self.capital.high_discretionary_amendment_rcl_ppm =
                    parse_toml_i64(line, key, raw_val)?;
            }
            ("capital", "hub_capture_alert_ppm") => {
                self.capital.hub_capture_alert_ppm = parse_toml_i64(line, key, raw_val)?;
            }
            ("capital", "regulator_parallel_gate_min_s3_divergences") => {
                self.capital.regulator_parallel_gate_min_s3_divergences =
                    parse_toml_i64(line, key, raw_val)?;
            }
            ("capital", "regulator_parallel_gate_sla_days") => {
                self.capital.regulator_parallel_gate_sla_days =
                    parse_toml_i64(line, key, raw_val)?;
            }

            ("lakehouse_diagnostics", "spot_check_rate_ppm") => {
                self.lakehouse_diagnostics.spot_check_rate_ppm =
                    parse_toml_i64(line, key, raw_val)?;
            }
            ("lakehouse_diagnostics", "bunching_min_quorum") => {
                self.lakehouse_diagnostics.bunching_min_quorum =
                    parse_toml_usize(line, key, raw_val)?;
            }
            ("lakehouse_diagnostics", "bunching_alert_share_ppm") => {
                self.lakehouse_diagnostics.bunching_alert_share_ppm =
                    parse_toml_i64(line, key, raw_val)?;
            }
            ("lakehouse_diagnostics", "national_municipality_universe") => {
                self.lakehouse_diagnostics.national_municipality_universe =
                    parse_toml_usize(line, key, raw_val)?;
            }
            ("lakehouse_diagnostics", "moulton_default_icc_ppm") => {
                self.lakehouse_diagnostics.moulton_default_icc_ppm =
                    parse_toml_i64(line, key, raw_val)?;
            }
            ("lakehouse_diagnostics", "ebh_alpha_ppm") => {
                self.lakehouse_diagnostics.ebh_alpha_ppm = parse_toml_i64(line, key, raw_val)?;
            }

            ("lakehouse_graph_risk", "high_paid_ratio_ppm") => {
                self.lakehouse_graph_risk.high_paid_ratio_ppm =
                    parse_toml_i64(line, key, raw_val)?;
            }
            ("lakehouse_graph_risk", "high_amendment_ratio_ppm") => {
                self.lakehouse_graph_risk.high_amendment_ratio_ppm =
                    parse_toml_i64(line, key, raw_val)?;
            }
            ("lakehouse_graph_risk", "min_corroborated_signals") => {
                self.lakehouse_graph_risk.min_corroborated_signals =
                    parse_toml_i64(line, key, raw_val)?;
            }

            _ => {
                return Err(PolicyParamError::UnknownKey {
                    line,
                    section: section.to_string(),
                    key: key.to_string(),
                });
            }
        }
        Ok(())
    }
}

fn strip_toml_comment(raw: &str) -> &str {
    match raw.find('#') {
        Some(idx) => &raw[..idx],
        None => raw,
    }
}

fn normalize_toml_int_digits(line: usize, key: &str, raw: &str) -> Result<String, PolicyParamError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(PolicyParamError::InvalidInteger {
            line,
            key: key.to_string(),
            raw: raw.to_string(),
        });
    }
    let mut out = String::with_capacity(trimmed.len());
    let mut prev_underscore = false;
    for (idx, ch) in trimmed.char_indices() {
        if ch == '_' {
            if idx == 0 || prev_underscore || (idx == 1 && (trimmed.starts_with('-') || trimmed.starts_with('+'))) {
                return Err(PolicyParamError::InvalidInteger {
                    line,
                    key: key.to_string(),
                    raw: raw.to_string(),
                });
            }
            prev_underscore = true;
            continue;
        }
        prev_underscore = false;
        out.push(ch);
    }
    if prev_underscore {
        return Err(PolicyParamError::InvalidInteger {
            line,
            key: key.to_string(),
            raw: raw.to_string(),
        });
    }
    Ok(out)
}

fn parse_toml_i64(line: usize, key: &str, raw: &str) -> Result<i64, PolicyParamError> {
    let norm = normalize_toml_int_digits(line, key, raw)?;
    norm.parse::<i64>()
        .map_err(|_| PolicyParamError::InvalidInteger {
            line,
            key: key.to_string(),
            raw: raw.to_string(),
        })
}

fn parse_toml_u64(line: usize, key: &str, raw: &str) -> Result<u64, PolicyParamError> {
    let norm = normalize_toml_int_digits(line, key, raw)?;
    norm.parse::<u64>()
        .map_err(|_| PolicyParamError::InvalidInteger {
            line,
            key: key.to_string(),
            raw: raw.to_string(),
        })
}

fn parse_toml_u32(line: usize, key: &str, raw: &str) -> Result<u32, PolicyParamError> {
    let norm = normalize_toml_int_digits(line, key, raw)?;
    norm.parse::<u32>()
        .map_err(|_| PolicyParamError::InvalidInteger {
            line,
            key: key.to_string(),
            raw: raw.to_string(),
        })
}

fn parse_toml_usize(line: usize, key: &str, raw: &str) -> Result<usize, PolicyParamError> {
    let norm = normalize_toml_int_digits(line, key, raw)?;
    norm.parse::<usize>()
        .map_err(|_| PolicyParamError::InvalidInteger {
            line,
            key: key.to_string(),
            raw: raw.to_string(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_params_validate_and_hash_deterministically() {
        let defaults = PolicyParams::default();
        defaults.validate().expect("defaults must validate");
        let h1 = defaults.canonical_hash_hex();
        let h2 = PolicyParams::default().canonical_hash_hex();
        assert_eq!(h1.len(), 64);
        assert_eq!(h1, h2);
    }

    #[test]
    fn parse_toml_overrides_and_changes_hash() {
        let base_hash = PolicyParams::default().canonical_hash_hex();
        let raw = "\u{FEFF}# Override controlado\n\
                   schema_version = 1\n\
                   policy_epoch = 2\n\
                   [reputation]\n\
                   interior_threshold_ppm = 800_000\n\
                   [capital]\n\
                   high_electoral_hhi_10000 = 2_800\n\
                   [lakehouse_diagnostics]\n\
                   bunching_min_quorum = 25\n";
        let parsed = PolicyParams::parse_toml(raw).expect("valid override");
        assert_eq!(parsed.policy_epoch, 2);
        assert_eq!(parsed.reputation.interior_threshold_ppm, 800_000);
        assert_eq!(parsed.capital.high_electoral_hhi_10000, 2_800);
        assert_eq!(parsed.lakehouse_diagnostics.bunching_min_quorum, 25);
        assert_eq!(parsed.reputation.boundary_threshold_ppm, BOUNDARY_THRESHOLD_PPM);
        assert_ne!(parsed.canonical_hash_hex(), base_hash);
    }

    #[test]
    fn parse_toml_rejects_unknown_keys_and_sections() {
        let bad_sec = "[unknown_section]\nfoo = 1\n";
        assert!(matches!(
            PolicyParams::parse_toml(bad_sec),
            Err(PolicyParamError::UnknownSection { .. })
        ));

        let bad_key = "[capital]\nstewardship_max_single_funder_ppm = 100_000\n";
        assert!(matches!(
            PolicyParams::parse_toml(bad_key),
            Err(PolicyParamError::UnknownKey { .. })
        ));

        let bad_root = "unknown_root = 1\n";
        assert!(matches!(
            PolicyParams::parse_toml(bad_root),
            Err(PolicyParamError::UnknownKey { .. })
        ));
    }

    #[test]
    fn validate_rejects_inverted_thresholds_and_constitutional_floor_violations() {
        let inverted = "[reputation]\ninterior_threshold_ppm = 400_000\nboundary_threshold_ppm = 450_000\n";
        assert!(matches!(
            PolicyParams::parse_toml(inverted),
            Err(PolicyParamError::ValidationFailed(_))
        ));

        let low_pop = "[regional]\nintersectional_min_population = 4_999\n";
        assert!(matches!(
            PolicyParams::parse_toml(low_pop),
            Err(PolicyParamError::ValidationFailed(_))
        ));

        let low_quorum = "[reputation]\ndefault_min_quorum = 2\n";
        assert!(matches!(
            PolicyParams::parse_toml(low_quorum),
            Err(PolicyParamError::ValidationFailed(_))
        ));

        let bad_schema = "schema_version = 2\n";
        assert!(matches!(
            PolicyParams::parse_toml(bad_schema),
            Err(PolicyParamError::ValidationFailed(_))
        ));

        let bad_epoch = "policy_epoch = 0\n";
        assert!(matches!(
            PolicyParams::parse_toml(bad_epoch),
            Err(PolicyParamError::ValidationFailed(_))
        ));
    }
}
