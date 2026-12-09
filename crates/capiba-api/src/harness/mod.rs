#![forbid(unsafe_code)]

//! Capiba Stochological AI Harness (`stochology-v1`).
//!
//! Integrates the deterministic [`capiba_core::harness`] core (`step`, `accept`, `observe_turn`,
//! `FdeState`, and the 7 guard sites `T1`–`T7`) with read-only OLTP store queries
//! (`capiba-store`), strict post-generation citation verification, and a verifiable SHA-256 receipt.

mod filter;
mod verification;

#[cfg(test)]
mod tests;

use std::collections::HashSet;

use capiba_core::harness::{Bounds, HarnessError, Instrument, Regime, Score};
use capiba_lakehouse::diagnostics::GoldDiagnosticsReport;
use capiba_store::capital_repo::EquivocationCertificateOut;
use capiba_store::official_index::EpistemicBlindSpotOut;
use serde::{Deserialize, Serialize};

pub use filter::{
    build_territory_evidence_bundle, build_territory_evidence_bundle_with_params,
    enrich_bundle_with_gold_diagnostics, enrich_bundle_with_perimeter_theta,
    enrich_bundle_with_vector_lakehouse, resolve_provisional_rollup_provenance_db,
    resolve_regional_harness_scope_db, stamp_provisional_rollup_provenance,
};
pub use verification::{
    build_algedonic_redirect_report, build_deterministic_fallback_report,
    build_stochological_system_prompt, canonical_evidence_ref_id, verify_llm_output,
};

pub(super) const DEFAULT_ACCEPT_PPM: i64 = 400_000;
pub(super) const DEFAULT_BAND_WIDTH_PPM: i64 = 150_000;
pub(super) const DEFAULT_BUDGET_MS: i64 = 30_000;
/// Base SQL tool budget in `build_territory_evidence_bundle` (`P1-3A1`);
/// active vector collections add `+active_cols.len()` in `enrich_bundle_with_vector_lakehouse`.
pub(super) const DEFAULT_MAX_TOOLS: u8 = 8;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidentialClaim {
    pub text: String,
    pub evidentiality: String,
    pub source_refs: Vec<String>,
    pub verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreeQuestionFilter {
    pub falsifier: String,
    pub downside_asymmetry: String,
    pub archive_blind_spots: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceSourceRef {
    pub ref_id: String,
    pub label: String,
    pub fde: String,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FdeSummary {
    pub true_count: usize,
    pub false_count: usize,
    pub neither_gaps: usize,
    pub both_conflicts: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegionalHarnessScope {
    pub mesh_id: String,
    pub region_id: String,
    pub leaf_territory_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessReport {
    pub regime: String,
    pub regime_label: String,
    pub verdict: String,
    pub verdict_label: String,
    pub unparsable_reason: Option<String>,
    pub leontief_fold_pct: Option<f64>,
    pub weakest_site: Option<String>,
    pub weakest_site_label: Option<String>,
    pub weakest_axis: Option<String>,
    pub probe_fraction_pct: Option<f64>,
    pub evidential_claims: Vec<EvidentialClaim>,
    pub fde_summary: FdeSummary,
    pub fde_conflicts: Vec<String>,
    pub archive_gaps: Vec<String>,
    pub three_question_filter: ThreeQuestionFilter,
    pub reversible_options: Vec<String>,
    pub sources_consulted: Vec<EvidenceSourceRef>,
    pub unverified_citations_blocked: usize,
    pub requires_official_redirect: bool,
    pub official_redirect_message: Option<String>,
    pub tts_seconds: i64,
    pub ttr_seconds: Option<i64>,
    pub vital_halt_triggered: bool,
    pub survival_clock: SurvivalClockAssessment,
    pub epistemic_blind_spot: Option<EpistemicBlindSpotOut>,
    pub equivocation_certificates: Vec<EquivocationCertificateOut>,
    #[serde(default)]
    pub distinct_verified_refs_count: usize,
    #[serde(default)]
    pub echo_claims_count: usize,
    #[serde(default)]
    pub fde_conflict_omission_appended: bool,
    #[serde(default)]
    pub accept_threshold_ppm: i64,
    #[serde(default)]
    pub band_width_ppm: i64,
    #[serde(default)]
    pub answer_word_count: usize,
    #[serde(default)]
    pub cognitive_budget_exceeded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regional_scope: Option<RegionalHarnessScope>,
    pub receipt_sha256: String,
}

#[derive(Debug, Clone)]
pub struct EvidenceBundle {
    pub territory_id: Option<String>,
    pub territory_label: String,
    pub regional_scope: Option<RegionalHarnessScope>,
    pub context_lines: Vec<String>,
    pub valid_ref_ids: HashSet<String>,
    pub sources_consulted: Vec<EvidenceSourceRef>,
    pub fde_summary: FdeSummary,
    pub fde_conflicts: Vec<String>,
    pub archive_gaps: Vec<String>,
    pub site_scores: [Score; 7],
    pub instrument: Instrument,
    pub bounds: Bounds,
    pub gov_channel_ok: bool,
    pub tools_used: u8,
    pub max_tools: u8,
    pub evidence_hashes: Vec<String>,
    pub tts_seconds: i64,
    pub ttr_seconds: Option<i64>,
    pub vital_halt_triggered: bool,
    pub survival_clock: SurvivalClockAssessment,
    pub epistemic_blind_spot: Option<EpistemicBlindSpotOut>,
    pub equivocation_certificates: Vec<EquivocationCertificateOut>,
    pub seal_error: Option<HarnessError>,
    pub regime: Regime,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SurvivalClockAssessment {
    pub tts_seconds: i64,
    pub ttr_seconds: Option<i64>,
    pub ttr_p90_seconds: Option<i64>,
    pub ttr_median_seconds: Option<i64>,
    pub ttr_sample_n: usize,
    pub censored_ratio_ppm: Option<i64>,
    pub corroborated_backlog_max_secs: Option<i64>,
    pub backlog_age_alert: bool,
    #[serde(default)]
    pub ttr_source: String,
    #[serde(default)]
    pub ttr_censored_underestimate_warning: bool,
    #[serde(default)]
    pub ttr_p90_mnar_saturated: bool,
    pub halt_triggered: bool,
}

#[allow(dead_code)]
fn _gold_diagnostics_type_anchor(_: &GoldDiagnosticsReport) {}
