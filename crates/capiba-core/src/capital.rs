//! Deterministic Financial vs. Field Divergence and System 3* (High-Value Silence) detector.
//!
//! All monetary values are integer cents (`i64`) and ratios are in `ppm` (`SCALE = 1_000_000`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use capiba_stoch::math::CoddValue;

use crate::policy_params::CapitalPolicyParams;
use crate::reputation::{SCALE, ppm_to_tenths_pct};
use crate::sha256::sha256_hex;

pub const HIGH_PAID_RATIO_PPM: i64 = 600_000;        // >= 60% paid
pub const HIGH_AMENDMENT_RATIO_PPM: i64 = 150_000;   // >= 15% amendment
pub const HIGH_VALUE_SILENCE_CENTS: i64 = 50_000_000; // R$ 500,000.00
pub const MIN_HIGH_VALUE_SILENCE_CENTS: i64 = 5_000_000; // R$ 50,000.00
pub const MIN_CONTRACTS_FOR_CONCENTRATION: usize = 5;
pub const DEFAULT_S3STAR_SPOT_CHECK_RATE_PPM: i64 = 50_000; // 5% auditable draw below threshold
/// Cláusula Pétrea I: maximum share of annual stewardship budget from any single funder (5.0% = 50,000 ppm).
pub const STEWARDSHIP_MAX_SINGLE_FUNDER_PPM: i64 = 50_000;
/// High electoral concentration threshold (HHI >= 2,500 on 0..=10,000 scale).
pub const HIGH_ELECTORAL_HHI_10000: i64 = 2_500;
/// High discretionary parliamentary amendments share relative to RCL (5.0% = 50,000 ppm).
pub const HIGH_DISCRETIONARY_AMENDMENT_RCL_PPM: i64 = 50_000;
/// Threshold at which a single hub municipality captures >= 50% of an intermunicipal consortium.
pub const HUB_CAPTURE_ALERT_PPM: i64 = 500_000;
/// Minimum S3* field divergences against regulator stance to trigger S1 -> S2/S3 parallel gate.
pub const REGULATOR_PARALLEL_GATE_MIN_S3_DIVERGENCES: i64 = 2;
/// Maximum response SLA (in days) before regulator inertia triggers S1 -> S2/S3 parallel gate.
pub const REGULATOR_PARALLEL_GATE_SLA_DAYS: i64 = 60;

/// Result of Cláusula Pétrea I check capping a single stewardship funder at 5% of annual budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StewardshipCapCheck {
    pub funder_share_ppm: i64,
    pub max_allowed_ppm: i64,
    pub exceeds_cap: bool,
}

/// Evaluates a funder's cumulative annual contribution against the 5% (`50,000 ppm`) Cláusula Pétrea I cap.
/// Uses pure integer ceiling division so even 1 centavo above 5.0000% sets `exceeds_cap = true`.
#[must_use]
pub fn evaluate_stewardship_funder_cap(
    funder_total_cents: i64,
    annual_budget_cents: i64,
) -> Option<StewardshipCapCheck> {
    if funder_total_cents < 0 || annual_budget_cents <= 0 {
        return None;
    }
    let num = i128::from(funder_total_cents).checked_mul(i128::from(SCALE))?;
    let den = i128::from(annual_budget_cents);
    let share_ppm_i128 = if num == 0 {
        0
    } else {
        num.checked_add(den - 1)? / den
    };
    let funder_share_ppm = i64::try_from(share_ppm_i128).unwrap_or(i64::MAX);
    Some(StewardshipCapCheck {
        funder_share_ppm,
        max_allowed_ppm: STEWARDSHIP_MAX_SINGLE_FUNDER_PPM,
        exceeds_cap: funder_share_ppm > STEWARDSHIP_MAX_SINGLE_FUNDER_PPM,
    })
}

/// Concentration share (`C1` / `C3`) in parts per million, gated on `n >= 5` (`DEC-017`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConcentrationShares {
    pub c1_ppm: i64,
    pub c3_ppm: i64,
    pub n_contracts: usize,
    pub total_cents: i64,
}

/// Computes integer `C1` and `C3` concentration shares in ppm for contracts in a jurisdiction,
/// returning `None` when `n < 5` or total sum `<= 0` to prevent illusory concentration on tiny samples (`DEC-017`).
#[must_use]
pub fn compute_concentration_shares_ppm(values_cents: &[i64]) -> Option<ConcentrationShares> {
    compute_concentration_shares_ppm_with_params(values_cents, &CapitalPolicyParams::default())
}

/// Versioned-policy variant of [`compute_concentration_shares_ppm`].
#[must_use]
pub fn compute_concentration_shares_ppm_with_params(
    values_cents: &[i64],
    params: &CapitalPolicyParams,
) -> Option<ConcentrationShares> {
    let positives: Vec<i64> = values_cents.iter().copied().filter(|&v| v > 0).collect();
    if positives.len() < params.min_contracts_for_concentration.max(1) {
        return None;
    }
    let mut sorted = positives;
    sorted.sort_unstable_by(|a, b| b.cmp(a));
    let total: i128 = sorted.iter().map(|&v| i128::from(v)).sum();
    if total <= 0 {
        return None;
    }
    let c1_num = i128::from(sorted[0]) * i128::from(SCALE);
    let c3_sum: i128 = sorted.iter().take(3).map(|&v| i128::from(v)).sum();
    let c3_num = c3_sum * i128::from(SCALE);
    Some(ConcentrationShares {
        c1_ppm: i64::try_from(c1_num / total).unwrap_or(SCALE).clamp(0, SCALE),
        c3_ppm: i64::try_from(c3_num / total).unwrap_or(SCALE).clamp(0, SCALE),
        n_contracts: sorted.len(),
        total_cents: i64::try_from(total).unwrap_or(i64::MAX),
    })
}

/// Deterministic, auditable per-epoch random selection for below-threshold S3* spot-checks
/// against threshold bunching (`DEC-036`, `07:213`). Reproducible by any external auditor.
#[must_use]
pub fn is_s3star_random_spot_check(
    contract_id: &str,
    territory_id: &str,
    epoch_key: &str,
    sample_rate_ppm: i64,
) -> bool {
    let rate = sample_rate_ppm.clamp(0, SCALE);
    if rate == 0 {
        return false;
    }
    if rate >= SCALE {
        return true;
    }
    let digest = sha256_hex(
        format!("s3star-spot-check:v1|{epoch_key}|{territory_id}|{contract_id}").as_bytes(),
    );
    let prefix = digest.get(0..16).unwrap_or("ffffffffffffffff");
    let bucket = u64::from_str_radix(prefix, 16).unwrap_or(u64::MAX) % (SCALE as u64);
    bucket < (rate as u64)
}

/// Resolves the effective high-value silence threshold (System 3*) in cents from the authorized
/// municipal LOA (0.5% clamped between R$ 50k and R$ 500k), with fallback to IBGE population band
/// and a R$ 500k national default floor.
#[must_use]
pub fn effective_high_value_silence_cents(
    municipal_loa_authorized_cents: Option<i64>,
    population: Option<i64>,
) -> (i64, &'static str) {
    effective_high_value_silence_cents_with_params(
        municipal_loa_authorized_cents,
        population,
        &CapitalPolicyParams::default(),
    )
}

/// Versioned-policy variant of [`effective_high_value_silence_cents`].
#[must_use]
pub fn effective_high_value_silence_cents_with_params(
    municipal_loa_authorized_cents: Option<i64>,
    population: Option<i64>,
    params: &CapitalPolicyParams,
) -> (i64, &'static str) {
    let min_silence = params.min_high_value_silence_cents.max(1);
    let max_silence = params.high_value_silence_cents.max(min_silence);
    if let Some(loa) = municipal_loa_authorized_cents.filter(|&v| v > 0) {
        let scaled = (loa / 200).clamp(min_silence, max_silence);
        (scaled, "loa_0_5pct_clamped")
    } else if let Some(pop) = population.filter(|&v| v > 0) {
        let band = if pop < 20_000 {
            10_000_000_i64.clamp(min_silence, max_silence)
        } else if pop < 100_000 {
            25_000_000_i64.clamp(min_silence, max_silence)
        } else {
            max_silence
        };
        (band, "ibge_population_band")
    } else {
        (max_silence, "national_default_500k")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservabilityStatus {
    DivergenceAlert,
    UnverifiedHighValueSilence,
    VerifiedRegularS3Star,
    ActiveMonitored,
}

impl ObservabilityStatus {
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::DivergenceAlert => "divergence_alert",
            Self::UnverifiedHighValueSilence => "unverified_high_value_silence",
            Self::VerifiedRegularS3Star => "verified_regular_s3star",
            Self::ActiveMonitored => "active_monitored",
        }
    }

    pub const fn label_pt(self) -> &'static str {
        match self {
            Self::DivergenceAlert => "Alerta de Divergência (Pago × Campo)",
            Self::UnverifiedHighValueSilence => "Não Auditado em Campo (Silêncio de Alto Valor — S3*)",
            Self::VerifiedRegularS3Star => "Verificado Regular em Campo (S3*)",
            Self::ActiveMonitored => "Em Monitoramento Comunitário",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContractAuditInput {
    pub initial_value_cents: i64,
    pub amendments_value_cents: i64,
    pub paid_value_cents: i64,
    pub total_signals: i64,
    pub corroborated_signals: i64,
    pub affected_facilities: i64,
    pub field_audits_count: i64,
    pub field_audit_irregularities: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaidDisbursementState {
    Measured,
    UnknownSourceOmitted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractAuditResult {
    pub total_value_cents: i64,
    pub paid_ratio_ppm: i64,
    pub amendment_ratio_ppm: i64,
    pub capital_divergence_alert: bool,
    pub divergence_reasons: Vec<String>,
    pub observability_status: ObservabilityStatus,
    pub paid_disbursement_state: PaidDisbursementState,
    pub s3star_reopened: bool,
}

fn format_tenths_pct(ppm: i64) -> String {
    let tenths = ppm_to_tenths_pct(ppm);
    format!("{}.{}%", tenths / 10, (tenths % 10).abs())
}

pub fn evaluate_contract_audit(input: ContractAuditInput) -> ContractAuditResult {
    evaluate_contract_audit_with_threshold(input, HIGH_VALUE_SILENCE_CENTS)
}

pub fn evaluate_contract_audit_with_threshold(
    input: ContractAuditInput,
    silence_threshold_cents: i64,
) -> ContractAuditResult {
    evaluate_contract_audit_with_disbursement(
        input,
        silence_threshold_cents,
        PaidDisbursementState::Measured,
    )
}

pub fn evaluate_contract_audit_with_disbursement(
    input: ContractAuditInput,
    silence_threshold_cents: i64,
    disbursement: PaidDisbursementState,
) -> ContractAuditResult {
    evaluate_contract_audit_with_reopen(input, silence_threshold_cents, disbursement, false)
}

/// Evaluates contract audit considering disbursement state and any System 3* reopening
/// triggered by a new amendment or payment after the last regular field audit (`DEC-048`).
pub fn evaluate_contract_audit_with_reopen(
    input: ContractAuditInput,
    silence_threshold_cents: i64,
    disbursement: PaidDisbursementState,
    s3star_reopened: bool,
) -> ContractAuditResult {
    evaluate_contract_audit_with_params(
        input,
        silence_threshold_cents,
        disbursement,
        s3star_reopened,
        &CapitalPolicyParams::default(),
    )
}

/// Versioned-policy variant of [`evaluate_contract_audit_with_reopen`].
pub fn evaluate_contract_audit_with_params(
    input: ContractAuditInput,
    silence_threshold_cents: i64,
    disbursement: PaidDisbursementState,
    s3star_reopened: bool,
    params: &CapitalPolicyParams,
) -> ContractAuditResult {
    let total_cents = input
        .initial_value_cents
        .saturating_add(input.amendments_value_cents);
    let paid_ratio_ppm = if total_cents > 0 {
        input.paid_value_cents.saturating_mul(SCALE) / total_cents
    } else {
        0
    };
    let amendment_ratio_ppm = if input.initial_value_cents > 0 {
        input.amendments_value_cents.saturating_mul(SCALE) / input.initial_value_cents
    } else {
        0
    };

    let mut reasons = Vec::new();
    let paid_known = disbursement == PaidDisbursementState::Measured;
    let high_flow = (paid_known && paid_ratio_ppm >= params.high_paid_ratio_ppm)
        || amendment_ratio_ppm >= params.high_amendment_ratio_ppm;
    let corroborated_cluster = input.corroborated_signals >= 2 && input.affected_facilities >= 2;

    if high_flow && (input.corroborated_signals >= 2 || input.affected_facilities >= 2) {
        if paid_known {
            reasons.push(format!(
                "Desembolso/aditivo elevado ({} pago; {} de aditivo) simultâneo a {} relato(s) corroborado(s) em {} unidade(s).",
                format_tenths_pct(paid_ratio_ppm),
                format_tenths_pct(amendment_ratio_ppm),
                input.corroborated_signals,
                input.affected_facilities
            ));
        } else {
            reasons.push(format!(
                "Aditivo elevado ({}; desembolso não informado pela fonte) simultâneo a {} relato(s) corroborado(s) em {} unidade(s).",
                format_tenths_pct(amendment_ratio_ppm),
                input.corroborated_signals,
                input.affected_facilities
            ));
        }
    } else if !paid_known && corroborated_cluster {
        reasons.push(format!(
            "Divergência sob desembolso não informado pela fonte (Codd A-mark; {} de aditivo): {} relato(s) corroborado(s) em {} unidade(s).",
            format_tenths_pct(amendment_ratio_ppm),
            input.corroborated_signals,
            input.affected_facilities
        ));
    }

    if input.field_audit_irregularities > 0 {
        if paid_known {
            reasons.push(format!(
                "Vistoria comunitária Sistema 3* apontou {} irregularidade(s)/bloqueio(s) em contrato com {} já pago.",
                input.field_audit_irregularities,
                format_tenths_pct(paid_ratio_ppm)
            ));
        } else {
            reasons.push(format!(
                "Vistoria comunitária Sistema 3* apontou {} irregularidade(s)/bloqueio(s) em contrato com desembolso não informado pela fonte.",
                input.field_audit_irregularities
            ));
        }
    }

    let effective_reopened = s3star_reopened && input.field_audits_count > 0 && input.field_audit_irregularities == 0;
    let divergence_alert = !reasons.is_empty();
    let observability_status = if divergence_alert {
        ObservabilityStatus::DivergenceAlert
    } else if input.total_signals == 0
        && (input.field_audits_count == 0 || effective_reopened)
        && total_cents >= silence_threshold_cents
    {
        ObservabilityStatus::UnverifiedHighValueSilence
    } else if input.field_audits_count > 0
        && input.field_audit_irregularities == 0
        && input.corroborated_signals == 0
        && !effective_reopened
    {
        ObservabilityStatus::VerifiedRegularS3Star
    } else {
        ObservabilityStatus::ActiveMonitored
    };

    ContractAuditResult {
        total_value_cents: total_cents,
        paid_ratio_ppm,
        amendment_ratio_ppm,
        capital_divergence_alert: divergence_alert,
        divergence_reasons: reasons,
        observability_status,
        paid_disbursement_state: disbursement,
        s3star_reopened: effective_reopened,
    }
}

/// Epistemic typing of edges in the civic fiscal-corporate graph (`CsrCivicGraph` / `fiscal_flow_edges`).
///
/// Only [`FiscalEdgeKind::DeterministicKey`] creates a causal edge authorized to sum `weight_cents`
/// and trigger `capital_divergence_alert`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FiscalEdgeKind {
    /// Verifiable deterministic link (e.g. Mandate -> Emenda -> Convênio -> PNCP Contract -> CNPJ-14 -> CNES/INEP).
    DeterministicKey,
    /// Structural/corporate affiliation (QSA, `cnpj_root_8`, concessionaire territory, or homonymy check lead).
    StructuralAffiliation,
    /// Fungible general budget pool (FPM, FUNDEB, FNS, LOA) with zero causal contract link.
    FungiblePool,
    /// Unitemized transfer without action plan (e.g. Emenda Pix without plan), never causal.
    OpaqueGap,
}

impl FiscalEdgeKind {
    /// Parses canonical PascalCase or snake_case edge kind strings.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
        match norm.as_str() {
            "deterministickey" | "deterministic_key" => Some(Self::DeterministicKey),
            "structuralaffiliation" | "structural_affiliation" => {
                Some(Self::StructuralAffiliation)
            }
            "fungiblepool" | "fungible_pool" => Some(Self::FungiblePool),
            "opaquegap" | "opaque_gap" => Some(Self::OpaqueGap),
            _ => None,
        }
    }

    /// Canonical code aligned with `fiscal_flow_edges.edge_kind`.
    #[must_use]
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::DeterministicKey => "DeterministicKey",
            Self::StructuralAffiliation => "StructuralAffiliation",
            Self::FungiblePool => "FungiblePool",
            Self::OpaqueGap => "OpaqueGap",
        }
    }

    /// Returns `true` iff this edge kind is authorized to sum `weight_cents` in causal monetary flows.
    #[must_use]
    pub const fn can_sum_weight_cents(self) -> bool {
        matches!(self, Self::DeterministicKey)
    }

    /// Returns `true` iff this edge kind can trigger `capital_divergence_alert` (`true` only for `DeterministicKey`).
    #[must_use]
    pub const fn can_trigger_capital_divergence(self) -> bool {
        matches!(self, Self::DeterministicKey)
    }

    /// Returns `true` iff this edge creates a causal fiscal-flow edge (never `FungiblePool` or `OpaqueGap`).
    #[must_use]
    pub const fn creates_causal_edge(self) -> bool {
        matches!(self, Self::DeterministicKey)
    }

    /// Returns `true` when the edge represents structural/homonymy affiliation rather than direct causal payment.
    #[must_use]
    pub const fn is_internal_homonymy_lead_only(self) -> bool {
        matches!(self, Self::StructuralAffiliation)
    }

    /// Returns `true` when the edge must remain isolated as non-causal aggregated budget context.
    #[must_use]
    pub const fn is_aggregated_budget_context_only(self) -> bool {
        matches!(self, Self::FungiblePool | Self::OpaqueGap)
    }
}

/// Resolution of contract disbursement against active TCE/TCM connectors.
///
/// When `paid_value_cents == 0` and no active TCE/TCM connector exists (e.g. PNCP-only UFs),
/// disbursement is represented as [`CoddValue::ApplicableUnknown`] (`DisbursementConnectorPending`)
/// rather than a punitive omission or a synthetic measured zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisbursementConnectorPending {
    pub codd_value: CoddValue,
    pub pending_connector: bool,
    pub paid_disbursement_state: PaidDisbursementState,
}

impl DisbursementConnectorPending {
    /// Resolves `paid_value_cents` and connector status into Codd 4-state disbursement semantics.
    #[must_use]
    pub const fn resolve(
        paid_value_cents: i64,
        has_active_tce_tcm_connector: bool,
    ) -> Self {
        if paid_value_cents < 0 {
            Self {
                codd_value: CoddValue::ApplicableUnknown,
                pending_connector: !has_active_tce_tcm_connector,
                paid_disbursement_state: PaidDisbursementState::UnknownSourceOmitted,
            }
        } else if paid_value_cents == 0 && !has_active_tce_tcm_connector {
            Self {
                codd_value: CoddValue::ApplicableUnknown,
                pending_connector: true,
                paid_disbursement_state: PaidDisbursementState::UnknownSourceOmitted,
            }
        } else {
            Self {
                codd_value: CoddValue::Known(paid_value_cents),
                pending_connector: false,
                paid_disbursement_state: PaidDisbursementState::Measured,
            }
        }
    }

    /// Returns `true` when this pending connector must NEVER be treated as punitive willful omission.
    #[must_use]
    pub const fn is_punitive_omission(self) -> bool {
        false
    }

    /// Stable machine code for the resolved disbursement state.
    #[must_use]
    pub const fn status_code(self) -> &'static str {
        if self.pending_connector {
            "disbursement_connector_pending"
        } else {
            match self.codd_value {
                CoddValue::Known(_) => "measured",
                CoddValue::ApplicableUnknown => "unknown_source_omitted",
                CoddValue::Inapplicable => "inapplicable",
                CoddValue::NotAskable => "not_askable",
            }
        }
    }
}

/// Resolves contract disbursement into [`DisbursementConnectorPending`].
#[must_use]
pub const fn resolve_disbursement_state(
    paid_value_cents: i64,
    has_active_tce_tcm_connector: bool,
) -> DisbursementConnectorPending {
    DisbursementConnectorPending::resolve(paid_value_cents, has_active_tce_tcm_connector)
}

/// Evaluates contract audit using active TCE/TCM connector status to avoid false zero-paid alerts.
#[must_use]
pub fn evaluate_contract_audit_with_connector(
    input: ContractAuditInput,
    silence_threshold_cents: i64,
    has_active_tce_tcm_connector: bool,
    s3star_reopened: bool,
) -> ContractAuditResult {
    let resolved = DisbursementConnectorPending::resolve(
        input.paid_value_cents,
        has_active_tce_tcm_connector,
    );
    evaluate_contract_audit_with_reopen(
        input,
        silence_threshold_cents,
        resolved.paid_disbursement_state,
        s3star_reopened,
    )
}

/// Input for evaluating clientelism risk co-occurrence (`mandate_territory_votes` HHI + discretionary amendments / RCL).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientelismRiskInput {
    /// Electoral vote concentration HHI on canonical `0..=10_000` scale.
    pub electoral_hhi_10000: i64,
    /// Sum of Emenda Pix + individual parliamentary amendments in cents.
    pub emendas_pix_plus_individuais_cents: i64,
    /// Municipal Net Current Revenue (RCL) in cents.
    pub rcl_cents: i64,
    /// Presence of an unitemized `FiscalEdgeKind::OpaqueGap` transfer.
    pub has_opaque_gap: bool,
    /// Presence of a verified S3* field divergence/irregularity.
    pub has_s3star_divergence: bool,
}

/// Detailed clientelism risk assessment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientelismRiskAssessment {
    pub alert: bool,
    pub high_electoral_hhi: bool,
    pub discretionary_rcl_ratio_ppm: CoddValue,
    pub high_discretionary_rcl_ratio: bool,
    pub has_opaque_gap_or_s3star: bool,
}

/// Evaluates clientelism risk with custom thresholds (`hhi_threshold_10000`, `ratio_threshold_ppm`).
#[must_use]
pub fn evaluate_clientelism_risk_with_thresholds(
    input: ClientelismRiskInput,
    min_hhi_10000: i64,
    min_discretionary_rcl_ratio_ppm: i64,
) -> ClientelismRiskAssessment {
    let high_electoral_hhi = input.electoral_hhi_10000 >= min_hhi_10000.max(0);
    let discretionary_rcl_ratio_ppm =
        if input.rcl_cents > 0 && input.emendas_pix_plus_individuais_cents >= 0 {
            let num = i128::from(input.emendas_pix_plus_individuais_cents) * i128::from(SCALE);
            let ratio = i64::try_from(num / i128::from(input.rcl_cents)).unwrap_or(i64::MAX);
            CoddValue::Known(ratio)
        } else {
            CoddValue::ApplicableUnknown
        };
    let high_discretionary_rcl_ratio = matches!(
        discretionary_rcl_ratio_ppm,
        CoddValue::Known(r) if r >= min_discretionary_rcl_ratio_ppm.max(0)
    );
    let has_opaque_gap_or_s3star = input.has_opaque_gap || input.has_s3star_divergence;
    let alert = high_electoral_hhi && high_discretionary_rcl_ratio && has_opaque_gap_or_s3star;
    ClientelismRiskAssessment {
        alert,
        high_electoral_hhi,
        discretionary_rcl_ratio_ppm,
        high_discretionary_rcl_ratio,
        has_opaque_gap_or_s3star,
    }
}

/// Evaluates clientelism risk using canonical thresholds ([`HIGH_ELECTORAL_HHI_10000`], [`HIGH_DISCRETIONARY_AMENDMENT_RCL_PPM`]).
#[must_use]
pub fn evaluate_clientelism_risk(input: ClientelismRiskInput) -> ClientelismRiskAssessment {
    evaluate_clientelism_risk_with_params(input, &CapitalPolicyParams::default())
}

/// Versioned-policy variant of [`evaluate_clientelism_risk`].
#[must_use]
pub fn evaluate_clientelism_risk_with_params(
    input: ClientelismRiskInput,
    params: &CapitalPolicyParams,
) -> ClientelismRiskAssessment {
    evaluate_clientelism_risk_with_thresholds(
        input,
        params.high_electoral_hhi_10000,
        params.high_discretionary_amendment_rcl_ppm,
    )
}

/// Triggers ONLY when high electoral HHI AND high `(emendas_pix + individuais) / RCL` co-occur with `OpaqueGap` or S3* divergence.
#[must_use]
pub fn clientelism_risk_alert(input: ClientelismRiskInput) -> bool {
    evaluate_clientelism_risk(input).alert
}

/// Computes `hub_capture_ratio_ppm` (`0..=SCALE`) for an intermunicipal consortium (`munic_consortia`).
///
/// Returns [`CoddValue::ApplicableUnknown`] when `consortium_total_cents <= 0` or `hub_captured_cents < 0`.
#[must_use]
pub fn hub_capture_ratio_ppm(hub_captured_cents: i64, consortium_total_cents: i64) -> CoddValue {
    if hub_captured_cents < 0 || consortium_total_cents <= 0 {
        return CoddValue::ApplicableUnknown;
    }
    let ratio = (i128::from(hub_captured_cents) * i128::from(SCALE))
        / i128::from(consortium_total_cents);
    CoddValue::Known(i64::try_from(ratio).unwrap_or(SCALE).clamp(0, SCALE))
}

/// Summary of hub capture concentration within an intermunicipal consortium (`munic_consortia`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsortiumHubCapture {
    pub member_count: usize,
    pub hub_captured_cents: i64,
    pub consortium_total_cents: i64,
    pub hub_capture_ratio_ppm: i64,
    pub hub_capture_alert: bool,
}

/// Evaluates consortium hub capture from per-municipality contract/disbursement allocations (`>= 2` members).
#[must_use]
pub fn evaluate_consortium_hub_capture(
    member_allocations_cents: &[i64],
) -> Option<ConsortiumHubCapture> {
    evaluate_consortium_hub_capture_with_params(
        member_allocations_cents,
        &CapitalPolicyParams::default(),
    )
}

/// Versioned-policy variant of [`evaluate_consortium_hub_capture`].
#[must_use]
pub fn evaluate_consortium_hub_capture_with_params(
    member_allocations_cents: &[i64],
    params: &CapitalPolicyParams,
) -> Option<ConsortiumHubCapture> {
    if member_allocations_cents.len() < 2 {
        return None;
    }
    let mut total: i128 = 0;
    let mut max_member: i64 = 0;
    for &val in member_allocations_cents {
        if val < 0 {
            return None;
        }
        total = total.checked_add(i128::from(val))?;
        if val > max_member {
            max_member = val;
        }
    }
    if total <= 0 {
        return None;
    }
    let ratio_i128 = (i128::from(max_member) * i128::from(SCALE)) / total;
    let ratio_ppm = i64::try_from(ratio_i128).unwrap_or(SCALE).clamp(0, SCALE);
    Some(ConsortiumHubCapture {
        member_count: member_allocations_cents.len(),
        hub_captured_cents: max_member,
        consortium_total_cents: i64::try_from(total).unwrap_or(i64::MAX),
        hub_capture_ratio_ppm: ratio_ppm,
        hub_capture_alert: ratio_ppm >= params.hub_capture_alert_ppm,
    })
}

/// Pure-integer input for regulatory capture / inertia metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegulatoryInertiaInput {
    pub total_responses: i64,
    pub protelatory_responses: i64,
    pub total_s3_audits: i64,
    pub regulator_s3_divergences: i64,
    pub tariff_hike_under_stress_flag: bool,
    pub fines_imposed_cents: i64,
    pub fines_collected_cents: i64,
    pub max_response_sla_days: i64,
}

/// Regulatory inertia metrics and S1 -> S2/S3 parallel gate status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegulatoryInertiaMetrics {
    pub protelatory_response_ppm: CoddValue,
    pub regulator_s3_divergence_ppm: CoddValue,
    pub tariff_hike_under_stress_flag: bool,
    pub fine_collection_ppm: CoddValue,
    pub regulator_s3_divergences: i64,
    pub max_response_sla_days: i64,
    pub parallel_gate_triggered: bool,
}

impl RegulatoryInertiaMetrics {
    /// Returns `true` when the parallel S1 -> S2/S3 gate (`PROCON + DPE/DPU + MP + TCE/TCU + CADE`) must trigger.
    #[must_use]
    pub const fn should_trigger_parallel_gate(&self) -> bool {
        should_trigger_regulator_parallel_gate(
            self.regulator_s3_divergences,
            self.max_response_sla_days,
        )
    }
}

/// Returns `true` when regulatory inertia triggers the parallel S1 -> S2/S3 gate (`>= 2` S3* divergences OR `SLA > 60d`).
#[must_use]
pub const fn should_trigger_regulator_parallel_gate(
    s3_divergences: i64,
    sla_days: i64,
) -> bool {
    s3_divergences >= REGULATOR_PARALLEL_GATE_MIN_S3_DIVERGENCES
        || sla_days > REGULATOR_PARALLEL_GATE_SLA_DAYS
}

/// Versioned-policy variant of [`should_trigger_regulator_parallel_gate`].
#[must_use]
pub const fn should_trigger_regulator_parallel_gate_with_params(
    s3_divergences: i64,
    sla_days: i64,
    params: &CapitalPolicyParams,
) -> bool {
    s3_divergences >= params.regulator_parallel_gate_min_s3_divergences
        || sla_days > params.regulator_parallel_gate_sla_days
}

fn clamped_ratio_ppm(num: i64, den: i64) -> i64 {
    if den <= 0 || num <= 0 {
        return 0;
    }
    let raw = (i128::from(num) * i128::from(SCALE)) / i128::from(den);
    i64::try_from(raw).unwrap_or(SCALE).clamp(0, SCALE)
}

/// Computes pure-integer [`RegulatoryInertiaMetrics`] preserving Codd 4-state semantics.
#[must_use]
pub fn compute_regulatory_inertia_metrics(
    input: RegulatoryInertiaInput,
) -> RegulatoryInertiaMetrics {
    compute_regulatory_inertia_metrics_with_params(input, &CapitalPolicyParams::default())
}

/// Versioned-policy variant of [`compute_regulatory_inertia_metrics`].
#[must_use]
pub fn compute_regulatory_inertia_metrics_with_params(
    input: RegulatoryInertiaInput,
    params: &CapitalPolicyParams,
) -> RegulatoryInertiaMetrics {
    let protelatory_response_ppm = if input.total_responses > 0 {
        CoddValue::Known(clamped_ratio_ppm(
            input.protelatory_responses.clamp(0, input.total_responses),
            input.total_responses,
        ))
    } else {
        CoddValue::ApplicableUnknown
    };
    let regulator_s3_divergence_ppm = if input.total_s3_audits > 0 {
        CoddValue::Known(clamped_ratio_ppm(
            input.regulator_s3_divergences.clamp(0, input.total_s3_audits),
            input.total_s3_audits,
        ))
    } else {
        CoddValue::ApplicableUnknown
    };
    let fine_collection_ppm = if input.fines_imposed_cents > 0 {
        CoddValue::Known(clamped_ratio_ppm(
            input.fines_collected_cents.clamp(0, input.fines_imposed_cents),
            input.fines_imposed_cents,
        ))
    } else {
        CoddValue::Inapplicable
    };
    let parallel_gate_triggered = should_trigger_regulator_parallel_gate_with_params(
        input.regulator_s3_divergences,
        input.max_response_sla_days,
        params,
    );

    RegulatoryInertiaMetrics {
        protelatory_response_ppm,
        regulator_s3_divergence_ppm,
        tariff_hike_under_stress_flag: input.tariff_hike_under_stress_flag,
        fine_collection_ppm,
        regulator_s3_divergences: input.regulator_s3_divergences,
        max_response_sla_days: input.max_response_sla_days,
        parallel_gate_triggered,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_divergence_and_high_value_silence() {
        let silent = evaluate_contract_audit(ContractAuditInput {
            initial_value_cents: 1_850_000_000,
            amendments_value_cents: 0,
            paid_value_cents: 1_200_000_000,
            total_signals: 0,
            corroborated_signals: 0,
            affected_facilities: 0,
            field_audits_count: 0,
            field_audit_irregularities: 0,
        });
        assert_eq!(silent.observability_status, ObservabilityStatus::UnverifiedHighValueSilence);
        assert!(!silent.capital_divergence_alert);

        let div = evaluate_contract_audit(ContractAuditInput {
            initial_value_cents: 1_850_000_000,
            amendments_value_cents: 370_000_000,
            paid_value_cents: 1_820_000_000,
            total_signals: 2,
            corroborated_signals: 2,
            affected_facilities: 2,
            field_audits_count: 0,
            field_audit_irregularities: 0,
        });
        assert!(div.capital_divergence_alert);
        assert_eq!(div.observability_status, ObservabilityStatus::DivergenceAlert);
    }

    #[test]
    fn effective_silence_threshold_scales_by_loa_and_population_without_proxy() {
        assert_eq!(
            effective_high_value_silence_cents(Some(1_000_000_000), Some(500_000)),
            (MIN_HIGH_VALUE_SILENCE_CENTS, "loa_0_5pct_clamped")
        );
        assert_eq!(
            effective_high_value_silence_cents(Some(4_000_000_000), None),
            (20_000_000, "loa_0_5pct_clamped")
        );
        assert_eq!(
            effective_high_value_silence_cents(Some(20_000_000_000), None),
            (HIGH_VALUE_SILENCE_CENTS, "loa_0_5pct_clamped")
        );
        assert_eq!(
            effective_high_value_silence_cents(None, Some(15_000)),
            (10_000_000, "ibge_population_band")
        );
        assert_eq!(
            effective_high_value_silence_cents(None, Some(60_000)),
            (25_000_000, "ibge_population_band")
        );
        assert_eq!(
            effective_high_value_silence_cents(None, Some(250_000)),
            (HIGH_VALUE_SILENCE_CENTS, "ibge_population_band")
        );
        assert_eq!(
            effective_high_value_silence_cents(None, None),
            (HIGH_VALUE_SILENCE_CENTS, "national_default_500k")
        );

        let small_city_contract = evaluate_contract_audit_with_threshold(
            ContractAuditInput {
                initial_value_cents: 12_000_000,
                amendments_value_cents: 0,
                paid_value_cents: 6_000_000,
                total_signals: 0,
                corroborated_signals: 0,
                affected_facilities: 0,
                field_audits_count: 0,
                field_audit_irregularities: 0,
            },
            10_000_000,
        );
        assert_eq!(
            small_city_contract.observability_status,
            ObservabilityStatus::UnverifiedHighValueSilence
        );
    }

    #[test]
    fn concentration_shares_require_min_five_contracts_and_spot_check_is_deterministic() {
        assert_eq!(
            compute_concentration_shares_ppm(&[100, 200, 300, 400]),
            None
        );
        let shares = compute_concentration_shares_ppm(&[100, 100, 200, 300, 300])
            .expect("five contracts yield concentration shares");
        assert_eq!(shares.n_contracts, 5);
        assert_eq!(shares.total_cents, 1_000);
        assert_eq!(shares.c1_ppm, 300_000);
        assert_eq!(shares.c3_ppm, 800_000);

        assert!(!is_s3star_random_spot_check("c1", "t1", "2026-W49", 0));
        assert!(is_s3star_random_spot_check("c1", "t1", "2026-W49", SCALE));
        let a = is_s3star_random_spot_check(
            "contract-123",
            "mun-pe-recife",
            "2026-W49",
            DEFAULT_S3STAR_SPOT_CHECK_RATE_PPM,
        );
        let b = is_s3star_random_spot_check(
            "contract-123",
            "mun-pe-recife",
            "2026-W49",
            DEFAULT_S3STAR_SPOT_CHECK_RATE_PPM,
        );
        assert_eq!(a, b);
    }

    #[test]
    fn field_audit_irregularity_triggers_divergence_regardless_of_low_paid_ratio() {
        let low_paid_irreg = evaluate_contract_audit(ContractAuditInput {
            initial_value_cents: 1_000_000_000,
            amendments_value_cents: 0,
            paid_value_cents: 200_000_000, // 20% < 60%
            total_signals: 0,
            corroborated_signals: 0,
            affected_facilities: 0,
            field_audits_count: 1,
            field_audit_irregularities: 1,
        });
        assert!(low_paid_irreg.capital_divergence_alert);
        assert_eq!(
            low_paid_irreg.observability_status,
            ObservabilityStatus::DivergenceAlert
        );
        assert_eq!(
            low_paid_irreg.paid_disbursement_state,
            PaidDisbursementState::Measured
        );
    }

    #[test]
    fn pncp_unknown_disbursement_alerts_corroborated_signals_without_saying_zero_paid() {
        let input = ContractAuditInput {
            initial_value_cents: 1_000_000_000,
            amendments_value_cents: 0,
            paid_value_cents: 0,
            total_signals: 4,
            corroborated_signals: 3,
            affected_facilities: 2,
            field_audits_count: 0,
            field_audit_irregularities: 0,
        };
        // Measured source (e.g., TCE/LicitaCon/SICONFI) with paid=0 must not be labeled UnknownSourceOmitted
        let measured_zero = evaluate_contract_audit(input);
        assert_eq!(
            measured_zero.paid_disbursement_state,
            PaidDisbursementState::Measured
        );
        assert!(!measured_zero.capital_divergence_alert);

        // Source with omitted disbursement (e.g., PNCP) receives explicit UnknownSourceOmitted
        let pncp = evaluate_contract_audit_with_disbursement(
            input,
            HIGH_VALUE_SILENCE_CENTS,
            PaidDisbursementState::UnknownSourceOmitted,
        );
        assert_eq!(
            pncp.paid_disbursement_state,
            PaidDisbursementState::UnknownSourceOmitted
        );
        assert!(pncp.capital_divergence_alert);
        assert_eq!(pncp.observability_status, ObservabilityStatus::DivergenceAlert);
        assert!(pncp.divergence_reasons[0].contains("não informado"));

        let s3_unknown = evaluate_contract_audit_with_disbursement(
            ContractAuditInput {
                initial_value_cents: 1_000_000_000,
                amendments_value_cents: 0,
                paid_value_cents: 0,
                total_signals: 0,
                corroborated_signals: 0,
                affected_facilities: 0,
                field_audits_count: 1,
                field_audit_irregularities: 1,
            },
            HIGH_VALUE_SILENCE_CENTS,
            PaidDisbursementState::UnknownSourceOmitted,
        );
        assert!(s3_unknown.capital_divergence_alert);
        assert!(!s3_unknown.divergence_reasons[0].contains("0.0% já pago"));
        assert!(s3_unknown.divergence_reasons[0].contains("não informado pela fonte"));
    }

    #[test]
    fn dec048_s3star_reopen_downgrades_regular_status_back_to_silence_or_monitored() {
        let base_input = ContractAuditInput {
            initial_value_cents: 60_000_000,
            amendments_value_cents: 10_000_000,
            paid_value_cents: 30_000_000,
            total_signals: 0,
            corroborated_signals: 0,
            affected_facilities: 0,
            field_audits_count: 1,
            field_audit_irregularities: 0,
        };
        let regular = evaluate_contract_audit_with_reopen(
            base_input,
            HIGH_VALUE_SILENCE_CENTS,
            PaidDisbursementState::Measured,
            false,
        );
        assert_eq!(regular.observability_status, ObservabilityStatus::VerifiedRegularS3Star);
        assert!(!regular.s3star_reopened);

        let reopened_silent = evaluate_contract_audit_with_reopen(
            base_input,
            HIGH_VALUE_SILENCE_CENTS,
            PaidDisbursementState::Measured,
            true,
        );
        assert_eq!(
            reopened_silent.observability_status,
            ObservabilityStatus::UnverifiedHighValueSilence
        );
        assert!(reopened_silent.s3star_reopened);

        let reopened_below_threshold = evaluate_contract_audit_with_reopen(
            ContractAuditInput {
                initial_value_cents: 10_000_000,
                amendments_value_cents: 2_000_000,
                ..base_input
            },
            HIGH_VALUE_SILENCE_CENTS,
            PaidDisbursementState::Measured,
            true,
        );
        assert_eq!(
            reopened_below_threshold.observability_status,
            ObservabilityStatus::ActiveMonitored
        );
        assert!(reopened_below_threshold.s3star_reopened);
    }

    #[test]
    fn stewardship_funder_cap_enforces_clausula_petrea_5pct_ceiling() {
        // Exact 5.0% allowed
        let exact = evaluate_stewardship_funder_cap(50_000_000, 1_000_000_000).expect("valid");
        assert_eq!(exact.funder_share_ppm, 50_000);
        assert_eq!(exact.max_allowed_ppm, STEWARDSHIP_MAX_SINGLE_FUNDER_PPM);
        assert!(!exact.exceeds_cap);

        // Even 1 cent above 5.0% is rejected via integer ceiling division
        let over_one_cent =
            evaluate_stewardship_funder_cap(50_000_001, 1_000_000_000).expect("valid");
        assert_eq!(over_one_cent.funder_share_ppm, 50_001);
        assert!(over_one_cent.exceeds_cap);

        // Zero contribution is valid
        let zero = evaluate_stewardship_funder_cap(0, 1_000_000_000).expect("valid zero");
        assert_eq!(zero.funder_share_ppm, 0);
        assert!(!zero.exceeds_cap);

        // Invalid inputs return None
        assert!(evaluate_stewardship_funder_cap(-1, 1_000_000_000).is_none());
        assert!(evaluate_stewardship_funder_cap(100, 0).is_none());
        assert!(evaluate_stewardship_funder_cap(100, -50).is_none());
    }

    #[test]
    fn fiscal_edge_kind_gates_weight_summing_and_divergence_strictly_to_deterministic_key() {
        assert!(FiscalEdgeKind::DeterministicKey.can_sum_weight_cents());
        assert!(FiscalEdgeKind::DeterministicKey.can_trigger_capital_divergence());
        assert!(FiscalEdgeKind::DeterministicKey.creates_causal_edge());
        assert!(!FiscalEdgeKind::DeterministicKey.is_aggregated_budget_context_only());

        for non_causal in [
            FiscalEdgeKind::StructuralAffiliation,
            FiscalEdgeKind::FungiblePool,
            FiscalEdgeKind::OpaqueGap,
        ] {
            assert!(!non_causal.can_sum_weight_cents());
            assert!(!non_causal.can_trigger_capital_divergence());
            assert!(!non_causal.creates_causal_edge());
        }
        assert!(FiscalEdgeKind::StructuralAffiliation.is_internal_homonymy_lead_only());
        assert!(FiscalEdgeKind::FungiblePool.is_aggregated_budget_context_only());
        assert!(FiscalEdgeKind::OpaqueGap.is_aggregated_budget_context_only());

        assert_eq!(FiscalEdgeKind::parse("DeterministicKey"), Some(FiscalEdgeKind::DeterministicKey));
        assert_eq!(FiscalEdgeKind::parse("structural_affiliation"), Some(FiscalEdgeKind::StructuralAffiliation));
        assert_eq!(FiscalEdgeKind::parse("FungiblePool"), Some(FiscalEdgeKind::FungiblePool));
        assert_eq!(FiscalEdgeKind::parse("opaque_gap"), Some(FiscalEdgeKind::OpaqueGap));
        assert_eq!(FiscalEdgeKind::parse("unknown"), None);
    }

    #[test]
    fn disbursement_connector_pending_marks_zero_without_tce_tcm_as_applicable_unknown() {
        let pending = resolve_disbursement_state(0, false);
        assert_eq!(pending.codd_value, CoddValue::ApplicableUnknown);
        assert!(pending.pending_connector);
        assert_eq!(pending.paid_disbursement_state, PaidDisbursementState::UnknownSourceOmitted);
        assert!(!pending.is_punitive_omission());
        assert_eq!(pending.status_code(), "disbursement_connector_pending");

        let measured_zero = resolve_disbursement_state(0, true);
        assert_eq!(measured_zero.codd_value, CoddValue::Known(0));
        assert!(!measured_zero.pending_connector);
        assert_eq!(measured_zero.paid_disbursement_state, PaidDisbursementState::Measured);
        assert_eq!(measured_zero.status_code(), "measured");

        let measured_paid = resolve_disbursement_state(12_345, false);
        assert_eq!(measured_paid.codd_value, CoddValue::Known(12_345));
        assert!(!measured_paid.pending_connector);
        assert_eq!(measured_paid.paid_disbursement_state, PaidDisbursementState::Measured);

        // With no active TCE/TCM connector and paid=0, corroborated signals trigger Codd A-mark divergence.
        let audit_pending = evaluate_contract_audit_with_connector(
            ContractAuditInput {
                initial_value_cents: 100_000_000,
                amendments_value_cents: 0,
                paid_value_cents: 0,
                total_signals: 3,
                corroborated_signals: 2,
                affected_facilities: 2,
                field_audits_count: 0,
                field_audit_irregularities: 0,
            },
            HIGH_VALUE_SILENCE_CENTS,
            false,
            false,
        );
        assert_eq!(audit_pending.paid_disbursement_state, PaidDisbursementState::UnknownSourceOmitted);
        assert!(audit_pending.capital_divergence_alert);
    }

    #[test]
    fn clientelism_risk_alert_requires_hhi_and_rcl_ratio_cooccurring_with_opaque_gap_or_s3() {
        let base = ClientelismRiskInput {
            electoral_hhi_10000: 3_200,
            emendas_pix_plus_individuais_cents: 800_000_000, // 8% of RCL
            rcl_cents: 10_000_000_000,
            has_opaque_gap: false,
            has_s3star_divergence: false,
        };
        // High HHI + high ratio alone MUST NOT alert.
        assert!(!clientelism_risk_alert(base));

        // Co-occurring with OpaqueGap -> alerts.
        let with_opaque = ClientelismRiskInput {
            has_opaque_gap: true,
            ..base
        };
        let assessed = evaluate_clientelism_risk(with_opaque);
        assert!(assessed.alert);
        assert_eq!(assessed.discretionary_rcl_ratio_ppm, CoddValue::Known(80_000));

        // Co-occurring with S3* divergence -> alerts.
        assert!(clientelism_risk_alert(ClientelismRiskInput {
            has_s3star_divergence: true,
            ..base
        }));

        // Missing high HHI or missing high ratio -> MUST NOT alert even with OpaqueGap & S3*.
        assert!(!clientelism_risk_alert(ClientelismRiskInput {
            electoral_hhi_10000: 1_500,
            has_opaque_gap: true,
            has_s3star_divergence: true,
            ..base
        }));
        assert!(!clientelism_risk_alert(ClientelismRiskInput {
            emendas_pix_plus_individuais_cents: 200_000_000, // 2% < 5%
            has_opaque_gap: true,
            has_s3star_divergence: true,
            ..base
        }));
        // Missing/zero RCL stays ApplicableUnknown and never alerts.
        let zero_rcl = evaluate_clientelism_risk(ClientelismRiskInput {
            rcl_cents: 0,
            has_opaque_gap: true,
            ..base
        });
        assert!(!zero_rcl.alert);
        assert_eq!(zero_rcl.discretionary_rcl_ratio_ppm, CoddValue::ApplicableUnknown);
    }

    #[test]
    fn hub_capture_ratio_and_regulatory_inertia_metrics_are_pure_integer() {
        assert_eq!(hub_capture_ratio_ppm(75_000_000, 100_000_000), CoddValue::Known(750_000));
        assert_eq!(hub_capture_ratio_ppm(10_000, 0), CoddValue::ApplicableUnknown);
        assert_eq!(hub_capture_ratio_ppm(-1, 100), CoddValue::ApplicableUnknown);

        assert!(evaluate_consortium_hub_capture(&[100_000]).is_none());
        let cap = evaluate_consortium_hub_capture(&[60_000_000, 20_000_000, 20_000_000])
            .expect("valid consortium");
        assert_eq!(cap.member_count, 3);
        assert_eq!(cap.hub_captured_cents, 60_000_000);
        assert_eq!(cap.consortium_total_cents, 100_000_000);
        assert_eq!(cap.hub_capture_ratio_ppm, 600_000);
        assert!(cap.hub_capture_alert);

        assert!(!should_trigger_regulator_parallel_gate(1, 60));
        assert!(should_trigger_regulator_parallel_gate(2, 10));
        assert!(should_trigger_regulator_parallel_gate(0, 61));

        let reg = compute_regulatory_inertia_metrics(RegulatoryInertiaInput {
            total_responses: 10,
            protelatory_responses: 4,
            total_s3_audits: 5,
            regulator_s3_divergences: 2,
            tariff_hike_under_stress_flag: true,
            fines_imposed_cents: 1_000_000,
            fines_collected_cents: 150_000,
            max_response_sla_days: 45,
        });
        assert_eq!(reg.protelatory_response_ppm, CoddValue::Known(400_000));
        assert_eq!(reg.regulator_s3_divergence_ppm, CoddValue::Known(400_000));
        assert!(reg.tariff_hike_under_stress_flag);
        assert_eq!(reg.fine_collection_ppm, CoddValue::Known(150_000));
        assert!(reg.parallel_gate_triggered);
        assert!(reg.should_trigger_parallel_gate());

        let reg_missing = compute_regulatory_inertia_metrics(RegulatoryInertiaInput {
            total_responses: 0,
            protelatory_responses: 0,
            total_s3_audits: 0,
            regulator_s3_divergences: 0,
            tariff_hike_under_stress_flag: false,
            fines_imposed_cents: 0,
            fines_collected_cents: 0,
            max_response_sla_days: 30,
        });
        assert_eq!(reg_missing.protelatory_response_ppm, CoddValue::ApplicableUnknown);
        assert_eq!(reg_missing.regulator_s3_divergence_ppm, CoddValue::ApplicableUnknown);
        assert_eq!(reg_missing.fine_collection_ppm, CoddValue::Inapplicable);
        assert!(!reg_missing.parallel_gate_triggered);
    }
}
