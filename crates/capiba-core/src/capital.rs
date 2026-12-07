//! Detector determinístico de Divergência Financeira × Campo e Sistema 3* (Silêncio de Alto Valor).
//!
//! Todos os valores monetários em centavos inteiros (`i64`) e razões em `ppm` (`SCALE = 1_000_000`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::reputation::{SCALE, ppm_to_tenths_pct};
use crate::sha256::sha256_hex;

pub const HIGH_PAID_RATIO_PPM: i64 = 600_000;        // >= 60% pago
pub const HIGH_AMENDMENT_RATIO_PPM: i64 = 150_000;   // >= 15% aditivo
pub const HIGH_VALUE_SILENCE_CENTS: i64 = 50_000_000; // R$ 500.000,00
pub const MIN_HIGH_VALUE_SILENCE_CENTS: i64 = 5_000_000; // R$ 50.000,00
pub const MIN_CONTRACTS_FOR_CONCENTRATION: usize = 5;
pub const DEFAULT_S3STAR_SPOT_CHECK_RATE_PPM: i64 = 50_000; // 5% sorteio auditável abaixo do corte

/// Participação de concentração (`C1` / `C3`) em pontos por milhão, condicionada a `n >= 5` (`DEC-017`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConcentrationShares {
    pub c1_ppm: i64,
    pub c3_ppm: i64,
    pub n_contracts: usize,
    pub total_cents: i64,
}

/// Calcula `C1` e `C3` inteiros em ppm para contratos de uma jurisdição, retornando `None` quando
/// `n < 5` ou soma total `<= 0` para evitar concentração ilusória em amostra minúscula (`DEC-017`).
#[must_use]
pub fn compute_concentration_shares_ppm(values_cents: &[i64]) -> Option<ConcentrationShares> {
    let positives: Vec<i64> = values_cents.iter().copied().filter(|&v| v > 0).collect();
    if positives.len() < MIN_CONTRACTS_FOR_CONCENTRATION {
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

/// Seleção aleatória determinística e auditável por época para *spot-checks* S3* abaixo do corte
/// contra *threshold bunching* (`DEC-036`, `07:213`). Reprodutível por qualquer auditor externo.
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

/// Resolve o limiar efetivo de silêncio de alto valor (Sistema 3*) em centavos a partir da
/// LOA municipal autorizada (0,5% clamped entre R$ 50 mil e R$ 500 mil), com fallback por
/// faixa populacional IBGE e piso nacional padrão de R$ 500 mil.
#[must_use]
pub fn effective_high_value_silence_cents(
    municipal_loa_authorized_cents: Option<i64>,
    population: Option<i64>,
) -> (i64, &'static str) {
    if let Some(loa) = municipal_loa_authorized_cents.filter(|&v| v > 0) {
        let scaled = (loa / 200).clamp(MIN_HIGH_VALUE_SILENCE_CENTS, HIGH_VALUE_SILENCE_CENTS);
        (scaled, "loa_0_5pct_clamped")
    } else if let Some(pop) = population.filter(|&v| v > 0) {
        let band = if pop < 20_000 {
            10_000_000
        } else if pop < 100_000 {
            25_000_000
        } else {
            HIGH_VALUE_SILENCE_CENTS
        };
        (band, "ibge_population_band")
    } else {
        (HIGH_VALUE_SILENCE_CENTS, "national_default_500k")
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

/// Avalia auditoria contratual considerando estado de desembolso e eventual reabertura Sistema 3*
/// após novo aditivo ou pagamento posterior à última vistoria regular (`DEC-048`).
pub fn evaluate_contract_audit_with_reopen(
    input: ContractAuditInput,
    silence_threshold_cents: i64,
    disbursement: PaidDisbursementState,
    s3star_reopened: bool,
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
    let high_flow = (paid_known && paid_ratio_ppm >= HIGH_PAID_RATIO_PPM)
        || amendment_ratio_ppm >= HIGH_AMENDMENT_RATIO_PPM;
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
        // Fonte medida (ex.: TCE/LicitaCon/SICONFI) com paid=0 não deve ser rotulada como UnknownSourceOmitted
        let measured_zero = evaluate_contract_audit(input);
        assert_eq!(
            measured_zero.paid_disbursement_state,
            PaidDisbursementState::Measured
        );
        assert!(!measured_zero.capital_divergence_alert);

        // Fonte com desembolso omitido (ex.: PNCP) recebe Explicit UnknownSourceOmitted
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
}
