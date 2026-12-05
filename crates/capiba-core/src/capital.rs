//! Detector determinístico de Divergência Financeira × Campo e Sistema 3* (Silêncio de Alto Valor).
//!
//! Todos os valores monetários em centavos inteiros (`i64`) e razões em `ppm` (`SCALE = 1_000_000`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::reputation::{SCALE, ppm_to_tenths_pct};

pub const HIGH_PAID_RATIO_PPM: i64 = 600_000;        // >= 60% pago
pub const HIGH_AMENDMENT_RATIO_PPM: i64 = 150_000;   // >= 15% aditivo
pub const HIGH_VALUE_SILENCE_CENTS: i64 = 50_000_000; // R$ 500.000,00
pub const MIN_HIGH_VALUE_SILENCE_CENTS: i64 = 5_000_000; // R$ 50.000,00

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractAuditResult {
    pub total_value_cents: i64,
    pub paid_ratio_ppm: i64,
    pub amendment_ratio_ppm: i64,
    pub capital_divergence_alert: bool,
    pub divergence_reasons: Vec<String>,
    pub observability_status: ObservabilityStatus,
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
    let high_flow = paid_ratio_ppm >= HIGH_PAID_RATIO_PPM
        || amendment_ratio_ppm >= HIGH_AMENDMENT_RATIO_PPM;

    if high_flow && (input.corroborated_signals >= 2 || input.affected_facilities >= 2) {
        reasons.push(format!(
            "Desembolso/aditivo elevado ({} pago; {} de aditivo) simultâneo a {} relato(s) corroborado(s) em {} unidade(s).",
            format_tenths_pct(paid_ratio_ppm),
            format_tenths_pct(amendment_ratio_ppm),
            input.corroborated_signals,
            input.affected_facilities
        ));
    }

    if input.field_audit_irregularities > 0 && paid_ratio_ppm >= HIGH_PAID_RATIO_PPM {
        reasons.push(format!(
            "Vistoria comunitária Sistema 3* apontou {} irregularidade(s)/bloqueio(s) em contrato com {} já pago.",
            input.field_audit_irregularities,
            format_tenths_pct(paid_ratio_ppm)
        ));
    }

    let divergence_alert = !reasons.is_empty();
    let observability_status = if divergence_alert {
        ObservabilityStatus::DivergenceAlert
    } else if input.total_signals == 0
        && input.field_audits_count == 0
        && total_cents >= silence_threshold_cents
    {
        ObservabilityStatus::UnverifiedHighValueSilence
    } else if input.field_audits_count > 0
        && input.field_audit_irregularities == 0
        && input.corroborated_signals == 0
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
}
