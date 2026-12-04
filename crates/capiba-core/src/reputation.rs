//! Observabilidade 4D Anti-Sombra & Reputação Não-Compensatória (Piso de Leontief).
//!
//! Aritmética 100% inteira em ponto fixo (`SCALE = 1_000_000`, zero float):
//! - Impede maquiagem por médias (Piso de Leontief)
//! - Impede zona de sombra acima do piso (`axis_verdicts`, `shadow_masking_risk`, `spread_ppm`)
//! - Impede degradação silenciosa (`rapid_degradation_alert` por derivada temporal Δ)
//! - Distingue rigorosamente `Missing != 0` (`InsufficientData` abaixo do quórum mínimo)

use alloc::vec::Vec;

pub const SCALE: i64 = 1_000_000;
pub const INTERIOR_THRESHOLD_PPM: i64 = 750_000;
pub const BOUNDARY_THRESHOLD_PPM: i64 = 450_000;
pub const SHADOW_SPREAD_THRESHOLD_PPM: i64 = 300_000;
pub const RAPID_DROP_THRESHOLD_PPM: i64 = 150_000;
pub const DEFAULT_MIN_QUORUM: i64 = 3;

/// Penalidade explícita de opacidade por cada `entity_omission_verified` (12,0 pontos percentuais).
pub const OPACITY_PENALTY_PER_OMISSION_PPM: i64 = 120_000;
/// Teto máximo da penalidade explícita de opacidade (60,0 pontos percentuais).
pub const MAX_OPACITY_PENALTY_PPM: i64 = 600_000;
/// Faixas de classificação do Índice de Resultado & Transparência Oficial.
pub const STRONG_OUTCOMES_THRESHOLD_PPM: i64 = 750_000;
pub const MODERATE_OUTCOMES_THRESHOLD_PPM: i64 = 500_000;
/// Limite crítico superior para mortalidade infantil (40,00 óbitos por 1.000 NV -> 0 ppm).
pub const INFANT_MORTALITY_CRITICAL_X100: i64 = 4_000;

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
    pub resolution_confirmed_ppm: Option<i64>,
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

fn classify_axis(ppm: Option<i64>, eligible: i64, min_quorum: i64) -> ReputationVerdict {
    let Some(val) = ppm else {
        return ReputationVerdict::InsufficientData;
    };
    if eligible < min_quorum {
        return ReputationVerdict::InsufficientData;
    }
    if val >= INTERIOR_THRESHOLD_PPM {
        ReputationVerdict::Interior
    } else if val >= BOUNDARY_THRESHOLD_PPM {
        ReputationVerdict::Boundary
    } else {
        ReputationVerdict::Collapse
    }
}

/// Converte `ppm` (`0..=1_000_000`) para décimos de ponto percentual (`0..=1000`, ex.: `755` = `75.5%`).
pub const fn ppm_to_tenths_pct(ppm: i64) -> i64 {
    (ppm + 500) / 1_000
}

pub fn compute_anti_shadow_reputation(input: ReputationInput) -> ReputationMetrics {
    let rapid_drop = [
        input.deltas.resolution_confirmed_ppm,
        input.deltas.sla_compliance_ppm,
        input.deltas.response_integrity_ppm,
    ]
    .into_iter()
    .flatten()
    .any(|d| d <= -RAPID_DROP_THRESHOLD_PPM);

    if input.eligible_signals <= 0 {
        return ReputationMetrics {
            total_signals: input.total_signals,
            eligible_signals: 0,
            open_signals: input.open_signals,
            confirmed_resolutions: input.confirmed_resolutions,
            responses_total: input.responses_total,
            contested_responses: input.contested_responses,
            overdue_or_escalated: input.overdue_or_escalated,
            resolution_confirmed_ppm: None,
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
    let on_time = (eligible - input.overdue_or_escalated.max(0)).max(0);

    let res_ppm = confirmed.saturating_mul(SCALE) / eligible;
    let sla_ppm = on_time.saturating_mul(SCALE) / eligible;
    let int_ppm = if input.responses_total > 0 {
        let uncontested = (input.responses_total - input.contested_responses.max(0)).max(0);
        uncontested.saturating_mul(SCALE) / input.responses_total
    } else {
        SCALE
    };

    let axes = [
        (ReputationAxis::ResolutionConfirmed, res_ppm),
        (ReputationAxis::SlaCompliance, sla_ppm),
        (ReputationAxis::ResponseIntegrity, int_ppm),
    ];

    let mut binding_axis = axes[0].0;
    let mut floor_ppm = axes[0].1;
    let mut max_ppm = axes[0].1;
    for &(ax, val) in &axes[1..] {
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
    for &(ax, val) in &axes {
        if ax != binding_axis && val < INTERIOR_THRESHOLD_PPM {
            degraded_non_binding.push(ax);
        }
    }

    let shadow_masking_risk = eligible >= input.min_quorum
        && (!degraded_non_binding.is_empty()
            || (spread_ppm >= SHADOW_SPREAD_THRESHOLD_PPM && rapid_drop));

    let verdict = classify_axis(Some(floor_ppm), eligible, input.min_quorum);

    ReputationMetrics {
        total_signals: input.total_signals,
        eligible_signals: eligible,
        open_signals: input.open_signals,
        confirmed_resolutions: confirmed,
        responses_total: input.responses_total,
        contested_responses: input.contested_responses,
        overdue_or_escalated: input.overdue_or_escalated,
        resolution_confirmed_ppm: Some(res_ppm),
        sla_compliance_ppm: Some(sla_ppm),
        response_integrity_ppm: Some(int_ppm),
        leontief_floor_ppm: Some(floor_ppm),
        binding_axis: Some(binding_axis),
        verdict,
        min_quorum: input.min_quorum,
        resolution_verdict: classify_axis(Some(res_ppm), eligible, input.min_quorum),
        sla_verdict: classify_axis(Some(sla_ppm), eligible, input.min_quorum),
        integrity_verdict: classify_axis(Some(int_ppm), eligible, input.min_quorum),
        spread_ppm: Some(spread_ppm),
        degraded_non_binding_axes: degraded_non_binding,
        shadow_masking_risk,
        deltas: input.deltas,
        rapid_degradation_alert: rapid_drop,
    }
}

/// Entrada 100% inteira para o 2º Índice Transparente (Resultado & Transparência Oficial).
///
/// Política Zero Dado Sintético:
/// - `pending_connectors` e `unavailable_sources` NUNCA penalizam o ente público.
/// - Apenas `entity_omissions_verified` gera penalidade explícita de opacidade.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OfficialOutcomeInput {
    /// IDEB anos iniciais (0.0..=10.0) em décimos (ex.: 5.5 -> 55).
    pub ideb_anos_iniciais_x10: Option<i64>,
    /// IDEB anos finais (0.0..=10.0) em décimos (ex.: 4.9 -> 49).
    pub ideb_anos_finais_x10: Option<i64>,
    /// Taxa de mortalidade infantil (óbitos/1.000 NV) em centésimos (ex.: 10.93 -> 1093).
    pub infant_mortality_x100: Option<i64>,
    /// Saneamento adequado (%) em décimos (ex.: 79.4% -> 794).
    pub sanitation_pct_x10: Option<i64>,
    /// Taxa de alfabetização (%) em décimos (ex.: 94.5% -> 945).
    pub literacy_pct_x10: Option<i64>,
    /// Execução orçamentária da LOA (pago/autorizado) em ppm (`0..=1_000_000`).
    pub loa_execution_ppm: Option<i64>,
    /// Fontes oficiais efetivamente ingeridas.
    pub ingested_sources: u32,
    /// Omissões verificadas do ente público (única origem de penalidade de opacidade).
    pub entity_omissions_verified: u32,
    /// Conectores ainda pendentes no Capiba (não penalizam o ente).
    pub pending_connectors: u32,
    /// Fontes externas temporariamente indisponíveis (não penalizam o ente).
    pub unavailable_sources: u32,
}

/// Resultado determinístico do 2º Índice Transparente (Resultado & Transparência Oficial).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfficialOutcomeScore {
    pub base_outcome_ppm: Option<i64>,
    pub opacity_penalty_ppm: i64,
    pub final_score_ppm: Option<i64>,
    pub audited_metrics_count: u32,
    pub not_audited_sources_count: u32,
    pub opacity_alert: bool,
    pub verdict_code: &'static str,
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

/// Computa o 2º Índice Transparente (Resultado & Transparência Oficial) em aritmética 100% inteira.
///
/// Regras:
/// 1. Normaliza cada indicador real presente para `0..=SCALE` (`1_000_000`).
/// 2. `base_outcome_ppm` é a média inteira dos indicadores reais presentes (`None` se 0 métricas).
/// 3. `opacity_penalty_ppm` depende EXCLUSIVAMENTE de `entity_omissions_verified`
///    (`120_000` ppm por omissão verificada, limitado a `600_000`).
/// 4. `pending_connectors` e `unavailable_sources` são contabilizados em
///    `not_audited_sources_count` e JAMAIS reduzem a nota ou acionam `opacity_alert`.
pub fn compute_official_outcome_index(input: &OfficialOutcomeInput) -> OfficialOutcomeScore {
    let mut sum_ppm: i64 = 0;
    let mut count: u32 = 0;

    if let Some(v) = input.ideb_anos_iniciais_x10 {
        let norm = v.clamp(0, 100).saturating_mul(SCALE / 100);
        sum_ppm = sum_ppm.saturating_add(norm);
        count = count.saturating_add(1);
    }
    if let Some(v) = input.ideb_anos_finais_x10 {
        let norm = v.clamp(0, 100).saturating_mul(SCALE / 100);
        sum_ppm = sum_ppm.saturating_add(norm);
        count = count.saturating_add(1);
    }
    if let Some(v) = input.infant_mortality_x100 {
        let clamped = v.clamp(0, INFANT_MORTALITY_CRITICAL_X100);
        let norm = (INFANT_MORTALITY_CRITICAL_X100 - clamped)
            .saturating_mul(SCALE)
            / INFANT_MORTALITY_CRITICAL_X100;
        sum_ppm = sum_ppm.saturating_add(norm);
        count = count.saturating_add(1);
    }
    if let Some(v) = input.sanitation_pct_x10 {
        let norm = v.clamp(0, 1_000).saturating_mul(SCALE / 1_000);
        sum_ppm = sum_ppm.saturating_add(norm);
        count = count.saturating_add(1);
    }
    if let Some(v) = input.literacy_pct_x10 {
        let norm = v.clamp(0, 1_000).saturating_mul(SCALE / 1_000);
        sum_ppm = sum_ppm.saturating_add(norm);
        count = count.saturating_add(1);
    }
    if let Some(v) = input.loa_execution_ppm {
        let norm = v.clamp(0, SCALE);
        sum_ppm = sum_ppm.saturating_add(norm);
        count = count.saturating_add(1);
    }

    let base_outcome_ppm = if count == 0 {
        None
    } else {
        Some(sum_ppm / i64::from(count))
    };

    let opacity_penalty_ppm = i64::from(input.entity_omissions_verified)
        .saturating_mul(OPACITY_PENALTY_PER_OMISSION_PPM)
        .clamp(0, MAX_OPACITY_PENALTY_PPM);
    let opacity_alert = input.entity_omissions_verified > 0;
    let not_audited_sources_count = input
        .pending_connectors
        .saturating_add(input.unavailable_sources);

    let final_score_ppm = base_outcome_ppm.map(|base| base.saturating_sub(opacity_penalty_ppm).max(0));

    let verdict_code = if opacity_alert {
        "opacity_penalized"
    } else if let Some(score) = final_score_ppm {
        if score >= STRONG_OUTCOMES_THRESHOLD_PPM {
            "strong_outcomes"
        } else if score >= MODERATE_OUTCOMES_THRESHOLD_PPM {
            "moderate_outcomes"
        } else {
            "critical_outcomes"
        }
    } else {
        "not_audited"
    };

    OfficialOutcomeScore {
        base_outcome_ppm,
        opacity_penalty_ppm,
        final_score_ppm,
        audited_metrics_count: count,
        not_audited_sources_count,
        opacity_alert,
        verdict_code,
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
        assert_eq!(m.verdict, ReputationVerdict::Collapse);
        assert_eq!(m.binding_axis, Some(ReputationAxis::ResolutionConfirmed));
        assert_eq!(m.integrity_verdict, ReputationVerdict::Boundary);
        assert!(m.shadow_masking_risk);
        assert_eq!(m.degraded_non_binding_axes, alloc::vec![ReputationAxis::ResponseIntegrity]);
        assert_eq!(m.spread_ppm, Some(700_000));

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
    fn official_outcome_never_penalizes_pending_or_unavailable_sources() {
        let clean = compute_official_outcome_index(&OfficialOutcomeInput {
            ideb_anos_iniciais_x10: Some(65),
            ideb_anos_finais_x10: Some(55),
            infant_mortality_x100: Some(1000),
            sanitation_pct_x10: Some(850),
            literacy_pct_x10: Some(950),
            loa_execution_ppm: Some(800_000),
            ingested_sources: 6,
            entity_omissions_verified: 0,
            pending_connectors: 0,
            unavailable_sources: 0,
        });
        let with_gaps = compute_official_outcome_index(&OfficialOutcomeInput {
            ideb_anos_iniciais_x10: Some(65),
            ideb_anos_finais_x10: Some(55),
            infant_mortality_x100: Some(1000),
            sanitation_pct_x10: Some(850),
            literacy_pct_x10: Some(950),
            loa_execution_ppm: Some(800_000),
            ingested_sources: 6,
            entity_omissions_verified: 0,
            pending_connectors: 10,
            unavailable_sources: 5,
        });

        assert_eq!(with_gaps.opacity_penalty_ppm, 0);
        assert!(!with_gaps.opacity_alert);
        assert_eq!(with_gaps.base_outcome_ppm, clean.base_outcome_ppm);
        assert_eq!(with_gaps.final_score_ppm, clean.final_score_ppm);
        assert_eq!(with_gaps.verdict_code, clean.verdict_code);
        assert_eq!(with_gaps.verdict_code, "strong_outcomes");
        assert_eq!(with_gaps.audited_metrics_count, 6);
        assert_eq!(with_gaps.not_audited_sources_count, 15);
    }

    #[test]
    fn official_outcome_penalizes_verified_entity_omissions_explicitly() {
        let base_in = OfficialOutcomeInput {
            ideb_anos_iniciais_x10: Some(60),
            ideb_anos_finais_x10: Some(50),
            infant_mortality_x100: Some(1200),
            sanitation_pct_x10: Some(800),
            literacy_pct_x10: Some(900),
            loa_execution_ppm: Some(800_000),
            ingested_sources: 5,
            entity_omissions_verified: 0,
            pending_connectors: 2,
            unavailable_sources: 1,
        };
        let clean = compute_official_outcome_index(&base_in);
        let one_omission = compute_official_outcome_index(&OfficialOutcomeInput {
            entity_omissions_verified: 1,
            ..base_in
        });
        let capped_omissions = compute_official_outcome_index(&OfficialOutcomeInput {
            entity_omissions_verified: 9,
            ..base_in
        });

        assert_eq!(one_omission.base_outcome_ppm, clean.base_outcome_ppm);
        assert_eq!(one_omission.opacity_penalty_ppm, OPACITY_PENALTY_PER_OMISSION_PPM);
        assert!(one_omission.opacity_alert);
        assert_eq!(one_omission.verdict_code, "opacity_penalized");
        assert_eq!(
            one_omission.final_score_ppm,
            clean
                .base_outcome_ppm
                .map(|b| (b - OPACITY_PENALTY_PER_OMISSION_PPM).max(0))
        );

        assert_eq!(capped_omissions.opacity_penalty_ppm, MAX_OPACITY_PENALTY_PPM);
        assert!(capped_omissions.opacity_alert);
        assert_eq!(capped_omissions.verdict_code, "opacity_penalized");
        assert_eq!(
            capped_omissions.final_score_ppm,
            clean
                .base_outcome_ppm
                .map(|b| (b - MAX_OPACITY_PENALTY_PPM).max(0))
        );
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
        assert_eq!(high_mort.verdict_code, "critical_outcomes");

        let moderate = compute_official_outcome_index(&OfficialOutcomeInput {
            ideb_anos_iniciais_x10: Some(60),
            sanitation_pct_x10: Some(600),
            ..OfficialOutcomeInput::default()
        });
        assert_eq!(moderate.base_outcome_ppm, Some(600_000));
        assert_eq!(moderate.verdict_code, "moderate_outcomes");
    }
}
