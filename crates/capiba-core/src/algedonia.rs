//! Regras determinísticas de pontuação algedônica e camadas de confiança (sem float).

use capiba_stoch::core::{
    self, Bounds, Capacity, ControlTape, Guards, HaltCause, Instrument, MAX_ABS, Params, Regime,
    SCALE, SevenReadings, State, Thresholds,
};
use capiba_stoch::math::vital::{SurvivalOutcome, survival_outcome};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlgedoniaConfig {
    pub citizen_corroboration_threshold: i64,
    pub alert_score_x100_threshold: i64, // 800 == 8.00
    pub burst_window_minutes: i64,
    pub burst_max_unverified_signals: i64,
    pub citizen_score_cap: i64,
}

impl Default for AlgedoniaConfig {
    fn default() -> Self {
        Self {
            citizen_corroboration_threshold: 3,
            alert_score_x100_threshold: 800,
            burst_window_minutes: 60,
            burst_max_unverified_signals: 5,
            citizen_score_cap: 10,
        }
    }
}

/// Avaliação determinística de Parada Algedônica por latência de sobrevivência (`TTS < TTR`)
/// respaldada pelo kernel [`capiba_stoch::core::step`] e [`capiba_stoch::math::vital`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VitalHaltAssessment {
    pub halt_triggered: bool,
    pub survival_outcome: SurvivalOutcome,
    pub headroom_seconds: i64,
    pub severity_critical: bool,
    pub domain_code_is_vital: bool,
    pub halt_cause: Option<HaltCause>,
    pub regime: Regime,
}

/// Verifica se um código de macrocampo LOA ou alias pertence a domínio vital (saúde, infância,
/// saneamento/habitação, assistência social, defesa civil e segurança alimentar).
#[must_use]
pub fn is_vital_domain(domain_code: &str) -> bool {
    let trimmed = domain_code.trim();
    trimmed.eq_ignore_ascii_case("saude")
        || trimmed.eq_ignore_ascii_case("infancia_juventude")
        || trimmed.eq_ignore_ascii_case("infraestrutura_saneamento_habitacao")
        || trimmed.eq_ignore_ascii_case("meio_ambiente_defesa_civil")
        || trimmed.eq_ignore_ascii_case("assistencia_social")
        || trimmed.eq_ignore_ascii_case("health")
        || trimmed.eq_ignore_ascii_case("agua")
        || trimmed.eq_ignore_ascii_case("water")
        || trimmed.eq_ignore_ascii_case("saneamento")
        || trimmed.eq_ignore_ascii_case("sanitation")
        || trimmed.eq_ignore_ascii_case("seguranca_alimentar")
        || trimmed.eq_ignore_ascii_case("food_security")
        || trimmed.eq_ignore_ascii_case("eca")
        || trimmed.eq_ignore_ascii_case("violencia")
        || trimmed.eq_ignore_ascii_case("desastre")
        || trimmed.eq_ignore_ascii_case("vital")
        || trimmed.eq_ignore_ascii_case("defesa_civil")
        || trimmed.eq_ignore_ascii_case("energia_critica")
}

/// Avalia determinística e integralmente se um sinal aciona Parada Algedônica Vital
/// (`TTS < TTR` ou relógio vital inválido) via [`capiba_stoch::core::step`] e
/// [`capiba_stoch::math::vital::survival_outcome`].
#[must_use]
pub fn evaluate_vital_halt(
    tts_seconds: i64,
    ttr_seconds: i64,
    severity: i64,
    domain_code: &str,
) -> VitalHaltAssessment {
    let domain_code_is_vital = is_vital_domain(domain_code);
    let severity_critical = severity >= 4;
    let headroom_seconds = tts_seconds.saturating_sub(ttr_seconds);
    let outcome = survival_outcome(tts_seconds, (ttr_seconds >= 0).then_some(ttr_seconds));

    // Preserva comparação exata TTS < TTR mesmo se os valores ultrapassarem MAX_ABS
    let (tts_clamped, ttr_clamped) = if tts_seconds < 0 || ttr_seconds < 0 {
        (tts_seconds.clamp(-MAX_ABS, MAX_ABS), ttr_seconds.clamp(-MAX_ABS, MAX_ABS))
    } else if tts_seconds < ttr_seconds {
        (
            tts_seconds.min(MAX_ABS - 1),
            ttr_seconds.min(MAX_ABS).max(tts_seconds.min(MAX_ABS - 1) + 1),
        )
    } else {
        (tts_seconds.min(MAX_ABS), ttr_seconds.min(MAX_ABS))
    };

    let vital_floor_breached = domain_code_is_vital && severity >= 5;
    let params = Params::new(
        tts_clamped,
        ttr_clamped,
        true,
        vital_floor_breached,
        false,
        false,
        Thresholds::new(400_000, 150_000),
    );
    let regime = State::seal(
        ControlTape::Attested,
        Bounds::new(SCALE / 2, SCALE, 1_000, 0),
        Capacity::new(SCALE / 4, 0, SCALE),
        Guards::new(Instrument::Sealed(SevenReadings::new([SCALE; 7]))),
        params,
    )
    .and_then(|s| core::step(&s))
    .unwrap_or(Regime::AlgedonicHalt {
        cause: HaltCause::SurvivalLatency,
    });

    let halt_cause = regime.cause();
    let halt_triggered = matches!(regime, Regime::AlgedonicHalt { .. })
        || tts_seconds < ttr_seconds
        || tts_seconds < 0
        || ttr_seconds < 0;

    VitalHaltAssessment {
        halt_triggered,
        survival_outcome: outcome,
        headroom_seconds,
        severity_critical,
        domain_code_is_vital,
        halt_cause,
        regime,
    }
}

/// Tabela monotônica explícita para severidade em escala `ScaleKind::Ordinal` (`1..=5`),
/// evitando tratar graus ordinais como razão cardinal sem calibração declarada.
#[must_use]
pub const fn ordinal_severity_weight(severity: i64) -> i64 {
    match severity {
        i64::MIN..=1 => 1,
        2 => 2,
        3 => 3,
        4 => 4,
        5..=i64::MAX => 5,
    }
}

/// Chave lexicográfica estrita em escala ordinal (`ScaleKind::Ordinal`) para priorização de sinais.
#[must_use]
pub const fn algedonic_priority_key(
    vital_halt: bool,
    severity: i64,
    corroborated: bool,
    sla_overdue_pct: i64,
) -> (u8, i64, u8, i64) {
    (
        if vital_halt { 1 } else { 0 },
        ordinal_severity_weight(severity),
        if corroborated { 1 } else { 0 },
        if sla_overdue_pct > 0 {
            sla_overdue_pct
        } else {
            0
        },
    )
}

/// Calcula o score algedônico em centésimos inteiros (`800` = `8.00`, zero float),
/// usando peso monotônico ordinal (`1..=5`) × fator de corroboração × fator SLA.
pub fn compute_algedonic_score_x100(
    severity: i64,
    citizen_corroborations: i64,
    org_corroborations: i64,
    sla_overdue_pct: i64,
    citizen_score_cap: i64,
) -> i64 {
    let sev_weight = ordinal_severity_weight(severity);
    let capped_citizens = citizen_corroborations.clamp(0, citizen_score_cap);
    let orgs = org_corroborations.max(0);
    let corr_x100 = 100 + (50 * capped_citizens) + (200 * orgs);
    let sla_x100 = 100 + sla_overdue_pct.max(0);
    (sev_weight * corr_x100 * sla_x100) / 100
}

/// Avalia a próxima camada de confiança protegendo contra enxames de bots (`flagged_anomaly`).
pub fn evaluate_next_trust_tier(
    current_tier: &str,
    citizen_corroborations: i64,
    org_corroborations: i64,
    score_x100: i64,
    cfg: AlgedoniaConfig,
) -> &'static str {
    let promoted = match current_tier {
        "flagged_anomaly" => {
            if org_corroborations >= 1 {
                "corroborated"
            } else {
                "flagged_anomaly"
            }
        }
        "logged" => {
            if org_corroborations >= 1
                || citizen_corroborations >= cfg.citizen_corroboration_threshold
            {
                "corroborated"
            } else {
                "logged"
            }
        }
        "corroborated" => "corroborated",
        "alert_ready" => return "alert_ready",
        "dispatched" => return "dispatched",
        "response_under_review" => return "response_under_review",
        "escalated" => return "escalated",
        "resolved_confirmed" => return "resolved_confirmed",
        _ => "logged",
    };

    if promoted == "corroborated" && score_x100 >= cfg.alert_score_x100_threshold {
        "alert_ready"
    } else {
        promoted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_anomaly_only_clears_with_verified_org() {
        let cfg = AlgedoniaConfig::default();
        let score = compute_algedonic_score_x100(4, 3, 0, 0, cfg.citizen_score_cap);
        assert_eq!(score, 1000); // 10.00
        assert_eq!(evaluate_next_trust_tier("logged", 3, 0, score, cfg), "alert_ready");
        assert_eq!(
            evaluate_next_trust_tier("flagged_anomaly", 5, 0, score, cfg),
            "flagged_anomaly"
        );
        assert_eq!(
            evaluate_next_trust_tier("flagged_anomaly", 0, 1, compute_algedonic_score_x100(4, 0, 1, 0, 10), cfg),
            "alert_ready"
        );
    }

    #[test]
    fn vital_halt_triggers_when_tts_below_ttr() {
        let halt = evaluate_vital_halt(120, 600, 5, "saude");
        assert!(halt.halt_triggered);
        assert!(halt.domain_code_is_vital);
        assert!(halt.severity_critical);
        assert_eq!(halt.headroom_seconds, -480);
        assert_eq!(halt.survival_outcome, SurvivalOutcome::CrossesAfterRuin);
        assert_eq!(halt.halt_cause, Some(HaltCause::SurvivalLatency));

        let safe = evaluate_vital_halt(600, 600, 3, "infraestrutura");
        assert!(!safe.halt_triggered);
        assert!(!safe.domain_code_is_vital);
        assert!(!safe.severity_critical);
        assert_eq!(safe.headroom_seconds, 0);
        assert_eq!(safe.survival_outcome, SurvivalOutcome::RecoversInTime);
        assert_eq!(safe.halt_cause, None);
    }

    #[test]
    fn canonical_loa_vital_domains_and_ordinal_priority_work() {
        for code in [
            "saude",
            "infancia_juventude",
            "infraestrutura_saneamento_habitacao",
            "meio_ambiente_defesa_civil",
            "assistencia_social",
        ] {
            assert!(is_vital_domain(code), "{code} must be vital");
        }
        assert!(!is_vital_domain("educacao"));
        assert_eq!(ordinal_severity_weight(99), 5);
        assert_eq!(ordinal_severity_weight(-3), 1);
        assert!(
            algedonic_priority_key(true, 3, false, 0) > algedonic_priority_key(false, 5, true, 100)
        );
    }
}
