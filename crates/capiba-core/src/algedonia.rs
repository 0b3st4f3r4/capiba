//! Regras determinísticas de pontuação algedônica e camadas de confiança (sem float).

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use capiba_stoch::core::{Constraint, HaltCause, MissingSlot, Regime};
use capiba_stoch::math::vital::{SurvivalOutcome, survival_outcome};

const ALGEDONIC_SEVERITY_BAND_STRIDE: i64 = 100_000;
const ALGEDONIC_CORR_POINTS_CAP: i64 = 9_000;
const ALGEDONIC_SLA_CAP: i64 = 499;

/// Cooldown mínimo obrigatório (7 dias) antes de reabrir sinal em `resolved_confirmed` (`DEC-025`).
pub const DEFAULT_REOPEN_COOLDOWN_SECS: i64 = 7 * 86_400;
/// Janela padrão (em minutos) para rate-limit por entidade mediadora (`DEC-033`).
pub const MEDIATED_RATE_LIMIT_WINDOW_MINUTES: i64 = 60;
/// Teto máximo de relatos mediados por entidade dentro da janela (`DEC-033`).
pub const MEDIATED_RATE_LIMIT_MAX_SIGNALS: i64 = 5;
/// Prazo padrão (em dias) da janela de revisão comunitária para `response_under_review` (`DEC-048`).
pub const RESPONSE_REVIEW_SLA_DAYS: i64 = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlgedoniaConfig {
    pub citizen_corroboration_threshold: i64,
    pub alert_score_x100_threshold: i64, // 301_500 == banda severidade >= 3 com >= 3 cidadãos ou OSC, ou severidade >= 4 corroborado (`DEC-060`)
    pub burst_window_minutes: i64,
    pub burst_max_unverified_signals: i64,
    pub citizen_score_cap: i64,
}

impl Default for AlgedoniaConfig {
    fn default() -> Self {
        Self {
            citizen_corroboration_threshold: 3,
            alert_score_x100_threshold: 301_500,
            burst_window_minutes: 60,
            burst_max_unverified_signals: 5,
            citizen_score_cap: 10,
        }
    }
}

/// Avaliação determinística de Parada Algedônica por latência de sobrevivência (`TTS < TTR`)
/// respaldada por [`capiba_stoch::math::vital`].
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

/// Janela crítica de sobrevivência (`TTS`) para emergências vitais de gravidade 4 por domínio.
///
/// Domínios de impacto agudo à vida/integridade física têm janela menor (6h); água, saneamento
/// e infância usam 12h; segurança alimentar e assistência social usam 24h.
#[must_use]
pub fn vital_domain_severity4_tts_secs(domain_code: &str) -> i64 {
    let trimmed = domain_code.trim();
    if trimmed.eq_ignore_ascii_case("saude")
        || trimmed.eq_ignore_ascii_case("health")
        || trimmed.eq_ignore_ascii_case("desastre")
        || trimmed.eq_ignore_ascii_case("defesa_civil")
        || trimmed.eq_ignore_ascii_case("meio_ambiente_defesa_civil")
        || trimmed.eq_ignore_ascii_case("violencia")
        || trimmed.eq_ignore_ascii_case("energia_critica")
        || trimmed.eq_ignore_ascii_case("vital")
    {
        21_600
    } else if trimmed.eq_ignore_ascii_case("agua")
        || trimmed.eq_ignore_ascii_case("water")
        || trimmed.eq_ignore_ascii_case("saneamento")
        || trimmed.eq_ignore_ascii_case("sanitation")
        || trimmed.eq_ignore_ascii_case("infraestrutura_saneamento_habitacao")
        || trimmed.eq_ignore_ascii_case("infancia_juventude")
        || trimmed.eq_ignore_ascii_case("eca")
    {
        43_200
    } else {
        86_400
    }
}

/// Avalia determinística e diretamente se um sinal aciona Parada Algedônica Vital
/// (`TTS < TTR` ou relógio vital inválido) via [`capiba_stoch::math::vital::survival_outcome`].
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
    let outcome = survival_outcome(
        tts_seconds,
        (tts_seconds >= 0 && ttr_seconds >= 0).then_some(ttr_seconds),
    );

    let vital_floor_breached = domain_code_is_vital && severity >= 5;
    let regime = if tts_seconds < 0 || ttr_seconds < 0 {
        Regime::Quarantine {
            missing: MissingSlot::T5,
        }
    } else if tts_seconds < ttr_seconds {
        Regime::AlgedonicHalt {
            cause: HaltCause::SurvivalLatency,
        }
    } else if vital_floor_breached {
        Regime::InwardAction {
            breached: Constraint::VitalFloor,
        }
    } else {
        Regime::BufferedAction
    };

    let halt_cause = regime.cause();
    let halt_triggered = matches!(regime, Regime::AlgedonicHalt { .. });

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

/// Calcula o score algedônico em codificação lexicográfica aditiva por bandas monotônicas
/// (zero float, zero multiplicação cruzada ordinal × cardinal), alinhada a `algedonic_priority_key`:
/// - Banda primária: `ordinal_severity_weight(severity) * 100_000` (`100_000..=500_000`)
/// - Banda secundária: corroborações cidadãs/OSC (`0..=90_000`, passo mínimo `500` por cidadão)
/// - Banda terciária: atraso percentual de SLA (`0..=499`)
///
/// Qualquer severidade ordinal maior sempre supera estritamente qualquer combinação de
/// corroborações e SLA de severidade menor.
pub fn compute_algedonic_score_x100(
    severity: i64,
    citizen_corroborations: i64,
    org_corroborations: i64,
    sla_overdue_pct: i64,
    citizen_score_cap: i64,
) -> i64 {
    let sev_weight = ordinal_severity_weight(severity);
    let capped_citizens = citizen_corroborations.clamp(0, citizen_score_cap.max(0));
    let orgs = org_corroborations.max(0);
    let corr_points = capped_citizens
        .saturating_mul(50)
        .saturating_add(orgs.saturating_mul(200))
        .clamp(0, ALGEDONIC_CORR_POINTS_CAP);
    let sla_band = sla_overdue_pct.clamp(0, ALGEDONIC_SLA_CAP);
    sev_weight
        .saturating_mul(ALGEDONIC_SEVERITY_BAND_STRIDE)
        .saturating_add(corr_points.saturating_mul(10))
        .saturating_add(sla_band)
}

/// Classificação institucional para trilha mediada (`DEC-033` + `DEC-096`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MediatedEntityKind {
    Osc,
    Suas,
    ConselhoTutelar,
}

impl MediatedEntityKind {
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
        match norm.as_str() {
            "osc"
            | "associacao_comunitaria"
            | "forum_comunitario"
            | "coletivo_infancia"
            | "coletivo_local"
            | "community_org" => Some(Self::Osc),
            "suas" | "cras" | "creas" | "centro_pop" | "assistencia_social_unidade" => {
                Some(Self::Suas)
            }
            "conselho_tutelar" | "tutelary_council" | "ct" => Some(Self::ConselhoTutelar),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Osc => "osc",
            Self::Suas => "suas",
            Self::ConselhoTutelar => "conselho_tutelar",
        }
    }
}

/// Classifica o tipo institucional a partir de `kind_hint`, `entity_id` e `entity_name`.
#[must_use]
pub fn classify_institutional_kind(
    kind_hint: Option<&str>,
    entity_id: &str,
    entity_name: &str,
) -> MediatedEntityKind {
    if let Some(kind) = kind_hint.and_then(MediatedEntityKind::parse) {
        return kind;
    }
    let id_l = entity_id.to_ascii_lowercase();
    let name_l = entity_name.to_ascii_lowercase();
    if id_l.contains("conselho_tutelar")
        || id_l.contains("conselho-tutelar")
        || name_l.contains("conselho tutelar")
    {
        return MediatedEntityKind::ConselhoTutelar;
    }
    if id_l.contains("suas")
        || id_l.contains("cras")
        || id_l.contains("creas")
        || id_l.contains("sdsdh")
        || name_l.contains("suas")
        || name_l.contains("cras")
        || name_l.contains("creas")
        || name_l.contains("desenvolvimento social")
        || name_l.contains("assistencia social")
    {
        return MediatedEntityKind::Suas;
    }
    MediatedEntityKind::Osc
}

/// Alegação institucional vinculada a um sinal, com município de origem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstitutionalSourceClaim {
    pub entity_id: String,
    pub kind: MediatedEntityKind,
    pub municipality_id: String,
}

/// Resultado da verificação anti-colusão para relatos mediados e `AlgedonicHalt` (`DEC-033` + `DEC-096`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediatedHaltEligibility {
    pub independent_institutional_sources: usize,
    pub suas_ct_same_municipality_collusion_blocked: bool,
    pub has_citizen_or_external_corroboration: bool,
    pub halt_eligible: bool,
}

/// Conta fontes institucionais verdadeiramente independentes:
/// SUAS e Conselho Tutelar do **mesmo município** colapsam para uma única fonte dependente (`DEC-033`/`DEC-096`).
#[must_use]
pub fn count_independent_institutional_sources(claims: &[InstitutionalSourceClaim]) -> usize {
    let mut keys: BTreeSet<String> = BTreeSet::new();
    for claim in claims {
        let eid = claim.entity_id.trim();
        let mun = claim.municipality_id.trim();
        if eid.is_empty() {
            continue;
        }
        let key = match claim.kind {
            MediatedEntityKind::Suas | MediatedEntityKind::ConselhoTutelar if !mun.is_empty() => {
                format!("municipal_suas_ct:{mun}")
            }
            other => format!("{}:{eid}", other.as_str()),
        };
        keys.insert(key);
    }
    keys.len()
}

/// Avalia se fontes institucionais mediadas podem sustentar `AlgedonicHalt` sem colusão municipal.
#[must_use]
pub fn evaluate_mediated_halt_eligibility(
    claims: &[InstitutionalSourceClaim],
    citizen_corroborations: i64,
    _cfg: AlgedoniaConfig,
) -> MediatedHaltEligibility {
    let mut distinct_entities: BTreeSet<&str> = BTreeSet::new();
    for claim in claims {
        let eid = claim.entity_id.trim();
        if !eid.is_empty() {
            distinct_entities.insert(eid);
        }
    }
    let independent_institutional_sources = count_independent_institutional_sources(claims);
    let suas_ct_same_municipality_collusion_blocked =
        distinct_entities.len() > independent_institutional_sources;
    let has_citizen_or_external_corroboration =
        citizen_corroborations >= 1 || independent_institutional_sources >= 2;
    MediatedHaltEligibility {
        independent_institutional_sources,
        suas_ct_same_municipality_collusion_blocked,
        has_citizen_or_external_corroboration,
        halt_eligible: has_citizen_or_external_corroboration,
    }
}

/// Avalia a próxima camada de confiança protegendo contra enxames de bots (`flagged_anomaly`)
/// e exigindo corroboração cidadã/externa para promover `mediated_institutional` (`DEC-033`).
pub fn evaluate_next_trust_tier(
    current_tier: &str,
    citizen_corroborations: i64,
    org_corroborations: i64,
    score_x100: i64,
    cfg: AlgedoniaConfig,
) -> &'static str {
    let promoted = match current_tier {
        "flagged_anomaly" => {
            if org_corroborations >= 1
                || citizen_corroborations >= cfg.citizen_corroboration_threshold
            {
                "corroborated"
            } else {
                "flagged_anomaly"
            }
        }
        "mediated_institutional" => {
            if org_corroborations >= 1 || citizen_corroborations >= 1 {
                "corroborated"
            } else {
                "mediated_institutional"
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
        "reopened" => return "reopened",
        "retracted" => return "retracted",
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
    fn burst_anomaly_clears_with_verified_org_or_citizen_quorum() {
        let cfg = AlgedoniaConfig::default();
        let score = compute_algedonic_score_x100(4, 3, 0, 0, cfg.citizen_score_cap);
        assert_eq!(score, 401_500);
        assert_eq!(evaluate_next_trust_tier("logged", 3, 0, score, cfg), "alert_ready");
        // Abaixo do quórum cidadão e sem OSC verificada, mantém flagged_anomaly (`DEC-037`).
        assert_eq!(
            evaluate_next_trust_tier("flagged_anomaly", 2, 0, score, cfg),
            "flagged_anomaly"
        );

        // DEC-060: quórum cidadão independente (>= 3 em sev=3) atinge alert_ready mesmo sem OSC
        let sev3_3cit = compute_algedonic_score_x100(3, 3, 0, 0, cfg.citizen_score_cap);
        assert_eq!(sev3_3cit, 301_500);
        assert_eq!(
            evaluate_next_trust_tier("logged", 3, 0, sev3_3cit, cfg),
            "alert_ready"
        );
        let sev3_2cit = compute_algedonic_score_x100(3, 2, 0, 0, cfg.citizen_score_cap);
        assert_eq!(sev3_2cit, 301_000);
        assert_eq!(
            evaluate_next_trust_tier("logged", 2, 0, sev3_2cit, cfg),
            "logged"
        );
        // Quórum cidadão distinto (>= threshold) também pode limpar flagged_anomaly sem monopólio de OSC.
        assert_eq!(
            evaluate_next_trust_tier("flagged_anomaly", 5, 0, score, cfg),
            "alert_ready"
        );
        assert_eq!(
            evaluate_next_trust_tier("flagged_anomaly", 0, 1, compute_algedonic_score_x100(4, 0, 1, 0, 10), cfg),
            "alert_ready"
        );
    }

    #[test]
    fn score_preserves_strict_ordinal_severity_bands_without_swarm_inversion() {
        let cfg = AlgedoniaConfig::default();
        let low_sev_swarm = compute_algedonic_score_x100(1, 50, 20, 10_000, cfg.citizen_score_cap);
        let sev2_base = compute_algedonic_score_x100(2, 0, 0, 0, cfg.citizen_score_cap);
        assert!(
            low_sev_swarm < sev2_base,
            "severity 1 swarm ({low_sev_swarm}) must never overtake severity 2 ({sev2_base})"
        );
        // DEC-060: 3 cidadãos independentes em sev=3 atingem 301_500 -> alert_ready sem monopólio de OSC
        let sev3_citizens = compute_algedonic_score_x100(3, 3, 0, 0, cfg.citizen_score_cap);
        assert_eq!(
            evaluate_next_trust_tier("logged", 3, 0, sev3_citizens, cfg),
            "alert_ready"
        );
        assert_eq!(
            evaluate_next_trust_tier("flagged_anomaly", 3, 0, sev3_citizens, cfg),
            "alert_ready"
        );
        assert_eq!(
            evaluate_next_trust_tier("flagged_anomaly", 2, 0, sev3_citizens, cfg),
            "flagged_anomaly"
        );
        let sev3_org = compute_algedonic_score_x100(3, 0, 1, 0, cfg.citizen_score_cap);
        assert_eq!(
            evaluate_next_trust_tier("logged", 0, 1, sev3_org, cfg),
            "alert_ready"
        );
        let sev4_sla = compute_algedonic_score_x100(4, 0, 0, 499, cfg.citizen_score_cap);
        let sev4_one_cit = compute_algedonic_score_x100(4, 1, 0, 0, cfg.citizen_score_cap);
        assert!(sev4_sla < sev4_one_cit);

        let sev2_max = compute_algedonic_score_x100(2, 100, 100, 10_000, cfg.citizen_score_cap);
        let sev3_min = compute_algedonic_score_x100(3, 0, 0, 0, cfg.citizen_score_cap);
        assert!(
            sev2_max < sev3_min,
            "sev2_max ({sev2_max}) must remain strictly below sev3_min ({sev3_min})"
        );

        let sev3_max = compute_algedonic_score_x100(3, 100, 100, 10_000, cfg.citizen_score_cap);
        let sev4_min = compute_algedonic_score_x100(4, 0, 0, 0, cfg.citizen_score_cap);
        assert!(
            sev3_max < sev4_min,
            "sev3_max ({sev3_max}) must remain strictly below sev4_min ({sev4_min})"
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

        // Relógios negativos não-calibrados entram em quarentena `T5`, alinhado a `core::step`.
        let uncal = evaluate_vital_halt(-1, 600, 4, "saude");
        assert!(!uncal.halt_triggered);
        assert_eq!(uncal.survival_outcome, SurvivalOutcome::NoCrossingWithinHorizon);
        assert_eq!(uncal.halt_cause, None);
        assert_eq!(uncal.regime, Regime::Quarantine { missing: MissingSlot::T5 });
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

    #[test]
    fn vital_domain_severity4_tts_is_domain_aware() {
        assert_eq!(vital_domain_severity4_tts_secs("saude"), 21_600);
        assert_eq!(vital_domain_severity4_tts_secs("defesa_civil"), 21_600);
        assert_eq!(vital_domain_severity4_tts_secs("agua"), 43_200);
        assert_eq!(vital_domain_severity4_tts_secs("infancia_juventude"), 43_200);
        assert_eq!(vital_domain_severity4_tts_secs("assistencia_social"), 86_400);
        assert_eq!(vital_domain_severity4_tts_secs("seguranca_alimentar"), 86_400);
    }

    #[test]
    fn isolated_osc_threshold_edge_respects_301_500_cutoff() {
        let cfg = AlgedoniaConfig::default();
        let sev2_org = compute_algedonic_score_x100(2, 0, 1, 0, cfg.citizen_score_cap);
        assert_eq!(evaluate_next_trust_tier("logged", 0, 1, sev2_org, cfg), "corroborated");
        assert_eq!(evaluate_next_trust_tier("logged", 0, 1, 301_499, cfg), "corroborated");
        assert_eq!(evaluate_next_trust_tier("logged", 0, 1, 301_500, cfg), "alert_ready");
    }

    #[test]
    fn dec033_suas_and_conselho_tutelar_same_municipality_collapse_to_one_source() {
        let cfg = AlgedoniaConfig::default();
        let same_mun = [
            InstitutionalSourceClaim {
                entity_id: String::from("suas-recife-1"),
                kind: MediatedEntityKind::Suas,
                municipality_id: String::from("br-pe-recife"),
            },
            InstitutionalSourceClaim {
                entity_id: String::from("ct-recife-1"),
                kind: MediatedEntityKind::ConselhoTutelar,
                municipality_id: String::from("br-pe-recife"),
            },
        ];
        let elig = evaluate_mediated_halt_eligibility(&same_mun, 0, cfg);
        assert_eq!(elig.independent_institutional_sources, 1);
        assert!(elig.suas_ct_same_municipality_collusion_blocked);
        assert!(!elig.halt_eligible);

        // Sem corroboração cidadã nem fonte externa independente, tier permanece mediated_institutional
        assert_eq!(
            evaluate_next_trust_tier("mediated_institutional", 0, 0, 400_000, cfg),
            "mediated_institutional"
        );
        // Com 1 cidadão ou 1 OSC externa independente, promove e libera elegibilidade
        let with_cit = evaluate_mediated_halt_eligibility(&same_mun, 1, cfg);
        assert!(with_cit.halt_eligible);
        assert_eq!(
            evaluate_next_trust_tier("mediated_institutional", 1, 0, 400_500, cfg),
            "alert_ready"
        );

        let with_external_osc = [
            same_mun[0].clone(),
            same_mun[1].clone(),
            InstitutionalSourceClaim {
                entity_id: String::from("org-rpa6-ibura-em-rede"),
                kind: MediatedEntityKind::Osc,
                municipality_id: String::from("br-pe-recife"),
            },
        ];
        let elig_ext = evaluate_mediated_halt_eligibility(&with_external_osc, 0, cfg);
        assert_eq!(elig_ext.independent_institutional_sources, 2);
        assert!(elig_ext.halt_eligible);
    }

    #[test]
    fn reopened_and_retracted_tiers_are_preserved() {
        let cfg = AlgedoniaConfig::default();
        assert_eq!(evaluate_next_trust_tier("reopened", 3, 1, 405_000, cfg), "reopened");
        assert_eq!(evaluate_next_trust_tier("retracted", 3, 1, 405_000, cfg), "retracted");
    }
}
