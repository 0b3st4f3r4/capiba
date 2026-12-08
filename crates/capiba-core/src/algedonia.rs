//! Deterministic algedonic scoring and trust-tier rules (float-free).

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use capiba_stoch::core::{Constraint, HaltCause, MissingSlot, Regime};
use capiba_stoch::math::vital::{SurvivalOutcome, survival_outcome};

const ALGEDONIC_SEVERITY_BAND_STRIDE: i64 = 100_000;
const ALGEDONIC_CORR_POINTS_CAP: i64 = 9_000;
const ALGEDONIC_SLA_CAP: i64 = 499;

/// Minimum mandatory cooldown (7 days) before reopening a signal in `resolved_confirmed` (`DEC-025`).
pub const DEFAULT_REOPEN_COOLDOWN_SECS: i64 = 7 * 86_400;
/// Default window (in minutes) for per-mediating-entity rate limiting (`DEC-033`).
pub const MEDIATED_RATE_LIMIT_WINDOW_MINUTES: i64 = 60;
/// Maximum ceiling of mediated reports per entity within the window (`DEC-033`).
pub const MEDIATED_RATE_LIMIT_MAX_SIGNALS: i64 = 5;
/// Default deadline (in days) for the community review window in `response_under_review` (`DEC-048`).
pub const RESPONSE_REVIEW_SLA_DAYS: i64 = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlgedoniaConfig {
    pub citizen_corroboration_threshold: i64,
    pub alert_score_x100_threshold: i64, // 301_500 == severity band >= 3 with >= 3 citizens or OSC, or corroborated severity >= 4 (`DEC-060`)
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

/// Deterministic Algedonic Halt assessment by survival latency (`TTS < TTR`),
/// backed by [`capiba_stoch::math::vital`].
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

/// Checks whether a LOA macro-field code or alias belongs to a vital domain (health, childhood,
/// sanitation/housing, social assistance, civil defense, and food security).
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

/// Critical survival window (`TTS`) for severity-4 vital emergencies by domain.
///
/// Acute life/physical-integrity domains use a tighter 6h window; water, sanitation,
/// and childhood use 12h; food security and social assistance use 24h.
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

/// Deterministically and directly evaluates whether a signal triggers a Vital Algedonic Halt
/// (`TTS < TTR` or invalid vital clock) via [`capiba_stoch::math::vital::survival_outcome`].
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

/// Explicit monotonic table for severity on `ScaleKind::Ordinal` (`1..=5`),
/// avoiding treating ordinal ranks as cardinal ratios without declared calibration.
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

/// Strict lexicographic key on ordinal scale (`ScaleKind::Ordinal`) for signal prioritization.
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

/// Computes the algedonic score in additive lexicographic encoding by monotonic bands
/// (zero float, zero ordinal x cardinal cross-multiplication), aligned with `algedonic_priority_key`:
/// - Primary band: `ordinal_severity_weight(severity) * 100_000` (`100_000..=500_000`)
/// - Secondary band: citizen/OSC corroborations (`0..=90_000`, minimum step `500` per citizen)
/// - Tertiary band: SLA overdue percentage (`0..=499`)
///
/// Any higher ordinal severity always strictly outweighs any combination of
/// corroborations and SLA overdue percentage at a lower severity.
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

/// Institutional classification for the mediated reporting track (`DEC-033` + `DEC-096`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MediatedEntityKind {
    Osc,
    Suas,
    ConselhoTutelar,
    ExternalGuarantor,
    RegulatoryBody,
    PolicyCouncil,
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
            "external_guarantor"
            | "defensoria"
            | "dpe"
            | "dpu"
            | "mp"
            | "mpe"
            | "mpf"
            | "mpt"
            | "ministerio_publico"
            | "tce"
            | "tcm"
            | "tcu"
            | "cgu"
            | "ouvidoria_s3_star" => Some(Self::ExternalGuarantor),
            "regulatory_body" | "agencia_reguladora" | "orgao_regulador" => {
                Some(Self::RegulatoryBody)
            }
            "policy_council"
            | "cms"
            | "cme"
            | "cmas"
            | "cmdca"
            | "condisi"
            | "conselho_setorial"
            | "conselho_usuarios" => Some(Self::PolicyCouncil),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Osc => "osc",
            Self::Suas => "suas",
            Self::ConselhoTutelar => "conselho_tutelar",
            Self::ExternalGuarantor => "external_guarantor",
            Self::RegulatoryBody => "regulatory_body",
            Self::PolicyCouncil => "policy_council",
        }
    }
}

fn has_acronym_token(lower: &str, acronyms: &[&str]) -> bool {
    lower
        .split(|c: char| !c.is_alphanumeric())
        .any(|tok| !tok.is_empty() && acronyms.contains(&tok))
}

/// Classifies the institutional kind from `kind_hint`, `entity_id`, and `entity_name`.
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

    if id_l.contains("agencia_reguladora")
        || id_l.contains("agencia-reguladora")
        || id_l.contains("regulatory_body")
        || id_l.contains("orgao_regulador")
        || name_l.contains("agencia reguladora")
        || name_l.contains("agência reguladora")
        || name_l.contains("orgao regulador")
        || name_l.contains("órgão regulador")
    {
        return MediatedEntityKind::RegulatoryBody;
    }

    const EXTERNAL_GUARANTOR_ACRONYMS: &[&str] = &[
        "dpe", "dpu", "mpf", "mpe", "mpt", "tce", "tcm", "tcu", "cgu",
    ];
    if has_acronym_token(&id_l, EXTERNAL_GUARANTOR_ACRONYMS)
        || has_acronym_token(&name_l, EXTERNAL_GUARANTOR_ACRONYMS)
        || id_l.contains("defensoria")
        || name_l.contains("defensoria")
        || name_l.contains("ministério público")
        || name_l.contains("ministerio publico")
        || name_l.contains("tribunal de contas")
    {
        return MediatedEntityKind::ExternalGuarantor;
    }

    if id_l.contains("conselho_tutelar")
        || id_l.contains("conselho-tutelar")
        || name_l.contains("conselho tutelar")
    {
        return MediatedEntityKind::ConselhoTutelar;
    }

    const POLICY_COUNCIL_ACRONYMS: &[&str] = &["cms", "cme", "cmas", "cmdca", "condisi"];
    if has_acronym_token(&id_l, POLICY_COUNCIL_ACRONYMS)
        || has_acronym_token(&name_l, POLICY_COUNCIL_ACRONYMS)
        || id_l.contains("policy_council")
        || id_l.contains("conselho_setorial")
        || id_l.contains("conselho-setorial")
        || id_l.contains("conselho_usuarios")
        || id_l.contains("conselho-usuarios")
        || name_l.contains("conselho setorial")
        || name_l.contains("conselho de usuarios")
        || name_l.contains("conselho de usuários")
    {
        return MediatedEntityKind::PolicyCouncil;
    }

    const SUAS_ACRONYMS: &[&str] = &["suas", "cras", "creas", "sdsdh"];
    if has_acronym_token(&id_l, SUAS_ACRONYMS)
        || has_acronym_token(&name_l, SUAS_ACRONYMS)
        || id_l.contains("centro_pop")
        || id_l.contains("centro-pop")
        || name_l.contains("centro pop")
        || name_l.contains("desenvolvimento social")
        || name_l.contains("assistencia social")
        || name_l.contains("assistência social")
    {
        return MediatedEntityKind::Suas;
    }

    MediatedEntityKind::Osc
}

/// Institutional claim linked to a signal, with originating municipality.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstitutionalSourceClaim {
    pub entity_id: String,
    pub kind: MediatedEntityKind,
    pub municipality_id: String,
}

/// Anti-collusion check outcome for mediated reports and `AlgedonicHalt` (`DEC-033` + `DEC-096`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediatedHaltEligibility {
    pub independent_institutional_sources: usize,
    pub suas_ct_same_municipality_collusion_blocked: bool,
    pub has_citizen_or_external_corroboration: bool,
    pub halt_eligible: bool,
}

/// Counts truly independent institutional sources:
/// SUAS and Conselho Tutelar (Tutelary Council) from the **same municipality** collapse to a single
/// dependent source (`DEC-033`/`DEC-096`).
#[must_use]
pub fn count_independent_institutional_sources(claims: &[InstitutionalSourceClaim]) -> usize {
    let mut keys: BTreeSet<String> = BTreeSet::new();
    for claim in claims {
        let entity_id = claim.entity_id.trim();
        let municipality = claim.municipality_id.trim();
        if entity_id.is_empty() {
            continue;
        }
        let key = match claim.kind {
            MediatedEntityKind::Suas | MediatedEntityKind::ConselhoTutelar
                if !municipality.is_empty() =>
            {
                format!("municipal_suas_ct:{municipality}")
            }
            other => format!("{}:{entity_id}", other.as_str()),
        };
        keys.insert(key);
    }
    keys.len()
}

/// Evaluates whether mediated institutional sources can sustain `AlgedonicHalt` without municipal collusion.
#[must_use]
pub fn evaluate_mediated_halt_eligibility(
    claims: &[InstitutionalSourceClaim],
    citizen_corroborations: i64,
    _cfg: AlgedoniaConfig,
) -> MediatedHaltEligibility {
    let mut distinct_entities: BTreeSet<&str> = BTreeSet::new();
    for claim in claims {
        let entity_id = claim.entity_id.trim();
        if !entity_id.is_empty() {
            distinct_entities.insert(entity_id);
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

/// Qualified Collective Mediation: enables a community OSC + external guarantor (DPU/MP/TCE)
/// or `>= 2` external guarantors to open a protected S1/S2+S3* investigation queue even with
/// `citizen_corroborations == 0`, while suppressing public vitrine until `k >= 5` / S3* audit.
#[must_use]
pub fn evaluate_qualified_collective_mediation(
    claims: &[InstitutionalSourceClaim],
    citizen_corroborations: i64,
    score_x100: i64,
    cfg: AlgedoniaConfig,
) -> (&'static str, bool) {
    let elig = evaluate_mediated_halt_eligibility(claims, citizen_corroborations, cfg);
    let mut distinct_external: BTreeSet<(String, String)> = BTreeSet::new();
    for claim in claims {
        if claim.kind == MediatedEntityKind::ExternalGuarantor {
            let entity_id = claim.entity_id.trim().to_ascii_lowercase();
            if !entity_id.is_empty() {
                let municipality_id = claim.municipality_id.trim().to_ascii_lowercase();
                distinct_external.insert((entity_id, municipality_id));
            }
        }
    }
    let external_count = distinct_external.len();
    let has_external_guarantor = external_count >= 1;
    let has_osc = claims
        .iter()
        .any(|c| c.kind == MediatedEntityKind::Osc && !c.entity_id.trim().is_empty());
    let collective_qualified =
        elig.halt_eligible && ((has_osc && has_external_guarantor) || external_count >= 2);
    let tier = if collective_qualified || citizen_corroborations >= 1 {
        if score_x100 >= cfg.alert_score_x100_threshold {
            "alert_ready"
        } else {
            "corroborated"
        }
    } else {
        "mediated_institutional"
    };
    let suppress_public_vitrine = citizen_corroborations < 5;
    (tier, suppress_public_vitrine)
}

/// Evaluates the next trust tier while defending against bot swarms (`flagged_anomaly`)
/// and requiring citizen/external corroboration to promote `mediated_institutional` (`DEC-033`).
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
        // Below citizen quorum and without verified OSC, keep flagged_anomaly (`DEC-037`).
        assert_eq!(
            evaluate_next_trust_tier("flagged_anomaly", 2, 0, score, cfg),
            "flagged_anomaly"
        );

        // DEC-060: independent citizen quorum (>= 3 at sev=3) reaches alert_ready even without an OSC
        let sev3_3_citizens = compute_algedonic_score_x100(3, 3, 0, 0, cfg.citizen_score_cap);
        assert_eq!(sev3_3_citizens, 301_500);
        assert_eq!(
            evaluate_next_trust_tier("logged", 3, 0, sev3_3_citizens, cfg),
            "alert_ready"
        );
        let sev3_2_citizens = compute_algedonic_score_x100(3, 2, 0, 0, cfg.citizen_score_cap);
        assert_eq!(sev3_2_citizens, 301_000);
        assert_eq!(
            evaluate_next_trust_tier("logged", 2, 0, sev3_2_citizens, cfg),
            "logged"
        );
        // Distinct citizen quorum (>= threshold) can also clear flagged_anomaly without an OSC monopoly.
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
        // DEC-060: 3 independent citizens at sev=3 reach 301_500 -> alert_ready without an OSC monopoly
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

        // Uncalibrated negative clocks enter `T5` quarantine, aligned with `core::step`.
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
    fn dec033_suas_and_tutelary_council_same_municipality_collapse_to_one_source() {
        let cfg = AlgedoniaConfig::default();
        let same_municipality = [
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
        let eligibility = evaluate_mediated_halt_eligibility(&same_municipality, 0, cfg);
        assert_eq!(eligibility.independent_institutional_sources, 1);
        assert!(eligibility.suas_ct_same_municipality_collusion_blocked);
        assert!(!eligibility.halt_eligible);

        // Without citizen corroboration or an independent external source, tier stays mediated_institutional
        assert_eq!(
            evaluate_next_trust_tier("mediated_institutional", 0, 0, 400_000, cfg),
            "mediated_institutional"
        );
        // With 1 citizen or 1 independent external OSC, promote and unlock halt eligibility
        let with_citizen = evaluate_mediated_halt_eligibility(&same_municipality, 1, cfg);
        assert!(with_citizen.halt_eligible);
        assert_eq!(
            evaluate_next_trust_tier("mediated_institutional", 1, 0, 400_500, cfg),
            "alert_ready"
        );

        let with_external_osc = [
            same_municipality[0].clone(),
            same_municipality[1].clone(),
            InstitutionalSourceClaim {
                entity_id: String::from("org-rpa6-ibura-em-rede"),
                kind: MediatedEntityKind::Osc,
                municipality_id: String::from("br-pe-recife"),
            },
        ];
        let external_eligibility = evaluate_mediated_halt_eligibility(&with_external_osc, 0, cfg);
        assert_eq!(external_eligibility.independent_institutional_sources, 2);
        assert!(external_eligibility.halt_eligible);
    }

    #[test]
    fn reopened_and_retracted_tiers_are_preserved() {
        let cfg = AlgedoniaConfig::default();
        assert_eq!(evaluate_next_trust_tier("reopened", 3, 1, 405_000, cfg), "reopened");
        assert_eq!(evaluate_next_trust_tier("retracted", 3, 1, 405_000, cfg), "retracted");
    }

    #[test]
    fn qualified_collective_mediation_opens_protected_queue_without_public_exposure() {
        let cfg = AlgedoniaConfig::default();
        let collective = [
            InstitutionalSourceClaim {
                entity_id: String::from("org-ibura"),
                kind: MediatedEntityKind::Osc,
                municipality_id: String::from("br-pe-recife"),
            },
            InstitutionalSourceClaim {
                entity_id: String::from("dpe-pe"),
                kind: MediatedEntityKind::ExternalGuarantor,
                municipality_id: String::from("br-pe-recife"),
            },
        ];
        let (tier, suppressed) =
            evaluate_qualified_collective_mediation(&collective, 0, 400_500, cfg);
        assert_eq!(tier, "alert_ready");
        assert!(suppressed);
    }

    #[test]
    fn institutional_classification_tokenizes_acronyms_and_separates_regulators_and_councils() {
        // Regulatory agencies are RegulatoryBody, never ExternalGuarantor.
        assert_eq!(
            MediatedEntityKind::parse("agencia_reguladora"),
            Some(MediatedEntityKind::RegulatoryBody)
        );
        assert_eq!(
            MediatedEntityKind::parse("regulatory_body"),
            Some(MediatedEntityKind::RegulatoryBody)
        );
        assert_eq!(MediatedEntityKind::RegulatoryBody.as_str(), "regulatory_body");
        assert_eq!(
            classify_institutional_kind(Some("agencia_reguladora"), "arpe-pe", "ARPE"),
            MediatedEntityKind::RegulatoryBody
        );
        assert_eq!(
            classify_institutional_kind(None, "arpe-01", "Agência Reguladora de Pernambuco"),
            MediatedEntityKind::RegulatoryBody
        );

        // TCM is ExternalGuarantor; policy councils map to PolicyCouncil.
        assert_eq!(
            MediatedEntityKind::parse("tcm"),
            Some(MediatedEntityKind::ExternalGuarantor)
        );
        assert_eq!(
            classify_institutional_kind(None, "tcm-ba", "TCM Bahia"),
            MediatedEntityKind::ExternalGuarantor
        );
        for raw in [
            "cms",
            "cme",
            "cmas",
            "cmdca",
            "condisi",
            "conselho_setorial",
            "conselho_usuarios",
            "policy_council",
        ] {
            assert_eq!(
                MediatedEntityKind::parse(raw),
                Some(MediatedEntityKind::PolicyCouncil),
                "expected PolicyCouncil for {raw}"
            );
        }
        assert_eq!(MediatedEntityKind::PolicyCouncil.as_str(), "policy_council");
        assert_eq!(
            classify_institutional_kind(None, "condisi-yanomami", "CONDISI Yanomami"),
            MediatedEntityKind::PolicyCouncil
        );

        // Substring false positives containing `mpe` must NOT match ExternalGuarantor.
        assert_eq!(
            classify_institutional_kind(None, "osc-imperatriz", "Associação de Imperatriz"),
            MediatedEntityKind::Osc
        );
        assert_eq!(
            classify_institutional_kind(None, "coletivo-competencia", "Fórum de Competencia Social"),
            MediatedEntityKind::Osc
        );
        assert_eq!(
            classify_institutional_kind(None, "rede-empenho", "Movimento de Empenho Comunitário"),
            MediatedEntityKind::Osc
        );

        // Tokenized short acronyms still match ExternalGuarantor.
        assert_eq!(
            classify_institutional_kind(None, "mpf-ma", "Procuradoria em Imperatriz"),
            MediatedEntityKind::ExternalGuarantor
        );
        assert_eq!(
            classify_institutional_kind(None, "unit-01", "Atendimento DPE/PE"),
            MediatedEntityKind::ExternalGuarantor
        );
    }

    #[test]
    fn qualified_collective_mediation_deduplicates_external_guarantors_by_entity_and_municipality() {
        let cfg = AlgedoniaConfig::default();
        // Duplicate claims from the same ExternalGuarantor (even alongside a SUAS claim that
        // makes `halt_eligible == true`) must NOT satisfy `external_count >= 2`.
        let duplicated_external = [
            InstitutionalSourceClaim {
                entity_id: String::from("suas-recife-1"),
                kind: MediatedEntityKind::Suas,
                municipality_id: String::from("br-pe-recife"),
            },
            InstitutionalSourceClaim {
                entity_id: String::from("dpe-pe"),
                kind: MediatedEntityKind::ExternalGuarantor,
                municipality_id: String::from("br-pe-recife"),
            },
            InstitutionalSourceClaim {
                entity_id: String::from("DPE-PE"),
                kind: MediatedEntityKind::ExternalGuarantor,
                municipality_id: String::from("br-pe-recife"),
            },
        ];
        let (tier_dup, suppressed_dup) =
            evaluate_qualified_collective_mediation(&duplicated_external, 0, 400_500, cfg);
        assert_eq!(tier_dup, "mediated_institutional");
        assert!(suppressed_dup);

        // OSC + RegulatoryBody does NOT count as OSC + ExternalGuarantor.
        let osc_plus_regulator = [
            InstitutionalSourceClaim {
                entity_id: String::from("org-ibura"),
                kind: MediatedEntityKind::Osc,
                municipality_id: String::from("br-pe-recife"),
            },
            InstitutionalSourceClaim {
                entity_id: String::from("arpe-pe"),
                kind: MediatedEntityKind::RegulatoryBody,
                municipality_id: String::from("br-pe-recife"),
            },
        ];
        let (tier_reg, _) =
            evaluate_qualified_collective_mediation(&osc_plus_regulator, 0, 400_500, cfg);
        assert_eq!(tier_reg, "mediated_institutional");

        // Two distinct ExternalGuarantors qualify even without citizens.
        let two_distinct_external = [
            InstitutionalSourceClaim {
                entity_id: String::from("dpe-pe"),
                kind: MediatedEntityKind::ExternalGuarantor,
                municipality_id: String::from("br-pe-recife"),
            },
            InstitutionalSourceClaim {
                entity_id: String::from("tcm-ba"),
                kind: MediatedEntityKind::ExternalGuarantor,
                municipality_id: String::from("br-pe-recife"),
            },
        ];
        let (tier_ok, suppressed_ok) =
            evaluate_qualified_collective_mediation(&two_distinct_external, 0, 400_500, cfg);
        assert_eq!(tier_ok, "alert_ready");
        assert!(suppressed_ok);
    }
}
