//! Deterministic algedonic scoring and trust-tier rules (float-free).

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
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
/// Minimum distinct anti-Sybil nullifiers required by Súmula 227 STJ dual quorum against sabotage.
pub const CONTRACT_SUBJECT_QUORUM_MIN_NULLIFIERS: i64 = 5;
/// Minimum distinct neighborhoods/locations required for continuous contracts and concessions.
pub const CONTRACT_SUBJECT_QUORUM_MIN_LOCATIONS: i64 = 2;
/// Minimum elapsed window (48 hours) required before lifting pre-quorum suppression.
pub const CONTRACT_SUBJECT_QUORUM_MIN_WINDOW_SECS: i64 = 48 * 3_600;
/// Canonical trust tier for community-collected signals submitted on behalf of unregistered residents (Carcará).
pub const CARCARA_TRUST_TIER: &str = "carcara_collected";
/// Default version identifier for the Carcará verbal-consent & LGPD/ECA opt-in term.
pub const DEFAULT_CARCARA_TERM_VERSION: &str = "carcara-v1-2026";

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
        "carcara_collected" => {
            if org_corroborations >= 1
                || citizen_corroborations >= cfg.citizen_corroboration_threshold
            {
                "corroborated"
            } else {
                "carcara_collected"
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

/// Target subject kind for `algedonic_signals` (`public_service | public_facility | public_contract | concession_operator`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SignalTargetSubjectKind {
    PublicService,
    PublicFacility,
    PublicContract,
    ConcessionOperator,
}

impl SignalTargetSubjectKind {
    /// Parses canonical snake_case or kebab-case target subject kind.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
        match norm.as_str() {
            "public_service" => Some(Self::PublicService),
            "public_facility" => Some(Self::PublicFacility),
            "public_contract" => Some(Self::PublicContract),
            "concession_operator" => Some(Self::ConcessionOperator),
            _ => None,
        }
    }

    /// Canonical database/API code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PublicService => "public_service",
            Self::PublicFacility => "public_facility",
            Self::PublicContract => "public_contract",
            Self::ConcessionOperator => "concession_operator",
        }
    }

    /// Alias for [`Self::as_str`].
    #[must_use]
    pub const fn as_code(self) -> &'static str {
        self.as_str()
    }

    /// Returns `true` for private contractors and concession operators subject to Súmula 227 STJ protection.
    #[must_use]
    pub const fn is_contract_or_concession(self) -> bool {
        matches!(self, Self::PublicContract | Self::ConcessionOperator)
    }
}

/// Input for the anti-sabotage / Súmula 227 STJ dual quorum evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DualQuorumInput {
    pub subject_kind: SignalTargetSubjectKind,
    /// `true` for continuous service contracts or concession operators; `false` for point works/facilities.
    pub is_continuous_or_concession: bool,
    pub distinct_nullifiers: i64,
    pub distinct_locations: i64,
    pub elapsed_window_secs: i64,
    pub has_verified_s3star_divergence: bool,
}

/// Result of the anti-sabotage / Súmula 227 STJ dual quorum check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DualQuorumDecision {
    pub quorum_met: bool,
    pub requires_multi_location: bool,
    pub nullifiers_met: bool,
    pub locations_met: bool,
    pub window_met: bool,
    pub has_verified_s3star_divergence: bool,
    pub public_exposure_allowed: bool,
}

impl DualQuorumDecision {
    /// Returns `true` when a signal against a contract/concession subject must stay suppressed from public listings.
    #[must_use]
    pub fn is_suppressed_for(self, subject_kind: SignalTargetSubjectKind, current_tier: &str) -> bool {
        is_contract_subject_suppressed_pre_quorum(
            subject_kind,
            current_tier,
            self.quorum_met,
            self.has_verified_s3star_divergence,
        )
    }
}

/// Evaluates anti-sabotage / Súmula 227 STJ dual quorum:
/// - Point work / facility: `K >= 5` distinct nullifiers AND elapsed window `>= 48h`.
/// - Continuous contract / concession operator: `K >= 5` distinct nullifiers AND `>= 2` locations AND `>= 48h`.
#[must_use]
pub const fn evaluate_anti_sabotage_dual_quorum(input: DualQuorumInput) -> DualQuorumDecision {
    let requires_multi_location = input.is_continuous_or_concession
        || matches!(input.subject_kind, SignalTargetSubjectKind::ConcessionOperator);
    let nullifiers_met = input.distinct_nullifiers >= CONTRACT_SUBJECT_QUORUM_MIN_NULLIFIERS;
    let locations_met = if requires_multi_location {
        input.distinct_locations >= CONTRACT_SUBJECT_QUORUM_MIN_LOCATIONS
    } else {
        true
    };
    let window_met = input.elapsed_window_secs >= CONTRACT_SUBJECT_QUORUM_MIN_WINDOW_SECS;
    let quorum_met = nullifiers_met && locations_met && window_met;
    let public_exposure_allowed = quorum_met || input.has_verified_s3star_divergence;
    DualQuorumDecision {
        quorum_met,
        requires_multi_location,
        nullifiers_met,
        locations_met,
        window_met,
        has_verified_s3star_divergence: input.has_verified_s3star_divergence,
        public_exposure_allowed,
    }
}

/// Returns `true` when a signal targeting `public_contract` or `concession_operator` must be
/// suppressed from public HTTP listings (anti-Súmula 227 STJ / anti-astroturfing):
/// - Never suppresses `public_service` or `public_facility`.
/// - Never suppresses when `has_verified_s3star_divergence == true`.
/// - Suppresses `logged` / `carcara_collected` / `flagged_anomaly` / `mediated_institutional` or any pre-quorum state.
#[must_use]
pub fn is_contract_subject_suppressed_pre_quorum(
    subject_kind: SignalTargetSubjectKind,
    current_tier: &str,
    dual_quorum_met: bool,
    has_verified_s3star_divergence: bool,
) -> bool {
    if !subject_kind.is_contract_or_concession() || has_verified_s3star_divergence {
        return false;
    }
    let tier = current_tier.trim();
    let pre_promotion = tier.eq_ignore_ascii_case("logged")
        || tier.eq_ignore_ascii_case("carcara_collected")
        || tier.eq_ignore_ascii_case("flagged_anomaly")
        || tier.eq_ignore_ascii_case("mediated_institutional");
    pre_promotion || !dual_quorum_met
}

/// Convenience helper computing [`DualQuorumDecision`] and checking public suppression in one call.
#[must_use]
pub fn is_contract_subject_suppressed_from_metrics(
    input: DualQuorumInput,
    current_tier: &str,
) -> bool {
    let decision = evaluate_anti_sabotage_dual_quorum(input);
    decision.is_suppressed_for(input.subject_kind, current_tier)
}

/// Corresponding social/institutional collegiate bodies matched to the audited subject kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CorrespondingCollegiateKind {
    SchoolAndEducationCouncil,
    HealthFacilityAndPolicyCouncil,
    IndigenousHealthAndTerritoryCouncil,
    SocialAssistanceAndChildRightsCouncil,
    TraditionalCommunityAssociation,
    UsersAndTariffCouncil,
    WatershedCommittee,
    ConsortiumAssemblyAndControl,
    LegislativeBudgetCommittee,
    IndependentObservatory,
}

impl CorrespondingCollegiateKind {
    #[must_use]
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::SchoolAndEducationCouncil => "school_and_education_council",
            Self::HealthFacilityAndPolicyCouncil => "health_facility_and_policy_council",
            Self::IndigenousHealthAndTerritoryCouncil => "indigenous_health_and_territory_council",
            Self::SocialAssistanceAndChildRightsCouncil => {
                "social_assistance_and_child_rights_council"
            }
            Self::TraditionalCommunityAssociation => "traditional_community_association",
            Self::UsersAndTariffCouncil => "users_and_tariff_council",
            Self::WatershedCommittee => "watershed_committee",
            Self::ConsortiumAssemblyAndControl => "consortium_assembly_and_control",
            Self::LegislativeBudgetCommittee => "legislative_budget_committee",
            Self::IndependentObservatory => "independent_observatory",
        }
    }

    #[must_use]
    pub const fn label_pt(self) -> &'static str {
        match self {
            Self::SchoolAndEducationCouncil => "Conselho Escolar / CME / CAE / CACS-FUNDEB",
            Self::HealthFacilityAndPolicyCouncil => "Conselho Gestor / CMS",
            Self::IndigenousHealthAndTerritoryCouncil => "CLSI / CONDISI / DSEI",
            Self::SocialAssistanceAndChildRightsCouncil => {
                "CMAS / CMDCA / Conselho Tutelar"
            }
            Self::TraditionalCommunityAssociation => {
                "Associação Tradicional / Quilombola / RESEX"
            }
            Self::UsersAndTariffCouncil => {
                "Conselho de Usuários (Lei 13.460/2017) / Tarifário"
            }
            Self::WatershedCommittee => "Comitê de Bacia Hidrográfica (CBH)",
            Self::ConsortiumAssemblyAndControl => {
                "Assembleia e Conselhos/CGMs/TCEs Consorciados"
            }
            Self::LegislativeBudgetCommittee => "Comissão Temática / Orçamentária",
            Self::IndependentObservatory => "Observatório Independente",
        }
    }
}

/// Resolves the corresponding oversight collegiates for a target subject, domain, and territorial context.
#[must_use]
pub fn corresponding_collegiates_for_subject(
    subject_kind: SignalTargetSubjectKind,
    domain_code: &str,
    is_consortium: bool,
    is_indigenous_or_traditional: bool,
) -> Vec<CorrespondingCollegiateKind> {
    let mut out = Vec::new();
    let dom = domain_code.trim().to_ascii_lowercase();

    match subject_kind {
        SignalTargetSubjectKind::PublicFacility => {
            if is_indigenous_or_traditional {
                out.push(CorrespondingCollegiateKind::IndigenousHealthAndTerritoryCouncil);
                out.push(CorrespondingCollegiateKind::TraditionalCommunityAssociation);
            }
            if dom.contains("educa") || dom.contains("ideb") || dom.contains("escola") {
                out.push(CorrespondingCollegiateKind::SchoolAndEducationCouncil);
            }
            if dom.contains("saude") || dom.contains("health") || dom.contains("sus") {
                out.push(CorrespondingCollegiateKind::HealthFacilityAndPolicyCouncil);
            }
            if dom.contains("assistencia")
                || dom.contains("infancia")
                || dom.contains("eca")
                || dom.contains("suas")
            {
                out.push(CorrespondingCollegiateKind::SocialAssistanceAndChildRightsCouncil);
            }
            if dom.contains("agua")
                || dom.contains("saneamento")
                || dom.contains("meio_ambiente")
            {
                out.push(CorrespondingCollegiateKind::WatershedCommittee);
            }
            if out.is_empty() {
                out.push(CorrespondingCollegiateKind::UsersAndTariffCouncil);
            }
        }
        SignalTargetSubjectKind::ConcessionOperator => {
            out.push(CorrespondingCollegiateKind::UsersAndTariffCouncil);
            if dom.contains("agua")
                || dom.contains("saneamento")
                || dom.contains("meio_ambiente")
            {
                out.push(CorrespondingCollegiateKind::WatershedCommittee);
            }
            if is_consortium {
                out.push(CorrespondingCollegiateKind::ConsortiumAssemblyAndControl);
            }
        }
        SignalTargetSubjectKind::PublicContract | SignalTargetSubjectKind::PublicService => {
            if is_consortium {
                out.push(CorrespondingCollegiateKind::ConsortiumAssemblyAndControl);
            }
            if is_indigenous_or_traditional {
                out.push(CorrespondingCollegiateKind::IndigenousHealthAndTerritoryCouncil);
                out.push(CorrespondingCollegiateKind::TraditionalCommunityAssociation);
            }
            out.push(CorrespondingCollegiateKind::LegislativeBudgetCommittee);
            out.push(CorrespondingCollegiateKind::IndependentObservatory);
            if dom.contains("saude") || dom.contains("health") {
                out.push(CorrespondingCollegiateKind::HealthFacilityAndPolicyCouncil);
            } else if dom.contains("educa") {
                out.push(CorrespondingCollegiateKind::SchoolAndEducationCouncil);
            } else if dom.contains("assistencia") || dom.contains("infancia") {
                out.push(CorrespondingCollegiateKind::SocialAssistanceAndChildRightsCouncil);
            } else if dom.contains("agua") || dom.contains("saneamento") {
                out.push(CorrespondingCollegiateKind::WatershedCommittee);
            } else {
                out.push(CorrespondingCollegiateKind::UsersAndTariffCouncil);
            }
        }
    }

    out
}

/// Input for evaluating anti-cooptation bypass (`council_veto_prohibited` + `rubber_stamp_divergence`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CooptationBypassInput {
    /// True when targeting a concession or operating under local risk/coercion.
    pub high_risk_coercion_or_concession: bool,
    /// True when a local council/collegiate stamped or archived the matter as regular.
    pub local_council_endorsed_regular: bool,
    /// Number of corroborated citizen/OSC contestations against the local endorsement.
    pub corroborated_contestations: i64,
    /// Number of S3* field audits finding irregularity or access denied.
    pub s3star_irregularities: i64,
}

/// Anti-cooptation bypass decision protecting citizens from captured local councils.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CooptationBypassDecision {
    /// Local councils can never veto or freeze S1/S2 dispatch.
    pub council_veto_prohibited: bool,
    /// Parallel S2 copy is dispatched from `t = 0` under risk/coercion/concession.
    pub parallel_s2_copy_from_t0: bool,
    /// Elevated to `true` on the very 1st corroborated contestation or S3* divergence contradicting local endorsement.
    pub rubber_stamp_divergence: bool,
    /// Forces immediate escalation to State Sphere / Public Prosecutor (MPE/MPF/TCE/TCM).
    pub escalate_to_state_and_mp: bool,
}

/// Evaluates anti-cooptation bypass rules:
/// - `council_veto_prohibited`: always `true`, with parallel S2 copy from `t = 0` under risk/coercion/concession.
/// - `rubber_stamp_divergence`: elevates to state sphere / MP on the very 1st contestation or S3* divergence.
#[must_use]
pub const fn evaluate_cooptation_bypass(input: CooptationBypassInput) -> CooptationBypassDecision {
    let rubber_stamp_divergence = input.local_council_endorsed_regular
        && (input.corroborated_contestations >= 1 || input.s3star_irregularities >= 1);
    CooptationBypassDecision {
        council_veto_prohibited: true,
        parallel_s2_copy_from_t0: input.high_risk_coercion_or_concession,
        rubber_stamp_divergence,
        escalate_to_state_and_mp: rubber_stamp_divergence,
    }
}

/// Classification of the competent municipal external audit court (`TCE` vs `TCM` vs `TCDF`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuditCourtKind {
    Tce,
    Tcm,
    Tcdf,
}

/// Deterministic resolution of the competent audit court for a Brazilian UF / IBGE-7 municipality.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MunicipalAuditCourt {
    pub uf: &'static str,
    pub court_code: &'static str,
    pub authority_unit_id: &'static str,
    pub kind: AuditCourtKind,
    pub scope_level: &'static str,
    pub is_tcm: bool,
}

const fn normalize_uf_from_ibge_prefix(prefix: &[u8]) -> Option<&'static str> {
    if prefix.len() < 2 {
        return None;
    }
    match (prefix[0], prefix[1]) {
        (b'1', b'1') => Some("RO"),
        (b'1', b'2') => Some("AC"),
        (b'1', b'3') => Some("AM"),
        (b'1', b'4') => Some("RR"),
        (b'1', b'5') => Some("PA"),
        (b'1', b'6') => Some("AP"),
        (b'1', b'7') => Some("TO"),
        (b'2', b'1') => Some("MA"),
        (b'2', b'2') => Some("PI"),
        (b'2', b'3') => Some("CE"),
        (b'2', b'4') => Some("RN"),
        (b'2', b'5') => Some("PB"),
        (b'2', b'6') => Some("PE"),
        (b'2', b'7') => Some("AL"),
        (b'2', b'8') => Some("SE"),
        (b'2', b'9') => Some("BA"),
        (b'3', b'1') => Some("MG"),
        (b'3', b'2') => Some("ES"),
        (b'3', b'3') => Some("RJ"),
        (b'3', b'5') => Some("SP"),
        (b'4', b'1') => Some("PR"),
        (b'4', b'2') => Some("SC"),
        (b'4', b'3') => Some("RS"),
        (b'5', b'0') => Some("MS"),
        (b'5', b'1') => Some("MT"),
        (b'5', b'2') => Some("GO"),
        (b'5', b'3') => Some("DF"),
        _ => None,
    }
}

fn normalize_uf_str(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("br-")
        .or_else(|| trimmed.strip_prefix("BR-"))
        .unwrap_or(trimmed);
    if stripped.eq_ignore_ascii_case("RO") {
        Some("RO")
    } else if stripped.eq_ignore_ascii_case("AC") {
        Some("AC")
    } else if stripped.eq_ignore_ascii_case("AM") {
        Some("AM")
    } else if stripped.eq_ignore_ascii_case("RR") {
        Some("RR")
    } else if stripped.eq_ignore_ascii_case("PA") {
        Some("PA")
    } else if stripped.eq_ignore_ascii_case("AP") {
        Some("AP")
    } else if stripped.eq_ignore_ascii_case("TO") {
        Some("TO")
    } else if stripped.eq_ignore_ascii_case("MA") {
        Some("MA")
    } else if stripped.eq_ignore_ascii_case("PI") {
        Some("PI")
    } else if stripped.eq_ignore_ascii_case("CE") {
        Some("CE")
    } else if stripped.eq_ignore_ascii_case("RN") {
        Some("RN")
    } else if stripped.eq_ignore_ascii_case("PB") {
        Some("PB")
    } else if stripped.eq_ignore_ascii_case("PE") {
        Some("PE")
    } else if stripped.eq_ignore_ascii_case("AL") {
        Some("AL")
    } else if stripped.eq_ignore_ascii_case("SE") {
        Some("SE")
    } else if stripped.eq_ignore_ascii_case("BA") {
        Some("BA")
    } else if stripped.eq_ignore_ascii_case("MG") {
        Some("MG")
    } else if stripped.eq_ignore_ascii_case("ES") {
        Some("ES")
    } else if stripped.eq_ignore_ascii_case("RJ") {
        Some("RJ")
    } else if stripped.eq_ignore_ascii_case("SP") {
        Some("SP")
    } else if stripped.eq_ignore_ascii_case("PR") {
        Some("PR")
    } else if stripped.eq_ignore_ascii_case("SC") {
        Some("SC")
    } else if stripped.eq_ignore_ascii_case("RS") {
        Some("RS")
    } else if stripped.eq_ignore_ascii_case("MS") {
        Some("MS")
    } else if stripped.eq_ignore_ascii_case("MT") {
        Some("MT")
    } else if stripped.eq_ignore_ascii_case("GO") {
        Some("GO")
    } else if stripped.eq_ignore_ascii_case("DF") {
        Some("DF")
    } else {
        None
    }
}

/// Deterministic `TCM` vs `TCE` rule:
/// - `TCM-BA`, `TCM-GO`, `TCM-PA` are statewide municipal audit courts (`scope_level = "state"`).
/// - `TCM-SP` applies **strictly** to IBGE `3550308` (`São Paulo`); all other SP municipalities resolve to `TCE-SP`.
/// - `TCM-RJ` applies **strictly** to IBGE `3304557` (`Rio de Janeiro`); all other RJ municipalities resolve to `TCE-RJ`.
/// - `DF` resolves to `TCDF`; all other UFs resolve to `TCE-<UF>`.
#[must_use]
pub fn resolve_municipal_audit_court(
    uf: Option<&str>,
    ibge7: Option<&str>,
) -> Option<MunicipalAuditCourt> {
    let ibge_clean = ibge7.map(str::trim).filter(|s| !s.is_empty());
    if let Some(code) = ibge_clean {
        if code == "3550308" {
            return Some(MunicipalAuditCourt {
                uf: "SP",
                court_code: "TCM-SP",
                authority_unit_id: "tcm-sp",
                kind: AuditCourtKind::Tcm,
                scope_level: "municipal",
                is_tcm: true,
            });
        }
        if code == "3304557" {
            return Some(MunicipalAuditCourt {
                uf: "RJ",
                court_code: "TCM-RJ",
                authority_unit_id: "tcm-rj",
                kind: AuditCourtKind::Tcm,
                scope_level: "municipal",
                is_tcm: true,
            });
        }
    }

    let resolved_uf = ibge_clean
        .filter(|c| c.len() == 7 && c.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|c| normalize_uf_from_ibge_prefix(c.as_bytes()))
        .or_else(|| uf.and_then(normalize_uf_str))?;

    let court = match resolved_uf {
        "BA" => MunicipalAuditCourt {
            uf: "BA",
            court_code: "TCM-BA",
            authority_unit_id: "tcm-ba",
            kind: AuditCourtKind::Tcm,
            scope_level: "state",
            is_tcm: true,
        },
        "GO" => MunicipalAuditCourt {
            uf: "GO",
            court_code: "TCM-GO",
            authority_unit_id: "tcm-go",
            kind: AuditCourtKind::Tcm,
            scope_level: "state",
            is_tcm: true,
        },
        "PA" => MunicipalAuditCourt {
            uf: "PA",
            court_code: "TCM-PA",
            authority_unit_id: "tcm-pa",
            kind: AuditCourtKind::Tcm,
            scope_level: "state",
            is_tcm: true,
        },
        "DF" => MunicipalAuditCourt {
            uf: "DF",
            court_code: "TCDF",
            authority_unit_id: "tcdf",
            kind: AuditCourtKind::Tcdf,
            scope_level: "state",
            is_tcm: false,
        },
        "RO" => MunicipalAuditCourt {
            uf: "RO",
            court_code: "TCE-RO",
            authority_unit_id: "tce-ro",
            kind: AuditCourtKind::Tce,
            scope_level: "state",
            is_tcm: false,
        },
        "AC" => MunicipalAuditCourt {
            uf: "AC",
            court_code: "TCE-AC",
            authority_unit_id: "tce-ac",
            kind: AuditCourtKind::Tce,
            scope_level: "state",
            is_tcm: false,
        },
        "AM" => MunicipalAuditCourt {
            uf: "AM",
            court_code: "TCE-AM",
            authority_unit_id: "tce-am",
            kind: AuditCourtKind::Tce,
            scope_level: "state",
            is_tcm: false,
        },
        "RR" => MunicipalAuditCourt {
            uf: "RR",
            court_code: "TCE-RR",
            authority_unit_id: "tce-rr",
            kind: AuditCourtKind::Tce,
            scope_level: "state",
            is_tcm: false,
        },
        "AP" => MunicipalAuditCourt {
            uf: "AP",
            court_code: "TCE-AP",
            authority_unit_id: "tce-ap",
            kind: AuditCourtKind::Tce,
            scope_level: "state",
            is_tcm: false,
        },
        "TO" => MunicipalAuditCourt {
            uf: "TO",
            court_code: "TCE-TO",
            authority_unit_id: "tce-to",
            kind: AuditCourtKind::Tce,
            scope_level: "state",
            is_tcm: false,
        },
        "MA" => MunicipalAuditCourt {
            uf: "MA",
            court_code: "TCE-MA",
            authority_unit_id: "tce-ma",
            kind: AuditCourtKind::Tce,
            scope_level: "state",
            is_tcm: false,
        },
        "PI" => MunicipalAuditCourt {
            uf: "PI",
            court_code: "TCE-PI",
            authority_unit_id: "tce-pi",
            kind: AuditCourtKind::Tce,
            scope_level: "state",
            is_tcm: false,
        },
        "CE" => MunicipalAuditCourt {
            uf: "CE",
            court_code: "TCE-CE",
            authority_unit_id: "tce-ce",
            kind: AuditCourtKind::Tce,
            scope_level: "state",
            is_tcm: false,
        },
        "RN" => MunicipalAuditCourt {
            uf: "RN",
            court_code: "TCE-RN",
            authority_unit_id: "tce-rn",
            kind: AuditCourtKind::Tce,
            scope_level: "state",
            is_tcm: false,
        },
        "PB" => MunicipalAuditCourt {
            uf: "PB",
            court_code: "TCE-PB",
            authority_unit_id: "tce-pb",
            kind: AuditCourtKind::Tce,
            scope_level: "state",
            is_tcm: false,
        },
        "PE" => MunicipalAuditCourt {
            uf: "PE",
            court_code: "TCE-PE",
            authority_unit_id: "tce-pe",
            kind: AuditCourtKind::Tce,
            scope_level: "state",
            is_tcm: false,
        },
        "AL" => MunicipalAuditCourt {
            uf: "AL",
            court_code: "TCE-AL",
            authority_unit_id: "tce-al",
            kind: AuditCourtKind::Tce,
            scope_level: "state",
            is_tcm: false,
        },
        "SE" => MunicipalAuditCourt {
            uf: "SE",
            court_code: "TCE-SE",
            authority_unit_id: "tce-se",
            kind: AuditCourtKind::Tce,
            scope_level: "state",
            is_tcm: false,
        },
        "MG" => MunicipalAuditCourt {
            uf: "MG",
            court_code: "TCE-MG",
            authority_unit_id: "tce-mg",
            kind: AuditCourtKind::Tce,
            scope_level: "state",
            is_tcm: false,
        },
        "ES" => MunicipalAuditCourt {
            uf: "ES",
            court_code: "TCE-ES",
            authority_unit_id: "tce-es",
            kind: AuditCourtKind::Tce,
            scope_level: "state",
            is_tcm: false,
        },
        "RJ" => MunicipalAuditCourt {
            uf: "RJ",
            court_code: "TCE-RJ",
            authority_unit_id: "tce-rj",
            kind: AuditCourtKind::Tce,
            scope_level: "state",
            is_tcm: false,
        },
        "SP" => MunicipalAuditCourt {
            uf: "SP",
            court_code: "TCE-SP",
            authority_unit_id: "tce-sp",
            kind: AuditCourtKind::Tce,
            scope_level: "state",
            is_tcm: false,
        },
        "PR" => MunicipalAuditCourt {
            uf: "PR",
            court_code: "TCE-PR",
            authority_unit_id: "tce-pr",
            kind: AuditCourtKind::Tce,
            scope_level: "state",
            is_tcm: false,
        },
        "SC" => MunicipalAuditCourt {
            uf: "SC",
            court_code: "TCE-SC",
            authority_unit_id: "tce-sc",
            kind: AuditCourtKind::Tce,
            scope_level: "state",
            is_tcm: false,
        },
        "RS" => MunicipalAuditCourt {
            uf: "RS",
            court_code: "TCE-RS",
            authority_unit_id: "tce-rs",
            kind: AuditCourtKind::Tce,
            scope_level: "state",
            is_tcm: false,
        },
        "MS" => MunicipalAuditCourt {
            uf: "MS",
            court_code: "TCE-MS",
            authority_unit_id: "tce-ms",
            kind: AuditCourtKind::Tce,
            scope_level: "state",
            is_tcm: false,
        },
        "MT" => MunicipalAuditCourt {
            uf: "MT",
            court_code: "TCE-MT",
            authority_unit_id: "tce-mt",
            kind: AuditCourtKind::Tce,
            scope_level: "state",
            is_tcm: false,
        },
        _ => return None,
    };
    Some(court)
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

    #[test]
    fn sumula_227_dual_quorum_protects_contracts_and_concessions_until_thresholds_or_s3star() {
        assert_eq!(
            SignalTargetSubjectKind::parse("concession_operator"),
            Some(SignalTargetSubjectKind::ConcessionOperator)
        );
        assert_eq!(
            SignalTargetSubjectKind::PublicContract.as_str(),
            "public_contract"
        );
        assert!(!SignalTargetSubjectKind::PublicService.is_contract_or_concession());
        assert!(!SignalTargetSubjectKind::PublicFacility.is_contract_or_concession());
        assert!(SignalTargetSubjectKind::PublicContract.is_contract_or_concession());
        assert!(SignalTargetSubjectKind::ConcessionOperator.is_contract_or_concession());

        // Point work / facility: K >= 5 AND >= 48h, 1 location suffices.
        let point_ok = evaluate_anti_sabotage_dual_quorum(DualQuorumInput {
            subject_kind: SignalTargetSubjectKind::PublicContract,
            is_continuous_or_concession: false,
            distinct_nullifiers: 5,
            distinct_locations: 1,
            elapsed_window_secs: CONTRACT_SUBJECT_QUORUM_MIN_WINDOW_SECS,
            has_verified_s3star_divergence: false,
        });
        assert!(point_ok.quorum_met);
        assert!(!point_ok.requires_multi_location);
        assert!(!point_ok.is_suppressed_for(SignalTargetSubjectKind::PublicContract, "alert_ready"));

        // Point work below 48h stays suppressed.
        let point_burst = DualQuorumInput {
            subject_kind: SignalTargetSubjectKind::PublicContract,
            is_continuous_or_concession: false,
            distinct_nullifiers: 7,
            distinct_locations: 1,
            elapsed_window_secs: CONTRACT_SUBJECT_QUORUM_MIN_WINDOW_SECS - 1,
            has_verified_s3star_divergence: false,
        };
        assert!(is_contract_subject_suppressed_from_metrics(point_burst, "alert_ready"));

        // Continuous contract / concession operator requires >= 2 locations in addition to K >= 5 and >= 48h.
        let concession_one_loc = DualQuorumInput {
            subject_kind: SignalTargetSubjectKind::ConcessionOperator,
            is_continuous_or_concession: true,
            distinct_nullifiers: 6,
            distinct_locations: 1,
            elapsed_window_secs: CONTRACT_SUBJECT_QUORUM_MIN_WINDOW_SECS,
            has_verified_s3star_divergence: false,
        };
        assert!(!evaluate_anti_sabotage_dual_quorum(concession_one_loc).quorum_met);
        assert!(is_contract_subject_suppressed_from_metrics(
            concession_one_loc,
            "corroborated"
        ));

        let concession_two_loc = DualQuorumInput {
            distinct_locations: 2,
            ..concession_one_loc
        };
        assert!(evaluate_anti_sabotage_dual_quorum(concession_two_loc).quorum_met);
        assert!(!is_contract_subject_suppressed_from_metrics(
            concession_two_loc,
            "alert_ready"
        ));
        // Still suppressed if tier remains logged or flagged_anomaly without S3*.
        assert!(is_contract_subject_suppressed_from_metrics(
            concession_two_loc,
            "logged"
        ));
        assert!(is_contract_subject_suppressed_from_metrics(
            concession_two_loc,
            "flagged_anomaly"
        ));

        // Verified S3* divergence lifts suppression immediately.
        assert!(!is_contract_subject_suppressed_pre_quorum(
            SignalTargetSubjectKind::ConcessionOperator,
            "logged",
            false,
            true,
        ));
        // PublicService is never suppressed by contract pre-quorum rule.
        assert!(!is_contract_subject_suppressed_pre_quorum(
            SignalTargetSubjectKind::PublicService,
            "logged",
            false,
            false,
        ));
    }

    #[test]
    fn cooptation_bypass_and_corresponding_collegiates_prevent_local_capture() {
        let bypass = evaluate_cooptation_bypass(CooptationBypassInput {
            high_risk_coercion_or_concession: true,
            local_council_endorsed_regular: true,
            corroborated_contestations: 1,
            s3star_irregularities: 0,
        });
        assert!(bypass.council_veto_prohibited);
        assert!(bypass.parallel_s2_copy_from_t0);
        assert!(bypass.rubber_stamp_divergence);
        assert!(bypass.escalate_to_state_and_mp);

        let no_endorsement = evaluate_cooptation_bypass(CooptationBypassInput {
            high_risk_coercion_or_concession: true,
            local_council_endorsed_regular: false,
            corroborated_contestations: 1,
            s3star_irregularities: 1,
        });
        assert!(no_endorsement.council_veto_prohibited);
        assert!(no_endorsement.parallel_s2_copy_from_t0);
        assert!(!no_endorsement.rubber_stamp_divergence);

        let s3_rubber_stamp = evaluate_cooptation_bypass(CooptationBypassInput {
            high_risk_coercion_or_concession: false,
            local_council_endorsed_regular: true,
            corroborated_contestations: 0,
            s3star_irregularities: 1,
        });
        assert!(s3_rubber_stamp.rubber_stamp_divergence);
        assert!(s3_rubber_stamp.escalate_to_state_and_mp);

        let concession_cols = corresponding_collegiates_for_subject(
            SignalTargetSubjectKind::ConcessionOperator,
            "saneamento",
            true,
            false,
        );
        assert!(concession_cols.contains(&CorrespondingCollegiateKind::UsersAndTariffCouncil));
        assert!(concession_cols.contains(&CorrespondingCollegiateKind::WatershedCommittee));
        assert!(concession_cols.contains(&CorrespondingCollegiateKind::ConsortiumAssemblyAndControl));
    }

    #[test]
    fn tcm_vs_tce_rule_enforces_ba_go_pa_statewide_and_sp_rj_capital_only() {
        // BA, GO, PA are statewide TCMs regardless of municipality.
        for (uf, ibge, expected_code, expected_id) in [
            ("BA", "2927408", "TCM-BA", "tcm-ba"),
            ("BA", "2910800", "TCM-BA", "tcm-ba"),
            ("GO", "5208707", "TCM-GO", "tcm-go"),
            ("PA", "1501402", "TCM-PA", "tcm-pa"),
        ] {
            let court = resolve_municipal_audit_court(Some(uf), Some(ibge)).expect("valid");
            assert_eq!(court.court_code, expected_code);
            assert_eq!(court.authority_unit_id, expected_id);
            assert!(court.is_tcm);
            assert_eq!(court.scope_level, "state");
        }

        // SP: TCM-SP ONLY for 3550308; Campinas (3509502) and unspecified SP -> TCE-SP.
        let sp_cap = resolve_municipal_audit_court(Some("SP"), Some("3550308")).expect("sp cap");
        assert_eq!(sp_cap.court_code, "TCM-SP");
        assert_eq!(sp_cap.authority_unit_id, "tcm-sp");
        assert_eq!(sp_cap.scope_level, "municipal");
        assert!(sp_cap.is_tcm);

        let sp_campinas =
            resolve_municipal_audit_court(Some("SP"), Some("3509502")).expect("sp campinas");
        assert_eq!(sp_campinas.court_code, "TCE-SP");
        assert_eq!(sp_campinas.authority_unit_id, "tce-sp");
        assert_eq!(sp_campinas.scope_level, "state");
        assert!(!sp_campinas.is_tcm);

        let sp_state = resolve_municipal_audit_court(Some("br-sp"), None).expect("sp state");
        assert_eq!(sp_state.court_code, "TCE-SP");
        assert!(!sp_state.is_tcm);

        // RJ: TCM-RJ ONLY for 3304557; Niterói (3303302) and unspecified RJ -> TCE-RJ.
        let rj_cap = resolve_municipal_audit_court(None, Some("3304557")).expect("rj cap");
        assert_eq!(rj_cap.court_code, "TCM-RJ");
        assert_eq!(rj_cap.authority_unit_id, "tcm-rj");
        assert_eq!(rj_cap.scope_level, "municipal");
        assert!(rj_cap.is_tcm);

        let rj_niteroi =
            resolve_municipal_audit_court(Some("RJ"), Some("3303302")).expect("rj niteroi");
        assert_eq!(rj_niteroi.court_code, "TCE-RJ");
        assert_eq!(rj_niteroi.authority_unit_id, "tce-rj");
        assert!(!rj_niteroi.is_tcm);

        // CE abolished TCM-CE -> TCE-CE; DF -> TCDF; PE -> TCE-PE.
        assert_eq!(
            resolve_municipal_audit_court(Some("CE"), Some("2304400")).unwrap().court_code,
            "TCE-CE"
        );
        assert_eq!(
            resolve_municipal_audit_court(Some("DF"), Some("5300108")).unwrap().court_code,
            "TCDF"
        );
        assert_eq!(
            resolve_municipal_audit_court(Some("PE"), Some("2611606")).unwrap().court_code,
            "TCE-PE"
        );
    }

    #[test]
    fn carcara_collected_enforces_anti_sybil_quorum_and_sumula_227_suppression() {
        let cfg = AlgedoniaConfig::default();

        // 0, 1, or 2 corroborations keep `carcara_collected` below quorum (1 Carcará cannot close quorum alone).
        for cit in 0..3 {
            let score = compute_algedonic_score_x100(3, cit, 0, 0, cfg.citizen_score_cap);
            assert_eq!(
                evaluate_next_trust_tier(CARCARA_TRUST_TIER, cit, 0, score, cfg),
                CARCARA_TRUST_TIER
            );
        }

        // 3 distinct registered citizens or distinct Carcarás promote to `corroborated` / `alert_ready`.
        let score_sev2_3cit = compute_algedonic_score_x100(2, 3, 0, 0, cfg.citizen_score_cap);
        assert_eq!(
            evaluate_next_trust_tier(CARCARA_TRUST_TIER, 3, 0, score_sev2_3cit, cfg),
            "corroborated"
        );
        let score_sev3_3cit = compute_algedonic_score_x100(3, 3, 0, 0, cfg.citizen_score_cap);
        assert_eq!(
            evaluate_next_trust_tier(CARCARA_TRUST_TIER, 3, 0, score_sev3_3cit, cfg),
            "alert_ready"
        );

        // Verified OSC corroboration promotes `carcara_collected`.
        let score_sev2_org = compute_algedonic_score_x100(2, 0, 1, 0, cfg.citizen_score_cap);
        assert_eq!(
            evaluate_next_trust_tier(CARCARA_TRUST_TIER, 0, 1, score_sev2_org, cfg),
            "corroborated"
        );

        // Súmula 227 STJ: `carcara_collected` stays suppressed on contracts & concessions until promoted + dual quorum.
        let full_quorum = DualQuorumInput {
            subject_kind: SignalTargetSubjectKind::ConcessionOperator,
            is_continuous_or_concession: true,
            distinct_nullifiers: 5,
            distinct_locations: 2,
            elapsed_window_secs: CONTRACT_SUBJECT_QUORUM_MIN_WINDOW_SECS,
            has_verified_s3star_divergence: false,
        };
        assert!(is_contract_subject_suppressed_from_metrics(
            full_quorum,
            CARCARA_TRUST_TIER
        ));
        assert!(is_contract_subject_suppressed_pre_quorum(
            SignalTargetSubjectKind::PublicContract,
            CARCARA_TRUST_TIER,
            true,
            false,
        ));
        // Verified S3* divergence still lifts suppression.
        assert!(!is_contract_subject_suppressed_pre_quorum(
            SignalTargetSubjectKind::PublicContract,
            CARCARA_TRUST_TIER,
            false,
            true,
        ));
        // PublicService is not suppressed by Súmula 227.
        assert!(!is_contract_subject_suppressed_pre_quorum(
            SignalTargetSubjectKind::PublicService,
            CARCARA_TRUST_TIER,
            false,
            false,
        ));
    }
}
