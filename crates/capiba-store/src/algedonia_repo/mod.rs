//! Full algedonic engine: submission, corroboration, PQC-signed dossier, anti-greenwashing, and escalation.


#[cfg(feature = "sqlite")]
use capiba_core::algedonia::{
    AlgedoniaConfig, InstitutionalSourceClaim, MediatedEntityKind, compute_algedonic_score_x100,
    evaluate_mediated_halt_eligibility, evaluate_next_trust_tier,
    evaluate_qualified_collective_mediation, evaluate_vital_halt,
};
#[cfg(not(feature = "sqlite"))]
use capiba_core::algedonia::{AlgedoniaConfig, evaluate_vital_halt};
#[cfg(feature = "sqlite")]
use capiba_core::privacy::sanitize_signal_text;
use capiba_core::sha256::sha256;
#[cfg(feature = "sqlite")]
use capiba_core::sha256::sha256_hex;
use chrono::{DateTime, Datelike, Utc};
#[cfg(feature = "sqlite")]
use chrono::Duration;
use rand::RngCore;
#[cfg(feature = "sqlite")]
use rusqlite::{Connection, OptionalExtension, Row, params, params_from_iter};
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(feature = "sqlite")]
use serde_json::json;
#[cfg(feature = "sqlite")]
use uuid::Uuid;

#[cfg(feature = "sqlite")]
use crate::capital_repo::get_signal_capital_context;
use crate::error::{StoreError, StoreResult};
#[cfg(feature = "sqlite")]
use crate::ledger_repo::{append_event, canonical_json, utc_now_iso};
#[cfg(feature = "sqlite")]
use crate::pqc::HybridKeypair;
#[cfg(feature = "sqlite")]
use crate::reputation_repo::render_formal_letter_text;
use crate::routing_repo::ResolvedTarget;
#[cfg(feature = "sqlite")]
use crate::routing_repo::{
    TERRITORY_SUBTREE_SQL, infer_dimensions_from_facility, initial_target_status,
    resolve_matrix_targets,
};
#[cfg(feature = "sqlite")]
use crate::territory_repo::ensure_verified_active_osc;

pub const COMMUNITY_QUORUM_THRESHOLD: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalTransitionAction {
    AuthorityResponse,
    ContestResponse,
    EscalateOverdue,
    ConfirmResolution,
    ReopenResolved,
}

/// Strict state-transition guard for the Algedonic Engine.
pub fn ensure_valid_transition(
    current_tier: &str,
    action: SignalTransitionAction,
    sla_overdue: bool,
    vital_halt: bool,
) -> StoreResult<()> {
    match action {
        SignalTransitionAction::AuthorityResponse => {
            if matches!(
                current_tier,
                "mediated_institutional"
                    | "corroborated"
                    | "alert_ready"
                    | "dispatched"
                    | "escalated"
                    | "contested"
                    | "response_under_review"
                    | "reopened"
            ) {
                Ok(())
            } else {
                Err(StoreError::Conflict(format!(
                    "Transição inválida: resposta oficial recusada no estado '{current_tier}'."
                )))
            }
        }
        SignalTransitionAction::ContestResponse => {
            if current_tier == "response_under_review" {
                Ok(())
            } else {
                Err(StoreError::Conflict(format!(
                    "Transição inválida: contestação exige trust_tier == 'response_under_review' (atual: '{current_tier}')."
                )))
            }
        }
        SignalTransitionAction::ConfirmResolution => {
            if current_tier == "response_under_review" {
                Ok(())
            } else {
                Err(StoreError::Conflict(format!(
                    "Transição inválida: confirmação de resolução exige trust_tier == 'response_under_review' (atual: '{current_tier}')."
                )))
            }
        }
        SignalTransitionAction::EscalateOverdue => {
            if matches!(
                current_tier,
                "flagged_anomaly" | "resolved_confirmed" | "retracted"
            ) {
                return Err(StoreError::Conflict(format!(
                    "Transição inválida: escalonamento recusado no estado '{current_tier}'."
                )));
            }
            if matches!(current_tier, "logged" | "carcara_collected" | "mediated_institutional") {
                if !vital_halt {
                    return Err(StoreError::Conflict(format!(
                        "Transição inválida: escalonamento recusado no estado '{current_tier}' sem parada algedônica vital."
                    )));
                }
                return Ok(());
            }
            if !matches!(
                current_tier,
                "corroborated"
                    | "alert_ready"
                    | "dispatched"
                    | "response_under_review"
                    | "reopened"
                    | "escalated"
            ) {
                return Err(StoreError::Conflict(format!(
                    "Transição inválida: escalonamento recusado no estado '{current_tier}'."
                )));
            }
            if !sla_overdue && !vital_halt {
                return Err(StoreError::Conflict(String::from(
                    "Escalonamento recusado: prazo SLA ainda vigente (sla_due_at >= now) e sem parada algedônica vital.",
                )));
            }
            Ok(())
        }
        SignalTransitionAction::ReopenResolved => {
            if current_tier == "resolved_confirmed" {
                Ok(())
            } else {
                Err(StoreError::Conflict(format!(
                    "Transição inválida: reabertura exige trust_tier == 'resolved_confirmed' (atual: '{current_tier}')."
                )))
            }
        }
    }
}

pub(crate) fn assess_signal_vital_halt(
    policy_domain_code: &str,
    severity: i64,
    sla_due_at: Option<&str>,
    now: DateTime<Utc>,
) -> (bool, bool) {
    let remaining_secs = sla_due_at
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| (dt.with_timezone(&Utc) - now).num_seconds());
    let sla_overdue = remaining_secs.is_some_and(|secs| secs < 0);
    let domain_is_vital = capiba_core::algedonia::is_vital_domain(policy_domain_code);
    let (tts_secs, ttr_secs) = if domain_is_vital && severity >= 5 {
        // Severity 5 vital emergency: survival window (1h) shorter than remaining bureaucratic SLA.
        (3_600, remaining_secs.unwrap_or(86_400).max(7_200))
    } else if domain_is_vital && severity == 4 {
        // Severity 4 vital emergency: TTS is the domain survival window (not the SLA),
        // and TTR is remaining bureaucratic response time without allowing suppression via sla_due_at.
        // Fail-safe: already-expired SLA (`secs < 0`) forces `ttr = i64::MAX` (immediate halt),
        // and missing SLA (`None`) assumes default 48h administrative window (`172_800 > max domain_tts`).
        let domain_tts =
            capiba_core::algedonia::vital_domain_severity4_tts_secs(policy_domain_code).min(86_400);
        let ttr = match remaining_secs {
            Some(secs) if secs < 0 => i64::MAX,
            Some(secs) => secs.max(172_800),
            None => 172_800,
        };
        (domain_tts, ttr)
    } else {
        (remaining_secs.unwrap_or(86_400).max(0), 0)
    };
    let vital_assessment = evaluate_vital_halt(tts_secs, ttr_secs, severity, policy_domain_code);
    (sla_overdue, vital_assessment.halt_triggered)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BurstAnomalyKind {
    None,
    SingleReporterQuarantine,
    MultiAuthorOrganicReview,
}

impl BurstAnomalyKind {
    #[must_use]
    pub const fn as_str(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::SingleReporterQuarantine => Some("single_reporter_quarantine"),
            Self::MultiAuthorOrganicReview => Some("multi_author_organic_review"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignalReceiptOut {
    pub signal_id: String,
    pub protocol_code: String,
    pub trust_tier: String,
    pub algedonic_score: f64,
    pub algedonic_score_x100: i64,
    pub primary_authority_unit_id: String,
    pub current_escalation_stage: i64,
    pub resolved_targets: Vec<ResolvedTarget>,
    pub ledger_seq: i64,
    pub entry_hash: String,
    pub created_at: String,
    #[serde(default)]
    pub reporter_pep_declared: bool,
    #[serde(default)]
    pub carcara_collected: bool,
    #[serde(default)]
    pub carcara_verbal_consent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst_review_kind: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignalSummaryOut {
    pub id: String,
    pub protocol_code: String,
    pub territory_id: String,
    pub territory_name: Option<String>,
    pub facility_id: Option<String>,
    pub policy_domain_code: String,
    pub demand_nature: String,
    pub federative_sphere: String,
    pub primary_authority_unit_id: String,
    pub primary_authority_name: Option<String>,
    pub current_escalation_stage: i64,
    pub severity: i64,
    pub summary: String,
    pub external_protocol_channel: Option<String>,
    pub external_protocol_code: Option<String>,
    pub location_verification_status: String,
    pub trust_tier: String,
    pub algedonic_score: f64,
    pub algedonic_score_x100: i64,
    pub citizen_corroborations: i64,
    pub org_corroborations: i64,
    #[serde(default)]
    pub reporter_pep_declared: bool,
    #[serde(default)]
    pub carcara_collected: bool,
    #[serde(default)]
    pub carcara_verbal_consent: bool,
    #[serde(default)]
    pub pep_corroborations: i64,
    #[serde(default)]
    pub pep_attestations: i64,
    #[serde(default = "default_embargo_status")]
    pub embargo_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protective_embargo_until: Option<String>,
    #[serde(default = "default_target_subject_kind")]
    pub target_subject_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contractor_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contractor_cnpj: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cnpj_root_8: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concession_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub sla_due_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignalTargetOut {
    pub id: String,
    pub authority_unit_id: String,
    pub authority_name: String,
    pub branch: String,
    pub unit_kind: String,
    pub scope_level: String,
    pub mandate_id: Option<String>,
    pub raci_role: String,
    pub activation_stage: i64,
    pub assignment_origin: String,
    pub added_by_org_id: Option<String>,
    pub can_receive_direct_dispatch: bool,
    pub status: String,
    pub justification: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorityEventOut {
    pub id: String,
    pub signal_id: String,
    pub authority_unit_id: String,
    pub authority_name: Option<String>,
    pub community_org_id: Option<String>,
    pub event_kind: String,
    pub stage: i64,
    pub summary: String,
    pub evidence_hash: Option<String>,
    pub verified_by_authority: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorroborationCountsOut {
    pub citizens: i64,
    pub community_orgs: i64,
    pub total: i64,
    #[serde(default)]
    pub pep_citizens: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignalDetailOut {
    #[serde(flatten)]
    pub signal: SignalSummaryOut,
    pub targets: Vec<SignalTargetOut>,
    pub corroborations: CorroborationCountsOut,
    pub events: Vec<AuthorityEventOut>,
    #[serde(default)]
    pub contest_quorum_count: i64,
    #[serde(default)]
    pub confirm_quorum_count: i64,
    #[serde(default)]
    pub pep_contest_attestations: i64,
    #[serde(default)]
    pub pep_confirm_attestations: i64,
}

#[derive(Debug, Clone, Default)]
pub struct SubmitSignalInput {
    pub territory_id: String,
    pub summary: String,
    pub severity: i64,
    pub reporter_pseudonym_hash: String,
    pub reporter_pep_declared: bool,
    pub policy_domain_code: Option<String>,
    pub demand_nature: String,
    pub federative_sphere: Option<String>,
    pub facility_id: Option<String>,
    pub external_protocol_channel: Option<String>,
    pub external_protocol_code: Option<String>,
    pub location_verification_status: String,
    pub preassigned_signal_id: Option<String>,
    pub author_corroborate_nullifier: Option<String>,
    pub author_attest_nullifier: Option<String>,
    pub protective_mode: bool,
    pub carcara_collected: bool,
    pub carcara_verbal_consent: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ContractSubjectTargetInput {
    pub target_subject_kind: Option<String>,
    pub contract_id: Option<String>,
    pub contractor_id: Option<String>,
    pub contractor_cnpj: Option<String>,
    pub cnpj_root_8: Option<String>,
    pub concession_id: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SubmitSignalWithTargetInput {
    pub base: SubmitSignalInput,
    pub subject: ContractSubjectTargetInput,
}

impl From<SubmitSignalInput> for SubmitSignalWithTargetInput {
    fn from(base: SubmitSignalInput) -> Self {
        Self {
            base,
            subject: ContractSubjectTargetInput::default(),
        }
    }
}

pub(crate) fn default_embargo_status() -> String {
    String::from("none")
}

pub(crate) fn default_target_subject_kind() -> String {
    String::from("public_service")
}

pub const CONTRACT_SUBJECT_MIN_QUORUM_K: i64 = 5;
pub const CONTRACT_SUBJECT_MIN_WINDOW_HOURS: i64 = 48;
pub const CONTRACT_SUBJECT_MIN_DISTINCT_LOCATIONS: i64 = 2;

#[must_use]
pub fn extract_cnpj_root_8(cnpj: Option<&str>, explicit_root: Option<&str>) -> Option<String> {
    if let Some(root) = explicit_root.map(str::trim).filter(|s| !s.is_empty()) {
        let digits: String = root.chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() >= 8 {
            return Some(digits[..8].to_owned());
        }
        return Some(root.to_owned());
    }
    let digits: String = cnpj
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_digit())
        .collect();
    if digits.len() >= 8 {
        Some(digits[..8].to_owned())
    } else {
        None
    }
}

pub(crate) struct NormalizedSubjectTarget {
    pub(crate) target_subject_kind: String,
    pub(crate) contract_id: Option<String>,
    pub(crate) contractor_id: Option<String>,
    pub(crate) contractor_cnpj: Option<String>,
    pub(crate) cnpj_root_8: Option<String>,
    pub(crate) concession_id: Option<String>,
}

pub(crate) fn normalize_target_subject_fields(
    input: &ContractSubjectTargetInput,
    facility_id: Option<&str>,
) -> StoreResult<NormalizedSubjectTarget> {
    let contract_id = input
        .contract_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let contractor_id = input
        .contractor_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let contractor_cnpj = input
        .contractor_cnpj
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let concession_id = input
        .concession_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let cnpj_root_8 = extract_cnpj_root_8(
        contractor_cnpj.as_deref(),
        input.cnpj_root_8.as_deref(),
    );

    let kind = match input
        .target_subject_kind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            if !matches!(
                raw,
                "public_service" | "public_facility" | "public_contract" | "concession_operator"
            ) {
                return Err(StoreError::BadRequest(format!(
                    "target_subject_kind inválido: '{raw}'."
                )));
            }
            String::from(raw)
        }
        None => {
            if concession_id.is_some() {
                String::from("concession_operator")
            } else if contract_id.is_some() || contractor_id.is_some() || contractor_cnpj.is_some() {
                String::from("public_contract")
            } else if facility_id.is_some_and(|s| !s.trim().is_empty()) {
                String::from("public_facility")
            } else {
                String::from("public_service")
            }
        }
    };

    Ok(NormalizedSubjectTarget {
        target_subject_kind: kind,
        contract_id,
        contractor_id,
        contractor_cnpj,
        cnpj_root_8,
        concession_id,
    })
}

/// Anti-sabotage / Súmula 227 STJ public vitrine suppression for signals targeting
/// `public_contract` or `concession_operator`: suppresses retracted signals and any pre-quorum
/// state (`logged`/`flagged_anomaly`/`mediated_institutional` or `!dual_quorum_met`) until dual
/// quorum (`K >= 5`, `>= 48h`, and `>= 2` distinct locations for continuous/concession)
/// OR a verified System 3* divergence (`irregularity_found` / `access_denied`).
#[must_use]
pub fn is_contract_subject_suppressed_pre_quorum(
    target_subject_kind: &str,
    trust_tier: &str,
    distinct_participants_k: i64,
    elapsed_hours: i64,
    distinct_locations: i64,
    is_continuous_or_concession: bool,
    has_verified_s3star_divergence: bool,
) -> bool {
    let Some(subject_kind) =
        capiba_core::algedonia::SignalTargetSubjectKind::parse(target_subject_kind)
    else {
        return false;
    };
    if !subject_kind.is_contract_or_concession() {
        return false;
    }
    if trust_tier.trim().eq_ignore_ascii_case("retracted") {
        return true;
    }
    let elapsed_window_secs = elapsed_hours.max(0).saturating_mul(3_600);
    capiba_core::algedonia::is_contract_subject_suppressed_from_metrics(
        capiba_core::algedonia::DualQuorumInput {
            subject_kind,
            is_continuous_or_concession,
            distinct_nullifiers: distinct_participants_k,
            distinct_locations,
            elapsed_window_secs,
            has_verified_s3star_divergence,
        },
        trust_tier,
    )
}


mod mediated;
mod reopen;
mod transitions;
#[cfg(test)]
mod tests;

pub use mediated::{MediatedEntityProfileOut, MediatedSignalInput};
#[cfg(feature = "sqlite")]
pub use mediated::{get_mediated_entity_profile, submit_mediated_signal};
#[cfg(feature = "sqlite")]
pub(crate) use mediated::{entity_covers_signal_territory_sqlite, load_signal_institutional_claims_sqlite};
pub use reopen::{
    ReopenPrecheckOut, ReopenSignalInput, ReopenSignalReceipt, RetractSignalInput,
    RetractSignalReceipt,
};
#[cfg(feature = "sqlite")]
pub use reopen::{
    commit_reopen_resolved_signal, precheck_reopen_signal, record_reopen_attestation_only,
    retract_signal,
};
pub use transitions::{
    CommunityAttestationInput, CommunityAttestationReceipt, OverdueReviewSweepOut,
    community_attestation_message, validate_substantive_evidence_hash,
};
#[cfg(feature = "sqlite")]
pub use transitions::{
    confirm_community_resolution, contest_authority_response, escalate_overdue_signal,
    record_authority_response, submit_community_attestation, sweep_expired_protective_embargoes,
    sweep_overdue_response_reviews,
};
#[cfg(feature = "sqlite")]
pub(crate) use transitions::activate_escalation_stage;

pub fn extract_entity_pubkeys_hex(pem_opt: Option<&str>, json_obj: &Value) -> Vec<String> {
    let mut keys = Vec::new();
    let mut push_if_hex64 = |raw: &str| {
        let clean = raw.trim().to_ascii_lowercase();
        if clean.len() == 64
            && clean.chars().all(|c| c.is_ascii_hexdigit())
            && !keys.contains(&clean)
        {
            keys.push(clean);
        }
    };
    if let Some(pem) = pem_opt {
        push_if_hex64(pem);
    }
    for field in [
        "public_key_hex",
        "ed25519_public_key_hex",
        "ed25519_pubkey_hex",
        "public_key_pem",
    ] {
        if let Some(s) = json_obj.get(field).and_then(Value::as_str) {
            push_if_hex64(s);
        }
    }
    keys
}

pub(crate) fn witness_issuer_bytes(
    action_nullifier: Option<&str>,
    actor_pubkey_hex: &str,
) -> Option<[u8; 32]> {
    if let Some(raw) = action_nullifier.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(bytes) = hex::decode(raw)
            .ok()
            .and_then(|v| <[u8; 32]>::try_from(v).ok())
        {
            return Some(bytes);
        }
        return Some(sha256(raw.as_bytes()));
    }
    hex::decode(actor_pubkey_hex)
        .ok()
        .and_then(|v| <[u8; 32]>::try_from(v).ok())
}

#[cfg(feature = "sqlite")]
pub(super) const SIGNAL_SUMMARY_SELECT: &str = "
SELECT
    s.id, s.protocol_code, s.territory_id, t.name AS territory_name,
    s.facility_id, s.policy_domain_code, s.demand_nature, s.federative_sphere,
    s.primary_authority_unit_id, au.name AS primary_authority_name,
    s.current_escalation_stage, s.severity, s.summary,
    s.external_protocol_channel, s.external_protocol_code,
    s.location_verification_status, s.trust_tier, s.algedonic_score_x100,
    COALESCE((SELECT COUNT(*) FROM signal_corroborations sc
              WHERE sc.signal_id = s.id AND sc.corroborator_type = 'citizen'), 0) AS citizen_corroborations,
    COALESCE((SELECT COUNT(*) FROM signal_corroborations sc
              WHERE sc.signal_id = s.id AND sc.corroborator_type = 'community_org'), 0) AS org_corroborations,
    s.created_at, s.updated_at, s.sla_due_at,
    s.reporter_pep_declared,
    COALESCE((SELECT COUNT(*) FROM signal_corroborations sc
              WHERE sc.signal_id = s.id AND sc.corroborator_type = 'citizen' AND sc.actor_pep_declared = 1), 0) AS pep_corroborations,
    COALESCE((SELECT COUNT(*) FROM signal_community_attestations sca
              WHERE sca.signal_id = s.id AND sca.actor_pep_declared = 1), 0) AS pep_attestations,
    s.embargo_status, s.protective_embargo_until,
    s.target_subject_kind, s.contract_id, s.contractor_id,
    s.contractor_cnpj, s.cnpj_root_8, s.concession_id,
    s.carcara_collected, s.carcara_verbal_consent
FROM algedonic_signals s
LEFT JOIN territories t ON t.id = s.territory_id
LEFT JOIN authority_units au ON au.id = s.primary_authority_unit_id";

#[cfg(feature = "sqlite")]
pub fn row_to_signal_summary(r: &Row<'_>) -> rusqlite::Result<SignalSummaryOut> {
    let score_x100: i64 = r.get(17)?;
    Ok(SignalSummaryOut {
        id: r.get(0)?,
        protocol_code: r.get(1)?,
        territory_id: r.get(2)?,
        territory_name: r.get(3)?,
        facility_id: r.get(4)?,
        policy_domain_code: r.get(5)?,
        demand_nature: r.get(6)?,
        federative_sphere: r.get(7)?,
        primary_authority_unit_id: r.get(8)?,
        primary_authority_name: r.get(9)?,
        current_escalation_stage: r.get(10)?,
        severity: r.get(11)?,
        summary: r.get(12)?,
        external_protocol_channel: r.get(13)?,
        external_protocol_code: r.get(14)?,
        location_verification_status: r
            .get::<_, Option<String>>(15)?
            .unwrap_or_else(|| String::from("not_provided")),
        trust_tier: r.get(16)?,
        algedonic_score: (score_x100 as f64) / 100.0,
        algedonic_score_x100: score_x100,
        citizen_corroborations: r.get(18)?,
        org_corroborations: r.get(19)?,
        reporter_pep_declared: r.get::<_, i64>(23)? != 0,
        carcara_collected: r.get::<_, Option<i64>>(34)?.unwrap_or(0) != 0,
        carcara_verbal_consent: r.get::<_, Option<i64>>(35)?.unwrap_or(0) != 0,
        pep_corroborations: r.get(24)?,
        pep_attestations: r.get(25)?,
        embargo_status: r
            .get::<_, Option<String>>(26)?
            .unwrap_or_else(default_embargo_status),
        protective_embargo_until: r.get(27)?,
        target_subject_kind: r
            .get::<_, Option<String>>(28)?
            .unwrap_or_else(default_target_subject_kind),
        contract_id: r.get(29)?,
        contractor_id: r.get(30)?,
        contractor_cnpj: r.get(31)?,
        cnpj_root_8: r.get(32)?,
        concession_id: r.get(33)?,
        created_at: r.get(20)?,
        updated_at: r.get(21)?,
        sla_due_at: r.get(22)?,
    })
}

pub(crate) fn generate_protocol_code(now: DateTime<Utc>) -> String {
    let mut bytes = [0u8; 6];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("CAP-{}-{}", now.year(), hex::encode(bytes).to_uppercase())
}

pub(crate) fn select_primary_authority(targets: &[ResolvedTarget]) -> String {
    for role_pref in [
        "primary_executor",
        "legislative_oversight",
        "audit_control",
        "legal_guarantor",
        "articulator_requester",
    ] {
        for t in targets {
            if t.activation_stage == 1 && t.raci_role == role_pref && t.can_receive_direct_dispatch
            {
                return t.authority_unit_id.clone();
            }
        }
    }
    for t in targets {
        if t.can_receive_direct_dispatch {
            return t.authority_unit_id.clone();
        }
    }
    targets[0].authority_unit_id.clone()
}

pub(crate) fn classify_burst_counts(
    cnt: i64,
    distinct_reporters: i64,
    same_reporter_cnt: i64,
    same_reporter_territory_cnt: i64,
    cfg: AlgedoniaConfig,
) -> BurstAnomalyKind {
    let limit = cfg.burst_max_unverified_signals.max(1);
    let cross_domain_limit = limit.saturating_mul(3);
    if same_reporter_cnt >= limit || same_reporter_territory_cnt >= cross_domain_limit {
        BurstAnomalyKind::SingleReporterQuarantine
    } else if cnt >= limit && distinct_reporters >= 3 {
        BurstAnomalyKind::MultiAuthorOrganicReview
    } else {
        BurstAnomalyKind::None
    }
}

#[cfg(feature = "sqlite")]
pub(super) fn classify_burst_anomaly(
    conn: &Connection,
    territory_id: &str,
    policy_domain_code: &str,
    reporter_pseudonym_hash: &str,
    now: DateTime<Utc>,
    cfg: AlgedoniaConfig,
) -> StoreResult<BurstAnomalyKind> {
    let window_start = (now - Duration::minutes(cfg.burst_window_minutes))
        .format("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string();
    let (cnt, distinct_reporters, same_reporter_cnt, same_reporter_territory_cnt): (i64, i64, i64, i64) =
        conn.query_row(
            "SELECT
                COALESCE(SUM(CASE WHEN policy_domain_code = ?2 THEN 1 ELSE 0 END), 0),
                COUNT(DISTINCT CASE WHEN policy_domain_code = ?2 THEN reporter_pseudonym_hash ELSE NULL END),
                COALESCE(SUM(CASE WHEN policy_domain_code = ?2 AND reporter_pseudonym_hash = ?4 THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN reporter_pseudonym_hash = ?4 THEN 1 ELSE 0 END), 0)
             FROM algedonic_signals
             WHERE territory_id = ?1
               AND trust_tier IN ('logged', 'carcara_collected', 'flagged_anomaly')
               AND created_at >= ?3",
            params![
                territory_id,
                policy_domain_code,
                window_start,
                reporter_pseudonym_hash
            ],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
    Ok(classify_burst_counts(
        cnt,
        distinct_reporters,
        same_reporter_cnt,
        same_reporter_territory_cnt,
        cfg,
    ))
}

#[cfg(feature = "sqlite")]
pub fn resolve_municipality_id_sqlite(conn: &Connection, territory_id: &str) -> StoreResult<String> {
    let mun: Option<String> = conn
        .query_row(
            "WITH RECURSIVE ancestry(id, parent_id, level, depth) AS (
                SELECT id, parent_id, level, 0 FROM territories WHERE id = ?1
                UNION ALL
                SELECT t.id, t.parent_id, t.level, a.depth + 1
                FROM territories t JOIN ancestry a ON t.id = a.parent_id
                WHERE a.depth < 16
             )
             SELECT id FROM ancestry WHERE level = 'municipality' ORDER BY depth ASC LIMIT 1",
            [territory_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(mun.unwrap_or_else(|| String::from(territory_id)))
}


#[cfg(feature = "sqlite")]
pub fn submit_signal(
    conn: &mut Connection,
    input: &SubmitSignalInput,
    cfg: Option<AlgedoniaConfig>,
) -> StoreResult<SignalReceiptOut> {
    let wrapped = SubmitSignalWithTargetInput {
        base: input.clone(),
        subject: ContractSubjectTargetInput::default(),
    };
    submit_signal_with_target(conn, &wrapped, cfg)
}

#[cfg(feature = "sqlite")]
pub fn submit_signal_with_target(
    conn: &mut Connection,
    full_input: &SubmitSignalWithTargetInput,
    cfg: Option<AlgedoniaConfig>,
) -> StoreResult<SignalReceiptOut> {
    let cfg = cfg.unwrap_or_default();
    let input = &full_input.base;
    let clean_summary = sanitize_signal_text(&input.summary)?;

    if input.carcara_collected && !input.carcara_verbal_consent {
        return Err(StoreError::BadRequest(String::from(
            "Coleta Carcará exige declaração de consentimento verbal da pessoa relatante, sem dados pessoais identificáveis (LGPD/ECA).",
        )));
    }
    if !(1..=5).contains(&input.severity) {
        return Err(StoreError::BadRequest(String::from(
            "severity deve estar entre 1 e 5.",
        )));
    }
    if !matches!(
        input.location_verification_status.as_str(),
        "not_provided" | "gps_matched" | "gps_outside_target"
    ) {
        return Err(StoreError::BadRequest(String::from(
            "location_verification_status inválido.",
        )));
    }

    let mut subj =
        normalize_target_subject_fields(&full_input.subject, input.facility_id.as_deref())?;

    let tx = conn.transaction()?;

    // Enrich contractor/domain/sphere from contract or concession when available
    let mut inferred_dom = input.policy_domain_code.clone();
    let mut inferred_sph = input.federative_sphere.clone();
    if let Some(ref cid) = subj.contract_id
        && let Some((ctr_id, cnpj, root8, dom, scope_lvl)) = tx
            .query_row(
                "SELECT pc.contractor_id, c.cnpj, c.cnpj_root_8, pc.policy_domain_code, au.scope_level
                 FROM public_contracts pc
                 JOIN contractors c ON c.id = pc.contractor_id
                 JOIN authority_units au ON au.id = pc.authority_unit_id
                 WHERE pc.id = ?1",
                [cid],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                },
            )
            .optional()?
    {
        if subj.contractor_id.is_none() {
            subj.contractor_id = Some(ctr_id);
        }
        if subj.contractor_cnpj.is_none() {
            subj.contractor_cnpj = Some(cnpj.clone());
        }
        if subj.cnpj_root_8.is_none() {
            subj.cnpj_root_8 = root8.or_else(|| extract_cnpj_root_8(Some(&cnpj), None));
        }
        if inferred_dom.is_none() {
            inferred_dom = Some(dom);
        }
        if inferred_sph.is_none() {
            inferred_sph = Some(match scope_lvl.as_str() {
                "sub_municipal" | "municipal" | "federal" | "state" => scope_lvl,
                "macro_regional" => String::from("federal"),
                _ => String::from("state"),
            });
        }
    }
    if let Some(ref conc_id) = subj.concession_id
        && let Some((ctr_id, cnpj, root8, dom, fed_sph)) = tx
            .query_row(
                "SELECT contractor_id, operator_cnpj, cnpj_root_8, policy_domain_code, federative_sphere
                 FROM regulated_concessions WHERE id = ?1",
                [conc_id],
                |r| {
                    Ok((
                        r.get::<_, Option<String>>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                    ))
                },
            )
            .optional()?
    {
        if subj.contractor_id.is_none() {
            subj.contractor_id = ctr_id;
        }
        if subj.contractor_cnpj.is_none() {
            subj.contractor_cnpj = cnpj.clone();
        }
        if subj.cnpj_root_8.is_none() {
            subj.cnpj_root_8 = root8.or_else(|| extract_cnpj_root_8(cnpj.as_deref(), None));
        }
        if inferred_dom.is_none() {
            inferred_dom = Some(dom);
        }
        if inferred_sph.is_none() {
            inferred_sph = Some(fed_sph);
        }
    }

    let (domain_code, sphere, managing_auth_id) = infer_dimensions_from_facility(
        &tx,
        input.facility_id.as_deref(),
        inferred_dom.as_deref(),
        inferred_sph.as_deref(),
    )?;

    let targets = resolve_matrix_targets(
        &tx,
        &input.territory_id,
        &domain_code,
        &input.demand_nature,
        &sphere,
        managing_auth_id.as_deref(),
    )?;
    let primary_auth_id = select_primary_authority(&targets);

    let sla_days: i64 = tx
        .query_row(
            "SELECT sla_days FROM authority_units WHERE id = ?1",
            [&primary_auth_id],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(15);

    let now = Utc::now();
    let now_str = now.format("%Y-%m-%dT%H:%M:%S+00:00").to_string();
    let sla_due = (now + Duration::days(sla_days))
        .format("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string();

    let burst_kind = classify_burst_anomaly(
        &tx,
        &input.territory_id,
        &domain_code,
        &input.reporter_pseudonym_hash,
        now,
        cfg,
    )?;
    let burst_review_kind = burst_kind.as_str().map(String::from);
    let trust_tier = if burst_kind != BurstAnomalyKind::None {
        "flagged_anomaly"
    } else if input.carcara_collected {
        capiba_core::CARCARA_TRUST_TIER
    } else {
        "logged"
    };
    let score_x100 = compute_algedonic_score_x100(input.severity, 0, 0, 0, cfg.citizen_score_cap);
    let score = (score_x100 as f64) / 100.0;

    let signal_id = input
        .preassigned_signal_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let author_corr_nullifier = input
        .author_corroborate_nullifier
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let author_att_nullifier = input
        .author_attest_nullifier
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let protocol_code = generate_protocol_code(now);

    let ext_code = input
        .external_protocol_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let mut ext_channel = input
        .external_protocol_channel
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    if ext_code.is_some() && ext_channel.is_none() {
        ext_channel = Some(String::from("outro"));
    }

    let (embargo_status, protective_embargo_until): (&str, Option<String>) =
        if input.protective_mode {
            (
                "embargoed_pending_guarantor",
                Some(
                    (now + Duration::hours(168))
                        .format("%Y-%m-%dT%H:%M:%S+00:00")
                        .to_string(),
                ),
            )
        } else {
            ("none", None)
        };

    tx.execute(
        "INSERT INTO algedonic_signals (
            id, protocol_code, territory_id, facility_id,
            policy_domain_code, demand_nature, federative_sphere,
            primary_authority_unit_id, current_escalation_stage,
            severity, summary, external_protocol_channel, external_protocol_code,
            location_verification_status, reporter_pseudonym_hash, reporter_pep_declared,
            carcara_collected, carcara_verbal_consent,
            author_corroborate_nullifier, author_attest_nullifier, trust_tier,
            algedonic_score_x100, embargo_status, protective_embargo_until,
            target_subject_kind, contract_id, contractor_id, contractor_cnpj,
            cnpj_root_8, concession_id,
            created_at, updated_at, sla_due_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32)",
        params![
            signal_id,
            protocol_code,
            input.territory_id,
            input.facility_id,
            domain_code,
            input.demand_nature,
            sphere,
            primary_auth_id,
            input.severity,
            clean_summary.as_str(),
            ext_channel,
            ext_code,
            input.location_verification_status,
            input.reporter_pseudonym_hash,
            i64::from(input.reporter_pep_declared),
            i64::from(input.carcara_collected),
            i64::from(input.carcara_verbal_consent),
            author_corr_nullifier,
            author_att_nullifier,
            trust_tier,
            score_x100,
            embargo_status,
            protective_embargo_until,
            subj.target_subject_kind,
            subj.contract_id,
            subj.contractor_id,
            subj.contractor_cnpj,
            subj.cnpj_root_8,
            subj.concession_id,
            now_str,
            now_str,
            sla_due
        ],
    )?;

    for t in &targets {
        let st = initial_target_status(&t.raci_role, t.can_receive_direct_dispatch, t.activation_stage, 1);
        tx.execute(
            "INSERT INTO signal_authority_targets (
                id, signal_id, authority_unit_id, mandate_id, raci_role,
                activation_stage, assignment_origin, added_by_org_id,
                justification, status, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, ?8, ?9, ?10, ?11)",
            params![
                Uuid::new_v4().to_string(),
                signal_id,
                t.authority_unit_id,
                t.mandate_id,
                t.raci_role,
                t.activation_stage,
                t.assignment_origin,
                t.justification,
                st,
                now_str,
                now_str
            ],
        )?;
    }

    let raci_targets_json: Vec<Value> = targets
        .iter()
        .map(|t| {
            json!({
                "authority_unit_id": t.authority_unit_id,
                "raci_role": t.raci_role,
                "stage": t.activation_stage,
                "origin": t.assignment_origin,
            })
        })
        .collect();

    let entry = append_event(
        &tx,
        "signal_created",
        &signal_id,
        &json!({
            "protocol_code": protocol_code,
            "territory_id": input.territory_id,
            "facility_id": input.facility_id,
            "policy_domain_code": domain_code,
            "demand_nature": input.demand_nature,
            "federative_sphere": sphere,
            "primary_authority_unit_id": primary_auth_id,
            "raci_targets": raci_targets_json,
            "severity": input.severity,
            "summary_hash": sha256_hex(clean_summary.as_str().as_bytes()),
            "external_protocol_channel": ext_channel,
            "external_protocol_code": ext_code,
            "location_verification_status": input.location_verification_status,
            "reporter_pep_declared": input.reporter_pep_declared,
            "carcara_collected": input.carcara_collected,
            "carcara_verbal_consent": input.carcara_verbal_consent,
            "trust_tier": trust_tier,
            "burst_review_kind": burst_review_kind,
            "target_subject_kind": subj.target_subject_kind,
            "contract_id": subj.contract_id,
            "contractor_id": subj.contractor_id,
            "contractor_cnpj": subj.contractor_cnpj,
            "cnpj_root_8": subj.cnpj_root_8,
            "concession_id": subj.concession_id,
            "algedonic_score": score,
            "algedonic_score_x100": score_x100,
        }),
        Some(&now_str),
    )?;

    tx.commit()?;

    Ok(SignalReceiptOut {
        signal_id,
        protocol_code,
        trust_tier: String::from(trust_tier),
        algedonic_score: score,
        algedonic_score_x100: score_x100,
        primary_authority_unit_id: primary_auth_id,
        current_escalation_stage: 1,
        resolved_targets: targets,
        ledger_seq: entry.seq,
        entry_hash: entry.entry_hash,
        created_at: entry.created_at,
        reporter_pep_declared: input.reporter_pep_declared,
        carcara_collected: input.carcara_collected,
        carcara_verbal_consent: input.carcara_verbal_consent,
        burst_review_kind,
    })
}

#[cfg(feature = "sqlite")]
pub fn corroborate_signal(
    conn: &mut Connection,
    signal_id: &str,
    corroborator_type: &str,
    corroborator_ref_hash: &str,
    community_org_id: Option<&str>,
    note: Option<&str>,
    cfg: Option<AlgedoniaConfig>,
) -> StoreResult<SignalReceiptOut> {
    corroborate_signal_with_nullifier(
        conn,
        signal_id,
        corroborator_type,
        corroborator_ref_hash,
        community_org_id,
        note,
        None,
        cfg,
    )
}

#[allow(clippy::too_many_arguments)]
#[cfg(feature = "sqlite")]
pub fn corroborate_signal_with_nullifier(
    conn: &mut Connection,
    signal_id: &str,
    corroborator_type: &str,
    corroborator_ref_hash: &str,
    community_org_id: Option<&str>,
    note: Option<&str>,
    action_nullifier: Option<&str>,
    cfg: Option<AlgedoniaConfig>,
) -> StoreResult<SignalReceiptOut> {
    corroborate_signal_full(
        conn,
        signal_id,
        corroborator_type,
        corroborator_ref_hash,
        community_org_id,
        note,
        action_nullifier,
        false,
        cfg,
    )
}

#[allow(clippy::too_many_arguments)]
#[cfg(feature = "sqlite")]
pub fn corroborate_signal_full(
    conn: &mut Connection,
    signal_id: &str,
    corroborator_type: &str,
    corroborator_ref_hash: &str,
    community_org_id: Option<&str>,
    note: Option<&str>,
    action_nullifier: Option<&str>,
    actor_pep_declared: bool,
    cfg: Option<AlgedoniaConfig>,
) -> StoreResult<SignalReceiptOut> {
    let cfg = cfg.unwrap_or_default();
    if !matches!(
        corroborator_type,
        "citizen" | "community_org" | "mediated_institutional"
    ) {
        return Err(StoreError::BadRequest(String::from(
            "corroborator_type deve ser 'citizen', 'community_org' ou 'mediated_institutional'.",
        )));
    }

    let clean_note = if let Some(n) = note.filter(|s| !s.trim().is_empty()) {
        Some(sanitize_signal_text(n)?.as_str().to_owned())
    } else {
        None
    };

    let tx = conn.transaction()?;

    struct CorroborateSignalRow {
        protocol_code: String,
        severity: i64,
        current_tier: String,
        primary_auth_id: String,
        current_stage: i64,
        reporter_hash: String,
        signal_territory_id: String,
        signal_summary: String,
        author_corroborate_nullifier: Option<String>,
        reporter_pep_declared: bool,
        carcara_collected: bool,
        carcara_verbal_consent: bool,
        embargo_status: String,
        protective_embargo_until: Option<String>,
    }
    let sig: Option<CorroborateSignalRow> = tx
        .query_row(
            "SELECT protocol_code, severity, trust_tier, primary_authority_unit_id,
                    current_escalation_stage, reporter_pseudonym_hash, territory_id, summary,
                    author_corroborate_nullifier, reporter_pep_declared,
                    carcara_collected, carcara_verbal_consent,
                    embargo_status, protective_embargo_until
             FROM algedonic_signals WHERE id = ?1",
            [signal_id],
            |r| {
                Ok(CorroborateSignalRow {
                    protocol_code: r.get(0)?,
                    severity: r.get(1)?,
                    current_tier: r.get(2)?,
                    primary_auth_id: r.get(3)?,
                    current_stage: r.get(4)?,
                    reporter_hash: r.get(5)?,
                    signal_territory_id: r.get(6)?,
                    signal_summary: r.get(7)?,
                    author_corroborate_nullifier: r.get(8)?,
                    reporter_pep_declared: r.get::<_, i64>(9)? != 0,
                    carcara_collected: r.get::<_, Option<i64>>(10)?.unwrap_or(0) != 0,
                    carcara_verbal_consent: r.get::<_, Option<i64>>(11)?.unwrap_or(0) != 0,
                    embargo_status: r.get(12)?,
                    protective_embargo_until: r.get(13)?,
                })
            },
        )
        .optional()?;
    let Some(CorroborateSignalRow {
        protocol_code,
        severity,
        current_tier,
        primary_auth_id,
        current_stage,
        reporter_hash,
        signal_territory_id,
        signal_summary,
        author_corroborate_nullifier,
        reporter_pep_declared,
        carcara_collected,
        carcara_verbal_consent,
        embargo_status: cur_embargo_status,
        protective_embargo_until: cur_embargo_until,
    }) = sig
    else {
        return Err(StoreError::NotFound(format!(
            "Sinal inexistente: {signal_id}"
        )));
    };

    if current_tier == "retracted" {
        return Err(StoreError::Conflict(String::from(
            "Não é possível corroborar sinal retratado.",
        )));
    }

    let norm_nullifier = action_nullifier
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if corroborator_ref_hash == reporter_hash
        || (norm_nullifier.is_some()
            && norm_nullifier == author_corroborate_nullifier.as_deref())
    {
        return Err(StoreError::Conflict(String::from(
            "Auto-corroboração do autor original não é permitida.",
        )));
    }

    let mut existing_claims = load_signal_institutional_claims_sqlite(&tx, signal_id)?;
    let mut fk_community_org_id: Option<String> = None;
    let mut inst_meta: Option<(String, String, String)> = None;

    if matches!(
        corroborator_type,
        "community_org" | "mediated_institutional"
    ) {
        let Some(oid) = community_org_id.map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(StoreError::BadRequest(String::from(
                "community_org_id (ou mediated_entity_id) é obrigatório para corroboração institucional.",
            )));
        };
        if existing_claims.iter().any(|c| c.entity_id == oid) {
            return Err(StoreError::Conflict(String::from(
                "Esta instituição já originou ou corroborou este sinal.",
            )));
        }
        let prof = get_mediated_entity_profile(&tx, oid)?.ok_or_else(|| {
            StoreError::NotFound(format!(
                "Instituição mediadora/OSC inexistente: {oid}"
            ))
        })?;
        if prof.is_community_org {
            ensure_verified_active_osc(&tx, oid)?;
            fk_community_org_id = Some(String::from(oid));
        } else if !prof.verified_active {
            return Err(StoreError::Auth {
                status: 403,
                message: format!("Entidade institucional '{oid}' está inativa."),
            });
        }
        if !entity_covers_signal_territory_sqlite(&tx, &prof, &signal_territory_id)? {
            return Err(StoreError::Auth {
                status: 403,
                message: format!(
                    "Entidade institucional '{oid}' não cobre o território '{signal_territory_id}'."
                ),
            });
        }
        let kind = MediatedEntityKind::parse(&prof.entity_kind)
            .unwrap_or(MediatedEntityKind::Osc);
        existing_claims.push(InstitutionalSourceClaim {
            entity_id: prof.entity_id.clone(),
            kind,
            municipality_id: prof.municipality_id.clone(),
        });
        inst_meta = Some((
            prof.entity_id,
            prof.entity_kind,
            prof.municipality_id,
        ));
    }

    let eff_pep = corroborator_type == "citizen" && actor_pep_declared;
    let now_str = utc_now_iso();
    tx.execute(
        "INSERT INTO signal_corroborations (
            signal_id, corroborator_type, corroborator_ref_hash,
            community_org_id, note, actor_pep_declared, action_nullifier, created_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            signal_id,
            corroborator_type,
            corroborator_ref_hash,
            fk_community_org_id,
            clean_note,
            i64::from(eff_pep),
            norm_nullifier,
            now_str
        ],
    )
    .map_err(|e| match e {
        rusqlite::Error::SqliteFailure(err, _)
            if err.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            StoreError::Conflict(String::from(
                "Este cidadão ou ator já corroborou este sinal.",
            ))
        }
        other => StoreError::Db(other),
    })?;

    let (cit_cnt, raw_org_cnt): (i64, i64) = tx.query_row(
        "SELECT
            COALESCE(SUM(CASE WHEN corroborator_type = 'citizen' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN corroborator_type IN ('community_org', 'mediated_institutional') THEN 1 ELSE 0 END), 0)
         FROM signal_corroborations
         WHERE signal_id = ?1",
        [signal_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;

    let elig = evaluate_mediated_halt_eligibility(&existing_claims, cit_cnt, cfg);
    let independent_inst_cnt = elig.independent_institutional_sources as i64;
    let eval_org_cnt = if current_tier == "mediated_institutional" {
        elig.independent_institutional_sources.saturating_sub(1) as i64
    } else if !existing_claims.is_empty() {
        independent_inst_cnt
    } else {
        raw_org_cnt
    };

    let new_score_x100 = compute_algedonic_score_x100(
        severity,
        cit_cnt,
        independent_inst_cnt.max(if existing_claims.is_empty() { raw_org_cnt } else { 0 }),
        0,
        cfg.citizen_score_cap,
    );
    let new_score = (new_score_x100 as f64) / 100.0;
    let (new_tier, suppress_public_vitrine) = if current_tier == "mediated_institutional" {
        evaluate_qualified_collective_mediation(&existing_claims, cit_cnt, new_score_x100, cfg)
    } else {
        (
            evaluate_next_trust_tier(&current_tier, cit_cnt, eval_org_cnt, new_score_x100, cfg),
            false,
        )
    };
    let (next_embargo_status, next_embargo_until): (String, Option<String>) =
        if cur_embargo_status == "none"
            && current_tier == "mediated_institutional"
            && new_tier != "mediated_institutional"
            && suppress_public_vitrine
            && cit_cnt == 0
        {
            (
                String::from("embargoed_pending_guarantor"),
                Some(
                    (Utc::now() + Duration::hours(168))
                        .format("%Y-%m-%dT%H:%M:%S+00:00")
                        .to_string(),
                ),
            )
        } else {
            (cur_embargo_status.clone(), cur_embargo_until.clone())
        };

    tx.execute(
        "UPDATE algedonic_signals
         SET trust_tier = ?1, algedonic_score_x100 = ?2,
             embargo_status = ?3, protective_embargo_until = ?4, updated_at = ?5
         WHERE id = ?6",
        params![
            new_tier,
            new_score_x100,
            next_embargo_status,
            next_embargo_until,
            now_str,
            signal_id
        ],
    )?;

    let entry = append_event(
        &tx,
        "signal_corroborated",
        signal_id,
        &json!({
            "corroborator_type": corroborator_type,
            "community_org_id": fk_community_org_id,
            "mediated_entity_id": inst_meta.as_ref().map(|m| m.0.as_str()),
            "mediated_entity_kind": inst_meta.as_ref().map(|m| m.1.as_str()),
            "mediated_municipality_id": inst_meta.as_ref().map(|m| m.2.as_str()),
            "actor_pep_declared": eff_pep,
            "citizen_corroborations": cit_cnt,
            "org_corroborations": raw_org_cnt,
            "independent_institutional_sources": elig.independent_institutional_sources,
            "suas_ct_same_municipality_collusion_blocked": elig.suas_ct_same_municipality_collusion_blocked,
            "previous_tier": current_tier,
            "trust_tier": new_tier,
            "algedonic_score": new_score,
            "algedonic_score_x100": new_score_x100,
        }),
        Some(&now_str),
    )?;

    if new_tier == "alert_ready" && current_tier != "alert_ready" {
        let dedup_seed = format!("sig|{signal_id}|alert_ready");
        let title = format!("Alerta comunitário atingiu quórum · {protocol_code}");
        let _ = crate::notifications_repo::record_algedonic_notification(
            &tx,
            &crate::notifications_repo::NewAlgedonicNotification {
                dedup_seed: &dedup_seed,
                territory_id: Some(&signal_territory_id),
                category: "signal_lifecycle",
                polarity: "pain",
                severity: severity.max(3),
                title: &title,
                summary: &signal_summary,
                source_code: Some("algedonia_signals"),
                entity_type: Some("signal"),
                entity_id: Some(signal_id),
                payload_sha256: Some(&entry.entry_hash),
                metadata_json: "{}",
                created_at: &now_str,
            },
        );
    }

    tx.commit()?;

    Ok(SignalReceiptOut {
        signal_id: String::from(signal_id),
        protocol_code,
        trust_tier: String::from(new_tier),
        algedonic_score: new_score,
        algedonic_score_x100: new_score_x100,
        primary_authority_unit_id: primary_auth_id,
        current_escalation_stage: current_stage,
        resolved_targets: Vec::new(),
        ledger_seq: entry.seq,
        entry_hash: entry.entry_hash,
        created_at: entry.created_at,
        reporter_pep_declared,
        carcara_collected,
        carcara_verbal_consent,
        burst_review_kind: None,
    })
}

#[cfg(feature = "sqlite")]
struct DossierSignalRow {
    protocol_code: String,
    territory_id: String,
    policy_domain_code: String,
    demand_nature: String,
    federative_sphere: String,
    primary_auth_id: String,
    stage: i64,
    severity: i64,
    summary: String,
    trust_tier: String,
    algedonic_score_x100: i64,
    created_at: String,
    sla_due_at: Option<String>,
    ext_channel: Option<String>,
    ext_code: Option<String>,
}

#[cfg(feature = "sqlite")]
pub fn generate_verifiable_dossier(
    conn: &Connection,
    signal_id: &str,
    keypair: Option<&HybridKeypair>,
) -> StoreResult<Value> {
    let sig_row: Option<DossierSignalRow> = conn
        .query_row(
            "SELECT protocol_code, territory_id, policy_domain_code, demand_nature,
                    federative_sphere, primary_authority_unit_id, current_escalation_stage,
                    severity, summary, trust_tier, algedonic_score_x100, created_at, sla_due_at,
                    external_protocol_channel, external_protocol_code
             FROM algedonic_signals WHERE id = ?1",
            [signal_id],
            |r| {
                Ok(DossierSignalRow {
                    protocol_code: r.get(0)?,
                    territory_id: r.get(1)?,
                    policy_domain_code: r.get(2)?,
                    demand_nature: r.get(3)?,
                    federative_sphere: r.get(4)?,
                    primary_auth_id: r.get(5)?,
                    stage: r.get(6)?,
                    severity: r.get(7)?,
                    summary: r.get(8)?,
                    trust_tier: r.get(9)?,
                    algedonic_score_x100: r.get(10)?,
                    created_at: r.get(11)?,
                    sla_due_at: r.get(12)?,
                    ext_channel: r.get(13)?,
                    ext_code: r.get(14)?,
                })
            },
        )
        .optional()?;

    let Some(DossierSignalRow {
        protocol_code,
        territory_id,
        policy_domain_code,
        demand_nature,
        federative_sphere,
        primary_auth_id,
        stage,
        severity,
        summary,
        trust_tier,
        algedonic_score_x100,
        created_at,
        sla_due_at,
        ext_channel,
        ext_code,
    }) = sig_row
    else {
        return Err(StoreError::NotFound(format!(
            "Sinal inexistente: {signal_id}"
        )));
    };

    let domain: Option<Value> = conn
        .query_row(
            "SELECT code, popular_label, loa_function_code, loa_subfunction_codes, pilot_priority, description
             FROM policy_domains WHERE code = ?1",
            [&policy_domain_code],
            |r| {
                Ok(json!({
                    "code": r.get::<_, String>(0)?,
                    "popular_label": r.get::<_, String>(1)?,
                    "loa_function_code": r.get::<_, String>(2)?,
                    "loa_subfunction_codes": r.get::<_, String>(3)?,
                    "pilot_priority": r.get::<_, i64>(4)? != 0,
                    "description": r.get::<_, String>(5)?,
                }))
            },
        )
        .optional()?;

    let territory: Option<Value> = conn
        .query_row(
            "SELECT id, name, level, ibge_code FROM territories WHERE id = ?1",
            [&territory_id],
            |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "name": r.get::<_, String>(1)?,
                    "level": r.get::<_, String>(2)?,
                    "ibge_code": r.get::<_, Option<String>>(3)?,
                }))
            },
        )
        .optional()?;

    let mut tstmt = conn.prepare(
        "SELECT sat.authority_unit_id, au.name, au.branch, au.unit_kind,
                sat.raci_role, sat.activation_stage, sat.assignment_origin,
                sat.status, sat.justification
         FROM signal_authority_targets sat
         JOIN authority_units au ON au.id = sat.authority_unit_id
         WHERE sat.signal_id = ?1
           AND (sat.activation_stage <= ?2 OR sat.status = 'reference_only')
         ORDER BY sat.activation_stage ASC, sat.raci_role ASC",
    )?;
    let mut active_recipients = Vec::new();
    let mut judicial_refs = Vec::new();
    let trows = tstmt.query_map(params![signal_id, stage], |r| {
        let status: String = r.get(7)?;
        let v = json!({
            "authority_unit_id": r.get::<_, String>(0)?,
            "authority_name": r.get::<_, String>(1)?,
            "branch": r.get::<_, String>(2)?,
            "unit_kind": r.get::<_, String>(3)?,
            "raci_role": r.get::<_, String>(4)?,
            "activation_stage": r.get::<_, i64>(5)?,
            "assignment_origin": r.get::<_, String>(6)?,
            "status": status,
            "justification": r.get::<_, String>(8)?,
        });
        Ok((status, v))
    })?;
    for row in trows {
        let (st, v) = row?;
        if st == "reference_only" {
            judicial_refs.push(v);
        } else {
            active_recipients.push(v);
        }
    }

    let mut istmt = conn.prepare(
        "SELECT metric_key, metric_value_x10000, unit, reference_year, source_name
         FROM territory_indicators
         WHERE territory_id = ?1
         ORDER BY metric_key ASC, reference_year DESC",
    )?;
    let indicators: Vec<Value> = istmt
        .query_map([&territory_id], |r| {
            let val_x10000: i64 = r.get(1)?;
            Ok(json!({
                "metric_key": r.get::<_, String>(0)?,
                "metric_value": (val_x10000 as f64) / 10_000.0,
                "metric_value_x10000": val_x10000,
                "unit": r.get::<_, String>(2)?,
                "reference_year": r.get::<_, i64>(3)?,
                "source_name": r.get::<_, String>(4)?,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut fstmt = conn.prepare(
        "SELECT facility_type, COUNT(*) FROM public_facilities
         WHERE territory_id = ?1
         GROUP BY facility_type ORDER BY facility_type ASC",
    )?;
    let facilities_summary: Vec<Value> = fstmt
        .query_map([&territory_id], |r| {
            Ok(json!({
                "facility_type": r.get::<_, String>(0)?,
                "total": r.get::<_, i64>(1)?,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let (cit_cnt, org_cnt): (i64, i64) = conn.query_row(
        "SELECT
            COALESCE(SUM(CASE WHEN corroborator_type = 'citizen' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN corroborator_type = 'community_org' THEN 1 ELSE 0 END), 0)
         FROM signal_corroborations WHERE signal_id = ?1",
        [signal_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;

    let now_str = utc_now_iso();
    let ext_proto = ext_code.as_ref().map(|c| {
        json!({
            "channel": ext_channel,
            "code": c,
        })
    });

    let mut dossier_body = json!({
        "protocol_code": protocol_code,
        "generated_at": now_str,
        "escalation_stage": stage,
        "policy_domain": domain,
        "signal": {
            "id": signal_id,
            "demand_nature": demand_nature,
            "federative_sphere": federative_sphere,
            "severity": severity,
            "summary": summary,
            "trust_tier": trust_tier,
            "algedonic_score": (algedonic_score_x100 as f64) / 100.0,
            "algedonic_score_x100": algedonic_score_x100,
            "created_at": created_at,
            "sla_due_at": sla_due_at,
        },
        "corroborations": {
            "citizens": cit_cnt,
            "community_orgs": org_cnt,
        },
        "external_protocol": ext_proto,
        "territory": territory,
        "active_recipients": active_recipients,
        "judicial_forum_references": judicial_refs,
        "territory_indicators": indicators,
        "facilities_summary": facilities_summary,
    });

    let dossier_hash = sha256_hex(canonical_json(&dossier_body).as_bytes());
    let event_id = Uuid::new_v4().to_string();

    conn.execute(
        "INSERT INTO authority_events (
            id, signal_id, authority_unit_id, community_org_id,
            event_kind, stage, summary, evidence_hash, verified_by_authority, created_at
        ) VALUES (?1, ?2, ?3, NULL, 'dossier_generated', ?4, ?5, ?6, 0, ?7)",
        params![
            event_id,
            signal_id,
            primary_auth_id,
            stage,
            format!("Dossiê verificável (estágio {stage}) gerado para {protocol_code}"),
            dossier_hash,
            now_str
        ],
    )?;

    let ledger_entry = append_event(
        conn,
        "dossier_issued",
        signal_id,
        &json!({
            "authority_event_id": event_id,
            "protocol_code": protocol_code,
            "stage": stage,
            "dossier_hash": dossier_hash,
        }),
        Some(&now_str),
    )?;

    let mut verification = json!({
        "dossier_hash": dossier_hash,
        "ledger_seq": ledger_entry.seq,
        "ledger_entry_hash": ledger_entry.entry_hash,
    });

    if let Some(kp) = keypair {
        let sign_msg = format!(
            "dossier|{protocol_code}|{dossier_hash}|{}",
            ledger_entry.entry_hash
        );
        let sig = kp.sign(sign_msg.as_bytes())?;
        if let Some(vobj) = verification.as_object_mut() {
            vobj.insert(
                String::from("signature_scheme"),
                Value::String(sig.signature_scheme),
            );
            vobj.insert(
                String::from("ed25519_signature_hex"),
                Value::String(sig.ed25519_signature_hex),
            );
            vobj.insert(
                String::from("ml_dsa_65_signature_hex"),
                Value::String(sig.ml_dsa_65_signature_hex),
            );
            vobj.insert(
                String::from("combined_signature_hex"),
                Value::String(sig.combined_signature_hex),
            );
            vobj.insert(
                String::from("signed_message"),
                Value::String(sign_msg),
            );
        }
    }

    let cap_ctx = get_signal_capital_context(conn, signal_id)?;
    if let Some(obj) = dossier_body.as_object_mut() {
        obj.insert(String::from("verification"), verification);
        obj.insert(String::from("capital_context"), json!(cap_ctx));
    }
    let letter = render_formal_letter_text(&dossier_body);
    if let Some(obj) = dossier_body.as_object_mut() {
        obj.insert(String::from("formal_letter_text"), Value::String(letter));
    }

    Ok(dossier_body)
}


#[cfg(feature = "sqlite")]
struct Sumula227CandidateRow {
    sig_id: String,
    kind: String,
    tier: String,
    created_at: String,
    contract_id: Option<String>,
    concession_id: Option<String>,
    contractor_id: Option<String>,
    facility_id: Option<String>,
}

#[cfg(feature = "sqlite")]
fn has_s3star_divergence_for_subject_sqlite(
    conn: &Connection,
    contract_id: Option<&str>,
    facility_id: Option<&str>,
    concession_id: Option<&str>,
    contractor_id: Option<&str>,
) -> StoreResult<bool> {
    let found: i64 = conn.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM field_audits_s3star fa
            LEFT JOIN public_contracts pc ON pc.id = fa.contract_id
            LEFT JOIN regulated_concessions rc ON rc.contractor_id = pc.contractor_id
            WHERE fa.finding_status IN ('irregularity_found', 'access_denied')
              AND (
                  (?1 IS NOT NULL AND fa.contract_id = ?1)
                  OR (?2 IS NOT NULL AND fa.facility_id = ?2)
                  OR (?3 IS NOT NULL AND rc.id = ?3)
                  OR (?4 IS NOT NULL AND pc.contractor_id = ?4)
              )
        )",
        params![contract_id, facility_id, concession_id, contractor_id],
        |r| r.get(0),
    )?;
    Ok(found != 0)
}

#[cfg(feature = "sqlite")]
fn is_sumula227_candidate_suppressed_sqlite(
    conn: &Connection,
    cand: &Sumula227CandidateRow,
    now: DateTime<Utc>,
    suppress_contractor_pre_quorum: bool,
) -> StoreResult<bool> {
    let tier = cand.tier.trim();
    if tier.eq_ignore_ascii_case("retracted")
        && (suppress_contractor_pre_quorum
            || matches!(
                cand.kind.trim(),
                "public_contract" | "concession_operator"
            ))
    {
        return Ok(true);
    }
    let Some(subject_kind) = capiba_core::algedonia::SignalTargetSubjectKind::parse(&cand.kind)
    else {
        return Ok(false);
    };
    let has_s3_div = has_s3star_divergence_for_subject_sqlite(
        conn,
        cand.contract_id.as_deref(),
        cand.facility_id.as_deref(),
        cand.concession_id.as_deref(),
        cand.contractor_id.as_deref(),
    )?;
    if !subject_kind.is_contract_or_concession() {
        if suppress_contractor_pre_quorum
            && !has_s3_div
            && matches!(
                tier,
                "logged" | "carcara_collected" | "flagged_anomaly" | "mediated_institutional"
            )
        {
            return Ok(true);
        }
        return Ok(false);
    }

    let elapsed_secs = DateTime::parse_from_rfc3339(&cand.created_at)
        .map(|dt| (now - dt.with_timezone(&Utc)).num_seconds().max(0))
        .unwrap_or(0);

    let is_continuous = subject_kind == capiba_core::algedonia::SignalTargetSubjectKind::ConcessionOperator
        || cand.concession_id.is_some()
        || if let Some(ref cid) = cand.contract_id {
            let meta_opt: Option<String> = conn
                .query_row(
                    "SELECT metadata_json FROM public_contracts WHERE id = ?1",
                    [cid],
                    |r| r.get(0),
                )
                .optional()?;
            let fac_cnt: i64 = conn.query_row(
                "SELECT COUNT(*) FROM contract_facilities WHERE contract_id = ?1",
                [cid],
                |r| r.get(0),
            )?;
            fac_cnt >= 2
                || meta_opt.as_deref().is_some_and(|m| {
                    m.contains("\"continuous\":true")
                        || m.contains("\"continuous\": true")
                        || m.contains("\"is_continuous\":true")
                })
        } else {
            false
        };

    let (k_distinct, distinct_locs): (i64, i64) = if let Some(ref conc_id) = cand.concession_id {
        let k: i64 = conn.query_row(
            "SELECT COUNT(DISTINCT actor_key) FROM (
                SELECT COALESCE(author_corroborate_nullifier, reporter_pseudonym_hash) AS actor_key
                FROM algedonic_signals WHERE concession_id = ?1 AND trust_tier != 'retracted'
                UNION
                SELECT COALESCE(sc.action_nullifier, sc.corroborator_ref_hash) AS actor_key
                FROM signal_corroborations sc
                JOIN algedonic_signals s ON s.id = sc.signal_id
                WHERE s.concession_id = ?1 AND s.trust_tier != 'retracted'
            )",
            [conc_id],
            |r| r.get(0),
        )?;
        let locs: i64 = conn.query_row(
            "SELECT COUNT(DISTINCT CASE WHEN facility_id IS NOT NULL THEN 'f:' || facility_id ELSE 't:' || territory_id END)
             FROM algedonic_signals WHERE concession_id = ?1 AND trust_tier != 'retracted'",
            [conc_id],
            |r| r.get(0),
        )?;
        (k, locs)
    } else if let Some(ref cid) = cand.contract_id {
        let k: i64 = conn.query_row(
            "SELECT COUNT(DISTINCT actor_key) FROM (
                SELECT COALESCE(author_corroborate_nullifier, reporter_pseudonym_hash) AS actor_key
                FROM algedonic_signals WHERE contract_id = ?1 AND trust_tier != 'retracted'
                UNION
                SELECT COALESCE(sc.action_nullifier, sc.corroborator_ref_hash) AS actor_key
                FROM signal_corroborations sc
                JOIN algedonic_signals s ON s.id = sc.signal_id
                WHERE s.contract_id = ?1 AND s.trust_tier != 'retracted'
            )",
            [cid],
            |r| r.get(0),
        )?;
        let locs: i64 = conn.query_row(
            "SELECT COUNT(DISTINCT CASE WHEN facility_id IS NOT NULL THEN 'f:' || facility_id ELSE 't:' || territory_id END)
             FROM algedonic_signals WHERE contract_id = ?1 AND trust_tier != 'retracted'",
            [cid],
            |r| r.get(0),
        )?;
        (k, locs)
    } else if let Some(ref ctid) = cand.contractor_id {
        let k: i64 = conn.query_row(
            "SELECT COUNT(DISTINCT actor_key) FROM (
                SELECT COALESCE(author_corroborate_nullifier, reporter_pseudonym_hash) AS actor_key
                FROM algedonic_signals WHERE contractor_id = ?1 AND trust_tier != 'retracted'
                UNION
                SELECT COALESCE(sc.action_nullifier, sc.corroborator_ref_hash) AS actor_key
                FROM signal_corroborations sc
                JOIN algedonic_signals s ON s.id = sc.signal_id
                WHERE s.contractor_id = ?1 AND s.trust_tier != 'retracted'
            )",
            [ctid],
            |r| r.get(0),
        )?;
        let locs: i64 = conn.query_row(
            "SELECT COUNT(DISTINCT CASE WHEN facility_id IS NOT NULL THEN 'f:' || facility_id ELSE 't:' || territory_id END)
             FROM algedonic_signals WHERE contractor_id = ?1 AND trust_tier != 'retracted'",
            [ctid],
            |r| r.get(0),
        )?;
        (k, locs)
    } else {
        let k: i64 = conn.query_row(
            "SELECT COUNT(DISTINCT actor_key) FROM (
                SELECT COALESCE(author_corroborate_nullifier, reporter_pseudonym_hash) AS actor_key
                FROM algedonic_signals WHERE id = ?1 AND trust_tier != 'retracted'
                UNION
                SELECT COALESCE(action_nullifier, corroborator_ref_hash) AS actor_key
                FROM signal_corroborations WHERE signal_id = ?1
            )",
            [&cand.sig_id],
            |r| r.get(0),
        )?;
        (k, 1)
    };

    let decision = capiba_core::algedonia::evaluate_anti_sabotage_dual_quorum(
        capiba_core::algedonia::DualQuorumInput {
            subject_kind,
            is_continuous_or_concession: is_continuous,
            distinct_nullifiers: k_distinct,
            distinct_locations: distinct_locs,
            elapsed_window_secs: elapsed_secs,
            has_verified_s3star_divergence: has_s3_div,
        },
    );
    Ok(decision.is_suppressed_for(subject_kind, tier))
}

#[cfg(feature = "sqlite")]
pub(crate) fn filter_sumula227_visible_signal_ids_sqlite(
    conn: &Connection,
    signal_ids: &[String],
    suppress_contractor_pre_quorum: bool,
) -> StoreResult<Vec<String>> {
    if signal_ids.is_empty() {
        return Ok(Vec::new());
    }
    let sids_json = crate::routing_repo::encode_sql_id_list(signal_ids)?;
    let sql = format!(
        "SELECT s.id, s.target_subject_kind, s.trust_tier, s.created_at,
                s.contract_id, s.concession_id, s.contractor_id, s.facility_id
         FROM algedonic_signals s
         WHERE s.id IN ({})",
        crate::routing_repo::JSON_ARRAY_SUBQUERY_SQL
    );
    let mut stmt = conn.prepare(&sql)?;
    let candidates: Vec<Sumula227CandidateRow> = stmt
        .query_map([&sids_json], |r| {
            Ok(Sumula227CandidateRow {
                sig_id: r.get(0)?,
                kind: r.get(1)?,
                tier: r.get(2)?,
                created_at: r.get(3)?,
                contract_id: r.get(4)?,
                concession_id: r.get(5)?,
                contractor_id: r.get(6)?,
                facility_id: r.get(7)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let now = Utc::now();
    let mut visible = Vec::with_capacity(candidates.len());
    for cand in &candidates {
        if !is_sumula227_candidate_suppressed_sqlite(conn, cand, now, suppress_contractor_pre_quorum)? {
            visible.push(cand.sig_id.clone());
        }
    }
    Ok(visible)
}

#[cfg(feature = "sqlite")]
#[allow(clippy::too_many_arguments)]
pub(crate) fn list_signals_page_filtered(
    conn: &Connection,
    territory_id: Option<&str>,
    policy_domain_code: Option<&str>,
    trust_tier: Option<&str>,
    min_stage: Option<i64>,
    exclude_flagged_anomalies: bool,
    limit: usize,
    offset: usize,
) -> StoreResult<(Vec<SignalSummaryOut>, i64)> {
    let mut clauses: Vec<String> = Vec::new();
    let mut bind: Vec<rusqlite::types::Value> = Vec::new();

    if let Some(tid) = territory_id.filter(|s| !s.trim().is_empty()) {
        clauses.push(format!("s.territory_id IN ({TERRITORY_SUBTREE_SQL})"));
        bind.push(rusqlite::types::Value::Text(String::from(tid)));
    }
    if let Some(dom) = policy_domain_code.filter(|s| !s.trim().is_empty()) {
        clauses.push(String::from("s.policy_domain_code = ?"));
        bind.push(rusqlite::types::Value::Text(String::from(dom)));
    }
    if let Some(tier) = trust_tier.filter(|s| !s.trim().is_empty()) {
        clauses.push(String::from("s.trust_tier = ?"));
        bind.push(rusqlite::types::Value::Text(String::from(tier)));
    }
    if exclude_flagged_anomalies {
        clauses.push(String::from("s.trust_tier != 'flagged_anomaly'"));
    }
    if let Some(ms) = min_stage {
        clauses.push(String::from("s.current_escalation_stage >= ?"));
        bind.push(rusqlite::types::Value::Integer(ms));
    }

    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", clauses.join(" AND "))
    };

    let candidate_sql = format!(
        "SELECT s.id, s.target_subject_kind, s.trust_tier, s.created_at,
                s.contract_id, s.concession_id, s.contractor_id, s.facility_id
         FROM algedonic_signals s{where_sql}
           {} s.target_subject_kind IN ('public_contract', 'concession_operator')",
        if clauses.is_empty() { " WHERE" } else { " AND" }
    );
    let mut cand_stmt = conn.prepare(&candidate_sql)?;
    let candidates: Vec<Sumula227CandidateRow> = cand_stmt
        .query_map(params_from_iter(bind.iter()), |r| {
            Ok(Sumula227CandidateRow {
                sig_id: r.get(0)?,
                kind: r.get(1)?,
                tier: r.get(2)?,
                created_at: r.get(3)?,
                contract_id: r.get(4)?,
                concession_id: r.get(5)?,
                contractor_id: r.get(6)?,
                facility_id: r.get(7)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let now = Utc::now();
    let mut suppressed_ids: Vec<String> = Vec::new();
    for cand in &candidates {
        if is_sumula227_candidate_suppressed_sqlite(conn, cand, now, false)? {
            suppressed_ids.push(cand.sig_id.clone());
        }
    }

    if !suppressed_ids.is_empty() {
        let sup_json = crate::routing_repo::encode_sql_id_list(&suppressed_ids)?;
        clauses.push(format!(
            "s.id NOT IN ({})",
            crate::routing_repo::JSON_ARRAY_SUBQUERY_SQL
        ));
        bind.push(rusqlite::types::Value::Text(sup_json));
    }

    let eff_where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", clauses.join(" AND "))
    };

    let count_sql = format!("SELECT COUNT(*) FROM algedonic_signals s{eff_where_sql}");
    let total_count: i64 =
        conn.query_row(&count_sql, params_from_iter(bind.iter()), |r| r.get(0))?;

    let sql = format!(
        "{SIGNAL_SUMMARY_SELECT}{eff_where_sql} ORDER BY s.algedonic_score_x100 DESC, s.created_at DESC, s.id ASC LIMIT ? OFFSET ?"
    );
    bind.push(rusqlite::types::Value::Integer(limit as i64));
    bind.push(rusqlite::types::Value::Integer(offset as i64));

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params_from_iter(bind.iter()), row_to_signal_summary)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok((rows, total_count))
}

#[cfg(feature = "sqlite")]
pub fn list_signals_page(
    conn: &Connection,
    territory_id: Option<&str>,
    policy_domain_code: Option<&str>,
    trust_tier: Option<&str>,
    min_stage: Option<i64>,
    limit: usize,
    offset: usize,
) -> StoreResult<(Vec<SignalSummaryOut>, i64)> {
    list_signals_page_filtered(
        conn,
        territory_id,
        policy_domain_code,
        trust_tier,
        min_stage,
        false,
        limit,
        offset,
    )
}

#[cfg(feature = "sqlite")]
pub fn list_signals(
    conn: &Connection,
    territory_id: Option<&str>,
    policy_domain_code: Option<&str>,
    trust_tier: Option<&str>,
    min_stage: Option<i64>,
    limit: usize,
) -> StoreResult<Vec<SignalSummaryOut>> {
    let (rows, _) = list_signals_page(
        conn,
        territory_id,
        policy_domain_code,
        trust_tier,
        min_stage,
        limit,
        0,
    )?;
    Ok(rows)
}

#[cfg(feature = "sqlite")]
pub fn get_signal_detail(conn: &Connection, signal_id: &str) -> StoreResult<SignalDetailOut> {
    let sql = format!("{SIGNAL_SUMMARY_SELECT} WHERE s.id = ?1");
    let signal: Option<SignalSummaryOut> = conn
        .query_row(&sql, [signal_id], row_to_signal_summary)
        .optional()?;
    let Some(signal) = signal else {
        return Err(StoreError::NotFound(format!(
            "Sinal inexistente: {signal_id}"
        )));
    };

    let mut tstmt = conn.prepare(
        "SELECT sat.id, sat.authority_unit_id, au.name, au.branch, au.unit_kind, au.scope_level,
                sat.mandate_id, sat.raci_role, sat.activation_stage, sat.assignment_origin,
                sat.added_by_org_id, au.can_receive_direct_dispatch, sat.status,
                sat.justification, sat.created_at, sat.updated_at
         FROM signal_authority_targets sat
         JOIN authority_units au ON au.id = sat.authority_unit_id
         WHERE sat.signal_id = ?1
         ORDER BY sat.activation_stage ASC, sat.raci_role ASC, au.name ASC",
    )?;
    let targets = tstmt
        .query_map([signal_id], |r| {
            Ok(SignalTargetOut {
                id: r.get(0)?,
                authority_unit_id: r.get(1)?,
                authority_name: r.get(2)?,
                branch: r.get(3)?,
                unit_kind: r.get(4)?,
                scope_level: r.get(5)?,
                mandate_id: r.get(6)?,
                raci_role: r.get(7)?,
                activation_stage: r.get(8)?,
                assignment_origin: r.get(9)?,
                added_by_org_id: r.get(10)?,
                can_receive_direct_dispatch: r.get::<_, i64>(11)? != 0,
                status: r.get(12)?,
                justification: r.get(13)?,
                created_at: r.get(14)?,
                updated_at: r.get(15)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut estmt = conn.prepare(
        "SELECT ae.id, ae.signal_id, ae.authority_unit_id, au.name, ae.community_org_id,
                ae.event_kind, ae.stage, ae.summary, ae.evidence_hash,
                ae.verified_by_authority, ae.created_at
         FROM authority_events ae
         LEFT JOIN authority_units au ON au.id = ae.authority_unit_id
         WHERE ae.signal_id = ?1
         ORDER BY ae.created_at ASC, ae.id ASC",
    )?;
    let authority_events = estmt
        .query_map([signal_id], |r| {
            Ok(AuthorityEventOut {
                id: r.get(0)?,
                signal_id: r.get(1)?,
                authority_unit_id: r.get(2)?,
                authority_name: r.get(3)?,
                community_org_id: r.get(4)?,
                event_kind: r.get(5)?,
                stage: r.get(6)?,
                summary: r.get(7)?,
                evidence_hash: r.get(8)?,
                verified_by_authority: r.get::<_, i64>(9)? != 0,
                created_at: r.get(10)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let pep_citizens: i64 = signal.pep_corroborations;
    let corroborations = CorroborationCountsOut {
        citizens: signal.citizen_corroborations,
        community_orgs: signal.org_corroborations,
        total: signal.citizen_corroborations + signal.org_corroborations,
        pep_citizens,
    };

    let (contest_quorum_count, confirm_quorum_count, pep_contest_attestations, pep_confirm_attestations): (
        i64,
        i64,
        i64,
        i64,
    ) = conn.query_row(
        "SELECT
            COALESCE(SUM(CASE WHEN action_kind = 'contest' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN action_kind = 'confirm_resolution' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN action_kind = 'contest' AND actor_pep_declared = 1 THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN action_kind = 'confirm_resolution' AND actor_pep_declared = 1 THEN 1 ELSE 0 END), 0)
         FROM signal_community_attestations
         WHERE signal_id = ?1",
        [signal_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;

    Ok(SignalDetailOut {
        signal,
        targets,
        corroborations,
        events: authority_events,
        contest_quorum_count,
        confirm_quorum_count,
        pep_contest_attestations,
        pep_confirm_attestations,
    })
}

