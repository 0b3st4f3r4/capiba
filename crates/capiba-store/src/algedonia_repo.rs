//! Motor algedônico completo: submissão, corroboração, dossiê assinado (PQC), anti-maquiagem e escalonamento.

use std::collections::{BTreeMap, BTreeSet};

use capiba_core::algedonia::{
    AlgedoniaConfig, DEFAULT_REOPEN_COOLDOWN_SECS, InstitutionalSourceClaim,
    MEDIATED_RATE_LIMIT_MAX_SIGNALS, MEDIATED_RATE_LIMIT_WINDOW_MINUTES, MediatedEntityKind,
    RESPONSE_REVIEW_SLA_DAYS, classify_institutional_kind, compute_algedonic_score_x100,
    evaluate_mediated_halt_eligibility, evaluate_next_trust_tier, evaluate_vital_halt,
};
use capiba_core::civic_stoch::{
    ExilePhase, SignedWitness, WitnessOutcome, cross_witness_reconcile,
};
use capiba_core::privacy::sanitize_signal_text;
use capiba_core::reputation::SCALE;
use capiba_core::sha256::{sha256, sha256_hex};
use chrono::{DateTime, Datelike, Duration, Utc};
use rand::RngCore;
use rusqlite::{Connection, OptionalExtension, Row, params, params_from_iter};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::capital_repo::{get_signal_capital_context, persist_equivocation_certificate};
use crate::error::{StoreError, StoreResult};
use crate::ledger_repo::{LedgerEntryOut, append_event, canonical_json, utc_now_iso};
use crate::pqc::{HybridKeypair, verify_ed25519_strict_hex};
use crate::reputation_repo::render_formal_letter_text;
use crate::routing_repo::{
    ResolvedTarget, TERRITORY_SUBTREE_SQL, infer_dimensions_from_facility,
    initial_target_status, resolve_matrix_targets,
};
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

/// Guarda estrita de transição de estados do Motor Algedônico.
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
                "flagged_anomaly"
                    | "logged"
                    | "mediated_institutional"
                    | "resolved_confirmed"
                    | "retracted"
            ) || !matches!(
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
        // Emergência vital grau 5: janela de sobrevivência (1h) menor que prazo burocrático restante.
        (3_600, remaining_secs.unwrap_or(86_400).max(7_200))
    } else if domain_is_vital && severity == 4 {
        // Emergência vital grau 4: TTS é a janela de sobrevivência do domínio (não o SLA),
        // e TTR é o tempo burocrático restante para resposta sem permitir supressão via sla_due_at.
        // Falha segura (fail-safe): SLA já vencido (`secs < 0`) força `ttr = i64::MAX` (halt imediato)
        // e SLA ausente (`None`) assume prazo administrativo default de 48h (`172_800 > max domain_tts`).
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
    pub pep_corroborations: i64,
    #[serde(default)]
    pub pep_attestations: i64,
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediatedEntityProfileOut {
    pub entity_id: String,
    pub name: String,
    pub territory_id: String,
    pub municipality_id: String,
    pub entity_kind: String,
    pub is_community_org: bool,
    pub verified_active: bool,
    pub pubkeys_hex: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct MediatedSignalInput {
    pub submit: SubmitSignalInput,
    pub mediated_entity_id: String,
    pub mediated_entity_kind: String,
    pub mediated_municipality_id: String,
    pub actor_pubkey_hex: String,
    pub is_community_org: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ReopenSignalInput {
    pub signal_id: String,
    pub summary: String,
    pub evidence_hash: String,
    pub community_org_id: Option<String>,
    pub actor_pubkey_hex: Option<String>,
    pub actor_signature_hex: Option<String>,
    pub action_nullifier: Option<String>,
    pub actor_pep_declared: bool,
    pub cooldown_secs: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReopenPrecheckOut {
    pub signal_id: String,
    pub protocol_code: String,
    pub territory_id: String,
    pub current_escalation_stage: i64,
    pub resolved_at: String,
    pub existing_reopen_attestations: usize,
    pub can_transition_now: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReopenSignalReceipt {
    pub signal_id: String,
    pub action_kind: String,
    pub quorum_count: usize,
    pub quorum_required: usize,
    pub transitioned: bool,
    pub new_trust_tier: String,
    pub reopen_log_seq: Option<u64>,
    pub reopen_seal_hash: Option<String>,
    pub prior_control_seq: Option<u64>,
    pub escrow_deposit: Option<u64>,
    pub ledger_entry: Option<LedgerEntryOut>,
}

#[derive(Debug, Clone, Default)]
pub struct RetractSignalInput {
    pub signal_id: String,
    pub summary: String,
    pub actor_kind: String,
    pub community_org_id: Option<String>,
    pub actor_ref_hash: Option<String>,
    pub actor_nullifier: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetractSignalReceipt {
    pub signal_id: String,
    pub previous_tier: String,
    pub new_trust_tier: String,
    pub retracted_to_terminal: bool,
    pub remaining_corroborations: i64,
    pub ledger_entry: LedgerEntryOut,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverdueReviewSweepOut {
    pub swept_count: usize,
    pub escalated_signal_ids: Vec<String>,
}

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

const SIGNAL_SUMMARY_SELECT: &str = "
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
              WHERE sca.signal_id = s.id AND sca.actor_pep_declared = 1), 0) AS pep_attestations
FROM algedonic_signals s
LEFT JOIN territories t ON t.id = s.territory_id
LEFT JOIN authority_units au ON au.id = s.primary_authority_unit_id";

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
        pep_corroborations: r.get(24)?,
        pep_attestations: r.get(25)?,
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

fn is_burst_anomaly(
    conn: &Connection,
    territory_id: &str,
    policy_domain_code: &str,
    reporter_pseudonym_hash: &str,
    now: DateTime<Utc>,
    cfg: AlgedoniaConfig,
) -> StoreResult<bool> {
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
               AND trust_tier IN ('logged', 'flagged_anomaly')
               AND created_at >= ?3",
            params![
                territory_id,
                policy_domain_code,
                window_start,
                reporter_pseudonym_hash
            ],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
    let limit = cfg.burst_max_unverified_signals.max(1);
    let cross_domain_limit = limit.saturating_mul(3);
    Ok((cnt >= limit && distinct_reporters >= 3)
        || same_reporter_cnt >= limit
        || same_reporter_territory_cnt >= cross_domain_limit)
}

pub fn resolve_municipality_id_sqlite(conn: &Connection, territory_id: &str) -> StoreResult<String> {
    let mun: Option<String> = conn
        .query_row(
            "WITH RECURSIVE ancestry(id, parent_id, level, depth) AS (
                SELECT id, parent_id, level, 0 FROM territories WHERE id = ?1
                UNION ALL
                SELECT t.id, t.parent_id, t.level, a.depth + 1
                FROM territories t JOIN ancestry a ON t.id = a.parent_id
             )
             SELECT id FROM ancestry WHERE level = 'municipality' ORDER BY depth ASC LIMIT 1",
            [territory_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(mun.unwrap_or_else(|| String::from(territory_id)))
}

pub fn get_mediated_entity_profile(
    conn: &Connection,
    entity_id: &str,
) -> StoreResult<Option<MediatedEntityProfileOut>> {
    let clean_id = entity_id.trim();
    if clean_id.is_empty() {
        return Ok(None);
    }
    if let Some((id, name, tid, org_type, ver_status, pem_opt, contact_raw)) = conn
        .query_row(
            "SELECT id, name, territory_id, org_type, verification_status, public_key_pem, contact_public_json
             FROM community_orgs WHERE id = ?1",
            [clean_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, String>(6)?,
                ))
            },
        )
        .optional()?
    {
        let rehab_phase: Option<String> = conn
            .query_row(
                "SELECT phase FROM community_org_rehab_states WHERE org_id = ?1",
                [&id],
                |r| r.get(0),
            )
            .optional()?;
        let verified_active =
            ver_status == "verified" && rehab_phase.as_deref() != Some("quarantined");
        let contact_json: Value = serde_json::from_str(&contact_raw).unwrap_or_else(|_| json!({}));
        let pubkeys_hex = extract_entity_pubkeys_hex(pem_opt.as_deref(), &contact_json);
        let kind = classify_institutional_kind(Some(&org_type), &id, &name);
        let municipality_id = resolve_municipality_id_sqlite(conn, &tid)?;
        return Ok(Some(MediatedEntityProfileOut {
            entity_id: id,
            name,
            territory_id: tid,
            municipality_id,
            entity_kind: String::from(kind.as_str()),
            is_community_org: true,
            verified_active,
            pubkeys_hex,
        }));
    }

    if let Some((id, name, unit_kind, active_i, channels_raw)) = conn
        .query_row(
            "SELECT id, name, unit_kind, active, official_channels_json
             FROM authority_units WHERE id = ?1",
            [clean_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                ))
            },
        )
        .optional()?
    {
        let kind = classify_institutional_kind(Some(&unit_kind), &id, &name);
        if !matches!(
            kind,
            MediatedEntityKind::Suas | MediatedEntityKind::ConselhoTutelar
        ) {
            return Ok(None);
        }
        let tid: Option<String> = conn
            .query_row(
                "SELECT territory_id FROM authority_territories WHERE authority_unit_id = ?1 LIMIT 1",
                [&id],
                |r| r.get(0),
            )
            .optional()?;
        let territory_id = tid.unwrap_or_default();
        let municipality_id = if territory_id.is_empty() {
            String::new()
        } else {
            resolve_municipality_id_sqlite(conn, &territory_id)?
        };
        let channels_json: Value = serde_json::from_str(&channels_raw).unwrap_or_else(|_| json!({}));
        let pubkeys_hex = extract_entity_pubkeys_hex(None, &channels_json);
        return Ok(Some(MediatedEntityProfileOut {
            entity_id: id,
            name,
            territory_id,
            municipality_id,
            entity_kind: String::from(kind.as_str()),
            is_community_org: false,
            verified_active: active_i != 0,
            pubkeys_hex,
        }));
    }

    Ok(None)
}

fn entity_covers_signal_territory_sqlite(
    conn: &Connection,
    profile: &MediatedEntityProfileOut,
    signal_territory_id: &str,
) -> StoreResult<bool> {
    if profile.territory_id == signal_territory_id {
        return Ok(true);
    }
    let sig_mun = resolve_municipality_id_sqlite(conn, signal_territory_id)?;
    if !profile.municipality_id.is_empty() && profile.municipality_id == sig_mun {
        return Ok(true);
    }
    let sig_ancestry = crate::routing_repo::get_territory_ancestry(conn, signal_territory_id)?;
    Ok(sig_ancestry.iter().any(|a| a == &profile.territory_id))
}

fn load_signal_institutional_claims_sqlite(
    conn: &Connection,
    signal_id: &str,
) -> StoreResult<Vec<InstitutionalSourceClaim>> {
    let mut claims = Vec::new();
    let mut stmt = conn.prepare(
        "SELECT event_type, payload_json
         FROM audit_ledger
         WHERE entity_id = ?1
           AND event_type IN ('mediated_signal_created', 'signal_corroborated')
         ORDER BY seq ASC",
    )?;
    let rows = stmt.query_map([signal_id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    for row in rows {
        let (_ev_type, raw_json) = row?;
        let Ok(val) = serde_json::from_str::<Value>(&raw_json) else {
            continue;
        };
        if let Some(eid) = val.get("mediated_entity_id").and_then(Value::as_str)
            && !eid.trim().is_empty()
        {
            let kind = val
                .get("mediated_entity_kind")
                .and_then(Value::as_str)
                .and_then(MediatedEntityKind::parse)
                .unwrap_or(MediatedEntityKind::Osc);
            let mun = val
                .get("mediated_municipality_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            claims.push(InstitutionalSourceClaim {
                entity_id: eid.to_owned(),
                kind,
                municipality_id: mun,
            });
        } else if let Some(oid) = val.get("community_org_id").and_then(Value::as_str)
            && !oid.trim().is_empty()
            && let Some(prof) = get_mediated_entity_profile(conn, oid)?
        {
            let kind = MediatedEntityKind::parse(&prof.entity_kind)
                .unwrap_or(MediatedEntityKind::Osc);
            claims.push(InstitutionalSourceClaim {
                entity_id: prof.entity_id,
                kind,
                municipality_id: prof.municipality_id,
            });
        }
    }
    Ok(claims)
}

pub fn submit_mediated_signal(
    conn: &mut Connection,
    input: &MediatedSignalInput,
    cfg: Option<AlgedoniaConfig>,
) -> StoreResult<SignalReceiptOut> {
    let cfg = cfg.unwrap_or_default();
    let clean_summary = sanitize_signal_text(&input.submit.summary)?;

    if !(1..=5).contains(&input.submit.severity) {
        return Err(StoreError::BadRequest(String::from(
            "severity deve estar entre 1 e 5.",
        )));
    }
    if !matches!(
        input.submit.location_verification_status.as_str(),
        "not_provided" | "gps_matched" | "gps_outside_target"
    ) {
        return Err(StoreError::BadRequest(String::from(
            "location_verification_status inválido.",
        )));
    }
    let Some(entity_kind) = MediatedEntityKind::parse(&input.mediated_entity_kind) else {
        return Err(StoreError::BadRequest(String::from(
            "mediated_entity_kind inválido: esperado 'osc', 'suas' ou 'conselho_tutelar'.",
        )));
    };

    let tx = conn.transaction()?;
    let Some(profile) = get_mediated_entity_profile(&tx, &input.mediated_entity_id)? else {
        return Err(StoreError::NotFound(format!(
            "Entidade mediadora inexistente ou não elegível: {}",
            input.mediated_entity_id
        )));
    };
    if !profile.verified_active {
        return Err(StoreError::Auth {
            status: 403,
            message: format!(
                "Entidade mediadora '{}' não está ativa/verificada.",
                input.mediated_entity_id
            ),
        });
    }
    if !entity_covers_signal_territory_sqlite(&tx, &profile, &input.submit.territory_id)? {
        return Err(StoreError::Auth {
            status: 403,
            message: format!(
                "Entidade mediadora '{}' não cobre o território '{}'.",
                input.mediated_entity_id, input.submit.territory_id
            ),
        });
    }

    let now = Utc::now();
    let window_start = (now - Duration::minutes(MEDIATED_RATE_LIMIT_WINDOW_MINUTES))
        .format("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string();
    let recent_count: i64 = tx.query_row(
        "SELECT COUNT(*) FROM audit_ledger
         WHERE event_type = 'mediated_signal_created'
           AND created_at >= ?1
           AND json_extract(payload_json, '$.mediated_entity_id') = ?2",
        params![window_start, profile.entity_id],
        |r| r.get(0),
    )?;
    if recent_count >= MEDIATED_RATE_LIMIT_MAX_SIGNALS {
        return Err(StoreError::Auth {
            status: 429,
            message: format!(
                "Rate-limit excedido para entidade mediadora '{}': máximo de {} relatos em {} minutos.",
                profile.entity_id,
                MEDIATED_RATE_LIMIT_MAX_SIGNALS,
                MEDIATED_RATE_LIMIT_WINDOW_MINUTES
            ),
        });
    }

    let (domain_code, sphere, managing_auth_id) = infer_dimensions_from_facility(
        &tx,
        input.submit.facility_id.as_deref(),
        input.submit.policy_domain_code.as_deref(),
        input.submit.federative_sphere.as_deref(),
    )?;
    let targets = resolve_matrix_targets(
        &tx,
        &input.submit.territory_id,
        &domain_code,
        &input.submit.demand_nature,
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

    let now_str = now.format("%Y-%m-%dT%H:%M:%S+00:00").to_string();
    let sla_due = (now + Duration::days(sla_days))
        .format("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string();
    let trust_tier = "mediated_institutional";
    let score_x100 =
        compute_algedonic_score_x100(input.submit.severity, 0, 1, 0, cfg.citizen_score_cap);
    let score = (score_x100 as f64) / 100.0;

    let signal_id = input
        .submit
        .preassigned_signal_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let protocol_code = generate_protocol_code(now);
    let ext_code = input
        .submit
        .external_protocol_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let mut ext_channel = input
        .submit
        .external_protocol_channel
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    if ext_code.is_some() && ext_channel.is_none() {
        ext_channel = Some(String::from("outro"));
    }

    let reporter_hash = if input.submit.reporter_pseudonym_hash.trim().is_empty() {
        sha256_hex(
            format!("mediated:{}:{}", profile.entity_id, input.submit.territory_id).as_bytes(),
        )
    } else {
        input.submit.reporter_pseudonym_hash.clone()
    };

    tx.execute(
        "INSERT INTO algedonic_signals (
            id, protocol_code, territory_id, facility_id,
            policy_domain_code, demand_nature, federative_sphere,
            primary_authority_unit_id, current_escalation_stage,
            severity, summary, external_protocol_channel, external_protocol_code,
            location_verification_status, reporter_pseudonym_hash, reporter_pep_declared,
            author_corroborate_nullifier, author_attest_nullifier, trust_tier,
            algedonic_score_x100, created_at, updated_at, sla_due_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9, ?10, ?11, ?12, ?13, ?14, 0, NULL, NULL, ?15, ?16, ?17, ?18, ?19)",
        params![
            signal_id,
            protocol_code,
            input.submit.territory_id,
            input.submit.facility_id,
            domain_code,
            input.submit.demand_nature,
            sphere,
            primary_auth_id,
            input.submit.severity,
            clean_summary.as_str(),
            ext_channel,
            ext_code,
            input.submit.location_verification_status,
            reporter_hash,
            trust_tier,
            score_x100,
            now_str,
            now_str,
            sla_due
        ],
    )?;

    for t in &targets {
        let st = initial_target_status(
            &t.raci_role,
            t.can_receive_direct_dispatch,
            t.activation_stage,
            1,
        );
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

    let intake_auth_unit_id = if profile.is_community_org {
        primary_auth_id.clone()
    } else {
        profile.entity_id.clone()
    };
    let intake_org_id = profile.is_community_org.then_some(profile.entity_id.as_str());
    let intake_summary = format!(
        "Relato mediado ({}) por '{}' ({})",
        entity_kind.as_str(),
        profile.name,
        profile.entity_id
    );
    let summary_sha = sha256_hex(clean_summary.as_str().as_bytes());
    tx.execute(
        "INSERT INTO authority_events (
            id, signal_id, authority_unit_id, community_org_id,
            event_kind, stage, summary, evidence_hash, verified_by_authority, created_at
        ) VALUES (?1, ?2, ?3, ?4, 'mediated_intake', 1, ?5, ?6, 0, ?7)",
        params![
            Uuid::new_v4().to_string(),
            signal_id,
            intake_auth_unit_id,
            intake_org_id,
            intake_summary,
            summary_sha,
            now_str
        ],
    )?;

    let eff_mun = if !input.mediated_municipality_id.trim().is_empty() {
        input.mediated_municipality_id.clone()
    } else {
        profile.municipality_id.clone()
    };
    let entry = append_event(
        &tx,
        "mediated_signal_created",
        &signal_id,
        &json!({
            "protocol_code": protocol_code,
            "territory_id": input.submit.territory_id,
            "policy_domain_code": domain_code,
            "demand_nature": input.submit.demand_nature,
            "federative_sphere": sphere,
            "primary_authority_unit_id": primary_auth_id,
            "severity": input.submit.severity,
            "summary_hash": summary_sha,
            "trust_tier": trust_tier,
            "mediated_entity_id": profile.entity_id,
            "mediated_entity_kind": entity_kind.as_str(),
            "mediated_municipality_id": eff_mun,
            "actor_pubkey_hex": input.actor_pubkey_hex,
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
        reporter_pep_declared: false,
    })
}

pub fn submit_signal(
    conn: &mut Connection,
    input: &SubmitSignalInput,
    cfg: Option<AlgedoniaConfig>,
) -> StoreResult<SignalReceiptOut> {
    let cfg = cfg.unwrap_or_default();
    let clean_summary = sanitize_signal_text(&input.summary)?;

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

    let tx = conn.transaction()?;

    let (domain_code, sphere, managing_auth_id) = infer_dimensions_from_facility(
        &tx,
        input.facility_id.as_deref(),
        input.policy_domain_code.as_deref(),
        input.federative_sphere.as_deref(),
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

    let burst = is_burst_anomaly(
        &tx,
        &input.territory_id,
        &domain_code,
        &input.reporter_pseudonym_hash,
        now,
        cfg,
    )?;
    let trust_tier = if burst { "flagged_anomaly" } else { "logged" };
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

    tx.execute(
        "INSERT INTO algedonic_signals (
            id, protocol_code, territory_id, facility_id,
            policy_domain_code, demand_nature, federative_sphere,
            primary_authority_unit_id, current_escalation_stage,
            severity, summary, external_protocol_channel, external_protocol_code,
            location_verification_status, reporter_pseudonym_hash, reporter_pep_declared,
            author_corroborate_nullifier, author_attest_nullifier, trust_tier,
            algedonic_score_x100, created_at, updated_at, sla_due_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)",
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
            author_corr_nullifier,
            author_att_nullifier,
            trust_tier,
            score_x100,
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
            "trust_tier": trust_tier,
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
    })
}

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
    }
    let sig: Option<CorroborateSignalRow> = tx
        .query_row(
            "SELECT protocol_code, severity, trust_tier, primary_authority_unit_id,
                    current_escalation_stage, reporter_pseudonym_hash, territory_id, summary,
                    author_corroborate_nullifier, reporter_pep_declared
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
    let new_tier =
        evaluate_next_trust_tier(&current_tier, cit_cnt, eval_org_cnt, new_score_x100, cfg);

    tx.execute(
        "UPDATE algedonic_signals SET trust_tier = ?1, algedonic_score_x100 = ?2, updated_at = ?3 WHERE id = ?4",
        params![new_tier, new_score_x100, now_str, signal_id],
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
    })
}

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

pub(crate) fn activate_escalation_stage(
    conn: &Connection,
    signal_id: &str,
    new_stage: i64,
    now_str: &str,
) -> StoreResult<Vec<String>> {
    conn.execute(
        "UPDATE signal_authority_targets
         SET status = 'active', updated_at = ?1
         WHERE signal_id = ?2 AND activation_stage <= ?3 AND status = 'planned'",
        params![now_str, signal_id, new_stage],
    )?;
    let mut stmt = conn.prepare(
        "SELECT authority_unit_id
         FROM signal_authority_targets
         WHERE signal_id = ?1
           AND activation_stage = ?2
           AND status IN ('active', 'reference_only')
         ORDER BY authority_unit_id ASC",
    )?;
    let units = stmt
        .query_map(params![signal_id, new_stage], |r| r.get(0))?
        .collect::<Result<Vec<String>, _>>()?;
    Ok(units)
}

/// Valida `evidence_hash` em respostas substantivas de autoridades (`64` hex SHA-256 != `sha256(summary)`).
pub fn validate_substantive_evidence_hash(
    evidence_hash: Option<&str>,
    clean_summary: &str,
) -> StoreResult<Option<String>> {
    let Some(raw) = evidence_hash.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let norm = raw.to_ascii_lowercase();
    if norm.len() != 64 || !norm.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(StoreError::BadRequest(String::from(
            "evidence_hash deve conter exatamente 64 caracteres hexadecimais (SHA-256).",
        )));
    }
    let summary_digest = sha256_hex(clean_summary.as_bytes());
    if norm == summary_digest {
        return Err(StoreError::BadRequest(String::from(
            "evidence_hash não pode repetir sha256(summary); informe o hash do ato ou anexo comprobatório.",
        )));
    }
    Ok(Some(norm))
}

pub fn record_authority_response(
    conn: &mut Connection,
    signal_id: &str,
    authority_unit_id: &str,
    summary_raw: &str,
    evidence_hash: Option<&str>,
    verified_by_authority: bool,
) -> StoreResult<LedgerEntryOut> {
    let clean_summary = sanitize_signal_text(summary_raw)?;
    let norm_ev_owned = validate_substantive_evidence_hash(evidence_hash, clean_summary.as_str())?;
    let norm_ev = norm_ev_owned.as_deref();
    let tx = conn.transaction()?;

    let sig: Option<(i64, String, String)> = tx
        .query_row(
            "SELECT current_escalation_stage, trust_tier, primary_authority_unit_id
             FROM algedonic_signals WHERE id = ?1",
            [signal_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((stage, current_tier, primary_auth_id)) = sig else {
        return Err(StoreError::NotFound(format!(
            "Sinal inexistente: {signal_id}"
        )));
    };

    // Guarda de repositório para `verified_by_authority` (`DEC-048`):
    // exige autoridade existente e ativa; se `verified_by_authority == true`,
    // exige vínculo legítimo ao sinal (primária ou target RACI).
    let auth_active: Option<i64> = tx
        .query_row(
            "SELECT active FROM authority_units WHERE id = ?1",
            [authority_unit_id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(active_flag) = auth_active else {
        return Err(StoreError::NotFound(format!(
            "Autoridade inexistente: {authority_unit_id}"
        )));
    };
    if active_flag == 0 {
        return Err(StoreError::BadRequest(format!(
            "Autoridade '{authority_unit_id}' está inativa."
        )));
    }
    if verified_by_authority && authority_unit_id != primary_auth_id {
        let is_target: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM signal_authority_targets
                WHERE signal_id = ?1 AND authority_unit_id = ?2
             )",
            params![signal_id, authority_unit_id],
            |r| r.get::<_, i64>(0),
        )? != 0;
        if !is_target {
            return Err(StoreError::Auth {
                status: 403,
                message: format!(
                    "Autoridade '{authority_unit_id}' não está vinculada ao sinal '{signal_id}' para registrar verified_by_authority=true."
                ),
            });
        }
    }

    ensure_valid_transition(
        &current_tier,
        SignalTransitionAction::AuthorityResponse,
        false,
        false,
    )?;

    let response_kind = if norm_ev.is_some() {
        "substantive_response"
    } else {
        "protocol_only"
    };

    let now = Utc::now();
    let now_str = now.format("%Y-%m-%dT%H:%M:%S+00:00").to_string();
    let review_sla_due = (now + Duration::days(RESPONSE_REVIEW_SLA_DAYS))
        .format("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string();
    let event_id = Uuid::new_v4().to_string();

    tx.execute(
        "INSERT INTO authority_events (
            id, signal_id, authority_unit_id, community_org_id,
            event_kind, stage, summary, evidence_hash, verified_by_authority, response_kind, created_at
        ) VALUES (?1, ?2, ?3, NULL, 'authority_response', ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            event_id,
            signal_id,
            authority_unit_id,
            stage,
            clean_summary.as_str(),
            norm_ev,
            if verified_by_authority { 1 } else { 0 },
            response_kind,
            now_str
        ],
    )?;

    let (ledger_event_type, resulting_tier) = if response_kind == "substantive_response" {
        tx.execute(
            "UPDATE signal_authority_targets
             SET status = 'responded', updated_at = ?1
             WHERE signal_id = ?2 AND authority_unit_id = ?3 AND status IN ('active', 'notified')",
            params![now_str, signal_id, authority_unit_id],
        )?;

        tx.execute(
            "UPDATE algedonic_signals
             SET trust_tier = 'response_under_review', sla_due_at = ?1, updated_at = ?2
             WHERE id = ?3",
            params![review_sla_due, now_str, signal_id],
        )?;
        ("authority_response_recorded", "response_under_review")
    } else {
        ("authority_protocol_ack_recorded", current_tier.as_str())
    };

    let entry = append_event(
        &tx,
        ledger_event_type,
        signal_id,
        &json!({
            "authority_event_id": event_id,
            "authority_unit_id": authority_unit_id,
            "stage": stage,
            "response_kind": response_kind,
            "evidence_hash": norm_ev,
            "verified_by_authority": verified_by_authority,
            "previous_tier": current_tier,
            "trust_tier": resulting_tier,
        }),
        Some(&now_str),
    )?;
    tx.commit()?;
    Ok(entry)
}

#[allow(clippy::too_many_arguments)]
fn apply_community_contest(
    tx: &Connection,
    signal_id: &str,
    current_stage: i64,
    community_org_id: Option<&str>,
    contested_authority_id: &str,
    clean_summary: &str,
    evidence_hash: Option<&str>,
    quorum_kind: &str,
    quorum_count: usize,
    actor_pep_declared: bool,
    pep_quorum_count: usize,
    now_str: &str,
) -> StoreResult<LedgerEntryOut> {
    let next_stage = (current_stage + 1).min(4);
    let event_id = Uuid::new_v4().to_string();

    tx.execute(
        "UPDATE signal_authority_targets SET status = 'contested', updated_at = ?1
         WHERE signal_id = ?2 AND authority_unit_id = ?3",
        params![now_str, signal_id, contested_authority_id],
    )?;

    let activated_units = activate_escalation_stage(tx, signal_id, next_stage, now_str)?;

    tx.execute(
        "INSERT INTO authority_events (
            id, signal_id, authority_unit_id, community_org_id,
            event_kind, stage, summary, evidence_hash, verified_by_authority, created_at
        ) VALUES (?1, ?2, ?3, ?4, 'response_contested_by_community', ?5, ?6, ?7, 0, ?8)",
        params![
            event_id,
            signal_id,
            contested_authority_id,
            community_org_id,
            next_stage,
            clean_summary,
            evidence_hash,
            now_str
        ],
    )?;

    tx.execute(
        "UPDATE algedonic_signals SET trust_tier = 'escalated', current_escalation_stage = ?1, updated_at = ?2 WHERE id = ?3",
        params![next_stage, now_str, signal_id],
    )?;

    if let Ok(Some((tid, pcode, sev))) = tx
        .query_row(
            "SELECT territory_id, protocol_code, severity FROM algedonic_signals WHERE id = ?1",
            [signal_id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)),
        )
        .optional()
    {
        let dedup_seed = format!("sig|{signal_id}|escalated|stage{next_stage}");
        let title = format!("Resposta contestada · {pcode} (Estágio {next_stage})");
        let _ = crate::notifications_repo::record_algedonic_notification(
            tx,
            &crate::notifications_repo::NewAlgedonicNotification {
                dedup_seed: &dedup_seed,
                territory_id: Some(&tid),
                category: "signal_lifecycle",
                polarity: "pain",
                severity: sev.max(4),
                title: &title,
                summary: clean_summary,
                source_code: Some("algedonia_signals"),
                entity_type: Some("signal"),
                entity_id: Some(signal_id),
                payload_sha256: evidence_hash,
                metadata_json: "{}",
                created_at: now_str,
            },
        );
    }

    append_event(
        tx,
        "response_contested_and_escalated",
        signal_id,
        &json!({
            "authority_event_id": event_id,
            "community_org_id": community_org_id,
            "contested_authority_id": contested_authority_id,
            "previous_stage": current_stage,
            "new_stage": next_stage,
            "activated_authority_units": activated_units,
            "evidence_hash": evidence_hash,
            "quorum_kind": quorum_kind,
            "quorum_count": quorum_count,
            "actor_pep_declared": actor_pep_declared,
            "pep_quorum_count": pep_quorum_count,
            "delta_status_zero": true,
        }),
        Some(now_str),
    )
}

#[allow(clippy::too_many_arguments)]
fn apply_community_resolution_confirm(
    tx: &Connection,
    signal_id: &str,
    stage: i64,
    primary_auth_id: &str,
    community_org_id: Option<&str>,
    clean_summary: &str,
    evidence_hash: Option<&str>,
    quorum_kind: &str,
    quorum_count: usize,
    actor_pep_declared: bool,
    pep_quorum_count: usize,
    now_str: &str,
) -> StoreResult<LedgerEntryOut> {
    let event_id = Uuid::new_v4().to_string();

    tx.execute(
        "INSERT INTO authority_events (
            id, signal_id, authority_unit_id, community_org_id,
            event_kind, stage, summary, evidence_hash, verified_by_authority, created_at
        ) VALUES (?1, ?2, ?3, ?4, 'community_resolution_confirmed', ?5, ?6, ?7, 0, ?8)",
        params![
            event_id,
            signal_id,
            primary_auth_id,
            community_org_id,
            stage,
            clean_summary,
            evidence_hash,
            now_str
        ],
    )?;

    tx.execute(
        "UPDATE algedonic_signals SET trust_tier = 'resolved_confirmed', updated_at = ?1 WHERE id = ?2",
        params![now_str, signal_id],
    )?;

    if let Ok(Some((tid, pcode))) = tx
        .query_row(
            "SELECT territory_id, protocol_code FROM algedonic_signals WHERE id = ?1",
            [signal_id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()
    {
        let dedup_seed = format!("sig|{signal_id}|resolved_confirmed");
        let title = format!("Resolução comunitária confirmada · {pcode}");
        let _ = crate::notifications_repo::record_algedonic_notification(
            tx,
            &crate::notifications_repo::NewAlgedonicNotification {
                dedup_seed: &dedup_seed,
                territory_id: Some(&tid),
                category: "signal_lifecycle",
                polarity: "pleasure",
                severity: 3,
                title: &title,
                summary: clean_summary,
                source_code: Some("algedonia_signals"),
                entity_type: Some("signal"),
                entity_id: Some(signal_id),
                payload_sha256: evidence_hash,
                metadata_json: "{}",
                created_at: now_str,
            },
        );
    }

    append_event(
        tx,
        "community_resolution_confirmed",
        signal_id,
        &json!({
            "authority_event_id": event_id,
            "community_org_id": community_org_id,
            "stage": stage,
            "evidence_hash": evidence_hash,
            "trust_tier": "resolved_confirmed",
            "quorum_kind": quorum_kind,
            "quorum_count": quorum_count,
            "actor_pep_declared": actor_pep_declared,
            "pep_quorum_count": pep_quorum_count,
            "delta_status_zero": true,
        }),
        Some(now_str),
    )
}

pub fn contest_authority_response(
    conn: &mut Connection,
    signal_id: &str,
    community_org_id: &str,
    contested_authority_id: &str,
    summary_raw: &str,
    evidence_hash: Option<&str>,
) -> StoreResult<LedgerEntryOut> {
    let clean_summary = sanitize_signal_text(summary_raw)?;
    let tx = conn.transaction()?;

    ensure_verified_active_osc(&tx, community_org_id)?;

    let sig: Option<(i64, String)> = tx
        .query_row(
            "SELECT current_escalation_stage, trust_tier FROM algedonic_signals WHERE id = ?1",
            [signal_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((current_stage, current_tier)) = sig else {
        return Err(StoreError::NotFound(format!(
            "Sinal inexistente: {signal_id}"
        )));
    };

    ensure_valid_transition(
        &current_tier,
        SignalTransitionAction::ContestResponse,
        false,
        false,
    )?;

    // Reconcilia testemunho da OSC via kernel CRDT cross_witness_reconcile
    let subject = sha256(signal_id.as_bytes());
    let witness = SignedWitness {
        issuer: sha256(community_org_id.as_bytes()),
        subject,
        epoch: current_stage.max(1) as u64,
        conductance_millionths: 0,
        digest: sha256(
            format!(
                "contest|{}|{}",
                clean_summary.as_str(),
                evidence_hash.unwrap_or("")
            )
            .as_bytes(),
        ),
    };
    let refs = [(&witness, ExilePhase::Active)];
    cross_witness_reconcile(&subject, witness.epoch, &refs)
        .map_err(|e| StoreError::Conflict(format!("Falha CRDT cross_witness_reconcile: {e:?}")))?;

    let now_str = utc_now_iso();
    let entry = apply_community_contest(
        &tx,
        signal_id,
        current_stage,
        Some(community_org_id),
        contested_authority_id,
        clean_summary.as_str(),
        evidence_hash,
        "verified_real_osc",
        1,
        false,
        0,
        &now_str,
    )?;
    tx.commit()?;
    Ok(entry)
}

pub fn escalate_overdue_signal(
    conn: &mut Connection,
    signal_id: &str,
    summary_raw: &str,
) -> StoreResult<LedgerEntryOut> {
    let clean_summary = sanitize_signal_text(summary_raw)?;
    let tx = conn.transaction()?;

    let sig: Option<(i64, String, String, String, i64, Option<String>)> = tx
        .query_row(
            "SELECT current_escalation_stage, primary_authority_unit_id, trust_tier,
                    policy_domain_code, severity, sla_due_at
             FROM algedonic_signals WHERE id = ?1",
            [signal_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .optional()?;
    let Some((current_stage, primary_auth_id, current_tier, domain_code, severity, sla_due_at)) =
        sig
    else {
        return Err(StoreError::NotFound(format!(
            "Sinal inexistente: {signal_id}"
        )));
    };

    let now = Utc::now();
    let (sla_overdue, mut vital_halt) =
        assess_signal_vital_halt(&domain_code, severity, sla_due_at.as_deref(), now);
    let inst_claims = load_signal_institutional_claims_sqlite(&tx, signal_id)?;
    let is_mediated_origin: bool = tx.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM audit_ledger
            WHERE entity_id = ?1 AND event_type = 'mediated_signal_created'
         )",
        [signal_id],
        |r| r.get::<_, i64>(0),
    )? != 0;
    if is_mediated_origin || current_tier == "mediated_institutional" || inst_claims.len() >= 2 {
        let cit_cnt: i64 = tx.query_row(
            "SELECT COUNT(*) FROM signal_corroborations
             WHERE signal_id = ?1 AND corroborator_type = 'citizen'",
            [signal_id],
            |r| r.get(0),
        )?;
        let elig =
            evaluate_mediated_halt_eligibility(&inst_claims, cit_cnt, AlgedoniaConfig::default());
        let needs_collusion_block = current_tier == "mediated_institutional"
            || (is_mediated_origin && !elig.has_citizen_or_external_corroboration)
            || (elig.suas_ct_same_municipality_collusion_blocked
                && !elig.has_citizen_or_external_corroboration);
        if needs_collusion_block {
            vital_halt = false;
            if elig.suas_ct_same_municipality_collusion_blocked && !sla_overdue {
                return Err(StoreError::Conflict(String::from(
                    "Guarda anti-colusão (DEC-033): SUAS e Conselho Tutelar do mesmo município não contam como fontes independentes para Parada Algedônica sem corroboração cidadã ou externa.",
                )));
            }
        }
    }
    ensure_valid_transition(
        &current_tier,
        SignalTransitionAction::EscalateOverdue,
        sla_overdue,
        vital_halt,
    )?;

    let next_stage = (current_stage + 1).min(4);
    let now_str = now.format("%Y-%m-%dT%H:%M:%S+00:00").to_string();
    let event_id = Uuid::new_v4().to_string();

    tx.execute(
        "UPDATE signal_authority_targets SET status = 'overdue', updated_at = ?1
         WHERE signal_id = ?2 AND activation_stage = ?3 AND status IN ('active', 'notified')",
        params![now_str, signal_id, current_stage],
    )?;

    let activated_units = activate_escalation_stage(&tx, signal_id, next_stage, &now_str)?;

    tx.execute(
        "INSERT INTO authority_events (
            id, signal_id, authority_unit_id, community_org_id,
            event_kind, stage, summary, evidence_hash, verified_by_authority, created_at
        ) VALUES (?1, ?2, ?3, NULL, 'escalated', ?4, ?5, NULL, 0, ?6)",
        params![
            event_id,
            signal_id,
            primary_auth_id,
            next_stage,
            clean_summary.as_str(),
            now_str
        ],
    )?;

    tx.execute(
        "UPDATE algedonic_signals SET trust_tier = 'escalated', current_escalation_stage = ?1, updated_at = ?2 WHERE id = ?3",
        params![next_stage, now_str, signal_id],
    )?;

    if let Ok(Some((tid, pcode))) = tx
        .query_row(
            "SELECT territory_id, protocol_code FROM algedonic_signals WHERE id = ?1",
            [signal_id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()
    {
        let dedup_seed = format!("sig|{signal_id}|escalated|stage{next_stage}");
        let title = format!("Sinal escalonado por prazo/SLA · {pcode} (Estágio {next_stage})");
        let _ = crate::notifications_repo::record_algedonic_notification(
            &tx,
            &crate::notifications_repo::NewAlgedonicNotification {
                dedup_seed: &dedup_seed,
                territory_id: Some(&tid),
                category: "signal_lifecycle",
                polarity: "pain",
                severity: severity.max(4),
                title: &title,
                summary: clean_summary.as_str(),
                source_code: Some("algedonia_signals"),
                entity_type: Some("signal"),
                entity_id: Some(signal_id),
                payload_sha256: None,
                metadata_json: "{}",
                created_at: &now_str,
            },
        );
    }

    let entry = append_event(
        &tx,
        "signal_escalated",
        signal_id,
        &json!({
            "authority_event_id": event_id,
            "previous_stage": current_stage,
            "new_stage": next_stage,
            "activated_authority_units": activated_units,
            "sla_overdue": sla_overdue,
            "vital_halt": vital_halt,
        }),
        Some(&now_str),
    )?;
    tx.commit()?;
    Ok(entry)
}

pub fn confirm_community_resolution(
    conn: &mut Connection,
    signal_id: &str,
    community_org_id: &str,
    summary_raw: &str,
    evidence_hash: Option<&str>,
) -> StoreResult<LedgerEntryOut> {
    let clean_summary = sanitize_signal_text(summary_raw)?;
    let tx = conn.transaction()?;

    ensure_verified_active_osc(&tx, community_org_id)?;

    let sig: Option<(i64, String, String)> = tx
        .query_row(
            "SELECT current_escalation_stage, primary_authority_unit_id, trust_tier
             FROM algedonic_signals WHERE id = ?1",
            [signal_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((stage, primary_auth_id, current_tier)) = sig else {
        return Err(StoreError::NotFound(format!(
            "Sinal inexistente: {signal_id}"
        )));
    };

    ensure_valid_transition(
        &current_tier,
        SignalTransitionAction::ConfirmResolution,
        false,
        false,
    )?;

    let subject = sha256(signal_id.as_bytes());
    let witness = SignedWitness {
        issuer: sha256(community_org_id.as_bytes()),
        subject,
        epoch: stage.max(1) as u64,
        conductance_millionths: SCALE,
        digest: sha256(
            format!(
                "confirm_resolution|{}|{}",
                clean_summary.as_str(),
                evidence_hash.unwrap_or("")
            )
            .as_bytes(),
        ),
    };
    let refs = [(&witness, ExilePhase::Active)];
    cross_witness_reconcile(&subject, witness.epoch, &refs)
        .map_err(|e| StoreError::Conflict(format!("Falha CRDT cross_witness_reconcile: {e:?}")))?;

    let now_str = utc_now_iso();
    let entry = apply_community_resolution_confirm(
        &tx,
        signal_id,
        stage,
        &primary_auth_id,
        Some(community_org_id),
        clean_summary.as_str(),
        evidence_hash,
        "verified_real_osc",
        1,
        false,
        0,
        &now_str,
    )?;
    tx.commit()?;
    Ok(entry)
}

#[derive(Debug, Clone, Default)]
pub struct CommunityAttestationInput {
    pub signal_id: String,
    pub action_kind: String, // "contest" | "confirm_resolution"
    pub contested_authority_id: Option<String>,
    pub actor_pubkey_hex: String,
    pub actor_signature_hex: String,
    pub summary: String,
    pub evidence_hash: Option<String>,
    pub action_nullifier: Option<String>,
    pub actor_pep_declared: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommunityAttestationReceipt {
    pub attestation_id: String,
    pub signal_id: String,
    pub action_kind: String,
    pub quorum_count: usize,
    pub quorum_required: usize,
    pub transitioned: bool,
    pub new_trust_tier: String,
    pub equivocation_detected: bool,
    pub ledger_entry: Option<LedgerEntryOut>,
    #[serde(default)]
    pub actor_pep_declared: bool,
    #[serde(default)]
    pub pep_quorum_count: usize,
}

pub fn community_attestation_message(
    signal_id: &str,
    action_kind: &str,
    contested_authority_id: Option<&str>,
    summary_sha256: &str,
    evidence_hash: Option<&str>,
) -> String {
    format!(
        "capiba:witness:v1|{}|{}|{}|{}|{}",
        signal_id,
        action_kind,
        contested_authority_id.unwrap_or(""),
        summary_sha256,
        evidence_hash.unwrap_or("")
    )
}

/// Registra atestação cidadã assinada (Ed25519 strict) em `signal_community_attestations`
/// e reconcilia via `capiba_stoch::crdt::cross_witness_reconcile`.
///
/// Ao atingir `>= 3` chaves independentes válidas (e não-autor), transiciona o sinal
/// e registra `delta_status_zero: true` no `audit_ledger`. Se a mesma chave atestar
/// ações conflitantes para o mesmo sinal, emite `EquivocationCertificate`.
pub fn submit_community_attestation(
    conn: &mut Connection,
    input: &CommunityAttestationInput,
) -> StoreResult<CommunityAttestationReceipt> {
    if !matches!(input.action_kind.as_str(), "contest" | "confirm_resolution") {
        return Err(StoreError::BadRequest(String::from(
            "action_kind deve ser 'contest' ou 'confirm_resolution'.",
        )));
    }
    let clean_summary = sanitize_signal_text(&input.summary)?;
    let summary_sha = sha256_hex(clean_summary.as_str().as_bytes());
    let norm_pk = input.actor_pubkey_hex.trim().to_ascii_lowercase();
    let norm_sig = input.actor_signature_hex.trim().to_ascii_lowercase();
    let pk_arr: [u8; 32] = hex::decode(&norm_pk)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| StoreError::BadRequest(String::from("actor_pubkey_hex inválido.")))?;

    let msg = community_attestation_message(
        &input.signal_id,
        &input.action_kind,
        input.contested_authority_id.as_deref(),
        &summary_sha,
        input.evidence_hash.as_deref(),
    );
    if !verify_ed25519_strict_hex(&norm_pk, msg.as_bytes(), &norm_sig) {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Assinatura Ed25519 da testemunha cidadã inválida."),
        });
    }

    let tx = conn.transaction()?;

    let sig: Option<(i64, String, String, String, String, Option<String>)> = tx
        .query_row(
            "SELECT current_escalation_stage, trust_tier, primary_authority_unit_id,
                    territory_id, reporter_pseudonym_hash, author_attest_nullifier
             FROM algedonic_signals WHERE id = ?1",
            [&input.signal_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .optional()?;
    let Some((
        current_stage,
        current_tier,
        primary_auth_id,
        territory_id,
        reporter_hash,
        author_attest_nullifier,
    )) = sig
    else {
        return Err(StoreError::NotFound(format!(
            "Sinal inexistente: {}",
            input.signal_id
        )));
    };

    let norm_nullifier = input
        .action_nullifier
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if norm_pk == reporter_hash
        || sha256_hex(norm_pk.as_bytes()) == reporter_hash
        || (norm_nullifier.is_some() && norm_nullifier == author_attest_nullifier.as_deref())
    {
        return Err(StoreError::Conflict(String::from(
            "Auto-testemunho do autor original é proibido.",
        )));
    }

    let transition_action = if input.action_kind == "contest" {
        SignalTransitionAction::ContestResponse
    } else {
        SignalTransitionAction::ConfirmResolution
    };
    ensure_valid_transition(&current_tier, transition_action, false, false)?;

    let now_str = utc_now_iso();
    let att_id = Uuid::new_v4().to_string();
    tx.execute(
        "INSERT INTO signal_community_attestations (
            id, signal_id, action_kind, contested_authority_id,
            actor_pubkey_hex, actor_signature_hex, summary, evidence_hash,
            actor_pep_declared, action_nullifier, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            att_id,
            input.signal_id,
            input.action_kind,
            input.contested_authority_id,
            norm_pk,
            norm_sig,
            clean_summary.as_str(),
            input.evidence_hash,
            i64::from(input.actor_pep_declared),
            norm_nullifier,
            now_str
        ],
    )
    .map_err(|e| match e {
        rusqlite::Error::SqliteFailure(err, _)
            if err.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            StoreError::Conflict(String::from(
                "Este cidadão ou chave testemunha já atestou esta ação neste sinal.",
            ))
        }
        other => StoreError::Db(other),
    })?;

    // Carrega todas as atestações para reconciliação CRDT paraconsistente (detecta equivocação inclusive por action_nullifier!)
    type AttestReconcileRow = (String, String, String, String, Option<String>, Option<String>, bool);
    let mut stmt = tx.prepare(
        "SELECT id, action_kind, actor_pubkey_hex, summary, evidence_hash, action_nullifier, actor_pep_declared
         FROM signal_community_attestations
         WHERE signal_id = ?1
         ORDER BY created_at ASC, id ASC",
    )?;
    let all_rows: Vec<AttestReconcileRow> = stmt
        .query_map([&input.signal_id], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get::<_, i64>(6)? != 0,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);

    let subject = sha256(input.signal_id.as_bytes());
    let epoch = current_stage.max(1) as u64;
    let mut witnesses: Vec<(String, SignedWitness)> = Vec::with_capacity(all_rows.len());
    for (row_id, kind, pk_hex, sum, ev_h, row_nullif, _) in &all_rows {
        let Some(issuer_bytes) = witness_issuer_bytes(row_nullif.as_deref(), pk_hex) else {
            continue;
        };
        let cond = if kind == "confirm_resolution" {
            SCALE
        } else {
            0
        };
        let dig = sha256(
            format!("{kind}|{sum}|{}", ev_h.as_deref().unwrap_or("")).as_bytes(),
        );
        witnesses.push((
            row_id.clone(),
            SignedWitness {
                issuer: issuer_bytes,
                subject,
                epoch,
                conductance_millionths: cond,
                digest: dig,
            },
        ));
    }

    let refs: Vec<(&SignedWitness, ExilePhase)> = witnesses
        .iter()
        .map(|(_, w)| (w, ExilePhase::Active))
        .collect();
    let outcome = cross_witness_reconcile(&subject, epoch, &refs)
        .map_err(|e| StoreError::Conflict(format!("Falha CRDT cross_witness_reconcile: {e:?}")))?;

    let mut equivocating_issuers: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut equivocation_detected = false;
    if let WitnessOutcome::Conflicted { certificates, .. } = outcome {
        equivocation_detected = true;
        for cert in certificates {
            equivocating_issuers.insert(cert.issuer);
            let issuer_hex = hex::encode(cert.issuer);
            persist_equivocation_certificate(
                &tx,
                "signal",
                &input.signal_id,
                &territory_id,
                &format!("witness:{issuer_hex}:claim_a"),
                &format!("witness:{issuer_hex}:claim_b"),
                "citizen_witness_equivocation",
                &cert,
                &now_str,
            )?;
        }
    }

    let valid_for_action: BTreeSet<[u8; 32]> = all_rows
        .iter()
        .filter(|(_, kind, _, _, _, _, _)| kind == &input.action_kind)
        .filter_map(|(_, _, pk_hex, _, _, row_nullif, _)| {
            witness_issuer_bytes(row_nullif.as_deref(), pk_hex)
        })
        .filter(|issuer| !equivocating_issuers.contains(issuer))
        .collect();
    let pep_issuers: BTreeSet<[u8; 32]> = all_rows
        .iter()
        .filter(|(_, kind, _, _, _, _, is_pep)| kind == &input.action_kind && *is_pep)
        .filter_map(|(_, _, pk_hex, _, _, row_nullif, _)| {
            witness_issuer_bytes(row_nullif.as_deref(), pk_hex)
        })
        .filter(|issuer| !equivocating_issuers.contains(issuer))
        .collect();

    let quorum_count = valid_for_action.len();
    let pep_quorum_count = pep_issuers.len();
    let mut transitioned = false;
    let mut new_tier = current_tier;
    let mut ledger_entry = None;

    let current_issuer_bytes = witness_issuer_bytes(norm_nullifier, &norm_pk).unwrap_or(pk_arr);
    if !equivocating_issuers.contains(&current_issuer_bytes)
        && quorum_count >= COMMUNITY_QUORUM_THRESHOLD
    {
        transitioned = true;
        if input.action_kind == "contest" {
            let contested_auth = input
                .contested_authority_id
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&primary_auth_id);
            let entry = apply_community_contest(
                &tx,
                &input.signal_id,
                current_stage,
                None,
                contested_auth,
                clean_summary.as_str(),
                input.evidence_hash.as_deref(),
                "citizen_witness_quorum",
                quorum_count,
                input.actor_pep_declared,
                pep_quorum_count,
                &now_str,
            )?;
            new_tier = String::from("escalated");
            ledger_entry = Some(entry);
        } else {
            let entry = apply_community_resolution_confirm(
                &tx,
                &input.signal_id,
                current_stage,
                &primary_auth_id,
                None,
                clean_summary.as_str(),
                input.evidence_hash.as_deref(),
                "citizen_witness_quorum",
                quorum_count,
                input.actor_pep_declared,
                pep_quorum_count,
                &now_str,
            )?;
            new_tier = String::from("resolved_confirmed");
            ledger_entry = Some(entry);
        }
    }

    // Evita warning de variável não lida em BTreeMap importado
    let _ = BTreeMap::<String, ()>::new();

    tx.commit()?;

    Ok(CommunityAttestationReceipt {
        attestation_id: att_id,
        signal_id: input.signal_id.clone(),
        action_kind: input.action_kind.clone(),
        quorum_count,
        quorum_required: COMMUNITY_QUORUM_THRESHOLD,
        transitioned,
        new_trust_tier: new_tier,
        equivocation_detected,
        ledger_entry,
        actor_pep_declared: input.actor_pep_declared,
        pep_quorum_count,
    })
}

struct ValidatedReopenPrecheck {
    protocol_code: String,
    territory_id: String,
    current_stage: i64,
    resolved_at: String,
    clean_summary: String,
    norm_ev: String,
    cit_pk: Option<String>,
    cit_sig: Option<String>,
}

fn validate_reopen_preconditions_sqlite(
    conn: &Connection,
    input: &ReopenSignalInput,
    now: DateTime<Utc>,
) -> StoreResult<ValidatedReopenPrecheck> {
    let clean_summary = sanitize_signal_text(&input.summary)?;
    let norm_ev = validate_substantive_evidence_hash(
        Some(&input.evidence_hash),
        clean_summary.as_str(),
    )?
    .ok_or_else(|| {
        StoreError::BadRequest(String::from(
            "evidence_hash SHA-256 (64 hex) é obrigatório para reabrir sinal confirmado.",
        ))
    })?;

    let sig: Option<(String, String, i64, String, String, String, Option<String>)> = conn
        .query_row(
            "SELECT protocol_code, territory_id, current_escalation_stage, trust_tier,
                    updated_at, reporter_pseudonym_hash, author_attest_nullifier
             FROM algedonic_signals WHERE id = ?1",
            [&input.signal_id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )
        .optional()?;
    let Some((
        protocol_code,
        territory_id,
        current_stage,
        current_tier,
        sig_updated_at,
        reporter_hash,
        author_attest_nullifier,
    )) = sig
    else {
        return Err(StoreError::NotFound(format!(
            "Sinal inexistente: {}",
            input.signal_id
        )));
    };

    ensure_valid_transition(
        &current_tier,
        SignalTransitionAction::ReopenResolved,
        false,
        false,
    )?;

    let latest_confirm: Option<(String, Option<String>)> = conn
        .query_row(
            "SELECT created_at, evidence_hash
             FROM authority_events
             WHERE signal_id = ?1 AND event_kind = 'community_resolution_confirmed'
             ORDER BY created_at DESC, id DESC LIMIT 1",
            [&input.signal_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (resolved_at_str, prev_confirm_ev) = match latest_confirm {
        Some((ts, ev)) => (ts, ev),
        None => (sig_updated_at, None),
    };

    if let Some(ref prev_ev) = prev_confirm_ev
        && prev_ev.eq_ignore_ascii_case(&norm_ev)
    {
        return Err(StoreError::BadRequest(String::from(
            "Reabertura exige nova evidência (evidence_hash não pode repetir o hash da confirmação anterior).",
        )));
    }

    let cooldown = input
        .cooldown_secs
        .unwrap_or(DEFAULT_REOPEN_COOLDOWN_SECS)
        .max(0);
    if cooldown > 0 {
        let resolved_dt = DateTime::parse_from_rfc3339(&resolved_at_str)
            .map(|dt| dt.with_timezone(&Utc))
            .map_err(|_| {
                StoreError::Conflict(String::from(
                    "Timestamp de resolução inválido para cálculo de cooldown.",
                ))
            })?;
        let elapsed = (now - resolved_dt).num_seconds();
        if elapsed < cooldown {
            return Err(StoreError::Conflict(format!(
                "Cooldown de reabertura ainda vigente: decorridos {elapsed}s de {cooldown}s obrigatórios."
            )));
        }
    }

    let mut verified_citizen_pk_sig: Option<(String, String)> = None;
    if let Some(oid) = input.community_org_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        ensure_verified_active_osc(conn, oid)?;
    } else if let (Some(pk_raw), Some(sig_raw)) = (
        input.actor_pubkey_hex.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        input.actor_signature_hex.as_deref().map(str::trim).filter(|s| !s.is_empty()),
    ) {
        let norm_pk = pk_raw.to_ascii_lowercase();
        let norm_sig = sig_raw.to_ascii_lowercase();
        let summary_sha = sha256_hex(clean_summary.as_str().as_bytes());
        let msg = community_attestation_message(
            &input.signal_id,
            "reopen",
            None,
            &summary_sha,
            Some(&norm_ev),
        );
        if !verify_ed25519_strict_hex(&norm_pk, msg.as_bytes(), &norm_sig) {
            return Err(StoreError::Auth {
                status: 401,
                message: String::from("Assinatura Ed25519 da testemunha de reabertura inválida."),
            });
        }
        let norm_nullif = input.action_nullifier.as_deref().map(str::trim).filter(|s| !s.is_empty());
        if norm_pk == reporter_hash
            || sha256_hex(norm_pk.as_bytes()) == reporter_hash
            || (norm_nullif.is_some() && norm_nullif == author_attest_nullifier.as_deref())
        {
            return Err(StoreError::Conflict(String::from(
                "Auto-testemunho do autor original é proibido na reabertura.",
            )));
        }
        verified_citizen_pk_sig = Some((norm_pk, norm_sig));
    }

    Ok(ValidatedReopenPrecheck {
        protocol_code,
        territory_id,
        current_stage,
        resolved_at: resolved_at_str,
        clean_summary: clean_summary.as_str().to_owned(),
        norm_ev,
        cit_pk: verified_citizen_pk_sig.as_ref().map(|x| x.0.clone()),
        cit_sig: verified_citizen_pk_sig.map(|x| x.1),
    })
}

pub fn precheck_reopen_signal(
    conn: &Connection,
    input: &ReopenSignalInput,
) -> StoreResult<ReopenPrecheckOut> {
    let now = Utc::now();
    let ValidatedReopenPrecheck {
        protocol_code,
        territory_id,
        current_stage,
        resolved_at,
        cit_pk,
        ..
    } = validate_reopen_preconditions_sqlite(conn, input, now)?;

    let existing_reopen_attestations: usize = conn.query_row(
        "SELECT COUNT(*) FROM signal_community_attestations
         WHERE signal_id = ?1 AND action_kind = 'reopen'",
        [&input.signal_id],
        |r| r.get::<_, i64>(0),
    )? as usize;

    let can_transition_now = if input
        .community_org_id
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || cit_pk.is_none()
    {
        true
    } else {
        let norm_pk = cit_pk.as_deref().unwrap_or("");
        let already_exists: bool = conn.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM signal_community_attestations
                WHERE signal_id = ?1 AND action_kind = 'reopen' AND actor_pubkey_hex = ?2
             )",
            params![input.signal_id, norm_pk],
            |r| r.get::<_, i64>(0),
        )? != 0;
        if already_exists {
            return Err(StoreError::Conflict(String::from(
                "Este cidadão ou chave já atestou a reabertura deste sinal.",
            )));
        }
        existing_reopen_attestations + 1 >= COMMUNITY_QUORUM_THRESHOLD
    };

    Ok(ReopenPrecheckOut {
        signal_id: input.signal_id.clone(),
        protocol_code,
        territory_id,
        current_escalation_stage: current_stage,
        resolved_at,
        existing_reopen_attestations,
        can_transition_now,
    })
}

pub fn record_reopen_attestation_only(
    conn: &mut Connection,
    input: &ReopenSignalInput,
) -> StoreResult<ReopenSignalReceipt> {
    let now = Utc::now();
    let tx = conn.transaction()?;
    let ValidatedReopenPrecheck {
        clean_summary,
        norm_ev,
        cit_pk,
        cit_sig,
        ..
    } = validate_reopen_preconditions_sqlite(&tx, input, now)?;

    let (Some(norm_pk), Some(norm_sig)) = (cit_pk, cit_sig) else {
        return Err(StoreError::BadRequest(String::from(
            "Testemunho cidadão de reabertura exige actor_pubkey_hex e actor_signature_hex.",
        )));
    };
    let now_str = now.format("%Y-%m-%dT%H:%M:%S+00:00").to_string();
    let norm_nullif = input
        .action_nullifier
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    tx.execute(
        "INSERT INTO signal_community_attestations (
            id, signal_id, action_kind, contested_authority_id,
            actor_pubkey_hex, actor_signature_hex, summary, evidence_hash,
            actor_pep_declared, action_nullifier, created_at
         ) VALUES (?1, ?2, 'reopen', NULL, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            Uuid::new_v4().to_string(),
            input.signal_id,
            norm_pk,
            norm_sig,
            clean_summary,
            norm_ev,
            i64::from(input.actor_pep_declared),
            norm_nullif,
            now_str
        ],
    )
    .map_err(|e| match e {
        rusqlite::Error::SqliteFailure(err, _)
            if err.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            StoreError::Conflict(String::from(
                "Este cidadão ou chave já atestou a reabertura deste sinal.",
            ))
        }
        other => StoreError::Db(other),
    })?;

    let quorum_count = tx.query_row(
        "SELECT COUNT(*) FROM signal_community_attestations
         WHERE signal_id = ?1 AND action_kind = 'reopen'",
        [&input.signal_id],
        |r| r.get::<_, i64>(0),
    )? as usize;

    tx.commit()?;
    Ok(ReopenSignalReceipt {
        signal_id: input.signal_id.clone(),
        action_kind: String::from("reopen"),
        quorum_count,
        quorum_required: COMMUNITY_QUORUM_THRESHOLD,
        transitioned: false,
        new_trust_tier: String::from("resolved_confirmed"),
        reopen_log_seq: None,
        reopen_seal_hash: None,
        prior_control_seq: None,
        escrow_deposit: None,
        ledger_entry: None,
    })
}

pub fn commit_reopen_resolved_signal(
    conn: &mut Connection,
    input: &ReopenSignalInput,
    reopen_log_seq: u64,
    reopen_seal_hash: &str,
    prior_control_seq: u64,
    escrow_deposit: u64,
) -> StoreResult<ReopenSignalReceipt> {
    let now = Utc::now();
    let tx = conn.transaction()?;
    let ValidatedReopenPrecheck {
        protocol_code,
        territory_id,
        current_stage,
        clean_summary,
        norm_ev,
        cit_pk,
        cit_sig,
        ..
    } = validate_reopen_preconditions_sqlite(&tx, input, now)?;

    let now_str = now.format("%Y-%m-%dT%H:%M:%S+00:00").to_string();
    let new_sla_due = (now + Duration::days(RESPONSE_REVIEW_SLA_DAYS))
        .format("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string();

    let (quorum_kind, quorum_count) = if let Some(oid) = input
        .community_org_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = oid;
        ("verified_real_osc", 1usize)
    } else if let (Some(norm_pk), Some(norm_sig)) = (cit_pk, cit_sig) {
        let norm_nullif = input
            .action_nullifier
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        tx.execute(
            "INSERT INTO signal_community_attestations (
                id, signal_id, action_kind, contested_authority_id,
                actor_pubkey_hex, actor_signature_hex, summary, evidence_hash,
                actor_pep_declared, action_nullifier, created_at
             ) VALUES (?1, ?2, 'reopen', NULL, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                Uuid::new_v4().to_string(),
                input.signal_id,
                norm_pk,
                norm_sig,
                clean_summary,
                norm_ev,
                i64::from(input.actor_pep_declared),
                norm_nullif,
                now_str
            ],
        )
        .map_err(|e| match e {
            rusqlite::Error::SqliteFailure(err, _)
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                StoreError::Conflict(String::from(
                    "Este cidadão ou chave já atestou a reabertura deste sinal.",
                ))
            }
            other => StoreError::Db(other),
        })?;
        let cnt = tx.query_row(
            "SELECT COUNT(*) FROM signal_community_attestations
             WHERE signal_id = ?1 AND action_kind = 'reopen'",
            [&input.signal_id],
            |r| r.get::<_, i64>(0),
        )? as usize;
        if cnt < COMMUNITY_QUORUM_THRESHOLD {
            return Err(StoreError::Conflict(format!(
                "Quórum insuficiente para reabertura ({cnt}/{}).",
                COMMUNITY_QUORUM_THRESHOLD
            )));
        }
        ("citizen_witness_quorum", cnt)
    } else {
        ("operator_attested", 1usize)
    };

    let primary_auth_id: String = tx.query_row(
        "SELECT primary_authority_unit_id FROM algedonic_signals WHERE id = ?1",
        [&input.signal_id],
        |r| r.get(0),
    )?;

    let updated_rows = tx.execute(
        "UPDATE algedonic_signals
         SET trust_tier = 'reopened', sla_due_at = ?1, updated_at = ?2
         WHERE id = ?3 AND trust_tier = 'resolved_confirmed'",
        params![new_sla_due, now_str, input.signal_id],
    )?;
    if updated_rows == 0 {
        return Err(StoreError::Conflict(String::from(
            "Sinal não está mais em resolved_confirmed para reabertura.",
        )));
    }

    tx.execute(
        "UPDATE signal_authority_targets
         SET status = 'active', updated_at = ?1
         WHERE signal_id = ?2 AND activation_stage <= ?3 AND status = 'responded'",
        params![now_str, input.signal_id, current_stage],
    )?;

    let event_id = Uuid::new_v4().to_string();
    let org_opt = input
        .community_org_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    tx.execute(
        "INSERT INTO authority_events (
            id, signal_id, authority_unit_id, community_org_id,
            event_kind, stage, summary, evidence_hash, verified_by_authority, created_at
        ) VALUES (?1, ?2, ?3, ?4, 'signal_reopened', ?5, ?6, ?7, 0, ?8)",
        params![
            event_id,
            input.signal_id,
            primary_auth_id,
            org_opt,
            current_stage,
            clean_summary,
            norm_ev,
            now_str
        ],
    )?;

    let dedup_seed = format!(
        "sig|{}|reopened|log{reopen_log_seq}",
        input.signal_id
    );
    let title = format!("Sinal reaberto com nova evidência · {protocol_code}");
    let _ = crate::notifications_repo::record_algedonic_notification(
        &tx,
        &crate::notifications_repo::NewAlgedonicNotification {
            dedup_seed: &dedup_seed,
            territory_id: Some(&territory_id),
            category: "signal_lifecycle",
            polarity: "pain",
            severity: 4,
            title: &title,
            summary: &clean_summary,
            source_code: Some("algedonia_signals"),
            entity_type: Some("signal"),
            entity_id: Some(&input.signal_id),
            payload_sha256: Some(&norm_ev),
            metadata_json: "{}",
            created_at: &now_str,
        },
    );

    let entry = append_event(
        &tx,
        "signal_reopened",
        &input.signal_id,
        &json!({
            "authority_event_id": event_id,
            "community_org_id": org_opt,
            "stage": current_stage,
            "previous_tier": "resolved_confirmed",
            "trust_tier": "reopened",
            "evidence_hash": norm_ev,
            "quorum_kind": quorum_kind,
            "quorum_count": quorum_count,
            "reopen_log_seq": reopen_log_seq,
            "reopen_seal_hash": reopen_seal_hash,
            "prior_control_seq": prior_control_seq,
            "escrow_deposit": escrow_deposit,
        }),
        Some(&now_str),
    )?;
    tx.commit()?;

    Ok(ReopenSignalReceipt {
        signal_id: input.signal_id.clone(),
        action_kind: String::from("reopen"),
        quorum_count,
        quorum_required: if quorum_kind == "citizen_witness_quorum" {
            COMMUNITY_QUORUM_THRESHOLD
        } else {
            1
        },
        transitioned: true,
        new_trust_tier: String::from("reopened"),
        reopen_log_seq: Some(reopen_log_seq),
        reopen_seal_hash: Some(String::from(reopen_seal_hash)),
        prior_control_seq: Some(prior_control_seq),
        escrow_deposit: Some(escrow_deposit),
        ledger_entry: Some(entry),
    })
}

pub fn retract_signal(
    conn: &mut Connection,
    input: &RetractSignalInput,
) -> StoreResult<RetractSignalReceipt> {
    let clean_summary = sanitize_signal_text(&input.summary)?;
    let tx = conn.transaction()?;

    let sig: Option<(i64, String, String)> = tx
        .query_row(
            "SELECT current_escalation_stage, primary_authority_unit_id, trust_tier
             FROM algedonic_signals WHERE id = ?1",
            [&input.signal_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((stage, primary_auth_id, previous_tier)) = sig else {
        return Err(StoreError::NotFound(format!(
            "Sinal inexistente: {}",
            input.signal_id
        )));
    };
    if matches!(
        previous_tier.as_str(),
        "resolved_confirmed" | "retracted"
    ) {
        return Err(StoreError::Conflict(format!(
            "Retratação recusada no estado '{previous_tier}'."
        )));
    }

    let org_opt = input
        .community_org_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(oid) = org_opt {
        let prof = get_mediated_entity_profile(&tx, oid)?.ok_or_else(|| {
            StoreError::NotFound(format!("Entidade inexistente: {oid}"))
        })?;
        if prof.is_community_org {
            ensure_verified_active_osc(&tx, oid)?;
        }
    }

    let remaining_corroborations: i64 = if let Some(oid) = org_opt {
        tx.query_row(
            "SELECT COUNT(*) FROM signal_corroborations
             WHERE signal_id = ?1 AND COALESCE(community_org_id, '') != ?2",
            params![input.signal_id, oid],
            |r| r.get(0),
        )?
    } else {
        tx.query_row(
            "SELECT COUNT(*) FROM signal_corroborations WHERE signal_id = ?1",
            [&input.signal_id],
            |r| r.get(0),
        )?
    };

    let retracted_to_terminal = remaining_corroborations == 0;
    let new_trust_tier = if retracted_to_terminal {
        String::from("retracted")
    } else {
        previous_tier.clone()
    };

    let now_str = utc_now_iso();
    let event_id = Uuid::new_v4().to_string();
    let fk_org = match org_opt {
        Some(oid) => {
            let is_org: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM community_orgs WHERE id = ?1)",
                    [oid],
                    |r| r.get::<_, i64>(0),
                )?
                != 0;
            is_org.then_some(oid)
        }
        None => None,
    };

    tx.execute(
        "INSERT INTO authority_events (
            id, signal_id, authority_unit_id, community_org_id,
            event_kind, stage, summary, evidence_hash, verified_by_authority, created_at
        ) VALUES (?1, ?2, ?3, ?4, 'author_retracted', ?5, ?6, NULL, 0, ?7)",
        params![
            event_id,
            input.signal_id,
            primary_auth_id,
            fk_org,
            stage,
            clean_summary.as_str(),
            now_str
        ],
    )?;

    if retracted_to_terminal {
        tx.execute(
            "UPDATE algedonic_signals SET trust_tier = 'retracted', updated_at = ?1 WHERE id = ?2",
            params![now_str, input.signal_id],
        )?;
    } else {
        tx.execute(
            "UPDATE algedonic_signals SET updated_at = ?1 WHERE id = ?2",
            params![now_str, input.signal_id],
        )?;
    }

    let entry = append_event(
        &tx,
        "signal_retracted",
        &input.signal_id,
        &json!({
            "authority_event_id": event_id,
            "actor_kind": input.actor_kind,
            "community_org_id": org_opt,
            "actor_ref_hash": input.actor_ref_hash,
            "previous_tier": previous_tier,
            "trust_tier": new_trust_tier,
            "retracted_to_terminal": retracted_to_terminal,
            "remaining_corroborations": remaining_corroborations,
        }),
        Some(&now_str),
    )?;
    tx.commit()?;

    Ok(RetractSignalReceipt {
        signal_id: input.signal_id.clone(),
        previous_tier,
        new_trust_tier,
        retracted_to_terminal,
        remaining_corroborations,
        ledger_entry: entry,
    })
}

pub fn sweep_overdue_response_reviews(
    conn: &mut Connection,
    territory_id: Option<&str>,
    limit: usize,
) -> StoreResult<OverdueReviewSweepOut> {
    let now_str = utc_now_iso();
    let lim = i64::try_from(limit.clamp(1, 200)).unwrap_or(50);
    let ids: Vec<String> = if let Some(tid) = territory_id.map(str::trim).filter(|s| !s.is_empty()) {
        let sql = format!(
            "SELECT id FROM algedonic_signals
             WHERE territory_id IN ({TERRITORY_SUBTREE_SQL})
               AND trust_tier = 'response_under_review'
               AND sla_due_at IS NOT NULL
               AND sla_due_at < ?2
             ORDER BY sla_due_at ASC LIMIT ?3"
        );
        let mut stmt = conn.prepare(&sql)?;
        stmt.query_map(params![tid, now_str, lim], |r| r.get(0))?
            .collect::<Result<Vec<String>, _>>()?
    } else {
        let mut stmt = conn.prepare(
            "SELECT id FROM algedonic_signals
             WHERE trust_tier = 'response_under_review'
               AND sla_due_at IS NOT NULL
               AND sla_due_at < ?1
             ORDER BY sla_due_at ASC LIMIT ?2",
        )?;
        stmt.query_map(params![now_str, lim], |r| r.get(0))?
            .collect::<Result<Vec<String>, _>>()?
    };

    let mut escalated_signal_ids = Vec::with_capacity(ids.len());
    for sid in ids {
        if escalate_overdue_signal(
            conn,
            &sid,
            "Prazo de revisão comunitária expirado sem confirmação ou contestação em response_under_review.",
        )
        .is_ok()
        {
            escalated_signal_ids.push(sid);
        }
    }
    Ok(OverdueReviewSweepOut {
        swept_count: escalated_signal_ids.len(),
        escalated_signal_ids,
    })
}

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

    let count_sql = format!("SELECT COUNT(*) FROM algedonic_signals s{where_sql}");
    let total_count: i64 =
        conn.query_row(&count_sql, params_from_iter(bind.iter()), |r| r.get(0))?;

    let sql = format!(
        "{SIGNAL_SUMMARY_SELECT}{where_sql} ORDER BY s.algedonic_score_x100 DESC, s.created_at DESC, s.id ASC LIMIT ? OFFSET ?"
    );
    bind.push(rusqlite::types::Value::Integer(limit as i64));
    bind.push(rusqlite::types::Value::Integer(offset as i64));

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params_from_iter(bind.iter()), row_to_signal_summary)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok((rows, total_count))
}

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

#[cfg(test)]
mod tests {
    use super::{assess_signal_vital_halt, generate_protocol_code};
    use chrono::{Duration, Utc};
    use std::collections::HashSet;

    #[test]
    fn dec144_assess_signal_vital_halt_floors_severity4_remaining_3h() {
        let now = Utc::now();
        let sla_3h = (now + Duration::hours(3)).to_rfc3339();
        let (sla_overdue, halt_triggered) =
            assess_signal_vital_halt("saude", 4, Some(&sla_3h), now);
        assert!(!sla_overdue);
        assert!(
            halt_triggered,
            "severity 4 vital signal with 3h remaining SLA must still trigger vital_halt"
        );
    }

    #[test]
    fn generate_protocol_code_has_at_least_48_bits_entropy_and_prefix() {
        let now = Utc::now();
        let mut seen = HashSet::with_capacity(2_000);
        for _ in 0..2_000 {
            let code = generate_protocol_code(now);
            let parts: Vec<&str> = code.split('-').collect();
            assert_eq!(parts.len(), 3);
            assert_eq!(parts[0], "CAP");
            assert_eq!(parts[1].len(), 4);
            assert_eq!(parts[2].len(), 12);
            assert!(parts[2].chars().all(|c| c.is_ascii_hexdigit()));
            assert!(seen.insert(code));
        }
    }
}
