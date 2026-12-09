//! Algedonic state transitions, authority responses, community attestations, escalation, and SLA sweeps.

#[cfg(feature = "sqlite")]
use std::collections::{BTreeMap, BTreeSet};

#[cfg(feature = "sqlite")]
use capiba_core::algedonia::{
    AlgedoniaConfig, RESPONSE_REVIEW_SLA_DAYS,
    evaluate_mediated_halt_eligibility,
};
#[cfg(feature = "sqlite")]
use capiba_core::civic_stoch::{
    ExilePhase, SignedWitness, WitnessOutcome, cross_witness_reconcile,
};
#[cfg(feature = "sqlite")]
use capiba_core::privacy::sanitize_signal_text;
#[cfg(feature = "sqlite")]
use capiba_core::reputation::SCALE;
#[cfg(feature = "sqlite")]
use capiba_core::sha256::sha256;
use capiba_core::sha256::sha256_hex;
#[cfg(feature = "sqlite")]
use chrono::{Duration, Utc};
#[cfg(feature = "sqlite")]
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
#[cfg(feature = "sqlite")]
use serde_json::json;
#[cfg(feature = "sqlite")]
use uuid::Uuid;

#[cfg(feature = "sqlite")]
use super::{
    COMMUNITY_QUORUM_THRESHOLD, SignalTransitionAction, assess_signal_vital_halt,
    ensure_valid_transition, load_signal_institutional_claims_sqlite, witness_issuer_bytes,
};
#[cfg(feature = "sqlite")]
use crate::capital_repo::persist_equivocation_certificate;
use crate::error::{StoreError, StoreResult};
use crate::ledger_repo::LedgerEntryOut;
#[cfg(feature = "sqlite")]
use crate::ledger_repo::{append_event, utc_now_iso};
#[cfg(feature = "sqlite")]
use crate::pqc::verify_ed25519_strict_hex;
#[cfg(feature = "sqlite")]
use crate::routing_repo::TERRITORY_SUBTREE_SQL;
#[cfg(feature = "sqlite")]
use crate::territory_repo::ensure_verified_active_osc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverdueReviewSweepOut {
    pub swept_count: usize,
    pub escalated_signal_ids: Vec<String>,
}


#[cfg(feature = "sqlite")]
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

/// Validates `evidence_hash` on substantive authority responses (`64` hex SHA-256 != `sha256(summary)`).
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

#[cfg(feature = "sqlite")]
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

    // Repository guard for `verified_by_authority` (`DEC-048`):
    // requires an existing, active authority; if `verified_by_authority == true`,
    // requires a legitimate link to the signal (primary or RACI target).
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

    if let Some(ev_hash) = norm_ev {
        let dup_ev: i64 = tx.query_row(
            "SELECT COUNT(*) FROM authority_events
             WHERE authority_unit_id = ?1
               AND signal_id != ?2
               AND event_kind = 'authority_response'
               AND response_kind = 'substantive_response'
               AND evidence_hash IS NOT NULL
               AND LOWER(evidence_hash) = ?3",
            params![authority_unit_id, signal_id, ev_hash],
            |r| r.get(0),
        )?;
        if dup_ev > 0 {
            return Err(StoreError::Conflict(String::from(
                "evidence_hash já utilizado por esta autoridade em outro sinal; informe comprovação específica para este protocolo (anti-boilerplate Decisão 2-A).",
            )));
        }
        let dup_sum: i64 = tx.query_row(
            "SELECT COUNT(*) FROM authority_events
             WHERE authority_unit_id = ?1
               AND signal_id != ?2
               AND event_kind = 'authority_response'
               AND response_kind = 'substantive_response'
               AND LOWER(TRIM(summary)) = LOWER(TRIM(?3))",
            params![authority_unit_id, signal_id, clean_summary.as_str()],
            |r| r.get(0),
        )?;
        if dup_sum > 0 {
            return Err(StoreError::Conflict(String::from(
                "Resposta substantiva repete texto idêntico de outro protocolo desta autoridade (anti-boilerplate Decisão 2-A).",
            )));
        }
    }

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
#[cfg(feature = "sqlite")]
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
#[cfg(feature = "sqlite")]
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

#[cfg(feature = "sqlite")]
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

#[cfg(feature = "sqlite")]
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
        if elig.suas_ct_same_municipality_collusion_blocked
            && !elig.has_citizen_or_external_corroboration
        {
            vital_halt = false;
            if !sla_overdue {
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

#[cfg(feature = "sqlite")]
pub fn confirm_community_resolution(
    conn: &mut Connection,
    signal_id: &str,
    community_org_id: &str,
    summary_raw: &str,
    evidence_hash: Option<&str>,
) -> StoreResult<LedgerEntryOut> {
    let clean_summary = sanitize_signal_text(summary_raw)?;
    let norm_ev = validate_substantive_evidence_hash(evidence_hash, clean_summary.as_str())?
        .ok_or_else(|| {
            StoreError::BadRequest(String::from(
                "evidence_hash SHA-256 (64 hex) distinto é obrigatório para confirmar resolução (Decisão 2-A).",
            ))
        })?;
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

    let dup_auth_or_confirm_ev: i64 = tx.query_row(
        "SELECT COUNT(*) FROM authority_events
         WHERE signal_id = ?1
           AND event_kind IN ('authority_response', 'community_resolution_confirmed')
           AND evidence_hash IS NOT NULL
           AND LOWER(evidence_hash) = ?2",
        params![signal_id, norm_ev],
        |r| r.get(0),
    )?;
    if dup_auth_or_confirm_ev > 0 {
        return Err(StoreError::Conflict(String::from(
            "evidence_hash de confirmação deve ser distinto da resposta da autoridade e de confirmações anteriores (Decisão 2-A).",
        )));
    }
    let dup_citizen_ev: i64 = tx.query_row(
        "SELECT COUNT(*) FROM signal_community_attestations
         WHERE signal_id = ?1
           AND action_kind = 'confirm_resolution'
           AND evidence_hash IS NOT NULL
           AND LOWER(evidence_hash) = ?2",
        params![signal_id, norm_ev],
        |r| r.get(0),
    )?;
    if dup_citizen_ev > 0 {
        return Err(StoreError::Conflict(String::from(
            "evidence_hash já utilizado em confirmação anterior neste sinal (Decisão 2-A).",
        )));
    }
    let mut prior_osc_ids: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut pending_stmt = tx.prepare(
        "SELECT payload_json FROM audit_ledger
         WHERE entity_id = ?1 AND event_type = 'resolution_confirm_quorum_pending'",
    )?;
    let pending_payloads: Vec<String> = pending_stmt
        .query_map([signal_id], |r| r.get(0))?
        .collect::<Result<Vec<_>, _>>()?;
    drop(pending_stmt);
    for p_raw in pending_payloads {
        if let Ok(pv) = serde_json::from_str::<serde_json::Value>(&p_raw) {
            if pv
                .get("evidence_hash")
                .and_then(|v| v.as_str())
                .is_some_and(|h| h.eq_ignore_ascii_case(&norm_ev))
            {
                return Err(StoreError::Conflict(String::from(
                    "evidence_hash já utilizado em confirmação anterior neste sinal (Decisão 2-A).",
                )));
            }
            if let Some(oid) = pv.get("community_org_id").and_then(|v| v.as_str()) {
                prior_osc_ids.insert(oid.to_owned());
            }
        }
    }
    let same_osc_confirmed_ae: i64 = tx.query_row(
        "SELECT COUNT(*) FROM authority_events
         WHERE signal_id = ?1
           AND event_kind = 'community_resolution_confirmed'
           AND community_org_id = ?2",
        params![signal_id, community_org_id],
        |r| r.get(0),
    )?;
    if same_osc_confirmed_ae > 0 || prior_osc_ids.contains(community_org_id) {
        return Err(StoreError::Conflict(String::from(
            "Esta OSC já registrou confirmação de resolução para este sinal; quórum exige n >= 2 canais distintos.",
        )));
    }

    let subject = sha256(signal_id.as_bytes());
    let witness = SignedWitness {
        issuer: sha256(community_org_id.as_bytes()),
        subject,
        epoch: stage.max(1) as u64,
        conductance_millionths: SCALE,
        digest: sha256(format!("confirm_resolution|{}|{}", clean_summary.as_str(), norm_ev).as_bytes()),
    };
    let refs = [(&witness, ExilePhase::Active)];
    cross_witness_reconcile(&subject, witness.epoch, &refs)
        .map_err(|e| StoreError::Conflict(format!("Falha CRDT cross_witness_reconcile: {e:?}")))?;

    let prior_osc_confirms = i64::try_from(prior_osc_ids.len()).unwrap_or(0);
    let citizen_confirms: i64 = tx.query_row(
        "SELECT COUNT(DISTINCT COALESCE(action_nullifier, actor_pubkey_hex))
         FROM signal_community_attestations
         WHERE signal_id = ?1 AND action_kind = 'confirm_resolution'",
        [signal_id],
        |r| r.get(0),
    )?;
    let total_channels = prior_osc_confirms.saturating_add(citizen_confirms).saturating_add(1);
    let now_str = utc_now_iso();

    let entry = if total_channels < 2 {
        append_event(
            &tx,
            "resolution_confirm_quorum_pending",
            signal_id,
            &json!({
                "community_org_id": community_org_id,
                "primary_authority_unit_id": primary_auth_id,
                "stage": stage,
                "summary": clean_summary.as_str(),
                "evidence_hash": norm_ev,
                "quorum_count": total_channels,
                "quorum_required": 2,
                "previous_tier": current_tier,
                "trust_tier": current_tier,
            }),
            Some(&now_str),
        )?
    } else {
        apply_community_resolution_confirm(
            &tx,
            signal_id,
            stage,
            &primary_auth_id,
            Some(community_org_id),
            clean_summary.as_str(),
            Some(norm_ev.as_str()),
            "verified_osc_quorum",
            usize::try_from(total_channels).unwrap_or(2),
            false,
            0,
            &now_str,
        )?
    };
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

/// Records a signed citizen attestation (strict Ed25519) in `signal_community_attestations`
/// and reconciles via `capiba_stoch::crdt::cross_witness_reconcile`.
///
/// Upon reaching `>= 3` valid independent (non-author) keys, transitions the signal
/// and records `delta_status_zero: true` in `audit_ledger`. If the same key attests
/// conflicting actions for the same signal, emits an `EquivocationCertificate`.
#[cfg(feature = "sqlite")]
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

    // Load all attestations for paraconsistent CRDT reconciliation (detects equivocation by action_nullifier as well!)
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

    let prior_osc_confirms: usize = if input.action_kind == "confirm_resolution" {
        let mut osc_ids: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let mut p_stmt = tx.prepare(
            "SELECT payload_json FROM audit_ledger
             WHERE entity_id = ?1 AND event_type = 'resolution_confirm_quorum_pending'",
        )?;
        let payloads: Vec<String> = p_stmt
            .query_map([&input.signal_id], |r| r.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(p_stmt);
        for p_raw in payloads {
            if let Ok(pv) = serde_json::from_str::<serde_json::Value>(&p_raw)
                && let Some(oid) = pv.get("community_org_id").and_then(|v| v.as_str())
            {
                osc_ids.insert(oid.to_owned());
            }
        }
        osc_ids.len()
    } else {
        0
    };
    let quorum_count = valid_for_action.len().saturating_add(prior_osc_confirms);
    let pep_quorum_count = pep_issuers.len();
    let mut quorum_required = if input.action_kind == "confirm_resolution" && prior_osc_confirms > 0 {
        2
    } else {
        COMMUNITY_QUORUM_THRESHOLD
    };
    let mut quorum_kind = "citizen_witness_quorum";
    if input.action_kind == "contest" {
        let has_sector_council: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM signal_authority_targets sat
                JOIN authority_units au ON au.id = sat.authority_unit_id
                WHERE sat.signal_id = ?1 AND au.unit_kind = 'rights_or_policy_council'
            )",
            [&input.signal_id],
            |r| r.get::<_, i64>(0),
        )? != 0;
        let has_s3_div: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM algedonic_signals s
                JOIN field_audits_s3star fa ON (
                    (s.contract_id IS NOT NULL AND fa.contract_id = s.contract_id)
                    OR (s.facility_id IS NOT NULL AND fa.facility_id = s.facility_id)
                )
                WHERE s.id = ?1
                  AND fa.finding_status IN ('irregularity_found', 'access_denied')
            )",
            [&input.signal_id],
            |r| r.get::<_, i64>(0),
        )? != 0;
        let bypass = crate::routing_repo::evaluate_cooptation_bypass_rule(
            has_sector_council,
            has_s3_div,
            quorum_count,
        );
        if bypass.elevate_to_state_mp_immediately {
            quorum_required = 1;
            quorum_kind = "cooptation_bypass_s3_divergence";
        }
    }
    let mut transitioned = false;
    let mut new_tier = current_tier;
    let mut ledger_entry = None;

    let current_issuer_bytes = witness_issuer_bytes(norm_nullifier, &norm_pk).unwrap_or(pk_arr);
    if !equivocating_issuers.contains(&current_issuer_bytes)
        && quorum_count >= quorum_required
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
                quorum_kind,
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

    // Suppress unused-import warning for BTreeMap
    let _ = BTreeMap::<String, ()>::new();

    tx.commit()?;

    Ok(CommunityAttestationReceipt {
        attestation_id: att_id,
        signal_id: input.signal_id.clone(),
        action_kind: input.action_kind.clone(),
        quorum_count,
        quorum_required,
        transitioned,
        new_trust_tier: new_tier,
        equivocation_detected,
        ledger_entry,
        actor_pep_declared: input.actor_pep_declared,
        pep_quorum_count,
    })
}


#[cfg(feature = "sqlite")]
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

/// Automatically escalates signals whose 168h protective embargo (`embargoed_pending_guarantor`)
/// has expired (`protective_embargo_until <= now`) to `auto_escalated_168h` and activates
/// higher-stage guarantor/oversight authorities (MP/TCE/DPE), while keeping small-cell/embargo
/// public redaction active (`routes/privacy.rs`).
#[cfg(feature = "sqlite")]
pub fn sweep_expired_protective_embargoes(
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
               AND embargo_status = 'embargoed_pending_guarantor'
               AND protective_embargo_until IS NOT NULL
               AND protective_embargo_until <= ?2
               AND trust_tier NOT IN ('resolved_confirmed', 'retracted')
             ORDER BY protective_embargo_until ASC LIMIT ?3"
        );
        let mut stmt = conn.prepare(&sql)?;
        stmt.query_map(params![tid, now_str, lim], |r| r.get(0))?
            .collect::<Result<Vec<String>, _>>()?
    } else {
        let mut stmt = conn.prepare(
            "SELECT id FROM algedonic_signals
             WHERE embargo_status = 'embargoed_pending_guarantor'
               AND protective_embargo_until IS NOT NULL
               AND protective_embargo_until <= ?1
               AND trust_tier NOT IN ('resolved_confirmed', 'retracted')
             ORDER BY protective_embargo_until ASC LIMIT ?2",
        )?;
        stmt.query_map(params![now_str, lim], |r| r.get(0))?
            .collect::<Result<Vec<String>, _>>()?
    };

    let mut escalated_signal_ids = Vec::with_capacity(ids.len());
    for sid in ids {
        let tx = conn.transaction()?;
        let row: Option<(i64, String, String, String, String, i64)> = tx
            .query_row(
                "SELECT current_escalation_stage, primary_authority_unit_id, trust_tier,
                        territory_id, protocol_code, severity
                 FROM algedonic_signals
                 WHERE id = ?1 AND embargo_status = 'embargoed_pending_guarantor'",
                [&sid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()?;
        let Some((current_stage, primary_auth_id, current_tier, sig_tid, pcode, severity)) = row else {
            continue;
        };
        let next_stage = (current_stage + 1).clamp(2, 4);
        let activated_units = activate_escalation_stage(&tx, &sid, next_stage, &now_str)?;
        let next_tier = match current_tier.as_str() {
            "corroborated" | "alert_ready" | "dispatched" | "response_under_review" | "reopened" => {
                "escalated"
            }
            other => other,
        };
        let event_id = Uuid::new_v4().to_string();
        let summary = "Embargo protetivo de 168h expirado sem despacho de garantidor; escalonamento automático protegido para esfera de controle.";

        tx.execute(
            "INSERT INTO authority_events (
                id, signal_id, authority_unit_id, community_org_id,
                event_kind, stage, summary, evidence_hash, verified_by_authority, created_at
             ) VALUES (?1, ?2, ?3, NULL, 'escalated', ?4, ?5, NULL, 0, ?6)",
            params![event_id, sid, primary_auth_id, next_stage, summary, now_str],
        )?;
        tx.execute(
            "UPDATE algedonic_signals
             SET embargo_status = 'auto_escalated_168h',
                 current_escalation_stage = ?1,
                 trust_tier = ?2,
                 updated_at = ?3
             WHERE id = ?4",
            params![next_stage, next_tier, now_str, sid],
        )?;

        let dedup_seed = format!("sig|{sid}|embargo_auto_168h|stage{next_stage}");
        let title = format!("Embargo 168h escalonado automaticamente · {pcode} (Estágio {next_stage})");
        let _ = crate::notifications_repo::record_algedonic_notification(
            &tx,
            &crate::notifications_repo::NewAlgedonicNotification {
                dedup_seed: &dedup_seed,
                territory_id: Some(&sig_tid),
                category: "signal_lifecycle",
                polarity: "pain",
                severity: severity.max(4),
                title: &title,
                summary,
                source_code: Some("algedonia_signals"),
                entity_type: Some("signal"),
                entity_id: Some(&sid),
                payload_sha256: None,
                metadata_json: "{}",
                created_at: &now_str,
            },
        );
        append_event(
            &tx,
            "signal_embargo_auto_escalated_168h",
            &sid,
            &json!({
                "authority_event_id": event_id,
                "previous_stage": current_stage,
                "new_stage": next_stage,
                "previous_tier": current_tier,
                "trust_tier": next_tier,
                "embargo_status": "auto_escalated_168h",
                "activated_authority_units": activated_units,
            }),
            Some(&now_str),
        )?;
        tx.commit()?;
        escalated_signal_ids.push(sid);
    }

    Ok(OverdueReviewSweepOut {
        swept_count: escalated_signal_ids.len(),
        escalated_signal_ids,
    })
}

