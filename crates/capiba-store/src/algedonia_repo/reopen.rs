//! Reopening resolved signals (`reopen_resolved_signal`) and community/author retractions.


#[cfg(feature = "sqlite")]
use capiba_core::algedonia::{
    DEFAULT_REOPEN_COOLDOWN_SECS, RESPONSE_REVIEW_SLA_DAYS,
};
#[cfg(feature = "sqlite")]
use capiba_core::privacy::sanitize_signal_text;
#[cfg(feature = "sqlite")]
use capiba_core::sha256::sha256_hex;
#[cfg(feature = "sqlite")]
use chrono::{DateTime, Duration, Utc};
#[cfg(feature = "sqlite")]
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
#[cfg(feature = "sqlite")]
use serde_json::json;
#[cfg(feature = "sqlite")]
use uuid::Uuid;

#[cfg(feature = "sqlite")]
use super::{
    COMMUNITY_QUORUM_THRESHOLD, SignalTransitionAction, community_attestation_message,
    ensure_valid_transition, get_mediated_entity_profile, validate_substantive_evidence_hash,
};
#[cfg(feature = "sqlite")]
use crate::error::{StoreError, StoreResult};
use crate::ledger_repo::LedgerEntryOut;
#[cfg(feature = "sqlite")]
use crate::ledger_repo::{append_event, utc_now_iso};
#[cfg(feature = "sqlite")]
use crate::pqc::verify_ed25519_strict_hex;
#[cfg(feature = "sqlite")]
use crate::territory_repo::ensure_verified_active_osc;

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


#[cfg(feature = "sqlite")]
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

#[cfg(feature = "sqlite")]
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

    type ReopenSignalRow = (String, String, i64, String, String, String, Option<String>);
    let sig: Option<ReopenSignalRow> = conn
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

#[cfg(feature = "sqlite")]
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

#[cfg(feature = "sqlite")]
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

#[cfg(feature = "sqlite")]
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

#[cfg(feature = "sqlite")]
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

