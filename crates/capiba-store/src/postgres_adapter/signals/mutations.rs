//! PostgreSQL transactional mutations for algedonic signals, attestations, and reopen/retract flows.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use capiba_core::algedonia::{
    AlgedoniaConfig, InstitutionalSourceClaim,
    MEDIATED_RATE_LIMIT_MAX_SIGNALS, MEDIATED_RATE_LIMIT_WINDOW_MINUTES, MediatedEntityKind,
    RESPONSE_REVIEW_SLA_DAYS, compute_algedonic_score_x100,
    evaluate_mediated_halt_eligibility, evaluate_next_trust_tier,
    evaluate_qualified_collective_mediation,
};
use capiba_core::civic_stoch::{
    ExilePhase, SignedWitness, WitnessOutcome, cross_witness_reconcile,
};
use capiba_core::privacy::sanitize_signal_text;
use capiba_core::reputation::SCALE;
use capiba_core::sha256::{sha256, sha256_hex};
use chrono::{Duration, Utc};
use deadpool_postgres::GenericClient;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::algedonia_repo::{
    COMMUNITY_QUORUM_THRESHOLD, CommunityAttestationInput, CommunityAttestationReceipt,
    ContractSubjectTargetInput, MediatedSignalInput, OverdueReviewSweepOut, ReopenSignalInput,
    ReopenSignalReceipt, RetractSignalInput, RetractSignalReceipt, SignalReceiptOut,
    SignalTransitionAction, SubmitSignalInput, SubmitSignalWithTargetInput,
    assess_signal_vital_halt, community_attestation_message, ensure_valid_transition,
    extract_cnpj_root_8, generate_protocol_code, normalize_target_subject_fields,
    select_primary_authority, witness_issuer_bytes,
};
use crate::error::{StoreError, StoreResult};
use crate::ledger_repo::{LedgerEntryOut, utc_now_iso};
use crate::notifications_repo::NewAlgedonicNotification;
use crate::ports::OutboxSignerContext;
use crate::pqc::verify_ed25519_strict_hex;
use crate::routing_repo::initial_target_status;

use super::super::capital::pg_persist_equivocation_certificate;
use super::super::ledger::pg_append_ledger_event;
use super::super::territory::{
    PG_TERRITORY_SUBTREE_SQL, pg_ensure_verified_active_osc,
};
use super::super::vault_notif_fed::{pg_emit_signal_outbox_event, pg_record_algedonic_notification};
use super::super::{PostgresCivicStore, pg_err};


use super::queries::{
    pg_entity_covers_signal_territory, pg_get_mediated_entity_profile,
    pg_load_signal_institutional_claims, pg_validate_reopen_preconditions,
};
use super::{
    is_unique_violation, pg_classify_burst_anomaly, pg_infer_dimensions_from_facility,
    pg_resolve_matrix_targets,
};

pub(crate) async fn pg_activate_escalation_stage<C: GenericClient + Sync>(
    client: &C,
    signal_id: &str,
    new_stage: i64,
    now_str: &str,
) -> StoreResult<Vec<String>> {
    let stage_i32 = i32::try_from(new_stage).unwrap_or(4);
    client
        .execute(
            "UPDATE signal_authority_targets
             SET status = 'active', updated_at = $1
             WHERE signal_id = $2 AND activation_stage <= $3 AND status = 'planned'",
            &[&now_str, &signal_id, &stage_i32],
        )
        .await
        .map_err(|e| pg_err("activate_esc_stage_update", e))?;
    let rows = client
        .query(
            "SELECT authority_unit_id
             FROM signal_authority_targets
             WHERE signal_id = $1
               AND activation_stage = $2
               AND status IN ('active', 'reference_only')
             ORDER BY authority_unit_id ASC",
            &[&signal_id, &stage_i32],
        )
        .await
        .map_err(|e| pg_err("activate_esc_stage_list", e))?;
    Ok(rows.into_iter().map(|r| r.get(0)).collect())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn pg_apply_community_contest<C: GenericClient + Sync>(
    client: &C,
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
    let next_stage_i32 = i32::try_from(next_stage).unwrap_or(4);
    let event_id = Uuid::new_v4().to_string();

    client
        .execute(
            "UPDATE signal_authority_targets SET status = 'contested', updated_at = $1
             WHERE signal_id = $2 AND authority_unit_id = $3",
            &[&now_str, &signal_id, &contested_authority_id],
        )
        .await
        .map_err(|e| pg_err("apply_contest_targets", e))?;

    let activated_units = pg_activate_escalation_stage(client, signal_id, next_stage, now_str).await?;

    client
        .execute(
            "INSERT INTO authority_events (
                id, signal_id, authority_unit_id, community_org_id,
                event_kind, stage, summary, evidence_hash, verified_by_authority, created_at
            ) VALUES ($1, $2, $3, $4, 'response_contested_by_community', $5, $6, $7, 0, $8)",
            &[
                &event_id,
                &signal_id,
                &contested_authority_id,
                &community_org_id,
                &next_stage_i32,
                &clean_summary,
                &evidence_hash,
                &now_str,
            ],
        )
        .await
        .map_err(|e| pg_err("apply_contest_event", e))?;

    client
        .execute(
            "UPDATE algedonic_signals
             SET trust_tier = 'escalated', current_escalation_stage = $1, updated_at = $2
             WHERE id = $3",
            &[&next_stage_i32, &now_str, &signal_id],
        )
        .await
        .map_err(|e| pg_err("apply_contest_sig", e))?;

    if let Some(r) = client
        .query_opt(
            "SELECT territory_id, protocol_code, severity::BIGINT FROM algedonic_signals WHERE id = $1",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("apply_contest_notif_lookup", e))?
    {
        let tid: String = r.get(0);
        let pcode: String = r.get(1);
        let sev: i64 = r.get(2);
        let dedup_seed = format!("sig|{signal_id}|escalated|stage{next_stage}");
        let title = format!("Resposta contestada · {pcode} (Estágio {next_stage})");
        let _ = pg_record_algedonic_notification(
            client,
            &NewAlgedonicNotification {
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
        )
        .await;
    }

    pg_append_ledger_event(
        client,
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
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn pg_apply_community_resolution_confirm<C: GenericClient + Sync>(
    client: &C,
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
    let stage_i32 = i32::try_from(stage).unwrap_or(1);

    client
        .execute(
            "INSERT INTO authority_events (
                id, signal_id, authority_unit_id, community_org_id,
                event_kind, stage, summary, evidence_hash, verified_by_authority, created_at
            ) VALUES ($1, $2, $3, $4, 'community_resolution_confirmed', $5, $6, $7, 0, $8)",
            &[
                &event_id,
                &signal_id,
                &primary_auth_id,
                &community_org_id,
                &stage_i32,
                &clean_summary,
                &evidence_hash,
                &now_str,
            ],
        )
        .await
        .map_err(|e| pg_err("apply_confirm_event", e))?;

    client
        .execute(
            "UPDATE algedonic_signals SET trust_tier = 'resolved_confirmed', updated_at = $1 WHERE id = $2",
            &[&now_str, &signal_id],
        )
        .await
        .map_err(|e| pg_err("apply_confirm_sig", e))?;

    if let Some(r) = client
        .query_opt(
            "SELECT territory_id, protocol_code FROM algedonic_signals WHERE id = $1",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("apply_confirm_notif_lookup", e))?
    {
        let tid: String = r.get(0);
        let pcode: String = r.get(1);
        let dedup_seed = format!("sig|{signal_id}|resolved_confirmed");
        let title = format!("Resolução comunitária confirmada · {pcode}");
        let _ = pg_record_algedonic_notification(
            client,
            &NewAlgedonicNotification {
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
        )
        .await;
    }

    pg_append_ledger_event(
        client,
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
    .await
}


pub(super) async fn pg_escalate_overdue_signal_tx<C: GenericClient + Sync>(
    tx: &C,
    signal_id: &str,
    summary: &str,
) -> StoreResult<LedgerEntryOut> {
    let clean_summary = sanitize_signal_text(summary)?;
    let sig = tx
        .query_opt(
            "SELECT current_escalation_stage::BIGINT, primary_authority_unit_id, trust_tier,
                    policy_domain_code, severity::BIGINT, sla_due_at
             FROM algedonic_signals WHERE id = $1",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("escalate_sig", e))?;
    let Some(sr) = sig else {
        return Err(StoreError::NotFound(format!(
            "Sinal inexistente: {signal_id}"
        )));
    };
    let current_stage: i64 = sr.get(0);
    let primary_auth_id: String = sr.get(1);
    let current_tier: String = sr.get(2);
    let domain_code: String = sr.get(3);
    let severity: i64 = sr.get(4);
    let sla_due_at: Option<String> = sr.get(5);

    let now = Utc::now();
    let (sla_overdue, mut vital_halt) =
        assess_signal_vital_halt(&domain_code, severity, sla_due_at.as_deref(), now);

    let inst_claims = pg_load_signal_institutional_claims(tx, signal_id).await?;
    let is_mediated_origin: bool = tx
        .query_one(
            "SELECT EXISTS(
                SELECT 1 FROM audit_ledger
                WHERE entity_id = $1 AND event_type = 'mediated_signal_created'
             )",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("escalate_med_origin", e))?
        .get(0);
    if is_mediated_origin || current_tier == "mediated_institutional" || inst_claims.len() >= 2 {
        let cit_cnt: i64 = tx
            .query_one(
                "SELECT COUNT(*)::BIGINT FROM signal_corroborations
                 WHERE signal_id = $1 AND corroborator_type = 'citizen'",
                &[&signal_id],
            )
            .await
            .map_err(|e| pg_err("escalate_cit_cnt", e))?
            .get(0);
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
    let cur_stage_i32 = i32::try_from(current_stage).unwrap_or(1);
    let next_stage_i32 = i32::try_from(next_stage).unwrap_or(4);
    let now_str = now.format("%Y-%m-%dT%H:%M:%S+00:00").to_string();
    let event_id = Uuid::new_v4().to_string();
    let sum_ref = clean_summary.as_str();

    tx.execute(
        "UPDATE signal_authority_targets SET status = 'overdue', updated_at = $1
         WHERE signal_id = $2 AND activation_stage = $3 AND status IN ('active', 'notified')",
        &[&now_str, &signal_id, &cur_stage_i32],
    )
    .await
    .map_err(|e| pg_err("escalate_targets", e))?;

    let activated_units =
        pg_activate_escalation_stage(tx, signal_id, next_stage, &now_str).await?;

    tx.execute(
        "INSERT INTO authority_events (
            id, signal_id, authority_unit_id, community_org_id,
            event_kind, stage, summary, evidence_hash, verified_by_authority, created_at
        ) VALUES ($1, $2, $3, NULL, 'escalated', $4, $5, NULL, 0, $6)",
        &[
            &event_id,
            &signal_id,
            &primary_auth_id,
            &next_stage_i32,
            &sum_ref,
            &now_str,
        ],
    )
    .await
    .map_err(|e| pg_err("escalate_event", e))?;

    tx.execute(
        "UPDATE algedonic_signals SET trust_tier = 'escalated', current_escalation_stage = $1, updated_at = $2 WHERE id = $3",
        &[&next_stage_i32, &now_str, &signal_id],
    )
    .await
    .map_err(|e| pg_err("escalate_sig_upd", e))?;

    if let Some(r) = tx
        .query_opt(
            "SELECT territory_id, protocol_code FROM algedonic_signals WHERE id = $1",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("escalate_notif_lookup", e))?
    {
        let tid: String = r.get(0);
        let pcode: String = r.get(1);
        let dedup_seed = format!("sig|{signal_id}|escalated|stage{next_stage}");
        let title = format!("Sinal escalonado por prazo/SLA · {pcode} (Estágio {next_stage})");
        let _ = pg_record_algedonic_notification(
            tx,
            &NewAlgedonicNotification {
                dedup_seed: &dedup_seed,
                territory_id: Some(&tid),
                category: "signal_lifecycle",
                polarity: "pain",
                severity: severity.max(4),
                title: &title,
                summary: sum_ref,
                source_code: Some("algedonia_signals"),
                entity_type: Some("signal"),
                entity_id: Some(signal_id),
                payload_sha256: None,
                metadata_json: "{}",
                created_at: &now_str,
            },
        )
        .await;
    }

    pg_append_ledger_event(
        tx,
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
    )
    .await
}



pub(super) async fn pg_submit_signal(
    store: &PostgresCivicStore,
    input: &SubmitSignalInput,
    outbox_ctx: Option<&OutboxSignerContext>,
) -> StoreResult<SignalReceiptOut> {
    let wrapped = SubmitSignalWithTargetInput {
        base: input.clone(),
        subject: ContractSubjectTargetInput::default(),
    };
    pg_submit_signal_with_target(store, &wrapped, outbox_ctx).await
}

pub(super) async fn pg_submit_signal_with_target(
    store: &PostgresCivicStore,
    full_input: &SubmitSignalWithTargetInput,
    outbox_ctx: Option<&OutboxSignerContext>,
) -> StoreResult<SignalReceiptOut> {
    store.ensure_writable()?;
    let cfg = AlgedoniaConfig::default();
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

    let mut client = store.client().await?;
    let tx = client
        .transaction()
        .await
        .map_err(|e| pg_err("submit_signal_tx", e))?;

    let mut inferred_dom = input.policy_domain_code.clone();
    let mut inferred_sph = input.federative_sphere.clone();
    if let Some(ref cid) = subj.contract_id
        && let Some(row) = tx
            .query_opt(
                "SELECT pc.contractor_id, c.cnpj, c.cnpj_root_8, pc.policy_domain_code, au.scope_level
                 FROM public_contracts pc
                 JOIN contractors c ON c.id = pc.contractor_id
                 JOIN authority_units au ON au.id = pc.authority_unit_id
                 WHERE pc.id = $1",
                &[cid],
            )
            .await
            .map_err(|e| pg_err("submit_signal_contract_enrich", e))?
    {
        let ctr_id: String = row.get(0);
        let cnpj: String = row.get(1);
        let root8: Option<String> = row.get(2);
        let dom: String = row.get(3);
        let scope_lvl: String = row.get(4);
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
        && let Some(row) = tx
            .query_opt(
                "SELECT contractor_id, operator_cnpj, cnpj_root_8, policy_domain_code, federative_sphere
                 FROM regulated_concessions WHERE id = $1",
                &[conc_id],
            )
            .await
            .map_err(|e| pg_err("submit_signal_concession_enrich", e))?
    {
        let ctr_id: Option<String> = row.get(0);
        let cnpj: Option<String> = row.get(1);
        let root8: Option<String> = row.get(2);
        let dom: String = row.get(3);
        let fed_sph: String = row.get(4);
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

    let (domain_code, sphere, managing_auth_id) = pg_infer_dimensions_from_facility(
        &tx,
        input.facility_id.as_deref(),
        inferred_dom.as_deref(),
        inferred_sph.as_deref(),
    )
    .await?;

    let targets = pg_resolve_matrix_targets(
        &tx,
        &input.territory_id,
        &domain_code,
        &input.demand_nature,
        &sphere,
        managing_auth_id.as_deref(),
    )
    .await?;
    let primary_auth_id = select_primary_authority(&targets);

    let sla_days: i64 = tx
        .query_opt(
            "SELECT sla_days::BIGINT FROM authority_units WHERE id = $1",
            &[&primary_auth_id],
        )
        .await
        .map_err(|e| pg_err("submit_signal_sla", e))?
        .map(|r| r.get(0))
        .unwrap_or(15);

    let now = Utc::now();
    let now_str = now.format("%Y-%m-%dT%H:%M:%S+00:00").to_string();
    let sla_due = (now + Duration::days(sla_days))
        .format("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string();

    let burst_kind = pg_classify_burst_anomaly(
        &tx,
        &input.territory_id,
        &domain_code,
        &input.reporter_pseudonym_hash,
        now,
        cfg,
    )
    .await?;
    let burst_review_kind = burst_kind.as_str().map(String::from);
    let trust_tier = if burst_kind != crate::algedonia_repo::BurstAnomalyKind::None {
        "flagged_anomaly"
    } else if input.carcara_collected {
        capiba_core::CARCARA_TRUST_TIER
    } else {
        "logged"
    };
    let score_x100 =
        compute_algedonic_score_x100(input.severity, 0, 0, 0, cfg.citizen_score_cap);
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

    let sev_i32 = i32::try_from(input.severity).unwrap_or(3);
    let pep_i32 = i32::from(input.reporter_pep_declared);
    let carcara_col_i32 = i32::from(input.carcara_collected);
    let carcara_consent_i32 = i32::from(input.carcara_verbal_consent);
    let summary_ref = clean_summary.as_str();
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
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29, $30, $31, $32)",
        &[
            &signal_id,
            &protocol_code,
            &input.territory_id,
            &input.facility_id,
            &domain_code,
            &input.demand_nature,
            &sphere,
            &primary_auth_id,
            &sev_i32,
            &summary_ref,
            &ext_channel,
            &ext_code,
            &input.location_verification_status,
            &input.reporter_pseudonym_hash,
            &pep_i32,
            &carcara_col_i32,
            &carcara_consent_i32,
            &author_corr_nullifier,
            &author_att_nullifier,
            &trust_tier,
            &score_x100,
            &embargo_status,
            &protective_embargo_until,
            &subj.target_subject_kind,
            &subj.contract_id,
            &subj.contractor_id,
            &subj.contractor_cnpj,
            &subj.cnpj_root_8,
            &subj.concession_id,
            &now_str,
            &now_str,
            &sla_due,
        ],
    )
    .await
    .map_err(|e| pg_err("submit_signal_insert", e))?;

    for t in &targets {
        let st = initial_target_status(
            &t.raci_role,
            t.can_receive_direct_dispatch,
            t.activation_stage,
            1,
        );
        let tid_row = Uuid::new_v4().to_string();
        let act_i32 = i32::try_from(t.activation_stage).unwrap_or(1);
        tx.execute(
            "INSERT INTO signal_authority_targets (
                id, signal_id, authority_unit_id, mandate_id, raci_role,
                activation_stage, assignment_origin, added_by_org_id,
                justification, status, created_at, updated_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, NULL, $8, $9, $10, $11)",
            &[
                &tid_row,
                &signal_id,
                &t.authority_unit_id,
                &t.mandate_id,
                &t.raci_role,
                &act_i32,
                &t.assignment_origin,
                &t.justification,
                &st,
                &now_str,
                &now_str,
            ],
        )
        .await
        .map_err(|e| pg_err("submit_signal_target", e))?;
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

    let entry = pg_append_ledger_event(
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
            "summary_hash": sha256_hex(summary_ref.as_bytes()),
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
    )
    .await?;

    tx.commit()
        .await
        .map_err(|e| pg_err("submit_signal_commit", e))?;

    if let Some(ctx) = outbox_ctx {
        let _ = pg_emit_signal_outbox_event(&client, ctx, &signal_id, input.severity >= 4)
            .await;
    }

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

#[allow(clippy::too_many_arguments)]
pub(super) async fn pg_corroborate_signal(store: &PostgresCivicStore, signal_id: &str,
        corroborator_type: &str,
        corroborator_ref_hash: &str,
        community_org_id: Option<&str>,
        note: Option<&str>,
        action_nullifier: Option<&str>,
        actor_pep_declared: bool,
        outbox_ctx: Option<&OutboxSignerContext>,) -> StoreResult<SignalReceiptOut> {
    store.ensure_writable()?;
    let cfg = AlgedoniaConfig::default();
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

    let mut client = store.client().await?;
    let tx = client
        .transaction()
        .await
        .map_err(|e| pg_err("corroborate_tx", e))?;

    let sig = tx
        .query_opt(
            "SELECT protocol_code, severity::BIGINT, trust_tier, primary_authority_unit_id,
                    current_escalation_stage::BIGINT, reporter_pseudonym_hash, territory_id, summary,
                    author_corroborate_nullifier, reporter_pep_declared,
                    carcara_collected, carcara_verbal_consent,
                    embargo_status, protective_embargo_until
             FROM algedonic_signals WHERE id = $1",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("corroborate_sig", e))?;
    let Some(sr) = sig else {
        return Err(StoreError::NotFound(format!(
            "Sinal inexistente: {signal_id}"
        )));
    };
    let protocol_code: String = sr.get(0);
    let severity: i64 = sr.get(1);
    let current_tier: String = sr.get(2);
    let primary_auth_id: String = sr.get(3);
    let current_stage: i64 = sr.get(4);
    let reporter_hash: String = sr.get(5);
    let signal_territory_id: String = sr.get(6);
    let signal_summary: String = sr.get(7);
    let author_corroborate_nullifier: Option<String> = sr.get(8);
    let reporter_pep_declared = sr.get::<_, i32>(9) != 0;
    let carcara_collected = sr.get::<_, Option<i32>>(10).unwrap_or(0) != 0;
    let carcara_verbal_consent = sr.get::<_, Option<i32>>(11).unwrap_or(0) != 0;
    let cur_embargo_status: String = sr.get(12);
    let cur_embargo_until: Option<String> = sr.get(13);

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

    let mut existing_claims = pg_load_signal_institutional_claims(&tx, signal_id).await?;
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
        let prof = pg_get_mediated_entity_profile(&tx, oid)
            .await?
            .ok_or_else(|| {
                StoreError::NotFound(format!(
                    "Instituição mediadora/OSC inexistente: {oid}"
                ))
            })?;
        if prof.is_community_org {
            pg_ensure_verified_active_osc(&tx, oid).await?;
            fk_community_org_id = Some(String::from(oid));
        } else if !prof.verified_active {
            return Err(StoreError::Auth {
                status: 403,
                message: format!("Entidade institucional '{oid}' está inativa."),
            });
        }
        if !pg_entity_covers_signal_territory(&tx, &prof, &signal_territory_id).await? {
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
    let eff_pep_i32 = i32::from(eff_pep);
    let now_str = utc_now_iso();
    let fk_org_ref = fk_community_org_id.as_deref();
    tx.execute(
        "INSERT INTO signal_corroborations (
            signal_id, corroborator_type, corroborator_ref_hash,
            community_org_id, note, actor_pep_declared, action_nullifier, created_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        &[
            &signal_id,
            &corroborator_type,
            &corroborator_ref_hash,
            &fk_org_ref,
            &clean_note,
            &eff_pep_i32,
            &norm_nullifier,
            &now_str,
        ],
    )
    .await
    .map_err(|e| {
        if is_unique_violation(&e) {
            StoreError::Conflict(String::from(
                "Este cidadão ou ator já corroborou este sinal.",
            ))
        } else {
            pg_err("corroborate_insert", e)
        }
    })?;

    let cnt_row = tx
        .query_one(
            "SELECT
                COALESCE(SUM(CASE WHEN corroborator_type = 'citizen' THEN 1 ELSE 0 END), 0)::BIGINT,
                COALESCE(SUM(CASE WHEN corroborator_type IN ('community_org', 'mediated_institutional') THEN 1 ELSE 0 END), 0)::BIGINT
             FROM signal_corroborations
             WHERE signal_id = $1",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("corroborate_counts", e))?;
    let cit_cnt: i64 = cnt_row.get(0);
    let raw_org_cnt: i64 = cnt_row.get(1);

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
         SET trust_tier = $1, algedonic_score_x100 = $2,
             embargo_status = $3, protective_embargo_until = $4, updated_at = $5
         WHERE id = $6",
        &[
            &new_tier,
            &new_score_x100,
            &next_embargo_status,
            &next_embargo_until,
            &now_str,
            &signal_id,
        ],
    )
    .await
    .map_err(|e| pg_err("corroborate_update", e))?;

    let entry = pg_append_ledger_event(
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
    )
    .await?;

    if new_tier == "alert_ready" && current_tier != "alert_ready" {
        let dedup_seed = format!("sig|{signal_id}|alert_ready");
        let title = format!("Alerta comunitário atingiu quórum · {protocol_code}");
        let _ = pg_record_algedonic_notification(
            &tx,
            &NewAlgedonicNotification {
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
        )
        .await;
    }

    tx.commit()
        .await
        .map_err(|e| pg_err("corroborate_commit", e))?;

    if let Some(ctx) = outbox_ctx {
        let _ =
            pg_emit_signal_outbox_event(&client, ctx, signal_id, current_stage >= 2).await;
    }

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

#[allow(clippy::too_many_arguments)]
pub(super) async fn pg_add_co_responsible_authority(store: &PostgresCivicStore, signal_id: &str,
        authority_unit_id: &str,
        raci_role: &str,
        activation_stage: i64,
        added_by_org_id: &str,
        justification: &str,
        outbox_ctx: Option<&OutboxSignerContext>,) -> StoreResult<LedgerEntryOut> {
    store.ensure_writable()?;
    let clean_just = sanitize_signal_text(justification)?;
    let mut client = store.client().await?;
    let tx = client
        .transaction()
        .await
        .map_err(|e| pg_err("add_co_resp_tx", e))?;

    let org_status: Option<String> = tx
        .query_opt(
            "SELECT verification_status FROM community_orgs WHERE id = $1",
            &[&added_by_org_id],
        )
        .await
        .map_err(|e| pg_err("add_co_resp_org", e))?
        .map(|r| r.get(0));
    if org_status.as_deref() != Some("verified") {
        return Err(StoreError::BadRequest(String::from(
            "Apenas organizações populares verificadas podem adicionar autoridades.",
        )));
    }

    let sig_row = tx
        .query_opt(
            "SELECT current_escalation_stage::BIGINT, territory_id FROM algedonic_signals WHERE id = $1",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("add_co_resp_sig", e))?;
    let Some(sig_row) = sig_row else {
        return Err(StoreError::NotFound(format!(
            "Sinal inexistente: {signal_id}"
        )));
    };
    let current_stage: i64 = sig_row.get(0);
    let signal_territory_id: String = sig_row.get(1);

    let can_disp: Option<i32> = tx
        .query_opt(
            "SELECT can_receive_direct_dispatch FROM authority_units WHERE id = $1 AND active = 1",
            &[&authority_unit_id],
        )
        .await
        .map_err(|e| pg_err("add_co_resp_auth", e))?
        .map(|r| r.get(0));
    let Some(can_disp) = can_disp else {
        return Err(StoreError::NotFound(format!(
            "Autoridade inexistente ou inativa: {authority_unit_id}"
        )));
    };

    let ancestry =
        crate::postgres_adapter::territory::pg_get_territory_ancestry(&tx, &signal_territory_id)
            .await?;
    let covers = tx
        .query_opt(
            "SELECT 1 FROM authority_territories WHERE authority_unit_id = $1 AND territory_id = ANY($2) LIMIT 1",
            &[&authority_unit_id, &ancestry],
        )
        .await
        .map_err(|e| pg_err("add_co_resp_cov", e))?
        .is_some();
    if !covers {
        return Err(StoreError::Auth {
            status: 403,
            message: format!(
                "Autoridade {authority_unit_id} não cobre a jurisdição territorial de {signal_territory_id}."
            ),
        });
    }

    let status =
        initial_target_status(raci_role, can_disp != 0, activation_stage, current_stage);
    let now_str = utc_now_iso();
    let target_id = Uuid::new_v4().to_string();
    let act_i32 = i32::try_from(activation_stage).unwrap_or(1);
    let just_ref = clean_just.as_str();

    tx.execute(
        "INSERT INTO signal_authority_targets (
            id, signal_id, authority_unit_id, mandate_id, raci_role,
            activation_stage, assignment_origin, added_by_org_id,
            justification, status, created_at, updated_at
        ) VALUES ($1, $2, $3, NULL, $4, $5, 'community_org_addition', $6, $7, $8, $9, $10)",
        &[
            &target_id,
            &signal_id,
            &authority_unit_id,
            &raci_role,
            &act_i32,
            &added_by_org_id,
            &just_ref,
            &status,
            &now_str,
            &now_str,
        ],
    )
    .await
    .map_err(|e| {
        if is_unique_violation(&e) {
            StoreError::Conflict(String::from(
                "Autoridade já vinculada a este sinal neste papel e estágio.",
            ))
        } else {
            pg_err("add_co_resp_insert", e)
        }
    })?;

    let entry = pg_append_ledger_event(
        &tx,
        "signal_authority_added",
        signal_id,
        &json!({
            "target_id": target_id,
            "authority_unit_id": authority_unit_id,
            "raci_role": raci_role,
            "activation_stage": activation_stage,
            "added_by_org_id": added_by_org_id,
            "justification": just_ref,
            "status": status,
        }),
        Some(&now_str),
    )
    .await?;

    tx.commit()
        .await
        .map_err(|e| pg_err("add_co_resp_commit", e))?;

    if let Some(ctx) = outbox_ctx {
        let _ = pg_emit_signal_outbox_event(&client, ctx, signal_id, false).await;
    }
    Ok(entry)
}

pub(super) async fn pg_record_authority_response(store: &PostgresCivicStore, signal_id: &str,
        authority_unit_id: &str,
        summary: &str,
        evidence_hash: Option<&str>,
        verified_by_authority: bool,
        outbox_ctx: Option<&OutboxSignerContext>,) -> StoreResult<LedgerEntryOut> {
    store.ensure_writable()?;
    let clean_summary = sanitize_signal_text(summary)?;
    let norm_ev_owned = crate::algedonia_repo::validate_substantive_evidence_hash(
        evidence_hash,
        clean_summary.as_str(),
    )?;
    let norm_ev = norm_ev_owned.as_deref();
    let mut client = store.client().await?;
    let tx = client
        .transaction()
        .await
        .map_err(|e| pg_err("auth_resp_tx", e))?;

    let sig = tx
        .query_opt(
            "SELECT current_escalation_stage::BIGINT, trust_tier, primary_authority_unit_id
             FROM algedonic_signals WHERE id = $1",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("auth_resp_sig", e))?;
    let Some(sr) = sig else {
        return Err(StoreError::NotFound(format!(
            "Sinal inexistente: {signal_id}"
        )));
    };
    let stage: i64 = sr.get(0);
    let current_tier: String = sr.get(1);
    let primary_auth_id: String = sr.get(2);

    let auth_row = tx
        .query_opt(
            "SELECT active FROM authority_units WHERE id = $1",
            &[&authority_unit_id],
        )
        .await
        .map_err(|e| pg_err("auth_resp_unit", e))?;
    let Some(ar) = auth_row else {
        return Err(StoreError::NotFound(format!(
            "Autoridade inexistente: {authority_unit_id}"
        )));
    };
    if ar.get::<_, i32>(0) == 0 {
        return Err(StoreError::BadRequest(format!(
            "Autoridade '{authority_unit_id}' está inativa."
        )));
    }
    if verified_by_authority && authority_unit_id != primary_auth_id {
        let is_target: bool = tx
            .query_one(
                "SELECT EXISTS(
                    SELECT 1 FROM signal_authority_targets
                    WHERE signal_id = $1 AND authority_unit_id = $2
                 )",
                &[&signal_id, &authority_unit_id],
            )
            .await
            .map_err(|e| pg_err("auth_resp_target_chk", e))?
            .get(0);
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
    let stage_i32 = i32::try_from(stage).unwrap_or(1);
    let verified_i32 = i32::from(verified_by_authority);
    let sum_ref = clean_summary.as_str();

    tx.execute(
        "INSERT INTO authority_events (
            id, signal_id, authority_unit_id, community_org_id,
            event_kind, stage, summary, evidence_hash, verified_by_authority, response_kind, created_at
        ) VALUES ($1, $2, $3, NULL, 'authority_response', $4, $5, $6, $7, $8, $9)",
        &[
            &event_id,
            &signal_id,
            &authority_unit_id,
            &stage_i32,
            &sum_ref,
            &norm_ev,
            &verified_i32,
            &response_kind,
            &now_str,
        ],
    )
    .await
    .map_err(|e| pg_err("auth_resp_insert", e))?;

    let (ledger_event_type, resulting_tier) = if response_kind == "substantive_response" {
        tx.execute(
            "UPDATE signal_authority_targets
             SET status = 'responded', updated_at = $1
             WHERE signal_id = $2 AND authority_unit_id = $3 AND status IN ('active', 'notified')",
            &[&now_str, &signal_id, &authority_unit_id],
        )
        .await
        .map_err(|e| pg_err("auth_resp_target", e))?;

        tx.execute(
            "UPDATE algedonic_signals
             SET trust_tier = 'response_under_review', sla_due_at = $1, updated_at = $2
             WHERE id = $3",
            &[&review_sla_due, &now_str, &signal_id],
        )
        .await
        .map_err(|e| pg_err("auth_resp_sig_upd", e))?;
        ("authority_response_recorded", "response_under_review")
    } else {
        ("authority_protocol_ack_recorded", current_tier.as_str())
    };

    let entry = pg_append_ledger_event(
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
    )
    .await?;

    tx.commit()
        .await
        .map_err(|e| pg_err("auth_resp_commit", e))?;

    if let Some(ctx) = outbox_ctx {
        let _ = pg_emit_signal_outbox_event(&client, ctx, signal_id, false).await;
    }
    Ok(entry)
}

pub(super) async fn pg_contest_authority_response(store: &PostgresCivicStore, signal_id: &str,
        community_org_id: &str,
        contested_authority_id: &str,
        summary: &str,
        evidence_hash: Option<&str>,
        outbox_ctx: Option<&OutboxSignerContext>,) -> StoreResult<LedgerEntryOut> {
    store.ensure_writable()?;
    let clean_summary = sanitize_signal_text(summary)?;
    let mut client = store.client().await?;
    let tx = client
        .transaction()
        .await
        .map_err(|e| pg_err("contest_resp_tx", e))?;

    pg_ensure_verified_active_osc(&tx, community_org_id).await?;

    let sig = tx
        .query_opt(
            "SELECT current_escalation_stage::BIGINT, trust_tier FROM algedonic_signals WHERE id = $1",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("contest_resp_sig", e))?;
    let Some(sr) = sig else {
        return Err(StoreError::NotFound(format!(
            "Sinal inexistente: {signal_id}"
        )));
    };
    let current_stage: i64 = sr.get(0);
    let current_tier: String = sr.get(1);

    ensure_valid_transition(
        &current_tier,
        SignalTransitionAction::ContestResponse,
        false,
        false,
    )?;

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
    cross_witness_reconcile(&subject, witness.epoch, &refs).map_err(|e| {
        StoreError::Conflict(format!("Falha CRDT cross_witness_reconcile: {e:?}"))
    })?;

    let now_str = utc_now_iso();
    let entry = pg_apply_community_contest(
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
    )
    .await?;
    tx.commit()
        .await
        .map_err(|e| pg_err("contest_resp_commit", e))?;

    if let Some(ctx) = outbox_ctx {
        let _ = pg_emit_signal_outbox_event(&client, ctx, signal_id, true).await;
    }
    Ok(entry)
}

pub(super) async fn pg_escalate_overdue_signal(store: &PostgresCivicStore, signal_id: &str,
        summary: &str,
        outbox_ctx: Option<&OutboxSignerContext>,) -> StoreResult<LedgerEntryOut> {
    store.ensure_writable()?;
    let mut client = store.client().await?;
    let tx = client
        .transaction()
        .await
        .map_err(|e| pg_err("escalate_tx", e))?;

    let entry = pg_escalate_overdue_signal_tx(&tx, signal_id, summary).await?;

    tx.commit()
        .await
        .map_err(|e| pg_err("escalate_commit", e))?;

    if let Some(ctx) = outbox_ctx {
        let _ = pg_emit_signal_outbox_event(&client, ctx, signal_id, true).await;
    }
    Ok(entry)
}

pub(super) async fn pg_confirm_community_resolution(store: &PostgresCivicStore, signal_id: &str,
        community_org_id: &str,
        summary: &str,
        evidence_hash: Option<&str>,
        outbox_ctx: Option<&OutboxSignerContext>,) -> StoreResult<LedgerEntryOut> {
    store.ensure_writable()?;
    let clean_summary = sanitize_signal_text(summary)?;
    let mut client = store.client().await?;
    let tx = client
        .transaction()
        .await
        .map_err(|e| pg_err("confirm_res_tx", e))?;

    pg_ensure_verified_active_osc(&tx, community_org_id).await?;

    let sig = tx
        .query_opt(
            "SELECT current_escalation_stage::BIGINT, primary_authority_unit_id, trust_tier
             FROM algedonic_signals WHERE id = $1",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("confirm_res_sig", e))?;
    let Some(sr) = sig else {
        return Err(StoreError::NotFound(format!(
            "Sinal inexistente: {signal_id}"
        )));
    };
    let stage: i64 = sr.get(0);
    let primary_auth_id: String = sr.get(1);
    let current_tier: String = sr.get(2);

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
    cross_witness_reconcile(&subject, witness.epoch, &refs).map_err(|e| {
        StoreError::Conflict(format!("Falha CRDT cross_witness_reconcile: {e:?}"))
    })?;

    let now_str = utc_now_iso();
    let entry = pg_apply_community_resolution_confirm(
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
    )
    .await?;

    tx.commit()
        .await
        .map_err(|e| pg_err("confirm_res_commit", e))?;

    if let Some(ctx) = outbox_ctx {
        let _ = pg_emit_signal_outbox_event(&client, ctx, signal_id, false).await;
    }
    Ok(entry)
}

pub(super) async fn pg_submit_community_attestation(store: &PostgresCivicStore, input: &CommunityAttestationInput,
        outbox_ctx: Option<&OutboxSignerContext>,) -> StoreResult<CommunityAttestationReceipt> {
    store.ensure_writable()?;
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

    let mut client = store.client().await?;
    let tx = client
        .transaction()
        .await
        .map_err(|e| pg_err("attest_tx", e))?;

    let sig = tx
        .query_opt(
            "SELECT current_escalation_stage::BIGINT, trust_tier, primary_authority_unit_id,
                    territory_id, reporter_pseudonym_hash, author_attest_nullifier
             FROM algedonic_signals WHERE id = $1",
            &[&input.signal_id],
        )
        .await
        .map_err(|e| pg_err("attest_sig", e))?;
    let Some(sr) = sig else {
        return Err(StoreError::NotFound(format!(
            "Sinal inexistente: {}",
            input.signal_id
        )));
    };
    let current_stage: i64 = sr.get(0);
    let current_tier: String = sr.get(1);
    let primary_auth_id: String = sr.get(2);
    let territory_id: String = sr.get(3);
    let reporter_hash: String = sr.get(4);
    let author_attest_nullifier: Option<String> = sr.get(5);

    let norm_nullifier = input
        .action_nullifier
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if norm_pk == reporter_hash
        || sha256_hex(norm_pk.as_bytes()) == reporter_hash
        || (norm_nullifier.is_some()
            && norm_nullifier == author_attest_nullifier.as_deref())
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
    let sum_ref = clean_summary.as_str();
    let actor_pep_i32 = i32::from(input.actor_pep_declared);
    tx.execute(
        "INSERT INTO signal_community_attestations (
            id, signal_id, action_kind, contested_authority_id,
            actor_pubkey_hex, actor_signature_hex, summary, evidence_hash,
            actor_pep_declared, action_nullifier, created_at
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        &[
            &att_id,
            &input.signal_id,
            &input.action_kind,
            &input.contested_authority_id,
            &norm_pk,
            &norm_sig,
            &sum_ref,
            &input.evidence_hash,
            &actor_pep_i32,
            &norm_nullifier,
            &now_str,
        ],
    )
    .await
    .map_err(|e| {
        if is_unique_violation(&e) {
            StoreError::Conflict(String::from(
                "Este cidadão ou chave testemunha já atestou esta ação neste sinal.",
            ))
        } else {
            pg_err("attest_insert", e)
        }
    })?;

    let all_rows = tx
        .query(
            "SELECT id, action_kind, actor_pubkey_hex, summary, evidence_hash, action_nullifier, actor_pep_declared
             FROM signal_community_attestations
             WHERE signal_id = $1
             ORDER BY created_at ASC, id ASC",
            &[&input.signal_id],
        )
        .await
        .map_err(|e| pg_err("attest_load_all", e))?;

    type AttestReconcileRow =
        (String, String, String, String, Option<String>, Option<String>, bool);
    let parsed_rows: Vec<AttestReconcileRow> = all_rows
            .into_iter()
            .map(|r| {
                (
                    r.get(0),
                    r.get(1),
                    r.get(2),
                    r.get(3),
                    r.get(4),
                    r.get(5),
                    r.get::<_, i32>(6) != 0,
                )
            })
            .collect();

    let subject = sha256(input.signal_id.as_bytes());
    let epoch = current_stage.max(1) as u64;
    let mut witnesses: Vec<(String, SignedWitness)> = Vec::with_capacity(parsed_rows.len());
    for (row_id, kind, pk_hex, sum, ev_h, row_nullif, _) in &parsed_rows {
        let Some(issuer_bytes) = witness_issuer_bytes(row_nullif.as_deref(), pk_hex)
        else {
            continue;
        };
        let cond = if kind == "confirm_resolution" {
            SCALE
        } else {
            0
        };
        let dig =
            sha256(format!("{kind}|{sum}|{}", ev_h.as_deref().unwrap_or("")).as_bytes());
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
    let outcome = cross_witness_reconcile(&subject, epoch, &refs).map_err(|e| {
        StoreError::Conflict(format!("Falha CRDT cross_witness_reconcile: {e:?}"))
    })?;

    let mut equivocating_issuers: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut equivocation_detected = false;
    if let WitnessOutcome::Conflicted { certificates, .. } = outcome {
        equivocation_detected = true;
        for cert in certificates {
            equivocating_issuers.insert(cert.issuer);
            let issuer_hex = hex::encode(cert.issuer);
            pg_persist_equivocation_certificate(
                &tx,
                "signal",
                &input.signal_id,
                &territory_id,
                &format!("witness:{issuer_hex}:claim_a"),
                &format!("witness:{issuer_hex}:claim_b"),
                "citizen_witness_equivocation",
                &cert,
                &now_str,
            )
            .await?;
        }
    }

    let valid_for_action: BTreeSet<[u8; 32]> = parsed_rows
        .iter()
        .filter(|(_, kind, _, _, _, _, _)| kind == &input.action_kind)
        .filter_map(|(_, _, pk_hex, _, _, row_nullif, _)| {
            witness_issuer_bytes(row_nullif.as_deref(), pk_hex)
        })
        .filter(|issuer| !equivocating_issuers.contains(issuer))
        .collect();
    let pep_issuers: BTreeSet<[u8; 32]> = parsed_rows
        .iter()
        .filter(|(_, kind, _, _, _, _, is_pep)| kind == &input.action_kind && *is_pep)
        .filter_map(|(_, _, pk_hex, _, _, row_nullif, _)| {
            witness_issuer_bytes(row_nullif.as_deref(), pk_hex)
        })
        .filter(|issuer| !equivocating_issuers.contains(issuer))
        .collect();

    let quorum_count = valid_for_action.len();
    let pep_quorum_count = pep_issuers.len();
    let mut quorum_required = COMMUNITY_QUORUM_THRESHOLD;
    let mut quorum_kind = "citizen_witness_quorum";
    if input.action_kind == "contest" {
        let has_sector_council: bool = tx
            .query_one(
                "SELECT EXISTS(
                    SELECT 1 FROM signal_authority_targets sat
                    JOIN authority_units au ON au.id = sat.authority_unit_id
                    WHERE sat.signal_id = $1 AND au.unit_kind = 'rights_or_policy_council'
                )",
                &[&input.signal_id],
            )
            .await
            .map_err(|e| pg_err("attest_has_council", e))?
            .get(0);
        let has_s3_div: bool = tx
            .query_one(
                "SELECT EXISTS(
                    SELECT 1 FROM algedonic_signals s
                    JOIN field_audits_s3star fa ON (
                        (s.contract_id IS NOT NULL AND fa.contract_id = s.contract_id)
                        OR (s.facility_id IS NOT NULL AND fa.facility_id = s.facility_id)
                    )
                    WHERE s.id = $1
                      AND fa.finding_status IN ('irregularity_found', 'access_denied')
                )",
                &[&input.signal_id],
            )
            .await
            .map_err(|e| pg_err("attest_has_s3", e))?
            .get(0);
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

    let current_issuer_bytes =
        witness_issuer_bytes(norm_nullifier, &norm_pk).unwrap_or(pk_arr);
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
            let entry = pg_apply_community_contest(
                &tx,
                &input.signal_id,
                current_stage,
                None,
                contested_auth,
                sum_ref,
                input.evidence_hash.as_deref(),
                quorum_kind,
                quorum_count,
                input.actor_pep_declared,
                pep_quorum_count,
                &now_str,
            )
            .await?;
            new_tier = String::from("escalated");
            ledger_entry = Some(entry);
        } else {
            let entry = pg_apply_community_resolution_confirm(
                &tx,
                &input.signal_id,
                current_stage,
                &primary_auth_id,
                None,
                sum_ref,
                input.evidence_hash.as_deref(),
                "citizen_witness_quorum",
                quorum_count,
                input.actor_pep_declared,
                pep_quorum_count,
                &now_str,
            )
            .await?;
            new_tier = String::from("resolved_confirmed");
            ledger_entry = Some(entry);
        }
    }

    let _ = BTreeMap::<String, ()>::new();
    tx.commit()
        .await
        .map_err(|e| pg_err("attest_commit", e))?;

    if let Some(ctx) = outbox_ctx {
        let _ = pg_emit_signal_outbox_event(
            &client,
            ctx,
            &input.signal_id,
            new_tier == "escalated",
        )
        .await;
    }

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

pub(super) async fn pg_submit_mediated_signal(store: &PostgresCivicStore, input: &MediatedSignalInput,
        outbox_ctx: Option<&OutboxSignerContext>,) -> StoreResult<SignalReceiptOut> {
    store.ensure_writable()?;
    let cfg = AlgedoniaConfig::default();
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
            "mediated_entity_kind inválido: esperado 'osc', 'suas', 'conselho_tutelar', 'policy_council' ou 'external_guarantor'.",
        )));
    };
    if entity_kind == MediatedEntityKind::RegulatoryBody {
        return Err(StoreError::BadRequest(String::from(
            "Entidade reguladora (regulatory_body) não é elegível para mediação institucional nem como garantidor externo.",
        )));
    }

    let mut client = store.client().await?;
    let tx = client
        .transaction()
        .await
        .map_err(|e| pg_err("pg_med_sig_tx", e))?;

    let Some(profile) =
        pg_get_mediated_entity_profile(&tx, &input.mediated_entity_id).await?
    else {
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
    if !pg_entity_covers_signal_territory(&tx, &profile, &input.submit.territory_id).await?
    {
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
    let recent_count: i64 = tx
        .query_one(
            "SELECT COUNT(*)::BIGINT FROM audit_ledger
             WHERE event_type = 'mediated_signal_created'
               AND created_at >= $1
               AND payload_json::jsonb ->> 'mediated_entity_id' = $2",
            &[&window_start, &profile.entity_id],
        )
        .await
        .map_err(|e| pg_err("pg_med_rate_limit", e))?
        .get(0);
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

    let (domain_code, sphere, managing_auth_id) = pg_infer_dimensions_from_facility(
        &tx,
        input.submit.facility_id.as_deref(),
        input.submit.policy_domain_code.as_deref(),
        input.submit.federative_sphere.as_deref(),
    )
    .await?;
    let targets = pg_resolve_matrix_targets(
        &tx,
        &input.submit.territory_id,
        &domain_code,
        &input.submit.demand_nature,
        &sphere,
        managing_auth_id.as_deref(),
    )
    .await?;
    let primary_auth_id = select_primary_authority(&targets);

    let sla_days: i64 = tx
        .query_opt(
            "SELECT sla_days::BIGINT FROM authority_units WHERE id = $1",
            &[&primary_auth_id],
        )
        .await
        .map_err(|e| pg_err("pg_med_sla", e))?
        .map(|r| r.get(0))
        .unwrap_or(15);

    let now_str = now.format("%Y-%m-%dT%H:%M:%S+00:00").to_string();
    let sla_due = (now + Duration::days(sla_days))
        .format("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string();
    let eff_mun = if !input.mediated_municipality_id.trim().is_empty() {
        input.mediated_municipality_id.clone()
    } else {
        profile.municipality_id.clone()
    };
    let score_x100 =
        compute_algedonic_score_x100(input.submit.severity, 0, 1, 0, cfg.citizen_score_cap);
    let score = (score_x100 as f64) / 100.0;
    let initial_claims = [InstitutionalSourceClaim {
        entity_id: profile.entity_id.clone(),
        kind: entity_kind,
        municipality_id: eff_mun.clone(),
    }];
    let (trust_tier, suppress_vitrine) =
        evaluate_qualified_collective_mediation(&initial_claims, 0, score_x100, cfg);
    let (embargo_status, protective_embargo_until): (&str, Option<String>) =
        if input.submit.protective_mode || (trust_tier != "mediated_institutional" && suppress_vitrine) {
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
            format!("mediated:{}:{}", profile.entity_id, input.submit.territory_id)
                .as_bytes(),
        )
    } else {
        input.submit.reporter_pseudonym_hash.clone()
    };

    let sev_i32 = i32::try_from(input.submit.severity).unwrap_or(3);
    let summary_ref = clean_summary.as_str();
    let null_opt: Option<&str> = None;
    let subj = normalize_target_subject_fields(
        &ContractSubjectTargetInput::default(),
        input.submit.facility_id.as_deref(),
    )?;
    tx.execute(
        "INSERT INTO algedonic_signals (
            id, protocol_code, territory_id, facility_id,
            policy_domain_code, demand_nature, federative_sphere,
            primary_authority_unit_id, current_escalation_stage,
            severity, summary, external_protocol_channel, external_protocol_code,
            location_verification_status, reporter_pseudonym_hash, reporter_pep_declared,
            author_corroborate_nullifier, author_attest_nullifier, trust_tier,
            algedonic_score_x100, embargo_status, protective_embargo_until,
            target_subject_kind, contract_id, contractor_id, contractor_cnpj,
            cnpj_root_8, concession_id,
            created_at, updated_at, sla_due_at
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1, $9, $10, $11, $12, $13, $14, 0, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29)",
        &[
            &signal_id,
            &protocol_code,
            &input.submit.territory_id,
            &input.submit.facility_id,
            &domain_code,
            &input.submit.demand_nature,
            &sphere,
            &primary_auth_id,
            &sev_i32,
            &summary_ref,
            &ext_channel,
            &ext_code,
            &input.submit.location_verification_status,
            &reporter_hash,
            &null_opt,
            &null_opt,
            &trust_tier,
            &score_x100,
            &embargo_status,
            &protective_embargo_until,
            &subj.target_subject_kind,
            &subj.contract_id,
            &subj.contractor_id,
            &subj.contractor_cnpj,
            &subj.cnpj_root_8,
            &subj.concession_id,
            &now_str,
            &now_str,
            &sla_due,
        ],
    )
    .await
    .map_err(|e| pg_err("pg_med_insert", e))?;

    for t in &targets {
        let st = initial_target_status(
            &t.raci_role,
            t.can_receive_direct_dispatch,
            t.activation_stage,
            1,
        );
        let tid_row = Uuid::new_v4().to_string();
        let act_i32 = i32::try_from(t.activation_stage).unwrap_or(1);
        tx.execute(
            "INSERT INTO signal_authority_targets (
                id, signal_id, authority_unit_id, mandate_id, raci_role,
                activation_stage, assignment_origin, added_by_org_id,
                justification, status, created_at, updated_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, NULL, $8, $9, $10, $11)",
            &[
                &tid_row,
                &signal_id,
                &t.authority_unit_id,
                &t.mandate_id,
                &t.raci_role,
                &act_i32,
                &t.assignment_origin,
                &t.justification,
                &st,
                &now_str,
                &now_str,
            ],
        )
        .await
        .map_err(|e| pg_err("pg_med_target", e))?;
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
    let summary_sha = sha256_hex(summary_ref.as_bytes());
    let ev_id = Uuid::new_v4().to_string();
    tx.execute(
        "INSERT INTO authority_events (
            id, signal_id, authority_unit_id, community_org_id,
            event_kind, stage, summary, evidence_hash, verified_by_authority, created_at
        ) VALUES ($1, $2, $3, $4, 'mediated_intake', 1, $5, $6, 0, $7)",
        &[
            &ev_id,
            &signal_id,
            &intake_auth_unit_id,
            &intake_org_id,
            &intake_summary,
            &summary_sha,
            &now_str,
        ],
    )
    .await
    .map_err(|e| pg_err("pg_med_auth_ev", e))?;

    let entry = pg_append_ledger_event(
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
            "embargo_status": embargo_status,
            "protective_embargo_until": protective_embargo_until,
            "mediated_entity_id": profile.entity_id,
            "mediated_entity_kind": entity_kind.as_str(),
            "mediated_municipality_id": eff_mun,
            "actor_pubkey_hex": input.actor_pubkey_hex,
            "algedonic_score": score,
            "algedonic_score_x100": score_x100,
        }),
        Some(&now_str),
    )
    .await?;

    tx.commit()
        .await
        .map_err(|e| pg_err("pg_med_commit", e))?;

    if let Some(ctx) = outbox_ctx {
        let _ = pg_emit_signal_outbox_event(&client, ctx, &signal_id, false).await;
    }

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
        carcara_collected: false,
        carcara_verbal_consent: false,
        burst_review_kind: None,
    })
}

pub(super) async fn pg_record_reopen_attestation_only(store: &PostgresCivicStore, input: &ReopenSignalInput,) -> StoreResult<ReopenSignalReceipt> {
    store.ensure_writable()?;
    let now = Utc::now();
    let mut client = store.client().await?;
    let tx = client
        .transaction()
        .await
        .map_err(|e| pg_err("pg_reopen_att_tx", e))?;
    let (
        _protocol_code,
        _territory_id,
        _current_stage,
        _resolved_at,
        clean_summary,
        norm_ev,
        cit_pk,
        cit_sig,
    ) = pg_validate_reopen_preconditions(&tx, input, now).await?;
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
    let att_id = Uuid::new_v4().to_string();
    let pep_i32 = i32::from(input.actor_pep_declared);
    let sum_ref = clean_summary.as_str();
    let ev_ref = norm_ev.as_str();
    let null_auth: Option<&str> = None;

    tx.execute(
        "INSERT INTO signal_community_attestations (
            id, signal_id, action_kind, contested_authority_id,
            actor_pubkey_hex, actor_signature_hex, summary, evidence_hash,
            actor_pep_declared, action_nullifier, created_at
         ) VALUES ($1, $2, 'reopen', $3, $4, $5, $6, $7, $8, $9, $10)",
        &[
            &att_id,
            &input.signal_id,
            &null_auth,
            &norm_pk,
            &norm_sig,
            &sum_ref,
            &ev_ref,
            &pep_i32,
            &norm_nullif,
            &now_str,
        ],
    )
    .await
    .map_err(|e| {
        if is_unique_violation(&e) {
            StoreError::Conflict(String::from(
                "Este cidadão ou chave já atestou a reabertura deste sinal.",
            ))
        } else {
            pg_err("pg_reopen_att_insert", e)
        }
    })?;

    let quorum_count: i64 = tx
        .query_one(
            "SELECT COUNT(*)::BIGINT FROM signal_community_attestations
             WHERE signal_id = $1 AND action_kind = 'reopen'",
            &[&input.signal_id],
        )
        .await
        .map_err(|e| pg_err("pg_reopen_att_cnt", e))?
        .get(0);

    tx.commit()
        .await
        .map_err(|e| pg_err("pg_reopen_att_commit", e))?;
    Ok(ReopenSignalReceipt {
        signal_id: input.signal_id.clone(),
        action_kind: String::from("reopen"),
        quorum_count: quorum_count as usize,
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

pub(super) async fn pg_commit_reopen_resolved_signal(store: &PostgresCivicStore, input: &ReopenSignalInput,
        reopen_log_seq: u64,
        reopen_seal_hash: &str,
        prior_control_seq: u64,
        escrow_deposit: u64,
        outbox_ctx: Option<&OutboxSignerContext>,) -> StoreResult<ReopenSignalReceipt> {
    store.ensure_writable()?;
    let now = Utc::now();
    let mut client = store.client().await?;
    let tx = client
        .transaction()
        .await
        .map_err(|e| pg_err("pg_reopen_commit_tx", e))?;
    let (
        protocol_code,
        territory_id,
        current_stage,
        _resolved_at,
        clean_summary,
        norm_ev,
        cit_pk,
        cit_sig,
    ) = pg_validate_reopen_preconditions(&tx, input, now).await?;

    let now_str = now.format("%Y-%m-%dT%H:%M:%S+00:00").to_string();
    let new_sla_due = (now + Duration::days(RESPONSE_REVIEW_SLA_DAYS))
        .format("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string();

    let (quorum_kind, quorum_count) = if input
        .community_org_id
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        ("verified_real_osc", 1usize)
    } else if let (Some(norm_pk), Some(norm_sig)) = (cit_pk, cit_sig) {
        let norm_nullif = input
            .action_nullifier
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let att_id = Uuid::new_v4().to_string();
        let pep_i32 = i32::from(input.actor_pep_declared);
        let sum_ref = clean_summary.as_str();
        let ev_ref = norm_ev.as_str();
        let null_auth: Option<&str> = None;
        tx.execute(
            "INSERT INTO signal_community_attestations (
                id, signal_id, action_kind, contested_authority_id,
                actor_pubkey_hex, actor_signature_hex, summary, evidence_hash,
                actor_pep_declared, action_nullifier, created_at
             ) VALUES ($1, $2, 'reopen', $3, $4, $5, $6, $7, $8, $9, $10)",
            &[
                &att_id,
                &input.signal_id,
                &null_auth,
                &norm_pk,
                &norm_sig,
                &sum_ref,
                &ev_ref,
                &pep_i32,
                &norm_nullif,
                &now_str,
            ],
        )
        .await
        .map_err(|e| {
            if is_unique_violation(&e) {
                StoreError::Conflict(String::from(
                    "Este cidadão ou chave já atestou a reabertura deste sinal.",
                ))
            } else {
                pg_err("pg_reopen_commit_att", e)
            }
        })?;
        let cnt: i64 = tx
            .query_one(
                "SELECT COUNT(*)::BIGINT FROM signal_community_attestations
                 WHERE signal_id = $1 AND action_kind = 'reopen'",
                &[&input.signal_id],
            )
            .await
            .map_err(|e| pg_err("pg_reopen_commit_cnt", e))?
            .get(0);
        if (cnt as usize) < COMMUNITY_QUORUM_THRESHOLD {
            return Err(StoreError::Conflict(format!(
                "Quórum insuficiente para reabertura ({cnt}/{}).",
                COMMUNITY_QUORUM_THRESHOLD
            )));
        }
        ("citizen_witness_quorum", cnt as usize)
    } else {
        ("operator_attested", 1usize)
    };

    let primary_auth_id: String = tx
        .query_one(
            "SELECT primary_authority_unit_id FROM algedonic_signals WHERE id = $1",
            &[&input.signal_id],
        )
        .await
        .map_err(|e| pg_err("pg_reopen_auth", e))?
        .get(0);

    let updated_rows = tx
        .execute(
            "UPDATE algedonic_signals
             SET trust_tier = 'reopened', sla_due_at = $1, updated_at = $2
             WHERE id = $3 AND trust_tier = 'resolved_confirmed'",
            &[&new_sla_due, &now_str, &input.signal_id],
        )
        .await
        .map_err(|e| pg_err("pg_reopen_upd", e))?;
    if updated_rows == 0 {
        return Err(StoreError::Conflict(String::from(
            "Sinal não está mais em resolved_confirmed para reabertura.",
        )));
    }

    let cur_stage_i32 = i32::try_from(current_stage).unwrap_or(1);
    tx.execute(
        "UPDATE signal_authority_targets
         SET status = 'active', updated_at = $1
         WHERE signal_id = $2 AND activation_stage <= $3 AND status = 'responded'",
        &[&now_str, &input.signal_id, &cur_stage_i32],
    )
    .await
    .map_err(|e| pg_err("pg_reopen_targets", e))?;

    let event_id = Uuid::new_v4().to_string();
    let org_opt = input
        .community_org_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let sum_ref = clean_summary.as_str();
    let ev_ref = norm_ev.as_str();
    tx.execute(
        "INSERT INTO authority_events (
            id, signal_id, authority_unit_id, community_org_id,
            event_kind, stage, summary, evidence_hash, verified_by_authority, created_at
        ) VALUES ($1, $2, $3, $4, 'signal_reopened', $5, $6, $7, 0, $8)",
        &[
            &event_id,
            &input.signal_id,
            &primary_auth_id,
            &org_opt,
            &cur_stage_i32,
            &sum_ref,
            &ev_ref,
            &now_str,
        ],
    )
    .await
    .map_err(|e| pg_err("pg_reopen_ev", e))?;

    let dedup_seed = format!(
        "sig|{}|reopened|log{reopen_log_seq}",
        input.signal_id
    );
    let title = format!("Sinal reaberto com nova evidência · {protocol_code}");
    let _ = pg_record_algedonic_notification(
        &tx,
        &NewAlgedonicNotification {
            dedup_seed: &dedup_seed,
            territory_id: Some(&territory_id),
            category: "signal_lifecycle",
            polarity: "pain",
            severity: 4,
            title: &title,
            summary: sum_ref,
            source_code: Some("algedonia_signals"),
            entity_type: Some("signal"),
            entity_id: Some(&input.signal_id),
            payload_sha256: Some(ev_ref),
            metadata_json: "{}",
            created_at: &now_str,
        },
    )
    .await;

    let entry = pg_append_ledger_event(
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
    )
    .await?;

    tx.commit()
        .await
        .map_err(|e| pg_err("pg_reopen_commit", e))?;

    if let Some(ctx) = outbox_ctx {
        let _ = pg_emit_signal_outbox_event(&client, ctx, &input.signal_id, true).await;
    }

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

pub(super) async fn pg_retract_signal(store: &PostgresCivicStore, input: &RetractSignalInput,
        outbox_ctx: Option<&OutboxSignerContext>,) -> StoreResult<RetractSignalReceipt> {
    store.ensure_writable()?;
    let clean_summary = sanitize_signal_text(&input.summary)?;
    let mut client = store.client().await?;
    let tx = client
        .transaction()
        .await
        .map_err(|e| pg_err("pg_retract_tx", e))?;

    let sig = tx
        .query_opt(
            "SELECT current_escalation_stage::BIGINT, primary_authority_unit_id, trust_tier
             FROM algedonic_signals WHERE id = $1",
            &[&input.signal_id],
        )
        .await
        .map_err(|e| pg_err("pg_retract_sig", e))?;
    let Some(sr) = sig else {
        return Err(StoreError::NotFound(format!(
            "Sinal inexistente: {}",
            input.signal_id
        )));
    };
    let stage: i64 = sr.get(0);
    let primary_auth_id: String = sr.get(1);
    let previous_tier: String = sr.get(2);
    if matches!(previous_tier.as_str(), "resolved_confirmed" | "retracted") {
        return Err(StoreError::Conflict(format!(
            "Retratação recusada no estado '{previous_tier}'."
        )));
    }

    let org_opt = input
        .community_org_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let mut is_org = false;
    if let Some(oid) = org_opt {
        let prof = pg_get_mediated_entity_profile(&tx, oid)
            .await?
            .ok_or_else(|| StoreError::NotFound(format!("Entidade inexistente: {oid}")))?;
        is_org = prof.is_community_org;
        if is_org {
            pg_ensure_verified_active_osc(&tx, oid).await?;
        }
    }

    let remaining_corroborations: i64 = if let Some(oid) = org_opt {
        tx.query_one(
            "SELECT COUNT(*)::BIGINT FROM signal_corroborations
             WHERE signal_id = $1 AND COALESCE(community_org_id, '') <> $2",
            &[&input.signal_id, &oid],
        )
        .await
        .map_err(|e| pg_err("pg_retract_cnt_org", e))?
        .get(0)
    } else {
        tx.query_one(
            "SELECT COUNT(*)::BIGINT FROM signal_corroborations WHERE signal_id = $1",
            &[&input.signal_id],
        )
        .await
        .map_err(|e| pg_err("pg_retract_cnt", e))?
        .get(0)
    };

    let retracted_to_terminal = remaining_corroborations == 0;
    let new_trust_tier = if retracted_to_terminal {
        String::from("retracted")
    } else {
        previous_tier.clone()
    };

    let now_str = utc_now_iso();
    let event_id = Uuid::new_v4().to_string();
    let fk_org = if is_org { org_opt } else { None };
    let stage_i32 = i32::try_from(stage).unwrap_or(1);
    let sum_ref = clean_summary.as_str();

    tx.execute(
        "INSERT INTO authority_events (
            id, signal_id, authority_unit_id, community_org_id,
            event_kind, stage, summary, evidence_hash, verified_by_authority, created_at
        ) VALUES ($1, $2, $3, $4, 'author_retracted', $5, $6, NULL, 0, $7)",
        &[
            &event_id,
            &input.signal_id,
            &primary_auth_id,
            &fk_org,
            &stage_i32,
            &sum_ref,
            &now_str,
        ],
    )
    .await
    .map_err(|e| pg_err("pg_retract_ev", e))?;

    if retracted_to_terminal {
        tx.execute(
            "UPDATE algedonic_signals SET trust_tier = 'retracted', updated_at = $1 WHERE id = $2",
            &[&now_str, &input.signal_id],
        )
        .await
        .map_err(|e| pg_err("pg_retract_upd", e))?;
    } else {
        tx.execute(
            "UPDATE algedonic_signals SET updated_at = $1 WHERE id = $2",
            &[&now_str, &input.signal_id],
        )
        .await
        .map_err(|e| pg_err("pg_retract_touch", e))?;
    }

    let entry = pg_append_ledger_event(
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
    )
    .await?;

    tx.commit()
        .await
        .map_err(|e| pg_err("pg_retract_commit", e))?;

    if let Some(ctx) = outbox_ctx {
        let _ = pg_emit_signal_outbox_event(&client, ctx, &input.signal_id, false).await;
    }

    Ok(RetractSignalReceipt {
        signal_id: input.signal_id.clone(),
        previous_tier,
        new_trust_tier,
        retracted_to_terminal,
        remaining_corroborations,
        ledger_entry: entry,
    })
}

pub(super) async fn pg_sweep_overdue_response_reviews(store: &PostgresCivicStore, territory_id: Option<&str>,
        limit: usize,
        outbox_ctx: Option<&OutboxSignerContext>,) -> StoreResult<OverdueReviewSweepOut> {
    store.ensure_writable()?;
    let mut client = store.client().await?;
    let now_str = utc_now_iso();
    let lim = i64::try_from(limit.clamp(1, 200)).unwrap_or(50);
    let scope = territory_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let rows = if let Some(ref tid) = scope {
        let sql = format!(
            "SELECT id FROM algedonic_signals
             WHERE territory_id IN ({PG_TERRITORY_SUBTREE_SQL})
               AND trust_tier = 'response_under_review'
               AND sla_due_at IS NOT NULL
               AND sla_due_at < $2
             ORDER BY sla_due_at ASC LIMIT $3"
        );
        client
            .query(&sql, &[tid, &now_str, &lim])
            .await
            .map_err(|e| pg_err("pg_sweep_review_scoped", e))?
    } else {
        client
            .query(
                "SELECT id FROM algedonic_signals
                 WHERE trust_tier = 'response_under_review'
                   AND sla_due_at IS NOT NULL
                   AND sla_due_at < $1
                 ORDER BY sla_due_at ASC LIMIT $2",
                &[&now_str, &lim],
            )
            .await
            .map_err(|e| pg_err("pg_sweep_review_all", e))?
    };

    let mut escalated_signal_ids = Vec::with_capacity(rows.len());
    for r in rows {
        let sid: String = r.get(0);
        let tx = client
            .transaction()
            .await
            .map_err(|e| pg_err("pg_sweep_tx", e))?;
        if pg_escalate_overdue_signal_tx(
            &tx,
            &sid,
            "Prazo de revisão comunitária expirado sem confirmação ou contestação em response_under_review.",
        )
        .await
        .is_ok()
        {
            tx.commit()
                .await
                .map_err(|e| pg_err("pg_sweep_commit", e))?;
            if let Some(ctx) = outbox_ctx {
                let _ = pg_emit_signal_outbox_event(&client, ctx, &sid, true).await;
            }
            escalated_signal_ids.push(sid);
        }
    }
    Ok(OverdueReviewSweepOut {
        swept_count: escalated_signal_ids.len(),
        escalated_signal_ids,
    })
}
