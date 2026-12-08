//! PostgreSQL read queries, dossier assembly, routing context, and reopen prechecks for signals.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use capiba_core::algedonia::{
    DEFAULT_REOPEN_COOLDOWN_SECS, InstitutionalSourceClaim, MediatedEntityKind, classify_institutional_kind,
};
use capiba_core::ledger::GENESIS_HASH;
use capiba_core::privacy::sanitize_signal_text;
use capiba_core::sha256::sha256_hex;
use chrono::{DateTime, Utc};
use deadpool_postgres::GenericClient;
use serde_json::{Value, json};
use tokio_postgres::types::ToSql;
use uuid::Uuid;

use crate::algedonia_repo::{
    AuthorityEventOut, COMMUNITY_QUORUM_THRESHOLD, CorroborationCountsOut, MediatedEntityProfileOut, ReopenPrecheckOut, ReopenSignalInput, SignalDetailOut, SignalSummaryOut, SignalTargetOut, SignalTransitionAction, community_attestation_message, ensure_valid_transition,
    extract_entity_pubkeys_hex,
    validate_substantive_evidence_hash,
};
use crate::error::{StoreError, StoreResult};
use crate::ledger_repo::{canonical_json, utc_now_iso};
use crate::ports::{
    PreviewRoutingOut, SignalDispatchContextOut,
    SignalRoutingContextOut, SurvivalClockInputs,
};
use crate::pqc::{HybridKeypair, verify_ed25519_strict_hex};
use crate::reputation_repo::{OPEN_TIERS, SimilarSignalOut, render_formal_letter_text};

use super::super::capital::pg_get_signal_capital_context;
use super::super::ledger::pg_append_ledger_event;
use super::super::territory::{
    PG_TERRITORY_SUBTREE_SQL, pg_ensure_verified_active_osc, pg_evaluate_structural_load,
    pg_get_territory_ancestry, pg_list_top_territory_mandates,
};
use super::super::{PostgresCivicStore, pg_err};


use super::{
    PG_SIGNAL_SUMMARY_SELECT, pg_infer_dimensions_from_facility,
    pg_resolve_matrix_targets, row_to_pg_signal_summary,
};

#[allow(clippy::too_many_arguments)]
pub(crate) async fn pg_list_signals_page_filtered<C: GenericClient + Sync>(
    client: &C,
    territory_id: Option<&str>,
    policy_domain_code: Option<&str>,
    trust_tier: Option<&str>,
    min_stage: Option<i64>,
    exclude_flagged_anomalies: bool,
    limit: usize,
    offset: usize,
) -> StoreResult<(Vec<SignalSummaryOut>, i64)> {
    let mut clauses: Vec<String> = Vec::new();
    let mut owned_str: Vec<String> = Vec::new();
    enum BindSlot {
        Str(usize),
        StrVec(Vec<String>),
        I32(i32),
    }
    let mut slots: Vec<BindSlot> = Vec::new();

    if let Some(tid) = territory_id.filter(|s| !s.trim().is_empty()) {
        let idx = slots.len() + 1;
        owned_str.push(tid.to_owned());
        slots.push(BindSlot::Str(owned_str.len() - 1));
        clauses.push(format!(
            "s.territory_id IN (WITH RECURSIVE territory_subtree(id, depth) AS (
                SELECT id, 0 FROM territories WHERE id = ${idx}
                UNION ALL
                SELECT t2.id, st.depth + 1 FROM territories t2 JOIN territory_subtree st ON t2.parent_id = st.id WHERE st.depth < 16
            ) SELECT id FROM territory_subtree)"
        ));
    }
    if let Some(dom) = policy_domain_code.filter(|s| !s.trim().is_empty()) {
        let idx = slots.len() + 1;
        owned_str.push(dom.to_owned());
        slots.push(BindSlot::Str(owned_str.len() - 1));
        clauses.push(format!("s.policy_domain_code = ${idx}"));
    }
    if let Some(tier) = trust_tier.filter(|s| !s.trim().is_empty()) {
        let idx = slots.len() + 1;
        owned_str.push(tier.to_owned());
        slots.push(BindSlot::Str(owned_str.len() - 1));
        clauses.push(format!("s.trust_tier = ${idx}"));
    }
    if exclude_flagged_anomalies {
        clauses.push("s.trust_tier <> 'flagged_anomaly'".to_owned());
    }
    if let Some(ms) = min_stage {
        let idx = slots.len() + 1;
        slots.push(BindSlot::I32(i32::try_from(ms).unwrap_or(i32::MAX)));
        clauses.push(format!("s.current_escalation_stage >= ${idx}"));
    }

    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", clauses.join(" AND "))
    };
    let cand_sql = format!(
        "SELECT s.id, s.target_subject_kind, s.trust_tier, s.created_at,
                s.contract_id, s.concession_id, s.facility_id
         FROM algedonic_signals s{where_sql}
           {} s.target_subject_kind IN ('public_contract', 'concession_operator')
           AND s.trust_tier IN ('logged', 'flagged_anomaly')",
        if clauses.is_empty() { " WHERE" } else { " AND" }
    );
    let base_params: Vec<&(dyn ToSql + Sync)> = slots
        .iter()
        .map(|slot| match slot {
            BindSlot::Str(i) => &owned_str[*i] as &(dyn ToSql + Sync),
            BindSlot::StrVec(v) => v as &(dyn ToSql + Sync),
            BindSlot::I32(v) => v as &(dyn ToSql + Sync),
        })
        .collect();
    let cand_rows = client
        .query(&cand_sql, &base_params)
        .await
        .map_err(|e| pg_err("list_signals_candidates", e))?;
    let now = Utc::now();
    let mut suppressed_ids: Vec<String> = Vec::new();
    for r in cand_rows {
        let sig_id: String = r.get(0);
        let kind: String = r.get(1);
        let tier: String = r.get(2);
        let created_at: String = r.get(3);
        let contract_id: Option<String> = r.get(4);
        let concession_id: Option<String> = r.get(5);
        let facility_id: Option<String> = r.get(6);
        let elapsed_hours = DateTime::parse_from_rfc3339(&created_at)
            .map(|dt| (now - dt.with_timezone(&Utc)).num_hours())
            .unwrap_or(0);
        let has_s3_div: bool = client
            .query_one(
                "SELECT EXISTS(
                    SELECT 1 FROM field_audits_s3star fa
                    WHERE fa.finding_status IN ('irregularity_found', 'access_denied')
                      AND (
                          ($1::TEXT IS NOT NULL AND fa.contract_id = $1)
                          OR ($2::TEXT IS NOT NULL AND fa.facility_id = $2)
                      )
                )",
                &[&contract_id, &facility_id],
            )
            .await
            .map_err(|e| pg_err("list_signals_s3_div", e))?
            .get(0);
        let is_continuous = if kind == "concession_operator" || concession_id.is_some() {
            true
        } else if let Some(ref cid) = contract_id {
            let meta_opt: Option<String> = client
                .query_opt(
                    "SELECT metadata_json FROM public_contracts WHERE id = $1",
                    &[cid],
                )
                .await
                .map_err(|e| pg_err("list_signals_contract_meta", e))?
                .map(|m| m.get(0));
            let fac_cnt: i64 = client
                .query_one(
                    "SELECT COUNT(*)::BIGINT FROM contract_facilities WHERE contract_id = $1",
                    &[cid],
                )
                .await
                .map_err(|e| pg_err("list_signals_fac_cnt", e))?
                .get(0);
            fac_cnt >= 2
                || meta_opt.as_deref().is_some_and(|m| {
                    m.contains("\"continuous\":true")
                        || m.contains("\"continuous\": true")
                        || m.contains("\"is_continuous\":true")
                })
        } else {
            false
        };
        let (k_distinct, distinct_locs): (i64, i64) = if let Some(ref conc_id) = concession_id {
            let k_authors: i64 = client
                .query_one(
                    "SELECT COUNT(DISTINCT COALESCE(author_corroborate_nullifier, reporter_pseudonym_hash))::BIGINT
                     FROM algedonic_signals WHERE concession_id = $1 AND trust_tier <> 'retracted'",
                    &[conc_id],
                )
                .await
                .map_err(|e| pg_err("list_signals_conc_ka", e))?
                .get(0);
            let k_corr: i64 = client
                .query_one(
                    "SELECT COUNT(DISTINCT COALESCE(sc.action_nullifier, sc.corroborator_ref_hash))::BIGINT
                     FROM signal_corroborations sc
                     JOIN algedonic_signals s ON s.id = sc.signal_id
                     WHERE s.concession_id = $1 AND s.trust_tier <> 'retracted'",
                    &[conc_id],
                )
                .await
                .map_err(|e| pg_err("list_signals_conc_kc", e))?
                .get(0);
            let locs: i64 = client
                .query_one(
                    "SELECT COUNT(DISTINCT CASE WHEN facility_id IS NOT NULL THEN 'f:' || facility_id ELSE 't:' || territory_id END)::BIGINT
                     FROM algedonic_signals WHERE concession_id = $1 AND trust_tier <> 'retracted'",
                    &[conc_id],
                )
                .await
                .map_err(|e| pg_err("list_signals_conc_locs", e))?
                .get(0);
            (k_authors.saturating_add(k_corr), locs)
        } else if let Some(ref cid) = contract_id {
            let k_authors: i64 = client
                .query_one(
                    "SELECT COUNT(DISTINCT COALESCE(author_corroborate_nullifier, reporter_pseudonym_hash))::BIGINT
                     FROM algedonic_signals WHERE contract_id = $1 AND trust_tier <> 'retracted'",
                    &[cid],
                )
                .await
                .map_err(|e| pg_err("list_signals_ctr_ka", e))?
                .get(0);
            let k_corr: i64 = client
                .query_one(
                    "SELECT COUNT(DISTINCT COALESCE(sc.action_nullifier, sc.corroborator_ref_hash))::BIGINT
                     FROM signal_corroborations sc
                     JOIN algedonic_signals s ON s.id = sc.signal_id
                     WHERE s.contract_id = $1 AND s.trust_tier <> 'retracted'",
                    &[cid],
                )
                .await
                .map_err(|e| pg_err("list_signals_ctr_kc", e))?
                .get(0);
            let locs: i64 = client
                .query_one(
                    "SELECT COUNT(DISTINCT CASE WHEN facility_id IS NOT NULL THEN 'f:' || facility_id ELSE 't:' || territory_id END)::BIGINT
                     FROM algedonic_signals WHERE contract_id = $1 AND trust_tier <> 'retracted'",
                    &[cid],
                )
                .await
                .map_err(|e| pg_err("list_signals_ctr_locs", e))?
                .get(0);
            (k_authors.saturating_add(k_corr), locs)
        } else {
            let k_corr: i64 = client
                .query_one(
                    "SELECT COUNT(DISTINCT COALESCE(action_nullifier, corroborator_ref_hash))::BIGINT
                     FROM signal_corroborations WHERE signal_id = $1",
                    &[&sig_id],
                )
                .await
                .map_err(|e| pg_err("list_signals_sig_kc", e))?
                .get(0);
            (1_i64.saturating_add(k_corr), 1)
        };
        if crate::algedonia_repo::is_contract_subject_suppressed_pre_quorum(
            &kind,
            &tier,
            k_distinct,
            elapsed_hours,
            distinct_locs,
            is_continuous,
            has_s3_div,
        ) {
            suppressed_ids.push(sig_id);
        }
    }
    if !suppressed_ids.is_empty() {
        let idx = slots.len() + 1;
        slots.push(BindSlot::StrVec(suppressed_ids));
        clauses.push(format!("NOT (s.id = ANY(${idx}))"));
    }

    let eff_where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", clauses.join(" AND "))
    };
    let count_sql = format!("SELECT COUNT(*)::BIGINT FROM algedonic_signals s{eff_where_sql}");
    let filter_params: Vec<&(dyn ToSql + Sync)> = slots
        .iter()
        .map(|slot| match slot {
            BindSlot::Str(i) => &owned_str[*i] as &(dyn ToSql + Sync),
            BindSlot::StrVec(v) => v as &(dyn ToSql + Sync),
            BindSlot::I32(v) => v as &(dyn ToSql + Sync),
        })
        .collect();
    let total_count: i64 = client
        .query_one(&count_sql, &filter_params)
        .await
        .map_err(|e| pg_err("list_signals_count", e))?
        .get(0);

    let plim = slots.len() + 1;
    let poff = slots.len() + 2;
    let sql = format!(
        "{PG_SIGNAL_SUMMARY_SELECT}{eff_where_sql} ORDER BY s.algedonic_score_x100 DESC, s.created_at DESC, s.id ASC LIMIT ${plim} OFFSET ${poff}"
    );
    let lim_i64 = limit as i64;
    let off_i64 = offset as i64;
    let mut page_params = filter_params;
    page_params.push(&lim_i64);
    page_params.push(&off_i64);

    let rows = client
        .query(&sql, &page_params)
        .await
        .map_err(|e| pg_err("list_signals", e))?;
    Ok((rows.iter().map(row_to_pg_signal_summary).collect(), total_count))
}

pub(crate) async fn pg_list_signals_page<C: GenericClient + Sync>(
    client: &C,
    territory_id: Option<&str>,
    policy_domain_code: Option<&str>,
    trust_tier: Option<&str>,
    min_stage: Option<i64>,
    limit: usize,
    offset: usize,
) -> StoreResult<(Vec<SignalSummaryOut>, i64)> {
    pg_list_signals_page_filtered(
        client,
        territory_id,
        policy_domain_code,
        trust_tier,
        min_stage,
        false,
        limit,
        offset,
    )
    .await
}

pub(crate) async fn pg_list_signals<C: GenericClient + Sync>(
    client: &C,
    territory_id: Option<&str>,
    policy_domain_code: Option<&str>,
    trust_tier: Option<&str>,
    min_stage: Option<i64>,
    limit: usize,
) -> StoreResult<Vec<SignalSummaryOut>> {
    let (rows, _) = pg_list_signals_page(
        client,
        territory_id,
        policy_domain_code,
        trust_tier,
        min_stage,
        limit,
        0,
    )
    .await?;
    Ok(rows)
}

pub(crate) async fn pg_get_signal_detail<C: GenericClient + Sync>(
    client: &C,
    signal_id: &str,
) -> StoreResult<SignalDetailOut> {
    let sql = format!("{PG_SIGNAL_SUMMARY_SELECT} WHERE s.id = $1");
    let sig_row = client
        .query_opt(&sql, &[&signal_id])
        .await
        .map_err(|e| pg_err("signal_detail_header", e))?;
    let Some(sr) = sig_row else {
        return Err(StoreError::NotFound(format!(
            "Sinal inexistente: {signal_id}"
        )));
    };
    let signal = row_to_pg_signal_summary(&sr);

    let target_rows = client
        .query(
            "SELECT sat.id, sat.authority_unit_id, au.name, au.branch, au.unit_kind, au.scope_level,
                    sat.mandate_id, sat.raci_role, sat.activation_stage::BIGINT, sat.assignment_origin,
                    sat.added_by_org_id, au.can_receive_direct_dispatch, sat.status,
                    sat.justification, sat.created_at, sat.updated_at
             FROM signal_authority_targets sat
             JOIN authority_units au ON au.id = sat.authority_unit_id
             WHERE sat.signal_id = $1
             ORDER BY sat.activation_stage ASC, sat.raci_role ASC, au.name ASC",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("signal_detail_targets", e))?;
    let targets: Vec<SignalTargetOut> = target_rows
        .into_iter()
        .map(|r| SignalTargetOut {
            id: r.get(0),
            authority_unit_id: r.get(1),
            authority_name: r.get(2),
            branch: r.get(3),
            unit_kind: r.get(4),
            scope_level: r.get(5),
            mandate_id: r.get(6),
            raci_role: r.get(7),
            activation_stage: r.get(8),
            assignment_origin: r.get(9),
            added_by_org_id: r.get(10),
            can_receive_direct_dispatch: r.get::<_, i32>(11) != 0,
            status: r.get(12),
            justification: r.get(13),
            created_at: r.get(14),
            updated_at: r.get(15),
        })
        .collect();

    let ev_rows = client
        .query(
            "SELECT ae.id, ae.signal_id, ae.authority_unit_id, au.name, ae.community_org_id,
                    ae.event_kind, ae.stage::BIGINT, ae.summary, ae.evidence_hash,
                    ae.verified_by_authority, ae.created_at
             FROM authority_events ae
             LEFT JOIN authority_units au ON au.id = ae.authority_unit_id
             WHERE ae.signal_id = $1
             ORDER BY ae.created_at ASC, ae.id ASC",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("signal_detail_events", e))?;
    let events: Vec<AuthorityEventOut> = ev_rows
        .into_iter()
        .map(|r| AuthorityEventOut {
            id: r.get(0),
            signal_id: r.get(1),
            authority_unit_id: r.get(2),
            authority_name: r.get(3),
            community_org_id: r.get(4),
            event_kind: r.get(5),
            stage: r.get(6),
            summary: r.get(7),
            evidence_hash: r.get(8),
            verified_by_authority: r.get::<_, i32>(9) != 0,
            created_at: r.get(10),
        })
        .collect();

    let pep_citizens: i64 = signal.pep_corroborations;
    let corroborations = CorroborationCountsOut {
        citizens: signal.citizen_corroborations,
        community_orgs: signal.org_corroborations,
        total: signal.citizen_corroborations + signal.org_corroborations,
        pep_citizens,
    };

    let att_row = client
        .query_one(
            "SELECT
                COALESCE(SUM(CASE WHEN action_kind = 'contest' THEN 1 ELSE 0 END), 0)::BIGINT,
                COALESCE(SUM(CASE WHEN action_kind = 'confirm_resolution' THEN 1 ELSE 0 END), 0)::BIGINT,
                COALESCE(SUM(CASE WHEN action_kind = 'contest' AND actor_pep_declared = 1 THEN 1 ELSE 0 END), 0)::BIGINT,
                COALESCE(SUM(CASE WHEN action_kind = 'confirm_resolution' AND actor_pep_declared = 1 THEN 1 ELSE 0 END), 0)::BIGINT
             FROM signal_community_attestations
             WHERE signal_id = $1",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("signal_detail_attestations", e))?;

    Ok(SignalDetailOut {
        signal,
        targets,
        corroborations,
        events,
        contest_quorum_count: att_row.get(0),
        confirm_quorum_count: att_row.get(1),
        pep_contest_attestations: att_row.get(2),
        pep_confirm_attestations: att_row.get(3),
    })
}


pub(super) async fn pg_resolve_municipality_id<C: GenericClient + Sync>(
    client: &C,
    territory_id: &str,
) -> StoreResult<String> {
    let row = client
        .query_opt(
            "WITH RECURSIVE ancestry(id, parent_id, level, depth) AS (
                SELECT id, parent_id, level, 0 FROM territories WHERE id = $1
                UNION ALL
                SELECT t.id, t.parent_id, t.level, a.depth + 1
                FROM territories t JOIN ancestry a ON t.id = a.parent_id
                WHERE a.depth < 16
             )
             SELECT id FROM ancestry WHERE level = 'municipality' ORDER BY depth ASC LIMIT 1",
            &[&territory_id],
        )
        .await
        .map_err(|e| pg_err("pg_resolve_municipality", e))?;
    Ok(row
        .map(|r| r.get::<_, String>(0))
        .unwrap_or_else(|| String::from(territory_id)))
}

pub(super) async fn pg_get_mediated_entity_profile<C: GenericClient + Sync>(
    client: &C,
    entity_id: &str,
) -> StoreResult<Option<MediatedEntityProfileOut>> {
    let clean_id = entity_id.trim();
    if clean_id.is_empty() {
        return Ok(None);
    }
    if let Some(row) = client
        .query_opt(
            "SELECT id, name, territory_id, org_type, verification_status, public_key_pem, contact_public_json
             FROM community_orgs WHERE id = $1",
            &[&clean_id],
        )
        .await
        .map_err(|e| pg_err("pg_mediated_org", e))?
    {
        let id: String = row.get(0);
        let name: String = row.get(1);
        let tid: String = row.get(2);
        let org_type: String = row.get(3);
        let ver_status: String = row.get(4);
        let pem_opt: Option<String> = row.get(5);
        let contact_raw: String = row.get(6);
        let rehab_phase: Option<String> = client
            .query_opt(
                "SELECT phase FROM community_org_rehab_states WHERE org_id = $1",
                &[&id],
            )
            .await
            .map_err(|e| pg_err("pg_mediated_rehab", e))?
            .map(|r| r.get(0));
        let verified_active =
            ver_status == "verified" && rehab_phase.as_deref() != Some("quarantined");
        let contact_json: Value = serde_json::from_str(&contact_raw).unwrap_or_else(|_| json!({}));
        let pubkeys_hex = extract_entity_pubkeys_hex(pem_opt.as_deref(), &contact_json);
        let kind = classify_institutional_kind(Some(&org_type), &id, &name);
        if kind == MediatedEntityKind::RegulatoryBody {
            return Ok(None);
        }
        let municipality_id = pg_resolve_municipality_id(client, &tid).await?;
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

    if let Some(row) = client
        .query_opt(
            "SELECT id, name, unit_kind, active, official_channels_json
             FROM authority_units WHERE id = $1",
            &[&clean_id],
        )
        .await
        .map_err(|e| pg_err("pg_mediated_auth", e))?
    {
        let id: String = row.get(0);
        let name: String = row.get(1);
        let unit_kind: String = row.get(2);
        let active_i: i32 = row.get(3);
        let channels_raw: String = row.get(4);
        let hint = if unit_kind == "rights_or_policy_council" {
            "policy_council"
        } else {
            unit_kind.as_str()
        };
        let kind = classify_institutional_kind(Some(hint), &id, &name);
        if !matches!(
            kind,
            MediatedEntityKind::Suas
                | MediatedEntityKind::ConselhoTutelar
                | MediatedEntityKind::ExternalGuarantor
                | MediatedEntityKind::PolicyCouncil
        ) {
            return Ok(None);
        }
        let territory_id: String = client
            .query_opt(
                "SELECT territory_id FROM authority_territories WHERE authority_unit_id = $1 LIMIT 1",
                &[&id],
            )
            .await
            .map_err(|e| pg_err("pg_mediated_auth_tid", e))?
            .map(|r| r.get(0))
            .unwrap_or_default();
        let municipality_id = if territory_id.is_empty() {
            String::new()
        } else {
            pg_resolve_municipality_id(client, &territory_id).await?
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

pub(super) async fn pg_entity_covers_signal_territory<C: GenericClient + Sync>(
    client: &C,
    profile: &MediatedEntityProfileOut,
    signal_territory_id: &str,
) -> StoreResult<bool> {
    if profile.territory_id == signal_territory_id {
        return Ok(true);
    }
    let sig_mun = pg_resolve_municipality_id(client, signal_territory_id).await?;
    if !profile.municipality_id.is_empty() && profile.municipality_id == sig_mun {
        return Ok(true);
    }
    let ancestry =
        super::super::territory::pg_get_territory_ancestry(client, signal_territory_id).await?;
    Ok(ancestry.iter().any(|a| a == &profile.territory_id))
}

pub(super) async fn pg_load_signal_institutional_claims<C: GenericClient + Sync>(
    client: &C,
    signal_id: &str,
) -> StoreResult<Vec<InstitutionalSourceClaim>> {
    let rows = client
        .query(
            "SELECT event_type, payload_json
             FROM audit_ledger
             WHERE entity_id = $1
               AND event_type IN ('mediated_signal_created', 'signal_corroborated')
             ORDER BY seq ASC",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("pg_load_inst_claims", e))?;
    let mut claims = Vec::new();
    for r in rows {
        let raw_json: String = r.get(1);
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
            && let Some(prof) = pg_get_mediated_entity_profile(client, oid).await?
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

pub(super) async fn pg_validate_reopen_preconditions<C: GenericClient + Sync>(
    client: &C,
    input: &ReopenSignalInput,
    now: DateTime<Utc>,
) -> StoreResult<(String, String, i64, String, String, String, Option<String>, Option<String>)> {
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

    let sig = client
        .query_opt(
            "SELECT protocol_code, territory_id, current_escalation_stage::BIGINT, trust_tier,
                    updated_at, reporter_pseudonym_hash, author_attest_nullifier
             FROM algedonic_signals WHERE id = $1",
            &[&input.signal_id],
        )
        .await
        .map_err(|e| pg_err("pg_reopen_sig", e))?;
    let Some(sr) = sig else {
        return Err(StoreError::NotFound(format!(
            "Sinal inexistente: {}",
            input.signal_id
        )));
    };
    let protocol_code: String = sr.get(0);
    let territory_id: String = sr.get(1);
    let current_stage: i64 = sr.get(2);
    let current_tier: String = sr.get(3);
    let sig_updated_at: String = sr.get(4);
    let reporter_hash: String = sr.get(5);
    let author_attest_nullifier: Option<String> = sr.get(6);

    ensure_valid_transition(
        &current_tier,
        SignalTransitionAction::ReopenResolved,
        false,
        false,
    )?;

    let latest_confirm = client
        .query_opt(
            "SELECT created_at, evidence_hash
             FROM authority_events
             WHERE signal_id = $1 AND event_kind = 'community_resolution_confirmed'
             ORDER BY created_at DESC, id DESC LIMIT 1",
            &[&input.signal_id],
        )
        .await
        .map_err(|e| pg_err("pg_reopen_confirm_ts", e))?;
    let (resolved_at_str, prev_confirm_ev) = match latest_confirm {
        Some(r) => (r.get::<_, String>(0), r.get::<_, Option<String>>(1)),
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
        pg_ensure_verified_active_osc(client, oid).await?;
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

    Ok((
        protocol_code,
        territory_id,
        current_stage,
        resolved_at_str,
        clean_summary.as_str().to_owned(),
        norm_ev,
        verified_citizen_pk_sig.as_ref().map(|x| x.0.clone()),
        verified_citizen_pk_sig.map(|x| x.1),
    ))
}



pub(super) async fn pg_preview_routing(store: &PostgresCivicStore, territory_id: &str,
        facility_id: Option<&str>,
        policy_domain_code: Option<&str>,
        demand_nature: &str,
        federative_sphere: Option<&str>,) -> StoreResult<PreviewRoutingOut> {
    let client = store.client().await?;
    let (domain_code, sphere, managing_auth_id) = pg_infer_dimensions_from_facility(
        &client,
        facility_id,
        policy_domain_code,
        federative_sphere,
    )
    .await?;
    let targets = pg_resolve_matrix_targets(
        &client,
        territory_id,
        &domain_code,
        demand_nature,
        &sphere,
        managing_auth_id.as_deref(),
    )
    .await?;
    Ok(PreviewRoutingOut {
        policy_domain_code: domain_code,
        federative_sphere: sphere,
        managing_authority_id: managing_auth_id,
        targets,
    })
}

pub(super) async fn pg_get_signal_routing_context(store: &PostgresCivicStore, signal_id: &str,) -> StoreResult<SignalRoutingContextOut> {
    let client = store.client().await?;
    let row = client
        .query_opt(
            "SELECT territory_id, reporter_pseudonym_hash FROM algedonic_signals WHERE id = $1",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("get_signal_routing_ctx", e))?;
    let Some(r) = row else {
        return Err(StoreError::NotFound(format!(
            "Sinal inexistente: {signal_id}"
        )));
    };
    Ok(SignalRoutingContextOut {
        territory_id: r.get(0),
        reporter_pseudonym_hash: r.get(1),
    })
}

pub(super) async fn pg_list_signals_port(store: &PostgresCivicStore, territory_id: Option<&str>,
        policy_domain_code: Option<&str>,
        trust_tier: Option<&str>,
        min_stage: Option<i64>,
        limit: usize,) -> StoreResult<Vec<SignalSummaryOut>> {
    let client = store.client().await?;
    pg_list_signals(
        &client,
        territory_id,
        policy_domain_code,
        trust_tier,
        min_stage,
        limit,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn pg_list_signals_page_port(store: &PostgresCivicStore, territory_id: Option<&str>,
        policy_domain_code: Option<&str>,
        trust_tier: Option<&str>,
        min_stage: Option<i64>,
        limit: usize,
        offset: usize,) -> StoreResult<(Vec<SignalSummaryOut>, i64)> {
    let client = store.client().await?;
    pg_list_signals_page(
        &client,
        territory_id,
        policy_domain_code,
        trust_tier,
        min_stage,
        limit,
        offset,
    )
    .await
}

pub(super) async fn pg_find_similar_open_signals(store: &PostgresCivicStore, territory_id: &str,
        policy_domain_code: Option<&str>,
        facility_id: Option<&str>,
        limit: usize,) -> StoreResult<Vec<SimilarSignalOut>> {
    let client = store.client().await?;
    let ancestry_top: Vec<String> = pg_get_territory_ancestry(&client, territory_id)
        .await
        .unwrap_or_else(|_| vec![String::from(territory_id)])
        .into_iter()
        .take(2)
        .collect();
    let open_tiers: Vec<String> = OPEN_TIERS.iter().map(|&s| String::from(s)).collect();

    let mut clauses = vec![String::from("s.trust_tier = ANY($1)")];
    let mut str_vals: Vec<String> = Vec::new();
    enum ParamSlot {
        OpenTiers,
        Ancestry,
        Str(usize),
    }
    let mut slots: Vec<ParamSlot> = vec![ParamSlot::OpenTiers];
    slots.push(ParamSlot::Ancestry);
    let p_anc = 2;

    str_vals.push(territory_id.to_owned());
    slots.push(ParamSlot::Str(str_vals.len() - 1));
    let p_terr = 3;

    if let Some(fid) = facility_id.filter(|s| !s.trim().is_empty()) {
        str_vals.push(fid.to_owned());
        slots.push(ParamSlot::Str(str_vals.len() - 1));
        let p_fid = slots.len();
        clauses.push(format!(
            "(s.facility_id = ${p_fid} OR s.territory_id IN (WITH RECURSIVE territory_subtree(id, depth) AS (SELECT id, 0 FROM territories WHERE id = ${p_terr} UNION ALL SELECT t2.id, st.depth + 1 FROM territories t2 JOIN territory_subtree st ON t2.parent_id = st.id WHERE st.depth < 16) SELECT id FROM territory_subtree) OR s.territory_id = ANY(${p_anc}))"
        ));
    } else {
        clauses.push(format!(
            "(s.territory_id IN (WITH RECURSIVE territory_subtree(id, depth) AS (SELECT id, 0 FROM territories WHERE id = ${p_terr} UNION ALL SELECT t2.id, st.depth + 1 FROM territories t2 JOIN territory_subtree st ON t2.parent_id = st.id WHERE st.depth < 16) SELECT id FROM territory_subtree) OR s.territory_id = ANY(${p_anc}))"
        ));
    }

    if let Some(dom) = policy_domain_code.filter(|s| !s.trim().is_empty()) {
        str_vals.push(dom.to_owned());
        slots.push(ParamSlot::Str(str_vals.len() - 1));
        let p_dom = slots.len();
        clauses.push(format!("s.policy_domain_code = ${p_dom}"));
    }

    let order_fac = if let Some(fid) = facility_id.filter(|s| !s.trim().is_empty()) {
        str_vals.push(fid.to_owned());
        slots.push(ParamSlot::Str(str_vals.len() - 1));
        let p_of = slots.len();
        format!("CASE WHEN s.facility_id = ${p_of} THEN 0 ELSE 1 END, ")
    } else {
        String::new()
    };

    let lim_i64 = limit as i64;
    let p_lim = slots.len() + 1;
    let sql = format!(
        "SELECT
            s.id, s.protocol_code, s.territory_id, t.name,
            s.facility_id, f.name, s.policy_domain_code, s.demand_nature,
            s.severity::BIGINT, s.summary, s.trust_tier, s.algedonic_score_x100,
            s.current_escalation_stage::BIGINT, s.external_protocol_channel,
            s.external_protocol_code, s.created_at,
            COALESCE((SELECT COUNT(*)::BIGINT FROM signal_corroborations sc
                      WHERE sc.signal_id = s.id AND sc.corroborator_type = 'citizen'), 0)::BIGINT,
            COALESCE((SELECT COUNT(*)::BIGINT FROM signal_corroborations sc
                      WHERE sc.signal_id = s.id AND sc.corroborator_type = 'community_org'), 0)::BIGINT
         FROM algedonic_signals s
         LEFT JOIN territories t ON t.id = s.territory_id
         LEFT JOIN public_facilities f ON f.id = s.facility_id
         WHERE {}
         ORDER BY {order_fac} s.algedonic_score_x100 DESC, s.created_at DESC
         LIMIT ${p_lim}",
        clauses.join(" AND ")
    );

    let mut params: Vec<&(dyn ToSql + Sync)> = Vec::with_capacity(slots.len() + 1);
    for slot in &slots {
        match slot {
            ParamSlot::OpenTiers => params.push(&open_tiers),
            ParamSlot::Ancestry => params.push(&ancestry_top),
            ParamSlot::Str(i) => params.push(&str_vals[*i]),
        }
    }
    params.push(&lim_i64);

    let rows = client
        .query(&sql, &params)
        .await
        .map_err(|e| pg_err("find_similar_open_signals", e))?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let score_x100: i64 = r.get(11);
            let cit: i64 = r.get(16);
            let org: i64 = r.get(17);
            SimilarSignalOut {
                id: r.get(0),
                protocol_code: r.get(1),
                territory_id: r.get(2),
                territory_name: r.get(3),
                facility_id: r.get(4),
                facility_name: r.get(5),
                policy_domain_code: r.get(6),
                demand_nature: r.get(7),
                severity: r.get(8),
                summary: r.get(9),
                trust_tier: r.get(10),
                algedonic_score: (score_x100 as f64) / 100.0,
                algedonic_score_x100: score_x100,
                current_escalation_stage: r.get(12),
                external_protocol_channel: r.get(13),
                external_protocol_code: r.get(14),
                created_at: r.get(15),
                citizen_corroborations: cit,
                org_corroborations: org,
                adherents_count: 1 + cit + org,
            }
        })
        .collect())
}

pub(super) async fn pg_get_signal_detail_port(store: &PostgresCivicStore, signal_id: &str,) -> StoreResult<SignalDetailOut> {
    let client = store.client().await?;
    pg_get_signal_detail(&client, signal_id).await
}

pub(super) async fn pg_generate_verifiable_dossier(store: &PostgresCivicStore, signal_id: &str,
        keypair: Option<Arc<HybridKeypair>>,) -> StoreResult<Value> {
    store.ensure_writable()?;
    let mut client = store.client().await?;
    let tx = client
        .transaction()
        .await
        .map_err(|e| pg_err("gen_dossier_tx", e))?;

    let sig_row = tx
        .query_opt(
            "SELECT protocol_code, territory_id, policy_domain_code, demand_nature,
                    federative_sphere, primary_authority_unit_id, current_escalation_stage::BIGINT,
                    severity::BIGINT, summary, trust_tier, algedonic_score_x100, created_at, sla_due_at,
                    external_protocol_channel, external_protocol_code
             FROM algedonic_signals WHERE id = $1",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("gen_dossier_sig", e))?;
    let Some(sr) = sig_row else {
        return Err(StoreError::NotFound(format!(
            "Sinal inexistente: {signal_id}"
        )));
    };
    let protocol_code: String = sr.get(0);
    let territory_id: String = sr.get(1);
    let policy_domain_code: String = sr.get(2);
    let demand_nature: String = sr.get(3);
    let federative_sphere: String = sr.get(4);
    let primary_auth_id: String = sr.get(5);
    let stage: i64 = sr.get(6);
    let severity: i64 = sr.get(7);
    let summary: String = sr.get(8);
    let trust_tier: String = sr.get(9);
    let algedonic_score_x100: i64 = sr.get(10);
    let created_at: String = sr.get(11);
    let sla_due_at: Option<String> = sr.get(12);
    let ext_channel: Option<String> = sr.get(13);
    let ext_code: Option<String> = sr.get(14);

    let domain: Option<Value> = tx
        .query_opt(
            "SELECT code, popular_label, loa_function_code, loa_subfunction_codes, pilot_priority, description
             FROM policy_domains WHERE code = $1",
            &[&policy_domain_code],
        )
        .await
        .map_err(|e| pg_err("gen_dossier_dom", e))?
        .map(|r| {
            json!({
                "code": r.get::<_, String>(0),
                "popular_label": r.get::<_, String>(1),
                "loa_function_code": r.get::<_, String>(2),
                "loa_subfunction_codes": r.get::<_, String>(3),
                "pilot_priority": r.get::<_, i32>(4) != 0,
                "description": r.get::<_, String>(5),
            })
        });

    let territory: Option<Value> = tx
        .query_opt(
            "SELECT id, name, level, ibge_code FROM territories WHERE id = $1",
            &[&territory_id],
        )
        .await
        .map_err(|e| pg_err("gen_dossier_terr", e))?
        .map(|r| {
            json!({
                "id": r.get::<_, String>(0),
                "name": r.get::<_, String>(1),
                "level": r.get::<_, String>(2),
                "ibge_code": r.get::<_, Option<String>>(3),
            })
        });

    let stage_i32 = i32::try_from(stage).unwrap_or(1);
    let t_rows = tx
        .query(
            "SELECT sat.authority_unit_id, au.name, au.branch, au.unit_kind,
                    sat.raci_role, sat.activation_stage::BIGINT, sat.assignment_origin,
                    sat.status, sat.justification
             FROM signal_authority_targets sat
             JOIN authority_units au ON au.id = sat.authority_unit_id
             WHERE sat.signal_id = $1
               AND (sat.activation_stage <= $2 OR sat.status = 'reference_only')
             ORDER BY sat.activation_stage ASC, sat.raci_role ASC",
            &[&signal_id, &stage_i32],
        )
        .await
        .map_err(|e| pg_err("gen_dossier_targets", e))?;
    let mut active_recipients = Vec::new();
    let mut judicial_refs = Vec::new();
    for r in t_rows {
        let status: String = r.get(7);
        let v = json!({
            "authority_unit_id": r.get::<_, String>(0),
            "authority_name": r.get::<_, String>(1),
            "branch": r.get::<_, String>(2),
            "unit_kind": r.get::<_, String>(3),
            "raci_role": r.get::<_, String>(4),
            "activation_stage": r.get::<_, i64>(5),
            "assignment_origin": r.get::<_, String>(6),
            "status": status,
            "justification": r.get::<_, String>(8),
        });
        if status == "reference_only" {
            judicial_refs.push(v);
        } else {
            active_recipients.push(v);
        }
    }

    let indicators: Vec<Value> = tx
        .query(
            "SELECT metric_key, metric_value_x10000, unit, reference_year::BIGINT, source_name
             FROM territory_indicators
             WHERE territory_id = $1
             ORDER BY metric_key ASC, reference_year DESC",
            &[&territory_id],
        )
        .await
        .map_err(|e| pg_err("gen_dossier_indicators", e))?
        .into_iter()
        .map(|r| {
            let val_x10000: i64 = r.get(1);
            json!({
                "metric_key": r.get::<_, String>(0),
                "metric_value": (val_x10000 as f64) / 10_000.0,
                "metric_value_x10000": val_x10000,
                "unit": r.get::<_, String>(2),
                "reference_year": r.get::<_, i64>(3),
                "source_name": r.get::<_, String>(4),
            })
        })
        .collect();

    let facilities_summary: Vec<Value> = tx
        .query(
            "SELECT facility_type, COUNT(*)::BIGINT FROM public_facilities
             WHERE territory_id = $1
             GROUP BY facility_type ORDER BY facility_type ASC",
            &[&territory_id],
        )
        .await
        .map_err(|e| pg_err("gen_dossier_fac", e))?
        .into_iter()
        .map(|r| {
            json!({
                "facility_type": r.get::<_, String>(0),
                "total": r.get::<_, i64>(1),
            })
        })
        .collect();

    let c_row = tx
        .query_one(
            "SELECT
                COALESCE(SUM(CASE WHEN corroborator_type = 'citizen' THEN 1 ELSE 0 END), 0)::BIGINT,
                COALESCE(SUM(CASE WHEN corroborator_type = 'community_org' THEN 1 ELSE 0 END), 0)::BIGINT
             FROM signal_corroborations WHERE signal_id = $1",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("gen_dossier_corr", e))?;
    let cit_cnt: i64 = c_row.get(0);
    let org_cnt: i64 = c_row.get(1);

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
    let summary_txt = format!("Dossiê verificável (estágio {stage}) gerado para {protocol_code}");

    tx.execute(
        "INSERT INTO authority_events (
            id, signal_id, authority_unit_id, community_org_id,
            event_kind, stage, summary, evidence_hash, verified_by_authority, created_at
        ) VALUES ($1, $2, $3, NULL, 'dossier_generated', $4, $5, $6, 0, $7)",
        &[
            &event_id,
            &signal_id,
            &primary_auth_id,
            &stage_i32,
            &summary_txt,
            &dossier_hash,
            &now_str,
        ],
    )
    .await
    .map_err(|e| pg_err("gen_dossier_event", e))?;

    let ledger_entry = pg_append_ledger_event(
        &tx,
        "dossier_issued",
        signal_id,
        &json!({
            "authority_event_id": event_id,
            "protocol_code": protocol_code,
            "stage": stage,
            "dossier_hash": dossier_hash,
        }),
        Some(&now_str),
    )
    .await?;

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
            vobj.insert(String::from("signed_message"), Value::String(sign_msg));
        }
    }

    let cap_ctx = pg_get_signal_capital_context(&tx, signal_id).await?;
    tx.commit()
        .await
        .map_err(|e| pg_err("gen_dossier_commit", e))?;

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

pub(super) async fn pg_get_signal_dispatch_context(store: &PostgresCivicStore, signal_id: &str,) -> StoreResult<SignalDispatchContextOut> {
    let client = store.client().await?;
    let detail = pg_get_signal_detail(&client, signal_id).await?;
    let structural_load =
        pg_evaluate_structural_load(&client, Some(&detail.signal.territory_id)).await?;
    let top_legislators =
        pg_list_top_territory_mandates(&client, &detail.signal.territory_id, 3).await?;

    let l_row = match client
        .query_opt(
            "SELECT seq, entry_hash FROM audit_ledger WHERE entity_id = $1 ORDER BY seq DESC LIMIT 1",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("dispatch_ctx_ledger_entity", e))?
    {
        Some(r) => Some((r.get::<_, i64>(0), r.get::<_, String>(1))),
        None => client
            .query_opt(
                "SELECT seq, entry_hash FROM audit_ledger ORDER BY seq DESC LIMIT 1",
                &[],
            )
            .await
            .map_err(|e| pg_err("dispatch_ctx_ledger_head", e))?
            .map(|r| (r.get::<_, i64>(0), r.get::<_, String>(1))),
    };
    let (ledger_seq, ledger_hash) = l_row.unwrap_or_else(|| (0, String::from(GENESIS_HASH)));

    let mut authority_channels = BTreeMap::new();
    for t in &detail.targets {
        if authority_channels.contains_key(&t.authority_unit_id) {
            continue;
        }
        let raw: String = client
            .query_opt(
                "SELECT official_channels_json FROM authority_units WHERE id = $1",
                &[&t.authority_unit_id],
            )
            .await
            .map_err(|e| pg_err("dispatch_ctx_channels", e))?
            .map(|r| r.get(0))
            .unwrap_or_else(|| String::from("{}"));
        let val = serde_json::from_str::<Value>(&raw).unwrap_or_else(|_| json!({}));
        authority_channels.insert(t.authority_unit_id.clone(), val);
    }

    Ok(SignalDispatchContextOut {
        detail,
        structural_load,
        top_legislators,
        ledger_seq,
        ledger_hash,
        authority_channels,
    })
}

pub(super) async fn pg_get_survival_clock_inputs(store: &PostgresCivicStore, territory_id: Option<&str>,) -> StoreResult<SurvivalClockInputs> {
let scope = territory_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let client = store.pool.get().await.map_err(|e| pg_err("pg_pool", e))?;
    let scope_tid = scope.as_deref();
    let now_utc = Utc::now();
    let now_iso = now_utc.format("%Y-%m-%dT%H:%M:%S+00:00").to_string();
    let cutoff_iso = (now_utc - chrono::Duration::days(365))
        .format("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string();

    let response_latencies: Vec<(String, String)> = if let Some(tid) = scope_tid {
        let sql = format!(
            "SELECT s.created_at, MIN(ae.created_at) AS first_resp_at
             FROM authority_events ae
             JOIN algedonic_signals s ON s.id = ae.signal_id
             WHERE s.territory_id IN ({PG_TERRITORY_SUBTREE_SQL})
               AND ae.event_kind = 'authority_response'
               AND ae.response_kind = 'substantive_response'
               AND s.created_at >= $2
               AND s.trust_tier NOT IN ('escalated', 'flagged_anomaly')
               AND NOT EXISTS (
                   SELECT 1 FROM authority_events c
                   WHERE c.signal_id = s.id
                     AND c.event_kind = 'response_contested_by_community'
               )
             GROUP BY s.id, s.created_at
             ORDER BY first_resp_at DESC LIMIT 5000"
        );
        client
            .query(&sql, &[&tid, &cutoff_iso])
            .await
            .map_err(|e| pg_err("survival_latencies_scoped", e))?
            .into_iter()
            .map(|r| (r.get(0), r.get(1)))
            .collect()
    } else {
        client
            .query(
                "SELECT s.created_at, MIN(ae.created_at) AS first_resp_at
                 FROM authority_events ae
                 JOIN algedonic_signals s ON s.id = ae.signal_id
                 WHERE ae.event_kind = 'authority_response'
                   AND s.created_at >= $1
                   AND s.trust_tier NOT IN ('escalated', 'flagged_anomaly')
                   AND NOT EXISTS (
                       SELECT 1 FROM authority_events c
                       WHERE c.signal_id = s.id
                         AND c.event_kind = 'response_contested_by_community'
                   )
                 GROUP BY s.id, s.created_at
                 ORDER BY first_resp_at DESC LIMIT 5000",
                &[&cutoff_iso],
            )
            .await
            .map_err(|e| pg_err("survival_latencies_all", e))?
            .into_iter()
            .map(|r| (r.get(0), r.get(1)))
            .collect()
    };

    let active_sla_days: Vec<i64> = if let Some(tid) = scope_tid {
        let sql = format!(
            "SELECT DISTINCT u.sla_days::BIGINT
             FROM authority_units u
             JOIN authority_territories at ON at.authority_unit_id = u.id
             WHERE u.active = 1 AND at.territory_id IN ({PG_TERRITORY_SUBTREE_SQL})"
        );
        client
            .query(&sql, &[&tid])
            .await
            .map_err(|e| pg_err("survival_sla_scoped", e))?
            .into_iter()
            .map(|r| r.get(0))
            .collect()
    } else {
        client
            .query("SELECT sla_days::BIGINT FROM authority_units WHERE active = 1", &[])
            .await
            .map_err(|e| pg_err("survival_sla_all", e))?
            .into_iter()
            .map(|r| r.get(0))
            .collect()
    };

    let open_signals: Vec<(i64, String, Option<String>)> = if let Some(tid) = scope_tid {
        let sql = format!(
            "SELECT severity::BIGINT, policy_domain_code, sla_due_at
             FROM algedonic_signals
             WHERE territory_id IN ({PG_TERRITORY_SUBTREE_SQL})
               AND (
                   trust_tier NOT IN ('resolved_confirmed', 'flagged_anomaly', 'response_under_review', 'mediated_institutional', 'retracted')
                   OR (trust_tier = 'response_under_review' AND sla_due_at IS NOT NULL AND sla_due_at < $2)
               )"
        );
        client
            .query(&sql, &[&tid, &now_iso])
            .await
            .map_err(|e| pg_err("survival_open_scoped", e))?
            .into_iter()
            .map(|r| (r.get(0), r.get(1), r.get(2)))
            .collect()
    } else {
        client
            .query(
                "SELECT severity::BIGINT, policy_domain_code, sla_due_at
                 FROM algedonic_signals
                 WHERE trust_tier NOT IN ('resolved_confirmed', 'flagged_anomaly', 'response_under_review', 'mediated_institutional', 'retracted')
                    OR (trust_tier = 'response_under_review' AND sla_due_at IS NOT NULL AND sla_due_at < $1)",
                &[&now_iso],
            )
            .await
            .map_err(|e| pg_err("survival_open_all", e))?
            .into_iter()
            .map(|r| (r.get(0), r.get(1), r.get(2)))
            .collect()
    };

    let (contested_or_unanswered_raw, total_responded_or_open_raw): (i64, i64) =
        if let Some(tid) = scope_tid {
            let sql = format!(
                "SELECT
                    COALESCE(SUM(CASE
                        WHEN s.trust_tier NOT IN ('resolved_confirmed', 'flagged_anomaly', 'retracted')
                          AND (
                              s.trust_tier = 'escalated'
                              OR EXISTS (
                                  SELECT 1 FROM authority_events c
                                  WHERE c.signal_id = s.id
                                    AND c.event_kind = 'response_contested_by_community'
                              )
                              OR NOT EXISTS (
                                  SELECT 1 FROM authority_events a
                                  WHERE a.signal_id = s.id
                                    AND a.event_kind = 'authority_response'
                                    AND a.response_kind = 'substantive_response'
                              )
                          )
                        THEN 1 ELSE 0 END), 0)::BIGINT,
                    COUNT(*)::BIGINT
                 FROM algedonic_signals s
                 WHERE s.territory_id IN ({PG_TERRITORY_SUBTREE_SQL})
                   AND s.trust_tier NOT IN ('flagged_anomaly', 'retracted')
                   AND s.created_at >= $2"
            );
            let row = client
                .query_one(&sql, &[&tid, &cutoff_iso])
                .await
                .map_err(|e| pg_err("survival_censored_scoped", e))?;
            (row.get(0), row.get(1))
        } else {
            let row = client
                .query_one(
                    "SELECT
                        COALESCE(SUM(CASE
                            WHEN s.trust_tier NOT IN ('resolved_confirmed', 'flagged_anomaly', 'retracted')
                              AND (
                                  s.trust_tier = 'escalated'
                                  OR EXISTS (
                                      SELECT 1 FROM authority_events c
                                      WHERE c.signal_id = s.id
                                        AND c.event_kind = 'response_contested_by_community'
                                  )
                                  OR NOT EXISTS (
                                      SELECT 1 FROM authority_events a
                                      WHERE a.signal_id = s.id
                                        AND a.event_kind = 'authority_response'
                                    AND a.response_kind = 'substantive_response'
                                  )
                              )
                            THEN 1 ELSE 0 END), 0)::BIGINT,
                        COUNT(*)::BIGINT
                     FROM algedonic_signals s
                     WHERE s.trust_tier NOT IN ('flagged_anomaly', 'retracted')
                       AND s.created_at >= $1",
                    &[&cutoff_iso],
                )
                .await
                .map_err(|e| pg_err("survival_censored_all", e))?;
            (row.get(0), row.get(1))
        };

    let corroborated_open_created_at: Vec<String> = if let Some(tid) = scope_tid {
        let sql = format!(
            "SELECT created_at
             FROM algedonic_signals
             WHERE territory_id IN ({PG_TERRITORY_SUBTREE_SQL})
               AND (
                   trust_tier IN ('corroborated', 'alert_ready', 'dispatched', 'escalated', 'reopened')
                   OR (trust_tier = 'response_under_review' AND sla_due_at IS NOT NULL AND sla_due_at < $2)
               )
             ORDER BY created_at ASC LIMIT 2000"
        );
        client
            .query(&sql, &[&tid, &now_iso])
            .await
            .map_err(|e| pg_err("survival_backlog_scoped", e))?
            .into_iter()
            .map(|r| r.get(0))
            .collect()
    } else {
        client
            .query(
                "SELECT created_at
                 FROM algedonic_signals
                 WHERE trust_tier IN ('corroborated', 'alert_ready', 'dispatched', 'escalated', 'reopened')
                    OR (trust_tier = 'response_under_review' AND sla_due_at IS NOT NULL AND sla_due_at < $1)
                 ORDER BY created_at ASC LIMIT 2000",
                &[&now_iso],
            )
            .await
            .map_err(|e| pg_err("survival_backlog_all", e))?
            .into_iter()
            .map(|r| r.get(0))
            .collect()
    };

    Ok(SurvivalClockInputs {
        response_latencies,
        active_sla_days,
        open_signals,
        contested_or_unanswered_count: u64::try_from(contested_or_unanswered_raw.max(0))
            .unwrap_or(0),
        total_responded_or_open_count: u64::try_from(total_responded_or_open_raw.max(0))
            .unwrap_or(0),
        corroborated_open_created_at,
    })
}

pub(super) async fn pg_get_mediated_entity_profile_port(store: &PostgresCivicStore, entity_id: &str,) -> StoreResult<Option<MediatedEntityProfileOut>> {
    let client = store.client().await?;
    pg_get_mediated_entity_profile(&client, entity_id).await
}

pub(super) async fn pg_precheck_reopen_signal(store: &PostgresCivicStore, input: &ReopenSignalInput,) -> StoreResult<ReopenPrecheckOut> {
    let client = store.client().await?;
    let now = Utc::now();
    let (
        protocol_code,
        territory_id,
        current_stage,
        resolved_at,
        _clean_sum,
        _norm_ev,
        cit_pk,
        _cit_sig,
    ) = pg_validate_reopen_preconditions(&client, input, now).await?;

    let existing_reopen_attestations: i64 = client
        .query_one(
            "SELECT COUNT(*)::BIGINT FROM signal_community_attestations
             WHERE signal_id = $1 AND action_kind = 'reopen'",
            &[&input.signal_id],
        )
        .await
        .map_err(|e| pg_err("pg_reopen_cnt", e))?
        .get(0);

    let can_transition_now = if input
        .community_org_id
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || cit_pk.is_none()
    {
        true
    } else {
        let norm_pk = cit_pk.as_deref().unwrap_or("");
        let already_exists: bool = client
            .query_one(
                "SELECT EXISTS(
                    SELECT 1 FROM signal_community_attestations
                    WHERE signal_id = $1 AND action_kind = 'reopen' AND actor_pubkey_hex = $2
                 )",
                &[&input.signal_id, &norm_pk],
            )
            .await
            .map_err(|e| pg_err("pg_reopen_dup", e))?
            .get(0);
        if already_exists {
            return Err(StoreError::Conflict(String::from(
                "Este cidadão ou chave já atestou a reabertura deste sinal.",
            )));
        }
        (existing_reopen_attestations as usize) + 1 >= COMMUNITY_QUORUM_THRESHOLD
    };

    Ok(ReopenPrecheckOut {
        signal_id: input.signal_id.clone(),
        protocol_code,
        territory_id,
        current_escalation_stage: current_stage,
        resolved_at,
        existing_reopen_attestations: existing_reopen_attestations as usize,
        can_transition_now,
    })
}
