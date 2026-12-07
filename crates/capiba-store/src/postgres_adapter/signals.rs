#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

use capiba_core::algedonia::{
    AlgedoniaConfig, DEFAULT_REOPEN_COOLDOWN_SECS, InstitutionalSourceClaim,
    MEDIATED_RATE_LIMIT_MAX_SIGNALS, MEDIATED_RATE_LIMIT_WINDOW_MINUTES, MediatedEntityKind,
    RESPONSE_REVIEW_SLA_DAYS, classify_institutional_kind, compute_algedonic_score_x100,
    evaluate_mediated_halt_eligibility, evaluate_next_trust_tier,
};
use capiba_core::civic_stoch::{
    ExilePhase, SignedWitness, WitnessOutcome, cross_witness_reconcile,
};
use capiba_core::ledger::GENESIS_HASH;
use capiba_core::privacy::sanitize_signal_text;
use capiba_core::reputation::SCALE;
use capiba_core::sha256::{sha256, sha256_hex};
use chrono::{DateTime, Duration, Utc};
use deadpool_postgres::GenericClient;
use serde_json::{Value, json};
use tokio_postgres::Row;
use tokio_postgres::error::SqlState;
use tokio_postgres::types::ToSql;
use uuid::Uuid;

use crate::algedonia_repo::{
    AuthorityEventOut, COMMUNITY_QUORUM_THRESHOLD, CommunityAttestationInput,
    CommunityAttestationReceipt, CorroborationCountsOut, MediatedEntityProfileOut,
    MediatedSignalInput, OverdueReviewSweepOut, ReopenPrecheckOut, ReopenSignalInput,
    ReopenSignalReceipt, RetractSignalInput, RetractSignalReceipt, SignalDetailOut,
    SignalReceiptOut, SignalSummaryOut, SignalTargetOut, SignalTransitionAction, SubmitSignalInput,
    assess_signal_vital_halt, community_attestation_message, ensure_valid_transition,
    extract_entity_pubkeys_hex, generate_protocol_code, select_primary_authority,
    validate_substantive_evidence_hash, witness_issuer_bytes,
};
use crate::error::{StoreError, StoreResult};
use crate::ledger_repo::{LedgerEntryOut, canonical_json, utc_now_iso};
use crate::notifications_repo::NewAlgedonicNotification;
use crate::ports::{
    BoxFuture, OutboxSignerContext, PreviewRoutingOut, SignalDispatchContextOut,
    SignalRoutingContextOut, SignalStorePort, SurvivalClockInputs,
};
use crate::pqc::{HybridKeypair, verify_ed25519_strict_hex};
use crate::reputation_repo::{OPEN_TIERS, SimilarSignalOut, render_formal_letter_text};
use crate::routing_repo::{ResolvedTarget, initial_target_status, unit_matches_domain};

use super::capital::{pg_get_signal_capital_context, pg_persist_equivocation_certificate};
use super::ledger::pg_append_ledger_event;
use super::territory::{
    PG_TERRITORY_SUBTREE_SQL, pg_ensure_verified_active_osc, pg_evaluate_structural_load,
    pg_get_territory_ancestry, pg_list_top_territory_mandates,
};
use super::vault_notif_fed::{pg_emit_signal_outbox_event, pg_record_algedonic_notification};
use super::{PostgresCivicStore, pg_err};

const PG_SIGNAL_SUMMARY_SELECT: &str = "
SELECT
    s.id, s.protocol_code, s.territory_id, t.name AS territory_name,
    s.facility_id, s.policy_domain_code, s.demand_nature, s.federative_sphere,
    s.primary_authority_unit_id, au.name AS primary_authority_name,
    s.current_escalation_stage::BIGINT, s.severity::BIGINT, s.summary,
    s.external_protocol_channel, s.external_protocol_code,
    s.location_verification_status, s.trust_tier, s.algedonic_score_x100,
    COALESCE((SELECT COUNT(*)::BIGINT FROM signal_corroborations sc
              WHERE sc.signal_id = s.id AND sc.corroborator_type = 'citizen'), 0)::BIGINT AS citizen_corroborations,
    COALESCE((SELECT COUNT(*)::BIGINT FROM signal_corroborations sc
              WHERE sc.signal_id = s.id AND sc.corroborator_type = 'community_org'), 0)::BIGINT AS org_corroborations,
    s.created_at, s.updated_at, s.sla_due_at,
    s.reporter_pep_declared,
    COALESCE((SELECT COUNT(*)::BIGINT FROM signal_corroborations sc
              WHERE sc.signal_id = s.id AND sc.corroborator_type = 'citizen' AND sc.actor_pep_declared = 1), 0)::BIGINT AS pep_corroborations,
    COALESCE((SELECT COUNT(*)::BIGINT FROM signal_community_attestations sca
              WHERE sca.signal_id = s.id AND sca.actor_pep_declared = 1), 0)::BIGINT AS pep_attestations
FROM algedonic_signals s
LEFT JOIN territories t ON t.id = s.territory_id
LEFT JOIN authority_units au ON au.id = s.primary_authority_unit_id";

fn row_to_pg_signal_summary(r: &Row) -> SignalSummaryOut {
    let score_x100: i64 = r.get(17);
    SignalSummaryOut {
        id: r.get(0),
        protocol_code: r.get(1),
        territory_id: r.get(2),
        territory_name: r.get(3),
        facility_id: r.get(4),
        policy_domain_code: r.get(5),
        demand_nature: r.get(6),
        federative_sphere: r.get(7),
        primary_authority_unit_id: r.get(8),
        primary_authority_name: r.get(9),
        current_escalation_stage: r.get(10),
        severity: r.get(11),
        summary: r.get(12),
        external_protocol_channel: r.get(13),
        external_protocol_code: r.get(14),
        location_verification_status: r.get(15),
        trust_tier: r.get(16),
        algedonic_score: (score_x100 as f64) / 100.0,
        algedonic_score_x100: score_x100,
        citizen_corroborations: r.get(18),
        org_corroborations: r.get(19),
        reporter_pep_declared: r.get::<_, i32>(23) != 0,
        pep_corroborations: r.get(24),
        pep_attestations: r.get(25),
        created_at: r.get(20),
        updated_at: r.get(21),
        sla_due_at: r.get(22),
    }
}

#[derive(Clone)]
struct PgUnitRow {
    id: String,
    name: String,
    branch: String,
    unit_kind: String,
    can_receive_direct_dispatch: bool,
    policy_domain_code: Option<String>,
}

async fn pg_infer_dimensions_from_facility<C: GenericClient + Sync>(
    client: &C,
    facility_id: Option<&str>,
    policy_domain_code: Option<&str>,
    federative_sphere: Option<&str>,
) -> StoreResult<(String, String, Option<String>)> {
    let mut managing_auth_id: Option<String> = None;
    let mut inferred_domain = policy_domain_code.map(String::from);
    let mut inferred_sphere = federative_sphere.map(String::from);

    if let Some(fid) = facility_id.filter(|s| !s.trim().is_empty()) {
        let row = client
            .query_opt(
                "SELECT managing_sphere, policy_domain_code, managing_authority_id
                 FROM public_facilities WHERE id = $1",
                &[&fid],
            )
            .await
            .map_err(|e| pg_err("infer_dims_fac", e))?;
        let Some(r) = row else {
            return Err(StoreError::NotFound(format!(
                "Equipamento público inexistente: {fid}"
            )));
        };
        let msphere: String = r.get(0);
        let fdomain: Option<String> = r.get(1);
        let mauth: Option<String> = r.get(2);
        managing_auth_id = mauth;
        if inferred_domain.is_none() {
            inferred_domain = fdomain;
        }
        if inferred_sphere.is_none() {
            inferred_sphere = Some(if msphere == "community_nonprofit" {
                String::from("municipal")
            } else {
                msphere
            });
        }
    }

    let domain = inferred_domain.ok_or_else(|| {
        StoreError::BadRequest(String::from(
            "policy_domain_code deve ser informado quando não inferível pelo equipamento.",
        ))
    })?;
    let sphere = inferred_sphere.unwrap_or_else(|| String::from("municipal"));
    Ok((domain, sphere, managing_auth_id))
}

async fn pg_select_top_k_legislators<C: GenericClient + Sync>(
    client: &C,
    ancestry_ids: &[String],
    scope_level: &str,
    top_k: i64,
    activation_stage: i64,
) -> StoreResult<Vec<ResolvedTarget>> {
    if top_k <= 0 {
        return Ok(Vec::new());
    }
    for terr_id in ancestry_ids {
        let max_year: Option<i64> = client
            .query_opt(
                "SELECT MAX(v.election_year)::BIGINT
                 FROM mandate_territory_votes v
                 JOIN mandates m ON m.id = v.mandate_id
                 JOIN authority_units u ON u.id = m.authority_unit_id
                 WHERE v.territory_id = $1
                   AND m.status = 'active'
                   AND u.active = 1
                   AND u.unit_kind = 'parliamentary_office'
                   AND u.scope_level = $2",
                &[&terr_id, &scope_level],
            )
            .await
            .map_err(|e| pg_err("select_top_k_max_yr", e))?
            .and_then(|r| r.get(0));
        let Some(election_year) = max_year else {
            continue;
        };
        let ey_i32 = i32::try_from(election_year).unwrap_or(i32::MAX);
        let rows = client
            .query(
                "SELECT u.id, u.name, u.branch, u.unit_kind, u.can_receive_direct_dispatch,
                        m.id, v.nominal_votes, t.name
                 FROM mandate_territory_votes v
                 JOIN mandates m ON m.id = v.mandate_id
                 JOIN authority_units u ON u.id = m.authority_unit_id
                 JOIN territories t ON t.id = v.territory_id
                 WHERE v.territory_id = $1
                   AND v.election_year = $2
                   AND m.status = 'active'
                   AND u.active = 1
                   AND u.unit_kind = 'parliamentary_office'
                   AND u.scope_level = $3
                 ORDER BY v.nominal_votes DESC, m.id ASC
                 LIMIT $4",
                &[&terr_id, &ey_i32, &scope_level, &top_k],
            )
            .await
            .map_err(|e| pg_err("select_top_k_rows", e))?;
        let out: Vec<ResolvedTarget> = rows
            .into_iter()
            .map(|r| {
                let can_dispatch = r.get::<_, i32>(4) != 0;
                let votes: i64 = r.get(6);
                let tname: String = r.get(7);
                let status = initial_target_status(
                    "legislative_oversight",
                    can_dispatch,
                    activation_stage,
                    1,
                );
                ResolvedTarget {
                    authority_unit_id: r.get(0),
                    authority_name: r.get(1),
                    branch: r.get(2),
                    unit_kind: r.get(3),
                    mandate_id: Some(r.get(5)),
                    raci_role: String::from("legislative_oversight"),
                    activation_stage,
                    assignment_origin: String::from("tse_territorial_rule"),
                    can_receive_direct_dispatch: can_dispatch,
                    status: String::from(status),
                    justification: format!(
                        "Top-{top_k} parlamentar mais votado em {tname} ({votes} votos nominais — TSE {election_year})."
                    ),
                }
            })
            .collect();
        if !out.is_empty() {
            return Ok(out);
        }
    }
    Ok(Vec::new())
}

async fn pg_find_matching_units_in_ancestry<C: GenericClient + Sync>(
    client: &C,
    ancestry_ids: &[String],
    unit_kind: &str,
    scope_level: &str,
    policy_domain_code: &str,
) -> StoreResult<Vec<PgUnitRow>> {
    for terr_id in ancestry_ids {
        let rows = client
            .query(
                "SELECT u.id, u.name, u.branch, u.unit_kind, u.can_receive_direct_dispatch, u.policy_domain_code
                 FROM authority_units u
                 JOIN authority_territories at ON at.authority_unit_id = u.id
                 WHERE at.territory_id = $1
                   AND u.unit_kind = $2
                   AND u.scope_level = $3
                   AND u.active = 1
                 ORDER BY CASE WHEN at.coverage_role = 'primary' THEN 0 ELSE 1 END, u.id ASC",
                &[&terr_id, &unit_kind, &scope_level],
            )
            .await
            .map_err(|e| pg_err("find_matching_units", e))?;
        let units: Vec<PgUnitRow> = rows
            .into_iter()
            .map(|r| PgUnitRow {
                id: r.get(0),
                name: r.get(1),
                branch: r.get(2),
                unit_kind: r.get(3),
                can_receive_direct_dispatch: r.get::<_, i32>(4) != 0,
                policy_domain_code: r.get(5),
            })
            .collect();
        if units.is_empty() {
            continue;
        }
        let specialized: Vec<PgUnitRow> = units
            .iter()
            .filter(|u| unit_matches_domain(u.policy_domain_code.as_deref(), policy_domain_code))
            .cloned()
            .collect();
        if !specialized.is_empty() {
            return Ok(specialized);
        }
        let general: Vec<PgUnitRow> = units
            .iter()
            .filter(|u| {
                u.policy_domain_code
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty())
            })
            .cloned()
            .collect();
        if !general.is_empty() {
            return Ok(general);
        }
        return Ok(units);
    }
    Ok(Vec::new())
}

async fn pg_authority_covers_ancestry<C: GenericClient + Sync>(
    client: &C,
    authority_unit_id: &str,
    ancestry_ids: &[String],
) -> StoreResult<bool> {
    if ancestry_ids.is_empty() {
        return Ok(false);
    }
    let found = client
        .query_opt(
            "SELECT 1 FROM authority_territories
             WHERE authority_unit_id = $1 AND territory_id = ANY($2) LIMIT 1",
            &[&authority_unit_id, &ancestry_ids],
        )
        .await
        .map_err(|e| pg_err("authority_covers_ancestry", e))?;
    Ok(found.is_some())
}

async fn pg_resolve_matrix_targets<C: GenericClient + Sync>(
    client: &C,
    territory_id: &str,
    policy_domain_code: &str,
    demand_nature: &str,
    federative_sphere: &str,
    managing_authority_id: Option<&str>,
) -> StoreResult<Vec<ResolvedTarget>> {
    let ancestry = pg_get_territory_ancestry(client, territory_id).await?;
    let mut resolved: Vec<ResolvedTarget> = Vec::new();
    let mut seen: HashSet<(String, String, i64)> = HashSet::new();

    let mut push_target = |t: ResolvedTarget| {
        let key = (
            t.authority_unit_id.clone(),
            t.raci_role.clone(),
            t.activation_stage,
        );
        if seen.insert(key) {
            resolved.push(t);
        }
    };

    if let Some(mgr_id) = managing_authority_id
        && demand_nature != "institutional_misconduct"
        && let Some(r) = client
            .query_opt(
                "SELECT id, name, branch, unit_kind, can_receive_direct_dispatch
                 FROM authority_units WHERE id = $1 AND active = 1",
                &[&mgr_id],
            )
            .await
            .map_err(|e| pg_err("resolve_matrix_mgr", e))?
    {
        let can_disp = r.get::<_, i32>(4) != 0;
        let st = initial_target_status("primary_executor", can_disp, 1, 1);
        push_target(ResolvedTarget {
            authority_unit_id: r.get(0),
            authority_name: r.get(1),
            branch: r.get(2),
            unit_kind: r.get(3),
            mandate_id: None,
            raci_role: String::from("primary_executor"),
            activation_stage: 1,
            assignment_origin: String::from("matrix_rule"),
            can_receive_direct_dispatch: can_disp,
            status: String::from(st),
            justification: String::from(
                "Órgão gestor direto do equipamento público indicado no mapa.",
            ),
        });
    }

    let rules = client
        .query(
            "SELECT target_unit_kind, target_scope_level, authority_unit_id,
                    raci_role, activation_stage::BIGINT, include_top_k_legislators::BIGINT, notes
             FROM competence_routing_rules
             WHERE policy_domain_code = $1
               AND demand_nature = $2
               AND federative_sphere = $3
             ORDER BY activation_stage ASC, id ASC",
            &[&policy_domain_code, &demand_nature, &federative_sphere],
        )
        .await
        .map_err(|e| pg_err("resolve_matrix_rules", e))?;

    for rr in rules {
        let unit_kind: String = rr.get(0);
        let scope_level: String = rr.get(1);
        let explicit_auth_id: Option<String> = rr.get(2);
        let raci_role: String = rr.get(3);
        let stage: i64 = rr.get(4);
        let top_k: i64 = rr.get(5);
        let notes: String = rr.get(6);

        let justification = if notes.is_empty() {
            format!("Regra Matriz 3D ({policy_domain_code}/{demand_nature})")
        } else {
            notes
        };

        let units: Vec<PgUnitRow> = if let Some(aid) = explicit_auth_id {
            if pg_authority_covers_ancestry(client, &aid, &ancestry).await? {
                client
                    .query_opt(
                        "SELECT id, name, branch, unit_kind, can_receive_direct_dispatch, policy_domain_code
                         FROM authority_units WHERE id = $1 AND active = 1",
                        &[&aid],
                    )
                    .await
                    .map_err(|e| pg_err("resolve_matrix_explicit_unit", e))?
                    .map(|r| PgUnitRow {
                        id: r.get(0),
                        name: r.get(1),
                        branch: r.get(2),
                        unit_kind: r.get(3),
                        can_receive_direct_dispatch: r.get::<_, i32>(4) != 0,
                        policy_domain_code: r.get(5),
                    })
                    .into_iter()
                    .collect()
            } else {
                Vec::new()
            }
        } else {
            pg_find_matching_units_in_ancestry(
                client,
                &ancestry,
                &unit_kind,
                &scope_level,
                policy_domain_code,
            )
            .await?
        };

        for u in units {
            let st = initial_target_status(&raci_role, u.can_receive_direct_dispatch, stage, 1);
            push_target(ResolvedTarget {
                authority_unit_id: u.id,
                authority_name: u.name,
                branch: u.branch,
                unit_kind: u.unit_kind,
                mandate_id: None,
                raci_role: raci_role.clone(),
                activation_stage: stage,
                assignment_origin: String::from("matrix_rule"),
                can_receive_direct_dispatch: u.can_receive_direct_dispatch,
                status: String::from(st),
                justification: justification.clone(),
            });
        }

        if top_k > 0 {
            let legs = pg_select_top_k_legislators(
                client,
                &ancestry,
                &scope_level,
                top_k,
                stage,
            )
            .await?;
            for leg in legs {
                push_target(leg);
            }
        }
    }

    if resolved.is_empty() {
        return Err(StoreError::BadRequest(format!(
            "Nenhuma autoridade encontrada pela Matriz 3D para ({policy_domain_code}, {demand_nature}, {federative_sphere}) em {territory_id}."
        )));
    }
    Ok(resolved)
}

async fn pg_is_burst_anomaly<C: GenericClient + Sync>(
    client: &C,
    territory_id: &str,
    policy_domain_code: &str,
    reporter_pseudonym_hash: &str,
    now: DateTime<Utc>,
    cfg: AlgedoniaConfig,
) -> StoreResult<bool> {
    let window_start = (now - Duration::minutes(cfg.burst_window_minutes))
        .format("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string();
    let row = client
        .query_one(
            "SELECT
                COALESCE(SUM(CASE WHEN policy_domain_code = $2 THEN 1 ELSE 0 END), 0)::BIGINT,
                COUNT(DISTINCT CASE WHEN policy_domain_code = $2 THEN reporter_pseudonym_hash ELSE NULL END)::BIGINT,
                COALESCE(SUM(CASE WHEN policy_domain_code = $2 AND reporter_pseudonym_hash = $4 THEN 1 ELSE 0 END), 0)::BIGINT,
                COALESCE(SUM(CASE WHEN reporter_pseudonym_hash = $4 THEN 1 ELSE 0 END), 0)::BIGINT
             FROM algedonic_signals
             WHERE territory_id = $1
               AND trust_tier IN ('logged', 'flagged_anomaly')
               AND created_at >= $3",
            &[
                &territory_id,
                &policy_domain_code,
                &window_start,
                &reporter_pseudonym_hash,
            ],
        )
        .await
        .map_err(|e| pg_err("is_burst_anomaly", e))?;
    let cnt: i64 = row.get(0);
    let distinct_reporters: i64 = row.get(1);
    let same_reporter_cnt: i64 = row.get(2);
    let same_reporter_territory_cnt: i64 = row.get(3);
    let limit = cfg.burst_max_unverified_signals.max(1);
    let cross_domain_limit = limit.saturating_mul(3);
    Ok((cnt >= limit && distinct_reporters >= 3)
        || same_reporter_cnt >= limit
        || same_reporter_territory_cnt >= cross_domain_limit)
}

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
        I32(i32),
    }
    let mut slots: Vec<BindSlot> = Vec::new();

    if let Some(tid) = territory_id.filter(|s| !s.trim().is_empty()) {
        let idx = slots.len() + 1;
        owned_str.push(tid.to_owned());
        slots.push(BindSlot::Str(owned_str.len() - 1));
        clauses.push(format!(
            "s.territory_id IN (WITH RECURSIVE territory_subtree(id) AS (
                SELECT id FROM territories WHERE id = ${idx}
                UNION ALL
                SELECT t2.id FROM territories t2 JOIN territory_subtree st ON t2.parent_id = st.id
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
    let count_sql = format!("SELECT COUNT(*)::BIGINT FROM algedonic_signals s{where_sql}");
    let filter_params: Vec<&(dyn ToSql + Sync)> = slots
        .iter()
        .map(|slot| match slot {
            BindSlot::Str(i) => &owned_str[*i] as &(dyn ToSql + Sync),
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
        "{PG_SIGNAL_SUMMARY_SELECT}{where_sql} ORDER BY s.algedonic_score_x100 DESC, s.created_at DESC, s.id ASC LIMIT ${plim} OFFSET ${poff}"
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
async fn pg_apply_community_contest<C: GenericClient + Sync>(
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
async fn pg_apply_community_resolution_confirm<C: GenericClient + Sync>(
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

fn is_unique_violation(err: &tokio_postgres::Error) -> bool {
    err.as_db_error()
        .is_some_and(|d| *d.code() == SqlState::UNIQUE_VIOLATION)
}

async fn pg_resolve_municipality_id<C: GenericClient + Sync>(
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

async fn pg_get_mediated_entity_profile<C: GenericClient + Sync>(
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
        let kind = classify_institutional_kind(Some(&unit_kind), &id, &name);
        if !matches!(
            kind,
            MediatedEntityKind::Suas | MediatedEntityKind::ConselhoTutelar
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

async fn pg_entity_covers_signal_territory<C: GenericClient + Sync>(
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
    let ancestry = super::territory::pg_get_territory_ancestry(client, signal_territory_id).await?;
    Ok(ancestry.iter().any(|a| a == &profile.territory_id))
}

async fn pg_load_signal_institutional_claims<C: GenericClient + Sync>(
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

async fn pg_validate_reopen_preconditions<C: GenericClient + Sync>(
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

async fn pg_escalate_overdue_signal_tx<C: GenericClient + Sync>(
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

impl SignalStorePort for PostgresCivicStore {
    fn preview_routing<'a>(
        &'a self,
        territory_id: &'a str,
        facility_id: Option<&'a str>,
        policy_domain_code: Option<&'a str>,
        demand_nature: &'a str,
        federative_sphere: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<PreviewRoutingOut>> {
        Box::pin(async move {
            let client = self.client().await?;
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
        })
    }

    fn get_signal_routing_context<'a>(
        &'a self,
        signal_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<SignalRoutingContextOut>> {
        Box::pin(async move {
            let client = self.client().await?;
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
        })
    }

    fn submit_signal<'a>(
        &'a self,
        input: &'a SubmitSignalInput,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<SignalReceiptOut>> {
        Box::pin(async move {
            self.ensure_writable()?;
            let cfg = AlgedoniaConfig::default();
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

            let mut client = self.client().await?;
            let tx = client
                .transaction()
                .await
                .map_err(|e| pg_err("submit_signal_tx", e))?;

            let (domain_code, sphere, managing_auth_id) = pg_infer_dimensions_from_facility(
                &tx,
                input.facility_id.as_deref(),
                input.policy_domain_code.as_deref(),
                input.federative_sphere.as_deref(),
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

            let burst = pg_is_burst_anomaly(
                &tx,
                &input.territory_id,
                &domain_code,
                &input.reporter_pseudonym_hash,
                now,
                cfg,
            )
            .await?;
            let trust_tier = if burst { "flagged_anomaly" } else { "logged" };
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
            let summary_ref = clean_summary.as_str();
            tx.execute(
                "INSERT INTO algedonic_signals (
                    id, protocol_code, territory_id, facility_id,
                    policy_domain_code, demand_nature, federative_sphere,
                    primary_authority_unit_id, current_escalation_stage,
                    severity, summary, external_protocol_channel, external_protocol_code,
                    location_verification_status, reporter_pseudonym_hash, reporter_pep_declared,
                    author_corroborate_nullifier, author_attest_nullifier, trust_tier,
                    algedonic_score_x100, created_at, updated_at, sla_due_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22)",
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
                    &author_corr_nullifier,
                    &author_att_nullifier,
                    &trust_tier,
                    &score_x100,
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
                    "trust_tier": trust_tier,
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
            })
        })
    }

    fn list_signals<'a>(
        &'a self,
        territory_id: Option<&'a str>,
        policy_domain_code: Option<&'a str>,
        trust_tier: Option<&'a str>,
        min_stage: Option<i64>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<SignalSummaryOut>>> {
        Box::pin(async move {
            let client = self.client().await?;
            pg_list_signals(
                &client,
                territory_id,
                policy_domain_code,
                trust_tier,
                min_stage,
                limit,
            )
            .await
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn list_signals_page<'a>(
        &'a self,
        territory_id: Option<&'a str>,
        policy_domain_code: Option<&'a str>,
        trust_tier: Option<&'a str>,
        min_stage: Option<i64>,
        limit: usize,
        offset: usize,
    ) -> BoxFuture<'a, StoreResult<(Vec<SignalSummaryOut>, i64)>> {
        Box::pin(async move {
            let client = self.client().await?;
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
        })
    }

    fn find_similar_open_signals<'a>(
        &'a self,
        territory_id: &'a str,
        policy_domain_code: Option<&'a str>,
        facility_id: Option<&'a str>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<SimilarSignalOut>>> {
        Box::pin(async move {
            let client = self.client().await?;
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
                    "(s.facility_id = ${p_fid} OR s.territory_id IN (WITH RECURSIVE territory_subtree(id) AS (SELECT id FROM territories WHERE id = ${p_terr} UNION ALL SELECT t2.id FROM territories t2 JOIN territory_subtree st ON t2.parent_id = st.id) SELECT id FROM territory_subtree) OR s.territory_id = ANY(${p_anc}))"
                ));
            } else {
                clauses.push(format!(
                    "(s.territory_id IN (WITH RECURSIVE territory_subtree(id) AS (SELECT id FROM territories WHERE id = ${p_terr} UNION ALL SELECT t2.id FROM territories t2 JOIN territory_subtree st ON t2.parent_id = st.id) SELECT id FROM territory_subtree) OR s.territory_id = ANY(${p_anc}))"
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
        })
    }

    fn get_signal_detail<'a>(
        &'a self,
        signal_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<SignalDetailOut>> {
        Box::pin(async move {
            let client = self.client().await?;
            pg_get_signal_detail(&client, signal_id).await
        })
    }

    fn corroborate_signal<'a>(
        &'a self,
        signal_id: &'a str,
        corroborator_type: &'a str,
        corroborator_ref_hash: &'a str,
        community_org_id: Option<&'a str>,
        note: Option<&'a str>,
        action_nullifier: Option<&'a str>,
        actor_pep_declared: bool,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<SignalReceiptOut>> {
        Box::pin(async move {
            self.ensure_writable()?;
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

            let mut client = self.client().await?;
            let tx = client
                .transaction()
                .await
                .map_err(|e| pg_err("corroborate_tx", e))?;

            let sig = tx
                .query_opt(
                    "SELECT protocol_code, severity::BIGINT, trust_tier, primary_authority_unit_id,
                            current_escalation_stage::BIGINT, reporter_pseudonym_hash, territory_id, summary,
                            author_corroborate_nullifier, reporter_pep_declared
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
            let new_tier = evaluate_next_trust_tier(
                &current_tier,
                cit_cnt,
                eval_org_cnt,
                new_score_x100,
                cfg,
            );

            tx.execute(
                "UPDATE algedonic_signals SET trust_tier = $1, algedonic_score_x100 = $2, updated_at = $3 WHERE id = $4",
                &[&new_tier, &new_score_x100, &now_str, &signal_id],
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
            })
        })
    }

    fn add_co_responsible_authority<'a>(
        &'a self,
        signal_id: &'a str,
        authority_unit_id: &'a str,
        raci_role: &'a str,
        activation_stage: i64,
        added_by_org_id: &'a str,
        justification: &'a str,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<LedgerEntryOut>> {
        Box::pin(async move {
            self.ensure_writable()?;
            let clean_just = sanitize_signal_text(justification)?;
            let mut client = self.client().await?;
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

            let current_stage: Option<i64> = tx
                .query_opt(
                    "SELECT current_escalation_stage::BIGINT FROM algedonic_signals WHERE id = $1",
                    &[&signal_id],
                )
                .await
                .map_err(|e| pg_err("add_co_resp_sig", e))?
                .map(|r| r.get(0));
            let Some(current_stage) = current_stage else {
                return Err(StoreError::NotFound(format!(
                    "Sinal inexistente: {signal_id}"
                )));
            };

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
        })
    }

    fn generate_verifiable_dossier<'a>(
        &'a self,
        signal_id: &'a str,
        keypair: Option<Arc<HybridKeypair>>,
    ) -> BoxFuture<'a, StoreResult<Value>> {
        Box::pin(async move {
            self.ensure_writable()?;
            let mut client = self.client().await?;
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
        })
    }

    fn get_signal_dispatch_context<'a>(
        &'a self,
        signal_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<SignalDispatchContextOut>> {
        Box::pin(async move {
            let client = self.client().await?;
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
        })
    }

    fn record_authority_response<'a>(
        &'a self,
        signal_id: &'a str,
        authority_unit_id: &'a str,
        summary: &'a str,
        evidence_hash: Option<&'a str>,
        verified_by_authority: bool,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<LedgerEntryOut>> {
        Box::pin(async move {
            self.ensure_writable()?;
            let clean_summary = sanitize_signal_text(summary)?;
            let norm_ev_owned = crate::algedonia_repo::validate_substantive_evidence_hash(
                evidence_hash,
                clean_summary.as_str(),
            )?;
            let norm_ev = norm_ev_owned.as_deref();
            let mut client = self.client().await?;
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
        })
    }

    fn contest_authority_response<'a>(
        &'a self,
        signal_id: &'a str,
        community_org_id: &'a str,
        contested_authority_id: &'a str,
        summary: &'a str,
        evidence_hash: Option<&'a str>,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<LedgerEntryOut>> {
        Box::pin(async move {
            self.ensure_writable()?;
            let clean_summary = sanitize_signal_text(summary)?;
            let mut client = self.client().await?;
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
        })
    }

    fn escalate_overdue_signal<'a>(
        &'a self,
        signal_id: &'a str,
        summary: &'a str,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<LedgerEntryOut>> {
        Box::pin(async move {
            self.ensure_writable()?;
            let mut client = self.client().await?;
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
        })
    }

    fn confirm_community_resolution<'a>(
        &'a self,
        signal_id: &'a str,
        community_org_id: &'a str,
        summary: &'a str,
        evidence_hash: Option<&'a str>,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<LedgerEntryOut>> {
        Box::pin(async move {
            self.ensure_writable()?;
            let clean_summary = sanitize_signal_text(summary)?;
            let mut client = self.client().await?;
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
        })
    }

    fn submit_community_attestation<'a>(
        &'a self,
        input: &'a CommunityAttestationInput,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<CommunityAttestationReceipt>> {
        Box::pin(async move {
            self.ensure_writable()?;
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

            let mut client = self.client().await?;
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
            let mut transitioned = false;
            let mut new_tier = current_tier;
            let mut ledger_entry = None;

            let current_issuer_bytes =
                witness_issuer_bytes(norm_nullifier, &norm_pk).unwrap_or(pk_arr);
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
                    let entry = pg_apply_community_contest(
                        &tx,
                        &input.signal_id,
                        current_stage,
                        None,
                        contested_auth,
                        sum_ref,
                        input.evidence_hash.as_deref(),
                        "citizen_witness_quorum",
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
                quorum_required: COMMUNITY_QUORUM_THRESHOLD,
                transitioned,
                new_trust_tier: new_tier,
                equivocation_detected,
                ledger_entry,
                actor_pep_declared: input.actor_pep_declared,
                pep_quorum_count,
            })
        })
    }

    fn get_survival_clock_inputs<'a>(
        &'a self,
        territory_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<SurvivalClockInputs>> {
        let scope = territory_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        Box::pin(async move {
            let client = self.pool.get().await.map_err(|e| pg_err("pg_pool", e))?;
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
        })
    }

    fn get_mediated_entity_profile<'a>(
        &'a self,
        entity_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<Option<MediatedEntityProfileOut>>> {
        Box::pin(async move {
            let client = self.client().await?;
            pg_get_mediated_entity_profile(&client, entity_id).await
        })
    }

    fn submit_mediated_signal<'a>(
        &'a self,
        input: &'a MediatedSignalInput,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<SignalReceiptOut>> {
        Box::pin(async move {
            self.ensure_writable()?;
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
                    "mediated_entity_kind inválido: esperado 'osc', 'suas' ou 'conselho_tutelar'.",
                )));
            };

            let mut client = self.client().await?;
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
                    format!("mediated:{}:{}", profile.entity_id, input.submit.territory_id)
                        .as_bytes(),
                )
            } else {
                input.submit.reporter_pseudonym_hash.clone()
            };

            let sev_i32 = i32::try_from(input.submit.severity).unwrap_or(3);
            let summary_ref = clean_summary.as_str();
            let null_opt: Option<&str> = None;
            tx.execute(
                "INSERT INTO algedonic_signals (
                    id, protocol_code, territory_id, facility_id,
                    policy_domain_code, demand_nature, federative_sphere,
                    primary_authority_unit_id, current_escalation_stage,
                    severity, summary, external_protocol_channel, external_protocol_code,
                    location_verification_status, reporter_pseudonym_hash, reporter_pep_declared,
                    author_corroborate_nullifier, author_attest_nullifier, trust_tier,
                    algedonic_score_x100, created_at, updated_at, sla_due_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1, $9, $10, $11, $12, $13, $14, 0, $15, $16, $17, $18, $19, $20, $21)",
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

            let eff_mun = if !input.mediated_municipality_id.trim().is_empty() {
                input.mediated_municipality_id.clone()
            } else {
                profile.municipality_id.clone()
            };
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
            })
        })
    }

    fn precheck_reopen_signal<'a>(
        &'a self,
        input: &'a ReopenSignalInput,
    ) -> BoxFuture<'a, StoreResult<ReopenPrecheckOut>> {
        Box::pin(async move {
            let client = self.client().await?;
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
        })
    }

    fn record_reopen_attestation_only<'a>(
        &'a self,
        input: &'a ReopenSignalInput,
    ) -> BoxFuture<'a, StoreResult<ReopenSignalReceipt>> {
        Box::pin(async move {
            self.ensure_writable()?;
            let now = Utc::now();
            let mut client = self.client().await?;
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
        })
    }

    fn commit_reopen_resolved_signal<'a>(
        &'a self,
        input: &'a ReopenSignalInput,
        reopen_log_seq: u64,
        reopen_seal_hash: &'a str,
        prior_control_seq: u64,
        escrow_deposit: u64,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<ReopenSignalReceipt>> {
        Box::pin(async move {
            self.ensure_writable()?;
            let now = Utc::now();
            let mut client = self.client().await?;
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
        })
    }

    fn retract_signal<'a>(
        &'a self,
        input: &'a RetractSignalInput,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<RetractSignalReceipt>> {
        Box::pin(async move {
            self.ensure_writable()?;
            let clean_summary = sanitize_signal_text(&input.summary)?;
            let mut client = self.client().await?;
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
        })
    }

    fn sweep_overdue_response_reviews<'a>(
        &'a self,
        territory_id: Option<&'a str>,
        limit: usize,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<OverdueReviewSweepOut>> {
        Box::pin(async move {
            self.ensure_writable()?;
            let mut client = self.client().await?;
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
        })
    }
}
