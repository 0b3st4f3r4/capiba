//! PostgreSQL signal store adapter: routing helpers, queries, and transactional mutations.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::sync::Arc;

use capiba_core::algedonia::AlgedoniaConfig;
use chrono::{DateTime, Duration, Utc};
use deadpool_postgres::GenericClient;
use serde_json::Value;
use tokio_postgres::Row;
use tokio_postgres::error::SqlState;

use crate::algedonia_repo::{
    CommunityAttestationInput, CommunityAttestationReceipt, MediatedEntityProfileOut,
    MediatedSignalInput, OverdueReviewSweepOut, ReopenPrecheckOut, ReopenSignalInput,
    ReopenSignalReceipt, RetractSignalInput, RetractSignalReceipt, SignalDetailOut,
    SignalReceiptOut, SignalSummaryOut, SubmitSignalInput, default_embargo_status,
};
use crate::error::{StoreError, StoreResult};
use crate::ledger_repo::LedgerEntryOut;
use crate::ports::{
    BoxFuture, OutboxSignerContext, PreviewRoutingOut, SignalDispatchContextOut,
    SignalRoutingContextOut, SignalStorePort, SurvivalClockInputs,
};
use crate::pqc::HybridKeypair;
use crate::reputation_repo::SimilarSignalOut;
use crate::routing_repo::{ResolvedTarget, initial_target_status, unit_matches_domain};

use super::territory::pg_get_territory_ancestry;
use super::{PostgresCivicStore, pg_err};

pub(super) const PG_SIGNAL_SUMMARY_SELECT: &str = "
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
              WHERE sca.signal_id = s.id AND sca.actor_pep_declared = 1), 0)::BIGINT AS pep_attestations,
    s.embargo_status, s.protective_embargo_until
FROM algedonic_signals s
LEFT JOIN territories t ON t.id = s.territory_id
LEFT JOIN authority_units au ON au.id = s.primary_authority_unit_id";

pub(super) fn row_to_pg_signal_summary(r: &Row) -> SignalSummaryOut {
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
        embargo_status: r
            .get::<_, Option<String>>(26)
            .unwrap_or_else(default_embargo_status),
        protective_embargo_until: r.get(27),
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

pub(super) async fn pg_infer_dimensions_from_facility<C: GenericClient + Sync>(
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

pub(super) async fn pg_resolve_matrix_targets<C: GenericClient + Sync>(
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

pub(super) async fn pg_classify_burst_anomaly<C: GenericClient + Sync>(
    client: &C,
    territory_id: &str,
    policy_domain_code: &str,
    reporter_pseudonym_hash: &str,
    now: DateTime<Utc>,
    cfg: AlgedoniaConfig,
) -> StoreResult<crate::algedonia_repo::BurstAnomalyKind> {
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
    Ok(crate::algedonia_repo::classify_burst_counts(
        cnt,
        distinct_reporters,
        same_reporter_cnt,
        same_reporter_territory_cnt,
        cfg,
    ))
}

mod mutations;
mod queries;
#[cfg(test)]
mod tests;

pub(crate) use mutations::pg_activate_escalation_stage;
pub(crate) use queries::pg_list_signals_page_filtered;

pub(super) fn is_unique_violation(err: &tokio_postgres::Error) -> bool {
    err.as_db_error()
        .is_some_and(|d| *d.code() == SqlState::UNIQUE_VIOLATION)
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
        Box::pin(queries::pg_preview_routing(self, territory_id, facility_id, policy_domain_code, demand_nature, federative_sphere))
    }

    fn get_signal_routing_context<'a>(
        &'a self,
        signal_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<SignalRoutingContextOut>> {
        Box::pin(queries::pg_get_signal_routing_context(self, signal_id))
    }

    fn submit_signal<'a>(
        &'a self,
        input: &'a SubmitSignalInput,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<SignalReceiptOut>> {
        Box::pin(mutations::pg_submit_signal(self, input, outbox_ctx))
    }

    fn list_signals<'a>(
        &'a self,
        territory_id: Option<&'a str>,
        policy_domain_code: Option<&'a str>,
        trust_tier: Option<&'a str>,
        min_stage: Option<i64>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<SignalSummaryOut>>> {
        Box::pin(queries::pg_list_signals_port(self, territory_id, policy_domain_code, trust_tier, min_stage, limit))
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
        Box::pin(queries::pg_list_signals_page_port(self, territory_id, policy_domain_code, trust_tier, min_stage, limit, offset))
    }

    fn find_similar_open_signals<'a>(
        &'a self,
        territory_id: &'a str,
        policy_domain_code: Option<&'a str>,
        facility_id: Option<&'a str>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<SimilarSignalOut>>> {
        Box::pin(queries::pg_find_similar_open_signals(self, territory_id, policy_domain_code, facility_id, limit))
    }

    fn get_signal_detail<'a>(
        &'a self,
        signal_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<SignalDetailOut>> {
        Box::pin(queries::pg_get_signal_detail_port(self, signal_id))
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
        Box::pin(mutations::pg_corroborate_signal(self, signal_id, corroborator_type, corroborator_ref_hash, community_org_id, note, action_nullifier, actor_pep_declared, outbox_ctx))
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
        Box::pin(mutations::pg_add_co_responsible_authority(self, signal_id, authority_unit_id, raci_role, activation_stage, added_by_org_id, justification, outbox_ctx))
    }

    fn generate_verifiable_dossier<'a>(
        &'a self,
        signal_id: &'a str,
        keypair: Option<Arc<HybridKeypair>>,
    ) -> BoxFuture<'a, StoreResult<Value>> {
        Box::pin(queries::pg_generate_verifiable_dossier(self, signal_id, keypair))
    }

    fn get_signal_dispatch_context<'a>(
        &'a self,
        signal_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<SignalDispatchContextOut>> {
        Box::pin(queries::pg_get_signal_dispatch_context(self, signal_id))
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
        Box::pin(mutations::pg_record_authority_response(self, signal_id, authority_unit_id, summary, evidence_hash, verified_by_authority, outbox_ctx))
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
        Box::pin(mutations::pg_contest_authority_response(self, signal_id, community_org_id, contested_authority_id, summary, evidence_hash, outbox_ctx))
    }

    fn escalate_overdue_signal<'a>(
        &'a self,
        signal_id: &'a str,
        summary: &'a str,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<LedgerEntryOut>> {
        Box::pin(mutations::pg_escalate_overdue_signal(self, signal_id, summary, outbox_ctx))
    }

    fn confirm_community_resolution<'a>(
        &'a self,
        signal_id: &'a str,
        community_org_id: &'a str,
        summary: &'a str,
        evidence_hash: Option<&'a str>,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<LedgerEntryOut>> {
        Box::pin(mutations::pg_confirm_community_resolution(self, signal_id, community_org_id, summary, evidence_hash, outbox_ctx))
    }

    fn submit_community_attestation<'a>(
        &'a self,
        input: &'a CommunityAttestationInput,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<CommunityAttestationReceipt>> {
        Box::pin(mutations::pg_submit_community_attestation(self, input, outbox_ctx))
    }

    fn get_survival_clock_inputs<'a>(
        &'a self,
        territory_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<SurvivalClockInputs>> {
        Box::pin(queries::pg_get_survival_clock_inputs(self, territory_id))
    }

    fn get_mediated_entity_profile<'a>(
        &'a self,
        entity_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<Option<MediatedEntityProfileOut>>> {
        Box::pin(queries::pg_get_mediated_entity_profile_port(self, entity_id))
    }

    fn submit_mediated_signal<'a>(
        &'a self,
        input: &'a MediatedSignalInput,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<SignalReceiptOut>> {
        Box::pin(mutations::pg_submit_mediated_signal(self, input, outbox_ctx))
    }

    fn precheck_reopen_signal<'a>(
        &'a self,
        input: &'a ReopenSignalInput,
    ) -> BoxFuture<'a, StoreResult<ReopenPrecheckOut>> {
        Box::pin(queries::pg_precheck_reopen_signal(self, input))
    }

    fn record_reopen_attestation_only<'a>(
        &'a self,
        input: &'a ReopenSignalInput,
    ) -> BoxFuture<'a, StoreResult<ReopenSignalReceipt>> {
        Box::pin(mutations::pg_record_reopen_attestation_only(self, input))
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
        Box::pin(mutations::pg_commit_reopen_resolved_signal(self, input, reopen_log_seq, reopen_seal_hash, prior_control_seq, escrow_deposit, outbox_ctx))
    }

    fn retract_signal<'a>(
        &'a self,
        input: &'a RetractSignalInput,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<RetractSignalReceipt>> {
        Box::pin(mutations::pg_retract_signal(self, input, outbox_ctx))
    }

    fn sweep_overdue_response_reviews<'a>(
        &'a self,
        territory_id: Option<&'a str>,
        limit: usize,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<OverdueReviewSweepOut>> {
        Box::pin(mutations::pg_sweep_overdue_response_reviews(self, territory_id, limit, outbox_ctx))
    }

}
