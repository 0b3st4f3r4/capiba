//! PostgreSQL municipality comparison, state overview, and reputation rankings.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};

use capiba_core::reputation::{
    DEFAULT_MIN_QUORUM, INTERIOR_THRESHOLD_PPM,
};
use deadpool_postgres::GenericClient;
use serde_json::Value;
use tokio_postgres::types::ToSql;

use crate::comparison_repo::{
    DidThreeLevelResult, MunicipalityComparisonItem, StateOverviewOut,
    assemble_did_observations_from_rows, assemble_municipality_comparison_item,
    attach_peer_groups_and_warnings, build_extended_state_metric_summaries_with_totals,
    compute_did_3_level_stratified_i128, parse_uf_from_meta, state_data_status_label,
};
use crate::error::{StoreError, StoreResult};
use crate::ledger_repo::utc_now_iso;
use crate::official_index::OfficialOutcomeIndexOut;
use crate::reputation_repo::{
    MetricTimeWindow, ReputationMetricsOut, ReputationRankingItemOut, StructuralLoadOut,
    compute_level1_cue_from_profile, diagnostic_priority_key, format_brl_value, validate_mandate_status_filter,
};

use super::super::capital::{pg_evaluate_qsa_risk_alerts, pg_list_contracts_with_audit};
use super::super::{PostgresCivicStore, pg_err};


use super::{
    pg_compute_metrics_for_signals,
    pg_compute_metrics_for_signals_windowed, pg_compute_official_outcome_bundle,
    pg_evaluate_official_outcome_index, pg_evaluate_structural_load, pg_get_territory_ancestry,
    pg_get_territory_descendants, pg_resolve_mandate_signals_and_attribution,
    pg_signal_ids_for_entity,
};

async fn pg_cached_structural_load<C: GenericClient + Sync>(
    client: &C,
    cache: &mut HashMap<Option<String>, StructuralLoadOut>,
    territory_id: &Option<String>,
) -> StoreResult<StructuralLoadOut> {
    if let Some(hit) = cache.get(territory_id) {
        return Ok(hit.clone());
    }
    let val = pg_evaluate_structural_load(client, territory_id.as_deref()).await?;
    cache.insert(territory_id.clone(), val.clone());
    Ok(val)
}

async fn pg_cached_official_outcome<C: GenericClient + Sync>(
    client: &C,
    cache: &mut HashMap<Option<String>, Option<OfficialOutcomeIndexOut>>,
    territory_id: &Option<String>,
) -> StoreResult<Option<OfficialOutcomeIndexOut>> {
    if let Some(hit) = cache.get(territory_id) {
        return Ok(hit.clone());
    }
    let val = pg_evaluate_official_outcome_index(client, territory_id.as_deref()).await?;
    cache.insert(territory_id.clone(), val.clone());
    Ok(val)
}

pub(super) async fn pg_compute_subunit_dispersion<C: GenericClient + Sync>(
    client: &C,
    entity_type: &str,
    entity_id: &str,
    now_str: &str,
) -> StoreResult<Option<Value>> {
    let (sub_rows, sub_type): (Vec<(String, String)>, &str) = match entity_type {
        "authority" => {
            let rows = client
                .query(
                    "SELECT id, name FROM public_facilities WHERE managing_authority_id = $1",
                    &[&entity_id],
                )
                .await
                .map_err(|e| pg_err("subunit_disp_auth", e))?;
            (
                rows.into_iter().map(|r| (r.get(0), r.get(1))).collect(),
                "facility",
            )
        }
        "territory" => {
            let rows = client
                .query(
                    "SELECT id, name FROM territories WHERE parent_id = $1",
                    &[&entity_id],
                )
                .await
                .map_err(|e| pg_err("subunit_disp_terr", e))?;
            (
                rows.into_iter().map(|r| (r.get(0), r.get(1))).collect(),
                "territory",
            )
        }
        _ => return Ok(None),
    };

    let mut floors: Vec<(i64, String, String)> = Vec::new();
    let mut degraded = 0_i64;
    let mut subunits_with_signals = 0_usize;
    for (sid, sname) in &sub_rows {
        let sids = pg_signal_ids_for_entity(client, sub_type, sid).await?;
        if sids.is_empty() {
            continue;
        }
        subunits_with_signals += 1;
        let m = pg_compute_metrics_for_signals(
            client,
            &sids,
            now_str,
            capiba_core::reputation::DEFAULT_MIN_QUORUM,
            false,
            None,
        )
        .await?;
        if let Some(floor) = m.leontief_floor_ppm
            && m.verdict != capiba_core::reputation::ReputationVerdict::InsufficientData
        {
            floors.push((floor, sid.clone(), sname.clone()));
            if floor < INTERIOR_THRESHOLD_PPM {
                degraded += 1;
            }
        }
    }

    Ok(Some(crate::reputation_repo::build_subunit_dispersion_json(
        sub_rows.len(),
        subunits_with_signals,
        degraded,
        &mut floors,
    )))
}



pub(super) async fn pg_compare_municipalities_port(store: &PostgresCivicStore, territory_ids: &[String],) -> StoreResult<Vec<MunicipalityComparisonItem>> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut unique_ids: Vec<String> = Vec::new();
    for raw in territory_ids {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && seen.insert(String::from(trimmed)) {
            unique_ids.push(String::from(trimmed));
        }
    }
    if unique_ids.is_empty() {
        return Ok(Vec::new());
    }

    let client = store.client().await?;
    let now_str = utc_now_iso();
    let mut out = Vec::with_capacity(unique_ids.len());

    for tid in unique_ids {
        let row = client
            .query_opt(
                "SELECT id, parent_id, name, ibge_code, metadata_json
                 FROM territories WHERE id = $1",
                &[&tid],
            )
            .await
            .map_err(|e| pg_err("compare_muns_row", e))?;
        let Some(r) = row else {
            return Err(StoreError::NotFound(format!("Município inexistente: {tid}")));
        };
        let id: String = r.get(0);
        let parent_id: Option<String> = r.get(1);
        let name: String = r.get(2);
        let ibge_code: Option<String> = r.get(3);
        let meta_raw: Option<String> = r.get(4);

        let mut uf = parse_uf_from_meta(meta_raw.as_deref(), parent_id.as_deref());
        if uf == "BR"
            && let Some(ref pid) = parent_id
        {
            let pmeta: Option<String> = client
                .query_opt(
                    "SELECT metadata_json FROM territories WHERE id = $1",
                    &[&pid],
                )
                .await
                .map_err(|e| pg_err("compare_muns_parent_meta", e))?
                .map(|pr| pr.get(0));
            uf = parse_uf_from_meta(pmeta.as_deref(), Some(pid.as_str()));
        }

        let sids = pg_signal_ids_for_entity(&client, "territory", &id).await?;
        let rep_metrics: ReputationMetricsOut = pg_compute_metrics_for_signals(
            &client,
            &sids,
            &now_str,
            DEFAULT_MIN_QUORUM,
            true,
            None,
        )
        .await?
        .into();

        let bundle = pg_compute_official_outcome_bundle(&client, &id).await?;
        let cnt_row = client
            .query_one(
                "WITH RECURSIVE territory_subtree(id, depth) AS (
                    SELECT id, 0 FROM territories WHERE id = $1
                    UNION ALL
                    SELECT t.id, s.depth + 1 FROM territories t JOIN territory_subtree s ON t.parent_id = s.id WHERE s.depth < 16
                 )
                 SELECT
                    (SELECT COUNT(*)::BIGINT FROM public_contracts WHERE territory_id IN (SELECT id FROM territory_subtree)),
                    (SELECT COUNT(*)::BIGINT FROM parliamentary_amendments WHERE territory_id IN (SELECT id FROM territory_subtree)),
                    (SELECT COUNT(*)::BIGINT FROM public_facilities
                     WHERE territory_id IN (SELECT id FROM territory_subtree)
                       AND (facility_type NOT IN ('school', 'daycare')
                            OR COALESCE(CASE WHEN metadata_json LIKE '{%' THEN (metadata_json::jsonb ->> 'operational_status') END, 'ativa') NOT IN ('paralisada', 'extinta')))",
                &[&id],
            )
            .await
            .map_err(|e| pg_err("compare_muns_counts", e))?;
        let pncp_contracts_count: i64 = cnt_row.get(0);
        let amendments_count: i64 = cnt_row.get(1);
        let facilities_count: i64 = cnt_row.get(2);
        let qsa_alerts_count =
            pg_evaluate_qsa_risk_alerts(&client, Some(&id)).await?.len() as i64;

        out.push(assemble_municipality_comparison_item(
            id,
            name,
            uf,
            ibge_code,
            rep_metrics,
            bundle,
            pncp_contracts_count,
            amendments_count,
            qsa_alerts_count,
            facilities_count,
        ));
    }

    let peer_rows: Vec<(String, String, String, i64)> = client
        .query(
            "SELECT m.id, COALESCE(m.parent_id, ''), latest.metric_key, latest.metric_value_x10000
             FROM (
                 SELECT DISTINCT ON (territory_id, metric_key)
                        territory_id, metric_key, metric_value_x10000
                 FROM territory_indicators
                 WHERE metric_key IN (
                     'populacao_total', 'capag_rcl_brl', 'ideb_anos_iniciais', 'saneamento_adequado_pct',
                     'taxa_mortalidade_infantil', 'renda_domiciliar_per_capita_brl'
                 )
                 ORDER BY territory_id, metric_key, reference_year DESC, updated_at DESC, id DESC
             ) latest
             JOIN territories m ON m.id = latest.territory_id AND m.level = 'municipality'",
            &[],
        )
        .await
        .map_err(|e| pg_err("compare_muns_peers", e))?
        .into_iter()
        .map(|r| {
            let pid: String = r.get(1);
            let uf = parse_uf_from_meta(None, (!pid.is_empty()).then_some(pid.as_str()));
            (r.get(0), uf, r.get(2), r.get(3))
        })
        .collect();
    attach_peer_groups_and_warnings(&mut out, &peer_rows);

    Ok(out)
}

pub(super) async fn pg_get_states_overview_port(store: &PostgresCivicStore) -> StoreResult<Vec<StateOverviewOut>> {
    let client = store.client().await?;
    let state_rows = client
        .query(
            "SELECT s.id, s.name, s.metadata_json,
                    COUNT(m.id)::BIGINT AS total_mun,
                    COALESCE(SUM(CASE
                        WHEN m.id IS NOT NULL
                         AND EXISTS (SELECT 1 FROM authority_territories at WHERE at.territory_id = m.id)
                        THEN 1 ELSE 0
                    END), 0)::BIGINT AS active_mun
             FROM territories s
             LEFT JOIN territories m ON m.parent_id = s.id AND m.level = 'municipality'
             WHERE s.level = 'state'
             GROUP BY s.id, s.name, s.metadata_json
             ORDER BY s.name ASC",
            &[],
        )
        .await
        .map_err(|e| pg_err("states_overview_base", e))?;
    if state_rows.is_empty() {
        return Ok(Vec::new());
    }

    let mut mun_to_state: HashMap<String, String> = HashMap::new();
    for r in client
        .query(
            "SELECT id, parent_id FROM territories WHERE level = 'municipality' AND parent_id IS NOT NULL",
            &[],
        )
        .await
        .map_err(|e| pg_err("states_overview_mun", e))?
    {
        mun_to_state.insert(r.get(0), r.get(1));
    }

    let mut sub_to_mun: HashMap<String, String> = HashMap::new();
    for r in client
        .query(
            "SELECT id, parent_id FROM territories WHERE level = 'rpa_or_district' AND parent_id IS NOT NULL",
            &[],
        )
        .await
        .map_err(|e| pg_err("states_overview_sub", e))?
    {
        sub_to_mun.insert(r.get(0), r.get(1));
    }

    let mut fac_by_state: HashMap<String, i64> = HashMap::new();
    for r in client
        .query(
            "SELECT t.id, t.level, t.parent_id, COUNT(*)::BIGINT
             FROM public_facilities f
             JOIN territories t ON t.id = f.territory_id
             WHERE (f.facility_type NOT IN ('school', 'daycare')
                    OR COALESCE(CASE WHEN f.metadata_json LIKE '{%' THEN (f.metadata_json::jsonb ->> 'operational_status') END, 'ativa') NOT IN ('paralisada', 'extinta'))
             GROUP BY t.id, t.level, t.parent_id",
            &[],
        )
        .await
        .map_err(|e| pg_err("states_overview_fac", e))?
    {
        let tid: String = r.get(0);
        let lvl: String = r.get(1);
        let pid: Option<String> = r.get(2);
        let cnt: i64 = r.get(3);
        let state_id = match lvl.as_str() {
            "state" => Some(tid),
            "municipality" => mun_to_state.get(&tid).cloned(),
            "rpa_or_district" => pid.as_deref().and_then(|p| mun_to_state.get(p).cloned()),
            _ => pid.as_deref().and_then(|p| {
                let mun = sub_to_mun.get(p).map(String::as_str).unwrap_or(p);
                mun_to_state.get(mun).cloned()
            }),
        };
        if let Some(sid) = state_id {
            *fac_by_state.entry(sid).or_insert(0) += cnt;
        }
    }

    let ind_rows: Vec<(String, String, String, String, i64, Option<i64>)> = client
        .query(
            "SELECT m.parent_id, m.id, m.name, latest.metric_key, latest.metric_value_x10000, latest.reference_year::BIGINT
             FROM (
                 SELECT DISTINCT ON (territory_id, metric_key)
                        territory_id, metric_key, metric_value_x10000, reference_year
                 FROM territory_indicators
                 WHERE metric_key IN (
                     'ideb_anos_iniciais', 'ideb_anos_finais', 'renda_domiciliar_per_capita_brl',
                     'populacao_total', 'adh_gini', 'saneamento_adequado_pct', 'taxa_mortalidade_infantil'
                 )
                 ORDER BY territory_id, metric_key, reference_year DESC, updated_at DESC, id DESC
             ) latest
             JOIN territories m ON m.id = latest.territory_id AND m.level = 'municipality'
             WHERE m.parent_id IS NOT NULL",
            &[],
        )
        .await
        .map_err(|e| pg_err("states_overview_avg", e))?
        .into_iter()
        .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4), r.get(5)))
        .collect();
    let totals_by_state: HashMap<String, i64> = state_rows
        .iter()
        .map(|r| (r.get::<_, String>(0), r.get::<_, i64>(3)))
        .collect();
    let ext_summaries =
        build_extended_state_metric_summaries_with_totals(&ind_rows, &totals_by_state);

    let mut ingested_by_state: HashMap<String, i64> = HashMap::new();
    let mut zero_by_state: HashMap<String, i64> = HashMap::new();
    let mut inapp_by_state: HashMap<String, i64> = HashMap::new();
    let mut omissions_by_state: HashMap<String, i64> = HashMap::new();
    let mut pending_by_state: HashMap<String, i64> = HashMap::new();
    let mut unavail_by_state: HashMap<String, i64> = HashMap::new();
    for r in client
        .query(
            "SELECT t.id, t.level, t.parent_id, p.status, COUNT(*)::BIGINT
             FROM territory_data_provenance p
             JOIN territories t ON t.id = p.territory_id
             GROUP BY t.id, t.level, t.parent_id, p.status",
            &[],
        )
        .await
        .map_err(|e| pg_err("states_overview_prov", e))?
    {
        let tid: String = r.get(0);
        let lvl: String = r.get(1);
        let pid: Option<String> = r.get(2);
        let status: String = r.get(3);
        let cnt: i64 = r.get(4);
        let state_id = match lvl.as_str() {
            "state" => Some(tid),
            "municipality" => pid.or_else(|| mun_to_state.get(&tid).cloned()),
            _ => None,
        };
        if let Some(sid) = state_id {
            match status.as_str() {
                "ingested" => *ingested_by_state.entry(sid).or_insert(0) += cnt,
                "measured_zero" => *zero_by_state.entry(sid).or_insert(0) += cnt,
                "inapplicable" => *inapp_by_state.entry(sid).or_insert(0) += cnt,
                "entity_omission_verified" => {
                    *omissions_by_state.entry(sid).or_insert(0) += cnt;
                }
                "connector_pending" => *pending_by_state.entry(sid).or_insert(0) += cnt,
                "source_unavailable" => *unavail_by_state.entry(sid).or_insert(0) += cnt,
                _ => {}
            }
        }
    }

    let mut out = Vec::with_capacity(state_rows.len());
    for r in state_rows {
        let id: String = r.get(0);
        let name: String = r.get(1);
        let meta_raw: Option<String> = r.get(2);
        let total_mun: i64 = r.get(3);
        let active_mun: i64 = r.get(4);
        let uf = parse_uf_from_meta(meta_raw.as_deref(), Some(&id));
        let ideb_early_years_summary = ext_summaries.ideb_early.get(&id).cloned();
        let ideb_late_years_summary = ext_summaries.ideb_late.get(&id).cloned();
        let per_capita_income_summary = ext_summaries.income.get(&id).cloned();
        let gini_summary = ext_summaries.gini.get(&id).cloned();
        let sanitation_summary = ext_summaries.sanitation.get(&id).cloned();
        let infant_mortality_summary = ext_summaries.infant_mortality.get(&id).cloned();
        let avg_ideb_early_years = ideb_early_years_summary
            .as_ref()
            .and_then(|s| s.unweighted_mean);
        let avg_ideb_late_years = ideb_late_years_summary
            .as_ref()
            .and_then(|s| s.unweighted_mean);
        let avg_per_capita_income_brl = per_capita_income_summary
            .as_ref()
            .and_then(|s| s.unweighted_mean);
        let ingested_sources = ingested_by_state.get(&id).copied().unwrap_or(0);
        let measured_zero_sources = zero_by_state.get(&id).copied().unwrap_or(0);
        let inapplicable_sources = inapp_by_state.get(&id).copied().unwrap_or(0);
        let entity_omissions_verified = omissions_by_state.get(&id).copied().unwrap_or(0);
        let pending_connectors = pending_by_state.get(&id).copied().unwrap_or(0);
        let unavailable_sources = unavail_by_state.get(&id).copied().unwrap_or(0);
        let data_status_label =
            state_data_status_label(ingested_sources, measured_zero_sources);
        out.push(StateOverviewOut {
            facilities_count: fac_by_state.get(&id).copied().unwrap_or(0),
            avg_ideb_early_years,
            avg_ideb_late_years,
            avg_per_capita_income_brl,
            ideb_early_years_summary,
            ideb_late_years_summary,
            per_capita_income_summary,
            gini_summary,
            sanitation_summary,
            infant_mortality_summary,
            ingested_sources,
            entity_omissions_verified,
            measured_zero_sources,
            inapplicable_sources,
            pending_connectors,
            unavailable_sources,
            data_status_label,
            state_id: id,
            uf,
            name,
            total_municipalities: total_mun,
            active_municipalities: active_mun,
        });
    }
    Ok(out)
}

pub(super) async fn pg_list_reputation_rankings_port(store: &PostgresCivicStore, entity_type: &str,
        query: Option<&str>,
        territory_scope_id: Option<&str>,
        limit: usize,
        min_quorum: Option<i64>,
        mandate_status: Option<&str>,) -> StoreResult<Vec<ReputationRankingItemOut>> {
    let resolved_mandate_status = validate_mandate_status_filter(mandate_status)?;
    if !matches!(
        entity_type,
        "authority" | "facility" | "territory" | "mandate" | "contractor"
    ) {
        return Err(StoreError::BadRequest(String::from(
            "entity_type deve ser 'authority', 'facility', 'territory', 'mandate' ou 'contractor'.",
        )));
    }
    let client = store.client().await?;
    let mq = min_quorum.unwrap_or(DEFAULT_MIN_QUORUM);
    let now_str = utc_now_iso();
    let q_like = query
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("%{}%", s.to_lowercase()));
    let scope_id_opt = territory_scope_id.map(str::trim).filter(|s| !s.is_empty());

    let allowed_scope: Option<HashSet<String>> = if let Some(scope_id) = scope_id_opt
        && matches!(entity_type, "authority" | "mandate" | "contractor")
    {
        let mut allowed: HashSet<String> = pg_get_territory_descendants(&client, scope_id)
            .await?
            .into_iter()
            .collect();
        if let Ok(anc) = pg_get_territory_ancestry(&client, scope_id).await {
            for a in anc {
                allowed.insert(a);
            }
        }
        Some(allowed)
    } else {
        None
    };

    let mut load_cache: HashMap<Option<String>, StructuralLoadOut> = HashMap::new();
    let mut outcome_cache: HashMap<Option<String>, Option<OfficialOutcomeIndexOut>> =
        HashMap::new();
    let mut items: Vec<ReputationRankingItemOut> = Vec::new();

    match entity_type {
        "authority" => {
            let mut sql = String::from(
                "SELECT u.id, u.name, u.branch, u.unit_kind, u.scope_level,
                        (SELECT at.territory_id
                         FROM authority_territories at
                         JOIN territories t ON t.id = at.territory_id
                         WHERE at.authority_unit_id = u.id
                         ORDER BY CASE t.level
                             WHEN 'municipality' THEN 0
                             WHEN 'rpa_or_district' THEN 1
                             WHEN 'neighborhood' THEN 2
                             WHEN 'state' THEN 3
                             ELSE 4
                         END
                         LIMIT 1) AS primary_territory_id
                 FROM authority_units u
                 WHERE u.active = 1 AND u.can_receive_direct_dispatch = 1",
            );
            let mut bind: Vec<String> = Vec::new();
            if let Some(scope_id) = scope_id_opt {
                bind.push(scope_id.to_owned());
                let p = bind.len();
                sql.push_str(&format!(
                    " AND EXISTS (SELECT 1 FROM authority_territories at2 WHERE at2.authority_unit_id = u.id AND (
                        at2.territory_id IN (WITH RECURSIVE ts(id, depth) AS (SELECT id, 0 FROM territories WHERE id = ${p} UNION ALL SELECT t.id, s.depth + 1 FROM territories t JOIN ts s ON t.parent_id = s.id WHERE s.depth < 16) SELECT id FROM ts)
                        OR at2.territory_id IN (WITH RECURSIVE ta(id, parent_id, depth) AS (SELECT id, parent_id, 0 FROM territories WHERE id = ${p} UNION ALL SELECT t.id, t.parent_id, a.depth + 1 FROM territories t JOIN ta a ON t.id = a.parent_id WHERE a.depth < 16) SELECT id FROM ta)
                    ))"
                ));
            }
            if let Some(ref ql) = q_like {
                bind.push(ql.clone());
                sql.push_str(&format!(" AND LOWER(u.name) LIKE ${}", bind.len()));
            }
            sql.push_str(" ORDER BY u.name ASC");
            if scope_id_opt.is_none() {
                sql.push_str(" LIMIT 250");
            }
            let params: Vec<&(dyn ToSql + Sync)> =
                bind.iter().map(|s| s as &(dyn ToSql + Sync)).collect();
            let rows = client
                .query(&sql, &params)
                .await
                .map_err(|e| pg_err("rankings_authority", e))?;
            for r in rows {
                let id: String = r.get(0);
                let name: String = r.get(1);
                let branch: String = r.get(2);
                let kind: String = r.get(3);
                let scope: String = r.get(4);
                let pterr: Option<String> = r.get(5);
                if let Some(ref allowed) = allowed_scope
                    && !pterr.as_deref().is_some_and(|tid| allowed.contains(tid))
                {
                    continue;
                }
                let sids = pg_signal_ids_for_entity(&client, "authority", &id).await?;
                let m = pg_compute_metrics_for_signals(
                    &client,
                    &sids,
                    &now_str,
                    mq,
                    true,
                    Some(&id),
                )
                .await?;
                let load = pg_cached_structural_load(&client, &mut load_cache, &pterr).await?;
                let outcome =
                    pg_cached_official_outcome(&client, &mut outcome_cache, &pterr).await?;
                let rep: ReputationMetricsOut = m.into();
                let packed =
                    compute_level1_cue_from_profile(&rep, outcome.as_ref()).pack();
                items.push(ReputationRankingItemOut {
                    entity_type: String::from("authority"),
                    entity_id: id,
                    name,
                    subtitle: format!("{branch} · {kind} · {scope}"),
                    territory_id: pterr,
                    reputation: rep,
                    structural_load: load,
                    official_outcome_index: outcome,
                    disclosure_level1_packed_byte: packed,
                });
            }
        }
        "facility" => {
            let mut sql = String::from(
                "SELECT f.id, f.name, f.facility_type, f.managing_sphere, f.territory_id,
                        t.name AS territory_name
                 FROM public_facilities f
                 LEFT JOIN territories t ON t.id = f.territory_id",
            );
            let mut clauses: Vec<String> = Vec::new();
            let mut bind: Vec<String> = Vec::new();
            if let Some(scope_id) = scope_id_opt {
                bind.push(scope_id.to_owned());
                let p = bind.len();
                clauses.push(format!(
                    "f.territory_id IN (WITH RECURSIVE ts(id, depth) AS (SELECT id, 0 FROM territories WHERE id = ${p} UNION ALL SELECT t2.id, s.depth + 1 FROM territories t2 JOIN ts s ON t2.parent_id = s.id WHERE s.depth < 16) SELECT id FROM ts)"
                ));
            }
            if let Some(ref ql) = q_like {
                bind.push(ql.clone());
                let p = bind.len();
                clauses.push(format!(
                    "(LOWER(f.name) LIKE ${p} OR LOWER(COALESCE(t.name, '')) LIKE ${p})"
                ));
            }
            if !clauses.is_empty() {
                sql.push_str(" WHERE ");
                sql.push_str(&clauses.join(" AND "));
            }
            sql.push_str(" ORDER BY f.name ASC");
            if scope_id_opt.is_none() {
                sql.push_str(" LIMIT 250");
            }
            let params: Vec<&(dyn ToSql + Sync)> =
                bind.iter().map(|s| s as &(dyn ToSql + Sync)).collect();
            let rows = client
                .query(&sql, &params)
                .await
                .map_err(|e| pg_err("rankings_facility", e))?;
            for r in rows {
                let id: String = r.get(0);
                let name: String = r.get(1);
                let ftype: String = r.get(2);
                let sphere: String = r.get(3);
                let tid: String = r.get(4);
                let tname: Option<String> = r.get(5);
                let sids = pg_signal_ids_for_entity(&client, "facility", &id).await?;
                let m =
                    pg_compute_metrics_for_signals(&client, &sids, &now_str, mq, true, None)
                        .await?;
                let tid_opt = Some(tid.clone());
                let load =
                    pg_cached_structural_load(&client, &mut load_cache, &tid_opt).await?;
                let loc = tname.unwrap_or_else(|| tid.clone());
                let rep: ReputationMetricsOut = m.into();
                let packed = compute_level1_cue_from_profile(&rep, None).pack();
                items.push(ReputationRankingItemOut {
                    entity_type: String::from("facility"),
                    entity_id: id,
                    name,
                    subtitle: format!("{ftype} ({sphere}) · {loc}"),
                    territory_id: tid_opt,
                    reputation: rep,
                    structural_load: load,
                    official_outcome_index: None,
                    disclosure_level1_packed_byte: packed,
                });
            }
        }
        "territory" => {
            let mut snap_sql = String::from(
                "SELECT territory_id, territory_name, territory_level
                 FROM territory_stoch_snapshots
                 WHERE 1=1",
            );
            let mut snap_bind: Vec<String> = Vec::new();
            if let Some(scope_id) = scope_id_opt {
                snap_bind.push(scope_id.to_owned());
                let p = snap_bind.len();
                snap_sql.push_str(&format!(
                    " AND territory_id IN (WITH RECURSIVE ts(id, depth) AS (SELECT id, 0 FROM territories WHERE id = ${p} UNION ALL SELECT t.id, s.depth + 1 FROM territories t JOIN ts s ON t.parent_id = s.id WHERE s.depth < 16) SELECT id FROM ts)"
                ));
            }
            if let Some(ref ql) = q_like {
                snap_bind.push(ql.clone());
                snap_sql.push_str(&format!(
                    " AND LOWER(territory_name) LIKE ${}",
                    snap_bind.len()
                ));
            }
            let plim = snap_bind.len() + 1;
            snap_sql.push_str(&format!(
                " ORDER BY critical_vital_alert DESC, opacity_alert DESC, blind_spot_warning DESC,
                           CASE reputation_verdict
                               WHEN 'collapse' THEN 0
                               WHEN 'boundary' THEN 1
                               WHEN 'insufficient_data' THEN 2
                               ELSE 3
                           END ASC,
                           territory_name ASC
                  LIMIT ${plim}"
            ));
            let snap_lim = (limit.max(1) * 2) as i64;
            let mut snap_params: Vec<&(dyn ToSql + Sync)> =
                snap_bind.iter().map(|s| s as &(dyn ToSql + Sync)).collect();
            snap_params.push(&snap_lim);
            let snap_rows = client
                .query(&snap_sql, &snap_params)
                .await
                .map_err(|e| pg_err("rankings_terr_snap", e))?;

            let rows: Vec<(String, String, String)> = if !snap_rows.is_empty() {
                snap_rows
                    .into_iter()
                    .map(|r| (r.get(0), r.get(1), r.get(2)))
                    .collect()
            } else {
                let mut sql = String::from(
                    "SELECT id, name, level
                     FROM territories
                     WHERE level IN ('municipality', 'rpa_or_district', 'neighborhood')",
                );
                let mut bind: Vec<String> = Vec::new();
                if let Some(scope_id) = scope_id_opt {
                    bind.push(scope_id.to_owned());
                    let p = bind.len();
                    sql.push_str(&format!(
                        " AND id IN (WITH RECURSIVE ts(id, depth) AS (SELECT id, 0 FROM territories WHERE id = ${p} UNION ALL SELECT t.id, s.depth + 1 FROM territories t JOIN ts s ON t.parent_id = s.id WHERE s.depth < 16) SELECT id FROM ts)"
                    ));
                } else {
                    sql.push_str(
                        " AND (level != 'municipality' OR EXISTS (SELECT 1 FROM authority_territories at WHERE at.territory_id = territories.id))",
                    );
                }
                if let Some(ref ql) = q_like {
                    bind.push(ql.clone());
                    sql.push_str(&format!(" AND LOWER(name) LIKE ${}", bind.len()));
                }
                sql.push_str(
                    " ORDER BY CASE level WHEN 'municipality' THEN 0 WHEN 'rpa_or_district' THEN 1 ELSE 2 END,
                               (SELECT COUNT(*) FROM algedonic_signals s WHERE s.territory_id = territories.id) DESC,
                               name ASC LIMIT 250",
                );
                let params: Vec<&(dyn ToSql + Sync)> =
                    bind.iter().map(|s| s as &(dyn ToSql + Sync)).collect();
                client
                    .query(&sql, &params)
                    .await
                    .map_err(|e| pg_err("rankings_terr_fallback", e))?
                    .into_iter()
                    .map(|r| (r.get(0), r.get(1), r.get(2)))
                    .collect()
            };

            for (id, name, level) in rows {
                let sids = pg_signal_ids_for_entity(&client, "territory", &id).await?;
                let m =
                    pg_compute_metrics_for_signals(&client, &sids, &now_str, mq, true, None)
                        .await?;
                let tid_opt = Some(id.clone());
                let load =
                    pg_cached_structural_load(&client, &mut load_cache, &tid_opt).await?;
                let outcome =
                    pg_cached_official_outcome(&client, &mut outcome_cache, &tid_opt)
                        .await?;
                let rep: ReputationMetricsOut = m.into();
                let packed =
                    compute_level1_cue_from_profile(&rep, outcome.as_ref()).pack();
                items.push(ReputationRankingItemOut {
                    entity_type: String::from("territory"),
                    entity_id: id,
                    name,
                    subtitle: level,
                    territory_id: tid_opt,
                    reputation: rep,
                    structural_load: load,
                    official_outcome_index: outcome,
                    disclosure_level1_packed_byte: packed,
                });
            }
        }
        "mandate" => {
            let mut sql = String::from(
                "SELECT m.id, m.holder_name, m.role_title, m.party_acronym, m.status,
                        u.name AS office_name,
                        (SELECT v.territory_id FROM mandate_territory_votes v
                         WHERE v.mandate_id = m.id ORDER BY v.nominal_votes DESC LIMIT 1) AS top_territory_id
                 FROM mandates m
                 JOIN authority_units u ON u.id = m.authority_unit_id",
            );
            let mut clauses: Vec<String> = Vec::new();
            let mut str_bind: Vec<String> = Vec::new();
            let mut allowed_vec_opt: Option<Vec<String>> = None;
            let mut param_refs: Vec<&(dyn ToSql + Sync)> = Vec::new();
            let mut next_param_idx: usize = 1;
            enum MandateParamKind {
                Str(usize),
                AllowedVec,
            }
            let mut param_order: Vec<MandateParamKind> = Vec::new();
            if let Some(st) = resolved_mandate_status {
                str_bind.push(String::from(st));
                param_order.push(MandateParamKind::Str(str_bind.len() - 1));
                clauses.push(format!("m.status = ${next_param_idx}"));
                next_param_idx += 1;
            }
            if let Some(ref allowed) = allowed_scope {
                allowed_vec_opt = Some(allowed.iter().cloned().collect());
                param_order.push(MandateParamKind::AllowedVec);
                clauses.push(format!(
                    "m.id IN (SELECT v_sc.mandate_id FROM mandate_territory_votes v_sc WHERE v_sc.territory_id = ANY(${next_param_idx}))"
                ));
                next_param_idx += 1;
            }
            if let Some(ref ql) = q_like {
                str_bind.push(ql.clone());
                param_order.push(MandateParamKind::Str(str_bind.len() - 1));
                clauses.push(format!(
                    "(LOWER(m.holder_name) LIKE ${next_param_idx} OR LOWER(u.name) LIKE ${next_param_idx})"
                ));
            }
            if !clauses.is_empty() {
                sql.push_str(" WHERE ");
                sql.push_str(&clauses.join(" AND "));
            }
            sql.push_str(" ORDER BY m.holder_name ASC");
            if allowed_scope.is_none() {
                sql.push_str(" LIMIT 250");
            }
            for kind in &param_order {
                match kind {
                    MandateParamKind::Str(idx) => {
                        param_refs.push(&str_bind[*idx] as &(dyn ToSql + Sync));
                    }
                    MandateParamKind::AllowedVec => {
                        if let Some(ref av) = allowed_vec_opt {
                            param_refs.push(av as &(dyn ToSql + Sync));
                        }
                    }
                }
            }
            let rows = client
                .query(&sql, &param_refs)
                .await
                .map_err(|e| pg_err("rankings_mandate", e))?;
            for r in rows {
                let id: String = r.get(0);
                let holder: String = r.get(1);
                let role_title: String = r.get(2);
                let party: Option<String> = r.get(3);
                let status: String = r.get(4);
                let office: String = r.get(5);
                let top_terr: Option<String> = r.get(6);
                if let Some(ref allowed) = allowed_scope
                    && !top_terr.as_deref().is_some_and(|tid| allowed.contains(tid))
                {
                    continue;
                }
                let attr =
                    pg_resolve_mandate_signals_and_attribution(&client, &id, &now_str)
                        .await?;
                let m = if let Some(ref b) = attr {
                    let win = MetricTimeWindow {
                        start_iso: &b.term_start,
                        end_iso: &b.effective_window_end,
                    };
                    pg_compute_metrics_for_signals_windowed(
                        &client,
                        &b.signal_ids,
                        &now_str,
                        mq,
                        true,
                        Some(&b.authority_unit_id),
                        Some(win),
                    )
                    .await?
                } else {
                    pg_compute_metrics_for_signals(&client, &[], &now_str, mq, true, None)
                        .await?
                };
                let load =
                    pg_cached_structural_load(&client, &mut load_cache, &top_terr).await?;
                let display_name = match party {
                    Some(p) if !p.is_empty() => format!("{holder} ({p})"),
                    _ => holder,
                };
                let status_badge = match status.as_str() {
                    "ended" => " · encerrado",
                    "suspended" => " · suspenso",
                    _ => "",
                };
                let rep: ReputationMetricsOut = m.into();
                let packed = compute_level1_cue_from_profile(&rep, None).pack();
                items.push(ReputationRankingItemOut {
                    entity_type: String::from("mandate"),
                    entity_id: id,
                    name: display_name,
                    subtitle: format!("{role_title} · {office}{status_badge}"),
                    territory_id: top_terr,
                    reputation: rep,
                    structural_load: load,
                    official_outcome_index: None,
                    disclosure_level1_packed_byte: packed,
                });
            }
        }
        "contractor" => {
            let mut sql =
                String::from("SELECT id, cnpj, legal_name, trade_name FROM contractors");
            let mut clauses: Vec<String> = Vec::new();
            let allowed_vec_opt: Option<Vec<String>> =
                allowed_scope.as_ref().map(|a| a.iter().cloned().collect());
            let mut ql_opt: Option<String> = None;
            let mut params: Vec<&(dyn ToSql + Sync)> = Vec::new();
            if let Some(ref av) = allowed_vec_opt {
                params.push(av as &(dyn ToSql + Sync));
                clauses.push(format!(
                    "contractors.id IN (SELECT pc_sc.contractor_id FROM public_contracts pc_sc WHERE pc_sc.territory_id = ANY(${}))",
                    params.len()
                ));
            }
            if let Some(ref ql) = q_like {
                ql_opt = Some(ql.clone());
            }
            if let Some(ref ql_val) = ql_opt {
                params.push(ql_val as &(dyn ToSql + Sync));
                let p = params.len();
                clauses.push(format!(
                    "(LOWER(legal_name) LIKE ${p} OR LOWER(COALESCE(trade_name, '')) LIKE ${p} OR cnpj LIKE ${p})"
                ));
            }
            if !clauses.is_empty() {
                sql.push_str(" WHERE ");
                sql.push_str(&clauses.join(" AND "));
            }
            sql.push_str(" ORDER BY legal_name ASC");
            if allowed_scope.is_none() {
                sql.push_str(" LIMIT 250");
            }
            let rows = client
                .query(&sql, &params)
                .await
                .map_err(|e| pg_err("rankings_contractor", e))?;
            for r in rows {
                let cid: String = r.get(0);
                let cnpj: String = r.get(1);
                let legal_name: String = r.get(2);
                let trade_name: Option<String> = r.get(3);
                let contracts = pg_list_contracts_with_audit(
                    &client,
                    Some(&cid),
                    None,
                    None,
                    false,
                )
                .await?;
                let first_terr = if let Some(ref allowed) = allowed_scope {
                    let Some(m) = contracts.iter().find(|c| allowed.contains(&c.territory_id)) else {
                        continue;
                    };
                    Some(m.territory_id.clone())
                } else {
                    contracts.first().map(|c| c.territory_id.clone())
                };
                let sids = pg_signal_ids_for_entity(&client, "contractor", &cid).await?;
                let m =
                    pg_compute_metrics_for_signals(&client, &sids, &now_str, mq, true, None)
                        .await?;
                let total_brl =
                    contracts.iter().map(|c| c.total_value_cents).sum::<i64>() as f64
                        / 100.0;
                let paid_cents_sum = contracts.iter().map(|c| c.paid_value_cents).sum::<i64>();
                let paid_brl = paid_cents_sum as f64 / 100.0;
                let pncp_paid_unknown = paid_cents_sum == 0
                    && !contracts.is_empty()
                    && contracts
                        .iter()
                        .all(|c| c.source_name.to_ascii_lowercase().contains("pncp"));
                let has_div = contracts.iter().any(|c| c.capital_divergence_alert);
                let load =
                    pg_cached_structural_load(&client, &mut load_cache, &first_terr).await?;
                let paid_label = if pncp_paid_unknown {
                    String::from("desembolso não informado (PNCP)")
                } else {
                    format!("R$ {} pago", format_brl_value(paid_brl))
                };
                let mut sub = format!(
                    "CNPJ {cnpj} · {} contrato(s) · {paid_label} / R$ {}",
                    contracts.len(),
                    format_brl_value(total_brl)
                );
                if has_div {
                    sub.push_str(" · ALERTA DIVERGÊNCIA");
                }
                let rep: ReputationMetricsOut = m.into();
                let packed = compute_level1_cue_from_profile(&rep, None).pack();
                items.push(ReputationRankingItemOut {
                    entity_type: String::from("contractor"),
                    entity_id: cid,
                    name: trade_name.unwrap_or(legal_name),
                    subtitle: sub,
                    territory_id: first_terr,
                    reputation: rep,
                    structural_load: load,
                    official_outcome_index: None,
                    disclosure_level1_packed_byte: packed,
                });
            }
        }
        _ => unreachable!(),
    }

    items.sort_by_cached_key(diagnostic_priority_key);
    items.truncate(limit);
    Ok(items)
}

pub(super) async fn pg_evaluate_did_3_level_for_municipality_port(
    store: &PostgresCivicStore,
    territory_id: &str,
    metric_key: &str,
    pre_year: i64,
    post_year: i64,
    treated_territory_ids: &[String],
) -> StoreResult<DidThreeLevelResult> {
    let client = store.client().await?;
    let post_i32 = i32::try_from(post_year)
        .map_err(|_| StoreError::BadRequest(format!("post_year fora de faixa: {post_year}")))?;
    let rows = client
        .query(
            "SELECT m.id, COALESCE(m.metadata_json, ''), COALESCE(m.parent_id, ''),
                    ti.metric_key, ti.reference_year::BIGINT, ti.metric_value_x10000
             FROM territories m
             JOIN territory_indicators ti ON ti.territory_id = m.id
             WHERE m.level = 'municipality'
               AND ti.metric_key IN ('populacao_total', 'capag_rcl_brl', $1)
               AND ti.reference_year <= $2
             ORDER BY m.id ASC, ti.metric_key ASC, ti.reference_year DESC, ti.updated_at DESC, ti.id DESC",
            &[&metric_key, &post_i32],
        )
        .await
        .map_err(|e| pg_err("did_3_level_rows", e))?;
    let raw_rows: Vec<(String, String, String, String, i64, i64)> = rows
        .into_iter()
        .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4), r.get(5)))
        .collect();
    let observations = assemble_did_observations_from_rows(
        territory_id,
        metric_key,
        pre_year,
        post_year,
        treated_territory_ids,
        &raw_rows,
    );
    compute_did_3_level_stratified_i128(territory_id, metric_key, &observations)
}
