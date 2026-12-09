//! Reputation rankings, entity profiles, similar open signals, and formal dispatch letter rendering.

#[cfg(feature = "sqlite")]
use std::collections::{HashMap, HashSet};

#[cfg(feature = "sqlite")]
use capiba_core::reputation::DEFAULT_MIN_QUORUM;
#[cfg(feature = "sqlite")]
use rusqlite::{Connection, OptionalExtension, params_from_iter};
use serde_json::Value;
#[cfg(feature = "sqlite")]
use serde_json::json;

use super::{external_channel_label, format_brl_value, raci_label_pt};
#[cfg(feature = "sqlite")]
use super::{
    MetricTimeWindow, OPEN_TIERS, OfficialOutcomeIndexOut, ReputationMetricsOut,
    ReputationProfileOut, ReputationRankingItemOut, SimilarSignalOut, StructuralLoadOut,
    cached_official_outcome, cached_structural_load, compute_hhi_10000_i64,
    compute_level1_cue_from_profile, compute_metrics_for_signals,
    compute_metrics_for_signals_windowed, compute_subunit_dispersion, diagnostic_priority_key,
    evaluate_official_outcome_index, evaluate_structural_load,
    resolve_mandate_signals_and_attribution, signal_ids_for_entity,
    validate_mandate_status_filter,
};
#[cfg(feature = "sqlite")]
use crate::capital_repo::list_contracts_with_audit;
#[cfg(feature = "sqlite")]
use crate::error::{StoreError, StoreResult};
#[cfg(feature = "sqlite")]
use crate::ledger_repo::utc_now_iso;
#[cfg(feature = "sqlite")]
use crate::routing_repo::{
    JSON_ARRAY_SUBQUERY_SQL, TERRITORY_ANCESTRY_SQL, TERRITORY_SUBTREE_SQL, encode_sql_id_list,
    get_territory_ancestry,
};

#[cfg(feature = "sqlite")]
pub fn get_reputation_rankings(
    conn: &Connection,
    entity_type: &str,
    query: Option<&str>,
    limit: usize,
    min_quorum: Option<i64>,
) -> StoreResult<Vec<ReputationRankingItemOut>> {
    get_reputation_rankings_scoped(conn, entity_type, query, None, limit, min_quorum)
}

#[cfg(feature = "sqlite")]
pub fn get_reputation_rankings_scoped(
    conn: &Connection,
    entity_type: &str,
    query: Option<&str>,
    territory_scope_id: Option<&str>,
    limit: usize,
    min_quorum: Option<i64>,
) -> StoreResult<Vec<ReputationRankingItemOut>> {
    get_reputation_rankings_with_status(
        conn,
        entity_type,
        query,
        territory_scope_id,
        limit,
        min_quorum,
        None,
    )
}

#[cfg(feature = "sqlite")]
pub fn get_reputation_rankings_with_status(
    conn: &Connection,
    entity_type: &str,
    query: Option<&str>,
    territory_scope_id: Option<&str>,
    limit: usize,
    min_quorum: Option<i64>,
    mandate_status: Option<&str>,
) -> StoreResult<Vec<ReputationRankingItemOut>> {
    let resolved_mandate_status = validate_mandate_status_filter(mandate_status)?;
    if !matches!(
        entity_type,
        "authority" | "facility" | "territory" | "mandate" | "contractor"
    ) {
        return Err(StoreError::BadRequest(String::from(
            "entity_type deve ser 'authority', 'facility', 'territory', 'mandate' ou 'contractor'.",
        )));
    }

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
        let mut allowed: HashSet<String> = crate::routing_repo::get_territory_descendants(conn, scope_id)?
            .into_iter()
            .collect();
        if let Ok(anc) = get_territory_ancestry(conn, scope_id) {
            for a in anc {
                allowed.insert(a);
            }
        }
        Some(allowed)
    } else {
        None
    };

    let mut load_cache: HashMap<Option<String>, StructuralLoadOut> = HashMap::new();
    let mut outcome_cache: HashMap<Option<String>, Option<OfficialOutcomeIndexOut>> = HashMap::new();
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
                sql.push_str(&format!(
                    " AND EXISTS (SELECT 1 FROM authority_territories at2 WHERE at2.authority_unit_id = u.id AND (at2.territory_id IN ({TERRITORY_SUBTREE_SQL}) OR at2.territory_id IN ({TERRITORY_ANCESTRY_SQL})))"
                ));
                bind.push(scope_id.to_owned());
                bind.push(scope_id.to_owned());
            }
            if let Some(ref ql) = q_like {
                sql.push_str(" AND LOWER(u.name) LIKE ?");
                bind.push(ql.clone());
            }
            sql.push_str(" ORDER BY u.name ASC");
            if scope_id_opt.is_none() {
                sql.push_str(" LIMIT 250");
            }

            let mut stmt = conn.prepare(&sql)?;
            let rows: Vec<(String, String, String, String, String, Option<String>)> = stmt
                .query_map(params_from_iter(bind.iter()), |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;

            for (id, name, branch, kind, scope, pterr) in rows {
                if let Some(ref allowed) = allowed_scope
                    && !pterr.as_deref().is_some_and(|tid| allowed.contains(tid))
                {
                    continue;
                }
                let sids = signal_ids_for_entity(conn, "authority", &id)?;
                let m = compute_metrics_for_signals(conn, &sids, &now_str, mq, true, Some(&id))?;
                let load = cached_structural_load(conn, &mut load_cache, &pterr)?;
                let outcome = cached_official_outcome(conn, &mut outcome_cache, &pterr)?;
                let rep: ReputationMetricsOut = m.into();
                let packed = compute_level1_cue_from_profile(&rep, outcome.as_ref()).pack();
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
                clauses.push(format!("f.territory_id IN ({TERRITORY_SUBTREE_SQL})"));
                bind.push(scope_id.to_owned());
            }
            if let Some(ref ql) = q_like {
                clauses.push(String::from(
                    "(LOWER(f.name) LIKE ? OR LOWER(COALESCE(t.name, '')) LIKE ?)",
                ));
                bind.push(ql.clone());
                bind.push(ql.clone());
            }
            if !clauses.is_empty() {
                sql.push_str(" WHERE ");
                sql.push_str(&clauses.join(" AND "));
            }
            sql.push_str(" ORDER BY f.name ASC");
            if scope_id_opt.is_none() {
                sql.push_str(" LIMIT 250");
            }

            let mut stmt = conn.prepare(&sql)?;
            let rows: Vec<(String, String, String, String, String, Option<String>)> = stmt
                .query_map(params_from_iter(bind.iter()), |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;

            for (id, name, ftype, sphere, tid, tname) in rows {
                let sids = signal_ids_for_entity(conn, "facility", &id)?;
                let m = compute_metrics_for_signals(conn, &sids, &now_str, mq, true, None)?;
                let tid_opt = Some(tid.clone());
                let load = cached_structural_load(conn, &mut load_cache, &tid_opt)?;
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
            // Uses materialized snapshots when present (no truncation at letter A).
            let mut snap_sql = String::from(
                "SELECT territory_id, territory_name, territory_level
                 FROM territory_stoch_snapshots
                 WHERE 1=1",
            );
            let mut snap_bind: Vec<String> = Vec::new();
            if let Some(scope_id) = scope_id_opt {
                snap_sql.push_str(&format!(" AND territory_id IN ({TERRITORY_SUBTREE_SQL})"));
                snap_bind.push(scope_id.to_owned());
            }
            if let Some(ref ql) = q_like {
                snap_sql.push_str(" AND LOWER(territory_name) LIKE ?");
                snap_bind.push(ql.clone());
            }
            snap_sql.push_str(
                " ORDER BY critical_vital_alert DESC, opacity_alert DESC, blind_spot_warning DESC,
                           CASE reputation_verdict
                               WHEN 'collapse' THEN 0
                               WHEN 'boundary' THEN 1
                               WHEN 'insufficient_data' THEN 2
                               ELSE 3
                           END ASC,
                           territory_name ASC
                  LIMIT ?",
            );
            let mut snap_stmt = conn.prepare(&snap_sql)?;
            let mut snap_params: Vec<rusqlite::types::Value> =
                snap_bind.iter().map(|s| rusqlite::types::Value::from(s.clone())).collect();
            snap_params.push(rusqlite::types::Value::from((limit.max(1) * 2) as i64));
            let snap_rows: Vec<(String, String, String)> = snap_stmt
                .query_map(params_from_iter(snap_params.iter()), |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?
                .collect::<Result<Vec<_>, _>>()?;

            let rows: Vec<(String, String, String)> = if !snap_rows.is_empty() {
                snap_rows
            } else {
                let mut sql = String::from(
                    "SELECT id, name, level
                     FROM territories
                     WHERE level IN ('municipality', 'rpa_or_district', 'neighborhood')",
                );
                let mut bind: Vec<String> = Vec::new();
                if let Some(scope_id) = scope_id_opt {
                    sql.push_str(&format!(" AND id IN ({TERRITORY_SUBTREE_SQL})"));
                    bind.push(scope_id.to_owned());
                } else {
                    sql.push_str(
                        " AND (level != 'municipality' OR EXISTS (SELECT 1 FROM authority_territories at WHERE at.territory_id = territories.id))",
                    );
                }
                if let Some(ref ql) = q_like {
                    sql.push_str(" AND LOWER(name) LIKE ?");
                    bind.push(ql.clone());
                }
                sql.push_str(
                    " ORDER BY CASE level WHEN 'municipality' THEN 0 WHEN 'rpa_or_district' THEN 1 ELSE 2 END,
                               (SELECT COUNT(*) FROM algedonic_signals s WHERE s.territory_id = territories.id) DESC,
                               name ASC LIMIT 250",
                );
                let mut stmt = conn.prepare(&sql)?;
                stmt.query_map(params_from_iter(bind.iter()), |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?
                .collect::<Result<Vec<_>, _>>()?
            };

            for (id, name, level) in rows {
                let sids = signal_ids_for_entity(conn, "territory", &id)?;
                let m = compute_metrics_for_signals(conn, &sids, &now_str, mq, true, None)?;
                let tid_opt = Some(id.clone());
                let load = cached_structural_load(conn, &mut load_cache, &tid_opt)?;
                let outcome = cached_official_outcome(conn, &mut outcome_cache, &tid_opt)?;
                let rep: ReputationMetricsOut = m.into();
                let packed = compute_level1_cue_from_profile(&rep, outcome.as_ref()).pack();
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
            let mut bind: Vec<String> = Vec::new();
            if let Some(st) = resolved_mandate_status {
                clauses.push(String::from("m.status = ?"));
                bind.push(String::from(st));
            }
            if let Some(ref allowed) = allowed_scope {
                let allowed_vec: Vec<String> = allowed.iter().cloned().collect();
                clauses.push(format!(
                    "m.id IN (SELECT v_sc.mandate_id FROM mandate_territory_votes v_sc WHERE v_sc.territory_id IN ({JSON_ARRAY_SUBQUERY_SQL}))"
                ));
                bind.push(encode_sql_id_list(&allowed_vec)?);
            }
            if let Some(ref ql) = q_like {
                clauses.push(String::from(
                    "(LOWER(m.holder_name) LIKE ? OR LOWER(u.name) LIKE ?)",
                ));
                bind.push(ql.clone());
                bind.push(ql.clone());
            }
            if !clauses.is_empty() {
                sql.push_str(" WHERE ");
                sql.push_str(&clauses.join(" AND "));
            }
            sql.push_str(" ORDER BY m.holder_name ASC");
            if allowed_scope.is_none() {
                sql.push_str(" LIMIT 250");
            }

            struct MandateRow {
                id: String,
                holder: String,
                role_title: String,
                party: Option<String>,
                status: String,
                office: String,
                top_terr: Option<String>,
            }
            let mut stmt = conn.prepare(&sql)?;
            let rows: Vec<MandateRow> = stmt
                .query_map(params_from_iter(bind.iter()), |r| {
                    Ok(MandateRow {
                        id: r.get(0)?,
                        holder: r.get(1)?,
                        role_title: r.get(2)?,
                        party: r.get(3)?,
                        status: r.get(4)?,
                        office: r.get(5)?,
                        top_terr: r.get(6)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;

            for mrow in rows {
                if let Some(ref allowed) = allowed_scope
                    && !mrow.top_terr.as_deref().is_some_and(|tid| allowed.contains(tid))
                {
                    continue;
                }
                let attr = resolve_mandate_signals_and_attribution(conn, &mrow.id, &now_str)?;
                let m = if let Some(ref b) = attr {
                    let win = MetricTimeWindow {
                        start_iso: &b.term_start,
                        end_iso: &b.effective_window_end,
                    };
                    compute_metrics_for_signals_windowed(
                        conn,
                        &b.signal_ids,
                        &now_str,
                        mq,
                        true,
                        Some(&b.authority_unit_id),
                        Some(win),
                    )?
                } else {
                    compute_metrics_for_signals(conn, &[], &now_str, mq, true, None)?
                };
                let load = cached_structural_load(conn, &mut load_cache, &mrow.top_terr)?;
                let display_name = match mrow.party {
                    Some(p) if !p.is_empty() => format!("{} ({p})", mrow.holder),
                    _ => mrow.holder,
                };
                let status_badge = match mrow.status.as_str() {
                    "ended" => " · encerrado",
                    "suspended" => " · suspenso",
                    _ => "",
                };
                let rep: ReputationMetricsOut = m.into();
                let packed = compute_level1_cue_from_profile(&rep, None).pack();
                items.push(ReputationRankingItemOut {
                    entity_type: String::from("mandate"),
                    entity_id: mrow.id,
                    name: display_name,
                    subtitle: format!("{} · {}{status_badge}", mrow.role_title, mrow.office),
                    territory_id: mrow.top_terr,
                    reputation: rep,
                    structural_load: load,
                    official_outcome_index: None,
                    disclosure_level1_packed_byte: packed,
                });
            }
        }
        "contractor" => {
            let mut sql = String::from(
                "SELECT id, cnpj, legal_name, trade_name FROM contractors",
            );
            let mut clauses: Vec<String> = Vec::new();
            let mut bind: Vec<String> = Vec::new();
            if let Some(ref allowed) = allowed_scope {
                let allowed_vec: Vec<String> = allowed.iter().cloned().collect();
                clauses.push(format!(
                    "contractors.id IN (SELECT pc_sc.contractor_id FROM public_contracts pc_sc WHERE pc_sc.territory_id IN ({JSON_ARRAY_SUBQUERY_SQL}))"
                ));
                bind.push(encode_sql_id_list(&allowed_vec)?);
            }
            if let Some(ref ql) = q_like {
                clauses.push(String::from(
                    "(LOWER(legal_name) LIKE ? OR LOWER(COALESCE(trade_name, '')) LIKE ? OR cnpj LIKE ?)",
                ));
                bind.push(ql.clone());
                bind.push(ql.clone());
                bind.push(ql.clone());
            }
            if !clauses.is_empty() {
                sql.push_str(" WHERE ");
                sql.push_str(&clauses.join(" AND "));
            }
            sql.push_str(" ORDER BY legal_name ASC");
            if allowed_scope.is_none() {
                sql.push_str(" LIMIT 250");
            }

            let mut stmt = conn.prepare(&sql)?;
            let rows: Vec<(String, String, String, Option<String>)> = stmt
                .query_map(params_from_iter(bind.iter()), |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })?
                .collect::<Result<Vec<_>, _>>()?;

            for (cid, cnpj, legal_name, trade_name) in rows {
                let contracts = list_contracts_with_audit(conn, Some(&cid), None, None, false)?;
                let matched_terr = if let Some(ref allowed) = allowed_scope {
                    let Some(m) = contracts.iter().find(|c| allowed.contains(&c.territory_id)) else {
                        continue;
                    };
                    Some(m.territory_id.clone())
                } else {
                    contracts.first().map(|c| c.territory_id.clone())
                };
                let first_terr = matched_terr;
                let raw_sids = signal_ids_for_entity(conn, "contractor", &cid)?;
                let sids = crate::algedonia_repo::filter_sumula227_visible_signal_ids_sqlite(
                    conn,
                    &raw_sids,
                    true,
                )?;
                let m = compute_metrics_for_signals(conn, &sids, &now_str, mq, true, None)?;
                let total_brl =
                    contracts.iter().map(|c| c.total_value_cents).sum::<i64>() as f64 / 100.0;
                let paid_cents_sum = contracts.iter().map(|c| c.paid_value_cents).sum::<i64>();
                let paid_brl = paid_cents_sum as f64 / 100.0;
                let pncp_paid_unknown = paid_cents_sum == 0
                    && !contracts.is_empty()
                    && contracts
                        .iter()
                        .all(|c| c.source_name.to_ascii_lowercase().contains("pncp"));
                let has_div = contracts.iter().any(|c| c.capital_divergence_alert);
                let load = cached_structural_load(conn, &mut load_cache, &first_terr)?;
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

#[cfg(feature = "sqlite")]
pub fn get_entity_reputation_profile(
    conn: &Connection,
    entity_type: &str,
    entity_id: &str,
    min_quorum: Option<i64>,
) -> StoreResult<ReputationProfileOut> {
    if !matches!(
        entity_type,
        "authority" | "facility" | "territory" | "mandate" | "contractor"
    ) {
        return Err(StoreError::BadRequest(String::from(
            "entity_type deve ser 'authority', 'facility', 'territory', 'mandate' ou 'contractor'.",
        )));
    }
    let mq = min_quorum.unwrap_or(DEFAULT_MIN_QUORUM);
    let now_str = utc_now_iso();

    let (name, subtitle, territory_id, mut related): (String, String, Option<String>, Value) =
        match entity_type {
            "facility" => {
                struct FacilityProfileRow {
                    fname: String,
                    ftype: String,
                    sphere: String,
                    tid: String,
                    tname: Option<String>,
                    maid: Option<String>,
                    maname: Option<String>,
                    addr: Option<String>,
                    src: String,
                }
                let row: Option<FacilityProfileRow> = conn
                    .query_row(
                        "SELECT f.name, f.facility_type, f.managing_sphere, f.territory_id,
                                t.name, f.managing_authority_id, au.name, f.address, f.source_name
                         FROM public_facilities f
                         LEFT JOIN territories t ON t.id = f.territory_id
                         LEFT JOIN authority_units au ON au.id = f.managing_authority_id
                         WHERE f.id = ?1",
                        [entity_id],
                        |r| {
                            Ok(FacilityProfileRow {
                                fname: r.get(0)?,
                                ftype: r.get(1)?,
                                sphere: r.get(2)?,
                                tid: r.get(3)?,
                                tname: r.get(4)?,
                                maid: r.get(5)?,
                                maname: r.get(6)?,
                                addr: r.get(7)?,
                                src: r.get(8)?,
                            })
                        },
                    )
                    .optional()?;
                let Some(f) = row else {
                    return Err(StoreError::NotFound(format!(
                        "Equipamento inexistente: {entity_id}"
                    )));
                };
                let loc = f.tname.clone().unwrap_or_else(|| f.tid.clone());
                let rel = json!({
                    "territory": { "id": f.tid, "name": f.tname },
                    "managing_authority": f.maid.map(|id| json!({ "id": id, "name": f.maname })),
                    "address": f.addr,
                    "source_name": f.src,
                });
                (f.fname, format!("{} ({}) · {loc}", f.ftype, f.sphere), Some(f.tid), rel)
            }
            "authority" => {
                let row: Option<(String, String, String, String, i64, i64)> = conn
                    .query_row(
                        "SELECT name, branch, unit_kind, scope_level, sla_days, can_receive_direct_dispatch
                         FROM authority_units WHERE id = ?1",
                        [entity_id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
                    )
                    .optional()?;
                let Some((aname, branch, kind, scope, sla_days, can_disp)) = row else {
                    return Err(StoreError::NotFound(format!(
                        "Autoridade inexistente: {entity_id}"
                    )));
                };
                let mut tstmt = conn.prepare(
                    "SELECT t.id, t.name, t.level
                     FROM authority_territories at
                     JOIN territories t ON t.id = at.territory_id
                     WHERE at.authority_unit_id = ?1
                     ORDER BY CASE t.level
                         WHEN 'municipality' THEN 0
                         WHEN 'rpa_or_district' THEN 1
                         WHEN 'neighborhood' THEN 2
                         WHEN 'state' THEN 3
                         ELSE 4
                     END",
                )?;
                let terrs: Vec<Value> = tstmt
                    .query_map([entity_id], |r| {
                        Ok(json!({
                            "id": r.get::<_, String>(0)?,
                            "name": r.get::<_, String>(1)?,
                            "level": r.get::<_, String>(2)?,
                        }))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                let tid = terrs
                    .first()
                    .and_then(|v| v.get("id"))
                    .and_then(Value::as_str)
                    .map(String::from);

                let mut fstmt = conn.prepare(
                    "SELECT id, name, facility_type FROM public_facilities
                     WHERE managing_authority_id = ?1 LIMIT 15",
                )?;
                let facs: Vec<Value> = fstmt
                    .query_map([entity_id], |r| {
                        Ok(json!({
                            "id": r.get::<_, String>(0)?,
                            "name": r.get::<_, String>(1)?,
                            "facility_type": r.get::<_, String>(2)?,
                        }))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                let rel = json!({
                    "territories": terrs,
                    "managed_facilities": facs,
                    "sla_days": sla_days,
                    "can_receive_direct_dispatch": can_disp != 0,
                });
                (aname, format!("{branch} · {kind} · {scope}"), tid, rel)
            }
            "territory" => {
                let row: Option<(String, String, Option<String>)> = conn
                    .query_row(
                        "SELECT name, level, ibge_code FROM territories WHERE id = ?1",
                        [entity_id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()?;
                let Some((tname, level, ibge)) = row else {
                    return Err(StoreError::NotFound(format!(
                        "Território inexistente: {entity_id}"
                    )));
                };
                let mut vstmt = conn.prepare(
                    "SELECT m.id, m.holder_name, m.role_title, m.party_acronym,
                            v.nominal_votes, v.vote_share_ppm, v.election_year
                     FROM mandate_territory_votes v
                     JOIN mandates m ON m.id = v.mandate_id
                     WHERE v.territory_id = ?1 AND m.status = 'active'
                     ORDER BY v.election_year DESC, v.nominal_votes DESC
                     LIMIT 5",
                )?;
                let votes: Vec<Value> = vstmt
                    .query_map([entity_id], |r| {
                        let share_ppm: i64 = r.get(5)?;
                        Ok(json!({
                            "mandate_id": r.get::<_, String>(0)?,
                            "holder_name": r.get::<_, String>(1)?,
                            "role_title": r.get::<_, String>(2)?,
                            "party_acronym": r.get::<_, Option<String>>(3)?,
                            "nominal_votes": r.get::<_, i64>(4)?,
                            "vote_share_ppm": share_ppm,
                            "vote_share": (share_ppm as f64) / 1_000_000.0,
                            "election_year": r.get::<_, i64>(6)?,
                        }))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                let rel = json!({
                    "ibge_code": ibge,
                    "top_tse_mandates": votes,
                });
                (tname, level, Some(String::from(entity_id)), rel)
            }
            "mandate" => {
                struct MandateProfileMeta {
                    holder: String,
                    role: String,
                    party: Option<String>,
                    auid: String,
                    office: String,
                    election_year: Option<i64>,
                }
                let row: Option<MandateProfileMeta> = conn
                    .query_row(
                        "SELECT m.holder_name, m.role_title, m.party_acronym,
                                m.authority_unit_id, u.name, m.election_year
                         FROM mandates m
                         JOIN authority_units u ON u.id = m.authority_unit_id
                         WHERE m.id = ?1",
                        [entity_id],
                        |r| {
                            Ok(MandateProfileMeta {
                                holder: r.get(0)?,
                                role: r.get(1)?,
                                party: r.get(2)?,
                                auid: r.get(3)?,
                                office: r.get(4)?,
                                election_year: r.get(5)?,
                            })
                        },
                    )
                    .optional()?;
                let Some(MandateProfileMeta {
                    holder,
                    role,
                    party,
                    auid,
                    office,
                    election_year: mandate_election_year,
                }) = row
                else {
                    return Err(StoreError::NotFound(format!(
                        "Mandato inexistente: {entity_id}"
                    )));
                };
                let holder_name_match = holder.clone();
                let display = match party {
                    Some(p) if !p.is_empty() => format!("{holder} ({p})"),
                    _ => holder,
                };
                let mut vstmt = conn.prepare(
                    "SELECT v.territory_id, t.name, v.election_year, v.nominal_votes, v.vote_share_ppm
                     FROM mandate_territory_votes v
                     JOIN territories t ON t.id = v.territory_id
                     WHERE v.mandate_id = ?1
                     ORDER BY v.nominal_votes DESC
                     LIMIT 6",
                )?;
                let votes: Vec<Value> = vstmt
                    .query_map([entity_id], |r| {
                        let share_ppm: i64 = r.get(4)?;
                        Ok(json!({
                            "territory_id": r.get::<_, String>(0)?,
                            "territory_name": r.get::<_, String>(1)?,
                            "election_year": r.get::<_, i64>(2)?,
                            "nominal_votes": r.get::<_, i64>(3)?,
                            "vote_share_ppm": share_ppm,
                            "vote_share": (share_ppm as f64) / 1_000_000.0,
                        }))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                let vote_counts: Vec<i64> = votes
                    .iter()
                    .filter_map(|v| v.get("nominal_votes").and_then(Value::as_i64))
                    .collect();
                let votes_concentration_hhi = compute_hhi_10000_i64(&vote_counts);
                let mut paired_geo = Vec::with_capacity(votes.len());
                for v in &votes {
                    let v_tid = v.get("territory_id").and_then(Value::as_str).unwrap_or("");
                    let v_tname = v.get("territory_name").and_then(Value::as_str).unwrap_or("");
                    let v_yr = v.get("election_year").and_then(Value::as_i64).unwrap_or(0);
                    let v_votes = v.get("nominal_votes").and_then(Value::as_i64).unwrap_or(0);
                    let v_share_ppm = v.get("vote_share_ppm").and_then(Value::as_i64).unwrap_or(0);
                    let (am_cnt, am_alloc_c, am_paid_c): (i64, i64, i64) = conn
                        .query_row(
                            "SELECT COUNT(*), COALESCE(SUM(pa.allocated_cents), 0), COALESCE(SUM(pa.paid_cents), 0)
                             FROM parliamentary_amendments pa
                             JOIN mandates m2 ON m2.id = pa.mandate_id
                             WHERE pa.territory_id = ?1
                               AND (pa.mandate_id = ?2 OR LOWER(TRIM(m2.holder_name)) = LOWER(TRIM(?3)))",
                            rusqlite::params![v_tid, entity_id, &holder_name_match],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                        )
                        .unwrap_or((0, 0, 0));
                    let idhm_x10000: Option<i64> = conn
                        .query_row(
                            "SELECT metric_value_x10000 FROM territory_indicators
                             WHERE territory_id = ?1 AND metric_key = 'adh_idhm'
                             ORDER BY reference_year DESC, updated_at DESC, id DESC LIMIT 1",
                            [v_tid],
                            |r| r.get(0),
                        )
                        .optional()?;
                    let rcl_x10000: Option<i64> = conn
                        .query_row(
                            "SELECT metric_value_x10000 FROM territory_indicators
                             WHERE territory_id = ?1 AND metric_key = 'capag_rcl_brl'
                             ORDER BY reference_year DESC, updated_at DESC, id DESC LIMIT 1",
                            [v_tid],
                            |r| r.get(0),
                        )
                        .optional()?;
                    paired_geo.push(json!({
                        "territory_id": v_tid,
                        "territory_name": v_tname,
                        "election_year": v_yr,
                        "nominal_votes": v_votes,
                        "vote_share_ppm": v_share_ppm,
                        "amendments_count": am_cnt,
                        "amendments_allocated_brl": ((am_alloc_c as f64) / 100.0 * 100.0).round() / 100.0,
                        "amendments_paid_brl": ((am_paid_c as f64) / 100.0 * 100.0).round() / 100.0,
                        "adh_idhm": idhm_x10000.map(|x| ((x as f64) / 10_000.0 * 1000.0).round() / 1000.0),
                        "rcl_brl": rcl_x10000.map(|x| ((x as f64) / 10_000.0 * 100.0).round() / 100.0),
                    }));
                }
                let tid = votes
                    .first()
                    .and_then(|v| v.get("territory_id"))
                    .and_then(Value::as_str)
                    .map(String::from);
                let attr = resolve_mandate_signals_and_attribution(conn, entity_id, &now_str)?;
                let eff_election_year = mandate_election_year.or_else(|| {
                    votes
                        .first()
                        .and_then(|v| v.get("election_year"))
                        .and_then(Value::as_i64)
                });
                let pre_election_window_90d = attr.as_ref().and_then(|a| {
                    super::evaluate_pre_election_window_90d(
                        eff_election_year,
                        &a.all_signal_created_at,
                    )
                });
                let rel = json!({
                    "authority_unit_id": auid,
                    "office_name": office,
                    "tse_votes_by_territory": votes,
                    "votes_concentration_hhi": votes_concentration_hhi,
                    "electoral_amendments_geography": paired_geo,
                    "mandate_status": attr.as_ref().map(|a| a.status.clone()),
                    "term_start": attr.as_ref().map(|a| a.term_start.clone()),
                    "term_end": attr.as_ref().and_then(|a| a.term_end.clone()),
                    "responsibility_window": attr.as_ref().map(|a| json!({
                        "start": a.term_start,
                        "end": a.effective_window_end,
                    })),
                    "pre_election_window_90d": pre_election_window_90d,
                    "attribution_breakdown": attr.as_ref().map(|a| json!({
                        "in_term_signals": a.in_term_signals,
                        "pre_term_inherited_signals": a.pre_term_inherited_signals,
                        "excluded_pre_term_closed_signals": a.excluded_pre_term_closed_signals,
                        "excluded_post_term_signals": a.excluded_post_term_signals,
                        "excluded_unparseable_signals": a.excluded_unparseable_signals,
                    })),
                });
                (display, format!("{role} · {office}"), tid, rel)
            }
            "contractor" => {
                let row: Option<(String, String, Option<String>, String, String)> = conn
                    .query_row(
                        "SELECT cnpj, legal_name, trade_name, entity_kind, source_name
                         FROM contractors WHERE id = ?1",
                        [entity_id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                    )
                    .optional()?;
                let Some((cnpj, legal, trade, kind, src)) = row else {
                    return Err(StoreError::NotFound(format!(
                        "Contratada inexistente: {entity_id}"
                    )));
                };
                let contracts =
                    list_contracts_with_audit(conn, Some(entity_id), None, None, false)?;
                let mut pstmt = conn.prepare(
                    "SELECT partner_name, role_description, reference_year, source_name
                     FROM contractor_partners_qsa WHERE contractor_id = ?1",
                )?;
                let partners: Vec<Value> = pstmt
                    .query_map([entity_id], |r| {
                        Ok(json!({
                            "partner_name": r.get::<_, String>(0)?,
                            "role_description": r.get::<_, Option<String>>(1)?,
                            "reference_year": r.get::<_, Option<i64>>(2)?,
                            "source_name": r.get::<_, String>(3)?,
                        }))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                let tid = contracts.first().map(|c| c.territory_id.clone());
                let has_div = contracts.iter().any(|c| c.capital_divergence_alert);
                let rel = json!({
                    "cnpj": cnpj,
                    "legal_name": legal,
                    "entity_kind": kind,
                    "contracts": contracts,
                    "capital_divergence_alert": has_div,
                    "qsa_partners": partners,
                    "source_name": src,
                });
                let sub = format!("CNPJ {cnpj} · {kind} · {legal}");
                (trade.unwrap_or(legal), sub, tid, rel)
            }
            _ => unreachable!(),
        };

    let mandate_attr = if entity_type == "mandate" {
        resolve_mandate_signals_and_attribution(conn, entity_id, &now_str)?
    } else {
        None
    };
    let raw_sids = if let Some(ref attr) = mandate_attr {
        attr.signal_ids.clone()
    } else {
        signal_ids_for_entity(conn, entity_type, entity_id)?
    };
    let sids = if entity_type == "contractor" {
        crate::algedonia_repo::filter_sumula227_visible_signal_ids_sqlite(conn, &raw_sids, true)?
    } else {
        raw_sids
    };
    let auth_filter = match entity_type {
        "authority" => Some(entity_id),
        "mandate" => mandate_attr.as_ref().map(|a| a.authority_unit_id.as_str()),
        _ => None,
    };
    let mandate_win = mandate_attr.as_ref().map(|a| MetricTimeWindow {
        start_iso: &a.term_start,
        end_iso: &a.effective_window_end,
    });
    let metrics = compute_metrics_for_signals_windowed(
        conn,
        &sids,
        &now_str,
        mq,
        true,
        auth_filter,
        mandate_win,
    )?;
    let load = evaluate_structural_load(conn, territory_id.as_deref())?;
    let official_outcome_index = if matches!(entity_type, "territory" | "authority") {
        evaluate_official_outcome_index(conn, territory_id.as_deref())?
    } else {
        None
    };

    if let Some(disp) = compute_subunit_dispersion(conn, entity_type, entity_id, &now_str)?
        && let Some(obj) = related.as_object_mut()
    {
        obj.insert(String::from("subunit_dispersion"), disp);
    }

    let visible_recent_sids = crate::algedonia_repo::filter_sumula227_visible_signal_ids_sqlite(
        conn,
        &sids,
        entity_type == "contractor",
    )?;
    let mut recent_signals = Vec::new();
    if !visible_recent_sids.is_empty() {
        let sids_json = encode_sql_id_list(&visible_recent_sids)?;
        let sql = format!(
            "SELECT s.id, s.protocol_code, s.summary, s.trust_tier, s.severity,
                    s.algedonic_score_x100, s.current_escalation_stage, s.created_at,
                    s.external_protocol_channel, s.external_protocol_code,
                    t.name AS territory_name,
                    COALESCE((SELECT COUNT(*) FROM signal_corroborations sc WHERE sc.signal_id = s.id), 0) AS adherents,
                    s.territory_id, COALESCE(s.embargo_status, 'none') AS embargo_status
             FROM algedonic_signals s
             LEFT JOIN territories t ON t.id = s.territory_id
             WHERE s.id IN ({JSON_ARRAY_SUBQUERY_SQL})
               AND s.trust_tier != 'retracted'
             ORDER BY s.algedonic_score_x100 DESC, s.created_at DESC
             LIMIT 20"
        );
        let mut stmt = conn.prepare(&sql)?;
        recent_signals = stmt
            .query_map([&sids_json], |r| {
                let score_x100: i64 = r.get(5)?;
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "protocol_code": r.get::<_, String>(1)?,
                    "summary": r.get::<_, String>(2)?,
                    "trust_tier": r.get::<_, String>(3)?,
                    "severity": r.get::<_, i64>(4)?,
                    "algedonic_score": (score_x100 as f64) / 100.0,
                    "algedonic_score_x100": score_x100,
                    "current_escalation_stage": r.get::<_, i64>(6)?,
                    "created_at": r.get::<_, String>(7)?,
                    "external_protocol_channel": r.get::<_, Option<String>>(8)?,
                    "external_protocol_code": r.get::<_, Option<String>>(9)?,
                    "territory_name": r.get::<_, Option<String>>(10)?,
                    "adherents": r.get::<_, i64>(11)?,
                    "territory_id": r.get::<_, String>(12)?,
                    "embargo_status": r.get::<_, String>(13)?,
                }))
            })?
            .collect::<Result<Vec<_>, _>>()?;
    }

    Ok(ReputationProfileOut {
        entity_type: String::from(entity_type),
        entity_id: String::from(entity_id),
        name,
        subtitle,
        territory_id,
        reputation: metrics.into(),
        structural_load: load,
        official_outcome_index,
        related,
        recent_signals,
    })
}

#[cfg(feature = "sqlite")]
pub fn find_similar_open_signals(
    conn: &Connection,
    territory_id: &str,
    policy_domain_code: Option<&str>,
    facility_id: Option<&str>,
    limit: usize,
) -> StoreResult<Vec<SimilarSignalOut>> {
    let ancestry_top: Vec<String> = get_territory_ancestry(conn, territory_id)
        .unwrap_or_else(|_| vec![String::from(territory_id)])
        .into_iter()
        .take(2)
        .collect();
    let ancestry_json = encode_sql_id_list(&ancestry_top)?;

    let open_ph = vec!["?"; OPEN_TIERS.len()].join(",");

    let mut clauses = vec![format!("s.trust_tier IN ({open_ph})")];
    let mut bind: Vec<rusqlite::types::Value> = OPEN_TIERS
        .iter()
        .map(|&s| rusqlite::types::Value::Text(String::from(s)))
        .collect();

    if let Some(fid) = facility_id.filter(|s| !s.trim().is_empty()) {
        clauses.push(format!(
            "(s.facility_id = ? OR s.territory_id IN ({TERRITORY_SUBTREE_SQL}) OR s.territory_id IN ({JSON_ARRAY_SUBQUERY_SQL}))"
        ));
        bind.push(rusqlite::types::Value::Text(String::from(fid)));
        bind.push(rusqlite::types::Value::Text(String::from(territory_id)));
        bind.push(rusqlite::types::Value::Text(ancestry_json));
    } else {
        clauses.push(format!(
            "(s.territory_id IN ({TERRITORY_SUBTREE_SQL}) OR s.territory_id IN ({JSON_ARRAY_SUBQUERY_SQL}))"
        ));
        bind.push(rusqlite::types::Value::Text(String::from(territory_id)));
        bind.push(rusqlite::types::Value::Text(ancestry_json));
    }

    if let Some(dom) = policy_domain_code.filter(|s| !s.trim().is_empty()) {
        clauses.push(String::from("s.policy_domain_code = ?"));
        bind.push(rusqlite::types::Value::Text(String::from(dom)));
    }

    let order_fac = if let Some(fid) = facility_id.filter(|s| !s.trim().is_empty()) {
        bind.push(rusqlite::types::Value::Text(String::from(fid)));
        "CASE WHEN s.facility_id = ? THEN 0 ELSE 1 END, "
    } else {
        ""
    };
    bind.push(rusqlite::types::Value::Integer(limit as i64));

    let sql = format!(
        "SELECT
            s.id, s.protocol_code, s.territory_id, t.name,
            s.facility_id, f.name, s.policy_domain_code, s.demand_nature,
            s.severity, s.summary, s.trust_tier, s.algedonic_score_x100,
            s.current_escalation_stage, s.external_protocol_channel,
            s.external_protocol_code, s.created_at,
            COALESCE((SELECT COUNT(*) FROM signal_corroborations sc
                      WHERE sc.signal_id = s.id AND sc.corroborator_type = 'citizen'), 0),
            COALESCE((SELECT COUNT(*) FROM signal_corroborations sc
                      WHERE sc.signal_id = s.id AND sc.corroborator_type = 'community_org'), 0)
         FROM algedonic_signals s
         LEFT JOIN territories t ON t.id = s.territory_id
         LEFT JOIN public_facilities f ON f.id = s.facility_id
         WHERE {}
         ORDER BY {order_fac} s.algedonic_score_x100 DESC, s.created_at DESC
         LIMIT ?",
        clauses.join(" AND ")
    );

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params_from_iter(bind.iter()), |r| {
            let cit: i64 = r.get(16)?;
            let org: i64 = r.get(17)?;
            let score_x100: i64 = r.get(11)?;
            Ok(SimilarSignalOut {
                id: r.get(0)?,
                protocol_code: r.get(1)?,
                territory_id: r.get(2)?,
                territory_name: r.get(3)?,
                facility_id: r.get(4)?,
                facility_name: r.get(5)?,
                policy_domain_code: r.get(6)?,
                demand_nature: r.get(7)?,
                severity: r.get(8)?,
                summary: r.get(9)?,
                trust_tier: r.get(10)?,
                algedonic_score: (score_x100 as f64) / 100.0,
                algedonic_score_x100: score_x100,
                current_escalation_stage: r.get(12)?,
                external_protocol_channel: r.get(13)?,
                external_protocol_code: r.get(14)?,
                created_at: r.get(15)?,
                citizen_corroborations: cit,
                org_corroborations: org,
                adherents_count: 1 + cit + org,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

pub fn render_formal_letter_text(dossier: &Value) -> String {
    let protocol = dossier["protocol_code"].as_str().unwrap_or("CAP-PENDENTE");
    let stage = dossier["escalation_stage"].as_i64().unwrap_or(1);
    let generated_at = dossier["generated_at"].as_str().unwrap_or("");
    let signal = &dossier["signal"];
    let territory = &dossier["territory"];
    let domain = &dossier["policy_domain"];
    let corroborations = &dossier["corroborations"];
    let verification = &dossier["verification"];
    let ext = &dossier["external_protocol"];
    let recipients = dossier["active_recipients"].as_array();
    let jud_refs = dossier["judicial_forum_references"].as_array();
    let indicators = dossier["territory_indicators"].as_array();

    let cit = corroborations["citizens"].as_i64().unwrap_or(0);
    let orgs = corroborations["community_orgs"].as_i64().unwrap_or(0);
    let total_adherents = 1 + cit + orgs;

    let mut lines = vec![
        format!("OFÍCIO / REPRESENTAÇÃO COLETIVA VERIFICÁVEL — PROTOCOLO {protocol}"),
        format!("Data de emissão: {generated_at} | Estágio de escalonamento: {stage}/4"),
        "=".repeat(72),
        String::new(),
        String::from("1. DESTINATÁRIOS COMPETENTES (MATRIZ 3D / RACI CÍVICO)"),
    ];

    if let Some(recs) = recipients.filter(|r| !r.is_empty()) {
        for rec in recs {
            let role = rec["raci_role"].as_str().unwrap_or("");
            let role_label = raci_label_pt(role);
            let st = rec["activation_stage"].as_i64().unwrap_or(1);
            let aname = rec["authority_name"].as_str().unwrap_or("-");
            lines.push(format!("   - [Estágio {st}] {aname} ({role_label})"));
            if let Some(just) = rec["justification"].as_str().filter(|s| !s.is_empty()) {
                lines.push(format!("     Fundamento: {just}"));
            }
        }
    } else {
        lines.push(String::from("   - Destinatário primário vinculado ao território."));
    }

    if let Some(refs) = jud_refs.filter(|r| !r.is_empty()) {
        lines.push(String::new());
        lines.push(String::from(
            "   Foro Judicial de Referência (para eventual provocação via MP/Defensoria):",
        ));
        for r in refs {
            let aname = r["authority_name"].as_str().unwrap_or("-");
            lines.push(format!("   - {aname} (inércia judicial — referência de foro)"));
        }
    }

    let subfuncs = domain["loa_subfunction_codes"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|s| format!(" · Subfunções {s}"))
        .unwrap_or_default();

    lines.push(String::new());
    lines.push(String::from("2. OBJETO E ENQUADRAMENTO ORÇAMENTÁRIO (LOA)"));
    lines.push(format!(
        "   Território: {} ({})",
        territory["name"].as_str().unwrap_or("Brasil"),
        territory["id"].as_str().unwrap_or("")
    ));
    lines.push(format!(
        "   Macrocampo: {} (Função LOA {}{subfuncs})",
        domain["popular_label"].as_str().unwrap_or("-"),
        domain["loa_function_code"].as_str().unwrap_or("-")
    ));
    lines.push(format!(
        "   Natureza da demanda: {} | Esfera: {} | Gravidade: {}/5",
        signal["demand_nature"].as_str().unwrap_or("-"),
        signal["federative_sphere"].as_str().unwrap_or("-"),
        signal["severity"].as_i64().unwrap_or(0)
    ));
    lines.push(format!(
        "   Apoio comunitário: {total_adherents} registro(s) ({cit} adesões cidadãs + {orgs} organizações populares verificadas)"
    ));

    if let Some(code) = ext["code"].as_str().filter(|s| !s.is_empty()) {
        let ch = ext["channel"].as_str().unwrap_or("outro");
        lines.push(format!(
            "   Protocolo oficial prévio vinculado: {} — nº {code}",
            external_channel_label(ch)
        ));
    }

    lines.push(String::new());
    lines.push(String::from(
        "3. RELATO COLETIVO (SEM DADOS PESSOAIS / CONFORMIDADE ECA E LGPD)",
    ));
    lines.push(format!(
        "   \"{}\"",
        signal["summary"].as_str().unwrap_or("")
    ));
    lines.push(String::new());
    lines.push(String::from(
        "4. CONTEXTO TERRITORIAL PÚBLICO (IBGE / REDE DE PROTEÇÃO)",
    ));

    if let Some(inds) = indicators.filter(|v| !v.is_empty()) {
        for ind in inds.iter().take(6) {
            lines.push(format!(
                "   - {}: {} {} ({}, {})",
                ind["metric_key"].as_str().unwrap_or(""),
                ind["metric_value"],
                ind["unit"].as_str().unwrap_or(""),
                ind["source_name"].as_str().unwrap_or(""),
                ind["reference_year"]
            ));
        }
    } else {
        lines.push(String::from(
            "   - Consultar indicadores territoriais completos no painel público do Capiba.",
        ));
    }

    let cap_ctx = &dossier["capital_context"];
    let linked = cap_ctx["linked_contracts"].as_array();
    let triggered = cap_ctx["financial_oversight_triggered"]
        .as_bool()
        .unwrap_or(false);
    if linked.is_some_and(|v| !v.is_empty()) || triggered {
        lines.push(String::new());
        lines.push(String::from(
            "4B. RASTREABILIDADE FINANCEIRA & CONTROLE (CONTRATOS / CNPJ / LOA)",
        ));
        if let Some(cs) = linked {
            for c in cs {
                let paid_brl = c["paid_value_brl"].as_f64().unwrap_or(0.0);
                lines.push(format!(
                    "   - Contrato {} · {} (CNPJ {}): R$ {} pago ({}%) · Aditivo: {}% · {}",
                    c["contract_number"].as_str().unwrap_or("-"),
                    c["contractor_name"].as_str().unwrap_or("-"),
                    c["contractor_cnpj"].as_str().unwrap_or("-"),
                    format_brl_value(paid_brl),
                    c["paid_pct"],
                    c["amendment_pct"],
                    c["observability_label"].as_str().unwrap_or("")
                ));
                if let Some(reasons) = c["divergence_reasons"].as_array() {
                    for r in reasons {
                        if let Some(rs) = r.as_str() {
                            lines.push(format!("     [ALERTA DIVERGÊNCIA] {rs}"));
                        }
                    }
                }
            }
        }
        if triggered && let Some(units) = cap_ctx["financial_oversight_units"].as_array() {
            let names: Vec<&str> = units
                .iter()
                .filter_map(|u| u["name"].as_str())
                .collect();
            lines.push(format!(
                "   - Encaminhamento automático ao Controle Financeiro: {}",
                names.join(", ")
            ));
        }
    }

    lines.push(String::new());
    lines.push(String::from("5. PEDIDO DE PROVIDÊNCIAS E RASTREABILIDADE"));
    lines.push(format!(
        "   Solicita-se resposta objetiva com cronograma concreto de atendimento dentro do prazo de SLA ({}). O encerramento deste chamado no Capiba depende de confirmação comunitária em campo (proteção anti-maquiagem).",
        signal["sla_due_at"].as_str().unwrap_or("prazo legal")
    ));
    lines.push(String::new());
    lines.push(String::from(
        "6. PROVA DE INTEGRIDADE CRIPTOGRÁFICA (AUDIT LEDGER SHA-256 + ASSINATURA PQC)",
    ));
    lines.push(format!("   Protocolo Capiba: {protocol}"));
    lines.push(format!(
        "   Hash do Dossiê:   {}",
        verification["dossier_hash"]
            .as_str()
            .unwrap_or("(gerado após emissão)")
    ));
    lines.push(format!(
        "   Ledger Seq/Hash:  #{} · {}",
        verification["ledger_seq"],
        verification["ledger_entry_hash"].as_str().unwrap_or("-")
    ));
    if let Some(scheme) = verification["signature_scheme"].as_str() {
        lines.push(format!("   Assinatura PQC:   {scheme}"));
    }

    lines.join("\n")
}

