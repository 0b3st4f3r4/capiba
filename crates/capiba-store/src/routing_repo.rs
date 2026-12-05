//! Motor de Roteamento Matriz 3D + Seleção Top-K TSE + Inércia Judicial + Trava Anti-Captura.

use std::collections::HashSet;

use capiba_core::privacy::sanitize_signal_text;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::error::{StoreError, StoreResult};
use crate::ledger_repo::{LedgerEntryOut, append_event, utc_now_iso};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedTarget {
    pub authority_unit_id: String,
    pub authority_name: String,
    pub branch: String,
    pub unit_kind: String,
    pub mandate_id: Option<String>,
    pub raci_role: String,
    pub activation_stage: i64,
    pub assignment_origin: String,
    pub can_receive_direct_dispatch: bool,
    pub status: String,
    pub justification: String,
}

pub fn initial_target_status(
    raci_role: &str,
    can_receive_direct_dispatch: bool,
    activation_stage: i64,
    current_stage: i64,
) -> &'static str {
    if raci_role == "judicial_forum_ref" || !can_receive_direct_dispatch {
        "reference_only"
    } else if activation_stage <= current_stage {
        "active"
    } else {
        "planned"
    }
}

pub const TERRITORY_SUBTREE_SQL: &str = "WITH RECURSIVE territory_subtree(id) AS (
    SELECT id FROM territories WHERE id = ?
    UNION ALL
    SELECT t.id FROM territories t JOIN territory_subtree s ON t.parent_id = s.id
) SELECT id FROM territory_subtree";

pub const TERRITORY_ANCESTRY_SQL: &str = "WITH RECURSIVE territory_ancestry(id, parent_id) AS (
    SELECT id, parent_id FROM territories WHERE id = ?
    UNION ALL
    SELECT t.id, t.parent_id FROM territories t JOIN territory_ancestry a ON t.id = a.parent_id
) SELECT id FROM territory_ancestry";

pub const JSON_ARRAY_SUBQUERY_SQL: &str = "SELECT value FROM json_each(?)";

/// Serializa uma lista de IDs como array JSON para uso com `JSON_ARRAY_SUBQUERY_SQL` (`json_each(?)`),
/// evitando estourar `SQLITE_MAX_VARIABLE_NUMBER` em cláusulas `IN (...)`.
pub fn encode_sql_id_list(ids: &[String]) -> StoreResult<String> {
    Ok(serde_json::to_string(ids)?)
}

pub fn get_territory_ancestry(conn: &Connection, territory_id: &str) -> StoreResult<Vec<String>> {
    let mut stmt = conn.prepare(
        "WITH RECURSIVE ancestry(id, parent_id, depth) AS (
            SELECT id, parent_id, 0 FROM territories WHERE id = ?1
            UNION ALL
            SELECT t.id, t.parent_id, a.depth + 1
            FROM territories t JOIN ancestry a ON t.id = a.parent_id
         )
         SELECT id FROM ancestry ORDER BY depth ASC",
    )?;
    let ids: Vec<String> = stmt
        .query_map([territory_id], |r| r.get(0))?
        .collect::<Result<Vec<_>, _>>()?;
    if ids.is_empty() {
        return Err(StoreError::NotFound(format!(
            "Território inexistente: {territory_id}"
        )));
    }
    Ok(ids)
}

pub fn get_territory_descendants(conn: &Connection, territory_id: &str) -> StoreResult<Vec<String>> {
    let mut stmt = conn.prepare(
        "WITH RECURSIVE subtree(id) AS (
            SELECT id FROM territories WHERE id = ?1
            UNION ALL
            SELECT t.id FROM territories t JOIN subtree s ON t.parent_id = s.id
         )
         SELECT id FROM subtree",
    )?;
    let ids: Vec<String> = stmt
        .query_map([territory_id], |r| r.get(0))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ids)
}

pub fn infer_dimensions_from_facility(
    conn: &Connection,
    facility_id: Option<&str>,
    policy_domain_code: Option<&str>,
    federative_sphere: Option<&str>,
) -> StoreResult<(String, String, Option<String>)> {
    let mut managing_auth_id: Option<String> = None;
    let mut inferred_domain = policy_domain_code.map(String::from);
    let mut inferred_sphere = federative_sphere.map(String::from);

    if let Some(fid) = facility_id.filter(|s| !s.trim().is_empty()) {
        let fac: Option<(String, Option<String>, Option<String>)> = conn
            .query_row(
                "SELECT managing_sphere, policy_domain_code, managing_authority_id
                 FROM public_facilities WHERE id = ?1",
                [fid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((msphere, fdomain, mauth)) = fac else {
            return Err(StoreError::NotFound(format!(
                "Equipamento público inexistente: {fid}"
            )));
        };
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

pub fn select_top_k_legislators_for_territory(
    conn: &Connection,
    ancestry_ids: &[String],
    scope_level: &str,
    top_k: i64,
    activation_stage: i64,
) -> StoreResult<Vec<ResolvedTarget>> {
    if top_k <= 0 {
        return Ok(Vec::new());
    }
    for terr_id in ancestry_ids {
        let max_year: Option<i64> = conn
            .query_row(
                "SELECT MAX(v.election_year)
                 FROM mandate_territory_votes v
                 JOIN mandates m ON m.id = v.mandate_id
                 JOIN authority_units u ON u.id = m.authority_unit_id
                 WHERE v.territory_id = ?1
                   AND m.status = 'active'
                   AND u.active = 1
                   AND u.unit_kind = 'parliamentary_office'
                   AND u.scope_level = ?2",
                params![terr_id, scope_level],
                |r| r.get(0),
            )
            .optional()?
            .flatten();

        let Some(election_year) = max_year else {
            continue;
        };

        let mut stmt = conn.prepare(
            "SELECT u.id, u.name, u.branch, u.unit_kind, u.can_receive_direct_dispatch,
                    m.id, v.nominal_votes, t.name
             FROM mandate_territory_votes v
             JOIN mandates m ON m.id = v.mandate_id
             JOIN authority_units u ON u.id = m.authority_unit_id
             JOIN territories t ON t.id = v.territory_id
             WHERE v.territory_id = ?1
               AND v.election_year = ?2
               AND m.status = 'active'
               AND u.active = 1
               AND u.unit_kind = 'parliamentary_office'
               AND u.scope_level = ?3
             ORDER BY v.nominal_votes DESC, m.id ASC
             LIMIT ?4",
        )?;
        let rows: Vec<ResolvedTarget> = stmt
            .query_map(params![terr_id, election_year, scope_level, top_k], |r| {
                let can_dispatch = r.get::<_, i64>(4)? != 0;
                let votes: i64 = r.get(6)?;
                let tname: String = r.get(7)?;
                let status = initial_target_status(
                    "legislative_oversight",
                    can_dispatch,
                    activation_stage,
                    1,
                );
                Ok(ResolvedTarget {
                    authority_unit_id: r.get(0)?,
                    authority_name: r.get(1)?,
                    branch: r.get(2)?,
                    unit_kind: r.get(3)?,
                    mandate_id: Some(r.get(5)?),
                    raci_role: String::from("legislative_oversight"),
                    activation_stage,
                    assignment_origin: String::from("tse_territorial_rule"),
                    can_receive_direct_dispatch: can_dispatch,
                    status: String::from(status),
                    justification: format!(
                        "Top-{top_k} parlamentar mais votado em {tname} ({votes} votos nominais — TSE {election_year})."
                    ),
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        if !rows.is_empty() {
            return Ok(rows);
        }
    }
    Ok(Vec::new())
}

#[derive(Clone)]
struct UnitRow {
    id: String,
    name: String,
    branch: String,
    unit_kind: String,
    can_receive_direct_dispatch: bool,
    policy_domain_code: Option<String>,
}

pub(crate) fn unit_matches_domain(unit_domains: Option<&str>, target_domain: &str) -> bool {
    let Some(raw) = unit_domains.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    raw.split(',').any(|part| part.trim() == target_domain)
}

fn find_matching_units_in_ancestry(
    conn: &Connection,
    ancestry_ids: &[String],
    unit_kind: &str,
    scope_level: &str,
    policy_domain_code: &str,
) -> StoreResult<Vec<UnitRow>> {
    for terr_id in ancestry_ids {
        let mut stmt = conn.prepare(
            "SELECT u.id, u.name, u.branch, u.unit_kind, u.can_receive_direct_dispatch, u.policy_domain_code
             FROM authority_units u
             JOIN authority_territories at ON at.authority_unit_id = u.id
             WHERE at.territory_id = ?1
               AND u.unit_kind = ?2
               AND u.scope_level = ?3
               AND u.active = 1
             ORDER BY CASE WHEN at.coverage_role = 'primary' THEN 0 ELSE 1 END, u.id ASC",
        )?;
        let rows: Vec<UnitRow> = stmt
            .query_map(params![terr_id, unit_kind, scope_level], |r| {
                Ok(UnitRow {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    branch: r.get(2)?,
                    unit_kind: r.get(3)?,
                    can_receive_direct_dispatch: r.get::<_, i64>(4)? != 0,
                    policy_domain_code: r.get(5)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        if rows.is_empty() {
            continue;
        }
        // 1. Prefere unidades especializadas no macrocampo LOA do sinal
        let specialized: Vec<UnitRow> = rows
            .iter()
            .filter(|u| unit_matches_domain(u.policy_domain_code.as_deref(), policy_domain_code))
            .cloned()
            .collect();
        if !specialized.is_empty() {
            return Ok(specialized);
        }
        // 2. Fallback para unidades transversais (sem especialização exclusiva)
        let general: Vec<UnitRow> = rows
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
        return Ok(rows);
    }
    Ok(Vec::new())
}

fn authority_covers_ancestry(
    conn: &Connection,
    authority_unit_id: &str,
    ancestry_ids: &[String],
) -> StoreResult<bool> {
    if ancestry_ids.is_empty() {
        return Ok(false);
    }
    let ph = vec!["?"; ancestry_ids.len()].join(",");
    let sql = format!(
        "SELECT 1 FROM authority_territories
         WHERE authority_unit_id = ? AND territory_id IN ({ph}) LIMIT 1"
    );
    let mut bind: Vec<&str> = Vec::with_capacity(1 + ancestry_ids.len());
    bind.push(authority_unit_id);
    for a in ancestry_ids {
        bind.push(a.as_str());
    }
    let found: Option<i64> = conn
        .query_row(&sql, rusqlite::params_from_iter(bind.iter()), |r| r.get(0))
        .optional()?;
    Ok(found.is_some())
}

pub fn resolve_matrix_targets(
    conn: &Connection,
    territory_id: &str,
    policy_domain_code: &str,
    demand_nature: &str,
    federative_sphere: &str,
    managing_authority_id: Option<&str>,
) -> StoreResult<Vec<ResolvedTarget>> {
    let ancestry = get_territory_ancestry(conn, territory_id)?;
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
    {
        let mgr: Option<(String, String, String, String, bool)> = conn
            .query_row(
                "SELECT id, name, branch, unit_kind, can_receive_direct_dispatch
                 FROM authority_units WHERE id = ?1 AND active = 1",
                [mgr_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get::<_, i64>(4)? != 0,
                    ))
                },
            )
            .optional()?;
        if let Some((id, name, branch, kind, can_disp)) = mgr {
            let st = initial_target_status("primary_executor", can_disp, 1, 1);
            push_target(ResolvedTarget {
                authority_unit_id: id,
                authority_name: name,
                branch,
                unit_kind: kind,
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
    }

    let mut rule_stmt = conn.prepare(
        "SELECT target_unit_kind, target_scope_level, authority_unit_id,
                raci_role, activation_stage, include_top_k_legislators, notes
         FROM competence_routing_rules
         WHERE policy_domain_code = ?1
           AND demand_nature = ?2
           AND federative_sphere = ?3
         ORDER BY activation_stage ASC, id ASC",
    )?;
    let rules = rule_stmt
        .query_map(
            params![policy_domain_code, demand_nature, federative_sphere],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, String>(6)?,
                ))
            },
        )?
        .collect::<Result<Vec<_>, _>>()?;

    for (unit_kind, scope_level, explicit_auth_id, raci_role, stage, top_k, notes) in rules {
        let justification = if notes.is_empty() {
            format!("Regra Matriz 3D ({policy_domain_code}/{demand_nature})")
        } else {
            notes
        };

        let units: Vec<UnitRow> = if let Some(aid) = explicit_auth_id {
            if authority_covers_ancestry(conn, &aid, &ancestry)? {
                let u: Option<UnitRow> = conn
                    .query_row(
                        "SELECT id, name, branch, unit_kind, can_receive_direct_dispatch, policy_domain_code
                         FROM authority_units WHERE id = ?1 AND active = 1",
                        [aid],
                        |r| {
                            Ok(UnitRow {
                                id: r.get(0)?,
                                name: r.get(1)?,
                                branch: r.get(2)?,
                                unit_kind: r.get(3)?,
                                can_receive_direct_dispatch: r.get::<_, i64>(4)? != 0,
                                policy_domain_code: r.get(5)?,
                            })
                        },
                    )
                    .optional()?;
                u.into_iter().collect()
            } else {
                Vec::new()
            }
        } else {
            find_matching_units_in_ancestry(
                conn,
                &ancestry,
                &unit_kind,
                &scope_level,
                policy_domain_code,
            )?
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
            let legs = select_top_k_legislators_for_territory(
                conn,
                &ancestry,
                &scope_level,
                top_k,
                stage,
            )?;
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

pub fn add_co_responsible_authority(
    conn: &Connection,
    signal_id: &str,
    authority_unit_id: &str,
    raci_role: &str,
    activation_stage: i64,
    added_by_org_id: &str,
    justification_raw: &str,
) -> StoreResult<LedgerEntryOut> {
    let clean_just = sanitize_signal_text(justification_raw)?;

    let org_status: Option<String> = conn
        .query_row(
            "SELECT verification_status FROM community_orgs WHERE id = ?1",
            [added_by_org_id],
            |r| r.get(0),
        )
        .optional()?;
    if org_status.as_deref() != Some("verified") {
        return Err(StoreError::BadRequest(String::from(
            "Apenas organizações populares verificadas podem adicionar autoridades.",
        )));
    }

    let current_stage: Option<i64> = conn
        .query_row(
            "SELECT current_escalation_stage FROM algedonic_signals WHERE id = ?1",
            [signal_id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(current_stage) = current_stage else {
        return Err(StoreError::NotFound(format!(
            "Sinal inexistente: {signal_id}"
        )));
    };

    let can_disp: Option<i64> = conn
        .query_row(
            "SELECT can_receive_direct_dispatch FROM authority_units WHERE id = ?1 AND active = 1",
            [authority_unit_id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(can_disp) = can_disp else {
        return Err(StoreError::NotFound(format!(
            "Autoridade inexistente ou inativa: {authority_unit_id}"
        )));
    };

    let status = initial_target_status(raci_role, can_disp != 0, activation_stage, current_stage);
    let now_str = utc_now_iso();
    let target_id = Uuid::new_v4().to_string();

    conn.execute(
        "INSERT INTO signal_authority_targets (
            id, signal_id, authority_unit_id, mandate_id, raci_role,
            activation_stage, assignment_origin, added_by_org_id,
            justification, status, created_at, updated_at
        ) VALUES (?1, ?2, ?3, NULL, ?4, ?5, 'community_org_addition', ?6, ?7, ?8, ?9, ?10)",
        params![
            target_id,
            signal_id,
            authority_unit_id,
            raci_role,
            activation_stage,
            added_by_org_id,
            clean_just.as_str(),
            status,
            now_str,
            now_str
        ],
    )
    .map_err(|e| match e {
        rusqlite::Error::SqliteFailure(err, _)
            if err.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            StoreError::Conflict(String::from(
                "Autoridade já vinculada a este sinal neste papel e estágio.",
            ))
        }
        other => StoreError::Db(other),
    })?;

    append_event(
        conn,
        "signal_authority_added",
        signal_id,
        &json!({
            "target_id": target_id,
            "authority_unit_id": authority_unit_id,
            "raci_role": raci_role,
            "activation_stage": activation_stage,
            "added_by_org_id": added_by_org_id,
            "justification": clean_just.as_str(),
            "status": status,
        }),
        Some(&now_str),
    )
}
