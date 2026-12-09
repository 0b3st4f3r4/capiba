//! 3D Matrix Routing Engine + Top-K TSE Selection + Regulatory Concessions + Class (ii) Meshes + Anti-Capture Guardrail.

use std::collections::HashSet;

#[cfg(feature = "sqlite")]
use capiba_core::privacy::sanitize_signal_text;
#[cfg(feature = "sqlite")]
use chrono::{Duration, Utc};
#[cfg(feature = "sqlite")]
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
#[cfg(feature = "sqlite")]
use serde_json::json;
#[cfg(feature = "sqlite")]
use uuid::Uuid;

use crate::error::StoreResult;
#[cfg(feature = "sqlite")]
use crate::error::StoreError;
#[cfg(feature = "sqlite")]
use crate::ledger_repo::{LedgerEntryOut, append_event, utc_now_iso};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CooptationBypassDecision {
    pub council_veto_prohibited: bool,
    pub parallel_s2_copy_from_t0: bool,
    pub rubber_stamp_divergence: bool,
    pub elevate_to_state_mp_immediately: bool,
}

/// Evaluates the `cooptation_bypass_rule` (Phase 2):
/// - Participatory councils (`CMS/CME/CMAS/CMDCA`) never hold veto power over dispatch (`council_veto_prohibited = true`)
///   and run with parallel S2 visibility (`parallel_s2_copy_from_t0 = true`).
/// - When a local/council rubber-stamp or substantive claim diverges from verified `S3*` field audits
///   (`rubber_stamp_divergence`), the 1st contestation or `S3*` finding elevates immediately to S2/state/MP.
#[must_use]
pub const fn evaluate_cooptation_bypass_rule(
    has_sector_council: bool,
    has_rubber_stamp_s3_divergence: bool,
    contest_count: usize,
) -> CooptationBypassDecision {
    let elevate = has_rubber_stamp_s3_divergence && contest_count >= 1;
    CooptationBypassDecision {
        council_veto_prohibited: true,
        parallel_s2_copy_from_t0: has_sector_council,
        rubber_stamp_divergence: has_rubber_stamp_s3_divergence,
        elevate_to_state_mp_immediately: elevate,
    }
}

/// Resolves the exact Brazilian Audit Court jurisdiction (`TCM` vs `TCE` vs `TCDF` vs `TCU`)
/// for `(uf, ibge_code, federative_sphere)`:
/// - `federal` -> `TCU`
/// - `DF` (IBGE `53*` / `5300108` or UF `DF`) -> `TCDF` (both state and municipal/sub-municipal)
/// - `state` (non-DF) -> `TCE-{UF}`
/// - `municipal` / `sub_municipal`:
///   - `BA`, `GO`, `PA`: statewide `TCM-{UF}`
///   - `SP`: `TCM-SP` ONLY for IBGE `3550308` (São Paulo capital); all other SP municipalities -> `TCE-SP`
///   - `RJ`: `TCM-RJ` ONLY for IBGE `3304557` (Rio de Janeiro capital); all other RJ municipalities -> `TCE-RJ`
///   - All other UFs -> `TCE-{UF}`
#[must_use]
pub fn expected_audit_court_code(
    uf: &str,
    ibge_code: Option<&str>,
    federative_sphere: &str,
) -> String {
    if federative_sphere == "federal" {
        return String::from("TCU");
    }
    let clean_ibge = ibge_code.map(str::trim).unwrap_or("");
    let mut uf_up = uf.trim().to_ascii_uppercase();
    if uf_up.is_empty() && clean_ibge.len() == 7 && clean_ibge.bytes().all(|b| b.is_ascii_digit()) {
        uf_up = match &clean_ibge[..2] {
            "11" => "RO",
            "12" => "AC",
            "13" => "AM",
            "14" => "RR",
            "15" => "PA",
            "16" => "AP",
            "17" => "TO",
            "21" => "MA",
            "22" => "PI",
            "23" => "CE",
            "24" => "RN",
            "25" => "PB",
            "26" => "PE",
            "27" => "AL",
            "28" => "SE",
            "29" => "BA",
            "31" => "MG",
            "32" => "ES",
            "33" => "RJ",
            "35" => "SP",
            "41" => "PR",
            "42" => "SC",
            "43" => "RS",
            "50" => "MS",
            "51" => "MT",
            "52" => "GO",
            "53" => "DF",
            _ => "",
        }
        .to_owned();
    }
    if uf_up == "DF" || clean_ibge == "5300108" || (clean_ibge.len() == 7 && clean_ibge.starts_with("53")) {
        return String::from("TCDF");
    }
    if federative_sphere == "state" {
        return if uf_up.is_empty() {
            String::from("TCE")
        } else {
            format!("TCE-{uf_up}")
        };
    }
    if clean_ibge == "3550308" {
        return String::from("TCM-SP");
    }
    if clean_ibge == "3304557" {
        return String::from("TCM-RJ");
    }
    match uf_up.as_str() {
        "BA" | "GO" | "PA" => format!("TCM-{uf_up}"),
        "SP" => String::from("TCE-SP"),
        "RJ" => String::from("TCE-RJ"),
        "" => String::from("TCE"),
        other => format!("TCE-{other}"),
    }
}

pub(crate) fn is_tcdf_unit(id: &str, name: &str) -> bool {
    let id_l = id.to_ascii_lowercase();
    let name_l = name.to_ascii_lowercase();
    id_l == "tcdf"
        || id_l.starts_with("tcdf-")
        || id_l.starts_with("tcdf_")
        || id_l.contains("tc-df")
        || id_l.contains("tc_df")
        || name_l.contains("tcdf")
        || name_l.contains("distrito federal")
}

pub(crate) fn is_tcm_sp_unit(id: &str, name: &str) -> bool {
    let id_l = id.to_ascii_lowercase();
    let name_l = name.to_ascii_lowercase();
    id_l.contains("tcm-sp")
        || id_l.contains("tcm_sp")
        || name_l.contains("tcm-sp")
        || name_l.contains("tcm sp")
        || (name_l.contains("tcm") && (name_l.contains("são paulo") || name_l.contains("sao paulo")))
}

pub(crate) fn is_tcm_rj_unit(id: &str, name: &str) -> bool {
    let id_l = id.to_ascii_lowercase();
    let name_l = name.to_ascii_lowercase();
    id_l.contains("tcm-rj")
        || id_l.contains("tcm_rj")
        || id_l.contains("tcmrio")
        || name_l.contains("tcm-rj")
        || name_l.contains("tcm rj")
        || (name_l.contains("tcm") && name_l.contains("rio de janeiro"))
}

pub(crate) fn is_tcm_ba_unit(id: &str, name: &str) -> bool {
    let id_l = id.to_ascii_lowercase();
    let name_l = name.to_ascii_lowercase();
    id_l.contains("tcm-ba")
        || id_l.contains("tcm_ba")
        || name_l.contains("tcm-ba")
        || name_l.contains("tcm ba")
        || (name_l.contains("tcm") && name_l.contains("bahia"))
}

pub(crate) fn is_tcm_go_unit(id: &str, name: &str) -> bool {
    let id_l = id.to_ascii_lowercase();
    let name_l = name.to_ascii_lowercase();
    id_l.contains("tcm-go")
        || id_l.contains("tcm_go")
        || name_l.contains("tcm-go")
        || name_l.contains("tcm go")
        || (name_l.contains("tcm") && (name_l.contains("goiás") || name_l.contains("goias")))
}

pub(crate) fn is_tcm_pa_unit(id: &str, name: &str) -> bool {
    let id_l = id.to_ascii_lowercase();
    let name_l = name.to_ascii_lowercase();
    id_l.contains("tcm-pa")
        || id_l.contains("tcm_pa")
        || name_l.contains("tcm-pa")
        || name_l.contains("tcm pa")
        || (name_l.contains("tcm") && (name_l.contains("pará") || name_l.contains(" do para")))
}

pub(crate) fn is_tcm_unit(id: &str, name: &str) -> bool {
    let id_l = id.to_ascii_lowercase();
    let name_l = name.to_ascii_lowercase();
    id_l.starts_with("tcm-")
        || id_l.starts_with("tcm_")
        || id_l.contains("-tcm")
        || id_l.contains("tcmrio")
        || name_l.contains("tcm-")
        || name_l.contains("tcm ")
        || name_l.contains("tribunal de contas dos municípios")
        || name_l.contains("tribunal de contas dos municipios")
        || name_l.contains("tribunal de contas do município")
        || name_l.contains("tribunal de contas do municipio")
}

pub(crate) fn is_tce_unit(id: &str, name: &str) -> bool {
    if is_tcdf_unit(id, name) {
        return false;
    }
    let id_l = id.to_ascii_lowercase();
    let name_l = name.to_ascii_lowercase();
    id_l.starts_with("tce-")
        || id_l.starts_with("tce_")
        || name_l.contains("tce-")
        || name_l.contains("tce ")
        || name_l.contains("tribunal de contas do estado")
}

fn unit_matches_court_uf(id: &str, name: &str, uf_up: &str) -> bool {
    if uf_up.is_empty() {
        return false;
    }
    let uf_low = uf_up.to_ascii_lowercase();
    let id_l = id.to_ascii_lowercase();
    let name_l = name.to_ascii_lowercase();
    id_l.ends_with(&format!("-{uf_low}"))
        || id_l.ends_with(&format!("_{uf_low}"))
        || id_l.contains(&format!("tce-{uf_low}"))
        || id_l.contains(&format!("tcm-{uf_low}"))
        || name_l.contains(&format!("tce-{uf_low}"))
        || name_l.contains(&format!("tcm-{uf_low}"))
        || name_l.contains(&format!("tce {uf_low}"))
        || name_l.contains(&format!("tcm {uf_low}"))
}

pub(crate) fn is_audit_court_unit_forbidden_for_municipality(
    id: &str,
    name: &str,
    uf: &str,
    ibge_code: Option<&str>,
) -> bool {
    let clean_ibge = ibge_code.map(str::trim).unwrap_or("");
    let uf_up = match uf.trim().to_ascii_uppercase().as_str() {
        "" => match clean_ibge.get(..2) {
            Some("53") => String::from("DF"),
            Some("35") => String::from("SP"),
            Some("33") => String::from("RJ"),
            Some("29") => String::from("BA"),
            Some("52") => String::from("GO"),
            Some("15") => String::from("PA"),
            _ => String::new(),
        },
        other => other.to_owned(),
    };
    let is_df = uf_up == "DF" || clean_ibge == "5300108" || clean_ibge.starts_with("53");
    if is_df {
        return !is_tcdf_unit(id, name) && (is_tcm_unit(id, name) || is_tce_unit(id, name));
    }
    if is_tcdf_unit(id, name) {
        return true;
    }
    if is_tcm_sp_unit(id, name) && (uf_up != "SP" || clean_ibge != "3550308") {
        return true;
    }
    if is_tcm_rj_unit(id, name) && (uf_up != "RJ" || clean_ibge != "3304557") {
        return true;
    }
    if is_tcm_ba_unit(id, name) && uf_up != "BA" {
        return true;
    }
    if is_tcm_go_unit(id, name) && uf_up != "GO" {
        return true;
    }
    if is_tcm_pa_unit(id, name) && uf_up != "PA" {
        return true;
    }
    if is_tcm_unit(id, name)
        && !matches!(uf_up.as_str(), "BA" | "GO" | "PA")
        && !(uf_up == "SP" && clean_ibge == "3550308")
        && !(uf_up == "RJ" && clean_ibge == "3304557")
    {
        return true;
    }
    false
}

pub(crate) fn filter_audit_court_units<T>(
    units: Vec<T>,
    uf: &str,
    ibge_code: Option<&str>,
    federative_sphere: &str,
    id_fn: impl Fn(&T) -> &str,
    name_fn: impl Fn(&T) -> &str,
) -> Vec<T> {
    let expected = expected_audit_court_code(uf, ibge_code, federative_sphere);
    let uf_up = uf.trim().to_ascii_uppercase();
    let mut allowed: Vec<T> = units
        .into_iter()
        .filter(|u| {
            !is_audit_court_unit_forbidden_for_municipality(id_fn(u), name_fn(u), uf, ibge_code)
        })
        .collect();
    if allowed.is_empty() {
        return allowed;
    }
    let mut pick_matching = |pred: &dyn Fn(&T) -> bool| -> Vec<T> {
        let mut selected = Vec::new();
        let idxs: Vec<usize> = allowed
            .iter()
            .enumerate()
            .filter(|(_, u)| pred(u))
            .map(|(i, _)| i)
            .collect();
        for idx in idxs.into_iter().rev() {
            selected.push(allowed.swap_remove(idx));
        }
        selected.reverse();
        selected
    };
    if expected == "TCDF" {
        let tcdf_matches = pick_matching(&|u| is_tcdf_unit(id_fn(u), name_fn(u)));
        if !tcdf_matches.is_empty() {
            return tcdf_matches;
        }
    } else if expected.starts_with("TCM-") {
        let exact_tcm = pick_matching(&|u| {
            is_tcm_unit(id_fn(u), name_fn(u)) && unit_matches_court_uf(id_fn(u), name_fn(u), &uf_up)
        });
        if !exact_tcm.is_empty() {
            return exact_tcm;
        }
        let tcm_matches = pick_matching(&|u| is_tcm_unit(id_fn(u), name_fn(u)));
        if !tcm_matches.is_empty() {
            return tcm_matches;
        }
    } else if expected.starts_with("TCE-") {
        let exact_tce = pick_matching(&|u| {
            is_tce_unit(id_fn(u), name_fn(u)) && unit_matches_court_uf(id_fn(u), name_fn(u), &uf_up)
        });
        if !exact_tce.is_empty() {
            return exact_tce;
        }
        let tce_matches = pick_matching(&|u| is_tce_unit(id_fn(u), name_fn(u)));
        if !tce_matches.is_empty() {
            return tce_matches;
        }
    }
    allowed
}

pub(crate) fn sector_council_matches_domain(
    id: &str,
    name: &str,
    taxonomy_code: Option<&str>,
    unit_domains: Option<&str>,
    target_domain: &str,
) -> bool {
    if unit_matches_domain(unit_domains, target_domain) {
        return true;
    }
    let combined = format!(
        "{} {} {}",
        id.to_ascii_lowercase(),
        name.to_ascii_lowercase(),
        taxonomy_code.unwrap_or("").to_ascii_lowercase()
    );
    match target_domain {
        "saude" => combined.contains("cms") || combined.contains("saude") || combined.contains("saúde"),
        "educacao" => combined.contains("cme") || combined.contains("educacao") || combined.contains("educação"),
        "assistencia_social" => combined.contains("cmas") || combined.contains("assistencia") || combined.contains("assistência"),
        "infancia_juventude" => combined.contains("cmdca") || combined.contains("crianca") || combined.contains("criança"),
        _ => false,
    }
}

pub(crate) fn infer_uf_from_territory_meta(meta_raw: Option<&str>, territory_id: &str, ibge_code: Option<&str>) -> String {
    if let Some(raw) = meta_raw
        && let Ok(v) = serde_json::from_str::<serde_json::Value>(raw)
        && let Some(uf) = v.get("uf").and_then(serde_json::Value::as_str)
        && !uf.trim().is_empty()
    {
        return uf.trim().to_ascii_uppercase();
    }
    let clean = territory_id.trim().to_ascii_lowercase();
    if let Some(rest) = clean.strip_prefix("br-") {
        let code = rest.split('-').next().unwrap_or(rest);
        if code.len() == 2 && code.chars().all(|c| c.is_ascii_alphabetic()) {
            return code.to_ascii_uppercase();
        }
    }
    if let Some(rest) = clean.strip_prefix("ter_uf_") {
        let code = rest.split('_').next().unwrap_or(rest);
        if code.len() == 2 && code.chars().all(|c| c.is_ascii_alphabetic()) {
            return code.to_ascii_uppercase();
        }
    }
    if let Some(ibge) = ibge_code.map(str::trim)
        && ibge.len() >= 2
    {
        return match &ibge[..2] {
            "11" => "RO", "12" => "AC", "13" => "AM", "14" => "RR", "15" => "PA", "16" => "AP", "17" => "TO",
            "21" => "MA", "22" => "PI", "23" => "CE", "24" => "RN", "25" => "PB", "26" => "PE", "27" => "AL", "28" => "SE", "29" => "BA",
            "31" => "MG", "32" => "ES", "33" => "RJ", "35" => "SP",
            "41" => "PR", "42" => "SC", "43" => "RS",
            "50" => "MS", "51" => "MT", "52" => "GO", "53" => "DF",
            _ => "",
        }.to_owned();
    }
    String::new()
}

pub(crate) fn finalize_resolved_targets(
    targets: Vec<ResolvedTarget>,
    exclude_municipal_prefecture: bool,
    exempt_unit_ids: &HashSet<String>,
    municipal_exec_unit_ids: &HashSet<String>,
    regulatory_inertia_active: bool,
    cooptation_bypass_active: bool,
) -> Vec<ResolvedTarget> {
    let mut out = Vec::with_capacity(targets.len());
    let mut seen: HashSet<(String, String, i64)> = HashSet::new();
    let mut has_s1_primary = false;

    for mut t in targets {
        if exclude_municipal_prefecture
            && municipal_exec_unit_ids.contains(&t.authority_unit_id)
            && !exempt_unit_ids.contains(&t.authority_unit_id)
        {
            continue;
        }
        if t.activation_stage == 1 && t.raci_role == "primary_executor" {
            if has_s1_primary {
                t.raci_role = String::from("articulator_requester");
            } else {
                has_s1_primary = true;
            }
        }
        if (regulatory_inertia_active || cooptation_bypass_active)
            && t.activation_stage > 1
            && t.activation_stage <= 3
            && t.can_receive_direct_dispatch
            && matches!(
                t.raci_role.as_str(),
                "audit_control" | "legal_guarantor"
            )
            && matches!(
                t.unit_kind.as_str(),
                "audit_court"
                    | "prosecutor_office"
                    | "defender_nucleus"
                    | "antitrust_or_consumer_body"
                    | "comptroller_or_ombudsman"
            )
        {
            t.status = String::from("active");
            if regulatory_inertia_active
                && !t.justification.contains("Gate paralelo S1->S2/S3")
            {
                t.justification.push_str(" [Gate paralelo S1->S2/S3 por inércia regulatória]");
            }
            if cooptation_bypass_active
                && !t.justification.contains("cooptation_bypass_rule")
            {
                t.justification.push_str(" [Cópia paralela S2: cooptation_bypass_rule]");
            }
        }
        let key = (
            t.authority_unit_id.clone(),
            t.raci_role.clone(),
            t.activation_stage,
        );
        if seen.insert(key) {
            out.push(t);
        }
    }
    out
}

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

pub const TERRITORY_SUBTREE_SQL: &str = "WITH RECURSIVE territory_subtree(id, depth) AS (
    SELECT id, 0 FROM territories WHERE id = ?
    UNION ALL
    SELECT t.id, s.depth + 1 FROM territories t JOIN territory_subtree s ON t.parent_id = s.id WHERE s.depth < 16
) SELECT id FROM territory_subtree";

pub const TERRITORY_ANCESTRY_SQL: &str = "WITH RECURSIVE territory_ancestry(id, parent_id, depth) AS (
    SELECT id, parent_id, 0 FROM territories WHERE id = ?
    UNION ALL
    SELECT t.id, t.parent_id, a.depth + 1 FROM territories t JOIN territory_ancestry a ON t.id = a.parent_id WHERE a.depth < 16
) SELECT id FROM territory_ancestry";

pub const JSON_ARRAY_SUBQUERY_SQL: &str = "SELECT value FROM json_each(?)";

/// Serializes a list of IDs as a JSON array for use with `JSON_ARRAY_SUBQUERY_SQL` (`json_each(?)`),
/// avoiding `SQLITE_MAX_VARIABLE_NUMBER` overflow in `IN (...)` clauses.
pub fn encode_sql_id_list(ids: &[String]) -> StoreResult<String> {
    Ok(serde_json::to_string(ids)?)
}

#[cfg(feature = "sqlite")]
pub fn get_territory_ancestry(conn: &Connection, territory_id: &str) -> StoreResult<Vec<String>> {
    let mut stmt = conn.prepare(
        "WITH RECURSIVE ancestry(id, parent_id, depth) AS (
            SELECT id, parent_id, 0 FROM territories WHERE id = ?1
            UNION ALL
            SELECT t.id, t.parent_id, a.depth + 1
            FROM territories t JOIN ancestry a ON t.id = a.parent_id
            WHERE a.depth < 16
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

#[cfg(feature = "sqlite")]
pub fn get_territory_descendants(conn: &Connection, territory_id: &str) -> StoreResult<Vec<String>> {
    let mut stmt = conn.prepare(
        "WITH RECURSIVE subtree(id, depth) AS (
            SELECT id, 0 FROM territories WHERE id = ?1
            UNION ALL
            SELECT t.id, s.depth + 1 FROM territories t JOIN subtree s ON t.parent_id = s.id WHERE s.depth < 16
         )
         SELECT id FROM subtree",
    )?;
    let ids: Vec<String> = stmt
        .query_map([territory_id], |r| r.get(0))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ids)
}

#[cfg(feature = "sqlite")]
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

#[cfg(feature = "sqlite")]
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

#[cfg(feature = "sqlite")]
pub fn select_legislative_committees_for_territory(
    conn: &Connection,
    ancestry_ids: &[String],
    scope_level: &str,
    policy_domain_code: &str,
    activation_stage: i64,
) -> StoreResult<Vec<ResolvedTarget>> {
    for terr_id in ancestry_ids {
        let mut stmt = conn.prepare(
            "SELECT u.id, u.name, u.branch, u.unit_kind, u.can_receive_direct_dispatch, u.policy_domain_code
             FROM authority_units u
             JOIN authority_territories at ON at.authority_unit_id = u.id
             WHERE at.territory_id = ?1
               AND u.unit_kind = 'legislative_committee'
               AND u.scope_level = ?2
               AND u.active = 1
             ORDER BY CASE WHEN at.coverage_role = 'primary' THEN 0 ELSE 1 END, u.id ASC",
        )?;
        let rows = stmt
            .query_map(params![terr_id, scope_level], |r| {
                Ok(UnitRow {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    branch: r.get(2)?,
                    unit_kind: r.get(3)?,
                    can_receive_direct_dispatch: r.get::<_, i64>(4)? != 0,
                    policy_domain_code: r.get(5)?,
                    institution_taxonomy_code: None,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        if rows.is_empty() {
            continue;
        }
        let specialized: Vec<UnitRow> = rows
            .iter()
            .filter(|u| unit_matches_domain(u.policy_domain_code.as_deref(), policy_domain_code))
            .cloned()
            .collect();
        let chosen = if !specialized.is_empty() {
            specialized
        } else {
            let general: Vec<UnitRow> = rows
                .iter()
                .filter(|u| u.policy_domain_code.as_deref().is_none_or(|s| s.trim().is_empty()))
                .cloned()
                .collect();
            if !general.is_empty() { general } else { rows }
        };
        return Ok(chosen
            .into_iter()
            .map(|u| {
                let status = initial_target_status(
                    "legislative_oversight",
                    u.can_receive_direct_dispatch,
                    activation_stage,
                    1,
                );
                ResolvedTarget {
                    authority_unit_id: u.id,
                    authority_name: u.name,
                    branch: u.branch,
                    unit_kind: u.unit_kind,
                    mandate_id: None,
                    raci_role: String::from("legislative_oversight"),
                    activation_stage,
                    assignment_origin: String::from("matrix_rule"),
                    can_receive_direct_dispatch: u.can_receive_direct_dispatch,
                    status: String::from(status),
                    justification: format!(
                        "Comissão legislativa temática pareada aos parlamentares Top-K ({policy_domain_code})."
                    ),
                }
            })
            .collect());
    }
    Ok(Vec::new())
}

#[cfg(feature = "sqlite")]
#[derive(Clone)]
struct UnitRow {
    id: String,
    name: String,
    branch: String,
    unit_kind: String,
    can_receive_direct_dispatch: bool,
    policy_domain_code: Option<String>,
    institution_taxonomy_code: Option<String>,
}

pub(crate) fn unit_matches_domain(unit_domains: Option<&str>, target_domain: &str) -> bool {
    let Some(raw) = unit_domains.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    raw.split(',').any(|part| part.trim() == target_domain)
}

#[cfg(feature = "sqlite")]
fn find_matching_units_in_ancestry(
    conn: &Connection,
    ancestry_ids: &[String],
    unit_kind: &str,
    scope_level: &str,
    policy_domain_code: &str,
) -> StoreResult<Vec<UnitRow>> {
    for terr_id in ancestry_ids {
        let mut stmt = conn.prepare(
            "SELECT u.id, u.name, u.branch, u.unit_kind, u.can_receive_direct_dispatch, u.policy_domain_code, u.institution_taxonomy_code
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
                    institution_taxonomy_code: r.get(6)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        if rows.is_empty() {
            continue;
        }
        // 1. Prefer units specialized in the signal's LOA macro-domain
        let specialized: Vec<UnitRow> = rows
            .iter()
            .filter(|u| unit_matches_domain(u.policy_domain_code.as_deref(), policy_domain_code))
            .cloned()
            .collect();
        if !specialized.is_empty() {
            return Ok(specialized);
        }
        // 2. Fallback to transversal units (without exclusive specialization)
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

#[cfg(feature = "sqlite")]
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

#[cfg(feature = "sqlite")]
fn resolve_municipality_uf_ibge(
    conn: &Connection,
    ancestry_ids: &[String],
) -> StoreResult<(String, Option<String>)> {
    let mut uf = String::new();
    let mut ibge: Option<String> = None;
    for tid in ancestry_ids {
        let row: Option<(String, Option<String>, Option<String>)> = conn
            .query_row(
                "SELECT level, ibge_code, metadata_json FROM territories WHERE id = ?1",
                [tid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if let Some((lvl, code, meta)) = row {
            if ibge.is_none() && lvl == "municipality" {
                ibge = code.clone();
            }
            if uf.is_empty() {
                let candidate = infer_uf_from_territory_meta(meta.as_deref(), tid, code.as_deref());
                if !candidate.is_empty() {
                    uf = candidate;
                }
            }
        }
    }
    Ok((uf, ibge))
}

#[cfg(feature = "sqlite")]
fn load_unit_row_sqlite(conn: &Connection, unit_id: &str) -> StoreResult<Option<UnitRow>> {
    conn.query_row(
        "SELECT id, name, branch, unit_kind, can_receive_direct_dispatch, policy_domain_code, institution_taxonomy_code
         FROM authority_units WHERE id = ?1 AND active = 1",
        [unit_id],
        |r| {
            Ok(UnitRow {
                id: r.get(0)?,
                name: r.get(1)?,
                branch: r.get(2)?,
                unit_kind: r.get(3)?,
                can_receive_direct_dispatch: r.get::<_, i64>(4)? != 0,
                policy_domain_code: r.get(5)?,
                institution_taxonomy_code: r.get(6)?,
            })
        },
    )
    .optional()
    .map_err(StoreError::from)
}

#[cfg(feature = "sqlite")]
fn check_regulatory_inertia_sqlite(
    conn: &Connection,
    ancestry_ids: &[String],
    regulator_ids: &[String],
) -> StoreResult<bool> {
    if regulator_ids.is_empty() || ancestry_ids.is_empty() {
        return Ok(false);
    }
    let anc_ph = vec!["?"; ancestry_ids.len()].join(",");
    let s3_sql = format!(
        "SELECT COUNT(*) FROM field_audits_s3star
         WHERE territory_id IN ({anc_ph})
           AND finding_status IN ('irregularity_found', 'access_denied')"
    );
    let s3_irreg: i64 = conn.query_row(
        &s3_sql,
        rusqlite::params_from_iter(ancestry_ids.iter()),
        |r| r.get(0),
    )?;
    if s3_irreg >= 2 {
        return Ok(true);
    }

    let cutoff_60d = (Utc::now() - Duration::days(60))
        .format("%Y-%m-%dT%H:%M:%S+00:00")
        .to_string();
    let reg_ph = vec!["?"; regulator_ids.len()].join(",");
    let overdue_sql = format!(
        "SELECT COUNT(*) FROM algedonic_signals
         WHERE primary_authority_unit_id IN ({reg_ph})
           AND trust_tier NOT IN ('resolved_confirmed', 'retracted')
           AND REPLACE(created_at, 'Z', '+00:00') <= ?"
    );
    let mut bind: Vec<String> = regulator_ids.to_vec();
    bind.push(cutoff_60d);
    let overdue_60d: i64 = conn.query_row(
        &overdue_sql,
        rusqlite::params_from_iter(bind.iter()),
        |r| r.get(0),
    )?;
    Ok(overdue_60d > 0)
}

#[cfg(feature = "sqlite")]
pub fn resolve_matrix_targets(
    conn: &Connection,
    territory_id: &str,
    policy_domain_code: &str,
    demand_nature: &str,
    federative_sphere: &str,
    managing_authority_id: Option<&str>,
) -> StoreResult<Vec<ResolvedTarget>> {
    let ancestry = get_territory_ancestry(conn, territory_id)?;
    let (mun_uf, mun_ibge) = resolve_municipality_uf_ibge(conn, &ancestry)?;
    let mut resolved: Vec<ResolvedTarget> = Vec::new();
    let mut exempt_unit_ids: HashSet<String> = HashSet::new();
    let mut municipal_exec_unit_ids: HashSet<String> = HashSet::new();
    let mut exclude_municipal_prefecture = false;
    let mut regulator_ids_for_inertia: Vec<String> = Vec::new();
    let mut has_sector_council = false;

    let track_unit = |u_id: &str, branch: &str, scope_level: Option<&str>, mun_set: &mut HashSet<String>| {
        if branch == "executive" && matches!(scope_level, Some("sub_municipal" | "municipal")) {
            mun_set.insert(u_id.to_owned());
        }
    };

    // 0. Class (ii) Jurisdiction Meshes (Favelas, DSEI/SESAI + FUNAI in TI, Quilombos, RESEX)
    if !ancestry.is_empty() {
        let anc_ph = vec!["?"; ancestry.len()].join(",");
        let mesh_sql = format!(
            "SELECT u.id, u.name, u.branch, u.unit_kind, u.can_receive_direct_dispatch,
                    ajm.raci_role, ajm.mesh_kind, ajm.mesh_name, ajm.excludes_municipal_prefecture
             FROM authority_jurisdiction_meshes ajm
             JOIN authority_units u ON u.id = ajm.authority_unit_id
             WHERE ajm.territory_id IN ({anc_ph})
               AND u.active = 1
               AND (ajm.policy_domain_code IS NULL OR ajm.policy_domain_code = ?)
             ORDER BY ajm.priority_order ASC, u.id ASC"
        );
        let mut bind: Vec<String> = ancestry.clone();
        bind.push(policy_domain_code.to_owned());
        let mut mstmt = conn.prepare(&mesh_sql)?;
        let mesh_rows = mstmt
            .query_map(rusqlite::params_from_iter(bind.iter()), |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)? != 0,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, i64>(8)? != 0,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        for (uid, uname, ubranch, ukind, can_disp, role, mkind, mname, excludes_mun) in mesh_rows {
            if excludes_mun {
                exclude_municipal_prefecture = true;
            }
            exempt_unit_ids.insert(uid.clone());
            let st = initial_target_status(&role, can_disp, 1, 1);
            let label = if mname.is_empty() { mkind.as_str() } else { mname.as_str() };
            resolved.push(ResolvedTarget {
                authority_unit_id: uid,
                authority_name: uname,
                branch: ubranch,
                unit_kind: ukind,
                mandate_id: None,
                raci_role: role,
                activation_stage: 1,
                assignment_origin: String::from("matrix_rule"),
                can_receive_direct_dispatch: can_disp,
                status: String::from(st),
                justification: format!("Jurisdição Classe (ii) ({mkind}: {label})."),
            });
        }
    }

    // 0b. Regulated Concessions -> S1: Poder Concedente (primary_executor) + Agência Reguladora (audit_control) + PROCON (legal_guarantor)
    if !ancestry.is_empty() {
        let anc_ph = vec!["?"; ancestry.len()].join(",");
        let conc_sql = format!(
            "SELECT DISTINCT rc.id, rc.concession_name, rc.granting_authority_id,
                    rc.regulator_authority_id, rc.consumer_authority_id
             FROM municipality_concessions mc
             JOIN regulated_concessions rc ON rc.id = mc.concession_id
             WHERE mc.territory_id IN ({anc_ph})
               AND mc.policy_domain_code = ?
               AND rc.status = 'active'
             ORDER BY rc.id ASC"
        );
        let mut bind: Vec<String> = ancestry.clone();
        bind.push(policy_domain_code.to_owned());
        let mut cstmt = conn.prepare(&conc_sql)?;
        let conc_rows = cstmt
            .query_map(rusqlite::params_from_iter(bind.iter()), |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        for (_cid, cname, grant_id, reg_id, cons_opt) in conc_rows {
            if let Some(gu) = load_unit_row_sqlite(conn, &grant_id)? {
                let st = initial_target_status("primary_executor", gu.can_receive_direct_dispatch, 1, 1);
                resolved.push(ResolvedTarget {
                    authority_unit_id: gu.id,
                    authority_name: gu.name,
                    branch: gu.branch,
                    unit_kind: gu.unit_kind,
                    mandate_id: None,
                    raci_role: String::from("primary_executor"),
                    activation_stage: 1,
                    assignment_origin: String::from("matrix_rule"),
                    can_receive_direct_dispatch: gu.can_receive_direct_dispatch,
                    status: String::from(st),
                    justification: format!("Poder Concedente responsável pelo serviço concedido ({cname})."),
                });
            }
            if let Some(ru) = load_unit_row_sqlite(conn, &reg_id)? {
                regulator_ids_for_inertia.push(ru.id.clone());
                let st = initial_target_status("audit_control", ru.can_receive_direct_dispatch, 1, 1);
                resolved.push(ResolvedTarget {
                    authority_unit_id: ru.id,
                    authority_name: ru.name,
                    branch: ru.branch,
                    unit_kind: ru.unit_kind,
                    mandate_id: None,
                    raci_role: String::from("audit_control"),
                    activation_stage: 1,
                    assignment_origin: String::from("matrix_rule"),
                    can_receive_direct_dispatch: ru.can_receive_direct_dispatch,
                    status: String::from(st),
                    justification: format!("Agência Reguladora do serviço concedido ({cname})."),
                });
            }
            let mut procons: Vec<UnitRow> = Vec::new();
            if let Some(cons_id) = cons_opt
                && let Some(cu) = load_unit_row_sqlite(conn, &cons_id)?
            {
                procons.push(cu);
            }
            if procons.is_empty() {
                for sc in ["municipal", "state", "federal"] {
                    let found = find_matching_units_in_ancestry(
                        conn,
                        &ancestry,
                        "antitrust_or_consumer_body",
                        sc,
                        policy_domain_code,
                    )?;
                    if !found.is_empty() {
                        procons = found;
                        break;
                    }
                }
            }
            for pu in procons {
                let st = initial_target_status("legal_guarantor", pu.can_receive_direct_dispatch, 1, 1);
                resolved.push(ResolvedTarget {
                    authority_unit_id: pu.id,
                    authority_name: pu.name,
                    branch: pu.branch,
                    unit_kind: pu.unit_kind,
                    mandate_id: None,
                    raci_role: String::from("legal_guarantor"),
                    activation_stage: 1,
                    assignment_origin: String::from("matrix_rule"),
                    can_receive_direct_dispatch: pu.can_receive_direct_dispatch,
                    status: String::from(st),
                    justification: format!("Defesa do consumidor / PROCON em serviço concedido ({cname})."),
                });
            }
        }
    }

    if let Some(mgr_id) = managing_authority_id
        && demand_nature != "institutional_misconduct"
    {
        let mgr: Option<(String, String, String, String, String, bool)> = conn
            .query_row(
                "SELECT id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch
                 FROM authority_units WHERE id = ?1 AND active = 1",
                [mgr_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get::<_, i64>(5)? != 0,
                    ))
                },
            )
            .optional()?;
        if let Some((id, name, branch, kind, scope_lvl, can_disp)) = mgr {
            track_unit(&id, &branch, Some(&scope_lvl), &mut municipal_exec_unit_ids);
            let st = initial_target_status("primary_executor", can_disp, 1, 1);
            resolved.push(ResolvedTarget {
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

        let mut units: Vec<UnitRow> = if let Some(aid) = explicit_auth_id {
            if authority_covers_ancestry(conn, &aid, &ancestry)? {
                let u = load_unit_row_sqlite(conn, &aid)?;
                if let Some(ref unit) = u
                    && unit.unit_kind == "audit_court"
                    && is_audit_court_unit_forbidden_for_municipality(
                        &unit.id,
                        &unit.name,
                        &mun_uf,
                        mun_ibge.as_deref(),
                    )
                {
                    find_matching_units_in_ancestry(
                        conn,
                        &ancestry,
                        &unit_kind,
                        &scope_level,
                        policy_domain_code,
                    )?
                } else {
                    u.into_iter().collect()
                }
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

        if unit_kind == "audit_court" && !units.is_empty() {
            units = filter_audit_court_units(
                units,
                &mun_uf,
                mun_ibge.as_deref(),
                federative_sphere,
                |u| &u.id,
                |u| &u.name,
            );
        }

        for u in units {
            track_unit(&u.id, &u.branch, Some(&scope_level), &mut municipal_exec_unit_ids);
            if u.unit_kind == "regulatory_agency" {
                regulator_ids_for_inertia.push(u.id.clone());
            }
            if u.unit_kind == "rights_or_policy_council" {
                has_sector_council = true;
            }
            let st = initial_target_status(&raci_role, u.can_receive_direct_dispatch, stage, 1);
            resolved.push(ResolvedTarget {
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
                resolved.push(leg);
            }
            let committees = select_legislative_committees_for_territory(
                conn,
                &ancestry,
                &scope_level,
                policy_domain_code,
                stage,
            )?;
            for comm in committees {
                resolved.push(comm);
            }
        }
    }

    // Include Conselhos Setoriais (CMS/CME/CMAS/CMDCA) in S1-S2 (unless excluded on TI)
    if !exclude_municipal_prefecture && !ancestry.is_empty() {
        let anc_ph = vec!["?"; ancestry.len()].join(",");
        let council_sql = format!(
            "SELECT DISTINCT u.id, u.name, u.branch, u.unit_kind, u.can_receive_direct_dispatch,
                    u.policy_domain_code, u.institution_taxonomy_code
             FROM authority_units u
             JOIN authority_territories at ON at.authority_unit_id = u.id
             WHERE at.territory_id IN ({anc_ph})
               AND u.unit_kind = 'rights_or_policy_council'
               AND u.scope_level IN ('sub_municipal', 'municipal', 'state', 'regional_sectoral')
               AND u.active = 1
             ORDER BY u.id ASC"
        );
        let mut cstmt = conn.prepare(&council_sql)?;
        let council_rows = cstmt
            .query_map(rusqlite::params_from_iter(ancestry.iter()), |r| {
                Ok(UnitRow {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    branch: r.get(2)?,
                    unit_kind: r.get(3)?,
                    can_receive_direct_dispatch: r.get::<_, i64>(4)? != 0,
                    policy_domain_code: r.get(5)?,
                    institution_taxonomy_code: r.get(6)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        for u in council_rows {
            if sector_council_matches_domain(
                &u.id,
                &u.name,
                u.institution_taxonomy_code.as_deref(),
                u.policy_domain_code.as_deref(),
                policy_domain_code,
            ) {
                has_sector_council = true;
                let st = initial_target_status("articulator_requester", u.can_receive_direct_dispatch, 1, 1);
                resolved.push(ResolvedTarget {
                    authority_unit_id: u.id,
                    authority_name: u.name,
                    branch: u.branch,
                    unit_kind: u.unit_kind,
                    mandate_id: None,
                    raci_role: String::from("articulator_requester"),
                    activation_stage: 1,
                    assignment_origin: String::from("matrix_rule"),
                    can_receive_direct_dispatch: u.can_receive_direct_dispatch,
                    status: String::from(st),
                    justification: String::from(
                        "Conselho Setorial (S1-S2) com cópia paralela e sem poder de veto (council_veto_prohibited).",
                    ),
                });
            }
        }
    }

    let regulatory_inertia_active =
        check_regulatory_inertia_sqlite(conn, &ancestry, &regulator_ids_for_inertia)?;
    let resolved = finalize_resolved_targets(
        resolved,
        exclude_municipal_prefecture,
        &exempt_unit_ids,
        &municipal_exec_unit_ids,
        regulatory_inertia_active,
        has_sector_council && regulatory_inertia_active,
    );

    if resolved.is_empty() {
        return Err(StoreError::BadRequest(format!(
            "Nenhuma autoridade encontrada pela Matriz 3D para ({policy_domain_code}, {demand_nature}, {federative_sphere}) em {territory_id}."
        )));
    }

    Ok(resolved)
}

#[cfg(feature = "sqlite")]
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

    let sig_row: Option<(i64, String)> = conn
        .query_row(
            "SELECT current_escalation_stage, territory_id FROM algedonic_signals WHERE id = ?1",
            [signal_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((current_stage, signal_territory_id)) = sig_row else {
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

    let ancestry = get_territory_ancestry(conn, &signal_territory_id)?;
    if !authority_covers_ancestry(conn, authority_unit_id, &ancestry)? {
        return Err(StoreError::Auth {
            status: 403,
            message: format!(
                "Autoridade {authority_unit_id} não cobre a jurisdição territorial de {signal_territory_id}."
            ),
        });
    }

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

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;

    #[test]
    fn phase1_anti_cycle_and_federative_only_raci_triggers_and_scope_guard() {
        let conn = crate::db::open_connection(std::path::Path::new(":memory:")).expect("mem");
        crate::db::init_schema(&conn).expect("schema");
        let now = "2026-01-01T00:00:00Z";

        conn.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at)
             VALUES ('ter_uf_pe', NULL, 'state', 'Pernambuco', '26', '{}', ?1)",
            params![now],
        )
        .expect("insert uf");
        conn.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at)
             VALUES ('ter_mun_recife', 'ter_uf_pe', 'municipality', 'Recife', '2611606', '{}', ?1)",
            params![now],
        )
        .expect("insert mun");
        conn.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at)
             VALUES ('ter_uf_ba', NULL, 'state', 'Bahia', '29', '{}', ?1)",
            params![now],
        )
        .expect("insert ba");
        conn.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at)
             VALUES ('ter_reg_macro_ne', NULL, 'macroregion', 'Nordeste', '2', '{}', ?1)",
            params![now],
        )
        .expect("insert macroregion");

        // 1. Self-parent cycle trigger blocked
        let self_parent_err = conn
            .execute(
                "UPDATE territories SET parent_id = 'ter_mun_recife' WHERE id = 'ter_mun_recife'",
                [],
            )
            .expect_err("self-parent must fail");
        assert!(self_parent_err.to_string().contains("cannot reference itself"));

        // 2. authority_territories analytical level blocked by trigger
        conn.execute(
            "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, official_channels_json, created_at)
             VALUES ('au_ba', 'TCE-BA', 'audit_and_control', 'audit_court', 'state', '{}', ?1)",
            params![now],
        )
        .expect("insert authority");
        let analytical_raci_err = conn
            .execute(
                "INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role)
                 VALUES ('au_ba', 'ter_reg_macro_ne', 'primary')",
                [],
            )
            .expect_err("analytical RACI binding must fail");
        assert!(analytical_raci_err
            .to_string()
            .contains("analytical/non-federative level"));

        // 3. add_co_responsible_authority rejects authority outside signal ancestry
        conn.execute(
            "INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role)
             VALUES ('au_ba', 'ter_uf_ba', 'primary')",
            [],
        )
        .expect("bind au_ba to BA");
        conn.execute(
            "INSERT OR IGNORE INTO policy_domains (code, popular_label, loa_function_code, loa_subfunction_codes, pilot_priority, description)
             VALUES ('saude', 'Saúde', '10', '301', 1, 'SUS')",
            [],
        )
        .expect("insert domain");
        conn.execute(
            "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, official_channels_json, created_at)
             VALUES ('au_pe', 'SES-PE', 'executive', 'secretariat_or_ministry', 'state', '{}', ?1)",
            params![now],
        )
        .expect("insert pe authority");
        conn.execute(
            "INSERT INTO algedonic_signals (id, protocol_code, territory_id, policy_domain_code, demand_nature, federative_sphere, primary_authority_unit_id, current_escalation_stage, severity, summary, reporter_pseudonym_hash, trust_tier, algedonic_score_x100, created_at, updated_at)
             VALUES ('sig_1', 'CAP-01', 'ter_mun_recife', 'saude', 'service_or_infrastructure_gap', 'state', 'au_pe', 1, 3, 'Falta de insumo na ubs local', 'anon_hash_1', 'logged', 300000, ?1, ?1)",
            params![now],
        )
        .expect("insert signal");

        conn.execute(
            "INSERT INTO community_orgs (id, name, territory_id, org_type, verification_status, created_at)
             VALUES ('org_local', 'Fórum Local', 'ter_mun_recife', 'associacao_comunitaria', 'verified', ?1)",
            params![now],
        )
        .expect("insert org");
        let scope_err = add_co_responsible_authority(
            &conn,
            "sig_1",
            "au_ba",
            "audit_control",
            1,
            "org_local",
            "Tentativa fora de jurisdição",
        )
        .expect_err("cross-state co-responsibility without coverage must fail");
        assert!(matches!(scope_err, StoreError::Auth { status: 403, .. }));
    }

    #[test]
    fn phase2_raci_concessions_tcm_vs_tce_ti_meshes_committees_councils_and_inertia() {
        use crate::db::{init_schema, open_connection};
        let conn = open_connection(std::path::Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("schema");
        let now = "2026-12-08T00:00:00Z";

        conn.execute_batch(
            "INSERT OR IGNORE INTO policy_domains (code, popular_label, loa_function_code, loa_subfunction_codes, pilot_priority, description) VALUES
                ('saude', 'Saúde', '10', '301', 1, 'SUS'),
                ('saneamento', 'Saneamento', '17', '512', 1, 'Água e esgoto');
             INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at) VALUES
                ('ter-br', NULL, 'country', 'Brasil', '0', '{}', '2026-12-08T00:00:00Z'),
                ('ter-sp', 'ter-br', 'state', 'São Paulo', '35', '{\"uf\":\"SP\"}', '2026-12-08T00:00:00Z'),
                ('ter-sp-cap', 'ter-sp', 'municipality', 'São Paulo', '3550308', '{\"uf\":\"SP\"}', '2026-12-08T00:00:00Z'),
                ('ter-sp-camp', 'ter-sp', 'municipality', 'Campinas', '3509502', '{\"uf\":\"SP\"}', '2026-12-08T00:00:00Z'),
                ('ter-ba', 'ter-br', 'state', 'Bahia', '29', '{\"uf\":\"BA\"}', '2026-12-08T00:00:00Z'),
                ('ter-ba-ssa', 'ter-ba', 'municipality', 'Salvador', '2927408', '{\"uf\":\"BA\"}', '2026-12-08T00:00:00Z'),
                ('ter-ba-ti', 'ter-ba-ssa', 'custom_zone', 'TI Tupinambá', NULL, '{\"ti\":true}', '2026-12-08T00:00:00Z');
             INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, sla_days, official_channels_json, policy_domain_code, institution_taxonomy_code, active, created_at) VALUES
                ('tce-sp', 'TCE-SP', 'audit_and_control', 'audit_court', 'state', 1, 30, '{}', NULL, 'tce', 1, '2026-12-08T00:00:00Z'),
                ('tcm-sp', 'TCM-SP', 'audit_and_control', 'audit_court', 'municipal', 1, 30, '{}', NULL, 'tcm', 1, '2026-12-08T00:00:00Z'),
                ('tce-ba', 'TCE-BA', 'audit_and_control', 'audit_court', 'state', 1, 30, '{}', NULL, 'tce', 1, '2026-12-08T00:00:00Z'),
                ('tcm-ba', 'TCM-BA', 'audit_and_control', 'audit_court', 'state', 1, 30, '{}', NULL, 'tcm', 1, '2026-12-08T00:00:00Z'),
                ('pref-camp', 'Prefeitura de Campinas', 'executive', 'executive_head', 'municipal', 1, 15, '{}', NULL, NULL, 1, '2026-12-08T00:00:00Z'),
                ('pref-ssa', 'Prefeitura de Salvador', 'executive', 'executive_head', 'municipal', 1, 15, '{}', NULL, NULL, 1, '2026-12-08T00:00:00Z'),
                ('arsesp', 'ARSESP', 'executive', 'regulatory_agency', 'state', 1, 15, '{}', 'saneamento', NULL, 1, '2026-12-08T00:00:00Z'),
                ('procon-camp', 'PROCON Campinas', 'audit_and_control', 'antitrust_or_consumer_body', 'municipal', 1, 15, '{}', NULL, NULL, 1, '2026-12-08T00:00:00Z'),
                ('cms-camp', 'CMS Campinas', 'participatory_council', 'rights_or_policy_council', 'municipal', 1, 15, '{}', 'saude', 'CMS', 1, '2026-12-08T00:00:00Z'),
                ('com-saude-camp', 'Comissão de Saúde da Câmara', 'legislative', 'legislative_committee', 'municipal', 1, 15, '{}', 'saude', NULL, 1, '2026-12-08T00:00:00Z'),
                ('parl-camp', 'Vereador Alpha', 'legislative', 'parliamentary_office', 'municipal', 1, 15, '{}', NULL, NULL, 1, '2026-12-08T00:00:00Z'),
                ('dsei-ba', 'DSEI Bahia / SESAI', 'executive', 'regional_sector_office', 'regional_sectoral', 1, 15, '{}', 'saude', NULL, 1, '2026-12-08T00:00:00Z'),
                ('funai-ba', 'FUNAI CR Bahia', 'executive', 'regional_sector_office', 'federal', 1, 15, '{}', NULL, NULL, 1, '2026-12-08T00:00:00Z'),
                ('mpf-ba', 'MPF Bahia', 'public_prosecutor', 'prosecutor_office', 'federal', 1, 15, '{}', NULL, NULL, 1, '2026-12-08T00:00:00Z');
             INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role) VALUES
                ('tce-sp', 'ter-sp', 'primary'),
                ('tcm-sp', 'ter-sp-cap', 'primary'),
                ('tcm-sp', 'ter-sp-camp', 'secondary'),
                ('tce-ba', 'ter-ba', 'primary'),
                ('tcm-ba', 'ter-ba', 'primary'),
                ('pref-camp', 'ter-sp-camp', 'primary'),
                ('pref-ssa', 'ter-ba-ssa', 'primary'),
                ('arsesp', 'ter-sp', 'primary'),
                ('procon-camp', 'ter-sp-camp', 'primary'),
                ('cms-camp', 'ter-sp-camp', 'primary'),
                ('com-saude-camp', 'ter-sp-camp', 'primary'),
                ('parl-camp', 'ter-sp-camp', 'primary'),
                ('dsei-ba', 'ter-ba', 'primary'),
                ('funai-ba', 'ter-br', 'primary'),
                ('mpf-ba', 'ter-br', 'primary');
             INSERT INTO mandates (id, authority_unit_id, holder_name, role_title, party_acronym, term_start, election_year, term_status, status, created_at) VALUES
                ('mand-camp-1', 'parl-camp', 'Vereador Alpha', 'Vereador', 'PT', '2025-01-01', 2024, 'in_office', 'active', '2026-12-08T00:00:00Z');
             INSERT INTO mandate_territory_votes (mandate_id, territory_id, election_year, nominal_votes, vote_share_ppm, source_name) VALUES
                ('mand-camp-1', 'ter-sp-camp', 2024, 15000, 35000, 'TSE');
             INSERT OR IGNORE INTO competence_routing_rules (id, policy_domain_code, demand_nature, federative_sphere, target_unit_kind, target_scope_level, raci_role, activation_stage, include_top_k_legislators, notes) VALUES
                ('p2-san-exec', 'saneamento', 'service_or_infrastructure_gap', 'municipal', 'executive_head', 'municipal', 'primary_executor', 1, 0, 'Executivo municipal'),
                ('p2-san-tc', 'saneamento', 'service_or_infrastructure_gap', 'municipal', 'audit_court', 'state', 'audit_control', 3, 0, 'Controle externo'),
                ('p2-sau-exec', 'saude', 'service_or_infrastructure_gap', 'municipal', 'executive_head', 'municipal', 'primary_executor', 1, 1, 'Executivo municipal + Top-K'),
                ('p2-sau-tc', 'saude', 'service_or_infrastructure_gap', 'municipal', 'audit_court', 'state', 'audit_control', 3, 0, 'Controle externo'),
                ('p2-sau-mpf', 'saude', 'service_or_infrastructure_gap', 'municipal', 'prosecutor_office', 'federal', 'legal_guarantor', 3, 0, 'MPF');
             INSERT INTO regulated_concessions (id, concession_code, concession_name, service_sector, policy_domain_code, operator_name, granting_authority_id, regulator_authority_id, consumer_authority_id, federative_sphere, status, source_name, updated_at) VALUES
                ('conc-sabesp-camp', 'CONC-SP-01', 'Concessão Saneamento Campinas', 'saneamento', 'saneamento', 'Sabesp Regional', 'pref-camp', 'arsesp', 'procon-camp', 'state', 'active', 'ARSESP', '2026-12-08T00:00:00Z');
             INSERT INTO municipality_concessions (concession_id, territory_id, policy_domain_code, effective_from, source_name) VALUES
                ('conc-sabesp-camp', 'ter-sp-camp', 'saneamento', '2024-01-01', 'ARSESP');
             INSERT INTO authority_jurisdiction_meshes (id, territory_id, mesh_kind, mesh_name, authority_unit_id, raci_role, policy_domain_code, excludes_municipal_prefecture, priority_order, source_name, created_at) VALUES
                ('mesh-ti-dsei', 'ter-ba-ti', 'dsei_sesai', 'DSEI Bahia', 'dsei-ba', 'primary_executor', 'saude', 1, 1, 'SESAI', '2026-12-08T00:00:00Z'),
                ('mesh-ti-funai', 'ter-ba-ti', 'terra_indigena', 'FUNAI Regional', 'funai-ba', 'articulator_requester', NULL, 1, 2, 'FUNAI', '2026-12-08T00:00:00Z');",
        )
        .expect("seed phase2 routing");

        // 1. TCM vs TCE rule: BA statewide prefers tcm-ba over tce-ba; Campinas (3509502 != 3550308) rejects tcm-sp!
        assert_eq!(expected_audit_court_code("BA", Some("2927408"), "municipal"), "TCM-BA");
        assert_eq!(expected_audit_court_code("SP", Some("3550308"), "municipal"), "TCM-SP");
        assert_eq!(expected_audit_court_code("SP", Some("3509502"), "municipal"), "TCE-SP");
        assert_eq!(expected_audit_court_code("RJ", Some("3304557"), "municipal"), "TCM-RJ");
        assert_eq!(expected_audit_court_code("RJ", Some("3303302"), "municipal"), "TCE-RJ");

        // 2. Concession service in Campinas: Single-Primary S1 + Reguladora + PROCON at S1, NO TCM-SP, YES TCE-SP
        let camp_san = resolve_matrix_targets(
            &conn,
            "ter-sp-camp",
            "saneamento",
            "service_or_infrastructure_gap",
            "municipal",
            None,
        )
        .expect("campinas sanitation");
        let s1_primaries: Vec<_> = camp_san
            .iter()
            .filter(|t| t.activation_stage == 1 && t.raci_role == "primary_executor")
            .collect();
        assert_eq!(s1_primaries.len(), 1, "Single-Primary S1 invariant");
        assert!(camp_san.iter().any(|t| t.authority_unit_id == "arsesp" && t.activation_stage == 1));
        assert!(camp_san.iter().any(|t| t.authority_unit_id == "procon-camp" && t.activation_stage == 1));
        assert!(camp_san.iter().any(|t| t.authority_unit_id == "tce-sp"));
        assert!(!camp_san.iter().any(|t| t.authority_unit_id == "tcm-sp"));

        // 3. Health in Campinas: Top-K legislator paired with legislative_committee + CMS council in S1-S2
        let camp_saude = resolve_matrix_targets(
            &conn,
            "ter-sp-camp",
            "saude",
            "service_or_infrastructure_gap",
            "municipal",
            None,
        )
        .expect("campinas saude");
        assert!(camp_saude.iter().any(|t| t.authority_unit_id == "parl-camp" && t.unit_kind == "parliamentary_office"));
        assert!(camp_saude.iter().any(|t| t.authority_unit_id == "com-saude-camp" && t.unit_kind == "legislative_committee"));
        assert!(camp_saude.iter().any(|t| t.authority_unit_id == "cms-camp" && t.activation_stage <= 2));

        // 4. Class (ii) TI mesh in Salvador: routes to DSEI/SESAI + FUNAI, NEVER pref-ssa
        let ti_targets = resolve_matrix_targets(
            &conn,
            "ter-ba-ti",
            "saude",
            "service_or_infrastructure_gap",
            "municipal",
            None,
        )
        .expect("ti targets");
        assert!(ti_targets.iter().any(|t| t.authority_unit_id == "dsei-ba"));
        assert!(ti_targets.iter().any(|t| t.authority_unit_id == "funai-ba"));
        assert!(!ti_targets.iter().any(|t| t.authority_unit_id == "pref-ssa"));
        assert!(ti_targets.iter().any(|t| t.authority_unit_id == "tcm-ba"));

        // 5. Regulatory inertia S1->S2/S3 parallel gate when >= 2 S3* findings exist
        conn.execute_batch(
            "INSERT INTO field_audits_s3star (id, territory_id, finding_status, summary, created_at) VALUES
                ('fa-1', 'ter-sp-camp', 'irregularity_found', 'Irregularidade 1', '2026-11-01T00:00:00Z'),
                ('fa-2', 'ter-sp-camp', 'access_denied', 'Acesso negado 2', '2026-11-02T00:00:00Z');",
        )
        .expect("seed inertia s3star");
        let camp_inertia = resolve_matrix_targets(
            &conn,
            "ter-sp-camp",
            "saneamento",
            "service_or_infrastructure_gap",
            "municipal",
            None,
        )
        .expect("campinas inertia");
        assert!(
            camp_inertia.iter().any(|t| {
                t.authority_unit_id == "tce-sp"
                    && t.status == "active"
                    && t.justification
                        .contains("Gate paralelo S1->S2/S3 por inércia regulatória")
            }),
            "S3* inertia must open parallel S2/S3 gate"
        );

        // 6. Cooptation bypass rule evaluation
        let no_div = evaluate_cooptation_bypass_rule(true, false, 1);
        assert!(no_div.council_veto_prohibited);
        assert!(no_div.parallel_s2_copy_from_t0);
        assert!(!no_div.elevate_to_state_mp_immediately);

        let bypass = evaluate_cooptation_bypass_rule(true, true, 1);
        assert!(bypass.council_veto_prohibited);
        assert!(bypass.parallel_s2_copy_from_t0);
        assert!(bypass.rubber_stamp_divergence);
        assert!(bypass.elevate_to_state_mp_immediately);
        let _ = now;
    }

    #[test]
    fn maps_tcdf_tcm_ba_go_pa_and_avoids_sp_rj_substring_false_positives() {
        assert_eq!(expected_audit_court_code("DF", Some("5300108"), "municipal"), "TCDF");
        assert_eq!(expected_audit_court_code("DF", Some("5300108"), "state"), "TCDF");
        assert_eq!(expected_audit_court_code("GO", Some("5208707"), "municipal"), "TCM-GO");
        assert_eq!(expected_audit_court_code("GO", Some("5208707"), "state"), "TCE-GO");
        assert_eq!(expected_audit_court_code("PA", Some("1501402"), "municipal"), "TCM-PA");
        assert_eq!(expected_audit_court_code("PA", Some("1501402"), "state"), "TCE-PA");
        assert_eq!(expected_audit_court_code("BA", Some("2927408"), "municipal"), "TCM-BA");
        assert_eq!(expected_audit_court_code("BA", Some("2927408"), "state"), "TCE-BA");
        // UF ausente usa fallback pelo prefixo IBGE-2
        assert_eq!(expected_audit_court_code("", Some("5300108"), "municipal"), "TCDF");
        assert_eq!(expected_audit_court_code("", Some("3550308"), "municipal"), "TCM-SP");
        assert_eq!(expected_audit_court_code("", Some("3509502"), "municipal"), "TCE-SP");

        // Substring "sp" / "rj" dentro de outros nomes não deve disparar falso positivo de TCM-SP/TCM-RJ
        assert!(!is_tcm_sp_unit("hospital-municipal", "Hospital Especializado"));
        assert!(is_tcm_sp_unit("tcm-sp", "TCM-SP"));
        assert!(!is_tcm_rj_unit("projeto-social", "Projeto Rio Claro"));
        assert!(is_tcm_rj_unit("tcm-rj", "TCM-RJ"));

        assert!(is_audit_court_unit_forbidden_for_municipality(
            "tce-df",
            "TCE-DF",
            "DF",
            Some("5300108")
        ));
        assert!(!is_audit_court_unit_forbidden_for_municipality(
            "tcdf",
            "Tribunal de Contas do Distrito Federal",
            "DF",
            Some("5300108")
        ));
        let go_units = vec![("tce-go", "TCE-GO"), ("tcm-go", "TCM-GO")];
        let go_mun = filter_audit_court_units(
            go_units.clone(),
            "GO",
            Some("5208707"),
            "municipal",
            |u| u.0,
            |u| u.1,
        );
        assert_eq!(go_mun, vec![("tcm-go", "TCM-GO")]);
        let go_state = filter_audit_court_units(
            go_units,
            "GO",
            Some("5208707"),
            "state",
            |u| u.0,
            |u| u.1,
        );
        assert_eq!(go_state, vec![("tce-go", "TCE-GO")]);
        assert!(is_audit_court_unit_forbidden_for_municipality(
            "tcm-sp",
            "TCM-SP",
            "SP",
            Some("3509502")
        ));
        assert!(!is_audit_court_unit_forbidden_for_municipality(
            "hosp-sp",
            "Hospital Municipal Especial",
            "SP",
            Some("3509502")
        ));
    }
}
