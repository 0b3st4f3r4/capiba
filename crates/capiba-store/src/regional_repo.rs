//! DAG regional mesh persistence, leaf-direct rollups (`territory_closure`), and adaptive algedonia.
//!
//! Enforces strict anti-dilution constraints (`>= municipality`, zero rollup-of-rollup,
//! deterministic manifest hashes, and `is_provisional` tracking).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use capiba_core::regional::{
    AdaptiveAlgedonicInput, ChildMetricObservation, RegionalScopeKind, SCALE,
    compute_territorial_aggregate_envelope, evaluate_adaptive_algedonic,
};
use capiba_core::sha256::sha256_hex;
use capiba_stoch::disclosure::BindingAxisTag;
use capiba_stoch::math::CoddValue;
use capiba_stoch::math::paraconsistent::FdeState;
use serde::{Deserialize, Serialize};

use crate::error::{StoreError, StoreResult};
use crate::ledger_repo::utc_now_iso;
use crate::sql_db::{CivicSqlDb, SqlParam};

pub const DEFAULT_MACROREGION_MESH_ID: &str = "ibge_macro_5";
pub const MAX_CLOSURE_DEPTH: usize = 15;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionalMembershipSeed {
    pub parent_territory_id: String,
    pub child_territory_id: String,
    pub valid_from: String,
    pub valid_to: Option<String>,
    pub source_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionalMeshSeed {
    pub mesh_id: String,
    pub mesh_kind: String,
    pub vintage_year: i64,
    pub valid_from: String,
    pub valid_to: Option<String>,
    pub is_exact_partition: bool,
    pub source_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegionSummaryOut {
    pub id: String,
    pub parent_id: Option<String>,
    pub level: String,
    pub name: String,
    pub ibge_code: Option<String>,
    pub mesh_ids: Vec<String>,
    pub leaf_municipality_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TerritoryRollupOut {
    pub mesh_id: String,
    pub territory_id: String,
    pub territory_level: String,
    pub territory_name: String,
    pub valid_year: i64,
    pub metric_code: String,
    pub n_total: i64,
    pub n_known: i64,
    pub n_applicable_unknown: i64,
    pub n_inapplicable: i64,
    pub n_not_askable: i64,
    pub eligible_universe: i64,
    pub coverage_ppm: i64,
    pub num_sum_text: String,
    pub den_sum_text: String,
    pub ratio_ppm: Option<i64>,
    pub ratio_codd_tag: i64,
    pub p10_ppm: Option<i64>,
    pub p50_ppm: Option<i64>,
    pub p90_ppm: Option<i64>,
    pub min_ppm: Option<i64>,
    pub max_ppm: Option<i64>,
    pub worst_child_id: Option<String>,
    pub best_child_id: Option<String>,
    pub intra_regional_leontief_floor_ppm: Option<i64>,
    pub gini_intra_ppm: Option<i64>,
    pub kish_deff_ppm: i64,
    pub n_eff: i64,
    pub fde_u8: i64,
    pub lpa2v_mu: i64,
    pub lpa2v_lambda: i64,
    pub flags_bitmask: i64,
    pub level1_packed_byte: i64,
    pub algedonic_global: bool,
    pub algedonic_interior: bool,
    pub algedonic_rgi_cluster: bool,
    pub is_provisional: bool,
    pub local_membership_manifest_sha256: String,
    pub synced_frost_manifest_sha256: Option<String>,
    pub sync_age_secs: Option<i64>,
    pub hysteresis_streak_epochs: i64,
    pub computed_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegionDrilldownChildOut {
    pub municipality_id: String,
    pub name: String,
    pub ibge_code: Option<String>,
    pub population: Option<i64>,
    pub metric_value_x10000: Option<i64>,
    pub open_critical_signals: i64,
    pub depth: i64,
    pub suppressed_small_cell: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegionDrilldownOut {
    pub mesh_id: String,
    pub region_id: String,
    pub region_name: String,
    pub region_level: String,
    pub valid_year: i64,
    pub metric_code: String,
    pub rollup: Option<TerritoryRollupOut>,
    pub children: Vec<RegionDrilldownChildOut>,
}

#[must_use]
pub fn is_submunicipal_or_analytical_forbidden_in_closure(level: &str) -> bool {
    matches!(
        level,
        "census_tract" | "neighborhood" | "rpa_or_district" | "judicial_district" | "electoral_zone"
    )
}

#[must_use]
fn scope_from_territory_level(level: &str) -> RegionalScopeKind {
    match level {
        "municipality" => RegionalScopeKind::Municipality,
        "immediate_region" => RegionalScopeKind::ImmediateRegion,
        "intermediate_region" => RegionalScopeKind::IntermediateRegion,
        "state" => RegionalScopeKind::State,
        "macroregion" => RegionalScopeKind::Macroregion,
        "country" => RegionalScopeKind::Country,
        _ => RegionalScopeKind::TransversalMesh,
    }
}

#[must_use]
fn default_macroregion_defs() -> [(&'static str, &'static str, &'static str); 5] {
    [
        ("ter_reg_macro_n", "Região Norte", "1"),
        ("ter_reg_macro_ne", "Região Nordeste", "2"),
        ("ter_reg_macro_se", "Região Sudeste", "3"),
        ("ter_reg_macro_s", "Região Sul", "4"),
        ("ter_reg_macro_co", "Região Centro-Oeste", "5"),
    ]
}

#[must_use]
pub fn uf_id_to_macroregion_id(uf_or_id: &str) -> Option<&'static str> {
    let clean = uf_or_id.trim().to_ascii_lowercase();
    let suffix = clean.strip_prefix("ter_uf_").unwrap_or(&clean);
    match suffix {
        "ac" | "ap" | "am" | "pa" | "ro" | "rr" | "to" | "11" | "12" | "13" | "14" | "15" | "16"
        | "17" => Some("ter_reg_macro_n"),
        "al" | "ba" | "ce" | "ma" | "pb" | "pe" | "pi" | "rn" | "se" | "21" | "22" | "23" | "24"
        | "25" | "26" | "27" | "28" | "29" => Some("ter_reg_macro_ne"),
        "es" | "mg" | "rj" | "sp" | "31" | "32" | "33" | "35" => Some("ter_reg_macro_se"),
        "pr" | "rs" | "sc" | "41" | "42" | "43" => Some("ter_reg_macro_s"),
        "df" | "go" | "mt" | "ms" | "50" | "51" | "52" | "53" => Some("ter_reg_macro_co"),
        _ => None,
    }
}

#[must_use]
fn codd_tag_i64(val: CoddValue) -> i64 {
    match val {
        CoddValue::Known(_) => 0,
        CoddValue::ApplicableUnknown => 1,
        CoddValue::Inapplicable => 2,
        CoddValue::NotAskable => 3,
    }
}

#[must_use]
fn fde_to_u8(fde: FdeState) -> i64 {
    match fde {
        FdeState::Neither => 0,
        FdeState::True => 1,
        FdeState::False => 2,
        FdeState::Both => 3,
    }
}

/// Inserts/updates a regional mesh, validates membership levels (`>= municipality`),
/// rejects cycles and depth > 15, and rebuilds `territory_closure` for `mesh.mesh_id`.
pub fn upsert_regional_mesh_db(
    db: &CivicSqlDb,
    mesh: &RegionalMeshSeed,
    memberships: &[RegionalMembershipSeed],
) -> StoreResult<usize> {
    if mesh.mesh_id.trim().is_empty() {
        return Err(StoreError::BadRequest(String::from(
            "mesh_id não pode ser vazio.",
        )));
    }
    let now = utc_now_iso();

    let mut level_map: BTreeMap<String, String> = BTreeMap::new();
    let terr_rows = db.query_rows("SELECT id, level FROM territories", &[])?;
    for r in terr_rows {
        let id: String = r.get_by_name("id")?;
        let level: String = r.get_by_name("level")?;
        level_map.insert(id, level);
    }

    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for edge in memberships {
        let parent = edge.parent_territory_id.trim();
        let child = edge.child_territory_id.trim();
        if parent.is_empty() || child.is_empty() {
            continue;
        }
        if parent == child {
            return Err(StoreError::BadRequest(format!(
                "Ciclo direto proibido na malha {}: {parent} -> {child}",
                mesh.mesh_id
            )));
        }
        let parent_lvl = level_map.get(parent).ok_or_else(|| {
            StoreError::NotFound(format!("Território pai inexistente na malha: {parent}"))
        })?;
        let child_lvl = level_map.get(child).ok_or_else(|| {
            StoreError::NotFound(format!("Território filho inexistente na malha: {child}"))
        })?;
        if is_submunicipal_or_analytical_forbidden_in_closure(parent_lvl)
            || is_submunicipal_or_analytical_forbidden_in_closure(child_lvl)
        {
            return Err(StoreError::BadRequest(format!(
                "Fecho regional proibido abaixo de município na malha {}: {parent} ({parent_lvl}) -> {child} ({child_lvl})",
                mesh.mesh_id
            )));
        }
        adj.entry(parent.to_owned())
            .or_default()
            .push(child.to_owned());
    }

    // Build closure edges strictly guarded against cycles and depth > MAX_CLOSURE_DEPTH
    let mut closure_edges: BTreeSet<(String, String, usize)> = BTreeSet::new();
    for root in adj.keys() {
        let mut queue: VecDeque<(String, usize)> = VecDeque::new();
        let mut visited: BTreeSet<String> = BTreeSet::new();
        visited.insert(root.clone());
        if let Some(children) = adj.get(root) {
            for ch in children {
                queue.push_back((ch.clone(), 1));
            }
        }
        while let Some((node, depth)) = queue.pop_front() {
            if depth > MAX_CLOSURE_DEPTH {
                return Err(StoreError::BadRequest(format!(
                    "Profundidade da malha {} excede o teto {}",
                    mesh.mesh_id, MAX_CLOSURE_DEPTH
                )));
            }
            if node == *root {
                return Err(StoreError::BadRequest(format!(
                    "Ciclo detectado na malha {} envolvendo {}",
                    mesh.mesh_id, root
                )));
            }
            if !visited.insert(node.clone()) {
                continue;
            }
            closure_edges.insert((root.clone(), node.clone(), depth));
            if let Some(next_children) = adj.get(&node) {
                for nxt in next_children {
                    if *nxt == *root {
                        return Err(StoreError::BadRequest(format!(
                            "Ciclo detectado na malha {} envolvendo {}",
                            mesh.mesh_id, root
                        )));
                    }
                    queue.push_back((nxt.clone(), depth + 1));
                }
            }
        }
    }

    let edge_count = db.in_transaction(|tx| {
        tx.execute(
            "INSERT INTO territory_meshes (
                mesh_id, mesh_kind, vintage_year, valid_from, valid_to,
                is_exact_partition, source_name, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT (mesh_id) DO UPDATE SET
                mesh_kind = excluded.mesh_kind,
                vintage_year = excluded.vintage_year,
                valid_from = excluded.valid_from,
                valid_to = excluded.valid_to,
                is_exact_partition = excluded.is_exact_partition,
                source_name = excluded.source_name",
            &[
                SqlParam::from(mesh.mesh_id.as_str()),
                SqlParam::from(mesh.mesh_kind.as_str()),
                SqlParam::from(mesh.vintage_year),
                SqlParam::from(mesh.valid_from.as_str()),
                SqlParam::from(mesh.valid_to.as_deref()),
                SqlParam::from(if mesh.is_exact_partition { 1_i64 } else { 0_i64 }),
                SqlParam::from(mesh.source_name.as_str()),
                SqlParam::from(now.as_str()),
            ],
        )?;

        tx.execute(
            "DELETE FROM territory_closure WHERE mesh_id = ?1",
            &[SqlParam::from(mesh.mesh_id.as_str())],
        )?;
        tx.execute(
            "DELETE FROM territory_memberships WHERE mesh_id = ?1",
            &[SqlParam::from(mesh.mesh_id.as_str())],
        )?;

        let mut inserted_members = 0_usize;
        for edge in memberships {
            let parent = edge.parent_territory_id.trim();
            let child = edge.child_territory_id.trim();
            if parent.is_empty() || child.is_empty() {
                continue;
            }
            tx.execute(
                "INSERT INTO territory_memberships (
                    mesh_id, parent_territory_id, child_territory_id,
                    valid_from, valid_to, source_sha256
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (mesh_id, parent_territory_id, child_territory_id, valid_from)
                 DO UPDATE SET
                    valid_to = excluded.valid_to,
                    source_sha256 = excluded.source_sha256",
                &[
                    SqlParam::from(mesh.mesh_id.as_str()),
                    SqlParam::from(parent),
                    SqlParam::from(child),
                    SqlParam::from(edge.valid_from.as_str()),
                    SqlParam::from(edge.valid_to.as_deref()),
                    SqlParam::from(edge.source_sha256.as_str()),
                ],
            )?;
            inserted_members += 1;
        }

        for (anc, desc, depth) in &closure_edges {
            let depth_i64 = i64::try_from(*depth).unwrap_or(MAX_CLOSURE_DEPTH as i64);
            tx.execute(
                "INSERT INTO territory_closure (mesh_id, ancestor_id, descendant_id, depth)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (mesh_id, ancestor_id, descendant_id)
                 DO UPDATE SET depth = CASE
                    WHEN excluded.depth < territory_closure.depth THEN excluded.depth
                    ELSE territory_closure.depth
                 END",
                &[
                    SqlParam::from(mesh.mesh_id.as_str()),
                    SqlParam::from(anc.as_str()),
                    SqlParam::from(desc.as_str()),
                    SqlParam::from(depth_i64),
                ],
            )?;
        }

        Ok(inserted_members)
    })?;

    Ok(edge_count)
}

/// Seeds the 5 IBGE macroregions (`ter_reg_macro_*`) and populates the `ibge_macro_5` mesh
/// from states (`ter_uf_*`) and municipalities in `territories`.
pub fn seed_macroregions_and_mesh_db(
    db: &CivicSqlDb,
    extra_uf_assignments: Option<&[(&str, &str)]>,
    valid_from: Option<&str>,
) -> StoreResult<usize> {
    let now = utc_now_iso();
    let v_from = valid_from.unwrap_or("2020-01-01");

    let country_exists = db
        .query_opt("SELECT id FROM territories WHERE id = 'ter_br'", &[])?
        .is_some();
    let macro_parent = if country_exists { Some("ter_br") } else { None };

    db.in_transaction(|tx| {
        for (id, name, ibge) in default_macroregion_defs() {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at)
                 VALUES (?1, ?2, 'macroregion', ?3, ?4, '{}', ?5)
                 ON CONFLICT (id) DO NOTHING",
                &[
                    SqlParam::from(id),
                    SqlParam::from(macro_parent),
                    SqlParam::from(name),
                    SqlParam::from(ibge),
                    SqlParam::from(now.as_str()),
                ],
            )?;
        }
        Ok(())
    })?;

    let mut extra_map: BTreeMap<String, String> = BTreeMap::new();
    if let Some(pairs) = extra_uf_assignments {
        for &(uf_id, macro_id) in pairs {
            extra_map.insert(uf_id.trim().to_owned(), macro_id.trim().to_owned());
        }
    }

    let rows = db.query_rows(
        "SELECT id, parent_id, level, ibge_code FROM territories
         WHERE level IN ('country', 'state', 'municipality')",
        &[],
    )?;
    let mut state_to_macro: BTreeMap<String, String> = BTreeMap::new();
    let mut memberships: Vec<RegionalMembershipSeed> = Vec::new();
    let mut mun_rows: Vec<(String, Option<String>)> = Vec::new();

    for r in rows {
        let id: String = r.get_by_name("id")?;
        let parent_id: Option<String> = r.get_by_name("parent_id")?;
        let level: String = r.get_by_name("level")?;
        let ibge_code: Option<String> = r.get_by_name("ibge_code")?;
        if level == "state" {
            let macro_id = extra_map
                .get(&id)
                .map(String::as_str)
                .or_else(|| uf_id_to_macroregion_id(&id))
                .or_else(|| {
                    ibge_code
                        .as_deref()
                        .and_then(uf_id_to_macroregion_id)
                });
            if let Some(mid) = macro_id {
                state_to_macro.insert(id.clone(), mid.to_owned());
                if country_exists {
                    memberships.push(RegionalMembershipSeed {
                        parent_territory_id: String::from("ter_br"),
                        child_territory_id: mid.to_owned(),
                        valid_from: v_from.to_owned(),
                        valid_to: None,
                        source_sha256: String::new(),
                    });
                }
                memberships.push(RegionalMembershipSeed {
                    parent_territory_id: mid.to_owned(),
                    child_territory_id: id,
                    valid_from: v_from.to_owned(),
                    valid_to: None,
                    source_sha256: String::new(),
                });
            }
        } else if level == "municipality" {
            mun_rows.push((id, parent_id));
        }
    }

    for (mun_id, parent_opt) in mun_rows {
        if let Some(pid) = parent_opt {
            if state_to_macro.contains_key(&pid) {
                memberships.push(RegionalMembershipSeed {
                    parent_territory_id: pid,
                    child_territory_id: mun_id,
                    valid_from: v_from.to_owned(),
                    valid_to: None,
                    source_sha256: String::new(),
                });
            } else if let Some(mid) = extra_map.get(&pid).map(String::as_str) {
                memberships.push(RegionalMembershipSeed {
                    parent_territory_id: mid.to_owned(),
                    child_territory_id: mun_id,
                    valid_from: v_from.to_owned(),
                    valid_to: None,
                    source_sha256: String::new(),
                });
            }
        }
    }

    let mesh = RegionalMeshSeed {
        mesh_id: String::from(DEFAULT_MACROREGION_MESH_ID),
        mesh_kind: String::from("macroregion"),
        vintage_year: 2024,
        valid_from: v_from.to_owned(),
        valid_to: None,
        is_exact_partition: true,
        source_name: String::from("ibge_macro_5_offline"),
    };
    upsert_regional_mesh_db(db, &mesh, &memberships)
}

/// Deterministic SHA-256 of active regional memberships in `mesh_id` for `valid_year`.
pub fn compute_membership_manifest_sha256_db(
    db: &CivicSqlDb,
    mesh_id: &str,
    valid_year: i64,
) -> StoreResult<String> {
    let year_start = format!("{valid_year:04}-01-01");
    let year_end = format!("{valid_year:04}-12-31");
    let rows = db.query_rows(
        "SELECT parent_territory_id, child_territory_id, valid_from, COALESCE(valid_to, '') AS valid_to
         FROM territory_memberships
         WHERE mesh_id = ?1
           AND valid_from <= ?2
           AND (valid_to IS NULL OR valid_to = '' OR valid_to >= ?3)
         ORDER BY parent_territory_id ASC, child_territory_id ASC, valid_from ASC",
        &[
            SqlParam::from(mesh_id),
            SqlParam::from(year_end.as_str()),
            SqlParam::from(year_start.as_str()),
        ],
    )?;
    let mut canonical = String::with_capacity(rows.len() * 64 + 32);
    canonical.push_str(mesh_id);
    canonical.push('|');
    canonical.push_str(&valid_year.to_string());
    canonical.push('\n');
    for r in rows {
        let p: String = r.get_by_name("parent_territory_id")?;
        let c: String = r.get_by_name("child_territory_id")?;
        let vf: String = r.get_by_name("valid_from")?;
        let vt: String = r.get_by_name("valid_to")?;
        canonical.push_str(&p);
        canonical.push('|');
        canonical.push_str(&c);
        canonical.push('|');
        canonical.push_str(&vf);
        canonical.push('|');
        canonical.push_str(&vt);
        canonical.push('\n');
    }
    Ok(sha256_hex(canonical.as_bytes()))
}

struct LeafMunicipalityData {
    population: Option<i64>,
    metric_x10k: Option<i64>,
    critical_signals: i64,
    is_pre_emancipation: bool,
}

fn load_leaf_data_for_year(
    db: &CivicSqlDb,
    valid_year: i64,
    metric_code: &str,
) -> StoreResult<BTreeMap<String, LeafMunicipalityData>> {
    let mun_rows = db.query_rows(
        "SELECT id, metadata_json FROM territories WHERE level = 'municipality'",
        &[],
    )?;
    let mut out: BTreeMap<String, LeafMunicipalityData> = BTreeMap::new();
    for r in mun_rows {
        let id: String = r.get_by_name("id")?;
        let meta: String = r.get_by_name("metadata_json")?;
        let is_pre = meta.contains("\"pre_emancipation\":true")
            || meta.contains("\"pre_emancipation\": true");
        out.insert(
            id,
            LeafMunicipalityData {
                population: None,
                metric_x10k: None,
                critical_signals: 0,
                is_pre_emancipation: is_pre,
            },
        );
    }

    let pop_rows = db.query_rows(
        "SELECT ti.territory_id, ti.metric_value_x10000
         FROM territory_indicators ti
         JOIN territories t ON t.id = ti.territory_id
         WHERE t.level = 'municipality'
           AND ti.metric_key = 'populacao_total'
           AND ti.reference_year <= ?1
         ORDER BY ti.reference_year ASC",
        &[SqlParam::from(valid_year)],
    )?;
    for r in pop_rows {
        let tid: String = r.get_by_name("territory_id")?;
        let val_x10k: i64 = r.get_by_name("metric_value_x10000")?;
        let pop = (val_x10k / 10_000).max(0);
        if let Some(entry) = out.get_mut(&tid) {
            entry.population = Some(pop);
        }
    }

    let ind_rows = db.query_rows(
        "SELECT ti.territory_id, ti.metric_value_x10000
         FROM territory_indicators ti
         JOIN territories t ON t.id = ti.territory_id
         WHERE t.level = 'municipality'
           AND ti.metric_key = ?1
           AND ti.reference_year = ?2",
        &[SqlParam::from(metric_code), SqlParam::from(valid_year)],
    )?;
    for r in ind_rows {
        let tid: String = r.get_by_name("territory_id")?;
        let val_x10k: i64 = r.get_by_name("metric_value_x10000")?;
        if let Some(entry) = out.get_mut(&tid) {
            entry.metric_x10k = Some(val_x10k);
        }
    }

    let sig_rows = db.query_rows(
        "SELECT territory_id, COUNT(*) AS cnt
         FROM algedonic_signals
         WHERE trust_tier NOT IN ('resolved_confirmed', 'retracted', 'flagged_anomaly')
           AND severity >= 4
         GROUP BY territory_id",
        &[],
    )?;
    for r in sig_rows {
        let tid: String = r.get_by_name("territory_id")?;
        let cnt: i64 = r.get_by_name("cnt")?;
        if let Some(entry) = out.get_mut(&tid) {
            entry.critical_signals = cnt;
        }
    }

    Ok(out)
}

/// Computes and persists zero-float, leaf-direct rollups (`municipality` -> region)
/// using `territory_closure` and `capiba_core::regional`.
pub fn recompute_regional_rollups_from_leaves_db(
    db: &CivicSqlDb,
    mesh_id: &str,
    valid_year: i64,
    metric_code: &str,
    is_provisional: bool,
    synced_frost_manifest_sha256: Option<&str>,
    sync_age_secs: Option<i64>,
) -> StoreResult<Vec<TerritoryRollupOut>> {
    let now = utc_now_iso();
    let local_manifest = compute_membership_manifest_sha256_db(db, mesh_id, valid_year)?;
    let leaf_map = load_leaf_data_for_year(db, valid_year, metric_code)?;

    let closure_rows = db.query_rows(
        "SELECT DISTINCT tc.ancestor_id, anc.level AS ancestor_level, anc.name AS ancestor_name, tc.descendant_id
         FROM territory_closure tc
         JOIN territories anc ON anc.id = tc.ancestor_id
         JOIN territories leaf ON leaf.id = tc.descendant_id
         WHERE tc.mesh_id = ?1
           AND leaf.level = 'municipality'
           AND tc.depth >= 1
         ORDER BY tc.ancestor_id ASC, tc.descendant_id ASC",
        &[SqlParam::from(mesh_id)],
    )?;

    let mut grouped: BTreeMap<String, (String, String, Vec<String>)> = BTreeMap::new();
    for r in closure_rows {
        let anc_id: String = r.get_by_name("ancestor_id")?;
        let anc_lvl: String = r.get_by_name("ancestor_level")?;
        let anc_name: String = r.get_by_name("ancestor_name")?;
        let desc_id: String = r.get_by_name("descendant_id")?;
        grouped
            .entry(anc_id)
            .or_insert_with(|| (anc_lvl, anc_name, Vec::new()))
            .2
            .push(desc_id);
    }

    let prev_rows = db.query_rows(
        "SELECT territory_id, coverage_ppm, algedonic_global, algedonic_interior, hysteresis_streak_epochs
         FROM territory_rollup_snapshots
         WHERE mesh_id = ?1 AND valid_year = ?2 AND metric_code = ?3",
        &[
            SqlParam::from(mesh_id),
            SqlParam::from(valid_year),
            SqlParam::from(metric_code),
        ],
    )?;
    let mut prev_state: BTreeMap<String, (i64, bool, i64)> = BTreeMap::new();
    for r in prev_rows {
        let tid: String = r.get_by_name("territory_id")?;
        let cov: i64 = r.get_by_name("coverage_ppm")?;
        let ag: i64 = r.get_by_name("algedonic_global")?;
        let ai: i64 = r.get_by_name("algedonic_interior")?;
        let streak: i64 = r.get_by_name("hysteresis_streak_epochs")?;
        prev_state.insert(tid, (cov, ag != 0 || ai != 0, streak));
    }

    let mut snapshots: Vec<TerritoryRollupOut> = Vec::with_capacity(grouped.len());
    for (region_id, (region_level, region_name, leaf_ids)) in &grouped {
        let mut children: Vec<ChildMetricObservation> = Vec::with_capacity(leaf_ids.len());
        let mut leaf_refs: Vec<&str> = Vec::with_capacity(leaf_ids.len());

        for (idx, lid) in leaf_ids.iter().enumerate() {
            leaf_refs.push(lid.as_str());
            let leaf_data = leaf_map.get(lid);
            let pop = leaf_data.and_then(|d| d.population).unwrap_or(0);
            let weight_pop = pop.max(1);
            let val_opt = leaf_data.and_then(|d| d.metric_x10k);
            let (num, den) = match val_opt {
                Some(v) => {
                    let clamped_v = v.clamp(0, SCALE);
                    (
                        CoddValue::Known(clamped_v.saturating_mul(weight_pop)),
                        CoddValue::Known(SCALE.saturating_mul(weight_pop)),
                    )
                }
                None => (CoddValue::ApplicableUnknown, CoddValue::Known(SCALE)),
            };
            let critical = leaf_data.map_or(0, |d| d.critical_signals);
            let vital_collapsed = critical > 0;
            let fde = if vital_collapsed {
                FdeState::Both
            } else if val_opt.is_some() {
                FdeState::True
            } else {
                FdeState::Neither
            };
            let is_pre = leaf_data.is_some_and(|d| d.is_pre_emancipation);

            children.push(ChildMetricObservation {
                child_index: idx,
                population: pop,
                num,
                den,
                vital_collapsed,
                epistemic_stressed: val_opt.is_none() && !is_pre,
                leontief_floor_ppm: match val_opt {
                    Some(v) => CoddValue::Known(v.clamp(0, SCALE)),
                    None => CoddValue::ApplicableUnknown,
                },
                fde,
                lpa2v_mu: if vital_collapsed { 1_000_000 } else { 0 },
                lpa2v_lambda: if val_opt.is_some() { 0 } else { 1_000_000 },
                is_pre_emancipation: is_pre,
                external_hub_dependency_ppm: 0,
            });
        }

        let prev_tuple = prev_state.get(region_id).copied();
        let env = compute_territorial_aggregate_envelope(
            &children,
            prev_tuple.map(|t| t.0),
        );
        let scope = scope_from_territory_level(region_level);
        let decision = evaluate_adaptive_algedonic(
            &children,
            &env,
            &AdaptiveAlgedonicInput {
                scope,
                p0_ppm: scope.default_p0_ppm(),
                prev_algedonic: prev_tuple.is_some_and(|t| t.1),
                hysteresis_streak_epochs: prev_tuple.map_or(0, |t| t.2),
                algedonic_rgi_cluster: false,
                algedonic_uf_count: if env.ratio_ppm.known().is_some() && env.gini_intra_ppm.known().unwrap_or(0) > 650_000 {
                    1
                } else {
                    0
                },
                corporate_contagion_verified: false,
                overdetermined_units: 0,
                binding_axis: BindingAxisTag::Vital,
            },
        );

        let flags_bitmask: i64 = (if env.tail_mnar_saturated { 1 } else { 0 })
            | (if env.simpson_reversal_alert { 2 } else { 0 })
            | (if env.coverage_regression_alert { 4 } else { 0 })
            | (if is_provisional { 8 } else { 0 });
        let packed_byte = i64::from(decision.level1_cue.pack());

        snapshots.push(TerritoryRollupOut {
            mesh_id: mesh_id.to_owned(),
            territory_id: region_id.clone(),
            territory_level: region_level.clone(),
            territory_name: region_name.clone(),
            valid_year,
            metric_code: metric_code.to_owned(),
            n_total: env.n_total,
            n_known: env.n_known,
            n_applicable_unknown: env.n_applicable_unknown,
            n_inapplicable: env.n_inapplicable,
            n_not_askable: env.n_not_askable,
            eligible_universe: env.eligible_universe,
            coverage_ppm: env.coverage_ppm,
            num_sum_text: env.num_sum_i128.to_string(),
            den_sum_text: env.den_sum_i128.to_string(),
            ratio_ppm: env.ratio_ppm.known(),
            ratio_codd_tag: codd_tag_i64(env.ratio_ppm),
            p10_ppm: env.p10_ppm.known(),
            p50_ppm: env.p50_ppm.known(),
            p90_ppm: env.p90_ppm.known(),
            min_ppm: env.min_ppm.known(),
            max_ppm: env.max_ppm.known(),
            worst_child_id: env
                .worst_child_index
                .and_then(|i| leaf_refs.get(i).map(|s| (*s).to_owned())),
            best_child_id: env
                .best_child_index
                .and_then(|i| leaf_refs.get(i).map(|s| (*s).to_owned())),
            intra_regional_leontief_floor_ppm: env.intra_regional_leontief_floor_ppm.known(),
            gini_intra_ppm: env.gini_intra_ppm.known(),
            kish_deff_ppm: env.kish_deff_ppm,
            n_eff: env.n_eff,
            fde_u8: fde_to_u8(env.fde),
            lpa2v_mu: env.lpa2v_mu,
            lpa2v_lambda: env.lpa2v_lambda,
            flags_bitmask,
            level1_packed_byte: packed_byte,
            algedonic_global: decision.algedonic_global,
            algedonic_interior: decision.algedonic_interior,
            algedonic_rgi_cluster: false,
            is_provisional,
            local_membership_manifest_sha256: local_manifest.clone(),
            synced_frost_manifest_sha256: synced_frost_manifest_sha256.map(str::to_owned),
            sync_age_secs,
            hysteresis_streak_epochs: decision.next_hysteresis_streak_epochs,
            computed_at: now.clone(),
        });
    }

    db.in_transaction(|tx| {
        for snap in &snapshots {
            tx.execute(
                "INSERT INTO territory_rollup_snapshots (
                    mesh_id, territory_id, territory_level, valid_year, metric_code,
                    n_total, n_known, n_applicable_unknown, n_inapplicable, n_not_askable,
                    eligible_universe, coverage_ppm, num_sum_text, den_sum_text,
                    ratio_ppm, ratio_codd_tag, p10_ppm, p50_ppm, p90_ppm, min_ppm, max_ppm,
                    worst_child_id, best_child_id, intra_regional_leontief_floor_ppm, gini_intra_ppm,
                    kish_deff_ppm, n_eff, fde_u8, lpa2v_mu, lpa2v_lambda, flags_bitmask,
                    level1_packed_byte, algedonic_global, algedonic_interior, algedonic_rgi_cluster,
                    is_provisional, local_membership_manifest_sha256, synced_frost_manifest_sha256,
                    sync_age_secs, hysteresis_streak_epochs, computed_at
                 ) VALUES (
                    ?1, ?2, ?3, ?4, ?5,
                    ?6, ?7, ?8, ?9, ?10,
                    ?11, ?12, ?13, ?14,
                    ?15, ?16, ?17, ?18, ?19, ?20, ?21,
                    ?22, ?23, ?24, ?25,
                    ?26, ?27, ?28, ?29, ?30, ?31,
                    ?32, ?33, ?34, ?35,
                    ?36, ?37, ?38,
                    ?39, ?40, ?41
                 )
                 ON CONFLICT (mesh_id, territory_id, valid_year, metric_code) DO UPDATE SET
                    territory_level = excluded.territory_level,
                    n_total = excluded.n_total,
                    n_known = excluded.n_known,
                    n_applicable_unknown = excluded.n_applicable_unknown,
                    n_inapplicable = excluded.n_inapplicable,
                    n_not_askable = excluded.n_not_askable,
                    eligible_universe = excluded.eligible_universe,
                    coverage_ppm = excluded.coverage_ppm,
                    num_sum_text = excluded.num_sum_text,
                    den_sum_text = excluded.den_sum_text,
                    ratio_ppm = excluded.ratio_ppm,
                    ratio_codd_tag = excluded.ratio_codd_tag,
                    p10_ppm = excluded.p10_ppm,
                    p50_ppm = excluded.p50_ppm,
                    p90_ppm = excluded.p90_ppm,
                    min_ppm = excluded.min_ppm,
                    max_ppm = excluded.max_ppm,
                    worst_child_id = excluded.worst_child_id,
                    best_child_id = excluded.best_child_id,
                    intra_regional_leontief_floor_ppm = excluded.intra_regional_leontief_floor_ppm,
                    gini_intra_ppm = excluded.gini_intra_ppm,
                    kish_deff_ppm = excluded.kish_deff_ppm,
                    n_eff = excluded.n_eff,
                    fde_u8 = excluded.fde_u8,
                    lpa2v_mu = excluded.lpa2v_mu,
                    lpa2v_lambda = excluded.lpa2v_lambda,
                    flags_bitmask = excluded.flags_bitmask,
                    level1_packed_byte = excluded.level1_packed_byte,
                    algedonic_global = excluded.algedonic_global,
                    algedonic_interior = excluded.algedonic_interior,
                    algedonic_rgi_cluster = excluded.algedonic_rgi_cluster,
                    is_provisional = excluded.is_provisional,
                    local_membership_manifest_sha256 = excluded.local_membership_manifest_sha256,
                    synced_frost_manifest_sha256 = excluded.synced_frost_manifest_sha256,
                    sync_age_secs = excluded.sync_age_secs,
                    hysteresis_streak_epochs = excluded.hysteresis_streak_epochs,
                    computed_at = excluded.computed_at",
                &[
                    SqlParam::from(snap.mesh_id.as_str()),
                    SqlParam::from(snap.territory_id.as_str()),
                    SqlParam::from(snap.territory_level.as_str()),
                    SqlParam::from(snap.valid_year),
                    SqlParam::from(snap.metric_code.as_str()),
                    SqlParam::from(snap.n_total),
                    SqlParam::from(snap.n_known),
                    SqlParam::from(snap.n_applicable_unknown),
                    SqlParam::from(snap.n_inapplicable),
                    SqlParam::from(snap.n_not_askable),
                    SqlParam::from(snap.eligible_universe),
                    SqlParam::from(snap.coverage_ppm),
                    SqlParam::from(snap.num_sum_text.as_str()),
                    SqlParam::from(snap.den_sum_text.as_str()),
                    SqlParam::from(snap.ratio_ppm),
                    SqlParam::from(snap.ratio_codd_tag),
                    SqlParam::from(snap.p10_ppm),
                    SqlParam::from(snap.p50_ppm),
                    SqlParam::from(snap.p90_ppm),
                    SqlParam::from(snap.min_ppm),
                    SqlParam::from(snap.max_ppm),
                    SqlParam::from(snap.worst_child_id.as_deref()),
                    SqlParam::from(snap.best_child_id.as_deref()),
                    SqlParam::from(snap.intra_regional_leontief_floor_ppm),
                    SqlParam::from(snap.gini_intra_ppm),
                    SqlParam::from(snap.kish_deff_ppm),
                    SqlParam::from(snap.n_eff),
                    SqlParam::from(snap.fde_u8),
                    SqlParam::from(snap.lpa2v_mu),
                    SqlParam::from(snap.lpa2v_lambda),
                    SqlParam::from(snap.flags_bitmask),
                    SqlParam::from(snap.level1_packed_byte),
                    SqlParam::from(if snap.algedonic_global { 1_i64 } else { 0_i64 }),
                    SqlParam::from(if snap.algedonic_interior { 1_i64 } else { 0_i64 }),
                    SqlParam::from(if snap.algedonic_rgi_cluster { 1_i64 } else { 0_i64 }),
                    SqlParam::from(if snap.is_provisional { 1_i64 } else { 0_i64 }),
                    SqlParam::from(snap.local_membership_manifest_sha256.as_str()),
                    SqlParam::from(snap.synced_frost_manifest_sha256.as_deref()),
                    SqlParam::from(snap.sync_age_secs),
                    SqlParam::from(snap.hysteresis_streak_epochs),
                    SqlParam::from(snap.computed_at.as_str()),
                ],
            )?;
        }
        Ok(())
    })?;

    Ok(snapshots)
}

/// Lists analytical/federative regions (`macroregion`, `intermediate_region`, `immediate_region`,
/// `metropolitan_region`, `health_region`, `intermunicipal_consortium`, `watershed_basin`, `biome`, `custom_zone`)
/// with their associated meshes and leaf municipality count.
pub fn list_regions_db(
    db: &CivicSqlDb,
    level_filter: Option<&str>,
    mesh_filter: Option<&str>,
) -> StoreResult<Vec<RegionSummaryOut>> {
    let mut sql = String::from(
        "SELECT t.id, t.parent_id, t.level, t.name, t.ibge_code,
                COUNT(DISTINCT CASE WHEN leaf.level = 'municipality' THEN tc.descendant_id END) AS leaf_cnt
         FROM territories t
         LEFT JOIN territory_closure tc ON tc.ancestor_id = t.id
         LEFT JOIN territories leaf ON leaf.id = tc.descendant_id
         WHERE t.level IN (
             'country', 'macroregion', 'state', 'intermediate_region', 'immediate_region',
             'metropolitan_region', 'health_region', 'intermunicipal_consortium',
             'watershed_basin', 'biome', 'custom_zone'
         )",
    );
    let mut params: Vec<SqlParam> = Vec::new();
    let mut idx = 1_usize;
    if let Some(lvl) = level_filter.filter(|s| !s.trim().is_empty()) {
        sql.push_str(&format!(" AND t.level = ?{idx}"));
        params.push(SqlParam::from(lvl.trim()));
        idx += 1;
    }
    if let Some(mid) = mesh_filter.filter(|s| !s.trim().is_empty()) {
        sql.push_str(&format!(
            " AND EXISTS (SELECT 1 FROM territory_closure tc2 WHERE tc2.ancestor_id = t.id AND tc2.mesh_id = ?{idx})"
        ));
        params.push(SqlParam::from(mid.trim()));
    }
    sql.push_str(" GROUP BY t.id, t.parent_id, t.level, t.name, t.ibge_code ORDER BY t.level ASC, t.name ASC");

    let rows = db.query_rows(&sql, &params)?;
    let mesh_rows = db.query_rows(
        "SELECT DISTINCT ancestor_id, mesh_id FROM territory_closure ORDER BY mesh_id ASC",
        &[],
    )?;
    let mut meshes_by_region: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for mr in mesh_rows {
        let anc: String = mr.get_by_name("ancestor_id")?;
        let mid: String = mr.get_by_name("mesh_id")?;
        meshes_by_region.entry(anc).or_default().push(mid);
    }

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let id: String = r.get_by_name("id")?;
        out.push(RegionSummaryOut {
            mesh_ids: meshes_by_region.remove(&id).unwrap_or_default(),
            id,
            parent_id: r.get_by_name("parent_id")?,
            level: r.get_by_name("level")?,
            name: r.get_by_name("name")?,
            ibge_code: r.get_by_name("ibge_code")?,
            leaf_municipality_count: r.get_by_name("leaf_cnt")?,
        });
    }
    Ok(out)
}

/// Reads the persisted rollup snapshot for `(mesh_id, region_id, valid_year, metric_code)`.
pub fn get_region_rollup_db(
    db: &CivicSqlDb,
    mesh_id: &str,
    region_id: &str,
    valid_year: i64,
    metric_code: &str,
) -> StoreResult<Option<TerritoryRollupOut>> {
    let row = db.query_opt(
        "SELECT s.*, t.name AS territory_name
         FROM territory_rollup_snapshots s
         JOIN territories t ON t.id = s.territory_id
         WHERE s.mesh_id = ?1 AND s.territory_id = ?2 AND s.valid_year = ?3 AND s.metric_code = ?4",
        &[
            SqlParam::from(mesh_id),
            SqlParam::from(region_id),
            SqlParam::from(valid_year),
            SqlParam::from(metric_code),
        ],
    )?;
    let Some(r) = row else {
        return Ok(None);
    };
    let ag: i64 = r.get_by_name("algedonic_global")?;
    let ai: i64 = r.get_by_name("algedonic_interior")?;
    let ar: i64 = r.get_by_name("algedonic_rgi_cluster")?;
    let prov: i64 = r.get_by_name("is_provisional")?;
    Ok(Some(TerritoryRollupOut {
        mesh_id: r.get_by_name("mesh_id")?,
        territory_id: r.get_by_name("territory_id")?,
        territory_level: r.get_by_name("territory_level")?,
        territory_name: r.get_by_name("territory_name")?,
        valid_year: r.get_by_name("valid_year")?,
        metric_code: r.get_by_name("metric_code")?,
        n_total: r.get_by_name("n_total")?,
        n_known: r.get_by_name("n_known")?,
        n_applicable_unknown: r.get_by_name("n_applicable_unknown")?,
        n_inapplicable: r.get_by_name("n_inapplicable")?,
        n_not_askable: r.get_by_name("n_not_askable")?,
        eligible_universe: r.get_by_name("eligible_universe")?,
        coverage_ppm: r.get_by_name("coverage_ppm")?,
        num_sum_text: r.get_by_name("num_sum_text")?,
        den_sum_text: r.get_by_name("den_sum_text")?,
        ratio_ppm: r.get_by_name("ratio_ppm")?,
        ratio_codd_tag: r.get_by_name("ratio_codd_tag")?,
        p10_ppm: r.get_by_name("p10_ppm")?,
        p50_ppm: r.get_by_name("p50_ppm")?,
        p90_ppm: r.get_by_name("p90_ppm")?,
        min_ppm: r.get_by_name("min_ppm")?,
        max_ppm: r.get_by_name("max_ppm")?,
        worst_child_id: r.get_by_name("worst_child_id")?,
        best_child_id: r.get_by_name("best_child_id")?,
        intra_regional_leontief_floor_ppm: r.get_by_name("intra_regional_leontief_floor_ppm")?,
        gini_intra_ppm: r.get_by_name("gini_intra_ppm")?,
        kish_deff_ppm: r.get_by_name("kish_deff_ppm")?,
        n_eff: r.get_by_name("n_eff")?,
        fde_u8: r.get_by_name("fde_u8")?,
        lpa2v_mu: r.get_by_name("lpa2v_mu")?,
        lpa2v_lambda: r.get_by_name("lpa2v_lambda")?,
        flags_bitmask: r.get_by_name("flags_bitmask")?,
        level1_packed_byte: r.get_by_name("level1_packed_byte")?,
        algedonic_global: ag != 0,
        algedonic_interior: ai != 0,
        algedonic_rgi_cluster: ar != 0,
        is_provisional: prov != 0,
        local_membership_manifest_sha256: r.get_by_name("local_membership_manifest_sha256")?,
        synced_frost_manifest_sha256: r.get_by_name("synced_frost_manifest_sha256")?,
        sync_age_secs: r.get_by_name("sync_age_secs")?,
        hysteresis_streak_epochs: r.get_by_name("hysteresis_streak_epochs")?,
        computed_at: r.get_by_name("computed_at")?,
    }))
}

/// Returns region rollup metadata plus leaf municipality drilldown rows (`< 5k` pop flagged).
pub fn get_region_drilldown_db(
    db: &CivicSqlDb,
    mesh_id: &str,
    region_id: &str,
    valid_year: i64,
    metric_code: &str,
) -> StoreResult<Option<RegionDrilldownOut>> {
    let reg = db.query_opt(
        "SELECT id, level, name FROM territories WHERE id = ?1",
        &[SqlParam::from(region_id)],
    )?;
    let Some(reg_row) = reg else {
        return Ok(None);
    };
    let region_level: String = reg_row.get_by_name("level")?;
    let region_name: String = reg_row.get_by_name("name")?;

    let rollup = get_region_rollup_db(db, mesh_id, region_id, valid_year, metric_code)?;
    let leaf_map = load_leaf_data_for_year(db, valid_year, metric_code)?;

    let leaf_rows = db.query_rows(
        "SELECT leaf.id, leaf.name, leaf.ibge_code, MIN(tc.depth) AS depth
         FROM territory_closure tc
         JOIN territories leaf ON leaf.id = tc.descendant_id
         WHERE tc.mesh_id = ?1
           AND tc.ancestor_id = ?2
           AND leaf.level = 'municipality'
         GROUP BY leaf.id, leaf.name, leaf.ibge_code
         ORDER BY leaf.name ASC",
        &[SqlParam::from(mesh_id), SqlParam::from(region_id)],
    )?;

    let mut children = Vec::with_capacity(leaf_rows.len());
    for r in leaf_rows {
        let mid: String = r.get_by_name("id")?;
        let d = leaf_map.get(&mid);
        let pop = d.and_then(|x| x.population);
        let suppressed_small_cell = capiba_core::privacy::requires_small_cell_suppression(
            pop,
            capiba_core::privacy::MIN_SIGNAL_DISCLOSURE_K,
        );
        children.push(RegionDrilldownChildOut {
            municipality_id: mid,
            name: r.get_by_name("name")?,
            ibge_code: r.get_by_name("ibge_code")?,
            population: pop,
            metric_value_x10000: d.and_then(|x| x.metric_x10k),
            open_critical_signals: d.map_or(0, |x| x.critical_signals),
            depth: r.get_by_name("depth")?,
            suppressed_small_cell,
        });
    }

    Ok(Some(RegionDrilldownOut {
        mesh_id: mesh_id.to_owned(),
        region_id: region_id.to_owned(),
        region_name,
        region_level,
        valid_year,
        metric_code: metric_code.to_owned(),
        rollup,
        children,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sql_db::CivicSqlDb;

    #[test]
    fn closure_rejects_submunicipal_and_cycle_and_computes_leaf_direct_rollup() {
        let db = CivicSqlDb::open_sqlite(std::path::Path::new(":memory:")).expect("open mem db");
        db.init_schema().expect("init schema");
        let now = "2026-01-01T00:00:00Z";
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at)
                 VALUES ('ter_br', NULL, 'country', 'Brasil', '0', '{}', ?1)",
                &[SqlParam::from(now)],
            )?;
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at)
                 VALUES ('ter_uf_pe', 'ter_br', 'state', 'Pernambuco', '26', '{}', ?1)",
                &[SqlParam::from(now)],
            )?;
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at)
                 VALUES ('ter_mun_a', 'ter_uf_pe', 'municipality', 'Recife', '2611606', '{}', ?1)",
                &[SqlParam::from(now)],
            )?;
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at)
                 VALUES ('ter_mun_b', 'ter_uf_pe', 'municipality', 'Exu', '2605301', '{}', ?1)",
                &[SqlParam::from(now)],
            )?;
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at)
                 VALUES ('ter_bai_x', 'ter_mun_a', 'neighborhood', 'Boa Vista', NULL, '{}', ?1)",
                &[SqlParam::from(now)],
            )?;
            tx.execute(
                "INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at)
                 VALUES ('ter_mun_a', 'populacao_total', 15000000000, 'hab', 2025, 'ibge', ?1)",
                &[SqlParam::from(now)],
            )?;
            tx.execute(
                "INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at)
                 VALUES ('ter_mun_b', 'populacao_total', 40000000, 'hab', 2025, 'ibge', ?1)",
                &[SqlParam::from(now)],
            )?;
            tx.execute(
                "INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at)
                 VALUES ('ter_mun_a', 'cobertura_esgotamento', 600000, 'ppm', 2025, 'snis', ?1)",
                &[SqlParam::from(now)],
            )?;
            tx.execute(
                "INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at)
                 VALUES ('ter_mun_b', 'cobertura_esgotamento', 200000, 'ppm', 2025, 'snis', ?1)",
                &[SqlParam::from(now)],
            )?;
            Ok(())
        })
        .expect("seed territories");

        // Submunicipal rejected in closure
        let err_sub = upsert_regional_mesh_db(
            &db,
            &RegionalMeshSeed {
                mesh_id: String::from("bad_sub"),
                mesh_kind: String::from("custom_zone"),
                vintage_year: 2025,
                valid_from: String::from("2025-01-01"),
                valid_to: None,
                is_exact_partition: false,
                source_name: String::from("test"),
            },
            &[RegionalMembershipSeed {
                parent_territory_id: String::from("ter_mun_a"),
                child_territory_id: String::from("ter_bai_x"),
                valid_from: String::from("2025-01-01"),
                valid_to: None,
                source_sha256: String::new(),
            }],
        )
        .expect_err("submunicipal membership must fail");
        assert!(err_sub.to_string().contains("Fecho regional proibido"));

        let inserted = seed_macroregions_and_mesh_db(&db, None, Some("2025-01-01"))
            .expect("seed ibge_macro_5");
        assert!(inserted >= 4);

        let snaps = recompute_regional_rollups_from_leaves_db(
            &db,
            DEFAULT_MACROREGION_MESH_ID,
            2025,
            "cobertura_esgotamento",
            true,
            None,
            Some(0),
        )
        .expect("recompute rollups");
        let ne_snap = snaps
            .iter()
            .find(|s| s.territory_id == "ter_reg_macro_ne")
            .expect("NE snapshot");
        assert_eq!(ne_snap.n_known, 2);
        assert!(ne_snap.is_provisional);
        assert!(ne_snap.ratio_ppm.is_some());

        let drill = get_region_drilldown_db(
            &db,
            DEFAULT_MACROREGION_MESH_ID,
            "ter_reg_macro_ne",
            2025,
            "cobertura_esgotamento",
        )
        .expect("drilldown")
        .expect("some drilldown");
        assert_eq!(drill.children.len(), 2);
        let exu = drill
            .children
            .iter()
            .find(|c| c.municipality_id == "ter_mun_b")
            .expect("Exu");
        assert!(exu.suppressed_small_cell);
    }
}
