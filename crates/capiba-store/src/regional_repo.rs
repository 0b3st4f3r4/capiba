//! DAG regional mesh persistence, leaf-direct rollups (`territory_closure`), and adaptive algedonia.
//!
//! Enforces strict anti-dilution constraints (`>= municipality`, zero rollup-of-rollup,
//! deterministic manifest hashes, and `is_provisional` tracking).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use capiba_core::regional::{
    AdaptiveAlgedonicInput, ChildMetricObservation, INTERIOR_FLOOR_PPM, MetricAggregationMode,
    MetricAggregationSpec, RegionalScopeKind, SCALE, compute_territorial_aggregate_envelope,
    evaluate_adaptive_algedonic, is_pre_emancipation_for_ibge, lookup_metric_aggregation_spec,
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
pub const MESH_KIND_RM_RIDE: &str = "rm_ride";
pub const MESH_KIND_SUS_CIR: &str = "sus_cir";
pub const MESH_KIND_MUNIC_CONSORTIA: &str = "munic_consortia";
pub const MAX_CLOSURE_DEPTH: usize = 15;

#[must_use]
pub fn is_transversal_mesh_kind(mesh_kind: &str) -> bool {
    matches!(
        mesh_kind.trim(),
        MESH_KIND_RM_RIDE
            | MESH_KIND_SUS_CIR
            | MESH_KIND_MUNIC_CONSORTIA
            | "transversal"
            | "watershed"
            | "metro"
            | "sus_region"
            | "consortium"
    )
}

#[must_use]
pub fn default_territory_level_for_mesh_kind(mesh_kind: &str) -> &'static str {
    match mesh_kind.trim() {
        MESH_KIND_RM_RIDE | "metro" => "metropolitan_region",
        MESH_KIND_SUS_CIR | "sus_region" => "health_region",
        MESH_KIND_MUNIC_CONSORTIA | "consortium" => "intermunicipal_consortium",
        "watershed" => "watershed_basin",
        _ => "custom_zone",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransversalMeshGroupSeed {
    pub group_id: String,
    pub name: String,
    pub ibge_code: Option<String>,
    pub member_municipality_ids: Vec<String>,
}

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
    pub data_epoch_sha256: String,
    #[serde(default)]
    pub intra_mun_sanitation_gap_ppm: Option<i64>,
    #[serde(default)]
    pub favela_sanitation_gap_ppm: Option<i64>,
    pub computed_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegionDrilldownChildOut {
    pub municipality_id: String,
    pub name: String,
    pub ibge_code: Option<String>,
    pub population: Option<i64>,
    pub metric_value_x10000: Option<i64>,
    pub open_critical_signals: Option<i64>,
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
    let suffix = clean
        .strip_prefix("ter_uf_")
        .or_else(|| clean.strip_prefix("br-"))
        .unwrap_or(&clean);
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

/// Seeds the 5 IBGE macroregions (`ter_reg_macro_*`) with `parent_id = NULL` (Plano B isolation)
/// and populates the `ibge_macro_5` mesh from states (`br-*` / `ter_uf_*`) and municipalities.
pub fn seed_macroregions_and_mesh_db(
    db: &CivicSqlDb,
    extra_uf_assignments: Option<&[(&str, &str)]>,
    valid_from: Option<&str>,
) -> StoreResult<usize> {
    let now = utc_now_iso();
    let v_from = valid_from.unwrap_or("2020-01-01");

    let country_id: Option<String> = db
        .query_opt(
            "SELECT id FROM territories
             WHERE level = 'country'
             ORDER BY CASE WHEN id = 'br' THEN 0 WHEN id = 'ter_br' THEN 1 ELSE 2 END, id ASC
             LIMIT 1",
            &[],
        )?
        .and_then(|r| r.get_by_name::<String>("id").ok());

    db.in_transaction(|tx| {
        for (id, name, ibge) in default_macroregion_defs() {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at)
                 VALUES (?1, NULL, 'macroregion', ?2, ?3, '{}', ?4)
                 ON CONFLICT (id) DO UPDATE SET
                    parent_id = NULL,
                    name = excluded.name",
                &[
                    SqlParam::from(id),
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
    let mut emitted_country_macro_edges: BTreeSet<String> = BTreeSet::new();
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
                if let Some(ref cid) = country_id
                    && emitted_country_macro_edges.insert(mid.to_owned())
                {
                    memberships.push(RegionalMembershipSeed {
                        parent_territory_id: cid.clone(),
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

/// Upserts transversal Phase 2 regional meshes (`rm_ride`, `sus_cir`, `munic_consortia`) by
/// creating any missing regional group territory nodes (`metropolitan_region`, `health_region`,
/// `intermunicipal_consortium`) with `parent_id = NULL` and building `territory_closure`.
pub fn seed_transversal_mesh_db(
    db: &CivicSqlDb,
    mesh: &RegionalMeshSeed,
    groups: &[TransversalMeshGroupSeed],
) -> StoreResult<usize> {
    if !is_transversal_mesh_kind(&mesh.mesh_kind) {
        return Err(StoreError::BadRequest(format!(
            "mesh_kind transversal não suportado: '{}'. Esperado rm_ride, sus_cir ou munic_consortia.",
            mesh.mesh_kind
        )));
    }
    let level = default_territory_level_for_mesh_kind(&mesh.mesh_kind);
    let now = utc_now_iso();
    let v_from = if mesh.valid_from.trim().is_empty() {
        "2024-01-01"
    } else {
        mesh.valid_from.trim()
    };

    db.in_transaction(|tx| {
        for grp in groups {
            let gid = grp.group_id.trim();
            if gid.is_empty() {
                continue;
            }
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at)
                 VALUES (?1, NULL, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (id) DO UPDATE SET
                    name = excluded.name,
                    ibge_code = COALESCE(excluded.ibge_code, territories.ibge_code)",
                &[
                    SqlParam::from(gid),
                    SqlParam::from(level),
                    SqlParam::from(grp.name.trim()),
                    SqlParam::from(grp.ibge_code.as_deref()),
                    SqlParam::from("{\"transversal_mesh\":true}"),
                    SqlParam::from(now.as_str()),
                ],
            )?;
        }
        Ok(())
    })?;

    let mut memberships = Vec::new();
    for grp in groups {
        let gid = grp.group_id.trim();
        if gid.is_empty() {
            continue;
        }
        for mun_id in &grp.member_municipality_ids {
            let cid = mun_id.trim();
            if cid.is_empty() {
                continue;
            }
            memberships.push(RegionalMembershipSeed {
                parent_territory_id: gid.to_owned(),
                child_territory_id: cid.to_owned(),
                valid_from: v_from.to_owned(),
                valid_to: mesh.valid_to.clone(),
                source_sha256: String::new(),
            });
        }
    }
    upsert_regional_mesh_db(db, mesh, &memberships)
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

fn level_topo_rank(level: &str) -> u8 {
    match level {
        "immediate_region" | "health_region" | "intermunicipal_consortium" | "metropolitan_region" => {
            0
        }
        "intermediate_region" => 1,
        "state" => 2,
        "macroregion" => 3,
        "country" => 4,
        _ => 5,
    }
}

fn indicator_raw_to_ppm(val_x10000: i64) -> i64 {
    // 100.0000% = 1_000_000 x10000 -> scale 1:1 to ppm (1_000_000 ppm = 100%)
    let scaled = i128::from(val_x10000.max(0));
    i64::try_from(scaled.clamp(0, 1_000_000)).unwrap_or(1_000_000)
}

fn is_favela_territory(name: &str, metadata_json: &str) -> bool {
    let low_meta = metadata_json.to_ascii_lowercase();
    let low_name = name.to_ascii_lowercase();
    low_meta.contains("\"is_favela\":true")
        || low_meta.contains("\"is_favela\": true")
        || low_meta.contains("favela")
        || low_meta.contains("aglomerado_subnormal")
        || low_meta.contains("comunidade_urbana")
        || low_name.contains("favela")
        || low_name.contains("aglomerado subnormal")
}

/// Computes `(intra_mun_sanitation_gap_ppm, favela_sanitation_gap_ppm)` purely in integer `i128`
/// from direct `intra_mun_sanitation_gap_ppm` / `favela_sanitation_gap_ppm` indicators or from
/// sub-municipal sanitation indicators (`saneamento_adequado_pct`, `agua_encanada_pct`, etc.)
/// across `leaf_ids`.
pub(crate) fn compute_intersectional_sanitation_gaps_db(
    db: &CivicSqlDb,
    leaf_ids: &[&str],
    valid_year: i64,
) -> StoreResult<(Option<i64>, Option<i64>)> {
    if leaf_ids.is_empty() {
        return Ok((None, None));
    }
    let leaf_set: BTreeSet<&str> = leaf_ids.iter().copied().collect();

    // 1. Check for pre-computed intersectional scalars persisted on leaf municipalities
    let precomputed_intra = load_indicator_map_at_or_before_year(
        db,
        "intra_mun_sanitation_gap_ppm",
        valid_year,
        false,
    )?;
    let precomputed_favela = load_indicator_map_at_or_before_year(
        db,
        "favela_sanitation_gap_ppm",
        valid_year,
        false,
    )?;
    let mut direct_intra_max: Option<i64> = None;
    let mut direct_favela_max: Option<i64> = None;
    for lid in leaf_ids {
        if let Some(&v) = precomputed_intra.get(*lid) {
            let ppm = i64::try_from((i128::from(v.max(0)) / 10_000_i128).clamp(0, 1_000_000))
                .unwrap_or(1_000_000);
            direct_intra_max = Some(direct_intra_max.map_or(ppm, |cur| cur.max(ppm)));
        }
        if let Some(&v) = precomputed_favela.get(*lid) {
            let ppm = i64::try_from((i128::from(v.max(0)) / 10_000_i128).clamp(0, 1_000_000))
                .unwrap_or(1_000_000);
            direct_favela_max = Some(direct_favela_max.map_or(ppm, |cur| cur.max(ppm)));
        }
    }

    // 2. Compute from sub-municipal sanitation indicators when direct scalars are absent
    let mun_sanitation = load_indicator_map_at_or_before_year(
        db,
        "saneamento_adequado_pct",
        valid_year,
        false,
    )?;
    let sub_rows = db.query_rows(
        "WITH RECURSIVE sub_tree(sub_id, mun_id, depth) AS (
            SELECT c.id, p.id, 1
            FROM territories c
            JOIN territories p ON p.id = c.parent_id
            WHERE p.level = 'municipality'
              AND c.level IN ('rpa_or_district', 'neighborhood', 'census_tract', 'custom_zone')
            UNION ALL
            SELECT c.id, st.mun_id, st.depth + 1
            FROM territories c
            JOIN sub_tree st ON c.parent_id = st.sub_id
            WHERE st.depth < 6
              AND c.level IN ('rpa_or_district', 'neighborhood', 'census_tract', 'custom_zone')
        )
        SELECT st.mun_id, t.id AS sub_id, t.name, t.metadata_json,
               ti.metric_key, ti.metric_value_x10000, ti.reference_year
        FROM sub_tree st
        JOIN territories t ON t.id = st.sub_id
        JOIN territory_indicators ti ON ti.territory_id = t.id
        WHERE ti.metric_key IN ('saneamento_adequado_pct', 'agua_encanada_pct', 'esgotamento_sanitario_pct')
          AND ti.reference_year <= ?1
        ORDER BY st.mun_id ASC, t.id ASC, ti.reference_year DESC",
        &[SqlParam::from(valid_year)],
    )?;

    let mut per_mun_sub: BTreeMap<String, BTreeMap<String, (i64, bool)>> = BTreeMap::new();
    for r in sub_rows {
        let mun_id: String = r.get_by_name("mun_id")?;
        if !leaf_set.contains(mun_id.as_str()) {
            continue;
        }
        let sub_id: String = r.get_by_name("sub_id")?;
        let sub_name: String = r.get_by_name("name")?;
        let meta_json: String = r.get_by_name("metadata_json")?;
        let metric_key: String = r.get_by_name("metric_key")?;
        let val_x10k: i64 = r.get_by_name("metric_value_x10000")?;
        let is_fav = is_favela_territory(&sub_name, &meta_json);
        let mun_entry = per_mun_sub.entry(mun_id).or_default();
        if !mun_entry.contains_key(&sub_id) || metric_key == "saneamento_adequado_pct" {
            mun_entry.insert(sub_id, (indicator_raw_to_ppm(val_x10k), is_fav));
        }
    }

    let mut computed_intra_max: Option<i64> = None;
    let mut computed_favela_max: Option<i64> = None;
    for (mun_id, sub_map) in &per_mun_sub {
        if sub_map.len() >= 2 {
            let mut min_ppm = i64::MAX;
            let mut max_ppm = i64::MIN;
            for (ppm, _) in sub_map.values() {
                min_ppm = min_ppm.min(*ppm);
                max_ppm = max_ppm.max(*ppm);
            }
            let gap = (max_ppm - min_ppm).clamp(0, 1_000_000);
            computed_intra_max = Some(computed_intra_max.map_or(gap, |cur| cur.max(gap)));
        }

        let mut fav_sum: i128 = 0;
        let mut fav_cnt: i128 = 0;
        let mut non_fav_sum: i128 = 0;
        let mut non_fav_cnt: i128 = 0;
        for (ppm, is_fav) in sub_map.values() {
            if *is_fav {
                fav_sum += i128::from(*ppm);
                fav_cnt += 1;
            } else {
                non_fav_sum += i128::from(*ppm);
                non_fav_cnt += 1;
            }
        }
        if fav_cnt > 0 {
            let fav_avg = (fav_sum + fav_cnt / 2) / fav_cnt;
            let baseline_ppm = if non_fav_cnt > 0 {
                (non_fav_sum + non_fav_cnt / 2) / non_fav_cnt
            } else if let Some(&mun_raw) = mun_sanitation.get(mun_id) {
                i128::from(indicator_raw_to_ppm(mun_raw))
            } else {
                fav_avg
            };
            let fav_gap = i64::try_from((baseline_ppm - fav_avg).clamp(0, 1_000_000)).unwrap_or(0);
            computed_favela_max = Some(computed_favela_max.map_or(fav_gap, |cur| cur.max(fav_gap)));
        }
    }

    Ok((
        direct_intra_max.or(computed_intra_max),
        direct_favela_max.or(computed_favela_max),
    ))
}

fn provenance_source_for_extensive_metric(metric_code: &str) -> Option<&'static str> {
    if metric_code.starts_with("mte_lista_suja") {
        Some("mte_lista_suja")
    } else if metric_code.starts_with("emendas_cgu") {
        Some("emendas_cgu")
    } else {
        None
    }
}

struct LeafMunicipalityData {
    population: Option<i64>,
    weight_x10k: Option<i64>,
    fallback_weight_x10k: Option<i64>,
    num_x10k: Option<i64>,
    den_x10k: Option<i64>,
    metric_x10k: Option<i64>,
    measured_zero_from_ingested_source: bool,
    critical_signals: i64,
    is_pre_emancipation: bool,
}

fn load_indicator_map_at_or_before_year(
    db: &CivicSqlDb,
    metric_key: &str,
    valid_year: i64,
    exact_year_only: bool,
) -> StoreResult<BTreeMap<String, i64>> {
    let sql = if exact_year_only {
        "SELECT ti.territory_id, ti.metric_value_x10000
         FROM territory_indicators ti
         JOIN territories t ON t.id = ti.territory_id
         WHERE t.level = 'municipality'
           AND ti.metric_key = ?1
           AND ti.reference_year = ?2"
    } else {
        "SELECT ti.territory_id, ti.metric_value_x10000
         FROM territory_indicators ti
         JOIN territories t ON t.id = ti.territory_id
         WHERE t.level = 'municipality'
           AND ti.metric_key = ?1
           AND ti.reference_year <= ?2
         ORDER BY ti.reference_year ASC"
    };
    let rows = db.query_rows(sql, &[SqlParam::from(metric_key), SqlParam::from(valid_year)])?;
    let mut map = BTreeMap::new();
    for r in rows {
        let tid: String = r.get_by_name("territory_id")?;
        let val: i64 = r.get_by_name("metric_value_x10000")?;
        map.insert(tid, val);
    }
    Ok(map)
}

fn load_leaf_data_for_year(
    db: &CivicSqlDb,
    valid_year: i64,
    spec: MetricAggregationSpec,
) -> StoreResult<BTreeMap<String, LeafMunicipalityData>> {
    let mun_rows = db.query_rows(
        "SELECT id, ibge_code, metadata_json FROM territories WHERE level = 'municipality'",
        &[],
    )?;
    let mut out: BTreeMap<String, LeafMunicipalityData> = BTreeMap::new();
    for r in mun_rows {
        let id: String = r.get_by_name("id")?;
        let ibge_code: Option<String> = r.get_by_name("ibge_code")?;
        let meta: String = r.get_by_name("metadata_json")?;
        let is_pre = meta.contains("\"pre_emancipation\":true")
            || meta.contains("\"pre_emancipation\": true")
            || ibge_code
                .as_deref()
                .is_some_and(|code| is_pre_emancipation_for_ibge(code, valid_year));
        out.insert(
            id,
            LeafMunicipalityData {
                population: None,
                weight_x10k: None,
                fallback_weight_x10k: None,
                num_x10k: None,
                den_x10k: None,
                metric_x10k: None,
                measured_zero_from_ingested_source: false,
                critical_signals: 0,
                is_pre_emancipation: is_pre,
            },
        );
    }

    let pop_map = load_indicator_map_at_or_before_year(db, "populacao_total", valid_year, false)?;
    for (tid, val_x10k) in pop_map {
        let pop = (val_x10k / 10_000).max(0);
        if let Some(entry) = out.get_mut(&tid) {
            entry.population = Some(pop);
        }
    }

    let ind_map = load_indicator_map_at_or_before_year(db, spec.metric_code, valid_year, true)?;
    for (tid, val_x10k) in ind_map {
        if let Some(entry) = out.get_mut(&tid) {
            entry.metric_x10k = Some(val_x10k);
        }
    }

    match spec.mode {
        MetricAggregationMode::WeightedIntensiveIndex {
            weight_key,
            fallback_weight_key,
            ..
        } => {
            let w_map = load_indicator_map_at_or_before_year(db, weight_key, valid_year, false)?;
            for (tid, v) in w_map {
                if let Some(entry) = out.get_mut(&tid) {
                    entry.weight_x10k = Some(v);
                }
            }
            if fallback_weight_key != weight_key {
                let fw_map = load_indicator_map_at_or_before_year(
                    db,
                    fallback_weight_key,
                    valid_year,
                    false,
                )?;
                for (tid, v) in fw_map {
                    if let Some(entry) = out.get_mut(&tid) {
                        entry.fallback_weight_x10k = Some(v);
                    }
                }
            }
        }
        MetricAggregationMode::RatioOfSums {
            numerator_key,
            denominator_key,
            ..
        } => {
            let n_map =
                load_indicator_map_at_or_before_year(db, numerator_key, valid_year, true)?;
            for (tid, v) in n_map {
                if let Some(entry) = out.get_mut(&tid) {
                    entry.num_x10k = Some(v);
                }
            }
            let den_exact = denominator_key != "populacao_total";
            let d_map = load_indicator_map_at_or_before_year(
                db,
                denominator_key,
                valid_year,
                den_exact,
            )?;
            for (tid, v) in d_map {
                if let Some(entry) = out.get_mut(&tid) {
                    entry.den_x10k = Some(v);
                }
            }
        }
        MetricAggregationMode::ExtensiveSum {
            missing_is_measured_zero_if_ingested,
            ..
        } => {
            if missing_is_measured_zero_if_ingested
                && let Some(src_code) = provenance_source_for_extensive_metric(spec.metric_code)
            {
                let prov_rows = db.query_rows(
                    "SELECT territory_id
                     FROM territory_data_provenance
                     WHERE source_code = ?1
                       AND status IN ('ingested', 'measured_zero')
                       AND (reference_year IS NULL OR reference_year <= ?2)",
                    &[SqlParam::from(src_code), SqlParam::from(valid_year)],
                )?;
                for r in prov_rows {
                    let tid: String = r.get_by_name("territory_id")?;
                    if let Some(entry) = out.get_mut(&tid)
                        && entry.metric_x10k.is_none()
                    {
                        entry.measured_zero_from_ingested_source = true;
                    }
                }
            }
        }
    }

    // Never allow solitary uncorroborated 'logged' reports to trigger macro algedonic collapse.
    let sig_rows = db.query_rows(
        "SELECT territory_id, COUNT(*) AS cnt
         FROM algedonic_signals
         WHERE trust_tier IN (
             'corroborated',
             'alert_ready',
             'dispatched',
             'response_under_review',
             'escalated',
             'reopened'
         )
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

fn leaf_observation_values(
    spec: MetricAggregationSpec,
    leaf_data: Option<&LeafMunicipalityData>,
) -> (CoddValue, CoddValue, Option<i64>) {
    let Some(d) = leaf_data else {
        return (CoddValue::ApplicableUnknown, CoddValue::Known(SCALE), None);
    };
    let pop_weight = d.population.unwrap_or(0).max(1);
    match spec.mode {
        MetricAggregationMode::WeightedIntensiveIndex {
            domain_max_x10000,
            clamp_to_unit,
            ..
        } => {
            let Some(raw_v) = d.metric_x10k else {
                return (CoddValue::ApplicableUnknown, CoddValue::Known(SCALE), None);
            };
            let weight = d
                .weight_x10k
                .or(d.fallback_weight_x10k)
                .map(|w| (w / 10_000).max(1))
                .unwrap_or(pop_weight);
            let scaled_i128 = (i128::from(raw_v.max(0)) * i128::from(SCALE))
                / i128::from(domain_max_x10000.max(1));
            let norm_ppm = if clamp_to_unit {
                i64::try_from(scaled_i128).unwrap_or(SCALE).clamp(0, SCALE)
            } else {
                i64::try_from(scaled_i128).unwrap_or(i64::MAX).max(0)
            };
            (
                CoddValue::Known(norm_ppm.saturating_mul(weight)),
                CoddValue::Known(SCALE.saturating_mul(weight)),
                Some(norm_ppm),
            )
        }
        MetricAggregationMode::RatioOfSums {
            unit_multiplier_ppm,
            clamp_to_unit,
            ..
        } => {
            if let (Some(n_raw), Some(d_raw)) = (d.num_x10k, d.den_x10k) {
                if d_raw <= 0 {
                    return (CoddValue::Known(0), CoddValue::Known(0), None);
                }
                let scaled_num = (i128::from(n_raw.max(0)) * i128::from(unit_multiplier_ppm))
                    / i128::from(SCALE);
                let mut num_i64 = i64::try_from(scaled_num).unwrap_or(i64::MAX).max(0);
                if clamp_to_unit {
                    num_i64 = num_i64.min(d_raw);
                }
                let norm_i128 = (i128::from(num_i64) * i128::from(SCALE)) / i128::from(d_raw);
                let norm_ppm = if clamp_to_unit {
                    i64::try_from(norm_i128).unwrap_or(SCALE).clamp(0, SCALE)
                } else {
                    i64::try_from(norm_i128).unwrap_or(i64::MAX).max(0)
                };
                (
                    CoddValue::Known(num_i64),
                    CoddValue::Known(d_raw),
                    Some(norm_ppm),
                )
            } else if let Some(raw_v) = d.metric_x10k {
                let scaled_i128 = (i128::from(raw_v.max(0)) * i128::from(SCALE))
                    / i128::from(spec.domain_scale_x10k.max(1));
                let norm_ppm = if clamp_to_unit {
                    i64::try_from(scaled_i128).unwrap_or(SCALE).clamp(0, SCALE)
                } else {
                    i64::try_from(scaled_i128).unwrap_or(i64::MAX).max(0)
                };
                (
                    CoddValue::Known(norm_ppm.saturating_mul(pop_weight)),
                    CoddValue::Known(SCALE.saturating_mul(pop_weight)),
                    Some(norm_ppm),
                )
            } else {
                (CoddValue::ApplicableUnknown, CoddValue::Known(SCALE), None)
            }
        }
        MetricAggregationMode::ExtensiveSum {
            unit_scale_x10000,
            missing_is_measured_zero_if_ingested,
        } => {
            let unit_val_opt = if let Some(raw_v) = d.metric_x10k {
                Some((raw_v / unit_scale_x10000.max(1)).max(0))
            } else if missing_is_measured_zero_if_ingested && d.measured_zero_from_ingested_source
            {
                Some(0)
            } else {
                None
            };
            let Some(unit_val) = unit_val_opt else {
                return (CoddValue::ApplicableUnknown, CoddValue::Known(1), None);
            };
            let norm_ppm = if spec.metric_code.starts_with("mte_lista_suja") {
                if unit_val == 0 { SCALE } else { 0 }
            } else if unit_val > 0 {
                SCALE
            } else {
                0
            };
            (
                CoddValue::Known(unit_val),
                CoddValue::Known(1),
                Some(norm_ppm),
            )
        }
    }
}

fn compute_region_data_epoch_sha256(
    mesh_id: &str,
    region_id: &str,
    valid_year: i64,
    metric_code: &str,
    local_manifest: &str,
    leaf_ids: &[String],
    leaf_map: &BTreeMap<String, LeafMunicipalityData>,
) -> String {
    let mut canonical = String::with_capacity(leaf_ids.len() * 48 + 128);
    canonical.push_str(mesh_id);
    canonical.push('|');
    canonical.push_str(region_id);
    canonical.push('|');
    canonical.push_str(&valid_year.to_string());
    canonical.push('|');
    canonical.push_str(metric_code);
    canonical.push('|');
    canonical.push_str(local_manifest);
    canonical.push('\n');
    for lid in leaf_ids {
        canonical.push_str(lid);
        canonical.push('|');
        if let Some(d) = leaf_map.get(lid) {
            canonical.push_str(
                &d.population
                    .map_or_else(|| String::from("none"), |v| v.to_string()),
            );
            canonical.push('|');
            canonical.push_str(
                &d.metric_x10k
                    .map_or_else(|| String::from("none"), |v| v.to_string()),
            );
            canonical.push('|');
            canonical.push_str(
                &d.num_x10k
                    .map_or_else(|| String::from("none"), |v| v.to_string()),
            );
            canonical.push('|');
            canonical.push_str(
                &d.den_x10k
                    .map_or_else(|| String::from("none"), |v| v.to_string()),
            );
            canonical.push('|');
            canonical.push_str(if d.measured_zero_from_ingested_source {
                "mz1"
            } else {
                "mz0"
            });
            canonical.push('|');
            canonical.push_str(&d.critical_signals.to_string());
            canonical.push('|');
            canonical.push_str(if d.is_pre_emancipation { "pre1" } else { "pre0" });
        } else {
            canonical.push_str("missing");
        }
        canonical.push('\n');
    }
    sha256_hex(canonical.as_bytes())
}

#[derive(Clone)]
struct PrevRollupSnapshotState {
    coverage_ppm: i64,
    algedonic_global: bool,
    algedonic_interior: bool,
    algedonic_rgi_cluster: bool,
    hysteresis_streak_epochs: i64,
    is_provisional: bool,
    local_manifest: String,
    synced_frost_manifest: Option<String>,
    data_epoch_sha256: String,
}

/// Computes and persists zero-float, leaf-direct rollups (`municipality` -> region)
/// using `territory_closure` and `capiba_core::regional` in topological order.
pub fn recompute_regional_rollups_from_leaves_db(
    db: &CivicSqlDb,
    mesh_id: &str,
    valid_year: i64,
    metric_code: &str,
    is_provisional: bool,
    synced_frost_manifest_sha256: Option<&str>,
    sync_age_secs: Option<i64>,
) -> StoreResult<Vec<TerritoryRollupOut>> {
    let spec = lookup_metric_aggregation_spec(metric_code).ok_or_else(|| {
        StoreError::BadRequest(format!(
            "metric_code desconhecido ou incompatível com agregação cardinal: '{metric_code}'."
        ))
    })?;
    let now = utc_now_iso();
    let local_manifest = compute_membership_manifest_sha256_db(db, mesh_id, valid_year)?;
    let leaf_map = load_leaf_data_for_year(db, valid_year, spec)?;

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

    // Track immediate_region and state descendants per ancestor (both within mesh_id and across meshes)
    let sub_closure_rows = db.query_rows(
        "SELECT DISTINCT tc.ancestor_id, tc.descendant_id, desc_t.level AS desc_level
         FROM territory_closure tc
         JOIN territories desc_t ON desc_t.id = tc.descendant_id
         WHERE tc.depth >= 1
           AND desc_t.level IN ('immediate_region', 'state')",
        &[],
    )?;
    let mut rgi_descendants: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut state_descendants: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for r in sub_closure_rows {
        let anc: String = r.get_by_name("ancestor_id")?;
        let desc: String = r.get_by_name("descendant_id")?;
        let lvl: String = r.get_by_name("desc_level")?;
        if lvl == "immediate_region" {
            rgi_descendants.entry(anc).or_default().insert(desc);
        } else if lvl == "state" {
            state_descendants.entry(anc).or_default().insert(desc);
        }
    }

    // Seed pre-existing persisted algedonic RGIs for cross-mesh runs (e.g. ibge_2017 -> ibge_macro_5)
    let mut algedonic_rgi_ids: BTreeSet<String> = BTreeSet::new();
    let existing_rgi_rows = db.query_rows(
        "SELECT territory_id, algedonic_global, algedonic_interior, algedonic_rgi_cluster
         FROM territory_rollup_snapshots
         WHERE territory_level = 'immediate_region'
           AND valid_year = ?1
           AND metric_code = ?2",
        &[SqlParam::from(valid_year), SqlParam::from(spec.metric_code)],
    )?;
    for r in existing_rgi_rows {
        let ag: i64 = r.get_by_name("algedonic_global")?;
        let ai: i64 = r.get_by_name("algedonic_interior")?;
        let ar: i64 = r.get_by_name("algedonic_rgi_cluster")?;
        if ag != 0 || ai != 0 || ar != 0 {
            let tid: String = r.get_by_name("territory_id")?;
            algedonic_rgi_ids.insert(tid);
        }
    }

    let prev_rows = db.query_rows(
        "SELECT territory_id, coverage_ppm, algedonic_global, algedonic_interior,
                algedonic_rgi_cluster, hysteresis_streak_epochs, is_provisional,
                local_membership_manifest_sha256, synced_frost_manifest_sha256,
                data_epoch_sha256
         FROM territory_rollup_snapshots
         WHERE mesh_id = ?1 AND valid_year = ?2 AND metric_code = ?3",
        &[
            SqlParam::from(mesh_id),
            SqlParam::from(valid_year),
            SqlParam::from(spec.metric_code),
        ],
    )?;
    let mut prev_state: BTreeMap<String, PrevRollupSnapshotState> = BTreeMap::new();
    for r in prev_rows {
        let tid: String = r.get_by_name("territory_id")?;
        let cov: i64 = r.get_by_name("coverage_ppm")?;
        let ag: i64 = r.get_by_name("algedonic_global")?;
        let ai: i64 = r.get_by_name("algedonic_interior")?;
        let ar: i64 = r.get_by_name("algedonic_rgi_cluster")?;
        let streak: i64 = r.get_by_name("hysteresis_streak_epochs")?;
        let prov_i: i64 = r.get_by_name("is_provisional")?;
        let local_m: String = r.get_by_name("local_membership_manifest_sha256")?;
        let frost_m: Option<String> = r.get_by_name("synced_frost_manifest_sha256")?;
        let epoch_sha: String = r.get_by_name("data_epoch_sha256")?;
        prev_state.insert(
            tid,
            PrevRollupSnapshotState {
                coverage_ppm: cov,
                algedonic_global: ag != 0,
                algedonic_interior: ai != 0,
                algedonic_rgi_cluster: ar != 0,
                hysteresis_streak_epochs: streak,
                is_provisional: prov_i != 0,
                local_manifest: local_m,
                synced_frost_manifest: frost_m,
                data_epoch_sha256: epoch_sha,
            },
        );
    }

    // Topological order: immediate_region -> intermediate_region -> state -> macroregion -> country
    type GroupedRegionEntry<'a> = (&'a String, &'a (String, String, Vec<String>));
    let mut ordered_regions: Vec<GroupedRegionEntry<'_>> = grouped.iter().collect();
    ordered_regions.sort_by_key(|(rid, (lvl, _, _))| (level_topo_rank(lvl), rid.as_str()));

    let mut algedonic_state_ids: BTreeSet<String> = BTreeSet::new();
    let mut snapshots: Vec<TerritoryRollupOut> = Vec::with_capacity(ordered_regions.len());

    for (region_id, (region_level, region_name, leaf_ids)) in ordered_regions {
        let mut children: Vec<ChildMetricObservation> = Vec::with_capacity(leaf_ids.len());
        let mut leaf_refs: Vec<&str> = Vec::with_capacity(leaf_ids.len());

        for (idx, lid) in leaf_ids.iter().enumerate() {
            leaf_refs.push(lid.as_str());
            let leaf_data = leaf_map.get(lid);
            let pop = leaf_data.and_then(|d| d.population).unwrap_or(0);
            let (num, den, norm_ppm_opt) = leaf_observation_values(spec, leaf_data);
            let critical = leaf_data.map_or(0, |d| d.critical_signals);
            let vital_collapsed = critical > 0;
            let fde = if vital_collapsed && norm_ppm_opt.is_some() {
                FdeState::Both
            } else if vital_collapsed {
                FdeState::False
            } else if norm_ppm_opt.is_some() {
                FdeState::True
            } else {
                FdeState::Neither
            };
            let is_pre = leaf_data.is_some_and(|d| d.is_pre_emancipation);
            let lpa2v_mu = norm_ppm_opt.map_or(0, |p| p.clamp(0, SCALE));
            let lpa2v_lambda = if vital_collapsed {
                SCALE
            } else if let Some(p) = norm_ppm_opt {
                if p < INTERIOR_FLOOR_PPM {
                    (SCALE - p).clamp(0, SCALE)
                } else {
                    0
                }
            } else {
                0
            };

            children.push(ChildMetricObservation {
                child_index: idx,
                population: pop,
                num,
                den,
                vital_collapsed,
                epistemic_stressed: norm_ppm_opt.is_none() && !is_pre,
                leontief_floor_ppm: match norm_ppm_opt {
                    Some(p) => CoddValue::Known(p.clamp(0, SCALE)),
                    None => CoddValue::ApplicableUnknown,
                },
                fde,
                lpa2v_mu,
                lpa2v_lambda,
                is_pre_emancipation: is_pre,
                external_hub_dependency_ppm: 0,
            });
        }

        let algedonic_rgi_cluster = rgi_descendants
            .get(region_id)
            .is_some_and(|set| set.iter().any(|rgi_id| algedonic_rgi_ids.contains(rgi_id)));
        let algedonic_uf_count = state_descendants
            .get(region_id)
            .map_or(0_i64, |set| {
                i64::try_from(
                    set.iter()
                        .filter(|st_id| algedonic_state_ids.contains(*st_id))
                        .count(),
                )
                .unwrap_or(i64::MAX)
            });

        let data_epoch_sha256 = compute_region_data_epoch_sha256(
            mesh_id,
            region_id,
            valid_year,
            spec.metric_code,
            &local_manifest,
            leaf_ids,
            &leaf_map,
        );
        let prev_opt = prev_state.get(region_id);
        let prev_algedonic = prev_opt.is_some_and(|p| {
            p.algedonic_global || p.algedonic_interior || p.algedonic_rgi_cluster
        });
        let env = compute_territorial_aggregate_envelope(
            &children,
            prev_opt.map(|p| p.coverage_ppm),
        );
        let scope = scope_from_territory_level(region_level);
        let decision = evaluate_adaptive_algedonic(
            &children,
            &env,
            &AdaptiveAlgedonicInput {
                scope,
                p0_ppm: scope.default_p0_ppm(),
                prev_algedonic,
                hysteresis_streak_epochs: prev_opt.map_or(0, |p| p.hysteresis_streak_epochs),
                algedonic_rgi_cluster,
                algedonic_uf_count,
                corporate_contagion_verified: false,
                overdetermined_units: 0,
                binding_axis: BindingAxisTag::Vital,
            },
        );

        let same_epoch = prev_opt.is_some_and(|p| {
            !p.data_epoch_sha256.is_empty() && p.data_epoch_sha256 == data_epoch_sha256
        });
        let (eff_ag, eff_ai, eff_ar, eff_streak) = if same_epoch {
            if let Some(p) = prev_opt {
                if decision.next_hysteresis_streak_epochs > p.hysteresis_streak_epochs {
                    (
                        p.algedonic_global,
                        p.algedonic_interior,
                        p.algedonic_rgi_cluster,
                        p.hysteresis_streak_epochs,
                    )
                } else {
                    (
                        decision.algedonic_global,
                        decision.algedonic_interior,
                        algedonic_rgi_cluster,
                        p.hysteresis_streak_epochs,
                    )
                }
            } else {
                (
                    decision.algedonic_global,
                    decision.algedonic_interior,
                    algedonic_rgi_cluster,
                    decision.next_hysteresis_streak_epochs,
                )
            }
        } else {
            (
                decision.algedonic_global,
                decision.algedonic_interior,
                algedonic_rgi_cluster,
                decision.next_hysteresis_streak_epochs,
            )
        };

        if region_level == "immediate_region" && (decision.algedonic || eff_ag || eff_ai) {
            algedonic_rgi_ids.insert(region_id.clone());
        } else if region_level == "state" && (decision.algedonic || eff_ag || eff_ai || eff_ar) {
            algedonic_state_ids.insert(region_id.clone());
        }

        // Preserve sealed FROST snapshot against provisional downgrade on same local manifest
        let sealed_protected = is_provisional
            && prev_opt.is_some_and(|p| {
                !p.is_provisional
                    && p.synced_frost_manifest.is_some()
                    && p.local_manifest == local_manifest
            });
        let eff_is_provisional = if sealed_protected {
            false
        } else {
            is_provisional
        };
        let eff_frost_manifest = if sealed_protected {
            prev_opt.and_then(|p| p.synced_frost_manifest.clone())
        } else {
            synced_frost_manifest_sha256.map(str::to_owned)
        };

        let flags_bitmask: i64 = (if env.tail_mnar_saturated { 1 } else { 0 })
            | (if env.simpson_reversal_alert { 2 } else { 0 })
            | (if env.coverage_regression_alert { 4 } else { 0 })
            | (if eff_is_provisional { 8 } else { 0 });
        let packed_byte = i64::from(decision.level1_cue.pack());
        let (intra_mun_sanitation_gap_ppm, favela_sanitation_gap_ppm) =
            compute_intersectional_sanitation_gaps_db(db, &leaf_refs, valid_year)?;

        snapshots.push(TerritoryRollupOut {
            mesh_id: mesh_id.to_owned(),
            territory_id: region_id.clone(),
            territory_level: region_level.clone(),
            territory_name: region_name.clone(),
            valid_year,
            metric_code: spec.metric_code.to_owned(),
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
            algedonic_global: eff_ag,
            algedonic_interior: eff_ai,
            algedonic_rgi_cluster: eff_ar,
            is_provisional: eff_is_provisional,
            local_membership_manifest_sha256: local_manifest.clone(),
            synced_frost_manifest_sha256: eff_frost_manifest,
            sync_age_secs,
            hysteresis_streak_epochs: eff_streak,
            data_epoch_sha256,
            intra_mun_sanitation_gap_ppm,
            favela_sanitation_gap_ppm,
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
                    sync_age_secs, hysteresis_streak_epochs, data_epoch_sha256,
                    intra_mun_sanitation_gap_ppm, favela_sanitation_gap_ppm, computed_at
                 ) VALUES (
                    ?1, ?2, ?3, ?4, ?5,
                    ?6, ?7, ?8, ?9, ?10,
                    ?11, ?12, ?13, ?14,
                    ?15, ?16, ?17, ?18, ?19, ?20, ?21,
                    ?22, ?23, ?24, ?25,
                    ?26, ?27, ?28, ?29, ?30, ?31,
                    ?32, ?33, ?34, ?35,
                    ?36, ?37, ?38,
                    ?39, ?40, ?41,
                    ?42, ?43, ?44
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
                    data_epoch_sha256 = excluded.data_epoch_sha256,
                    intra_mun_sanitation_gap_ppm = excluded.intra_mun_sanitation_gap_ppm,
                    favela_sanitation_gap_ppm = excluded.favela_sanitation_gap_ppm,
                    computed_at = excluded.computed_at
                 WHERE NOT (
                    territory_rollup_snapshots.is_provisional = 0
                    AND territory_rollup_snapshots.synced_frost_manifest_sha256 IS NOT NULL
                    AND territory_rollup_snapshots.local_membership_manifest_sha256 = excluded.local_membership_manifest_sha256
                    AND excluded.is_provisional = 1
                 )",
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
                    SqlParam::from(snap.data_epoch_sha256.as_str()),
                    SqlParam::from(snap.intra_mun_sanitation_gap_ppm),
                    SqlParam::from(snap.favela_sanitation_gap_ppm),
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
        data_epoch_sha256: r.get_by_name("data_epoch_sha256")?,
        intra_mun_sanitation_gap_ppm: r.get_by_name("intra_mun_sanitation_gap_ppm")?,
        favela_sanitation_gap_ppm: r.get_by_name("favela_sanitation_gap_ppm")?,
        computed_at: r.get_by_name("computed_at")?,
    }))
}

/// Returns region rollup metadata plus leaf municipality drilldown rows (`< 5k` pop or `k < 5` suppressed).
pub fn get_region_drilldown_db(
    db: &CivicSqlDb,
    mesh_id: &str,
    region_id: &str,
    valid_year: i64,
    metric_code: &str,
) -> StoreResult<Option<RegionDrilldownOut>> {
    let spec = lookup_metric_aggregation_spec(metric_code).ok_or_else(|| {
        StoreError::BadRequest(format!(
            "metric_code desconhecido ou incompatível com agregação cardinal: '{metric_code}'."
        ))
    })?;
    let reg = db.query_opt(
        "SELECT id, level, name FROM territories WHERE id = ?1",
        &[SqlParam::from(region_id)],
    )?;
    let Some(reg_row) = reg else {
        return Ok(None);
    };
    let region_level: String = reg_row.get_by_name("level")?;
    let region_name: String = reg_row.get_by_name("name")?;

    let rollup = get_region_rollup_db(db, mesh_id, region_id, valid_year, spec.metric_code)?;
    let leaf_map = load_leaf_data_for_year(db, valid_year, spec)?;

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
        let crit = d.map_or(0, |x| x.critical_signals);
        let suppressed_small_cell = capiba_core::privacy::requires_small_cell_suppression_for_level(
            pop,
            crit,
            Some("municipality"),
        );
        children.push(RegionDrilldownChildOut {
            municipality_id: mid,
            name: r.get_by_name("name")?,
            ibge_code: r.get_by_name("ibge_code")?,
            population: pop,
            metric_value_x10000: d.and_then(|x| x.metric_x10k),
            open_critical_signals: if suppressed_small_cell {
                None
            } else {
                Some(crit)
            },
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
        metric_code: spec.metric_code.to_owned(),
        rollup,
        children,
    }))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IntersectionalSanitationGapsOut {
    pub territory_id: String,
    pub valid_year: i64,
    pub intra_mun_sanitation_gap_ppm: Option<i64>,
    pub favela_sanitation_gap_ppm: Option<i64>,
}

/// Computes intersectional sanitation gap scalars `(intra_mun_sanitation_gap_ppm, favela_sanitation_gap_ppm)`
/// for either a leaf municipality or a regional ancestor via `territory_closure`.
pub fn get_territory_intersectional_sanitation_gaps_db(
    db: &CivicSqlDb,
    territory_id: &str,
    valid_year: i64,
) -> StoreResult<IntersectionalSanitationGapsOut> {
    let leaf_rows = db.query_rows(
        "SELECT DISTINCT leaf.id
         FROM territories leaf
         WHERE (leaf.id = ?1 AND leaf.level = 'municipality')
            OR EXISTS (
                SELECT 1 FROM territory_closure tc
                WHERE tc.ancestor_id = ?1
                  AND tc.descendant_id = leaf.id
                  AND leaf.level = 'municipality'
            )",
        &[SqlParam::from(territory_id)],
    )?;
    let leaf_ids: Vec<String> = leaf_rows
        .into_iter()
        .filter_map(|r| r.get_by_name::<String>("id").ok())
        .collect();
    let leaf_refs: Vec<&str> = leaf_ids.iter().map(String::as_str).collect();
    let (intra_mun_sanitation_gap_ppm, favela_sanitation_gap_ppm) =
        compute_intersectional_sanitation_gaps_db(db, &leaf_refs, valid_year)?;
    Ok(IntersectionalSanitationGapsOut {
        territory_id: String::from(territory_id),
        valid_year,
        intra_mun_sanitation_gap_ppm,
        favela_sanitation_gap_ppm,
    })
}

/// Supported inter-municipal flow taxonomies for `territory_flows` (`REGIC 2018`, `DATASUS SIH OD`, etc.).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerritoryFlowKind {
    Regic2018,
    DatasusSihOd,
    Commuting,
    ConsortiumHub,
    WatershedFlow,
}

impl TerritoryFlowKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Regic2018 => "regic_2018",
            Self::DatasusSihOd => "datasus_sih_od",
            Self::Commuting => "commuting",
            Self::ConsortiumHub => "consortium_hub",
            Self::WatershedFlow => "watershed_flow",
        }
    }

    pub fn parse_str(raw: &str) -> StoreResult<Self> {
        match raw.trim() {
            "regic_2018" | "REGIC2018" => Ok(Self::Regic2018),
            "datasus_sih_od" => Ok(Self::DatasusSihOd),
            "commuting" => Ok(Self::Commuting),
            "consortium_hub" => Ok(Self::ConsortiumHub),
            "watershed_flow" => Ok(Self::WatershedFlow),
            other => Err(StoreError::BadRequest(format!(
                "flow_kind inválido para territory_flows: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerritoryFlowInput {
    pub flow_kind: TerritoryFlowKind,
    pub origin_territory_id: String,
    pub destination_territory_id: String,
    pub reference_year: i64,
    pub flow_count: i64,
    pub flow_value_x10000: i64,
    pub flow_share_ppm: i64,
    pub policy_domain_code: Option<String>,
    pub source_name: String,
    pub metadata_json: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerritoryFlowOut {
    pub id: i64,
    pub flow_kind: TerritoryFlowKind,
    pub origin_territory_id: String,
    pub origin_name: String,
    pub destination_territory_id: String,
    pub destination_name: String,
    pub reference_year: i64,
    pub flow_count: i64,
    pub flow_value_x10000: i64,
    pub flow_share_ppm: i64,
    pub policy_domain_code: Option<String>,
    pub source_name: String,
    pub metadata_json: String,
    pub updated_at: String,
}

/// Persists or updates inter-municipal flows (`REGIC 2018`, `DATASUS SIH OD`, `commuting`, etc.).
pub fn upsert_territory_flows_db(
    db: &CivicSqlDb,
    flows: &[TerritoryFlowInput],
) -> StoreResult<usize> {
    if flows.is_empty() {
        return Ok(0);
    }
    let now = utc_now_iso();
    for f in flows {
        if f.flow_count < 0 || f.flow_share_ppm < 0 {
            return Err(StoreError::BadRequest(String::from(
                "flow_count e flow_share_ppm não podem ser negativos.",
            )));
        }
        if f.origin_territory_id.trim().is_empty() || f.destination_territory_id.trim().is_empty() {
            return Err(StoreError::BadRequest(String::from(
                "origin_territory_id e destination_territory_id são obrigatórios.",
            )));
        }
    }
    db.in_transaction(|tx| {
        let mut count = 0usize;
        for f in flows {
            let meta = f
                .metadata_json
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("{}");
            tx.execute(
                "INSERT INTO territory_flows (
                    flow_kind, origin_territory_id, destination_territory_id, reference_year,
                    flow_count, flow_value_x10000, flow_share_ppm, policy_domain_code,
                    source_name, metadata_json, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT (flow_kind, origin_territory_id, destination_territory_id, reference_year, source_name)
                 DO UPDATE SET
                    flow_count = excluded.flow_count,
                    flow_value_x10000 = excluded.flow_value_x10000,
                    flow_share_ppm = excluded.flow_share_ppm,
                    policy_domain_code = excluded.policy_domain_code,
                    metadata_json = excluded.metadata_json,
                    updated_at = excluded.updated_at",
                &[
                    SqlParam::from(f.flow_kind.as_str()),
                    SqlParam::from(f.origin_territory_id.trim()),
                    SqlParam::from(f.destination_territory_id.trim()),
                    SqlParam::from(f.reference_year),
                    SqlParam::from(f.flow_count),
                    SqlParam::from(f.flow_value_x10000),
                    SqlParam::from(f.flow_share_ppm),
                    SqlParam::from(f.policy_domain_code.as_deref()),
                    SqlParam::from(f.source_name.trim()),
                    SqlParam::from(meta),
                    SqlParam::from(now.as_str()),
                ],
            )?;
            count += 1;
        }
        Ok(count)
    })
}

/// Lists incoming/outgoing inter-municipal flows involving `territory_id` (optionally filtered by kind/year).
pub fn list_territory_flows_db(
    db: &CivicSqlDb,
    territory_id: &str,
    flow_kind: Option<TerritoryFlowKind>,
    reference_year: Option<i64>,
) -> StoreResult<Vec<TerritoryFlowOut>> {
    let mut sql = String::from(
        "SELECT tf.id, tf.flow_kind, tf.origin_territory_id, orig.name AS origin_name,
                tf.destination_territory_id, dest.name AS destination_name,
                tf.reference_year, tf.flow_count, tf.flow_value_x10000, tf.flow_share_ppm,
                tf.policy_domain_code, tf.source_name, tf.metadata_json, tf.updated_at
         FROM territory_flows tf
         JOIN territories orig ON orig.id = tf.origin_territory_id
         JOIN territories dest ON dest.id = tf.destination_territory_id
         WHERE (tf.origin_territory_id = ?1 OR tf.destination_territory_id = ?1)",
    );
    let mut bind = vec![SqlParam::from(territory_id)];
    let mut idx = 2usize;
    if let Some(fk) = flow_kind {
        sql.push_str(&format!(" AND tf.flow_kind = ?{idx}"));
        bind.push(SqlParam::from(fk.as_str()));
        idx += 1;
    }
    if let Some(yr) = reference_year {
        sql.push_str(&format!(" AND tf.reference_year = ?{idx}"));
        bind.push(SqlParam::from(yr));
    }
    sql.push_str(" ORDER BY tf.flow_share_ppm DESC, tf.flow_count DESC, tf.id ASC");
    let rows = db.query_rows(&sql, &bind)?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let fk_raw: String = r.get_by_name("flow_kind")?;
        out.push(TerritoryFlowOut {
            id: r.get_by_name("id")?,
            flow_kind: TerritoryFlowKind::parse_str(&fk_raw)?,
            origin_territory_id: r.get_by_name("origin_territory_id")?,
            origin_name: r.get_by_name("origin_name")?,
            destination_territory_id: r.get_by_name("destination_territory_id")?,
            destination_name: r.get_by_name("destination_name")?,
            reference_year: r.get_by_name("reference_year")?,
            flow_count: r.get_by_name("flow_count")?,
            flow_value_x10000: r.get_by_name("flow_value_x10000")?,
            flow_share_ppm: r.get_by_name("flow_share_ppm")?,
            policy_domain_code: r.get_by_name("policy_domain_code")?,
            source_name: r.get_by_name("source_name")?,
            metadata_json: r.get_by_name("metadata_json")?,
            updated_at: r.get_by_name("updated_at")?,
        });
    }
    Ok(out)
}

#[cfg(all(test, feature = "sqlite"))]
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
                 VALUES ('ter_mun_a', 'saneamento_adequado_pct', 600000, '%', 2025, 'snis', ?1)",
                &[SqlParam::from(now)],
            )?;
            tx.execute(
                "INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at)
                 VALUES ('ter_mun_b', 'saneamento_adequado_pct', 200000, '%', 2025, 'snis', ?1)",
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

        // Plan B macroregions must have parent_id = NULL in territories
        let macro_parent: Option<String> = db
            .query_opt(
                "SELECT parent_id FROM territories WHERE id = 'ter_reg_macro_ne'",
                &[],
            )
            .expect("query macro parent")
            .and_then(|r| r.get_by_name::<Option<String>>("parent_id").ok())
            .flatten();
        assert_eq!(macro_parent, None);

        // Reject unknown / ordinal metrics
        assert!(
            recompute_regional_rollups_from_leaves_db(
                &db,
                DEFAULT_MACROREGION_MESH_ID,
                2025,
                "capag_nota_score",
                true,
                None,
                Some(0),
            )
            .is_err()
        );

        let snaps = recompute_regional_rollups_from_leaves_db(
            &db,
            DEFAULT_MACROREGION_MESH_ID,
            2025,
            "saneamento_adequado_pct",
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
        assert!(!ne_snap.data_epoch_sha256.is_empty());

        let drill = get_region_drilldown_db(
            &db,
            DEFAULT_MACROREGION_MESH_ID,
            "ter_reg_macro_ne",
            2025,
            "saneamento_adequado_pct",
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
        assert_eq!(exu.open_critical_signals, None);
        let recife = drill
            .children
            .iter()
            .find(|c| c.municipality_id == "ter_mun_a")
            .expect("Recife");
        assert!(recife.suppressed_small_cell); // k = 0 < 5 fails closed
        assert_eq!(recife.open_critical_signals, None);
    }

    #[test]
    fn p0_regional_scales_lpa2v_logged_filter_frost_protection_and_topo_algedonia() {
        let db = CivicSqlDb::open_sqlite(std::path::Path::new(":memory:")).expect("open mem db");
        db.init_schema().expect("init schema");
        let now = "2026-01-01T00:00:00Z";
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at) VALUES
                 ('br', NULL, 'country', 'Brasil', '0', '{}', ?1),
                 ('br-pe', 'br', 'state', 'Pernambuco', '26', '{}', ?1),
                 ('br-ba', 'br', 'state', 'Bahia', '29', '{}', ?1),
                 ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '{}', ?1),
                 ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', '{}', ?1),
                 ('br-ba-salvador', 'br-ba', 'municipality', 'Salvador', '2927408', '{}', ?1),
                 ('br-mt-boa-esperanca-do-norte', 'br-pe', 'municipality', 'Boa Esperança do Norte', '5101837', '{}', ?1),
                 ('ter_rgi_ime_260001', NULL, 'immediate_region', 'RGI Recife', '260001', '{}', ?1)",
                &[SqlParam::from(now)],
            )?;
            tx.execute(
                "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, active, can_receive_direct_dispatch, sla_days, created_at)
                 VALUES ('au-pe', 'Gov PE', 'executive', 'executive_head', 'state', 1, 1, 15, ?1)",
                &[SqlParam::from(now)],
            )?;
            tx.execute(
                "INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at) VALUES
                 ('br-pe-recife', 'populacao_total', 15000000000, 'hab', 2024, 'ibge', ?1),
                 ('br-pe-olinda', 'populacao_total', 4000000000, 'hab', 2024, 'ibge', ?1),
                 ('br-ba-salvador', 'populacao_total', 25000000000, 'hab', 2024, 'ibge', ?1),
                 ('br-mt-boa-esperanca-do-norte', 'populacao_total', 60000000, 'hab', 2024, 'ibge', ?1),
                 ('br-pe-recife', 'idhm', 8000, 'indice_0_1', 2024, 'pnud', ?1),
                 ('br-pe-olinda', 'idhm', 7500, 'indice_0_1', 2024, 'pnud', ?1),
                 ('br-ba-salvador', 'idhm', 7600, 'indice_0_1', 2024, 'pnud', ?1),
                 ('br-mt-boa-esperanca-do-norte', 'idhm', 6000, 'indice_0_1', 2024, 'pnud', ?1)",
                &[SqlParam::from(now)],
            )?;
            // Solitary 'logged' report in Recife MUST NOT trigger vital collapse
            tx.execute(
                "INSERT INTO algedonic_signals (
                    id, protocol_code, territory_id, policy_domain_code, demand_nature,
                    federative_sphere, primary_authority_unit_id, severity, summary,
                    reporter_pseudonym_hash, trust_tier, created_at, updated_at
                 ) VALUES (
                    'sig-logged-1', 'CAP-2026-LOG1', 'br-pe-recife', 'saude', 'service_or_infrastructure_gap',
                    'municipal', 'au-pe', 5, 'Relato solitário logged', 'h1', 'logged', ?1, ?1
                 )",
                &[SqlParam::from(now)],
            )?;
            // Corroborated severity>=4 signals in Olinda (pop >= 5k, k >= 5 -> visible in drilldown!)
            for i in 0..5 {
                tx.execute(
                    "INSERT INTO algedonic_signals (
                        id, protocol_code, territory_id, policy_domain_code, demand_nature,
                        federative_sphere, primary_authority_unit_id, severity, summary,
                        reporter_pseudonym_hash, trust_tier, created_at, updated_at
                     ) VALUES (?1, ?2, 'br-pe-olinda', 'saude', 'service_or_infrastructure_gap',
                        'municipal', 'au-pe', 4, 'Crise confirmada', ?3, 'corroborated', ?4, ?4)",
                    &[
                        SqlParam::from(format!("sig-corr-{i}")),
                        SqlParam::from(format!("CAP-2026-COR{i}")),
                        SqlParam::from(format!("hc-{i}")),
                        SqlParam::from(now),
                    ],
                )?;
            }
            Ok(())
        })
        .expect("seed");

        assert_eq!(uf_id_to_macroregion_id("br-pe"), Some("ter_reg_macro_ne"));
        let macro_edges = seed_macroregions_and_mesh_db(&db, None, Some("2020-01-01"))
            .expect("seed macro with br / br-*");
        assert!(macro_edges >= 4);

        // Add RGI Recife -> Recife & Olinda inside ibge_2017 mesh
        upsert_regional_mesh_db(
            &db,
            &RegionalMeshSeed {
                mesh_id: String::from("ibge_2017"),
                mesh_kind: String::from("ibge_regional_division"),
                vintage_year: 2017,
                valid_from: String::from("2020-01-01"),
                valid_to: None,
                is_exact_partition: true,
                source_name: String::from("test"),
            },
            &[
                RegionalMembershipSeed {
                    parent_territory_id: String::from("br-pe"),
                    child_territory_id: String::from("ter_rgi_ime_260001"),
                    valid_from: String::from("2020-01-01"),
                    valid_to: None,
                    source_sha256: String::new(),
                },
                RegionalMembershipSeed {
                    parent_territory_id: String::from("ter_rgi_ime_260001"),
                    child_territory_id: String::from("br-pe-recife"),
                    valid_from: String::from("2020-01-01"),
                    valid_to: None,
                    source_sha256: String::new(),
                },
                RegionalMembershipSeed {
                    parent_territory_id: String::from("ter_rgi_ime_260001"),
                    child_territory_id: String::from("br-pe-olinda"),
                    valid_from: String::from("2020-01-01"),
                    valid_to: None,
                    source_sha256: String::new(),
                },
            ],
        )
        .expect("seed ibge_2017");

        // Compute RGI rollup first, then ibge_macro_5 in topological order
        let rgi_snaps = recompute_regional_rollups_from_leaves_db(
            &db,
            "ibge_2017",
            2024,
            "idhm",
            false,
            Some("frost-manifest-rgi"),
            Some(10),
        )
        .expect("recompute ibge_2017 idhm");
        let rgi_snap = rgi_snaps
            .iter()
            .find(|s| s.territory_id == "ter_rgi_ime_260001")
            .expect("RGI snap");
        // idhm 0.800 (Recife) + 0.750 (Olinda) -> scaled by 10_000 -> ~789_473 ppm (NOT 0.78%!)
        let ratio = rgi_snap.ratio_ppm.expect("idhm ratio");
        assert!(ratio > 750_000 && ratio < 810_000, "unexpected idhm ratio_ppm: {ratio}");
        // Olinda corroborated signals triggered algedonic_global on RGI; Recife's solitary 'logged' did NOT
        assert!(rgi_snap.algedonic_global);
        // LPA2v: mu > 0 (favorable from known IDHM) and lambda > 0 (collapse in Olinda)
        assert!(rgi_snap.lpa2v_mu > 500_000);
        assert!(rgi_snap.lpa2v_lambda > 0);

        // Provisional recompute MUST NOT downgrade sealed FROST snapshot on same manifest
        let rgi_prov_retry = recompute_regional_rollups_from_leaves_db(
            &db,
            "ibge_2017",
            2024,
            "idhm",
            true,
            None,
            Some(0),
        )
        .expect("retry provisional");
        let rgi_after = rgi_prov_retry
            .iter()
            .find(|s| s.territory_id == "ter_rgi_ime_260001")
            .expect("RGI after retry");
        assert!(!rgi_after.is_provisional, "sealed FROST snapshot must not downgrade");
        assert_eq!(
            rgi_after.synced_frost_manifest_sha256.as_deref(),
            Some("frost-manifest-rgi")
        );

        // ibge_macro_5 sees Boa Esperança do Norte (5101837) as pre-emancipation in 2024 (< 2025)
        // and propagates algedonic_rgi_cluster to Pernambuco
        let macro_snaps = recompute_regional_rollups_from_leaves_db(
            &db,
            DEFAULT_MACROREGION_MESH_ID,
            2024,
            "idhm",
            true,
            None,
            Some(0),
        )
        .expect("recompute macro_5 idhm");
        let pe_snap = macro_snaps
            .iter()
            .find(|s| s.territory_id == "br-pe")
            .expect("PE snap");
        assert_eq!(pe_snap.n_not_askable, 1, "5101837 must be pre-emancipation in 2024");
        assert!(pe_snap.algedonic_rgi_cluster, "PE must observe RGI algedonic cluster");

        // Drilldown exposes exact count when pop >= 5k and k >= 5 (Olinda=5), suppresses when k < 5 (Recife=0)
        let drill = get_region_drilldown_db(&db, "ibge_2017", "ter_rgi_ime_260001", 2024, "idhm")
            .expect("drill")
            .expect("some");
        let olinda = drill
            .children
            .iter()
            .find(|c| c.municipality_id == "br-pe-olinda")
            .expect("olinda");
        assert!(!olinda.suppressed_small_cell);
        assert_eq!(olinda.open_critical_signals, Some(5));
        let recife = drill
            .children
            .iter()
            .find(|c| c.municipality_id == "br-pe-recife")
            .expect("recife");
        assert!(recife.suppressed_small_cell);
        assert_eq!(recife.open_critical_signals, None);

        // MTE Lista Suja with provenance 'measured_zero' yields Known(0) instead of ApplicableUnknown
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territory_data_provenance (
                    territory_id, axis_code, source_code, source_label, status,
                    reference_year, records_count, checked_at
                 ) VALUES
                    ('br-pe-recife', 'E', 'mte_lista_suja', 'MTE', 'measured_zero', 2024, 0, ?1),
                    ('br-pe-olinda', 'E', 'mte_lista_suja', 'MTE', 'ingested', 2024, 2, ?1)",
                &[SqlParam::from(now)],
            )?;
            tx.execute(
                "INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at)
                 VALUES ('br-pe-olinda', 'mte_lista_suja_empregadores_total', 20000, 'count', 2024, 'mte', ?1)",
                &[SqlParam::from(now)],
            )?;
            Ok(())
        })
        .expect("seed mte");
        let mte_snaps = recompute_regional_rollups_from_leaves_db(
            &db,
            "ibge_2017",
            2024,
            "mte_lista_suja_empregadores_total",
            true,
            None,
            Some(0),
        )
        .expect("mte rollup");
        let mte_rgi = mte_snaps
            .iter()
            .find(|s| s.territory_id == "ter_rgi_ime_260001")
            .expect("mte rgi");
        assert_eq!(mte_rgi.n_known, 2);
        assert_eq!(mte_rgi.num_sum_text, "2");
    }

    #[test]
    fn transversal_meshes_flows_and_intersectional_sanitation_gaps_persist_in_i128() {
        let db = CivicSqlDb::open_sqlite(std::path::Path::new(":memory:")).expect("open mem");
        db.init_schema().expect("schema");
        let now = "2026-12-08T00:00:00Z";
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at) VALUES
                    ('br-pe', NULL, 'state', 'Pernambuco', '26', '{}', ?1),
                    ('br-pe-rec', 'br-pe', 'municipality', 'Recife', '2611606', '{}', ?1),
                    ('br-pe-oli', 'br-pe', 'municipality', 'Olinda', '2609600', '{}', ?1),
                    ('rec-bv', 'br-pe-rec', 'neighborhood', 'Boa Viagem', NULL, '{}', ?1),
                    ('rec-coque', 'br-pe-rec', 'neighborhood', 'Coque', NULL, '{\"is_favela\":true}', ?1)",
                &[SqlParam::from(now)],
            )?;
            tx.execute(
                "INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at) VALUES
                    ('br-pe-rec', 'populacao_total', 15000000000, 'hab', 2024, 'IBGE', ?1),
                    ('br-pe-oli', 'populacao_total', 3500000000, 'hab', 2024, 'IBGE', ?1),
                    ('br-pe-rec', 'saneamento_adequado_pct', 700000, '%', 2024, 'SNIS', ?1),
                    ('br-pe-oli', 'saneamento_adequado_pct', 600000, '%', 2024, 'SNIS', ?1),
                    ('rec-bv', 'saneamento_adequado_pct', 900000, '%', 2024, 'Censo', ?1),
                    ('rec-coque', 'saneamento_adequado_pct', 300000, '%', 2024, 'Censo', ?1)",
                &[SqlParam::from(now)],
            )?;
            Ok(())
        })
        .expect("seed transversal");

        // 1. Seed transversal meshes rm_ride, sus_cir, munic_consortia
        for (mesh_id, kind, group_id, name) in [
            ("rm_recife", MESH_KIND_RM_RIDE, "rm-pe-recife", "RM Recife"),
            ("sus_cir_pe", MESH_KIND_SUS_CIR, "cir-pe-01", "CIR I Pernambuco"),
            ("munic_cons_pe", MESH_KIND_MUNIC_CONSORTIA, "cons-pe-rmr", "Consórcio RMR"),
        ] {
            let cnt = seed_transversal_mesh_db(
                &db,
                &RegionalMeshSeed {
                    mesh_id: String::from(mesh_id),
                    mesh_kind: String::from(kind),
                    vintage_year: 2024,
                    valid_from: String::from("2024-01-01"),
                    valid_to: None,
                    is_exact_partition: false,
                    source_name: String::from("IBGE_MUNIC"),
                },
                &[TransversalMeshGroupSeed {
                    group_id: String::from(group_id),
                    name: String::from(name),
                    ibge_code: None,
                    member_municipality_ids: vec![
                        String::from("br-pe-rec"),
                        String::from("br-pe-oli"),
                    ],
                }],
            )
            .expect("seed transversal mesh");
            assert_eq!(cnt, 2);
        }

        // 2. Rollup on sus_cir carries intra_mun_sanitation_gap_ppm (900k - 300k = 600_000) & favela_sanitation_gap_ppm (600_000)
        let cir_snaps = recompute_regional_rollups_from_leaves_db(
            &db,
            "sus_cir_pe",
            2024,
            "saneamento_adequado_pct",
            true,
            None,
            Some(0),
        )
        .expect("recompute sus_cir");
        assert_eq!(cir_snaps.len(), 1);
        assert_eq!(cir_snaps[0].intra_mun_sanitation_gap_ppm, Some(600_000));
        assert_eq!(cir_snaps[0].favela_sanitation_gap_ppm, Some(600_000));

        let fetched = get_region_rollup_db(&db, "sus_cir_pe", "cir-pe-01", 2024, "saneamento_adequado_pct")
            .expect("get cir rollup")
            .expect("some");
        assert_eq!(fetched.intra_mun_sanitation_gap_ppm, Some(600_000));
        assert_eq!(fetched.favela_sanitation_gap_ppm, Some(600_000));

        let gaps = get_territory_intersectional_sanitation_gaps_db(&db, "br-pe-rec", 2024)
            .expect("gaps");
        assert_eq!(gaps.intra_mun_sanitation_gap_ppm, Some(600_000));
        assert_eq!(gaps.favela_sanitation_gap_ppm, Some(600_000));

        // 3. Inter-municipal flows (REGIC 2018 & DATASUS SIH OD)
        let flow_n = upsert_territory_flows_db(
            &db,
            &[
                TerritoryFlowInput {
                    flow_kind: TerritoryFlowKind::Regic2018,
                    origin_territory_id: String::from("br-pe-oli"),
                    destination_territory_id: String::from("br-pe-rec"),
                    reference_year: 2018,
                    flow_count: 125_000,
                    flow_value_x10000: 0,
                    flow_share_ppm: 780_000,
                    policy_domain_code: None,
                    source_name: String::from("IBGE REGIC 2018"),
                    metadata_json: None,
                },
                TerritoryFlowInput {
                    flow_kind: TerritoryFlowKind::DatasusSihOd,
                    origin_territory_id: String::from("br-pe-oli"),
                    destination_territory_id: String::from("br-pe-rec"),
                    reference_year: 2024,
                    flow_count: 8_400,
                    flow_value_x10000: 14_500_000_000,
                    flow_share_ppm: 640_000,
                    policy_domain_code: None,
                    source_name: String::from("DATASUS SIH"),
                    metadata_json: None,
                },
            ],
        )
        .expect("upsert flows");
        assert_eq!(flow_n, 2);

        let flows = list_territory_flows_db(&db, "br-pe-rec", Some(TerritoryFlowKind::Regic2018), None)
            .expect("list flows");
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].flow_share_ppm, 780_000);
    }
}
