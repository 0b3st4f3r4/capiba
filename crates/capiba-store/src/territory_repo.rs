//! Territory queries, territorial dossier, LOA domains, public facilities, authorities, and CSOs.

use std::collections::{BTreeMap, HashMap, HashSet};

use capiba_core::civic_stoch::{ExilePhase, RehabLattice, RehabPolicy};
use capiba_core::cpf::normalize_pt_ascii;
use capiba_core::sha256::sha256;
#[cfg(feature = "sqlite")]
use rusqlite::{Connection, OptionalExtension, Row, params, params_from_iter};
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(feature = "sqlite")]
use serde_json::json;

use crate::algedonia_repo::SignalSummaryOut;
#[cfg(feature = "sqlite")]
use crate::algedonia_repo::list_signals_page_filtered;
use crate::error::{StoreError, StoreResult};
#[cfg(feature = "sqlite")]
use crate::ledger_repo::{append_event, utc_now_iso};
#[cfg(feature = "sqlite")]
use crate::routing_repo::{
    TERRITORY_ANCESTRY_SQL, TERRITORY_SUBTREE_SQL, get_territory_ancestry,
};
use crate::sql_db::{SqlExec, SqlParam};
#[cfg(feature = "sqlite")]
use crate::sql_db::SqliteConnRef;

#[cfg(feature = "sqlite")]
fn parse_json_obj(raw: Option<String>) -> Value {
    raw.and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyDomainOut {
    pub code: String,
    pub popular_label: String,
    pub loa_function_code: String,
    pub loa_subfunction_codes: String,
    pub pilot_priority: bool,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerritoryOut {
    pub id: String,
    pub parent_id: Option<String>,
    pub level: String,
    pub name: String,
    pub ibge_code: Option<String>,
    pub geometry_ref: Option<String>,
    pub centroid_lat: Option<f64>,
    pub centroid_lon: Option<f64>,
    pub metadata: Value,
}

pub const CODD_TAG_KNOWN: u8 = 0;
pub const CODD_TAG_APPLICABLE_UNKNOWN: u8 = 1;
pub const CODD_TAG_INAPPLICABLE: u8 = 2;
pub const CODD_TAG_NOT_ASKABLE: u8 = 3;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerritoryIndicatorCoddRow {
    #[serde(flatten)]
    pub indicator: TerritoryIndicatorOut,
    pub codd_tag: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerritoryIndicatorOut {
    pub metric_key: String,
    pub metric_value: f64,
    pub metric_value_x10000: i64,
    pub unit: String,
    pub reference_year: i64,
    pub source_name: String,
    pub source_url: Option<String>,
    #[serde(default)]
    pub is_provisional: bool,
    #[serde(default)]
    pub reference_period: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aggregated_subdivisions_covered: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aggregated_subdivisions_total: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage_ratio_ppm: Option<i64>,
    #[serde(default)]
    pub municipal_fallback: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecological_scale: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicFacilityOut {
    pub id: String,
    pub territory_id: String,
    pub facility_type: String,
    pub managing_sphere: String,
    pub policy_domain_code: Option<String>,
    pub managing_authority_id: Option<String>,
    pub name: String,
    pub address: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub source_name: String,
    pub metadata: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorityUnitOut {
    pub id: String,
    pub parent_unit_id: Option<String>,
    pub name: String,
    pub branch: String,
    pub unit_kind: String,
    pub scope_level: String,
    pub can_receive_direct_dispatch: bool,
    pub escalation_target_id: Option<String>,
    pub sla_days: i64,
    pub official_channels: Value,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommunityOrgOut {
    pub id: String,
    pub name: String,
    pub territory_id: String,
    pub org_type: String,
    pub verification_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_pem: Option<String>,
    pub contact_public: Value,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerritoryDossierOut {
    pub territory: TerritoryOut,
    pub children: Vec<TerritoryOut>,
    pub indicators: Vec<TerritoryIndicatorOut>,
    pub facilities_by_type: BTreeMap<String, i64>,
    pub facilities: Vec<PublicFacilityOut>,
    pub authorities: Vec<AuthorityUnitOut>,
    pub community_orgs: Vec<CommunityOrgOut>,
    pub signals: Vec<SignalSummaryOut>,
    #[serde(default)]
    pub flagged_anomaly_count: i64,
    #[serde(default)]
    pub data_resolution_note: Option<String>,
}

#[cfg(feature = "sqlite")]
fn row_to_territory(r: &Row<'_>) -> rusqlite::Result<TerritoryOut> {
    Ok(TerritoryOut {
        id: r.get("id")?,
        parent_id: r.get("parent_id")?,
        level: r.get("level")?,
        name: r.get("name")?,
        ibge_code: r.get("ibge_code")?,
        geometry_ref: r.get("geometry_ref")?,
        centroid_lat: r.get("centroid_lat")?,
        centroid_lon: r.get("centroid_lon")?,
        metadata: parse_json_obj(r.get("metadata_json")?),
    })
}

#[cfg(feature = "sqlite")]
fn row_to_facility(r: &Row<'_>) -> rusqlite::Result<PublicFacilityOut> {
    Ok(PublicFacilityOut {
        id: r.get("id")?,
        territory_id: r.get("territory_id")?,
        facility_type: r.get("facility_type")?,
        managing_sphere: r.get("managing_sphere")?,
        policy_domain_code: r.get("policy_domain_code")?,
        managing_authority_id: r.get("managing_authority_id")?,
        name: r.get("name")?,
        address: r.get("address")?,
        lat: r.get("lat")?,
        lon: r.get("lon")?,
        source_name: r.get("source_name")?,
        metadata: parse_json_obj(r.get("metadata_json")?),
    })
}

#[cfg(feature = "sqlite")]
fn row_to_authority(r: &Row<'_>) -> rusqlite::Result<AuthorityUnitOut> {
    Ok(AuthorityUnitOut {
        id: r.get("id")?,
        parent_unit_id: r.get("parent_unit_id")?,
        name: r.get("name")?,
        branch: r.get("branch")?,
        unit_kind: r.get("unit_kind")?,
        scope_level: r.get("scope_level")?,
        can_receive_direct_dispatch: r.get::<_, i64>("can_receive_direct_dispatch")? != 0,
        escalation_target_id: r.get("escalation_target_id")?,
        sla_days: r.get("sla_days")?,
        official_channels: parse_json_obj(r.get("official_channels_json")?),
        active: r.get::<_, i64>("active")? != 0,
    })
}

#[cfg(feature = "sqlite")]
fn row_to_org(r: &Row<'_>) -> rusqlite::Result<CommunityOrgOut> {
    Ok(CommunityOrgOut {
        id: r.get("id")?,
        name: r.get("name")?,
        territory_id: r.get("territory_id")?,
        org_type: r.get("org_type")?,
        verification_status: r.get("verification_status")?,
        public_key_pem: r.get("public_key_pem")?,
        contact_public: parse_json_obj(r.get("contact_public_json")?),
        created_at: r.get("created_at")?,
    })
}

#[cfg(feature = "sqlite")]
pub fn list_domains(conn: &Connection) -> StoreResult<Vec<PolicyDomainOut>> {
    let mut stmt = conn.prepare(
        "SELECT code, popular_label, loa_function_code, loa_subfunction_codes,
                pilot_priority, description
         FROM policy_domains
         ORDER BY pilot_priority DESC, loa_function_code ASC, code ASC",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(PolicyDomainOut {
                code: r.get(0)?,
                popular_label: r.get(1)?,
                loa_function_code: r.get(2)?,
                loa_subfunction_codes: r.get(3)?,
                pilot_priority: r.get::<_, i64>(4)? != 0,
                description: r.get(5)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

#[cfg(feature = "sqlite")]
pub fn list_territories(
    conn: &Connection,
    level: Option<&str>,
    parent_id: Option<&str>,
) -> StoreResult<Vec<TerritoryOut>> {
    let mut clauses: Vec<&str> = Vec::new();
    let mut bind: Vec<String> = Vec::new();
    if let Some(lvl) = level.filter(|s| !s.trim().is_empty()) {
        clauses.push("level = ?");
        bind.push(String::from(lvl));
    }
    if let Some(pid) = parent_id.filter(|s| !s.trim().is_empty()) {
        clauses.push("parent_id = ?");
        bind.push(String::from(pid));
    }
    let mut sql = String::from("SELECT * FROM territories");
    if !clauses.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&clauses.join(" AND "));
    }
    sql.push_str(" ORDER BY level ASC, name ASC");
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params_from_iter(bind.iter()), row_to_territory)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

#[cfg(feature = "sqlite")]
pub fn get_territory_dossier(
    conn: &Connection,
    territory_id: &str,
) -> StoreResult<TerritoryDossierOut> {
    get_territory_dossier_with_anomalies(conn, territory_id, false)
}

#[cfg(feature = "sqlite")]
pub fn get_territory_dossier_with_anomalies(
    conn: &Connection,
    territory_id: &str,
    include_anomalies: bool,
) -> StoreResult<TerritoryDossierOut> {
    let territory: Option<TerritoryOut> = conn
        .query_row(
            "SELECT * FROM territories WHERE id = ?1",
            [territory_id],
            row_to_territory,
        )
        .optional()?;
    let Some(territory) = territory else {
        return Err(StoreError::NotFound(format!(
            "Território inexistente: {territory_id}"
        )));
    };

    let mut cstmt = conn.prepare(
        "SELECT * FROM territories
         WHERE parent_id = ?1
         ORDER BY CASE level
             WHEN 'rpa_or_district' THEN 1
             WHEN 'neighborhood' THEN 2
             WHEN 'census_tract' THEN 3
             WHEN 'custom_zone' THEN 4
             ELSE 5
         END, name ASC",
    )?;
    let children = cstmt
        .query_map([territory_id], row_to_territory)?
        .collect::<Result<Vec<_>, _>>()?;

    let has_codd = sqlite_territory_indicators_has_codd_tag(conn);
    let ind_sql = if has_codd {
        "SELECT metric_key, metric_value_x10000, unit, reference_year, source_name, source_url,
                COALESCE(is_provisional, 0), reference_period
         FROM territory_indicators
         WHERE territory_id = ?1 AND COALESCE(codd_tag, 0) = 0
         ORDER BY metric_key ASC, reference_year DESC"
    } else {
        "SELECT metric_key, metric_value_x10000, unit, reference_year, source_name, source_url,
                COALESCE(is_provisional, 0), reference_period
         FROM territory_indicators
         WHERE territory_id = ?1
         ORDER BY metric_key ASC, reference_year DESC"
    };
    let mut istmt = conn.prepare(ind_sql)?;
    let mut indicators = istmt
        .query_map([territory_id], |r| {
            let val_x10000: i64 = r.get(1)?;
            Ok(TerritoryIndicatorOut {
                metric_key: r.get(0)?,
                metric_value: (val_x10000 as f64) / 10_000.0,
                metric_value_x10000: val_x10000,
                unit: r.get(2)?,
                reference_year: r.get(3)?,
                source_name: r.get(4)?,
                source_url: r.get(5)?,
                is_provisional: r.get::<_, i64>(6)? != 0,
                reference_period: r.get(7)?,
                aggregated_subdivisions_covered: None,
                aggregated_subdivisions_total: None,
                coverage_ratio_ppm: None,
                municipal_fallback: false,
                ecological_scale: None,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let direct_indicators_empty = indicators.is_empty();
    append_aggregated_descendant_indicators(conn, territory_id, &mut indicators)?;

    let is_sub_municipal = matches!(
        territory.level.as_str(),
        "rpa_or_district" | "neighborhood" | "census_tract" | "custom_zone"
    );
    let inherited_mun_indicators = if is_sub_municipal {
        load_inherited_municipality_indicators(conn, territory_id)?
    } else {
        Vec::new()
    };

    let fac_sql = format!(
        "SELECT * FROM public_facilities WHERE territory_id IN ({TERRITORY_SUBTREE_SQL})
         ORDER BY facility_type ASC, name ASC"
    );
    let mut fstmt = conn.prepare(&fac_sql)?;
    let facilities = fstmt
        .query_map([territory_id], row_to_facility)?
        .collect::<Result<Vec<_>, _>>()?;

    let mut facilities_by_type = BTreeMap::new();
    for f in &facilities {
        *facilities_by_type.entry(f.facility_type.clone()).or_insert(0) += 1;
    }

    let auth_sql = format!(
        "SELECT DISTINCT u.*
         FROM authority_units u
         JOIN authority_territories at ON at.authority_unit_id = u.id
         WHERE at.territory_id IN ({TERRITORY_ANCESTRY_SQL}) AND u.active = 1
         ORDER BY CASE u.scope_level
             WHEN 'sub_municipal' THEN 1
             WHEN 'municipal' THEN 2
             WHEN 'state' THEN 3
             ELSE 4
         END, u.name ASC"
    );
    let mut astmt = conn.prepare(&auth_sql)?;
    let authorities = astmt
        .query_map([territory_id], row_to_authority)?
        .collect::<Result<Vec<_>, _>>()?;

    let org_sql = format!(
        "SELECT * FROM community_orgs WHERE territory_id IN ({TERRITORY_SUBTREE_SQL})
         ORDER BY CASE WHEN verification_status = 'verified' THEN 0 ELSE 1 END, name ASC"
    );
    let mut ostmt = conn.prepare(&org_sql)?;
    let community_orgs = ostmt
        .query_map([territory_id], row_to_org)?
        .collect::<Result<Vec<_>, _>>()?;

    let anomaly_sql = format!(
        "SELECT COUNT(*) FROM algedonic_signals
         WHERE territory_id IN ({TERRITORY_SUBTREE_SQL})
           AND trust_tier = 'flagged_anomaly'"
    );
    let flagged_anomaly_count: i64 =
        conn.query_row(&anomaly_sql, [territory_id], |r| r.get(0))?;

    let (signals, _): (Vec<SignalSummaryOut>, i64) = list_signals_page_filtered(
        conn,
        Some(territory_id),
        None,
        None,
        None,
        !include_anomalies,
        50,
        0,
    )?;

    let data_resolution_note = finalize_sub_municipal_dossier_indicators(
        &territory.level,
        direct_indicators_empty,
        facilities.is_empty(),
        &mut indicators,
        inherited_mun_indicators,
    );

    Ok(TerritoryDossierOut {
        territory,
        children,
        indicators,
        facilities_by_type,
        facilities,
        authorities,
        community_orgs,
        signals,
        flagged_anomaly_count,
        data_resolution_note,
    })
}

#[cfg(feature = "sqlite")]
pub fn list_facilities(
    conn: &Connection,
    territory_id: Option<&str>,
    facility_type: Option<&str>,
    policy_domain_code: Option<&str>,
) -> StoreResult<Vec<PublicFacilityOut>> {
    let mut clauses: Vec<String> = Vec::new();
    let mut bind: Vec<String> = Vec::new();

    if let Some(tid) = territory_id.filter(|s| !s.trim().is_empty()) {
        clauses.push(format!("territory_id IN ({TERRITORY_SUBTREE_SQL})"));
        bind.push(String::from(tid));
    }
    if let Some(ft) = facility_type.filter(|s| !s.trim().is_empty()) {
        clauses.push(String::from("facility_type = ?"));
        bind.push(String::from(ft));
    }
    if let Some(dom) = policy_domain_code.filter(|s| !s.trim().is_empty()) {
        clauses.push(String::from("policy_domain_code = ?"));
        bind.push(String::from(dom));
    }

    let mut sql = String::from("SELECT * FROM public_facilities");
    if !clauses.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&clauses.join(" AND "));
    }
    sql.push_str(" ORDER BY facility_type ASC, name ASC");
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params_from_iter(bind.iter()), row_to_facility)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

#[cfg(feature = "sqlite")]
pub fn list_authorities(
    conn: &Connection,
    branch: Option<&str>,
    scope_level: Option<&str>,
    unit_kind: Option<&str>,
    territory_id: Option<&str>,
) -> StoreResult<Vec<AuthorityUnitOut>> {
    let mut clauses = vec![String::from("u.active = 1")];
    let mut bind: Vec<String> = Vec::new();
    let mut join_terr = false;

    if let Some(b) = branch.filter(|s| !s.trim().is_empty()) {
        clauses.push(String::from("u.branch = ?"));
        bind.push(String::from(b));
    }
    if let Some(s) = scope_level.filter(|s| !s.trim().is_empty()) {
        clauses.push(String::from("u.scope_level = ?"));
        bind.push(String::from(s));
    }
    if let Some(k) = unit_kind.filter(|s| !s.trim().is_empty()) {
        clauses.push(String::from("u.unit_kind = ?"));
        bind.push(String::from(k));
    }
    if let Some(tid) = territory_id.filter(|s| !s.trim().is_empty()) {
        join_terr = true;
        let anc = get_territory_ancestry(conn, tid)?;
        let ph = vec!["?"; anc.len()].join(",");
        clauses.push(format!("at.territory_id IN ({ph})"));
        bind.extend(anc);
    }

    let mut sql = String::from("SELECT DISTINCT u.* FROM authority_units u");
    if join_terr {
        sql.push_str(" JOIN authority_territories at ON at.authority_unit_id = u.id");
    }
    sql.push_str(" WHERE ");
    sql.push_str(&clauses.join(" AND "));
    sql.push_str(" ORDER BY u.branch ASC, u.scope_level ASC, u.name ASC");

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params_from_iter(bind.iter()), row_to_authority)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

#[cfg(feature = "sqlite")]
pub fn list_community_orgs(
    conn: &Connection,
    territory_id: Option<&str>,
    verified_only: bool,
) -> StoreResult<Vec<CommunityOrgOut>> {
    let mut clauses: Vec<String> = Vec::new();
    let mut bind: Vec<String> = Vec::new();

    if let Some(tid) = territory_id.filter(|s| !s.trim().is_empty()) {
        clauses.push(format!("territory_id IN ({TERRITORY_SUBTREE_SQL})"));
        bind.push(String::from(tid));
    }
    if verified_only {
        clauses.push(String::from("verification_status = 'verified'"));
    }

    let mut sql = String::from("SELECT * FROM community_orgs");
    if !clauses.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&clauses.join(" AND "));
    }
    sql.push_str(" ORDER BY CASE WHEN verification_status = 'verified' THEN 0 ELSE 1 END, name ASC");

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params_from_iter(bind.iter()), row_to_org)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MunicipalitySummaryOut {
    pub id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub uf: String,
    pub ibge_code: Option<String>,
    pub centroid_lat: Option<f64>,
    pub centroid_lon: Option<f64>,
    pub population: Option<i64>,
    pub subregions_count: i64,
    pub neighborhoods_count: i64,
    pub facilities_count: i64,
    pub signals_count: i64,
    pub metadata: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogMunicipalityOut {
    pub ibge_code: String,
    pub name: String,
    pub uf: String,
    pub state_name: String,
    pub region_name: String,
    pub centroid_lat: Option<f64>,
    pub centroid_lon: Option<f64>,
    pub population: Option<i64>,
    pub active_territory_id: Option<String>,
}

#[cfg(feature = "sqlite")]
pub fn list_active_municipalities(conn: &Connection) -> StoreResult<Vec<MunicipalitySummaryOut>> {
    use std::collections::HashMap;

    // 1. Only municipalities with a provisioned municipal institutional network (~4ms)
    let mut stmt = conn.prepare(
        "SELECT DISTINCT
            m.id, m.parent_id, m.name, m.ibge_code, m.centroid_lat, m.centroid_lon, m.metadata_json
         FROM authority_territories at
         JOIN territories m ON m.id = at.territory_id
         WHERE m.level = 'municipality'
         ORDER BY m.name ASC",
    )?;
    struct MunicipalityBaseRow {
        id: String,
        parent_id: Option<String>,
        name: String,
        ibge_code: Option<String>,
        clat: Option<f64>,
        clon: Option<f64>,
        meta_raw: Option<String>,
    }
    let base: Vec<MunicipalityBaseRow> = stmt
        .query_map([], |r| {
            Ok(MunicipalityBaseRow {
                id: r.get(0)?,
                parent_id: r.get(1)?,
                name: r.get(2)?,
                ibge_code: r.get(3)?,
                clat: r.get(4)?,
                clon: r.get(5)?,
                meta_raw: r.get(6)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    if base.is_empty() {
        return Ok(Vec::new());
    }

    // 2. Subregion (`rpa_or_district`) -> municipality map (~0.3ms)
    let mut sub_to_mun: HashMap<String, String> = HashMap::new();
    let mut sub_cnt_by_mun: HashMap<String, i64> = HashMap::new();
    {
        let mut s = conn.prepare(
            "SELECT id, parent_id FROM territories WHERE level = 'rpa_or_district' AND parent_id IS NOT NULL",
        )?;
        for r in s
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .flatten()
        {
            *sub_cnt_by_mun.entry(r.1.clone()).or_insert(0) += 1;
            sub_to_mun.insert(r.0, r.1);
        }
    }

    // 3. Neighborhood counts grouped by parent_id, rolled up to municipality (~11ms)
    let mut nb_cnt_by_mun: HashMap<String, i64> = HashMap::new();
    {
        let mut s = conn.prepare(
            "SELECT parent_id, COUNT(*) FROM territories WHERE level = 'neighborhood' AND parent_id IS NOT NULL GROUP BY parent_id",
        )?;
        for r in s
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
            .flatten()
        {
            let mun = sub_to_mun.get(&r.0).cloned().unwrap_or(r.0);
            *nb_cnt_by_mun.entry(mun).or_insert(0) += r.1;
        }
    }

    // 4. Public facilities grouped by (territory_id, parent_id) -> municipality (~10ms; filters active INEP schools)
    let mut fac_cnt_by_mun: HashMap<String, i64> = HashMap::new();
    {
        let active_fac_f =
            crate::official_index::sqlite_active_facilities_filter(conn, Some("f"))?;
        let fac_sql = format!(
            "SELECT t.id, t.level, t.parent_id, COUNT(*)
             FROM public_facilities f
             JOIN territories t ON t.id = f.territory_id
             WHERE {active_fac_f}
             GROUP BY t.id, t.level, t.parent_id"
        );
        let mut s = conn.prepare(&fac_sql)?;
        for r in s
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            })?
            .flatten()
        {
            let mun = if r.1 == "municipality" {
                r.0
            } else if let Some(pid) = r.2 {
                sub_to_mun.get(&pid).cloned().unwrap_or(pid)
            } else {
                r.0
            };
            *fac_cnt_by_mun.entry(mun).or_insert(0) += r.3;
        }
    }

    // 5. Algedonic signals grouped by territory -> municipality (~0.1ms)
    let mut sig_cnt_by_mun: HashMap<String, i64> = HashMap::new();
    {
        let mut s = conn.prepare(
            "SELECT t.id, t.level, t.parent_id, COUNT(*)
             FROM algedonic_signals s
             JOIN territories t ON t.id = s.territory_id
             GROUP BY t.id, t.level, t.parent_id",
        )?;
        for r in s
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            })?
            .flatten()
        {
            let mun = if r.1 == "municipality" {
                r.0
            } else if let Some(pid) = r.2 {
                sub_to_mun.get(&pid).cloned().unwrap_or(pid)
            } else {
                r.0
            };
            *sig_cnt_by_mun.entry(mun).or_insert(0) += r.3;
        }
    }

    // 6. Official total population (IBGE Census 2022) per municipality for descending sort (~5ms)
    let mut pop_by_mun: HashMap<String, i64> = HashMap::new();
    {
        let pop_sql = if sqlite_territory_indicators_has_codd_tag(conn) {
            "SELECT ti.territory_id, (ti.metric_value_x10000 + 5000) / 10000
             FROM territory_indicators ti
             JOIN territories t ON t.id = ti.territory_id
             WHERE t.level = 'municipality'
               AND ti.metric_key = 'populacao_total'
               AND COALESCE(ti.codd_tag, 0) = 0
             ORDER BY ti.reference_year ASC, ti.updated_at ASC"
        } else {
            "SELECT ti.territory_id, (ti.metric_value_x10000 + 5000) / 10000
             FROM territory_indicators ti
             JOIN territories t ON t.id = ti.territory_id
             WHERE t.level = 'municipality' AND ti.metric_key = 'populacao_total'
             ORDER BY ti.reference_year ASC, ti.updated_at ASC"
        };
        let mut s = conn.prepare(pop_sql)?;
        for r in s
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
            .flatten()
        {
            pop_by_mun.insert(r.0, r.1);
        }
    }

    let mut out = Vec::with_capacity(base.len());
    for MunicipalityBaseRow {
        id,
        parent_id,
        name,
        ibge_code,
        clat,
        clon,
        meta_raw,
    } in base
    {
        let meta = parse_json_obj(meta_raw);
        let uf = meta
            .get("uf")
            .and_then(Value::as_str)
            .map(str::to_uppercase)
            .or_else(|| {
                parent_id
                    .as_deref()
                    .and_then(|p| p.strip_prefix("br-"))
                    .map(str::to_uppercase)
            })
            .unwrap_or_else(|| String::from("BR"));

        let sub_cnt = sub_cnt_by_mun.get(&id).copied().unwrap_or(0);
        let nb_cnt = nb_cnt_by_mun.get(&id).copied().unwrap_or(0);
        let facilities_count = fac_cnt_by_mun.get(&id).copied().unwrap_or(0);
        let signals_count = sig_cnt_by_mun.get(&id).copied().unwrap_or(0);
        let population = pop_by_mun.get(&id).copied();

        out.push(MunicipalitySummaryOut {
            id,
            parent_id,
            name,
            uf,
            ibge_code,
            centroid_lat: clat,
            centroid_lon: clon,
            population,
            subregions_count: sub_cnt,
            neighborhoods_count: nb_cnt,
            facilities_count,
            signals_count,
            metadata: meta,
        });
    }
    out.sort_by(|a, b| {
        b.population
            .cmp(&a.population)
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(out)
}

#[cfg(feature = "sqlite")]
pub fn list_territories_in_subtree(
    conn: &Connection,
    root_territory_id: &str,
    level: Option<&str>,
) -> StoreResult<Vec<TerritoryOut>> {
    let mut bind: Vec<String> = vec![String::from(root_territory_id)];
    let mut sql = format!("SELECT * FROM territories WHERE id IN ({TERRITORY_SUBTREE_SQL})");
    if let Some(lvl) = level.filter(|s| !s.trim().is_empty()) {
        sql.push_str(" AND level = ?");
        bind.push(String::from(lvl));
    }
    sql.push_str(" ORDER BY level ASC, name ASC");
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params_from_iter(bind.iter()), row_to_territory)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

pub fn count_municipalities_catalog_db(db: &impl SqlExec) -> StoreResult<i64> {
    let row = db
        .query_opt("SELECT COUNT(*) FROM municipalities_catalog", &[])?
        .ok_or_else(|| StoreError::BadRequest(String::from("Falha ao contar municípios.")))?;
    row.get_i64(0)
}

#[cfg(feature = "sqlite")]
pub fn count_municipalities_catalog(conn: &Connection) -> StoreResult<i64> {
    count_municipalities_catalog_db(&SqliteConnRef(conn))
}

#[allow(clippy::too_many_arguments)]
pub fn upsert_catalog_entry_db(
    db: &impl SqlExec,
    ibge_code: &str,
    name: &str,
    uf: &str,
    state_name: &str,
    region_name: &str,
    centroid_lat: Option<f64>,
    centroid_lon: Option<f64>,
    updated_at: &str,
) -> StoreResult<()> {
    let norm = normalize_pt_ascii(name);
    let uf_upper = uf.to_uppercase();
    db.execute(
        "INSERT INTO municipalities_catalog (
            ibge_code, name, uf, state_name, region_name, normalized_name,
            centroid_lat, centroid_lon, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(ibge_code) DO UPDATE SET
            name = excluded.name,
            uf = excluded.uf,
            state_name = excluded.state_name,
            region_name = excluded.region_name,
            normalized_name = excluded.normalized_name,
            centroid_lat = COALESCE(excluded.centroid_lat, municipalities_catalog.centroid_lat),
            centroid_lon = COALESCE(excluded.centroid_lon, municipalities_catalog.centroid_lon),
            updated_at = excluded.updated_at",
        &[
            SqlParam::from(ibge_code),
            SqlParam::from(name),
            SqlParam::from(uf_upper),
            SqlParam::from(state_name),
            SqlParam::from(region_name),
            SqlParam::from(norm),
            SqlParam::from(centroid_lat),
            SqlParam::from(centroid_lon),
            SqlParam::from(updated_at),
        ],
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[cfg(feature = "sqlite")]
pub fn upsert_catalog_entry(
    conn: &Connection,
    ibge_code: &str,
    name: &str,
    uf: &str,
    state_name: &str,
    region_name: &str,
    centroid_lat: Option<f64>,
    centroid_lon: Option<f64>,
    updated_at: &str,
) -> StoreResult<()> {
    upsert_catalog_entry_db(
        &SqliteConnRef(conn),
        ibge_code,
        name,
        uf,
        state_name,
        region_name,
        centroid_lat,
        centroid_lon,
        updated_at,
    )
}

#[cfg(feature = "sqlite")]
pub fn search_municipalities_catalog(
    conn: &Connection,
    query: Option<&str>,
    uf: Option<&str>,
    limit: usize,
) -> StoreResult<Vec<CatalogMunicipalityOut>> {
    let mut clauses: Vec<&str> = Vec::new();
    let mut bind: Vec<rusqlite::types::Value> = Vec::new();

    if let Some(u) = uf.map(str::trim).filter(|s| !s.is_empty()) {
        clauses.push("c.uf = ?");
        bind.push(rusqlite::types::Value::Text(u.to_uppercase()));
    }
    let norm_q = query
        .map(normalize_pt_ascii)
        .filter(|s| !s.is_empty());
    if let Some(ref q) = norm_q {
        clauses.push("(c.normalized_name LIKE ? OR c.ibge_code = ?)");
        bind.push(rusqlite::types::Value::Text(format!("%{q}%")));
        bind.push(rusqlite::types::Value::Text(q.clone()));
    }

    let sql = if clauses.is_empty() {
        String::from(
            "WITH latest_pop AS (
                 SELECT territory_id, (metric_value_x10000 + 5000) / 10000 AS population
                 FROM (
                     SELECT territory_id, metric_value_x10000,
                            ROW_NUMBER() OVER (PARTITION BY territory_id ORDER BY reference_year DESC, updated_at DESC) AS rn
                     FROM territory_indicators
                     WHERE metric_key = 'populacao_total'
                 ) ranked
                 WHERE rn = 1
             ),
             mun_t AS (
                 SELECT ibge_code, MIN(id) AS tid
                 FROM territories
                 WHERE level = 'municipality' AND ibge_code IS NOT NULL
                 GROUP BY ibge_code
             ),
             top_rows AS (
                 SELECT c.ibge_code, c.name, c.uf, c.state_name, c.region_name,
                        c.centroid_lat, c.centroid_lon, m.tid, lp.population
                 FROM municipalities_catalog c
                 LEFT JOIN mun_t m ON m.ibge_code = c.ibge_code
                 LEFT JOIN latest_pop lp ON lp.territory_id = m.tid
                 ORDER BY COALESCE(lp.population, -1) DESC, c.name ASC
                 LIMIT ?
             )
             SELECT ibge_code, name, uf, state_name, region_name,
                    centroid_lat, centroid_lon,
                    CASE
                      WHEN tid IS NOT NULL
                       AND EXISTS (SELECT 1 FROM authority_territories at WHERE at.territory_id = tid)
                      THEN tid
                    END AS active_tid,
                    population
             FROM top_rows",
        )
    } else {
        let mut s = format!(
            "WITH filtered AS (
                 SELECT c.ibge_code, c.name, c.uf, c.state_name, c.region_name,
                        c.centroid_lat, c.centroid_lon, c.normalized_name,
                        (SELECT t2.id FROM territories t2
                         WHERE t2.ibge_code = c.ibge_code AND t2.level = 'municipality'
                         LIMIT 1) AS tid
                 FROM municipalities_catalog c
                 WHERE {}
             ),
             base AS (
                 SELECT ibge_code, name, uf, state_name, region_name,
                        centroid_lat, centroid_lon, normalized_name, tid,
                        (SELECT (ti.metric_value_x10000 + 5000) / 10000
                         FROM territory_indicators ti
                         WHERE ti.territory_id = filtered.tid
                           AND ti.metric_key = 'populacao_total'
                         ORDER BY ti.reference_year DESC, ti.updated_at DESC
                         LIMIT 1) AS population
                 FROM filtered
             ),
             top_rows AS (
                 SELECT ibge_code, name, uf, state_name, region_name,
                        centroid_lat, centroid_lon, tid, population
                 FROM base",
            clauses.join(" AND ")
        );
        if let Some(ref q) = norm_q {
            s.push_str(
                " ORDER BY CASE WHEN normalized_name = ? THEN 0 WHEN normalized_name LIKE ? THEN 1 ELSE 2 END,
                    COALESCE(population, -1) DESC,
                    name ASC LIMIT ?",
            );
            bind.push(rusqlite::types::Value::Text(q.clone()));
            bind.push(rusqlite::types::Value::Text(format!("{q}%")));
        } else {
            s.push_str(
                " ORDER BY COALESCE(population, -1) DESC, name ASC LIMIT ?",
            );
        }
        s.push_str(
            ")
             SELECT ibge_code, name, uf, state_name, region_name,
                    centroid_lat, centroid_lon,
                    CASE
                      WHEN tid IS NOT NULL
                       AND EXISTS (SELECT 1 FROM authority_territories at WHERE at.territory_id = tid)
                      THEN tid
                    END AS active_tid,
                    population
             FROM top_rows",
        );
        s
    };
    bind.push(rusqlite::types::Value::Integer(limit as i64));

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params_from_iter(bind.iter()), |r| {
            Ok(CatalogMunicipalityOut {
                ibge_code: r.get(0)?,
                name: r.get(1)?,
                uf: r.get(2)?,
                state_name: r.get(3)?,
                region_name: r.get(4)?,
                centroid_lat: r.get(5)?,
                centroid_lon: r.get(6)?,
                active_territory_id: r.get(7)?,
                population: r.get(8)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataProvenanceEntryOut {
    pub territory_id: String,
    pub axis_code: String,
    pub source_code: String,
    pub source_label: String,
    pub status: String,
    pub reference_year: Option<i64>,
    pub records_count: i64,
    #[serde(default)]
    pub source_total_records: Option<i64>,
    #[serde(default)]
    pub is_truncated: bool,
    #[serde(default)]
    pub reference_period: Option<String>,
    #[serde(default)]
    pub is_provisional: bool,
    #[serde(default)]
    pub budget_basis: Option<String>,
    pub source_url: Option<String>,
    pub payload_sha256: Option<String>,
    pub detail: String,
    pub checked_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AxisProvenanceSummary {
    pub axis_code: String,
    pub axis_label: String,
    pub ingested: usize,
    pub measured_zero: usize,
    pub inapplicable: usize,
    pub entity_omissions_verified: usize,
    pub pending_connectors: usize,
    pub unavailable: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TerritoryProvenanceReportOut {
    pub territory_id: String,
    pub territory_name: String,
    pub zero_synthetic_policy: bool,
    pub total_sources: usize,
    pub ingested_sources: usize,
    pub measured_zero_sources: usize,
    pub inapplicable_sources: usize,
    pub entity_omissions_verified: usize,
    pub pending_connectors: usize,
    pub unavailable_sources: usize,
    pub axes_summary: Vec<AxisProvenanceSummary>,
    pub sources: Vec<DataProvenanceEntryOut>,
}

#[derive(Debug, Clone, Default)]
pub struct ProvenanceMeta<'a> {
    pub source_total_records: Option<i64>,
    pub is_truncated: bool,
    pub reference_period: Option<&'a str>,
    pub is_provisional: bool,
    pub budget_basis: Option<&'a str>,
}

#[allow(clippy::too_many_arguments)]
pub fn upsert_data_provenance_db(
    db: &impl SqlExec,
    territory_id: &str,
    axis_code: &str,
    source_code: &str,
    source_label: &str,
    status: &str,
    reference_year: Option<i64>,
    records_count: i64,
    source_url: Option<&str>,
    payload_sha256: Option<&str>,
    detail: &str,
    checked_at: &str,
) -> StoreResult<()> {
    upsert_data_provenance_with_meta_db(
        db,
        territory_id,
        axis_code,
        source_code,
        source_label,
        status,
        reference_year,
        records_count,
        source_url,
        payload_sha256,
        detail,
        checked_at,
        &ProvenanceMeta::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn upsert_data_provenance_with_meta_db(
    db: &impl SqlExec,
    territory_id: &str,
    axis_code: &str,
    source_code: &str,
    source_label: &str,
    status: &str,
    reference_year: Option<i64>,
    records_count: i64,
    source_url: Option<&str>,
    payload_sha256: Option<&str>,
    detail: &str,
    checked_at: &str,
    meta: &ProvenanceMeta<'_>,
) -> StoreResult<()> {
    let prev: Option<crate::notifications_repo::PreviousProvenanceSnapshot> = db
        .query_opt(
            "SELECT status, records_count, reference_year, payload_sha256
             FROM territory_data_provenance
             WHERE territory_id = ?1 AND source_code = ?2",
            &[SqlParam::from(territory_id), SqlParam::from(source_code)],
        )?
        .map(|r| {
            Ok::<_, StoreError>(crate::notifications_repo::PreviousProvenanceSnapshot {
                status: r.get_string(0)?,
                records_count: r.get_i64(1)?,
                reference_year: r.get_opt_i64(2)?,
                payload_sha256: r.get_opt_string(3)?,
            })
        })
        .transpose()?;

    db.execute(
        "INSERT INTO territory_data_provenance (
            territory_id, axis_code, source_code, source_label, status,
            reference_year, records_count, source_total_records, is_truncated,
            reference_period, is_provisional, budget_basis,
            source_url, payload_sha256, detail, checked_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
         ON CONFLICT(territory_id, source_code) DO UPDATE SET
            axis_code = excluded.axis_code,
            source_label = excluded.source_label,
            status = excluded.status,
            reference_year = excluded.reference_year,
            records_count = excluded.records_count,
            source_total_records = COALESCE(excluded.source_total_records, territory_data_provenance.source_total_records),
            is_truncated = excluded.is_truncated,
            reference_period = COALESCE(excluded.reference_period, territory_data_provenance.reference_period),
            is_provisional = excluded.is_provisional,
            budget_basis = COALESCE(excluded.budget_basis, territory_data_provenance.budget_basis),
            source_url = CASE
                WHEN excluded.source_url IS NOT NULL AND trim(excluded.source_url) != ''
                THEN excluded.source_url
                ELSE territory_data_provenance.source_url
            END,
            payload_sha256 = CASE
                WHEN excluded.payload_sha256 IS NOT NULL AND trim(excluded.payload_sha256) != ''
                THEN excluded.payload_sha256
                ELSE territory_data_provenance.payload_sha256
            END,
            detail = excluded.detail,
            checked_at = excluded.checked_at",
        &[
            SqlParam::from(territory_id),
            SqlParam::from(axis_code),
            SqlParam::from(source_code),
            SqlParam::from(source_label),
            SqlParam::from(status),
            SqlParam::from(reference_year),
            SqlParam::from(records_count.max(0)),
            SqlParam::from(meta.source_total_records),
            SqlParam::Int(i64::from(meta.is_truncated)),
            SqlParam::from(meta.reference_period),
            SqlParam::Int(i64::from(meta.is_provisional)),
            SqlParam::from(meta.budget_basis),
            SqlParam::from(source_url),
            SqlParam::from(payload_sha256),
            SqlParam::from(detail),
            SqlParam::from(checked_at),
        ],
    )?;

    let _ = crate::notifications_repo::record_provenance_update_notification_db(
        db,
        prev.as_ref(),
        territory_id,
        axis_code,
        source_code,
        source_label,
        status,
        reference_year,
        records_count,
        payload_sha256,
        detail,
        checked_at,
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[cfg(feature = "sqlite")]
pub fn upsert_data_provenance(
    conn: &Connection,
    territory_id: &str,
    axis_code: &str,
    source_code: &str,
    source_label: &str,
    status: &str,
    reference_year: Option<i64>,
    records_count: i64,
    source_url: Option<&str>,
    payload_sha256: Option<&str>,
    detail: &str,
    checked_at: &str,
) -> StoreResult<()> {
    upsert_data_provenance_db(
        &SqliteConnRef(conn),
        territory_id,
        axis_code,
        source_code,
        source_label,
        status,
        reference_year,
        records_count,
        source_url,
        payload_sha256,
        detail,
        checked_at,
    )
}

#[cfg(feature = "sqlite")]
pub fn get_territory_provenance(
    conn: &Connection,
    territory_id: &str,
) -> StoreResult<TerritoryProvenanceReportOut> {
    let terr_name: String = conn
        .query_row(
            "SELECT name FROM territories WHERE id = ?1",
            [territory_id],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| StoreError::NotFound(format!("Território inexistente: {territory_id}")))?;

    let mut stmt = conn.prepare(
        "SELECT territory_id, axis_code, source_code, source_label, status,
                reference_year, records_count, source_total_records, COALESCE(is_truncated, 0),
                reference_period, COALESCE(is_provisional, 0), budget_basis,
                source_url, payload_sha256, detail, checked_at
         FROM territory_data_provenance
         WHERE territory_id = ?1
         ORDER BY axis_code ASC, source_code ASC",
    )?;
    let sources: Vec<DataProvenanceEntryOut> = stmt
        .query_map([territory_id], |r| {
            Ok(DataProvenanceEntryOut {
                territory_id: r.get(0)?,
                axis_code: r.get(1)?,
                source_code: r.get(2)?,
                source_label: r.get(3)?,
                status: r.get(4)?,
                reference_year: r.get(5)?,
                records_count: r.get(6)?,
                source_total_records: r.get(7)?,
                is_truncated: r.get::<_, i64>(8)? != 0,
                reference_period: r.get(9)?,
                is_provisional: r.get::<_, i64>(10)? != 0,
                budget_basis: r.get(11)?,
                source_url: r.get(12)?,
                payload_sha256: r.get(13)?,
                detail: r.get(14)?,
                checked_at: r.get(15)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let axis_defs: &[(&str, &str)] = &[
        ("A", "Eixo A — Dinheiro Público Real (SICONFI, PNCP, QSA, Emendas)"),
        ("B", "Eixo B — Rede Física Real (CNES, INEP, SUAS, SIPIA, OSCs)"),
        ("C", "Eixo C — Socioeconômico e Resultados Reais (Censo 2022, IDEB, SNIS, SIM)"),
        ("D", "Eixo D — Representação Política Real (TSE 2022/2024 — 3 Esferas)"),
        ("E", "Eixo E — Geometria Oficial Intrabairro (IBGE Malhas/Bairros/Setores)"),
        ("F", "Eixo F — Canais Oficiais de Protocolo (Fala.BR/CGU, SIPIA, .gov.br)"),
    ];

    let mut axes_summary = Vec::with_capacity(axis_defs.len());
    for &(code, label) in axis_defs {
        let mut ingested = 0;
        let mut measured_zero = 0;
        let mut inapplicable = 0;
        let mut omissions = 0;
        let mut pending = 0;
        let mut unavailable = 0;
        for s in sources.iter().filter(|x| x.axis_code == code) {
            match s.status.as_str() {
                "ingested" => ingested += 1,
                "measured_zero" => measured_zero += 1,
                "inapplicable" => inapplicable += 1,
                "entity_omission_verified" => omissions += 1,
                "connector_pending" => pending += 1,
                "source_unavailable" => unavailable += 1,
                _ => {}
            }
        }
        axes_summary.push(AxisProvenanceSummary {
            axis_code: String::from(code),
            axis_label: String::from(label),
            ingested,
            measured_zero,
            inapplicable,
            entity_omissions_verified: omissions,
            pending_connectors: pending,
            unavailable,
        });
    }

    let ingested_sources = sources.iter().filter(|s| s.status == "ingested").count();
    let measured_zero_sources = sources.iter().filter(|s| s.status == "measured_zero").count();
    let inapplicable_sources = sources.iter().filter(|s| s.status == "inapplicable").count();
    let entity_omissions_verified = sources
        .iter()
        .filter(|s| s.status == "entity_omission_verified")
        .count();
    let pending_connectors = sources
        .iter()
        .filter(|s| s.status == "connector_pending")
        .count();
    let unavailable_sources = sources
        .iter()
        .filter(|s| s.status == "source_unavailable")
        .count();

    Ok(TerritoryProvenanceReportOut {
        territory_id: territory_id.to_owned(),
        territory_name: terr_name,
        zero_synthetic_policy: true,
        total_sources: sources.len(),
        ingested_sources,
        measured_zero_sources,
        inapplicable_sources,
        entity_omissions_verified,
        pending_connectors,
        unavailable_sources,
        axes_summary,
        sources,
    })
}

pub fn is_synthetic_community_org(org_id: &str) -> bool {
    org_id.ends_with("-forum-cidadao") || org_id == "org-rpa4-pendente-demo"
}

#[cfg(feature = "sqlite")]
pub fn ensure_verified_active_osc(conn: &Connection, org_id: &str) -> StoreResult<()> {
    if is_synthetic_community_org(org_id) {
        return Err(StoreError::BadRequest(String::from(
            "Organizações sintéticas não possuem poder testemunhal no Capiba.",
        )));
    }
    let status: Option<String> = conn
        .query_row(
            "SELECT verification_status FROM community_orgs WHERE id = ?1",
            [org_id],
            |r| r.get(0),
        )
        .optional()?;
    if status.as_deref() != Some("verified") {
        return Err(StoreError::BadRequest(String::from(
            "Apenas organizações populares reais verificadas possuem poder testemunhal.",
        )));
    }
    let phase: Option<String> = conn
        .query_row(
            "SELECT phase FROM community_org_rehab_states WHERE org_id = ?1",
            [org_id],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(p) = phase
        && p != "active"
    {
        return Err(StoreError::Conflict(format!(
            "Organização '{org_id}' está em fase '{p}' (sem poder testemunhal)."
        )));
    }
    Ok(())
}

pub fn default_osc_rehab_policy() -> RehabPolicy {
    RehabPolicy::new(2, 3, 1)
        .expect("valid RehabPolicy")
        .with_max_generations(Some(3))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OscRehabStateOut {
    pub org_id: String,
    pub generation: u64,
    pub phase: String,
    pub has_witness_power: bool,
    pub conductance_cap_millionths: i64,
    pub attested_fraud_count: usize,
    pub vigil_ticks: u64,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pharmacovigilance_entered_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct StoredRehabLogEntry {
    pub(crate) kind: String, // "quarantine" | "advance"
    pub(crate) voter_id_hex: String,
    pub(crate) fraud_digest_hex: Option<String>,
    pub(crate) vigil_ticks: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) recorded_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) phase_after: Option<String>,
}

pub(crate) fn phase_to_str(phase: ExilePhase) -> &'static str {
    match phase {
        ExilePhase::Quarantined => "quarantined",
        ExilePhase::Canary => "canary",
        ExilePhase::Pharmacovigilance => "pharmacovigilance",
        ExilePhase::Active => "active",
    }
}

pub(crate) fn decode_hex32(hex_str: &str, label: &str) -> StoreResult<[u8; 32]> {
    let bytes = hex::decode(hex_str.trim())
        .map_err(|_| StoreError::BadRequest(format!("{label} inválido (esperado hex 32 bytes).")))?;
    bytes
        .try_into()
        .map_err(|_| StoreError::BadRequest(format!("{label} deve ter exatamente 32 bytes.")))
}

pub(crate) fn replay_rehab_logs(
    org_id: &str,
    policy: RehabPolicy,
    logs: &[StoredRehabLogEntry],
    updated_at: &str,
) -> StoreResult<(RehabLattice, Option<String>)> {
    let subject_id = sha256(org_id.as_bytes());
    let mut lattice = RehabLattice::new_active_for(subject_id);
    let mut pharma_entered_at: Option<String> = None;
    let mut prev_gen = lattice.generation();
    let mut prev_phase = lattice.phase();

    for ev in logs {
        let voter_id = decode_hex32(&ev.voter_id_hex, "voter_id_hex")?;
        match ev.kind.as_str() {
            "quarantine" => {
                let d_hex = ev.fraud_digest_hex.as_deref().unwrap_or("");
                let digest = decode_hex32(d_hex, "fraud_digest_hex")?;
                let _ = lattice.vote_quarantine_verified(
                    &policy,
                    voter_id,
                    ExilePhase::Active,
                    digest,
                );
            }
            "advance" => {
                let _ = lattice.vote_advance_verified(
                    &policy,
                    voter_id,
                    ExilePhase::Active,
                    ev.vigil_ticks,
                );
            }
            _ => {}
        }
        let new_gen = lattice.generation();
        let new_phase = lattice.phase();
        if new_gen > prev_gen
            || (new_phase == ExilePhase::Quarantined && prev_phase != ExilePhase::Quarantined)
        {
            pharma_entered_at = None;
        } else if prev_phase != ExilePhase::Pharmacovigilance
            && new_phase == ExilePhase::Pharmacovigilance
        {
            pharma_entered_at = ev.recorded_at.clone().or_else(|| Some(updated_at.to_owned()));
        }
        prev_gen = new_gen;
        prev_phase = new_phase;
    }
    if lattice.phase() != ExilePhase::Pharmacovigilance {
        pharma_entered_at = None;
    } else if pharma_entered_at.is_none() {
        pharma_entered_at = Some(updated_at.to_owned());
    }
    Ok((lattice, pharma_entered_at))
}

#[cfg(feature = "sqlite")]
pub(crate) fn load_and_replay_rehab_lattice(
    conn: &Connection,
    org_id: &str,
    policy: RehabPolicy,
) -> StoreResult<(RehabLattice, Vec<StoredRehabLogEntry>, u64, String)> {
    let exists: Option<String> = conn
        .query_row(
            "SELECT id FROM community_orgs WHERE id = ?1",
            [org_id],
            |r| r.get(0),
        )
        .optional()?;
    if exists.is_none() {
        return Err(StoreError::NotFound(format!("OSC inexistente: {org_id}")));
    }

    let subject_id = sha256(org_id.as_bytes());
    let lattice = RehabLattice::new_active_for(subject_id);

    let row: Option<(String, String, i64, String)> = conn
        .query_row(
            "SELECT fraud_votes_json, rehab_votes_json, vigil_ticks, updated_at
             FROM community_org_rehab_states WHERE org_id = ?1",
            [org_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;

    let Some((fv_raw, _rv_raw, vigil_ticks_i64, updated_at)) = row else {
        return Ok((lattice, Vec::new(), 0, utc_now_iso()));
    };

    let logs: Vec<StoredRehabLogEntry> = serde_json::from_str(&fv_raw).unwrap_or_default();
    let (replayed, _) = replay_rehab_logs(org_id, policy, &logs, &updated_at)?;

    Ok((replayed, logs, vigil_ticks_i64.max(0) as u64, updated_at))
}

#[cfg(feature = "sqlite")]
pub(crate) fn persist_rehab_lattice(
    conn: &Connection,
    org_id: &str,
    lattice: &RehabLattice,
    logs: &[StoredRehabLogEntry],
    vigil_ticks: u64,
    now_str: &str,
) -> StoreResult<()> {
    let subject_hex = hex::encode(lattice.subject_id());
    let phase_str = phase_to_str(lattice.phase());
    let logs_json = serde_json::to_string(logs)?;
    let fraud_digests: Vec<String> = logs
        .iter()
        .filter_map(|e| e.fraud_digest_hex.clone())
        .collect();
    let fraud_digests_json = serde_json::to_string(&fraud_digests)?;

    conn.execute(
        "INSERT INTO community_org_rehab_states (
            org_id, subject_id_hex, generation, phase,
            attested_fraud_logs_json, fraud_votes_json, rehab_votes_json,
            vigil_ticks, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, '[]', ?7, ?8)
         ON CONFLICT(org_id) DO UPDATE SET
            generation = excluded.generation,
            phase = excluded.phase,
            attested_fraud_logs_json = excluded.attested_fraud_logs_json,
            fraud_votes_json = excluded.fraud_votes_json,
            vigil_ticks = excluded.vigil_ticks,
            updated_at = excluded.updated_at",
        params![
            org_id,
            subject_hex,
            lattice.generation() as i64,
            phase_str,
            fraud_digests_json,
            logs_json,
            vigil_ticks as i64,
            now_str
        ],
    )?;

    let next_verif = if lattice.phase() == ExilePhase::Active {
        "verified"
    } else {
        "suspended"
    };
    conn.execute(
        "UPDATE community_orgs SET verification_status = ?1 WHERE id = ?2",
        params![next_verif, org_id],
    )?;
    Ok(())
}

pub(crate) fn to_osc_rehab_out(
    org_id: &str,
    lattice: &RehabLattice,
    vigil_ticks: u64,
    updated_at: String,
    pharmacovigilance_entered_at: Option<String>,
) -> OscRehabStateOut {
    let phase = lattice.phase();
    OscRehabStateOut {
        org_id: String::from(org_id),
        generation: lattice.generation(),
        phase: String::from(phase_to_str(phase)),
        has_witness_power: phase.has_witness_power(),
        conductance_cap_millionths: phase.conductance_cap_millionths(),
        attested_fraud_count: lattice.attested_fraud_count(),
        vigil_ticks,
        updated_at,
        pharmacovigilance_entered_at,
    }
}

#[cfg(feature = "sqlite")]
pub fn get_osc_rehab_state(conn: &Connection, org_id: &str) -> StoreResult<OscRehabStateOut> {
    let policy = default_osc_rehab_policy();
    let (lattice, logs, vigil_ticks, updated_at) =
        load_and_replay_rehab_lattice(conn, org_id, policy)?;
    let (_, pharma_entered_at) = replay_rehab_logs(org_id, policy, &logs, &updated_at)?;
    Ok(to_osc_rehab_out(
        org_id,
        &lattice,
        vigil_ticks,
        updated_at,
        pharma_entered_at,
    ))
}

#[cfg(feature = "sqlite")]
pub fn endorse_real_osc(
    conn: &mut Connection,
    org_id: &str,
    endorser_ref: &str,
) -> StoreResult<OscRehabStateOut> {
    if is_synthetic_community_org(org_id) {
        return Err(StoreError::BadRequest(String::from(
            "Recusado: não é permitido endossar organização sintética.",
        )));
    }
    let tx = conn.transaction()?;
    let (lattice, logs, vigil_ticks, _) =
        load_and_replay_rehab_lattice(&tx, org_id, default_osc_rehab_policy())?;
    if lattice.phase() != ExilePhase::Active {
        return Err(StoreError::Conflict(format!(
            "OSC '{org_id}' está em fase '{}' e deve cumprir quórum de reabilitação CRDT.",
            phase_to_str(lattice.phase())
        )));
    }
    let now_str = utc_now_iso();
    persist_rehab_lattice(&tx, org_id, &lattice, &logs, vigil_ticks, &now_str)?;
    append_event(
        &tx,
        "osc_endorsed",
        org_id,
        &json!({
            "org_id": org_id,
            "endorser_ref": endorser_ref,
            "generation": lattice.generation(),
            "phase": phase_to_str(lattice.phase()),
        }),
        Some(&now_str),
    )?;
    tx.commit()?;
    Ok(to_osc_rehab_out(org_id, &lattice, vigil_ticks, now_str, None))
}

#[cfg(feature = "sqlite")]
pub fn vote_osc_quarantine(
    conn: &mut Connection,
    org_id: &str,
    voter_org_id: &str,
    fraud_digest_hex: &str,
    policy: Option<RehabPolicy>,
) -> StoreResult<OscRehabStateOut> {
    vote_osc_quarantine_with_nullifier(conn, org_id, voter_org_id, fraud_digest_hex, policy, None)
}

#[cfg(feature = "sqlite")]
pub fn vote_osc_quarantine_with_nullifier(
    conn: &mut Connection,
    org_id: &str,
    voter_org_id: &str,
    fraud_digest_hex: &str,
    policy: Option<RehabPolicy>,
    action_nullifier: Option<&str>,
) -> StoreResult<OscRehabStateOut> {
    if org_id == voter_org_id {
        return Err(StoreError::Conflict(String::from(
            "Auto-atestação proibida no RehabLattice.",
        )));
    }
    let pol = policy.unwrap_or_else(default_osc_rehab_policy);
    let digest = decode_hex32(fraud_digest_hex, "fraud_digest_hex")?;

    let tx = conn.transaction()?;
    ensure_verified_active_osc(&tx, voter_org_id)?;
    let now_str = utc_now_iso();
    if let Some(nullif) = action_nullifier.map(str::trim).filter(|s| !s.is_empty()) {
        tx.execute(
            "INSERT INTO osc_rehab_vote_nullifiers (
                org_id, action_kind, action_nullifier, voter_org_id, created_at
             ) VALUES (?1, 'quarantine', ?2, ?3, ?4)",
            params![org_id, nullif, voter_org_id, now_str],
        )
        .map_err(|e| match e {
            rusqlite::Error::SqliteFailure(err, _)
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                StoreError::Conflict(String::from(
                    "Este cidadão já votou nesta ação de governança desta OSC (anti-Sybil).",
                ))
            }
            other => StoreError::Db(other),
        })?;
    }
    let (mut lattice, mut logs, vigil_ticks, _) =
        load_and_replay_rehab_lattice(&tx, org_id, pol)?;

    let voter_id = sha256(voter_org_id.as_bytes());
    let quarantined = lattice
        .vote_quarantine_verified(&pol, voter_id, ExilePhase::Active, digest)
        .map_err(|e| StoreError::Conflict(format!("Erro CRDT RehabLattice: {e:?}")))?;
    let next_vigil_ticks = if quarantined { 0 } else { vigil_ticks };

    logs.push(StoredRehabLogEntry {
        kind: String::from("quarantine"),
        voter_id_hex: hex::encode(voter_id),
        fraud_digest_hex: Some(hex::encode(digest)),
        vigil_ticks: next_vigil_ticks,
        recorded_at: Some(now_str.clone()),
        phase_after: Some(String::from(phase_to_str(lattice.phase()))),
    });

    persist_rehab_lattice(&tx, org_id, &lattice, &logs, next_vigil_ticks, &now_str)?;
    let (_, pharma_entered_at) = replay_rehab_logs(org_id, pol, &logs, &now_str)?;
    append_event(
        &tx,
        "osc_quarantine_voted",
        org_id,
        &json!({
            "org_id": org_id,
            "voter_org_id": voter_org_id,
            "fraud_digest_hex": hex::encode(digest),
            "quarantined_now": quarantined,
            "generation": lattice.generation(),
            "phase": phase_to_str(lattice.phase()),
        }),
        Some(&now_str),
    )?;
    tx.commit()?;
    Ok(to_osc_rehab_out(
        org_id,
        &lattice,
        next_vigil_ticks,
        now_str,
        pharma_entered_at,
    ))
}

#[cfg(feature = "sqlite")]
pub fn vote_osc_rehab_advance(
    conn: &mut Connection,
    org_id: &str,
    voter_org_id: &str,
    vigil_ticks: u64,
    policy: Option<RehabPolicy>,
) -> StoreResult<OscRehabStateOut> {
    vote_osc_rehab_advance_with_nullifier(conn, org_id, voter_org_id, vigil_ticks, policy, None)
}

#[cfg(feature = "sqlite")]
pub fn vote_osc_rehab_advance_with_nullifier(
    conn: &mut Connection,
    org_id: &str,
    voter_org_id: &str,
    vigil_ticks: u64,
    policy: Option<RehabPolicy>,
    action_nullifier: Option<&str>,
) -> StoreResult<OscRehabStateOut> {
    if org_id == voter_org_id {
        return Err(StoreError::Conflict(String::from(
            "Auto-atestação proibida no RehabLattice.",
        )));
    }
    let pol = policy.unwrap_or_else(default_osc_rehab_policy);

    let tx = conn.transaction()?;
    ensure_verified_active_osc(&tx, voter_org_id)?;
    let now_str = utc_now_iso();
    if let Some(nullif) = action_nullifier.map(str::trim).filter(|s| !s.is_empty()) {
        tx.execute(
            "INSERT INTO osc_rehab_vote_nullifiers (
                org_id, action_kind, action_nullifier, voter_org_id, created_at
             ) VALUES (?1, 'rehab_advance', ?2, ?3, ?4)",
            params![org_id, nullif, voter_org_id, now_str],
        )
        .map_err(|e| match e {
            rusqlite::Error::SqliteFailure(err, _)
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                StoreError::Conflict(String::from(
                    "Este cidadão já votou nesta ação de governança desta OSC (anti-Sybil).",
                ))
            }
            other => StoreError::Db(other),
        })?;
    }
    let (mut lattice, mut logs, stored_vigil_ticks, _) =
        load_and_replay_rehab_lattice(&tx, org_id, pol)?;
    let effective_vigil = stored_vigil_ticks.max(vigil_ticks);

    let voter_id = sha256(voter_org_id.as_bytes());
    let next_phase = lattice
        .vote_advance_verified(&pol, voter_id, ExilePhase::Active, effective_vigil)
        .map_err(|e| StoreError::Conflict(format!("Erro CRDT RehabLattice: {e:?}")))?;

    logs.push(StoredRehabLogEntry {
        kind: String::from("advance"),
        voter_id_hex: hex::encode(voter_id),
        fraud_digest_hex: None,
        vigil_ticks: effective_vigil,
        recorded_at: Some(now_str.clone()),
        phase_after: Some(String::from(phase_to_str(next_phase))),
    });

    persist_rehab_lattice(&tx, org_id, &lattice, &logs, effective_vigil, &now_str)?;
    let (_, pharma_entered_at) = replay_rehab_logs(org_id, pol, &logs, &now_str)?;
    append_event(
        &tx,
        "osc_rehab_advance_voted",
        org_id,
        &json!({
            "org_id": org_id,
            "voter_org_id": voter_org_id,
            "vigil_ticks": effective_vigil,
            "generation": lattice.generation(),
            "phase": phase_to_str(next_phase),
        }),
        Some(&now_str),
    )?;
    tx.commit()?;
    Ok(to_osc_rehab_out(
        org_id,
        &lattice,
        effective_vigil,
        now_str,
        pharma_entered_at,
    ))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopMandateOut {
    pub mandate_id: String,
    pub authority_unit_id: String,
    pub holder_name: String,
    pub role_title: String,
    pub party_acronym: Option<String>,
    pub territory_id: String,
    pub territory_name: String,
    pub election_year: i64,
    pub votes_received: i64,
    pub nominal_votes: i64,
    pub vote_share_ppm: i64,
    pub vote_share: f64,
    pub term_status: String,
    #[serde(default)]
    pub status: String,
    pub source_name: String,
}

/// Lists Top-K most-voted mandates in a territory (climbing ancestry
/// up to municipality level if needed, ordered by `nominal_votes DESC`).
/// Returns `Vec::new()` when TSE voting data has not been ingested yet.
#[cfg(feature = "sqlite")]
pub fn list_top_territory_mandates(
    conn: &Connection,
    territory_id: &str,
    limit: usize,
) -> StoreResult<Vec<TopMandateOut>> {
    list_top_territory_mandates_with_status(conn, territory_id, Some("active"), limit)
}

/// Lists Top-K most-voted mandates, optionally filtering by `m.status` (`active|ended|all`, `DEC-023`).
#[cfg(feature = "sqlite")]
pub fn list_top_territory_mandates_with_status(
    conn: &Connection,
    territory_id: &str,
    mandate_status: Option<&str>,
    limit: usize,
) -> StoreResult<Vec<TopMandateOut>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let resolved_status =
        crate::reputation_repo::validate_mandate_status_filter(mandate_status)?;
    let ancestry = get_territory_ancestry(conn, territory_id)?;
    for tid in &ancestry {
        let lvl: Option<String> = conn
            .query_row("SELECT level FROM territories WHERE id = ?1", [tid], |r| {
                r.get(0)
            })
            .optional()?;

        let max_year: Option<i64> = if let Some(st) = resolved_status {
            conn.query_row(
                "SELECT MAX(v.election_year)
                 FROM mandate_territory_votes v
                 JOIN mandates m ON m.id = v.mandate_id
                 WHERE v.territory_id = ?1
                   AND m.status = ?2",
                params![tid, st],
                |r| r.get(0),
            )
            .optional()?
            .flatten()
        } else {
            conn.query_row(
                "SELECT MAX(v.election_year)
                 FROM mandate_territory_votes v
                 JOIN mandates m ON m.id = v.mandate_id
                 WHERE v.territory_id = ?1",
                [tid],
                |r| r.get(0),
            )
            .optional()?
            .flatten()
        };

        if let Some(election_year) = max_year {
            let mut sql = String::from(
                "SELECT m.id, m.authority_unit_id, m.holder_name, m.role_title, m.party_acronym,
                        v.territory_id, t.name, v.election_year, v.nominal_votes, v.vote_share_ppm,
                        m.term_status, m.status, v.source_name
                 FROM mandate_territory_votes v
                 JOIN mandates m ON m.id = v.mandate_id
                 JOIN territories t ON t.id = v.territory_id
                 WHERE v.territory_id = ?
                   AND v.election_year = ?",
            );
            let mut bind: Vec<rusqlite::types::Value> = vec![
                rusqlite::types::Value::Text(tid.clone()),
                rusqlite::types::Value::Integer(election_year),
            ];
            if let Some(st) = resolved_status {
                sql.push_str(" AND m.status = ?");
                bind.push(rusqlite::types::Value::Text(String::from(st)));
            }
            sql.push_str(" ORDER BY v.nominal_votes DESC, m.id ASC LIMIT ?");
            bind.push(rusqlite::types::Value::Integer(limit as i64));

            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt
                .query_map(params_from_iter(bind.iter()), |r| {
                    let votes: i64 = r.get(8)?;
                    let share_ppm: i64 = r.get(9)?;
                    Ok(TopMandateOut {
                        mandate_id: r.get(0)?,
                        authority_unit_id: r.get(1)?,
                        holder_name: r.get(2)?,
                        role_title: r.get(3)?,
                        party_acronym: r.get(4)?,
                        territory_id: r.get(5)?,
                        territory_name: r.get(6)?,
                        election_year: r.get(7)?,
                        votes_received: votes,
                        nominal_votes: votes,
                        vote_share_ppm: share_ppm,
                        vote_share: (share_ppm as f64) / 1_000_000.0,
                        term_status: r.get(10)?,
                        status: r.get(11)?,
                        source_name: r.get(12)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            if !rows.is_empty() {
                return Ok(rows);
            }
        }

        if lvl.as_deref() == Some("municipality") {
            break;
        }
    }
    Ok(Vec::new())
}

pub(crate) fn is_summable_indicator(metric_key: &str, unit: &str) -> bool {
    let key_low = metric_key.trim().to_ascii_lowercase();
    let unit_low = unit.trim().to_ascii_lowercase();
    let non_summable = [
        "%",
        "pct",
        "taxa",
        "rate",
        "ratio",
        "ideb",
        "index",
        "indice",
        "per_capita",
        "media",
        "avg",
    ];
    if non_summable
        .iter()
        .any(|tok| key_low.contains(tok) || unit_low.contains(tok))
    {
        return false;
    }
    let summable_units = [
        "habitantes",
        "domicilios",
        "domicílios",
        "unidades",
        "pessoas",
        "alunos",
        "escolas",
        "estabelecimentos",
        "leitos",
        "familias",
        "famílias",
        "km2",
        "km²",
    ];
    if summable_units.iter().any(|u| unit_low.contains(u)) {
        return true;
    }
    key_low.contains("population")
        || key_low.contains("populacao")
        || key_low.contains("households")
        || key_low.contains("domicilios")
        || key_low.ends_with("_count")
        || key_low.ends_with("_total")
        || key_low.contains("area_km2")
}

#[allow(clippy::type_complexity)]
pub(crate) fn compute_antichain_aggregated_indicators(
    root_tid: &str,
    direct_keys: &HashSet<String>,
    descendant_edges: &[(String, Option<String>)],
    rows: &[(String, String, i64, String, i64, String, Option<String>, bool)],
    indicators: &mut Vec<TerritoryIndicatorOut>,
) {
    let parent_of: HashMap<&str, &str> = descendant_edges
        .iter()
        .filter_map(|(id, pid)| pid.as_deref().map(|p| (id.as_str(), p)))
        .collect();
    let mut children_of: HashMap<&str, Vec<&str>> = HashMap::new();
    for (id, pid) in descendant_edges {
        if let Some(p) = pid.as_deref() {
            children_of.entry(p).or_default().push(id.as_str());
        }
    }

    struct RowVal<'a> {
        val_x10000: i64,
        unit: &'a str,
        source_name: &'a str,
        source_url: Option<&'a str>,
        is_prov: bool,
    }

    let mut by_metric_year: BTreeMap<&str, BTreeMap<i64, BTreeMap<&str, RowVal<'_>>>> =
        BTreeMap::new();
    for (child_tid, metric_key, val_x10000, unit, ref_year, source_name, source_url, is_prov) in rows
    {
        if child_tid == root_tid
            || direct_keys.contains(metric_key.as_str())
            || !is_summable_indicator(metric_key, unit)
        {
            continue;
        }
        by_metric_year
            .entry(metric_key.as_str())
            .or_default()
            .entry(*ref_year)
            .or_default()
            .entry(child_tid.as_str())
            .or_insert(RowVal {
                val_x10000: *val_x10000,
                unit: unit.as_str(),
                source_name: source_name.as_str(),
                source_url: source_url.as_deref(),
                is_prov: *is_prov,
            });
    }

    for (metric_key, year_map) in by_metric_year {
        let Some((&target_year, nodes_map)) = year_map.iter().next_back() else {
            continue;
        };
        let has_measured_strict_ancestor = |node: &str| -> bool {
            let mut cur = parent_of.get(node).copied();
            while let Some(p) = cur {
                if p == root_tid {
                    break;
                }
                if nodes_map.contains_key(p) {
                    return true;
                }
                cur = parent_of.get(p).copied();
            }
            false
        };

        let mut antichain_ids: Vec<&str> = Vec::new();
        for &tid in nodes_map.keys() {
            if !has_measured_strict_ancestor(tid) {
                antichain_ids.push(tid);
            }
        }
        if antichain_ids.is_empty() {
            continue;
        }

        let mut covered_branches: HashSet<&str> = HashSet::new();
        let mut active_parents: HashSet<&str> = HashSet::new();
        for &tid in &antichain_ids {
            if let Some(&p) = parent_of.get(tid) {
                active_parents.insert(p);
            }
            let mut cur = tid;
            while let Some(&p) = parent_of.get(cur) {
                if p == root_tid {
                    covered_branches.insert(cur);
                    break;
                }
                covered_branches.insert(cur);
                cur = p;
            }
        }

        let mut uncovered_siblings = 0usize;
        if let Some(root_children) = children_of.get(root_tid) {
            for &ch in root_children {
                if !nodes_map.contains_key(ch) && !covered_branches.contains(ch) {
                    uncovered_siblings += 1;
                }
            }
        }
        for &p in &active_parents {
            if p == root_tid {
                continue;
            }
            if let Some(p_children) = children_of.get(p) {
                for &ch in p_children {
                    if !nodes_map.contains_key(ch) && !covered_branches.contains(ch) {
                        uncovered_siblings += 1;
                    }
                }
            }
        }

        let covered = antichain_ids.len();
        let total = covered + uncovered_siblings;
        let coverage_ratio_ppm = if total > 0 {
            let num = i128::try_from(covered).unwrap_or(0) * 1_000_000_i128;
            let den = i128::try_from(total).unwrap_or(1);
            Some(i64::try_from((num + den / 2) / den).unwrap_or(1_000_000))
        } else {
            None
        };

        let first = &nodes_map[antichain_ids[0]];
        let mut sum_x10000 = 0_i64;
        let mut is_provisional = false;
        for &tid in &antichain_ids {
            let rv = &nodes_map[tid];
            sum_x10000 = sum_x10000.saturating_add(rv.val_x10000);
            is_provisional |= rv.is_prov;
        }
        let label = if covered < total {
            format!(
                "{} (Agregado parcial de {covered}/{total} subdivisões)",
                first.source_name
            )
        } else {
            format!("{} (Agregado de {covered} subdivisões)", first.source_name)
        };

        indicators.push(TerritoryIndicatorOut {
            metric_key: String::from(metric_key),
            metric_value: (sum_x10000 as f64) / 10_000.0,
            metric_value_x10000: sum_x10000,
            unit: String::from(first.unit),
            reference_year: target_year,
            source_name: label,
            source_url: first.source_url.map(String::from),
            is_provisional,
            reference_period: None,
            aggregated_subdivisions_covered: Some(covered),
            aggregated_subdivisions_total: Some(total),
            coverage_ratio_ppm,
            municipal_fallback: false,
            ecological_scale: None,
        });
    }
}

/// Tags direct/aggregated indicators with `ecological_scale`, inherits missing municipal
/// indicators onto sub-municipal dossiers with `municipal_fallback = true`, and emits a
/// persistent anti-ecological-fallacy resolution note regardless of facility count (`EVO-C06`).
pub(crate) fn finalize_sub_municipal_dossier_indicators(
    territory_level: &str,
    direct_indicators_empty: bool,
    facilities_empty: bool,
    indicators: &mut Vec<TerritoryIndicatorOut>,
    inherited_municipality_indicators: Vec<TerritoryIndicatorOut>,
) -> Option<String> {
    let mut seen_keys: HashSet<String> = HashSet::with_capacity(indicators.len());
    for ind in indicators.iter_mut() {
        ind.municipal_fallback = false;
        if ind.ecological_scale.is_none() {
            ind.ecological_scale = Some(String::from(territory_level));
        }
        seen_keys.insert(ind.metric_key.clone());
    }

    let is_sub_municipal = matches!(
        territory_level,
        "rpa_or_district" | "neighborhood" | "census_tract" | "custom_zone"
    );
    if !is_sub_municipal {
        return None;
    }

    for mut ind in inherited_municipality_indicators {
        if seen_keys.insert(ind.metric_key.clone()) {
            ind.municipal_fallback = true;
            ind.ecological_scale = Some(String::from("municipal"));
            indicators.push(ind);
        }
    }

    let has_fallback = indicators.iter().any(|i| i.municipal_fallback);
    if direct_indicators_empty && facilities_empty {
        Some(String::from(
            "Dados agregados no município (sem geocodificação de setor)",
        ))
    } else if direct_indicators_empty || has_fallback {
        Some(String::from(
            "Indicadores socioeconômicos/vitais herdados da escala municipal (municipal_fallback); não atribuir médias da cidade diretamente ao recorte local.",
        ))
    } else {
        None
    }
}

#[cfg(feature = "sqlite")]
fn load_inherited_municipality_indicators(
    conn: &Connection,
    territory_id: &str,
) -> StoreResult<Vec<TerritoryIndicatorOut>> {
    let mun_sql = format!(
        "SELECT id FROM territories
         WHERE id IN ({TERRITORY_ANCESTRY_SQL})
           AND level = 'municipality'
           AND id != ?1
         LIMIT 1"
    );
    let Some(mun_id) = conn
        .query_row(&mun_sql, [territory_id], |r| r.get::<_, String>(0))
        .optional()?
    else {
        return Ok(Vec::new());
    };

    let ind_sql = if sqlite_territory_indicators_has_codd_tag(conn) {
        "SELECT metric_key, metric_value_x10000, unit, reference_year, source_name, source_url,
                COALESCE(is_provisional, 0), reference_period
         FROM territory_indicators
         WHERE territory_id = ?1 AND COALESCE(codd_tag, 0) = 0
         ORDER BY metric_key ASC, reference_year DESC, updated_at DESC, id DESC"
    } else {
        "SELECT metric_key, metric_value_x10000, unit, reference_year, source_name, source_url,
                COALESCE(is_provisional, 0), reference_period
         FROM territory_indicators
         WHERE territory_id = ?1
         ORDER BY metric_key ASC, reference_year DESC, updated_at DESC, id DESC"
    };
    let mut stmt = conn.prepare(ind_sql)?;
    let rows = stmt
        .query_map([&mun_id], |r| {
            let val_x10000: i64 = r.get(1)?;
            Ok(TerritoryIndicatorOut {
                metric_key: r.get(0)?,
                metric_value: (val_x10000 as f64) / 10_000.0,
                metric_value_x10000: val_x10000,
                unit: r.get(2)?,
                reference_year: r.get(3)?,
                source_name: r.get(4)?,
                source_url: r.get(5)?,
                is_provisional: r.get::<_, i64>(6)? != 0,
                reference_period: r.get(7)?,
                aggregated_subdivisions_covered: None,
                aggregated_subdivisions_total: None,
                coverage_ratio_ppm: None,
                municipal_fallback: true,
                ecological_scale: Some(String::from("municipal")),
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

#[cfg(feature = "sqlite")]
fn append_aggregated_descendant_indicators(
    conn: &Connection,
    territory_id: &str,
    indicators: &mut Vec<TerritoryIndicatorOut>,
) -> StoreResult<()> {
    let direct_keys: HashSet<String> = indicators.iter().map(|i| i.metric_key.clone()).collect();
    let edge_sql = format!(
        "SELECT id, parent_id FROM territories
         WHERE id IN ({TERRITORY_SUBTREE_SQL}) AND id != ?1"
    );
    let mut estmt = conn.prepare(&edge_sql)?;
    let descendant_edges: Vec<(String, Option<String>)> = estmt
        .query_map([territory_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let codd_filter = if sqlite_territory_indicators_has_codd_tag(conn) {
        " AND COALESCE(codd_tag, 0) = 0"
    } else {
        ""
    };
    let sql = format!(
        "SELECT territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, source_url,
                COALESCE(is_provisional, 0)
         FROM territory_indicators
         WHERE territory_id IN ({TERRITORY_SUBTREE_SQL})
           AND territory_id != ?1{codd_filter}
         ORDER BY territory_id ASC, metric_key ASC, reference_year DESC"
    );
    let mut stmt = conn.prepare(&sql)?;
    type DescendantIndicatorRow = (String, String, i64, String, i64, String, Option<String>, bool);
    let rows: Vec<DescendantIndicatorRow> = stmt
        .query_map([territory_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, i64>(7)? != 0,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    compute_antichain_aggregated_indicators(
        territory_id,
        &direct_keys,
        &descendant_edges,
        &rows,
        indicators,
    );
    Ok(())
}

/// Four contracted-subject categories exposed per territory for citizen inspection and signal targeting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContractedSubjectGroup {
    MunicipalContracts,
    StateOrConsortiumContracts,
    FederalLocalContracts,
    ConcessionOperators,
}

/// Contracted supplier or regulated concessionaire eligible to be selected as a target subject.
/// `policy_domain_locked` and `federative_sphere_locked` are `true` so downstream UIs/APIs keep
/// the domain and sphere locked to the authoritative contract or concession record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractedSubjectItemOut {
    pub subject_kind: String,
    pub group: ContractedSubjectGroup,
    pub subject_id: String,
    pub label: String,
    pub contract_id: Option<String>,
    pub contract_number: Option<String>,
    pub concession_id: Option<String>,
    pub concession_code: Option<String>,
    pub contractor_id: Option<String>,
    pub contractor_name: String,
    pub contractor_cnpj: Option<String>,
    pub cnpj_root_8: Option<String>,
    pub authority_unit_id: String,
    pub authority_unit_name: String,
    pub authority_unit_kind: String,
    pub regulator_authority_id: Option<String>,
    pub policy_domain_code: String,
    pub federative_sphere: String,
    pub policy_domain_locked: bool,
    pub federative_sphere_locked: bool,
    pub total_value_cents: i64,
    pub allocation_share_ppm: i64,
    pub status: String,
    pub source_name: String,
}

/// Grouped contracted subjects serving a territory, split into 4 accountability buckets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractedSubjectsForTerritoryOut {
    pub territory_id: String,
    pub policy_domain_filter: Option<String>,
    pub municipal_contracts: Vec<ContractedSubjectItemOut>,
    pub state_or_consortium_contracts: Vec<ContractedSubjectItemOut>,
    pub federal_local_contracts: Vec<ContractedSubjectItemOut>,
    pub concession_operators: Vec<ContractedSubjectItemOut>,
    pub total_count: usize,
}

pub(crate) fn classify_contract_subject_group(
    scope_level: &str,
    unit_kind: &str,
    entity_kind: &str,
) -> (ContractedSubjectGroup, &'static str) {
    if scope_level == "federal" {
        return (ContractedSubjectGroup::FederalLocalContracts, "federal");
    }
    if unit_kind == "public_consortium"
        || entity_kind == "consorcio"
        || matches!(
            scope_level,
            "state" | "regional_sectoral" | "intermunicipal" | "metropolitan_ride" | "macro_regional"
        )
    {
        let sphere = match scope_level {
            "sub_municipal" => "sub_municipal",
            "municipal" | "intermunicipal" => "municipal",
            _ => "state",
        };
        return (ContractedSubjectGroup::StateOrConsortiumContracts, sphere);
    }
    let sphere = if scope_level == "sub_municipal" {
        "sub_municipal"
    } else {
        "municipal"
    };
    (ContractedSubjectGroup::MunicipalContracts, sphere)
}

pub(crate) fn assemble_contracted_subjects_out(
    territory_id: &str,
    policy_domain_filter: Option<&str>,
    items: Vec<ContractedSubjectItemOut>,
) -> ContractedSubjectsForTerritoryOut {
    let mut municipal_contracts = Vec::new();
    let mut state_or_consortium_contracts = Vec::new();
    let mut federal_local_contracts = Vec::new();
    let mut concession_operators = Vec::new();
    for item in items {
        match item.group {
            ContractedSubjectGroup::MunicipalContracts => municipal_contracts.push(item),
            ContractedSubjectGroup::StateOrConsortiumContracts => {
                state_or_consortium_contracts.push(item);
            }
            ContractedSubjectGroup::FederalLocalContracts => federal_local_contracts.push(item),
            ContractedSubjectGroup::ConcessionOperators => concession_operators.push(item),
        }
    }
    let total_count = municipal_contracts.len()
        + state_or_consortium_contracts.len()
        + federal_local_contracts.len()
        + concession_operators.len();
    ContractedSubjectsForTerritoryOut {
        territory_id: String::from(territory_id),
        policy_domain_filter: policy_domain_filter
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from),
        municipal_contracts,
        state_or_consortium_contracts,
        federal_local_contracts,
        concession_operators,
        total_count,
    }
}

/// Lists all public contracts (via `public_contracts.territory_id` or `contract_target_territories`)
/// and regulated concessions (`municipality_concessions`) covering `territory_id` or its ancestry,
/// organized into the 4 Phase 2 accountability buckets with locked domain & sphere metadata.
#[cfg(feature = "sqlite")]
pub fn list_contracted_subjects_for_territory(
    conn: &Connection,
    territory_id: &str,
    policy_domain_code: Option<&str>,
) -> StoreResult<ContractedSubjectsForTerritoryOut> {
    let ancestry = get_territory_ancestry(conn, territory_id)?;
    let domain_filter = policy_domain_code.map(str::trim).filter(|s| !s.is_empty());
    let mut items: Vec<ContractedSubjectItemOut> = Vec::new();

    if !ancestry.is_empty() {
        let rank_by_tid: HashMap<&str, usize> = ancestry
            .iter()
            .enumerate()
            .map(|(idx, tid)| (tid.as_str(), idx))
            .collect();
        let placeholders = std::iter::repeat_n("?", ancestry.len())
            .collect::<Vec<_>>()
            .join(", ");

        let contract_sql = format!(
            "SELECT pc.id, pc.contract_number, pc.contractor_id, c.legal_name, c.cnpj, c.cnpj_root_8,
                    c.entity_kind, pc.authority_unit_id, au.name, au.unit_kind, au.scope_level,
                    pc.policy_domain_code,
                    (pc.initial_value_cents + pc.amendments_value_cents) AS total_value_cents,
                    COALESCE(ctt.allocation_share_ppm, 1000000) AS share_ppm,
                    pc.status, pc.source_name,
                    COALESCE(ctt.territory_id, pc.territory_id) AS matched_tid
             FROM public_contracts pc
             JOIN contractors c ON c.id = pc.contractor_id
             JOIN authority_units au ON au.id = pc.authority_unit_id
             LEFT JOIN contract_target_territories ctt
               ON ctt.contract_id = pc.id
              AND ctt.territory_id IN ({placeholders})
             WHERE (pc.territory_id IN ({placeholders}) OR ctt.territory_id IS NOT NULL)
               {}
             ORDER BY CASE WHEN pc.status = 'active' THEN 0 ELSE 1 END,
                      total_value_cents DESC, pc.id ASC",
            if domain_filter.is_some() {
                "AND pc.policy_domain_code = ?"
            } else {
                ""
            }
        );

        let mut bind: Vec<rusqlite::types::Value> =
            Vec::with_capacity(ancestry.len() * 2 + usize::from(domain_filter.is_some()));
        for tid in &ancestry {
            bind.push(rusqlite::types::Value::Text(tid.clone()));
        }
        for tid in &ancestry {
            bind.push(rusqlite::types::Value::Text(tid.clone()));
        }
        if let Some(dom) = domain_filter {
            bind.push(rusqlite::types::Value::Text(String::from(dom)));
        }

        let mut best_contracts: HashMap<String, (usize, ContractedSubjectItemOut)> = HashMap::new();
        let mut stmt = conn.prepare(&contract_sql)?;
        let rows = stmt.query_map(params_from_iter(bind.iter()), |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, String>(9)?,
                r.get::<_, String>(10)?,
                r.get::<_, String>(11)?,
                r.get::<_, i64>(12)?,
                r.get::<_, i64>(13)?,
                r.get::<_, String>(14)?,
                r.get::<_, String>(15)?,
                r.get::<_, String>(16)?,
            ))
        })?;

        for row_res in rows {
            let (
                cid,
                cnum,
                contractor_id,
                contractor_name,
                cnpj,
                root8,
                entity_kind,
                au_id,
                au_name,
                au_kind,
                scope_level,
                dom,
                total_value_cents,
                share_ppm,
                status,
                source_name,
                matched_tid,
            ) = row_res?;
            let rank = *rank_by_tid.get(matched_tid.as_str()).unwrap_or(&usize::MAX);
            let (group, sphere) = classify_contract_subject_group(&scope_level, &au_kind, &entity_kind);
            let computed_root8 =
                crate::algedonia_repo::extract_cnpj_root_8(cnpj.as_deref(), root8.as_deref());
            let item = ContractedSubjectItemOut {
                subject_kind: String::from("public_contract"),
                group,
                subject_id: cid.clone(),
                label: format!("{contractor_name} ({cnum})"),
                contract_id: Some(cid.clone()),
                contract_number: Some(cnum),
                concession_id: None,
                concession_code: None,
                contractor_id: Some(contractor_id),
                contractor_name,
                contractor_cnpj: cnpj,
                cnpj_root_8: computed_root8,
                authority_unit_id: au_id,
                authority_unit_name: au_name,
                authority_unit_kind: au_kind,
                regulator_authority_id: None,
                policy_domain_code: dom,
                federative_sphere: String::from(sphere),
                policy_domain_locked: true,
                federative_sphere_locked: true,
                total_value_cents,
                allocation_share_ppm: share_ppm,
                status,
                source_name,
            };
            match best_contracts.get(&cid) {
                Some((prev_rank, _)) if *prev_rank <= rank => {}
                _ => {
                    best_contracts.insert(cid, (rank, item));
                }
            }
        }
        let mut contract_list: Vec<(usize, ContractedSubjectItemOut)> =
            best_contracts.into_values().collect();
        contract_list.sort_by(|a, b| {
            a.1.status
                .cmp(&b.1.status)
                .then_with(|| b.1.total_value_cents.cmp(&a.1.total_value_cents))
                .then_with(|| a.1.subject_id.cmp(&b.1.subject_id))
        });
        items.extend(contract_list.into_iter().map(|(_, it)| it));

        let conc_sql = format!(
            "SELECT rc.id, rc.concession_code, rc.concession_name, rc.contractor_id,
                    rc.operator_cnpj, rc.cnpj_root_8, rc.operator_name,
                    rc.granting_authority_id, ga.name, ga.unit_kind,
                    rc.regulator_authority_id, rc.policy_domain_code, rc.federative_sphere,
                    rc.status, rc.source_name, mc.territory_id
             FROM municipality_concessions mc
             JOIN regulated_concessions rc ON rc.id = mc.concession_id
             JOIN authority_units ga ON ga.id = rc.granting_authority_id
             WHERE mc.territory_id IN ({placeholders})
               {}
             ORDER BY CASE WHEN rc.status = 'active' THEN 0 ELSE 1 END, rc.id ASC",
            if domain_filter.is_some() {
                "AND mc.policy_domain_code = ?"
            } else {
                ""
            }
        );
        let mut cbind: Vec<rusqlite::types::Value> =
            Vec::with_capacity(ancestry.len() + usize::from(domain_filter.is_some()));
        for tid in &ancestry {
            cbind.push(rusqlite::types::Value::Text(tid.clone()));
        }
        if let Some(dom) = domain_filter {
            cbind.push(rusqlite::types::Value::Text(String::from(dom)));
        }
        let mut best_concs: HashMap<String, (usize, ContractedSubjectItemOut)> = HashMap::new();
        let mut cstmt = conn.prepare(&conc_sql)?;
        let crows = cstmt.query_map(params_from_iter(cbind.iter()), |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, String>(9)?,
                r.get::<_, String>(10)?,
                r.get::<_, String>(11)?,
                r.get::<_, String>(12)?,
                r.get::<_, String>(13)?,
                r.get::<_, String>(14)?,
                r.get::<_, String>(15)?,
            ))
        })?;
        for row_res in crows {
            let (
                concession_id,
                concession_code,
                concession_name,
                contractor_id,
                operator_cnpj,
                root8,
                operator_name,
                granting_id,
                granting_name,
                granting_kind,
                regulator_id,
                dom,
                sphere,
                status,
                source_name,
                matched_tid,
            ) = row_res?;
            let rank = *rank_by_tid.get(matched_tid.as_str()).unwrap_or(&usize::MAX);
            let computed_root8 = crate::algedonia_repo::extract_cnpj_root_8(
                operator_cnpj.as_deref(),
                root8.as_deref(),
            );
            let label = if concession_code.trim().is_empty() {
                format!("{operator_name} ({concession_name})")
            } else {
                format!("{operator_name} ({concession_code})")
            };
            let item = ContractedSubjectItemOut {
                subject_kind: String::from("concession_operator"),
                group: ContractedSubjectGroup::ConcessionOperators,
                subject_id: concession_id.clone(),
                label,
                contract_id: None,
                contract_number: None,
                concession_id: Some(concession_id.clone()),
                concession_code: if concession_code.trim().is_empty() {
                    None
                } else {
                    Some(concession_code)
                },
                contractor_id,
                contractor_name: operator_name,
                contractor_cnpj: operator_cnpj,
                cnpj_root_8: computed_root8,
                authority_unit_id: granting_id,
                authority_unit_name: granting_name,
                authority_unit_kind: granting_kind,
                regulator_authority_id: Some(regulator_id),
                policy_domain_code: dom,
                federative_sphere: sphere,
                policy_domain_locked: true,
                federative_sphere_locked: true,
                total_value_cents: 0,
                allocation_share_ppm: 1_000_000,
                status,
                source_name,
            };
            match best_concs.get(&concession_id) {
                Some((prev_rank, _)) if *prev_rank <= rank => {}
                _ => {
                    best_concs.insert(concession_id, (rank, item));
                }
            }
        }
        let mut conc_list: Vec<(usize, ContractedSubjectItemOut)> =
            best_concs.into_values().collect();
        conc_list.sort_by(|a, b| a.1.subject_id.cmp(&b.1.subject_id));
        items.extend(conc_list.into_iter().map(|(_, it)| it));
    }

    Ok(assemble_contracted_subjects_out(territory_id, domain_filter, items))
}

/// Checks whether `territory_indicators.codd_tag` is present on the SQLite schema.
#[cfg(feature = "sqlite")]
pub fn sqlite_territory_indicators_has_codd_tag(conn: &Connection) -> bool {
    conn.query_row(
        "SELECT 1 FROM pragma_table_info('territory_indicators') WHERE name = 'codd_tag' LIMIT 1",
        [],
        |_| Ok(()),
    )
    .optional()
    .ok()
    .flatten()
    .is_some()
}

/// Ensures `territory_indicators.codd_tag` exists on a SQLite connection.
#[cfg(feature = "sqlite")]
pub fn ensure_territory_indicators_codd_tag_column(conn: &Connection) -> StoreResult<()> {
    if !sqlite_territory_indicators_has_codd_tag(conn) {
        conn.execute_batch(
            "ALTER TABLE territory_indicators ADD COLUMN codd_tag INTEGER NOT NULL DEFAULT 0",
        )?;
    }
    Ok(())
}

/// Ensures `territory_indicators.codd_tag` exists on any `SqlExec` backend (SQLite or Postgres).
pub fn ensure_territory_indicators_codd_tag_db(db: &impl SqlExec) -> StoreResult<()> {
    let has_col = db
        .query_opt("SELECT codd_tag FROM territory_indicators LIMIT 1", &[])
        .is_ok();
    if has_col {
        return Ok(());
    }
    if let Err(err) = db.execute(
        "ALTER TABLE territory_indicators ADD COLUMN codd_tag INTEGER NOT NULL DEFAULT 0",
        &[],
    ) {
        let msg = err.to_string().to_ascii_lowercase();
        if !msg.contains("duplicate column") && !msg.contains("already exists") {
            return Err(err);
        }
    }
    Ok(())
}

/// Materializes a row in `territory_indicators` with explicit 4-state `codd_tag`:
/// `0 = Known`, `1 = ApplicableUnknown`, `2 = Inapplicable (I-mark)`, `3 = NotAskable`.
#[allow(clippy::too_many_arguments)]
pub fn upsert_territory_indicator_with_codd_db(
    db: &impl SqlExec,
    territory_id: &str,
    metric_key: &str,
    metric_value_x10000: i64,
    unit: &str,
    reference_year: i64,
    source_name: &str,
    source_url: Option<&str>,
    is_provisional: bool,
    reference_period: Option<&str>,
    codd_tag: u8,
    updated_at: &str,
) -> StoreResult<()> {
    ensure_territory_indicators_codd_tag_db(db)?;
    let normalized_tag = i64::from(codd_tag.min(CODD_TAG_NOT_ASKABLE));
    let stored_val = if normalized_tag == i64::from(CODD_TAG_KNOWN) {
        metric_value_x10000
    } else {
        0
    };
    db.execute(
        "INSERT INTO territory_indicators (
            territory_id, metric_key, metric_value_x10000, unit, reference_year,
            source_name, source_url, is_provisional, reference_period, codd_tag, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
            metric_value_x10000 = excluded.metric_value_x10000,
            unit = excluded.unit,
            source_url = COALESCE(excluded.source_url, territory_indicators.source_url),
            is_provisional = excluded.is_provisional,
            reference_period = COALESCE(excluded.reference_period, territory_indicators.reference_period),
            codd_tag = excluded.codd_tag,
            updated_at = excluded.updated_at",
        &[
            SqlParam::from(territory_id),
            SqlParam::from(metric_key),
            SqlParam::Int(stored_val),
            SqlParam::from(unit),
            SqlParam::Int(reference_year),
            SqlParam::from(source_name),
            SqlParam::from(source_url),
            SqlParam::Int(i64::from(is_provisional)),
            SqlParam::from(reference_period),
            SqlParam::Int(normalized_tag),
            SqlParam::from(updated_at),
        ],
    )?;
    Ok(())
}

/// Lists all rows in `territory_indicators` for `territory_id` preserving explicit `codd_tag`.
#[cfg(feature = "sqlite")]
pub fn list_territory_indicators_with_codd(
    conn: &Connection,
    territory_id: &str,
) -> StoreResult<Vec<TerritoryIndicatorCoddRow>> {
    let sql = if sqlite_territory_indicators_has_codd_tag(conn) {
        "SELECT metric_key, metric_value_x10000, unit, reference_year, source_name, source_url,
                COALESCE(is_provisional, 0), reference_period, COALESCE(codd_tag, 0)
         FROM territory_indicators
         WHERE territory_id = ?1
         ORDER BY metric_key ASC, reference_year DESC, updated_at DESC"
    } else {
        "SELECT metric_key, metric_value_x10000, unit, reference_year, source_name, source_url,
                COALESCE(is_provisional, 0), reference_period, 0
         FROM territory_indicators
         WHERE territory_id = ?1
         ORDER BY metric_key ASC, reference_year DESC, updated_at DESC"
    };
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt
        .query_map([territory_id], |r| {
            let val_x10000: i64 = r.get(1)?;
            let raw_tag: i64 = r.get(8)?;
            let codd_tag = u8::try_from(raw_tag.clamp(0, 3)).unwrap_or(CODD_TAG_KNOWN);
            Ok(TerritoryIndicatorCoddRow {
                indicator: TerritoryIndicatorOut {
                    metric_key: r.get(0)?,
                    metric_value: (val_x10000 as f64) / 10_000.0,
                    metric_value_x10000: val_x10000,
                    unit: r.get(2)?,
                    reference_year: r.get(3)?,
                    source_name: r.get(4)?,
                    source_url: r.get(5)?,
                    is_provisional: r.get::<_, i64>(6)? != 0,
                    reference_period: r.get(7)?,
                    aggregated_subdivisions_covered: None,
                    aggregated_subdivisions_total: None,
                    coverage_ratio_ppm: None,
                    municipal_fallback: false,
                    ecological_scale: None,
                },
                codd_tag,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;
    use crate::db::{init_schema, open_connection};

    #[test]
    fn dossier_aggregates_summable_descendant_indicators_and_orders_children() {
        let tmp = std::env::temp_dir().join(format!(
            "capiba_store_terr_agg_{}_{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .subsec_nanos()
        ));
        let _ = std::fs::remove_file(&tmp);
        let conn = open_connection(&tmp).expect("open");
        init_schema(&conn).expect("schema");
        let now = "2026-12-04T00:00:00Z";

        conn.execute(
            "INSERT INTO territories (id, parent_id, level, name, created_at) VALUES
             ('br-pe-jatauba', NULL, 'municipality', 'Jataúba', ?1),
             ('br-pe-jatauba-dist-sede', 'br-pe-jatauba', 'rpa_or_district', 'Jataúba (Sede)', ?1),
             ('br-pe-jatauba-b-centro', 'br-pe-jatauba-dist-sede', 'neighborhood', 'Centro', ?1),
             ('br-pe-jatauba-b-boavista', 'br-pe-jatauba-dist-sede', 'neighborhood', 'Boa Vista', ?1),
             ('br-pe-jatauba-setor-rural1', 'br-pe-jatauba-dist-sede', 'census_tract', 'Zona Rural · Setor 0001', ?1)",
            [now],
        )
        .expect("insert territories");

        conn.execute(
            "INSERT INTO territory_indicators
             (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at)
             VALUES
             ('br-pe-jatauba-b-centro', 'ibge_population', 12000000, 'habitantes', 2022, 'IBGE Censo 2022', ?1),
             ('br-pe-jatauba-b-boavista', 'ibge_population', 8000000, 'habitantes', 2022, 'IBGE Censo 2022', ?1),
             ('br-pe-jatauba-setor-rural1', 'ibge_population', 3500000, 'habitantes', 2022, 'IBGE Censo 2022', ?1),
             ('br-pe-jatauba-b-centro', 'ideb_iniciais', 54000, 'indice', 2023, 'INEP', ?1)",
            [now],
        )
        .expect("insert indicators");

        let dossier = get_territory_dossier(&conn, "br-pe-jatauba-dist-sede").expect("dossier");
        assert_eq!(dossier.children.len(), 3);
        assert_eq!(dossier.children[0].name, "Boa Vista");
        assert_eq!(dossier.children[1].name, "Centro");
        assert_eq!(dossier.children[2].level, "census_tract");

        let pop = dossier
            .indicators
            .iter()
            .find(|i| i.metric_key == "ibge_population")
            .expect("aggregated population");
        assert_eq!(pop.metric_value_x10000, 23_500_000);
        assert!(pop.source_name.contains("Agregado de 3 subdivisões"));
        assert!(
            !dossier
                .indicators
                .iter()
                .any(|i| i.metric_key == "ideb_iniciais")
        );

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn mereological_antichain_avoids_double_counting_preserves_siblings_and_tracks_coverage() {
        let conn = open_connection(std::path::Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("schema");
        let now = "2026-12-04T00:00:00Z";
        conn.execute(
            "INSERT INTO territories (id, parent_id, level, name, created_at) VALUES
             ('mun', NULL, 'municipality', 'Recife', ?1),
             ('b1', 'mun', 'neighborhood', 'Bairro 1', ?1),
             ('b1-s1', 'b1', 'census_tract', 'Setor 1', ?1),
             ('b1-s2', 'b1', 'census_tract', 'Setor 2', ?1),
             ('b2', 'mun', 'neighborhood', 'Bairro 2', ?1),
             ('b2-s1', 'b2', 'census_tract', 'Setor B2-1', ?1),
             ('b3', 'mun', 'neighborhood', 'Bairro 3 Sem Dado', ?1)",
            [now],
        )
        .expect("insert tree");

        conn.execute(
            "INSERT INTO territory_indicators
             (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at)
             VALUES
             ('b1', 'ibge_population', 1000000, 'habitantes', 2022, 'IBGE', ?1),
             ('b1-s1', 'ibge_population', 400000, 'habitantes', 2022, 'IBGE', ?1),
             ('b1-s2', 'ibge_population', 600000, 'habitantes', 2022, 'IBGE', ?1),
             ('b2', 'ibge_population', 9999999, 'habitantes', 2010, 'IBGE Antigo', ?1),
             ('b2-s1', 'ibge_population', 500000, 'habitantes', 2022, 'IBGE', ?1)",
            [now],
        )
        .expect("insert indicators");

        let dossier = get_territory_dossier(&conn, "mun").expect("dossier");
        let pop = dossier
            .indicators
            .iter()
            .find(|i| i.metric_key == "ibge_population")
            .expect("pop");
        // Single target_year = 2022; maximal antichain = {b1, b2-s1} = 1_500_000 (b1's children not double counted; 2010 b2 excluded; b3 uncovered)
        assert_eq!(pop.reference_year, 2022);
        assert_eq!(pop.metric_value_x10000, 1_500_000);
        assert_eq!(pop.aggregated_subdivisions_covered, Some(2));
        assert_eq!(pop.aggregated_subdivisions_total, Some(3));
        assert_eq!(pop.coverage_ratio_ppm, Some(666_667));
        assert!(pop.source_name.contains("Agregado parcial de 2/3 subdivisões"));
    }

    #[test]
    fn territory_dossier_filters_flagged_anomalies_unless_opted_in() {
        let conn = open_connection(std::path::Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("schema");
        let now = "2026-12-04T00:00:00Z";
        conn.execute_batch(
            "INSERT INTO territories (id, parent_id, level, name, created_at) VALUES
                ('mun', NULL, 'municipality', 'Recife', '2026-12-04T00:00:00Z');
             INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, sla_days, official_channels_json, active, created_at) VALUES
                ('sec-1', 'Secretaria Teste', 'executive', 'secretariat_or_ministry', 'municipal', 1, 15, '{}', 1, '2026-12-04T00:00:00Z');
             INSERT INTO algedonic_signals (
                id, protocol_code, territory_id, policy_domain_code, demand_nature,
                federative_sphere, primary_authority_unit_id, severity, algedonic_score_x100,
                summary, reporter_pseudonym_hash, trust_tier, created_at, updated_at
             ) VALUES
                ('sig-normal', 'CAP-2026-NORM', 'mun', 'educacao', 'service_or_infrastructure_gap', 'municipal', 'sec-1', 3, 300, 'Sinal comum', 'rep-1', 'logged', '2026-12-04T00:00:00Z', '2026-12-04T00:00:00Z'),
                ('sig-anom', 'CAP-2026-ANOM', 'mun', 'educacao', 'service_or_infrastructure_gap', 'municipal', 'sec-1', 5, 9900, 'Anomalia rajada', 'rep-2', 'flagged_anomaly', '2026-12-04T00:00:00Z', '2026-12-04T00:00:00Z');",
        )
        .expect("seed dossier signals");
        let _ = now;

        let default_dossier = get_territory_dossier(&conn, "mun").expect("default dossier");
        assert_eq!(default_dossier.flagged_anomaly_count, 1);
        assert_eq!(default_dossier.signals.len(), 1);
        assert_eq!(default_dossier.signals[0].id, "sig-normal");

        let opt_in_dossier =
            get_territory_dossier_with_anomalies(&conn, "mun", true).expect("opt-in dossier");
        assert_eq!(opt_in_dossier.flagged_anomaly_count, 1);
        assert_eq!(opt_in_dossier.signals.len(), 2);
        assert!(
            opt_in_dossier
                .signals
                .iter()
                .any(|s| s.id == "sig-anom" && s.trust_tier == "flagged_anomaly")
        );
    }

    #[test]
    fn contracted_subjects_returns_4_locked_groups_with_concessions_and_regional_targets() {
        let conn = open_connection(std::path::Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("schema");
        conn.execute_batch(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
                ('br', NULL, 'country', 'Brasil', '0', '2026-12-08T00:00:00Z'),
                ('br-pe', 'br', 'state', 'Pernambuco', '26', '2026-12-08T00:00:00Z'),
                ('br-pe-rec', 'br-pe', 'municipality', 'Recife', '2611606', '2026-12-08T00:00:00Z');
             INSERT OR IGNORE INTO policy_domains (code, popular_label, loa_function_code, loa_subfunction_codes, pilot_priority, description) VALUES
                ('saneamento', 'Saneamento', '17', '512', 1, 'Saneamento'),
                ('educacao', 'Educação', '12', '361', 1, 'Educação');
             INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, official_channels_json, created_at) VALUES
                ('au-mun', 'Prefeitura Recife', 'executive', 'executive_head', 'municipal', '{}', '2026-12-08T00:00:00Z'),
                ('au-cons', 'Consórcio RMR', 'executive', 'public_consortium', 'intermunicipal', '{}', '2026-12-08T00:00:00Z'),
                ('au-fed', 'DSEI Pernambuco', 'executive', 'regional_sector_office', 'federal', '{}', '2026-12-08T00:00:00Z'),
                ('au-reg', 'ARPE-PE', 'executive', 'regulatory_agency', 'state', '{}', '2026-12-08T00:00:00Z');
             INSERT INTO contractors (id, cnpj, legal_name, entity_kind, source_name, cnpj_root_8, created_at) VALUES
                ('c-mun', '11111111000111', 'Construtora Municipal SA', 'empresa_privada', 'PNCP', '11111111', '2026-12-08T00:00:00Z'),
                ('c-cons', '22222222000122', 'Operadora Regional Consorciada', 'consorcio', 'PNCP', '22222222', '2026-12-08T00:00:00Z'),
                ('c-fed', '33333333000133', 'Logística Federal Local', 'empresa_privada', 'PNCP', '33333333', '2026-12-08T00:00:00Z');
             INSERT INTO public_contracts (id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code, object_summary, initial_value_cents, start_date, status, source_name, updated_at) VALUES
                ('ct-mun', 'CT-M1', 'c-mun', 'au-mun', 'br-pe-rec', 'educacao', 'Reforma escola', 10000000, '2026-01-01', 'active', 'PNCP', '2026-12-08T00:00:00Z'),
                ('ct-cons', 'CT-C1', 'c-cons', 'au-cons', 'br-pe', 'saneamento', 'Coleta regional', 20000000, '2026-01-01', 'active', 'PNCP', '2026-12-08T00:00:00Z'),
                ('ct-fed', 'CT-F1', 'c-fed', 'au-fed', 'br', 'saneamento', 'Apoio federal local', 30000000, '2026-01-01', 'active', 'PNCP', '2026-12-08T00:00:00Z');
             INSERT INTO contract_target_territories (contract_id, territory_id, allocation_share_ppm, source_name, created_at) VALUES
                ('ct-cons', 'br-pe-rec', 450000, 'PNCP', '2026-12-08T00:00:00Z');
             INSERT INTO regulated_concessions (id, concession_code, concession_name, service_sector, policy_domain_code, operator_cnpj, cnpj_root_8, operator_name, granting_authority_id, regulator_authority_id, federative_sphere, status, source_name, updated_at) VALUES
                ('conc-compesa', 'CONC-PE-01', 'Compesa RMR', 'saneamento', 'saneamento', '09769035000164', '09769035', 'COMPESA', 'au-mun', 'au-reg', 'state', 'active', 'ARPE', '2026-12-08T00:00:00Z');
             INSERT INTO municipality_concessions (concession_id, territory_id, policy_domain_code, effective_from, source_name) VALUES
                ('conc-compesa', 'br-pe-rec', 'saneamento', '2022-01-01', 'ARPE');",
        )
        .expect("seed contracted subjects");

        let all = list_contracted_subjects_for_territory(&conn, "br-pe-rec", None)
            .expect("list all contracted subjects");
        assert_eq!(all.municipal_contracts.len(), 1);
        assert_eq!(all.state_or_consortium_contracts.len(), 1);
        assert_eq!(all.federal_local_contracts.len(), 1);
        assert_eq!(all.concession_operators.len(), 1);
        assert_eq!(all.total_count, 4);
        assert_eq!(all.state_or_consortium_contracts[0].allocation_share_ppm, 450_000);
        assert!(all.municipal_contracts[0].policy_domain_locked);
        assert!(all.concession_operators[0].federative_sphere_locked);
        assert_eq!(all.concession_operators[0].regulator_authority_id.as_deref(), Some("au-reg"));

        let san_only = list_contracted_subjects_for_territory(&conn, "br-pe-rec", Some("saneamento"))
            .expect("filter saneamento");
        assert_eq!(san_only.municipal_contracts.len(), 0);
        assert_eq!(san_only.total_count, 3);
    }

    #[test]
    fn codd_tag_materialized_in_territory_indicators_separates_imark_from_unknown_and_zero() {
        let conn = open_connection(std::path::Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("schema");
        conn.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
             VALUES ('br-pe-rec', NULL, 'municipality', 'Recife', '2611606', '2026-12-09T00:00:00Z')",
            [],
        )
        .expect("territory");
        let db = SqliteConnRef(&conn);
        upsert_territory_indicator_with_codd_db(
            &db,
            "br-pe-rec",
            "ideb_anos_iniciais",
            54_000,
            "score",
            2023,
            "INEP",
            None,
            false,
            Some("2023"),
            CODD_TAG_KNOWN,
            "2026-12-09T00:00:00Z",
        )
        .expect("known");
        upsert_territory_indicator_with_codd_db(
            &db,
            "br-pe-rec",
            "anatel_sombra_digital_flag",
            0,
            "flag_0_1",
            2026,
            "ANATEL",
            None,
            false,
            None,
            CODD_TAG_INAPPLICABLE,
            "2026-12-09T00:00:00Z",
        )
        .expect("imark");
        upsert_territory_indicator_with_codd_db(
            &db,
            "br-pe-rec",
            "saneamento_adequado_pct",
            0,
            "pct",
            2022,
            "IBGE",
            None,
            false,
            None,
            CODD_TAG_APPLICABLE_UNKNOWN,
            "2026-12-09T00:00:00Z",
        )
        .expect("unknown");

        let rows = list_territory_indicators_with_codd(&conn, "br-pe-rec").expect("codd rows");
        let find_tag = |k: &str| rows.iter().find(|r| r.indicator.metric_key == k).map(|r| r.codd_tag);
        assert_eq!(find_tag("ideb_anos_iniciais"), Some(CODD_TAG_KNOWN));
        assert_eq!(find_tag("anatel_sombra_digital_flag"), Some(CODD_TAG_INAPPLICABLE));
        assert_eq!(find_tag("saneamento_adequado_pct"), Some(CODD_TAG_APPLICABLE_UNKNOWN));

        let dossier = get_territory_dossier(&conn, "br-pe-rec").expect("dossier");
        assert!(dossier.indicators.iter().any(|i| i.metric_key == "ideb_anos_iniciais"));
        assert!(!dossier.indicators.iter().any(|i| i.metric_key == "anatel_sombra_digital_flag"));
        assert!(!dossier.indicators.iter().any(|i| i.metric_key == "saneamento_adequado_pct"));
    }

    #[test]
    fn upsert_provenance_preserves_historical_payload_sha256_when_portal_down() {
        let conn = open_connection(std::path::Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("schema");
        conn.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
             VALUES ('br-pe-rec', NULL, 'municipality', 'Recife', '2611606', '2026-12-09T00:00:00Z')",
            [],
        )
        .expect("territory");
        let db = SqliteConnRef(&conn);
        upsert_data_provenance_db(
            &db,
            "br-pe-rec",
            "C",
            "siconfi_rgf",
            "SICONFI RGF",
            "ingested",
            Some(2024),
            12,
            Some("https://apidatalake.tesouro.gov.br/rgf"),
            Some("abc123historicalsha256"),
            "OK",
            "2026-12-08T00:00:00Z",
        )
        .expect("ok upsert");
        // Subsequent outage reports source_unavailable with NULL/None hash & URL -> must NOT wipe historical SHA-256!
        upsert_data_provenance_db(
            &db,
            "br-pe-rec",
            "C",
            "siconfi_rgf",
            "SICONFI RGF",
            "source_unavailable",
            Some(2024),
            0,
            None,
            None,
            "HTTP 503",
            "2026-12-09T00:00:00Z",
        )
        .expect("outage upsert");

        let (status, sha, url): (String, Option<String>, Option<String>) = conn
            .query_row(
                "SELECT status, payload_sha256, source_url FROM territory_data_provenance
                 WHERE territory_id = 'br-pe-rec' AND source_code = 'siconfi_rgf'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("query provenance");
        assert_eq!(status, "source_unavailable");
        assert_eq!(sha.as_deref(), Some("abc123historicalsha256"));
        assert_eq!(url.as_deref(), Some("https://apidatalake.tesouro.gov.br/rgf"));
    }
}
