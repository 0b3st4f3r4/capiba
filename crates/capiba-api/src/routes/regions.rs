#![forbid(unsafe_code)]

//! Multi-scale regional catalog, leaf-direct rollups (`territory_closure`), and drilldowns.
//! Strictly read-only on all `GET` endpoints (never triggers rollup recomputation or DB writes).

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use capiba_store::error::StoreError;
use capiba_store::regional_repo::{
    DEFAULT_MACROREGION_MESH_ID, RegionDrilldownOut, RegionSummaryOut, TerritoryRollupOut,
    get_region_drilldown_db, get_region_rollup_db, list_regions_db,
};
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use serde::Deserialize;

use crate::error::ApiResult;
use crate::state::AppState;

pub const DEFAULT_REGION_ROLLUP_METRIC: &str = "saneamento_adequado_pct";

#[derive(Deserialize)]
pub struct RegionsListQuery {
    pub level: Option<String>,
    pub mesh_id: Option<String>,
}

#[derive(Deserialize)]
pub struct RegionRollupQuery {
    pub mesh_id: Option<String>,
    pub year: Option<i64>,
    pub metric: Option<String>,
}

fn parse_region_query(q: &RegionRollupQuery) -> (String, Option<i64>, String) {
    let mesh_id = q
        .mesh_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_MACROREGION_MESH_ID)
        .to_owned();
    let metric = q
        .metric
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_REGION_ROLLUP_METRIC)
        .to_owned();
    (mesh_id, q.year.filter(|&y| y > 0), metric)
}

fn resolve_default_region_year(
    db: &CivicSqlDb,
    mesh_id: &str,
    region_id: &str,
    metric_code: &str,
) -> Result<i64, StoreError> {
    if let Some(y) = db
        .query_opt(
            "SELECT MAX(valid_year) FROM territory_rollup_snapshots
             WHERE mesh_id = ?1 AND territory_id = ?2 AND metric_code = ?3",
            &[
                SqlParam::from(mesh_id),
                SqlParam::from(region_id),
                SqlParam::from(metric_code),
            ],
        )?
        .and_then(|r| r.get_opt_i64(0).ok().flatten())
        .filter(|&y| y > 0)
    {
        return Ok(y);
    }
    if let Some(y) = db
        .query_opt(
            "SELECT MAX(valid_year) FROM territory_rollup_snapshots
             WHERE mesh_id = ?1 AND metric_code = ?2",
            &[SqlParam::from(mesh_id), SqlParam::from(metric_code)],
        )?
        .and_then(|r| r.get_opt_i64(0).ok().flatten())
        .filter(|&y| y > 0)
    {
        return Ok(y);
    }
    if let Some(y) = db
        .query_opt(
            "SELECT MAX(reference_year) FROM territory_indicators WHERE metric_key = ?1",
            &[SqlParam::from(metric_code)],
        )?
        .and_then(|r| r.get_opt_i64(0).ok().flatten())
        .filter(|&y| y > 0)
    {
        return Ok(y);
    }
    let any_ind_max = db
        .query_opt("SELECT MAX(reference_year) FROM territory_indicators", &[])?
        .and_then(|r| r.get_opt_i64(0).ok().flatten())
        .filter(|&y| y > 0);
    Ok(any_ind_max.unwrap_or(2022))
}

pub async fn list_regions_handler(
    State(state): State<AppState>,
    Query(q): Query<RegionsListQuery>,
) -> ApiResult<Json<Vec<RegionSummaryOut>>> {
    let db = state.civic_sql_db()?;
    let level = q.level;
    let mesh_id = q.mesh_id;
    let items = tokio::task::spawn_blocking(move || {
        list_regions_db(&db, level.as_deref(), mesh_id.as_deref())
    })
    .await
    .map_err(|e| StoreError::BadRequest(format!("Erro ao listar regiões: {e}")))??;
    Ok(Json(items))
}

pub async fn region_rollup_handler(
    State(state): State<AppState>,
    AxumPath(region_id): AxumPath<String>,
    Query(q): Query<RegionRollupQuery>,
) -> ApiResult<Json<TerritoryRollupOut>> {
    let db = state.civic_sql_db()?;
    let (mesh_id, req_year, metric) = parse_region_query(&q);
    let reg_id_cloned = region_id.clone();

    let rollup = tokio::task::spawn_blocking(move || -> Result<Option<TerritoryRollupOut>, StoreError> {
        let year = match req_year {
            Some(y) => y,
            None => resolve_default_region_year(&db, &mesh_id, &reg_id_cloned, &metric)?,
        };
        get_region_rollup_db(&db, &mesh_id, &reg_id_cloned, year, &metric)
    })
    .await
    .map_err(|e| StoreError::BadRequest(format!("Erro ao consultar rollup regional: {e}")))??
    .ok_or_else(|| StoreError::NotFound(format!("Rollup regional não encontrado para {region_id}.")))?;

    Ok(Json(rollup))
}

pub async fn region_drilldown_handler(
    State(state): State<AppState>,
    AxumPath(region_id): AxumPath<String>,
    Query(q): Query<RegionRollupQuery>,
) -> ApiResult<Json<RegionDrilldownOut>> {
    let db = state.civic_sql_db()?;
    let (mesh_id, req_year, metric) = parse_region_query(&q);
    let reg_id_cloned = region_id.clone();

    let drill = tokio::task::spawn_blocking(move || -> Result<Option<RegionDrilldownOut>, StoreError> {
        let year = match req_year {
            Some(y) => y,
            None => resolve_default_region_year(&db, &mesh_id, &reg_id_cloned, &metric)?,
        };
        get_region_drilldown_db(&db, &mesh_id, &reg_id_cloned, year, &metric)
    })
    .await
    .map_err(|e| StoreError::BadRequest(format!("Erro ao carregar drilldown regional: {e}")))??
    .ok_or_else(|| StoreError::NotFound(format!("Região não encontrada: {region_id}.")))?;

    Ok(Json(drill))
}
