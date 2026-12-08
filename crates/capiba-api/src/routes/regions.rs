#![forbid(unsafe_code)]

//! Multi-scale regional catalog, leaf-direct rollups (`territory_closure`), and drilldowns.

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use capiba_store::error::StoreError;
use capiba_store::regional_repo::{
    DEFAULT_MACROREGION_MESH_ID, RegionDrilldownOut, RegionSummaryOut, TerritoryRollupOut,
    get_region_drilldown_db, get_region_rollup_db, list_regions_db,
    recompute_regional_rollups_from_leaves_db,
};
use serde::Deserialize;

use crate::error::ApiResult;
use crate::state::AppState;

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
    pub recompute: Option<bool>,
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
    let mesh_id = q
        .mesh_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_MACROREGION_MESH_ID)
        .to_owned();
    let year = q.year.unwrap_or(2025);
    let metric = q
        .metric
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("cobertura_esgotamento")
        .to_owned();
    let force_recompute = q.recompute.unwrap_or(false) && !state.role.is_read_replica();
    let can_write = !state.role.is_read_replica();

    let reg_id_cloned = region_id.clone();
    let rollup = tokio::task::spawn_blocking(move || -> Result<Option<TerritoryRollupOut>, StoreError> {
        if force_recompute {
            let _ = recompute_regional_rollups_from_leaves_db(
                &db, &mesh_id, year, &metric, true, None, Some(0),
            )?;
        }
        let found = get_region_rollup_db(&db, &mesh_id, &reg_id_cloned, year, &metric)?;
        if found.is_none() && can_write && !force_recompute {
            let _ = recompute_regional_rollups_from_leaves_db(
                &db, &mesh_id, year, &metric, true, None, Some(0),
            )?;
            return get_region_rollup_db(&db, &mesh_id, &reg_id_cloned, year, &metric);
        }
        Ok(found)
    })
    .await
    .map_err(|e| StoreError::BadRequest(format!("Erro ao computar rollup regional: {e}")))??
    .ok_or_else(|| StoreError::NotFound(format!("Rollup regional não encontrado para {region_id}.")))?;

    Ok(Json(rollup))
}

pub async fn region_drilldown_handler(
    State(state): State<AppState>,
    AxumPath(region_id): AxumPath<String>,
    Query(q): Query<RegionRollupQuery>,
) -> ApiResult<Json<RegionDrilldownOut>> {
    let db = state.civic_sql_db()?;
    let mesh_id = q
        .mesh_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_MACROREGION_MESH_ID)
        .to_owned();
    let year = q.year.unwrap_or(2025);
    let metric = q
        .metric
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("cobertura_esgotamento")
        .to_owned();
    let force_recompute = q.recompute.unwrap_or(false) && !state.role.is_read_replica();

    let reg_id_cloned = region_id.clone();
    let drill = tokio::task::spawn_blocking(move || -> Result<Option<RegionDrilldownOut>, StoreError> {
        if force_recompute {
            let _ = recompute_regional_rollups_from_leaves_db(
                &db, &mesh_id, year, &metric, true, None, Some(0),
            )?;
        }
        get_region_drilldown_db(&db, &mesh_id, &reg_id_cloned, year, &metric)
    })
    .await
    .map_err(|e| StoreError::BadRequest(format!("Erro ao carregar drilldown regional: {e}")))??
    .ok_or_else(|| StoreError::NotFound(format!("Região não encontrada: {region_id}.")))?;

    Ok(Json(drill))
}
