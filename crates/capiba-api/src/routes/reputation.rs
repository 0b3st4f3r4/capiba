#![forbid(unsafe_code)]

//! Rotas do Motor de Reputação 4D Anti-Sombra e Índice de Resultado & Transparência Oficial.

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use capiba_store::reputation_repo::{
    ReputationProfileOut, ReputationRankingItemOut, get_entity_reputation_profile,
    get_reputation_rankings_scoped,
};

use crate::dto::RankingQuery;
use crate::error::ApiResult;
use crate::state::{AppState, run_db};

pub async fn reputation_rankings_handler(
    State(state): State<AppState>,
    Query(q): Query<RankingQuery>,
) -> ApiResult<Json<Vec<ReputationRankingItemOut>>> {
    let limit = q.limit.clamp(1, 100);
    let items = run_db(&state, move |conn| {
        get_reputation_rankings_scoped(
            conn,
            &q.entity_type,
            q.q.as_deref(),
            q.territory_id.as_deref(),
            limit,
            None,
        )
    })
    .await?;
    Ok(Json(items))
}

pub async fn reputation_profile_handler(
    State(state): State<AppState>,
    AxumPath((entity_type, entity_id)): AxumPath<(String, String)>,
) -> ApiResult<Json<ReputationProfileOut>> {
    let profile = run_db(&state, move |conn| {
        get_entity_reputation_profile(conn, &entity_type, &entity_id, None)
    })
    .await?;
    Ok(Json(profile))
}
