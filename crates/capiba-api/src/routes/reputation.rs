#![forbid(unsafe_code)]

//! Rotas do Motor de Reputação 4D Anti-Sombra e Índice de Resultado & Transparência Oficial.

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use capiba_store::capital_repo::list_equivocation_certificates;
use capiba_store::reputation_repo::{
    ReputationRankingItemOut, get_entity_reputation_profile, get_reputation_rankings_scoped,
};
use serde_json::Value;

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
) -> ApiResult<Json<Value>> {
    let out = run_db(&state, move |conn| {
        let profile = get_entity_reputation_profile(conn, &entity_type, &entity_id, None)?;
        let blind_spot = profile
            .official_outcome_index
            .as_ref()
            .and_then(|oi| oi.epistemic_blind_spot.clone());
        let equivocations = if entity_type == "territory" {
            list_equivocation_certificates(conn, None, None, Some(&entity_id))?
        } else {
            list_equivocation_certificates(conn, Some(&entity_type), Some(&entity_id), None)?
        };
        let mut val = serde_json::to_value(&profile)?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert(
                String::from("epistemic_blind_spot"),
                serde_json::to_value(blind_spot)?,
            );
            obj.insert(
                String::from("equivocation_certificates"),
                serde_json::to_value(equivocations)?,
            );
        }
        Ok(val)
    })
    .await?;
    Ok(Json(out))
}
