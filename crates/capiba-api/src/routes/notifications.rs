#![forbid(unsafe_code)]

//! Rotas de Notificações Algedônicas Permanentes geradas a partir de atualizações de dados.

use axum::Json;
use axum::extract::{Query, State};
use capiba_store::notifications_repo::AlgedonicNotificationsFeedOut;
use serde::Deserialize;

use crate::error::ApiResult;
use crate::state::AppState;

#[derive(Deserialize)]
pub struct AlgedonicNotificationsParams {
    pub territory_id: Option<String>,
    pub polarity: Option<String>,
    pub category: Option<String>,
    pub before_id: Option<i64>,
    pub limit: Option<usize>,
}

pub async fn list_algedonic_notifications_handler(
    State(state): State<AppState>,
    Query(q): Query<AlgedonicNotificationsParams>,
) -> ApiResult<Json<AlgedonicNotificationsFeedOut>> {
    let feed = state
        .oltp
        .list_algedonic_notifications(
            q.territory_id.as_deref(),
            q.polarity.as_deref(),
            q.category.as_deref(),
            q.before_id,
            q.limit.unwrap_or(40),
        )
        .await?;
    Ok(Json(feed))
}
