#![forbid(unsafe_code)]

//! Rotas de Notificações Algedônicas Permanentes geradas a partir de atualizações de dados.

use axum::Json;
use axum::extract::{Query, State};
use capiba_store::notifications_repo::{
    AlgedonicNotificationsFeedOut, NotificationQuery, list_algedonic_notifications,
};
use serde::Deserialize;

use crate::error::ApiResult;
use crate::state::{AppState, run_db};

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
    let feed = run_db(&state, move |conn| {
        list_algedonic_notifications(
            conn,
            &NotificationQuery {
                territory_id: q.territory_id.as_deref(),
                polarity: q.polarity.as_deref(),
                category: q.category.as_deref(),
                before_id: q.before_id,
                limit: q.limit.unwrap_or(40),
            },
        )
    })
    .await?;
    Ok(Json(feed))
}
