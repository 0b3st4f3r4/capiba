#![forbid(unsafe_code)]

//! Zero-log encrypted dead-drop endpoints (`super_bucket = 0..7`) with strict `no-store` caching.

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, header};
use capiba_store::error::StoreError;
use capiba_store::safe_channel_repo::{
    AppendDeadDropInput, DeadDropEntryOut, DeadDropFeedOut, append_dead_drop_db,
    fetch_dead_drop_feed_db,
};
use serde::Deserialize;

use crate::error::ApiResult;
use crate::state::AppState;

#[derive(Deserialize)]
pub struct SafeChannelFeedQuery {
    pub bucket: i64,
    pub after_seq: Option<i64>,
    pub limit: Option<usize>,
}

fn no_store_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, max-age=0"),
    );
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers
}

pub async fn safe_channel_feed_handler(
    State(state): State<AppState>,
    Query(q): Query<SafeChannelFeedQuery>,
) -> ApiResult<(HeaderMap, Json<DeadDropFeedOut>)> {
    let db = state.civic_sql_db()?;
    let bucket = q.bucket;
    let after_seq = q.after_seq.unwrap_or(0);
    let limit = q.limit.unwrap_or(32);
    let feed = tokio::task::spawn_blocking(move || {
        fetch_dead_drop_feed_db(&db, bucket, after_seq, limit)
    })
    .await
    .map_err(|e| StoreError::BadRequest(format!("Erro ao ler canal seguro: {e}")))??;
    Ok((no_store_headers(), Json(feed)))
}

pub async fn safe_channel_post_handler(
    State(state): State<AppState>,
    Json(body): Json<AppendDeadDropInput>,
) -> ApiResult<(HeaderMap, Json<DeadDropEntryOut>)> {
    let db = state.civic_sql_db()?;
    let saved = tokio::task::spawn_blocking(move || append_dead_drop_db(&db, &body))
        .await
        .map_err(|e| StoreError::BadRequest(format!("Erro ao gravar pacote no canal seguro: {e}")))??;
    Ok((no_store_headers(), Json(saved)))
}
