#![forbid(unsafe_code)]

//! Zero-log encrypted dead-drop endpoints (`super_bucket = 0..7`) with strict `no-store` caching,
//! server-salted daily `box_quota_hmac` anti-flood derivation, and zero `box_id`/timestamp/IP/UA logging.

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, header};
use capiba_core::sha256::hmac_sha256_hex;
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
    pub since_seq: Option<i64>,
    pub limit: Option<usize>,
}

#[derive(Deserialize)]
pub struct SafeChannelPostReq {
    #[serde(flatten)]
    pub inner: AppendDeadDropInput,
    #[serde(default)]
    pub quota_token: Option<String>,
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

fn derive_server_box_quota_hmac(salt: &str, day_epoch: i64, raw_token: &str) -> String {
    let server_key = format!("capiba:safe-channel:box-quota:v2|{salt}|{day_epoch}");
    hmac_sha256_hex(
        server_key.as_bytes(),
        format!("{raw_token}:{day_epoch}").as_bytes(),
    )
}

pub async fn safe_channel_feed_handler(
    State(state): State<AppState>,
    Query(q): Query<SafeChannelFeedQuery>,
) -> ApiResult<(HeaderMap, Json<DeadDropFeedOut>)> {
    let db = state.civic_sql_db()?;
    let bucket = q.bucket;
    let after_seq = q.after_seq.or(q.since_seq).unwrap_or(0);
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
    Json(body): Json<SafeChannelPostReq>,
) -> ApiResult<(HeaderMap, Json<DeadDropEntryOut>)> {
    let mut input = body.inner;
    let token_src = input
        .box_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            body.quota_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        });
    let quota_seed = if let Some(raw_tok) = token_src {
        if raw_tok.len() > 128
            || !raw_tok
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(StoreError::BadRequest(String::from(
                "Identificador de cota inválido para canal seguro.",
            ))
            .into());
        }
        raw_tok
    } else if let Some(client_hmac) = input
        .box_quota_hmac
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if client_hmac.len() > 128 || !client_hmac.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(StoreError::BadRequest(String::from(
                "box_quota_hmac inválido para dead-drop.",
            ))
            .into());
        }
        format!("client_hmac:{}", client_hmac.to_ascii_lowercase())
    } else {
        format!("anon_bucket:{}", input.super_bucket)
    };
    input.box_quota_hmac = Some(derive_server_box_quota_hmac(
        &state.salt,
        input.day_epoch,
        &quota_seed,
    ));
    input.box_id = None;

    let db = state.civic_sql_db()?;
    let saved = tokio::task::spawn_blocking(move || append_dead_drop_db(&db, &input))
        .await
        .map_err(|e| StoreError::BadRequest(format!("Erro ao gravar pacote no canal seguro: {e}")))??;
    Ok((no_store_headers(), Json(saved)))
}
