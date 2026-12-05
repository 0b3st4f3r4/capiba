#![forbid(unsafe_code)]

//! Rotas do Lakehouse Estocológico: manifesto de Fork Pacífico, Grafo CSR e tiles PMTiles (HTTP 206).

use axum::Json;
use axum::body::Body;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::header::{ACCEPT_RANGES, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG, RANGE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use capiba_lakehouse::error::LakehouseError;
use capiba_lakehouse::geo::GeoLakehousePort;
use capiba_lakehouse::graph::{CivicGraphPort, GraphEntityKind, GraphRiskReport};
use capiba_lakehouse::iceberg::LakehouseForkManifest;
use capiba_store::error::StoreError;
use serde::Deserialize;

use crate::error::{ApiError, ApiResult};
use crate::state::{AppState, run_db};

fn map_lakehouse_err(err: LakehouseError) -> ApiError {
    match err {
        LakehouseError::NotFound(m) => ApiError(StoreError::NotFound(m)),
        LakehouseError::BadRequest(m)
        | LakehouseError::EmbeddingSpecMismatch(m)
        | LakehouseError::InvalidRange(m) => ApiError(StoreError::BadRequest(m)),
        LakehouseError::Privacy(v) => ApiError(StoreError::Privacy(v)),
        LakehouseError::Store(s) => ApiError(s),
        other => ApiError(StoreError::BadRequest(other.to_string())),
    }
}

#[derive(Deserialize, Default)]
pub struct GraphQuery {
    pub max_hops: Option<u8>,
}

pub async fn lakehouse_manifest_handler(
    State(state): State<AppState>,
) -> ApiResult<Json<LakehouseForkManifest>> {
    let manifest = state
        .lakehouse
        .build_full_fork_manifest()
        .await
        .map_err(map_lakehouse_err)?;
    Ok(Json(manifest))
}

pub async fn lakehouse_graph_handler(
    State(state): State<AppState>,
    AxumPath((entity_kind_raw, entity_id)): AxumPath<(String, String)>,
    Query(q): Query<GraphQuery>,
) -> ApiResult<Json<GraphRiskReport>> {
    let kind = GraphEntityKind::parse(&entity_kind_raw).map_err(map_lakehouse_err)?;
    if state.lakehouse.graph.stats().node_count == 0 {
        // Exceção não-OLTP (grafo CSR local): o índice CSR em memória reconstrói a partir
        // do snapshot SQLite local sob demanda quando ainda não foi inicializado.
        let graph = state.lakehouse.graph.clone();
        run_db(&state, move |conn| {
            graph
                .rebuild_from_sqlite(conn)
                .map_err(|e| StoreError::BadRequest(e.to_string()))?;
            Ok(())
        })
        .await?;
    }
    let hops = q.max_hops.unwrap_or(3);
    let report = state
        .lakehouse
        .graph
        .analyze_entity_neighborhood(kind, &entity_id, hops)
        .map_err(map_lakehouse_err)?;
    Ok(Json(report))
}

fn parse_byte_range(raw: &str, total_len: u64) -> Option<(u64, u64)> {
    let spec = raw.trim().strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None;
    }
    let (start_s, end_s) = spec.split_once('-')?;
    if total_len == 0 {
        return None;
    }
    if start_s.is_empty() {
        let suffix_len: u64 = end_s.parse().ok()?;
        if suffix_len == 0 {
            return None;
        }
        let start = total_len.saturating_sub(suffix_len);
        return Some((start, total_len - 1));
    }
    let start: u64 = start_s.parse().ok()?;
    let end = if end_s.is_empty() {
        total_len - 1
    } else {
        end_s.parse::<u64>().ok()?.min(total_len - 1)
    };
    (start <= end && start < total_len).then_some((start, end))
}

pub async fn pmtiles_archive_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let Some(meta) = state
        .lakehouse
        .geo
        .pmtiles_meta()
        .await
        .map_err(map_lakehouse_err)?
    else {
        return Err(ApiError(StoreError::NotFound(String::from(
            "Arquivo PMTiles ainda não compilado neste nó.",
        ))));
    };

    let etag_val = format!("\"{}\"", meta.sha256_hex);

    if let Some(range_hdr) = headers.get(RANGE).and_then(|v| v.to_str().ok()) {
        let Some((start, end)) = parse_byte_range(range_hdr, meta.byte_len) else {
            return Ok(Response::builder()
                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                .header(ACCEPT_RANGES, "bytes")
                .header(CONTENT_RANGE, format!("bytes */{}", meta.byte_len))
                .body(Body::empty())
                .unwrap_or_else(|_| StatusCode::RANGE_NOT_SATISFIABLE.into_response()));
        };
        let slice = state
            .lakehouse
            .geo
            .read_pmtiles_range(start, end)
            .await
            .map_err(map_lakehouse_err)?;
        let len = slice.len();
        return Ok(Response::builder()
            .status(StatusCode::PARTIAL_CONTENT)
            .header(ACCEPT_RANGES, "bytes")
            .header(CONTENT_TYPE, "application/vnd.pmtiles")
            .header(CONTENT_LENGTH, len.to_string())
            .header(
                CONTENT_RANGE,
                format!("bytes {start}-{end}/{}", meta.byte_len),
            )
            .header(ETAG, etag_val)
            .body(Body::from(slice))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()));
    }

    if meta.byte_len == 0 {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let full = state
        .lakehouse
        .geo
        .read_pmtiles_range(0, meta.byte_len - 1)
        .await
        .map_err(map_lakehouse_err)?;
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(ACCEPT_RANGES, "bytes")
        .header(CONTENT_TYPE, "application/vnd.pmtiles")
        .header(CONTENT_LENGTH, full.len().to_string())
        .header(ETAG, etag_val)
        .body(Body::from(full))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()))
}
