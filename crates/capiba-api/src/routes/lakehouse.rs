#![forbid(unsafe_code)]

//! Stochological Lakehouse routes: Peaceful Fork manifest, CSR Graph, and PMTiles tiles (HTTP 206).

use axum::Json;
use axum::body::Body;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::header::{ACCEPT_RANGES, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG, RANGE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use capiba_lakehouse::diagnostics::{GoldDiagnosticsReport, load_gold_diagnostics_report};
use capiba_lakehouse::error::LakehouseError;
use capiba_lakehouse::geo::GeoLakehousePort;
use capiba_lakehouse::graph::{
    CivicGraphPort, CsrCivicGraph, GraphEntityKind, GraphRiskReport, RegionalOverlapReport,
};
use capiba_lakehouse::iceberg::{
    GoldTerritorySnapshot, IcebergLakehousePort, LakehouseForkManifest, TerritoryTrajectoryReport,
};
use capiba_store::error::StoreError;
use serde::Deserialize;

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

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

#[derive(Deserialize, Default)]
pub struct RegionalOverlapQuery {
    pub mesh_id: Option<String>,
    pub territory_ids: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct SnapshotQuery {
    pub as_of_snapshot_id: Option<i64>,
    pub uf: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct TrajectoryQuery {
    pub from_year: Option<i32>,
    pub to_year: Option<i32>,
}

pub async fn lakehouse_gold_snapshots_handler(
    State(state): State<AppState>,
    Query(q): Query<SnapshotQuery>,
) -> ApiResult<Json<Vec<GoldTerritorySnapshot>>> {
    let snapshots = state
        .lakehouse
        .iceberg
        .compute_gold_snapshots(q.as_of_snapshot_id, q.uf.as_deref())
        .await
        .map_err(map_lakehouse_err)?;
    Ok(Json(snapshots))
}

pub async fn lakehouse_trajectory_handler(
    State(state): State<AppState>,
    AxumPath(territory_id): AxumPath<String>,
    Query(q): Query<TrajectoryQuery>,
) -> ApiResult<Json<TerritoryTrajectoryReport>> {
    let from_year = q.from_year.unwrap_or(2000);
    let to_year = q.to_year.unwrap_or(2100);
    if from_year > to_year {
        return Err(ApiError(StoreError::BadRequest(format!(
            "Intervalo inválido em trajetória: from_year ({from_year}) > to_year ({to_year})."
        ))));
    }
    let report = state
        .lakehouse
        .iceberg
        .load_territory_trajectory(&territory_id, from_year, to_year)
        .await
        .map_err(map_lakehouse_err)?;
    if report.points.is_empty() {
        return Err(ApiError(StoreError::NotFound(format!(
            "Nenhuma trajetória encontrada no Lakehouse para o território '{territory_id}' no intervalo {from_year}..={to_year}."
        ))));
    }
    Ok(Json(report))
}

pub async fn lakehouse_diagnostics_handler(
    State(state): State<AppState>,
) -> ApiResult<Json<GoldDiagnosticsReport>> {
    let root = state.lakehouse.root_dir().to_path_buf();
    let opt = tokio::task::spawn_blocking(move || load_gold_diagnostics_report(&root))
        .await
        .map_err(|e| ApiError(StoreError::BadRequest(format!("Erro interno de tarefa: {e}"))))?
        .map_err(map_lakehouse_err)?;
    let Some(report) = opt else {
        return Err(ApiError(StoreError::NotFound(String::from(
            "Diagnóstico Ouro do Lakehouse ainda não foi sincronizado.",
        ))));
    };
    Ok(Json(report))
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

async fn ensure_csr_graph_loaded(state: &AppState) -> ApiResult<()> {
    if state.lakehouse.graph.stats().node_count == 0 {
        let snap_path = CsrCivicGraph::default_snapshot_path(state.lakehouse.root_dir());
        let loaded_from_snap = snap_path.is_file()
            && state.lakehouse.graph.load_binary_snapshot(&snap_path).is_ok();
        if !loaded_from_snap {
            let db = state.civic_sql_db().map_err(ApiError)?;
            let graph = state.lakehouse.graph.clone();
            tokio::task::spawn_blocking(move || {
                graph
                    .rebuild_from_sql(&db)
                    .map_err(|e| StoreError::BadRequest(e.to_string()))
            })
            .await
            .map_err(|e| ApiError(StoreError::BadRequest(format!("Erro interno de tarefa: {e}"))))?
            .map_err(ApiError)?;
        }
    }
    Ok(())
}

pub async fn lakehouse_graph_handler(
    State(state): State<AppState>,
    AxumPath((entity_kind_raw, entity_id)): AxumPath<(String, String)>,
    Query(q): Query<GraphQuery>,
) -> ApiResult<Json<GraphRiskReport>> {
    let kind = GraphEntityKind::parse(&entity_kind_raw).map_err(map_lakehouse_err)?;
    ensure_csr_graph_loaded(&state).await?;
    let hops = q.max_hops.unwrap_or(3);
    let report = state
        .lakehouse
        .graph
        .analyze_entity_neighborhood(kind, &entity_id, hops)
        .map_err(map_lakehouse_err)?;
    Ok(Json(report))
}

/// `GET /api/lakehouse/graph/regional-overlap?mesh_id=...&territory_ids=...`:
/// executes `analyze_regional_overlap` on `CsrCivicGraph` (`RegionalOverlapReport`)
/// enforcing strict `DeterministicKey` monetary summation and `StructuralAffiliation` isolation.
pub async fn lakehouse_regional_overlap_handler(
    State(state): State<AppState>,
    Query(q): Query<RegionalOverlapQuery>,
) -> ApiResult<Json<RegionalOverlapReport>> {
    ensure_csr_graph_loaded(&state).await?;
    let mesh_id = q.mesh_id.as_deref().unwrap_or("");
    let mut territory_ids = Vec::new();
    if let Some(raw) = q.territory_ids.as_deref() {
        for part in raw.split(',') {
            let clean = part.trim();
            if !clean.is_empty() && !territory_ids.iter().any(|x| x == clean) {
                territory_ids.push(clean.to_owned());
            }
        }
    }
    let report = state
        .lakehouse
        .graph
        .analyze_regional_overlap(mesh_id, &territory_ids)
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
