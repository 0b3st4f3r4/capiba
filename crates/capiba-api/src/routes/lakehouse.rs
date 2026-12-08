#![forbid(unsafe_code)]

//! Stochological Lakehouse routes: Peaceful Fork manifest, CSR Graph, and PMTiles tiles (HTTP 206).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use axum::Json;
use axum::body::Body;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::header::{ACCEPT_RANGES, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG, RANGE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use tower_http::services::ServeFile;
use capiba_lakehouse::contextual_layers::{
    CivicPointKind, ContextualLayerKind, GeoreferencedCivicPoint, PointInPolygonLayerReport,
    evaluate_points_against_features,
};
use capiba_lakehouse::diagnostics::{GoldDiagnosticsReport, load_gold_diagnostics_report};
use capiba_lakehouse::error::LakehouseError;
use capiba_lakehouse::geo::GeoLakehousePort;
use capiba_lakehouse::graph::{
    CivicGraphPort, CsrCivicGraph, GraphEntityKind, GraphRiskReport, RegionalOverlapReport,
};
use capiba_lakehouse::iceberg::historical_ibge::{
    HistoricalSeriesReport, Ibge1989To2017BridgeEntry, IbgeHistoricalBridgeTable,
};
use capiba_lakehouse::iceberg::{
    GoldTerritorySnapshot, IcebergLakehousePort, LakehouseForkManifest, TerritoryTrajectoryReport,
};
use capiba_stoch::math::CoddValue;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use serde::Deserialize;
use serde_json::{Value, json};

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

#[derive(Deserialize, Default)]
pub struct HistoricalIbgeQuery {
    pub territory_id: Option<String>,
    pub metric_code: Option<String>,
}

#[derive(Deserialize, Default)]
pub struct PointLayersQuery {
    pub layer_kind: Option<String>,
    pub territory_id: Option<String>,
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

const DEFAULT_HISTORICAL_METRIC: &str = "populacao_total";
const HISTORICAL_ANCHOR_YEARS: [i64; 5] = [1991, 2000, 2010, 2017, 2022];

enum HistoricalTarget<'a> {
    Municipality(&'a Ibge1989To2017BridgeEntry),
    Rgi2017 {
        code: String,
        entries: Vec<&'a Ibge1989To2017BridgeEntry>,
    },
    Micro1989 {
        code: String,
        entries: Vec<&'a Ibge1989To2017BridgeEntry>,
    },
}

fn resolve_historical_target<'a>(
    table: &'a IbgeHistoricalBridgeTable,
    db: &CivicSqlDb,
    territory_id: Option<&str>,
) -> Result<HistoricalTarget<'a>, LakehouseError> {
    let tid_opt = territory_id.map(str::trim).filter(|s| !s.is_empty());
    let Some(tid) = tid_opt else {
        let first = table.entries.first().ok_or_else(|| {
            LakehouseError::NotFound(String::from(
                "Ponte histórica IBGE 1989->2017 não possui entradas registradas.",
            ))
        })?;
        let rgi_entries = table.entries_for_rgi_2017(&first.rgi_2017_code);
        return Ok(HistoricalTarget::Rgi2017 {
            code: first.rgi_2017_code.clone(),
            entries: rgi_entries,
        });
    };

    if let Some(entry) = table
        .entries
        .iter()
        .find(|e| e.territory_id == tid || e.ibge7 == tid)
    {
        return Ok(HistoricalTarget::Municipality(entry));
    }

    let rgi_direct = table.entries_for_rgi_2017(tid);
    if !rgi_direct.is_empty() {
        return Ok(HistoricalTarget::Rgi2017 {
            code: tid.to_owned(),
            entries: rgi_direct,
        });
    }

    let micro_direct = table.entries_for_microregion_1989(tid);
    if !micro_direct.is_empty() {
        return Ok(HistoricalTarget::Micro1989 {
            code: tid.to_owned(),
            entries: micro_direct,
        });
    }

    if let Some(row) = db.query_opt(
        "SELECT level, ibge_code FROM territories WHERE id = ?1",
        &[SqlParam::from(tid)],
    )? {
        let level = row.get_opt_string(0)?.unwrap_or_default();
        let ibge_opt = row.get_opt_string(1)?;
        if level == "municipality"
            && let Some(ref code) = ibge_opt
            && let Some(entry) = table.entry_for_ibge7(code)
        {
            return Ok(HistoricalTarget::Municipality(entry));
        }
        if level == "immediate_region"
            && let Some(ref code) = ibge_opt
        {
            let matched = table.entries_for_rgi_2017(code);
            if !matched.is_empty() {
                return Ok(HistoricalTarget::Rgi2017 {
                    code: code.clone(),
                    entries: matched,
                });
            }
        }
        let leaf_rows = db.query_rows(
            "SELECT DISTINCT leaf.id, leaf.ibge_code
             FROM territory_closure tc
             JOIN territories leaf ON leaf.id = tc.descendant_id
             WHERE tc.ancestor_id = ?1
               AND leaf.level = 'municipality'
             ORDER BY leaf.id ASC",
            &[SqlParam::from(tid)],
        )?;
        let mut by_tid: HashMap<&str, &Ibge1989To2017BridgeEntry> =
            HashMap::with_capacity(table.entries.len());
        let mut by_ibge7: HashMap<&str, &Ibge1989To2017BridgeEntry> =
            HashMap::with_capacity(table.entries.len());
        for entry in &table.entries {
            by_tid.entry(entry.territory_id.as_str()).or_insert(entry);
            by_ibge7.entry(entry.ibge7.as_str()).or_insert(entry);
        }
        let mut matched_entries: Vec<&Ibge1989To2017BridgeEntry> = Vec::new();
        let mut seen_ibge = BTreeSet::new();
        for lr in leaf_rows {
            let leaf_id = lr.get_string(0)?;
            let leaf_ibge = lr.get_opt_string(1)?;
            let matched = by_tid.get(leaf_id.as_str()).copied().or_else(|| {
                leaf_ibge
                    .as_deref()
                    .and_then(|ibge| by_ibge7.get(ibge).copied())
            });
            if let Some(entry) = matched
                && seen_ibge.insert(entry.ibge7.as_str())
            {
                matched_entries.push(entry);
            }
        }
        if matched_entries.len() == 1 {
            return Ok(HistoricalTarget::Municipality(matched_entries[0]));
        }
        if !matched_entries.is_empty() {
            let rgi_set: BTreeSet<&str> = matched_entries
                .iter()
                .map(|e| e.rgi_2017_code.as_str())
                .collect();
            if rgi_set.len() == 1
                && let Some(&rgi_code) = rgi_set.iter().next()
            {
                return Ok(HistoricalTarget::Rgi2017 {
                    code: rgi_code.to_owned(),
                    entries: matched_entries,
                });
            }
            let micro_set: BTreeSet<&str> = matched_entries
                .iter()
                .map(|e| e.microregion_1989_code.as_str())
                .collect();
            if micro_set.len() == 1
                && let Some(&micro_code) = micro_set.iter().next()
            {
                return Ok(HistoricalTarget::Micro1989 {
                    code: micro_code.to_owned(),
                    entries: matched_entries,
                });
            }
            let first_rgi = matched_entries[0].rgi_2017_code.clone();
            let rgi_entries = table.entries_for_rgi_2017(&first_rgi);
            return Ok(HistoricalTarget::Rgi2017 {
                code: first_rgi,
                entries: rgi_entries,
            });
        }
    }

    Err(LakehouseError::NotFound(format!(
        "Território '{tid}' não encontrado na ponte histórica IBGE 1989->2017."
    )))
}

fn scale_indicator_to_integer(metric_key: &str, unit: &str, value_x10000: i64) -> i64 {
    let unit_low = unit.trim().to_ascii_lowercase();
    if unit_low == "%"
        || unit_low == "pct"
        || metric_key.ends_with("_pct")
        || metric_key.ends_with("_ppm")
    {
        value_x10000
    } else {
        value_x10000 / 10_000
    }
}

type HistoricalObsRow = (String, i64, CoddValue);

fn load_historical_observations(
    db: &CivicSqlDb,
    entries: &[&Ibge1989To2017BridgeEntry],
    requested_metric: Option<&str>,
) -> StoreResult<(String, Vec<HistoricalObsRow>)> {
    let mut resolved_metric = requested_metric
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let mut ibge7_unique: Vec<&str> = Vec::with_capacity(entries.len());
    let mut seen_ibge7_in: BTreeSet<&str> = BTreeSet::new();
    for entry in entries {
        if seen_ibge7_in.insert(entry.ibge7.as_str()) {
            ibge7_unique.push(entry.ibge7.as_str());
        }
    }

    let mut mun_id_by_ibge: HashMap<String, String> = HashMap::new();
    for chunk in ibge7_unique.chunks(500) {
        let placeholders: Vec<String> = (1..=chunk.len()).map(|i| format!("?{i}")).collect();
        let sql = format!(
            "SELECT ibge_code, id FROM territories WHERE level = 'municipality' AND ibge_code IN ({})",
            placeholders.join(", ")
        );
        let params: Vec<SqlParam> = chunk.iter().map(|&c| SqlParam::from(c)).collect();
        for r in db.query_rows(&sql, &params)? {
            let ibge = r.get_string(0)?;
            let db_id = r.get_string(1)?;
            mun_id_by_ibge.entry(ibge).or_insert(db_id);
        }
    }

    let mut db_tids_by_ibge: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut all_tids: Vec<String> = Vec::new();
    let mut seen_tids: BTreeSet<String> = BTreeSet::new();
    let mut tid_to_ibge7s: HashMap<String, Vec<String>> = HashMap::new();
    for entry in entries {
        let mut ids = vec![entry.territory_id.clone()];
        if let Some(db_id) = mun_id_by_ibge.get(&entry.ibge7)
            && !ids.contains(db_id)
        {
            ids.push(db_id.clone());
        }
        for tid in &ids {
            tid_to_ibge7s
                .entry(tid.clone())
                .or_default()
                .push(entry.ibge7.clone());
            if seen_tids.insert(tid.clone()) {
                all_tids.push(tid.clone());
            }
        }
        db_tids_by_ibge.insert(entry.ibge7.clone(), ids);
    }

    if resolved_metric.is_none() {
        let mut has_default_pop = false;
        let mut first_available: Option<String> = None;
        for chunk in all_tids.chunks(500) {
            let placeholders: Vec<String> = (1..=chunk.len()).map(|i| format!("?{i}")).collect();
            let sql = format!(
                "SELECT DISTINCT metric_key FROM territory_indicators WHERE territory_id IN ({}) ORDER BY metric_key ASC",
                placeholders.join(", ")
            );
            let params: Vec<SqlParam> = chunk.iter().map(|t| SqlParam::from(t.as_str())).collect();
            for r in db.query_rows(&sql, &params)? {
                let mk = r.get_string(0)?;
                if mk == DEFAULT_HISTORICAL_METRIC {
                    has_default_pop = true;
                    break;
                }
                if first_available.as_ref().is_none_or(|cur| mk < *cur) {
                    first_available = Some(mk);
                }
            }
            if has_default_pop {
                break;
            }
        }
        resolved_metric = Some(if has_default_pop {
            String::from(DEFAULT_HISTORICAL_METRIC)
        } else {
            first_available.unwrap_or_else(|| String::from(DEFAULT_HISTORICAL_METRIC))
        });
    }

    let metric_code = resolved_metric.unwrap_or_else(|| String::from(DEFAULT_HISTORICAL_METRIC));
    let mut obs_by_key: BTreeMap<(String, i64), CoddValue> = BTreeMap::new();

    for chunk in all_tids.chunks(500) {
        let placeholders: Vec<String> = (2..=chunk.len() + 1).map(|i| format!("?{i}")).collect();
        let sql = format!(
            "SELECT territory_id, reference_year, metric_value_x10000, unit
             FROM territory_indicators
             WHERE metric_key = ?1 AND territory_id IN ({})
             ORDER BY reference_year ASC",
            placeholders.join(", ")
        );
        let mut params: Vec<SqlParam> = Vec::with_capacity(1 + chunk.len());
        params.push(SqlParam::from(metric_code.as_str()));
        params.extend(chunk.iter().map(|t| SqlParam::from(t.as_str())));
        for r in db.query_rows(&sql, &params)? {
            let tid = r.get_string(0)?;
            let yr = r.get_i64(1)?;
            let val_x10k = r.get_i64(2)?;
            let unit = r.get_string(3)?;
            let val = scale_indicator_to_integer(&metric_code, &unit, val_x10k);
            if let Some(ibge_list) = tid_to_ibge7s.get(&tid) {
                for ibge7 in ibge_list {
                    obs_by_key
                        .entry((ibge7.clone(), yr))
                        .or_insert(CoddValue::Known(val));
                }
            }
        }
    }
    for entry in entries {
        for yr in HISTORICAL_ANCHOR_YEARS {
            obs_by_key
                .entry((entry.ibge7.clone(), yr))
                .or_insert(CoddValue::ApplicableUnknown);
        }
    }

    let obs = obs_by_key
        .into_iter()
        .map(|((ibge, yr), val)| (ibge, yr, val))
        .collect();
    Ok((metric_code, obs))
}

fn historical_report_to_ui_json(report: &HistoricalSeriesReport) -> StoreResult<Value> {
    let mut val = serde_json::to_value(report)?;
    if let Some(points) = val.get_mut("points").and_then(Value::as_array_mut) {
        for (pt_val, pt_src) in points.iter_mut().zip(report.points.iter()) {
            if let Some(obj) = pt_val.as_object_mut()
                && let Some(v) = pt_src.value_i64
            {
                obj.insert(String::from("value"), json!(v));
            }
        }
    }
    Ok(val)
}

/// `GET /api/lakehouse/historical/ibge-1989-2017?territory_id=...&metric_code=...`:
/// loads `IbgeHistoricalBridgeTable` from `warehouse/capiba/historical_ibge_1989_2017/`
/// and evaluates `HistoricalSeriesReport` with pre-emancipation `NotAskable` protection.
pub async fn lakehouse_historical_ibge_handler(
    State(state): State<AppState>,
    Query(q): Query<HistoricalIbgeQuery>,
) -> ApiResult<Json<Value>> {
    let iceberg = state.lakehouse.iceberg.clone();
    let db = state.civic_sql_db()?;
    let territory_id = q.territory_id;
    let metric_code = q.metric_code;

    let report_json = tokio::task::spawn_blocking(move || -> Result<Value, LakehouseError> {
        let table = iceberg.load_historical_ibge_bridge_sync()?;
        let target = resolve_historical_target(&table, &db, territory_id.as_deref())?;
        let report = match target {
            HistoricalTarget::Municipality(entry) => {
                let (mcode, obs) =
                    load_historical_observations(&db, &[entry], metric_code.as_deref())?;
                let pairs: Vec<(i64, CoddValue)> = obs.iter().map(|(_, y, v)| (*y, *v)).collect();
                table.evaluate_municipality_series(&entry.ibge7, &mcode, &pairs)?
            }
            HistoricalTarget::Rgi2017 { code, entries } => {
                let (mcode, obs) =
                    load_historical_observations(&db, &entries, metric_code.as_deref())?;
                let refs: Vec<(&str, i64, CoddValue)> =
                    obs.iter().map(|(i, y, v)| (i.as_str(), *y, *v)).collect();
                table.evaluate_rgi_2017_series(&code, &mcode, &refs)?
            }
            HistoricalTarget::Micro1989 { code, entries } => {
                let (mcode, obs) =
                    load_historical_observations(&db, &entries, metric_code.as_deref())?;
                let refs: Vec<(&str, i64, CoddValue)> =
                    obs.iter().map(|(i, y, v)| (i.as_str(), *y, *v)).collect();
                table.evaluate_microregion_1989_series(&code, &mcode, &refs)?
            }
        };
        historical_report_to_ui_json(&report).map_err(LakehouseError::from)
    })
    .await
    .map_err(|e| ApiError(StoreError::BadRequest(format!("Erro interno de tarefa: {e}"))))?
    .map_err(map_lakehouse_err)?;

    Ok(Json(report_json))
}

fn parse_contextual_layer_kind(raw: &str) -> Result<ContextualLayerKind, ApiError> {
    let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
    match norm.as_str() {
        "watershed_basin" | "watershedbasin" => Ok(ContextualLayerKind::WatershedBasin),
        "biome" => Ok(ContextualLayerKind::Biome),
        "conservation_unit" | "conservationunit" => Ok(ContextualLayerKind::ConservationUnit),
        "indigenous_land" | "indigenousland" => Ok(ContextualLayerKind::IndigenousLand),
        "concession_area" | "concessionarea" => Ok(ContextualLayerKind::ConcessionArea),
        other => Err(ApiError(StoreError::BadRequest(format!(
            "layer_kind inválido '{other}'. Valores válidos: watershed_basin, biome, conservation_unit, indigenous_land, concession_area."
        )))),
    }
}

fn facility_type_to_civic_point_kind(facility_type: &str, source_name: &str) -> CivicPointKind {
    let src_low = source_name.to_ascii_lowercase();
    if src_low.contains("snisb") || src_low.contains("ana") {
        return CivicPointKind::AnaSnisbDam;
    }
    if src_low.contains("senappen") || facility_type == "security_unit" {
        return CivicPointKind::SenappenUnit;
    }
    match facility_type {
        "ubs" | "caps" | "hospital_or_upa" => CivicPointKind::PublicFacilityCnes,
        "school" | "daycare" => CivicPointKind::PublicFacilityInep,
        _ => CivicPointKind::PublicFacilitySuas,
    }
}

fn load_real_civic_points_from_db(
    db: &CivicSqlDb,
    territory_id: Option<&str>,
) -> StoreResult<Vec<GeoreferencedCivicPoint>> {
    let rows = if let Some(tid) = territory_id.map(str::trim).filter(|s| !s.is_empty()) {
        db.query_rows(
            "WITH RECURSIVE scope(id, depth) AS (
                SELECT id, 0 FROM territories WHERE id = ?1
                UNION ALL
                SELECT t.id, s.depth + 1
                FROM territories t
                JOIN scope s ON t.parent_id = s.id
                WHERE s.depth < 6
             )
             SELECT pf.id, pf.facility_type, pf.name, pf.territory_id, pf.lat, pf.lon, pf.source_name
             FROM public_facilities pf
             WHERE pf.lat IS NOT NULL
               AND pf.lon IS NOT NULL
               AND (
                   pf.territory_id IN (SELECT id FROM scope)
                   OR pf.territory_id IN (
                       SELECT tc.descendant_id FROM territory_closure tc WHERE tc.ancestor_id = ?1
                   )
               )
             ORDER BY pf.id ASC",
            &[SqlParam::from(tid)],
        )?
    } else {
        db.query_rows(
            "SELECT id, facility_type, name, territory_id, lat, lon, source_name
             FROM public_facilities
             WHERE lat IS NOT NULL AND lon IS NOT NULL
             ORDER BY id ASC",
            &[],
        )?
    };

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let id = r.get_string(0)?;
        let ftype = r.get_string(1)?;
        let name = r.get_string(2)?;
        let tid = r.get_opt_string(3)?;
        let lat_opt: Option<f64> = r.get(4)?;
        let lon_opt: Option<f64> = r.get(5)?;
        let source_name = r.get_string(6)?;
        if let (Some(lat), Some(lon)) = (lat_opt, lon_opt)
            && lat.is_finite()
            && lon.is_finite()
        {
            out.push(GeoreferencedCivicPoint {
                point_id: id,
                kind: facility_type_to_civic_point_kind(&ftype, &source_name),
                label: name,
                territory_id: tid,
                lat_microdeg: (lat * 1_000_000.0).round() as i64,
                lon_microdeg: (lon * 1_000_000.0).round() as i64,
            });
        }
    }
    Ok(out)
}

fn point_report_to_ui_json(report: &PointInPolygonLayerReport) -> StoreResult<Value> {
    let mut val = serde_json::to_value(report)?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            String::from("total_matched_points"),
            json!(report.matched_points_total),
        );
        let features: Vec<Value> = report
            .counts_by_feature
            .iter()
            .map(|f| {
                json!({
                    "feature_id": f.feature_id,
                    "feature_name": f.feature_name,
                    "source_code": f.source_code,
                    "layer_kind": f.layer_kind,
                    "total_points_count": f.total_points_count,
                    "total_points": f.total_points_count,
                    "counts_by_point_kind": f.counts_by_point_kind,
                })
            })
            .collect();
        obj.insert(String::from("features"), Value::Array(features));
    }
    Ok(val)
}

/// `GET /api/lakehouse/geo/point-layers?layer_kind=...&territory_id=...`:
/// reads `LocalContextualLayersStore` (`geo/contextual_layers/`), returning exact point-in-polygon
/// counts with `area_proration_prohibited: true`.
pub async fn lakehouse_point_layers_handler(
    State(state): State<AppState>,
    Query(q): Query<PointLayersQuery>,
) -> ApiResult<Json<Value>> {
    let requested_kind = q
        .layer_kind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(parse_contextual_layer_kind)
        .transpose()?;
    let territory_id = q
        .territory_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let store = state.lakehouse.contextual_layers.clone();
    let db = state.civic_sql_db()?;

    let payload = tokio::task::spawn_blocking(move || -> Result<Value, LakehouseError> {
        let load_or_eval_kind = |kind: ContextualLayerKind| -> Result<PointInPolygonLayerReport, LakehouseError> {
            match store.load_persisted_report(kind) {
                Ok(report) => Ok(report),
                Err(LakehouseError::NotFound(_)) => {
                    let features = store.load_layer_features(kind)?;
                    let points = load_real_civic_points_from_db(&db, territory_id.as_deref())?;
                    evaluate_points_against_features(kind, &features, &points)
                }
                Err(other) => Err(other),
            }
        };

        if let Some(kind) = requested_kind {
            let report = load_or_eval_kind(kind)?;
            return point_report_to_ui_json(&report).map_err(LakehouseError::from);
        }

        let mut reports_json = Vec::new();
        for kind in ContextualLayerKind::ALL {
            match load_or_eval_kind(kind) {
                Ok(rep) => reports_json.push(point_report_to_ui_json(&rep)?),
                Err(LakehouseError::NotFound(_)) => continue,
                Err(other) => return Err(other),
            }
        }
        Ok(json!({
            "reports": reports_json,
            "area_proration_prohibited": true,
        }))
    })
    .await
    .map_err(|e| ApiError(StoreError::BadRequest(format!("Erro interno de tarefa: {e}"))))?
    .map_err(map_lakehouse_err)?;

    Ok(Json(payload))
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
        let db = state.civic_sql_db().map_err(ApiError)?;
        let graph = state.lakehouse.graph.clone();
        tokio::task::spawn_blocking(move || -> StoreResult<()> {
            let loaded_from_snap =
                snap_path.is_file() && graph.load_binary_snapshot(&snap_path).is_ok();
            if !loaded_from_snap {
                graph
                    .rebuild_from_sql(&db)
                    .map_err(|e| StoreError::BadRequest(e.to_string()))?;
            }
            Ok(())
        })
        .await
        .map_err(|e| ApiError(StoreError::Crypto(format!("Erro interno de tarefa: {e}"))))?
        .map_err(ApiError)?;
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
    let graph = state.lakehouse.graph.clone();
    let report = tokio::task::spawn_blocking(move || {
        graph.analyze_entity_neighborhood(kind, &entity_id, hops)
    })
    .await
    .map_err(|e| ApiError(StoreError::Crypto(format!("Erro interno de tarefa: {e}"))))?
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
    let mesh_id = q.mesh_id.unwrap_or_default();
    let mut territory_ids = Vec::new();
    if let Some(raw) = q.territory_ids.as_deref() {
        for part in raw.split(',') {
            let clean = part.trim();
            if !clean.is_empty() && !territory_ids.iter().any(|x| x == clean) {
                territory_ids.push(clean.to_owned());
            }
        }
    }
    let graph = state.lakehouse.graph.clone();
    let report = tokio::task::spawn_blocking(move || {
        graph.analyze_regional_overlap(&mesh_id, &territory_ids)
    })
    .await
    .map_err(|e| ApiError(StoreError::Crypto(format!("Erro interno de tarefa: {e}"))))?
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
    if meta.byte_len > 16 * 1024 * 1024 {
        let pmtiles_path = state.lakehouse.geo.pmtiles_path();
        let mut resp = ServeFile::new(pmtiles_path)
            .try_call(axum::http::Request::new(Body::empty()))
            .await
            .map_err(|e| ApiError(StoreError::BadRequest(format!("Erro ao transmitir PMTiles: {e}"))))?
            .map(Body::new);
        let headers_mut = resp.headers_mut();
        headers_mut.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        headers_mut.insert(CONTENT_TYPE, HeaderValue::from_static("application/vnd.pmtiles"));
        if let Ok(hv) = HeaderValue::from_str(&etag_val) {
            headers_mut.insert(ETAG, hv);
        }
        return Ok(resp);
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
