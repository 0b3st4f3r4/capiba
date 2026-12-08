#![forbid(unsafe_code)]

//! Class (ii) Georeferenced Civic Point Extraction & Point-in-Polygon Evaluation.
//!
//! Extracts exclusively real georeferenced coordinates (`lat`/`lon` finite and non-null;
//! zero synthetic points) from `public_facilities` (`cnes`, `inep`, `suas`, etc.) and
//! `ANA-SNISB` dam / `SENAPPEN` prison unit metadata, converts them into integer
//! microdegree [`GeoreferencedCivicPoint`] records, and evaluates exact point counts
//! against local contextual polygons in [`LocalContextualLayersStore`] (`geo/contextual_layers/`)
//! with `area_proration_prohibited = true`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_lakehouse::contextual_layers::{
    CivicPointKind, ContextualLayerKind, ContextualPolygonFeature, GeoreferencedCivicPoint,
    LocalContextualLayersStore, PointInPolygonLayerReport,
};
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::sql_db::CivicSqlDb;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextualPointEvaluationReport {
    pub points_extracted: usize,
    pub points_skipped_missing_coords: usize,
    pub layers_evaluated: usize,
    pub layer_reports: Vec<PointInPolygonLayerReport>,
}

/// Converts finite WGS84 `(lat, lon)` degrees into integer microdegrees (`i64`),
/// rejecting non-finite values, out-of-range coordinates, and `(0.0, 0.0)` placeholders.
#[must_use]
pub fn f64_coords_to_microdeg(lat: f64, lon: f64) -> Option<(i64, i64)> {
    if !lat.is_finite() || !lon.is_finite() {
        return None;
    }
    if !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lon) {
        return None;
    }
    if lat == 0.0 && lon == 0.0 {
        return None;
    }
    let lat_micro = (lat * 1_000_000.0).round() as i64;
    let lon_micro = (lon * 1_000_000.0).round() as i64;
    if lat_micro == 0 && lon_micro == 0 {
        return None;
    }
    Some((lat_micro, lon_micro))
}

fn parse_json_coord(val: Option<&Value>) -> Option<f64> {
    match val? {
        Value::Number(n) => n.as_f64().filter(|v| v.is_finite()),
        Value::String(s) => {
            let trimmed = s.trim().replace(',', ".");
            trimmed.parse::<f64>().ok().filter(|v| v.is_finite())
        }
        _ => None,
    }
}

/// Extracts real `(lat, lon)` coordinates from a JSON object when present and valid.
/// Returns `None` when coordinates are missing, null, or invalid (never synthesizes).
#[must_use]
pub fn extract_coords_from_metadata_json(meta: &Value) -> Option<(f64, f64)> {
    let lat = parse_json_coord(
        meta.get("lat")
            .or_else(|| meta.get("latitude"))
            .or_else(|| meta.get("LATITUDE"))
            .or_else(|| meta.get("co_latitude"))
            .or_else(|| meta.get("nu_latitude"))
            .or_else(|| meta.pointer("/geometry/y")),
    );
    let lon = parse_json_coord(
        meta.get("lon")
            .or_else(|| meta.get("lng"))
            .or_else(|| meta.get("longitude"))
            .or_else(|| meta.get("LONGITUDE"))
            .or_else(|| meta.get("co_longitude"))
            .or_else(|| meta.get("nu_longitude"))
            .or_else(|| meta.pointer("/geometry/x")),
    );
    if let (Some(la), Some(lo)) = (lat, lon)
        && f64_coords_to_microdeg(la, lo).is_some()
    {
        return Some((la, lo));
    }

    if let Some(coords) = meta.pointer("/geometry/coordinates").and_then(Value::as_array)
        && coords.len() >= 2
        && let (Some(lo), Some(la)) = (
            parse_json_coord(coords.first()),
            parse_json_coord(coords.get(1)),
        )
        && f64_coords_to_microdeg(la, lo).is_some()
    {
        return Some((la, lo));
    }
    None
}

/// Classifies a `public_facilities` record into a Class (ii) [`CivicPointKind`].
#[must_use]
pub fn classify_public_facility_kind(
    facility_type: &str,
    source_name: &str,
    facility_id: &str,
    metadata_json: &str,
) -> Option<CivicPointKind> {
    let ftype = facility_type.trim().to_ascii_lowercase();
    let src = normalize_pt_ascii(source_name);
    let fid = facility_id.trim().to_ascii_lowercase();
    let meta_low = metadata_json.to_ascii_lowercase();

    if src.contains("snisb")
        || src.contains("ana / snirh")
        || fid.contains("snisb")
        || meta_low.contains("\"snisb\"")
        || meta_low.contains("ana_snisb")
    {
        return Some(CivicPointKind::AnaSnisbDam);
    }
    if ftype == "security_unit"
        || src.contains("senappen")
        || src.contains("sisdepen")
        || fid.contains("senappen")
        || fid.contains("sisdepen")
        || meta_low.contains("senappen")
        || meta_low.contains("sisdepen")
    {
        return Some(CivicPointKind::SenappenUnit);
    }
    if matches!(ftype.as_str(), "ubs" | "caps" | "hospital_or_upa")
        || src.contains("cnes")
        || src.contains("datasus")
        || fid.contains("-cnes-")
        || meta_low.contains("\"cnes\"")
    {
        return Some(CivicPointKind::PublicFacilityCnes);
    }
    if matches!(ftype.as_str(), "school" | "daycare")
        || src.contains("inep")
        || src.contains("censo escolar")
        || fid.contains("-inep-")
        || meta_low.contains("\"inep\"")
        || meta_low.contains("co_entidade")
    {
        return Some(CivicPointKind::PublicFacilityInep);
    }
    if matches!(ftype.as_str(), "cras" | "creas")
        || src.contains("suas")
        || src.contains("cadsuas")
        || fid.contains("-suas-")
        || meta_low.contains("cadsuas")
        || meta_low.contains("tipo_suas")
    {
        return Some(CivicPointKind::PublicFacilitySuas);
    }
    None
}

fn is_excluded_flag(val: Option<&Value>) -> bool {
    match val {
        Some(Value::Number(n)) => n.as_i64() == Some(1) || n.as_f64() == Some(1.0),
        Some(Value::String(s)) => s.trim() == "1" || s.trim().eq_ignore_ascii_case("true"),
        Some(Value::Bool(b)) => *b,
        _ => false,
    }
}

/// Extracts real georeferenced `ANA-SNISB` dam points from JSON payloads
/// (ArcGIS `features` or `dams` array), skipping any dam lacking valid non-null coordinates.
pub fn extract_ana_snisb_georeferenced_points(
    raw_bytes: &[u8],
) -> Result<Vec<GeoreferencedCivicPoint>, String> {
    let val: Value =
        serde_json::from_slice(raw_bytes).map_err(|e| format!("JSON inválido ANA-SNISB: {e}"))?;
    let items: &[Value] = if let Some(arr) = val.get("features").and_then(Value::as_array) {
        arr
    } else if let Some(arr) = val.get("dams").and_then(Value::as_array) {
        arr
    } else if let Some(arr) = val.as_array() {
        arr
    } else {
        return Ok(Vec::new());
    };

    let mut out = Vec::new();
    for (idx, item) in items.iter().enumerate() {
        let attrs = item.get("attributes").unwrap_or(item);
        if is_excluded_flag(attrs.get("ORG_IC_EXCLUIDO")) {
            continue;
        }
        let coords = extract_coords_from_metadata_json(item)
            .or_else(|| extract_coords_from_metadata_json(attrs));
        let Some((lat, lon)) = coords else {
            continue;
        };
        let Some((lat_microdeg, lon_microdeg)) = f64_coords_to_microdeg(lat, lon) else {
            continue;
        };
        let dam_id = attrs
            .get("OBJECTID")
            .or_else(|| attrs.get("CODIGO_SNISB"))
            .or_else(|| attrs.get("id"))
            .and_then(|v| match v {
                Value::String(s) => Some(s.trim().to_owned()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("row-{idx}"));
        let label = attrs
            .get("NOME_BARRAGEM")
            .or_else(|| attrs.get("NOM_BARRAGEM"))
            .or_else(|| attrs.get("name"))
            .or_else(|| attrs.get("label"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Barragem SNISB")
            .to_owned();
        let territory_id = attrs
            .get("territory_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        out.push(GeoreferencedCivicPoint {
            point_id: format!("snisb:{dam_id}"),
            kind: CivicPointKind::AnaSnisbDam,
            label,
            territory_id,
            lat_microdeg,
            lon_microdeg,
        });
    }
    Ok(out)
}

/// Extracts real georeferenced `SENAPPEN` prison unit points from JSON metadata payloads
/// (`units`, `unidades`, `features`, or top-level array), skipping entries lacking valid coordinates.
pub fn extract_senappen_georeferenced_points(
    raw_bytes: &[u8],
) -> Result<Vec<GeoreferencedCivicPoint>, String> {
    let val: Value =
        serde_json::from_slice(raw_bytes).map_err(|e| format!("JSON inválido SENAPPEN: {e}"))?;
    let items: &[Value] = if let Some(arr) = val.get("units").and_then(Value::as_array) {
        arr
    } else if let Some(arr) = val.get("unidades").and_then(Value::as_array) {
        arr
    } else if let Some(arr) = val.get("features").and_then(Value::as_array) {
        arr
    } else if let Some(arr) = val.as_array() {
        arr
    } else {
        return Ok(Vec::new());
    };

    let mut out = Vec::new();
    for (idx, item) in items.iter().enumerate() {
        let props = item.get("properties").unwrap_or(item);
        if let Some(sit) = props
            .get("situacao")
            .or_else(|| props.get("status"))
            .and_then(Value::as_str)
        {
            let norm = normalize_pt_ascii(sit);
            if !norm.is_empty() && norm != "ativo" && norm != "ativa" && norm != "active" {
                continue;
            }
        }
        let coords = extract_coords_from_metadata_json(item)
            .or_else(|| extract_coords_from_metadata_json(props));
        let Some((lat, lon)) = coords else {
            continue;
        };
        let Some((lat_microdeg, lon_microdeg)) = f64_coords_to_microdeg(lat, lon) else {
            continue;
        };
        let unit_id = props
            .get("id")
            .or_else(|| props.get("codigo_unidade"))
            .or_else(|| props.get("cod_unidade"))
            .and_then(|v| match v {
                Value::String(s) => Some(s.trim().to_owned()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("row-{idx}"));
        let label = props
            .get("nome_estabelecimento")
            .or_else(|| props.get("nome"))
            .or_else(|| props.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Unidade SENAPPEN")
            .to_owned();
        let territory_id = props
            .get("territory_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        out.push(GeoreferencedCivicPoint {
            point_id: format!("senappen:{unit_id}"),
            kind: CivicPointKind::SenappenUnit,
            label,
            territory_id,
            lat_microdeg,
            lon_microdeg,
        });
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn build_point_from_facility_row(
    fid: String,
    tid: String,
    ftype: &str,
    name: String,
    lat_col: Option<f64>,
    lon_col: Option<f64>,
    source_name: &str,
    metadata_json: &str,
    skipped_missing_coords: &mut usize,
) -> Option<GeoreferencedCivicPoint> {
    let kind = classify_public_facility_kind(ftype, source_name, &fid, metadata_json)?;
    let coords_opt = match (lat_col, lon_col) {
        (Some(la), Some(lo)) => f64_coords_to_microdeg(la, lo),
        _ => {
            let meta_val: Value = serde_json::from_str(metadata_json).unwrap_or(Value::Null);
            extract_coords_from_metadata_json(&meta_val)
                .and_then(|(la, lo)| f64_coords_to_microdeg(la, lo))
        }
    };
    let Some((lat_microdeg, lon_microdeg)) = coords_opt else {
        *skipped_missing_coords = skipped_missing_coords.saturating_add(1);
        return None;
    };
    Some(GeoreferencedCivicPoint {
        point_id: fid,
        kind,
        label: name,
        territory_id: Some(tid),
        lat_microdeg,
        lon_microdeg,
    })
}

const FACILITY_POINTS_SQL: &str = "SELECT id, territory_id, facility_type, name, lat, lon, source_name,
        COALESCE(metadata_json, '{}')
 FROM public_facilities
 ORDER BY id ASC";

/// Extracts real georeferenced [`GeoreferencedCivicPoint`] entries from `public_facilities`
/// in [`CivicSqlDb`] (`lat`/`lon` non-null or explicit metadata coords; zero synthetic fallback).
pub async fn extract_georeferenced_civic_points_from_db_async(
    db: &CivicSqlDb,
) -> StoreResult<(Vec<GeoreferencedCivicPoint>, usize)> {
    let rows = db.query_rows_async(FACILITY_POINTS_SQL, &[]).await?;
    let mut points = Vec::with_capacity(rows.len());
    let mut skipped_missing = 0_usize;
    for r in &rows {
        let fid = r.get_string(0)?;
        let tid = r.get_string(1)?;
        let ftype = r.get_string(2)?;
        let name = r.get_string(3)?;
        let lat_col = r.get_opt_f64(4)?;
        let lon_col = r.get_opt_f64(5)?;
        let source_name = r.get_string(6)?;
        let metadata_json = r.get_string(7)?;
        if let Some(pt) = build_point_from_facility_row(
            fid,
            tid,
            &ftype,
            name,
            lat_col,
            lon_col,
            &source_name,
            &metadata_json,
            &mut skipped_missing,
        ) {
            points.push(pt);
        }
    }
    Ok((points, skipped_missing))
}

/// Synchronous counterpart to [`extract_georeferenced_civic_points_from_db_async`].
pub fn extract_georeferenced_civic_points_from_db(
    db: &CivicSqlDb,
) -> StoreResult<(Vec<GeoreferencedCivicPoint>, usize)> {
    let rows = db.query_rows(FACILITY_POINTS_SQL, &[])?;
    let mut points = Vec::with_capacity(rows.len());
    let mut skipped_missing = 0_usize;
    for r in &rows {
        let fid = r.get_string(0)?;
        let tid = r.get_string(1)?;
        let ftype = r.get_string(2)?;
        let name = r.get_string(3)?;
        let lat_col = r.get_opt_f64(4)?;
        let lon_col = r.get_opt_f64(5)?;
        let source_name = r.get_string(6)?;
        let metadata_json = r.get_string(7)?;
        if let Some(pt) = build_point_from_facility_row(
            fid,
            tid,
            &ftype,
            name,
            lat_col,
            lon_col,
            &source_name,
            &metadata_json,
            &mut skipped_missing,
        ) {
            points.push(pt);
        }
    }
    Ok((points, skipped_missing))
}

fn scan_optional_metadata_points(
    lakehouse_dir: &Path,
    points_by_id: &mut BTreeMap<String, GeoreferencedCivicPoint>,
) {
    let mut candidate_roots = vec![lakehouse_dir.join("raw")];
    if let Some(parent) = lakehouse_dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        candidate_roots.push(parent.join("raw"));
    }

    for raw_root in candidate_roots {
        let snisb_dir = raw_root.join("ana_snisb");
        if let Ok(entries) = std::fs::read_dir(&snisb_dir) {
            let mut paths: Vec<_> = entries
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
                .collect();
            paths.sort();
            for p in paths {
                if let Ok(bytes) = std::fs::read(&p)
                    && let Ok(pts) = extract_ana_snisb_georeferenced_points(&bytes)
                {
                    for pt in pts {
                        points_by_id.entry(pt.point_id.clone()).or_insert(pt);
                    }
                }
            }
        }

        let senappen_dir = raw_root.join("senappen_sisdepen");
        if let Ok(entries) = std::fs::read_dir(&senappen_dir) {
            let mut paths: Vec<_> = entries
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
                .collect();
            paths.sort();
            for p in paths {
                if let Ok(bytes) = std::fs::read(&p)
                    && let Ok(pts) = extract_senappen_georeferenced_points(&bytes)
                {
                    for pt in pts {
                        points_by_id.entry(pt.point_id.clone()).or_insert(pt);
                    }
                }
            }
        }
    }
}

fn geojson_ring_to_microdeg(coords: &Value) -> Option<Vec<(i64, i64)>> {
    let arr = coords.as_array()?;
    let mut ring = Vec::with_capacity(arr.len());
    for pt in arr {
        let pair = pt.as_array()?;
        if pair.len() < 2 {
            continue;
        }
        let lon = parse_json_coord(pair.first())?;
        let lat = parse_json_coord(pair.get(1))?;
        if !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lon) {
            continue;
        }
        ring.push((
            (lat * 1_000_000.0).round() as i64,
            (lon * 1_000_000.0).round() as i64,
        ));
    }
    (ring.len() >= 3).then_some(ring)
}

fn extract_contextual_features_from_geojson(
    val: &Value,
    layer_kind: ContextualLayerKind,
    out: &mut Vec<ContextualPolygonFeature>,
    seen_ids: &mut BTreeSet<String>,
) {
    let vtype = val.get("type").and_then(Value::as_str).unwrap_or("");
    if vtype == "FeatureCollection"
        && let Some(features) = val.get("features").and_then(Value::as_array)
    {
        for (idx, feat) in features.iter().enumerate() {
            let mut sub_out = Vec::new();
            extract_contextual_features_from_geojson(feat, layer_kind, &mut sub_out, seen_ids);
            if sub_out.is_empty()
                && feat.get("type").and_then(Value::as_str) == Some("Feature")
                && let Some(geom) = feat.get("geometry")
            {
                let fallback_id = format!("{}-{idx}", layer_kind.as_str());
                push_geojson_feature(feat, geom, &fallback_id, layer_kind, out, seen_ids);
            } else {
                out.extend(sub_out);
            }
        }
        return;
    }

    if vtype == "Feature"
        && let Some(geom) = val.get("geometry")
    {
        let fallback_id = format!("{}-{}", layer_kind.as_str(), out.len());
        push_geojson_feature(val, geom, &fallback_id, layer_kind, out, seen_ids);
    }
}

fn push_geojson_feature(
    feat: &Value,
    geom: &Value,
    fallback_id: &str,
    layer_kind: ContextualLayerKind,
    out: &mut Vec<ContextualPolygonFeature>,
    seen_ids: &mut BTreeSet<String>,
) {
    let props = feat.get("properties");
    let base_id = props
        .and_then(|p| {
            p.get("feature_id")
                .or_else(|| p.get("id"))
                .or_else(|| p.get("codigo"))
                .or_else(|| p.get("code"))
        })
        .and_then(|v| match v {
            Value::String(s) => Some(s.trim().to_owned()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .or_else(|| {
            feat.get("id")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_owned())
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback_id.to_owned());
    let name = props
        .and_then(|p| p.get("name").or_else(|| p.get("nome")))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(base_id.as_str())
        .to_owned();
    let source_code = props
        .and_then(|p| p.get("source_code").or_else(|| p.get("fonte")))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(layer_kind.as_str())
        .to_owned();

    let gtype = geom.get("type").and_then(Value::as_str).unwrap_or("");
    let Some(coords) = geom.get("coordinates").and_then(Value::as_array) else {
        return;
    };

    match gtype {
        "Polygon" => {
            if let Some(outer) = coords.first().and_then(geojson_ring_to_microdeg) {
                let holes: Vec<Vec<(i64, i64)>> = coords
                    .iter()
                    .skip(1)
                    .filter_map(geojson_ring_to_microdeg)
                    .collect();
                if seen_ids.insert(base_id.clone()) {
                    out.push(ContextualPolygonFeature::from_rings_with_holes(
                        base_id,
                        layer_kind,
                        name,
                        source_code,
                        outer,
                        holes,
                    ));
                }
            }
        }
        "MultiPolygon" => {
            for (part_idx, poly) in coords.iter().enumerate() {
                let Some(rings) = poly.as_array() else {
                    continue;
                };
                let Some(outer) = rings.first().and_then(geojson_ring_to_microdeg) else {
                    continue;
                };
                let holes: Vec<Vec<(i64, i64)>> = rings
                    .iter()
                    .skip(1)
                    .filter_map(geojson_ring_to_microdeg)
                    .collect();
                let part_id = format!("{base_id}#p{part_idx}");
                if seen_ids.insert(part_id.clone()) {
                    out.push(ContextualPolygonFeature::from_rings_with_holes(
                        part_id,
                        layer_kind,
                        name.clone(),
                        source_code.clone(),
                        outer,
                        holes,
                    ));
                }
            }
        }
        _ => {}
    }
}

fn ensure_contextual_layer_materialized_from_geojson(
    store: &LocalContextualLayersStore,
    static_dir: &Path,
    layer_kind: ContextualLayerKind,
) -> StoreResult<bool> {
    let manifest_path = store.layer_dir(layer_kind).join("manifest.json");
    if manifest_path.exists() {
        return Ok(true);
    }

    let candidates = [
        store
            .base_dir()
            .join(format!("{}.geojson", layer_kind.as_str())),
        store.layer_dir(layer_kind).join("layer.geojson"),
        static_dir
            .join("contextual_layers")
            .join(format!("{}.geojson", layer_kind.as_str())),
    ];
    for path in candidates {
        if !path.is_file() {
            continue;
        }
        let raw = std::fs::read_to_string(&path).map_err(|e| {
            StoreError::BadRequest(format!(
                "Erro ao ler GeoJSON contextual {}: {e}",
                path.display()
            ))
        })?;
        let val: Value = serde_json::from_str(&raw).map_err(|e| {
            StoreError::BadRequest(format!(
                "GeoJSON contextual inválido em {}: {e}",
                path.display()
            ))
        })?;
        let mut features = Vec::new();
        let mut seen_ids = BTreeSet::new();
        extract_contextual_features_from_geojson(&val, layer_kind, &mut features, &mut seen_ids);
        if !features.is_empty() {
            store
                .save_layer_features(layer_kind, &features)
                .map_err(|e| StoreError::BadRequest(e.to_string()))?;
            return Ok(true);
        }
    }
    Ok(false)
}

/// Extracts real georeferenced civic points from SQL (`public_facilities`) and local
/// `ANA-SNISB`/`SENAPPEN` metadata, and evaluates exact `COUNT` point-in-polygon reports
/// against every contextual layer present under `<lakehouse_dir>/geo/contextual_layers/`
/// (with `area_proration_prohibited = true`).
pub async fn evaluate_contextual_point_layers_for_lakehouse_async(
    db: &CivicSqlDb,
    lakehouse_dir: &Path,
    static_dir: &Path,
) -> StoreResult<ContextualPointEvaluationReport> {
    let (sql_points, points_skipped_missing_coords) =
        extract_georeferenced_civic_points_from_db_async(db).await?;
    let mut points_by_id: BTreeMap<String, GeoreferencedCivicPoint> = BTreeMap::new();
    for pt in sql_points {
        points_by_id.insert(pt.point_id.clone(), pt);
    }
    scan_optional_metadata_points(lakehouse_dir, &mut points_by_id);
    let points: Vec<GeoreferencedCivicPoint> = points_by_id.into_values().collect();

    let store = LocalContextualLayersStore::new(lakehouse_dir.to_path_buf());
    let mut layer_reports = Vec::new();

    for layer_kind in ContextualLayerKind::ALL {
        if !ensure_contextual_layer_materialized_from_geojson(&store, static_dir, layer_kind)? {
            continue;
        }
        let report = store
            .evaluate_and_persist_report(layer_kind, &points)
            .map_err(|e| StoreError::BadRequest(format!("Erro camada contextual {layer_kind:?}: {e}")))?;
        if !report.area_proration_prohibited {
            return Err(StoreError::BadRequest(format!(
                "Violação de invariante Classe (ii): area_proration_prohibited=false em {layer_kind:?}"
            )));
        }
        layer_reports.push(report);
    }

    Ok(ContextualPointEvaluationReport {
        points_extracted: points.len(),
        points_skipped_missing_coords,
        layers_evaluated: layer_reports.len(),
        layer_reports,
    })
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;
    use capiba_store::ledger_repo::utc_now_iso;
    use capiba_store::sql_db::SqlParam;

    fn unique_tmp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "capiba_ctx_pt_test_{tag}_{}_{}",
            std::process::id(),
            nanos
        ))
    }

    #[test]
    fn extracts_real_snisb_and_senappen_points_ignoring_null_or_zero_coords() {
        let snisb_json = serde_json::json!({
            "features": [
                {
                    "attributes": {
                        "OBJECTID": 101,
                        "NOME_BARRAGEM": "Barragem Tapacura",
                        "ORG_IC_EXCLUIDO": 0,
                        "territory_id": "br-pe-sao-lourenco-da-mata"
                    },
                    "geometry": { "x": -35.158, "y": -8.042 }
                },
                {
                    "attributes": {
                        "OBJECTID": 102,
                        "NOME_BARRAGEM": "Barragem Sem Coordenada",
                        "ORG_IC_EXCLUIDO": 0
                    },
                    "geometry": { "x": null, "y": null }
                },
                {
                    "attributes": {
                        "OBJECTID": 103,
                        "NOME_BARRAGEM": "Barragem Excluida",
                        "ORG_IC_EXCLUIDO": 1
                    },
                    "geometry": { "x": -35.10, "y": -8.01 }
                }
            ]
        })
        .to_string();
        let snisb_pts = extract_ana_snisb_georeferenced_points(snisb_json.as_bytes()).unwrap();
        assert_eq!(snisb_pts.len(), 1);
        assert_eq!(snisb_pts[0].point_id, "snisb:101");
        assert_eq!(snisb_pts[0].kind, CivicPointKind::AnaSnisbDam);
        assert_eq!(snisb_pts[0].lat_microdeg, -8_042_000);
        assert_eq!(snisb_pts[0].lon_microdeg, -35_158_000);

        let senappen_json = serde_json::json!({
            "units": [
                {
                    "codigo_unidade": "PEN-PE-01",
                    "nome_estabelecimento": "Complexo Prisional Curado",
                    "situacao": "Ativo",
                    "territory_id": "br-pe-recife",
                    "latitude": -8.0812,
                    "longitude": -34.9614
                },
                {
                    "codigo_unidade": "PEN-PE-02",
                    "nome_estabelecimento": "Unidade Sem Coordenada",
                    "situacao": "Ativo",
                    "latitude": null,
                    "longitude": null
                },
                {
                    "codigo_unidade": "PEN-PE-03",
                    "nome_estabelecimento": "Unidade Desativada",
                    "situacao": "Inativo",
                    "latitude": -8.10,
                    "longitude": -34.90
                },
                {
                    "codigo_unidade": "PEN-PE-04",
                    "nome_estabelecimento": "Placeholder Zero",
                    "situacao": "Ativo",
                    "latitude": 0.0,
                    "longitude": 0.0
                }
            ]
        })
        .to_string();
        let senappen_pts =
            extract_senappen_georeferenced_points(senappen_json.as_bytes()).unwrap();
        assert_eq!(senappen_pts.len(), 1);
        assert_eq!(senappen_pts[0].point_id, "senappen:PEN-PE-01");
        assert_eq!(senappen_pts[0].kind, CivicPointKind::SenappenUnit);
        assert_eq!(senappen_pts[0].lat_microdeg, -8_081_200);
        assert_eq!(senappen_pts[0].lon_microdeg, -34_961_400);
    }

    #[tokio::test]
    async fn extracts_sql_facilities_and_evaluates_local_contextual_layers_with_zero_synthetic_points() {
        let dir = unique_tmp_dir("eval");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test.db");
        let static_dir = dir.join("static");
        let lakehouse_dir = dir.join("lakehouse");
        std::fs::create_dir_all(&static_dir).unwrap();

        let db = CivicSqlDb::open_sqlite(&db_path).unwrap();
        db.init_schema().unwrap();
        let now = utc_now_iso();
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br-pe-recife', NULL, 'municipality', 'Recife', '2611606', ?1)",
                &[SqlParam::from(&now)],
            )?;
            // Real CNES, INEP, SUAS, ANA-SNISB, SENAPPEN + 2 records with NULL lat/lon (must NOT be synthesized)
            tx.execute(
                "INSERT INTO public_facilities (id, territory_id, facility_type, managing_sphere, name, lat, lon, source_name, metadata_json, updated_at)
                 VALUES
                    ('fac-cnes-1', 'br-pe-recife', 'ubs', 'municipal', 'UBS Boa Vista', -8.0578, -34.8858, 'CNES / DataSUS', '{}', ?1),
                    ('fac-inep-1', 'br-pe-recife', 'school', 'municipal', 'Escola Municipal Centro', -8.0590, -34.8870, 'INEP Censo Escolar', '{}', ?1),
                    ('fac-inep-null', 'br-pe-recife', 'school', 'municipal', 'Escola Sem Coord', NULL, NULL, 'INEP Censo Escolar', '{}', ?1),
                    ('fac-suas-1', 'br-pe-recife', 'cras', 'municipal', 'CRAS Centro', -8.0610, -34.8880, 'CadSUAS / MDS', '{}', ?1),
                    ('fac-suas-outside', 'br-pe-recife', 'creas', 'municipal', 'CREAS Fora Bacia', -8.2500, -35.3000, 'CadSUAS / MDS', '{}', ?1),
                    ('fac-snisb-1', 'br-pe-recife', 'other', 'state', 'Barragem Capibaribe', NULL, NULL, 'ANA / SNIRH — SNISB Barragens', '{\"latitude\":-8.0550,\"longitude\":-34.8840}', ?1),
                    ('fac-senappen-1', 'br-pe-recife', 'security_unit', 'state', 'Unidade Custodia PE', -8.0620, -34.8890, 'SENAPPEN SISDEPEN', '{}', ?1)",
                &[SqlParam::from(&now)],
            )?;
            Ok(())
        })
        .unwrap();

        let store = LocalContextualLayersStore::new(lakehouse_dir.clone());
        let basin = ContextualPolygonFeature::from_ring(
            "basin-capibaribe-centro",
            ContextualLayerKind::WatershedBasin,
            "Bacia Capibaribe Centro",
            "ANA-OTTO-391",
            vec![
                (-8_080_000, -34_910_000),
                (-8_080_000, -34_860_000),
                (-8_040_000, -34_860_000),
                (-8_040_000, -34_910_000),
            ],
        );
        store
            .save_layer_features(ContextualLayerKind::WatershedBasin, &[basin])
            .unwrap();

        let eval =
            evaluate_contextual_point_layers_for_lakehouse_async(&db, &lakehouse_dir, &static_dir)
                .await
                .unwrap();
        assert_eq!(eval.points_extracted, 6);
        assert_eq!(eval.points_skipped_missing_coords, 1);
        assert_eq!(eval.layers_evaluated, 1);

        let report = store
            .load_persisted_report(ContextualLayerKind::WatershedBasin)
            .unwrap();
        assert!(report.area_proration_prohibited);
        assert_eq!(report.points_evaluated, 6);
        assert_eq!(report.matched_points_total, 5);
        assert_eq!(report.unmatched_points_total, 1);
        assert_eq!(
            report.counts_by_point_kind.get(&CivicPointKind::PublicFacilityCnes),
            Some(&1)
        );
        assert_eq!(
            report.counts_by_point_kind.get(&CivicPointKind::PublicFacilityInep),
            Some(&1)
        );
        assert_eq!(
            report.counts_by_point_kind.get(&CivicPointKind::PublicFacilitySuas),
            Some(&1)
        );
        assert_eq!(
            report.counts_by_point_kind.get(&CivicPointKind::AnaSnisbDam),
            Some(&1)
        );
        assert_eq!(
            report.counts_by_point_kind.get(&CivicPointKind::SenappenUnit),
            Some(&1)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
