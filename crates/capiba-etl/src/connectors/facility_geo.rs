//! Conector P2 — Point-in-Polygon Sub-Municipal para `public_facilities` (`#![forbid(unsafe_code)]`).
//!
//! Lê polígonos oficiais já presentes em `{static_dir}/municipalities/*.geojson` e
//! `{raw_dir}/ibge/*.gpkg` (com download opcional via `--download-missing`), executando
//! ray-casting puro-Rust com pré-filtro por bounding-box para reatribuir equipamentos
//! públicos (`public_facilities`) com `lat`/`lon` válidos do nível `municipality` para
//! seu `neighborhood` / `rpa_or_district` / `census_tract` real.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::BufReader;
use std::path::Path;

#[cfg(feature = "sqlite")]
use capiba_store::db::{Connection, OpenFlags};
use capiba_store::error::StoreResult;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::http::{build_http_client, source_cache_dir, stream_download_to_cache};
use crate::connectors::ibge_neighborhood_geometries::IBGE_BAIRROS_GPKG_URL;
#[cfg(feature = "sqlite")]
use crate::connectors::ibge_neighborhood_geometries::{DecodedGeometry, decode_gpkg_geometry};
#[cfg(not(feature = "sqlite"))]
use crate::connectors::ibge_neighborhood_geometries::DecodedGeometry;

#[derive(Debug, Clone, Copy)]
pub struct GeoBbox {
    pub min_lon: f64,
    pub min_lat: f64,
    pub max_lon: f64,
    pub max_lat: f64,
}

impl GeoBbox {
    fn from_ring(ring: &[[f64; 2]]) -> Option<Self> {
        let mut min_lon = f64::INFINITY;
        let mut min_lat = f64::INFINITY;
        let mut max_lon = f64::NEG_INFINITY;
        let mut max_lat = f64::NEG_INFINITY;
        for &[lon, lat] in ring {
            if !lon.is_finite() || !lat.is_finite() {
                continue;
            }
            min_lon = min_lon.min(lon);
            min_lat = min_lat.min(lat);
            max_lon = max_lon.max(lon);
            max_lat = max_lat.max(lat);
        }
        (min_lon <= max_lon && min_lat <= max_lat).then_some(Self {
            min_lon,
            min_lat,
            max_lon,
            max_lat,
        })
    }

    fn merge(self, other: Self) -> Self {
        Self {
            min_lon: self.min_lon.min(other.min_lon),
            min_lat: self.min_lat.min(other.min_lat),
            max_lon: self.max_lon.max(other.max_lon),
            max_lat: self.max_lat.max(other.max_lat),
        }
    }

    #[inline]
    pub fn contains(self, lon: f64, lat: f64) -> bool {
        lon >= self.min_lon && lon <= self.max_lon && lat >= self.min_lat && lat <= self.max_lat
    }
}

#[derive(Debug, Clone)]
pub struct PolygonWithHoles {
    pub bbox: GeoBbox,
    pub outer: Vec<[f64; 2]>,
    pub holes: Vec<Vec<[f64; 2]>>,
}

impl PolygonWithHoles {
    fn from_rings(mut rings: Vec<Vec<[f64; 2]>>) -> Option<Self> {
        if rings.is_empty() {
            return None;
        }
        let outer = rings.remove(0);
        if outer.len() < 3 {
            return None;
        }
        let bbox = GeoBbox::from_ring(&outer)?;
        let holes: Vec<Vec<[f64; 2]>> = rings.into_iter().filter(|r| r.len() >= 3).collect();
        Some(Self { bbox, outer, holes })
    }

    pub fn contains(&self, lon: f64, lat: f64) -> bool {
        if !self.bbox.contains(lon, lat) {
            return false;
        }
        if !point_in_ring(lon, lat, &self.outer) {
            return false;
        }
        !self.holes.iter().any(|h| point_in_ring(lon, lat, h))
    }
}

/// Ray-casting puro-Rust (`#![forbid(unsafe_code)]`) para anel fechado ou aberto `[lon, lat]`.
pub fn point_in_ring(lon: f64, lat: f64, ring: &[[f64; 2]]) -> bool {
    if ring.len() < 3 {
        return false;
    }
    let mut inside = false;
    let mut j = ring.len() - 1;
    for i in 0..ring.len() {
        let xi = ring[i][0];
        let yi = ring[i][1];
        let xj = ring[j][0];
        let yj = ring[j][1];
        let intersects = ((yi > lat) != (yj > lat))
            && (lon < (xj - xi) * (lat - yi) / (yj - yi) + xi);
        if intersects {
            inside = !inside;
        }
        j = i;
    }
    inside
}

#[derive(Debug, Clone)]
pub struct SubMunicipalPolygon {
    pub territory_id: String,
    pub parent_mun_id: String,
    pub level: String,
    pub priority: u8,
    pub bbox: GeoBbox,
    pub parts: Vec<PolygonWithHoles>,
}

impl SubMunicipalPolygon {
    fn from_decoded(
        territory_id: String,
        parent_mun_id: String,
        level: String,
        geom: DecodedGeometry,
    ) -> Option<Self> {
        let priority = level_priority(&level);
        let raw_polys: Vec<Vec<Vec<[f64; 2]>>> = match geom {
            DecodedGeometry::Polygon(rings) => vec![rings],
            DecodedGeometry::MultiPolygon(polys) => polys,
        };
        let parts: Vec<PolygonWithHoles> = raw_polys
            .into_iter()
            .filter_map(PolygonWithHoles::from_rings)
            .collect();
        if parts.is_empty() {
            return None;
        }
        let mut bbox = parts[0].bbox;
        for p in &parts[1..] {
            bbox = bbox.merge(p.bbox);
        }
        Some(Self {
            territory_id,
            parent_mun_id,
            level,
            priority,
            bbox,
            parts,
        })
    }

    pub fn contains(&self, lon: f64, lat: f64) -> bool {
        self.bbox.contains(lon, lat) && self.parts.iter().any(|p| p.contains(lon, lat))
    }
}

/// Pure-Rust uniform spatial grid over priority-ordered polygons in one municipality.
struct SpatialPolygonGrid<'a> {
    polys: &'a [SubMunicipalPolygon],
    bbox: GeoBbox,
    cols: usize,
    rows: usize,
    cell_w: f64,
    cell_h: f64,
    cells: Vec<Vec<usize>>,
}

impl<'a> SpatialPolygonGrid<'a> {
    fn build(polys: &'a [SubMunicipalPolygon]) -> Option<Self> {
        let first = polys.first()?;
        let mut bbox = first.bbox;
        for p in &polys[1..] {
            bbox = bbox.merge(p.bbox);
        }
        let dim = ((polys.len() as f64).sqrt().ceil() as usize).clamp(4, 64);
        let cols = dim;
        let rows = dim;
        let cell_w = (bbox.max_lon - bbox.min_lon).max(1e-9) / cols as f64;
        let cell_h = (bbox.max_lat - bbox.min_lat).max(1e-9) / rows as f64;
        let mut grid = Self {
            polys,
            bbox,
            cols,
            rows,
            cell_w,
            cell_h,
            cells: vec![Vec::new(); cols * rows],
        };
        for (idx, p) in polys.iter().enumerate() {
            let cx0 = grid.col_of(p.bbox.min_lon);
            let cx1 = grid.col_of(p.bbox.max_lon);
            let cy0 = grid.row_of(p.bbox.min_lat);
            let cy1 = grid.row_of(p.bbox.max_lat);
            for cy in cy0..=cy1 {
                let row_off = cy * cols;
                for cx in cx0..=cx1 {
                    grid.cells[row_off + cx].push(idx);
                }
            }
        }
        Some(grid)
    }

    #[inline]
    fn col_of(&self, lon: f64) -> usize {
        let raw = ((lon - self.bbox.min_lon) / self.cell_w).floor();
        if !raw.is_finite() || raw <= 0.0 {
            0
        } else {
            (raw as usize).min(self.cols - 1)
        }
    }

    #[inline]
    fn row_of(&self, lat: f64) -> usize {
        let raw = ((lat - self.bbox.min_lat) / self.cell_h).floor();
        if !raw.is_finite() || raw <= 0.0 {
            0
        } else {
            (raw as usize).min(self.rows - 1)
        }
    }

    fn query(&self, lon: f64, lat: f64) -> Option<&'a SubMunicipalPolygon> {
        if !self.bbox.contains(lon, lat) {
            return None;
        }
        let cx = self.col_of(lon);
        let cy = self.row_of(lat);
        let cell = &self.cells[cy * self.cols + cx];
        cell.iter()
            .find_map(|&idx| self.polys[idx].contains(lon, lat).then_some(&self.polys[idx]))
    }
}

fn level_priority(level: &str) -> u8 {
    match level {
        "neighborhood" => 3,
        "rpa_or_district" => 2,
        "census_tract" => 1,
        _ => 0,
    }
}

fn parse_geojson_ring(val: &Value) -> Option<Vec<[f64; 2]>> {
    let arr = val.as_array()?;
    let mut ring = Vec::with_capacity(arr.len());
    for pt in arr {
        let coords = pt.as_array()?;
        if coords.len() < 2 {
            continue;
        }
        let lon = coords[0].as_f64()?;
        let lat = coords[1].as_f64()?;
        if lon.is_finite() && lat.is_finite() {
            ring.push([lon, lat]);
        }
    }
    (ring.len() >= 3).then_some(ring)
}

fn parse_geojson_geometry(geom: &Value) -> Option<DecodedGeometry> {
    let gtype = geom.get("type").and_then(Value::as_str)?;
    let coords = geom.get("coordinates")?.as_array()?;
    match gtype {
        "Polygon" => {
            let rings: Vec<Vec<[f64; 2]>> = coords.iter().filter_map(parse_geojson_ring).collect();
            (!rings.is_empty()).then_some(DecodedGeometry::Polygon(rings))
        }
        "MultiPolygon" => {
            let polys: Vec<Vec<Vec<[f64; 2]>>> = coords
                .iter()
                .filter_map(|p| {
                    let rings: Vec<Vec<[f64; 2]>> =
                        p.as_array()?.iter().filter_map(parse_geojson_ring).collect();
                    (!rings.is_empty()).then_some(rings)
                })
                .collect();
            (!polys.is_empty()).then_some(DecodedGeometry::MultiPolygon(polys))
        }
        _ => None,
    }
}

struct TerritoryIndex {
    /// `territory_id -> (level, root_municipality_id)`
    sub_mun_meta: HashMap<String, (String, String)>,
    /// `(mun_id, ibge_code_or_suffix) -> territory_id`
    #[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
    by_code: HashMap<String, String>,
}

fn load_territory_index(db: &CivicSqlDb) -> StoreResult<TerritoryIndex> {
    let rows = db.query_rows(
        "SELECT id, parent_id, level, ibge_code FROM territories",
        &[],
    )?;
    let mut parents: HashMap<String, Option<String>> = HashMap::new();
    let mut levels: HashMap<String, String> = HashMap::new();
    let mut ibges: HashMap<String, Option<String>> = HashMap::new();

    for r in rows {
        let id = r.get_string(0)?;
        let pid = r.get_opt_string(1)?;
        let lvl = r.get_string(2)?;
        let ibge = r.get_opt_string(3)?;
        parents.insert(id.clone(), pid);
        levels.insert(id.clone(), lvl);
        ibges.insert(id, ibge);
    }

    let mut sub_mun_meta = HashMap::new();
    let mut by_code = HashMap::new();

    for (id, lvl) in &levels {
        if !matches!(
            lvl.as_str(),
            "neighborhood" | "rpa_or_district" | "census_tract"
        ) {
            continue;
        }
        let mut cur = parents.get(id).and_then(|p| p.as_deref());
        let mut mun_opt: Option<String> = None;
        for _ in 0..8 {
            let Some(cid) = cur else {
                break;
            };
            if levels.get(cid).map(String::as_str) == Some("municipality") {
                mun_opt = Some(cid.to_owned());
                break;
            }
            cur = parents.get(cid).and_then(|p| p.as_deref());
        }
        let Some(mun_id) = mun_opt else {
            continue;
        };
        sub_mun_meta.insert(id.clone(), (lvl.clone(), mun_id));
        if let Some(Some(code)) = ibges.get(id)
            && !code.trim().is_empty()
        {
            by_code.insert(code.trim().to_owned(), id.clone());
        }
    }

    Ok(TerritoryIndex {
        sub_mun_meta,
        by_code,
    })
}

fn load_geojson_polygons(
    static_dir: &Path,
    idx: &TerritoryIndex,
    uf_filter: Option<&str>,
    by_mun: &mut HashMap<String, Vec<SubMunicipalPolygon>>,
    loaded_ids: &mut HashSet<String>,
) -> (usize, usize) {
    let mun_dir = static_dir.join("municipalities");
    if !mun_dir.is_dir() {
        return (0, 0);
    }
    let uf_prefix = uf_filter.map(|u| format!("br-{}-", u.to_ascii_lowercase()));
    let mut files_read = 0_usize;
    let mut polys_added = 0_usize;

    let Ok(entries) = std::fs::read_dir(&mun_dir) else {
        return (0, 0);
    };
    let mut paths: Vec<_> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("geojson"))
        .collect();
    paths.sort();

    for path in paths {
        if let Some(ref pref) = uf_prefix
            && !path
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.starts_with(pref))
        {
            continue;
        }
        let Ok(file) = File::open(&path) else {
            continue;
        };
        let Ok(val) = serde_json::from_reader::<_, Value>(BufReader::new(file)) else {
            continue;
        };
        let Some(features) = val.get("features").and_then(Value::as_array) else {
            continue;
        };
        files_read += 1;

        for feat in features {
            let tid_opt = feat
                .pointer("/properties/territory_id")
                .or_else(|| feat.pointer("/properties/id"))
                .or_else(|| feat.get("id"))
                .and_then(Value::as_str);
            let Some(tid) = tid_opt else {
                continue;
            };
            let Some((level, mun_id)) = idx.sub_mun_meta.get(tid) else {
                continue;
            };
            let Some(geom_val) = feat.get("geometry") else {
                continue;
            };
            let Some(decoded) = parse_geojson_geometry(geom_val) else {
                continue;
            };
            if let Some(poly) = SubMunicipalPolygon::from_decoded(
                tid.to_owned(),
                mun_id.clone(),
                level.clone(),
                decoded,
            ) && loaded_ids.insert(tid.to_owned())
            {
                by_mun.entry(mun_id.clone()).or_default().push(poly);
                polys_added += 1;
            }
        }
    }

    (files_read, polys_added)
}

#[cfg(feature = "sqlite")]
fn is_safe_ident(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[cfg(not(feature = "sqlite"))]
fn load_gpkg_polygons(
    _raw_dir: &Path,
    _idx: &TerritoryIndex,
    _by_mun: &mut HashMap<String, Vec<SubMunicipalPolygon>>,
    _loaded_ids: &mut HashSet<String>,
) -> (usize, usize) {
    (0, 0)
}

#[cfg(feature = "sqlite")]
fn load_gpkg_polygons(
    raw_dir: &Path,
    idx: &TerritoryIndex,
    by_mun: &mut HashMap<String, Vec<SubMunicipalPolygon>>,
    loaded_ids: &mut HashSet<String>,
) -> (usize, usize) {
    let ibge_dir = source_cache_dir(raw_dir, "ibge");
    if !ibge_dir.is_dir() {
        return (0, 0);
    }
    let Ok(entries) = std::fs::read_dir(&ibge_dir) else {
        return (0, 0);
    };
    let mut gpkg_paths: Vec<_> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("gpkg"))
        .collect();
    gpkg_paths.sort();

    let mut files_read = 0_usize;
    let mut polys_added = 0_usize;

    for gpkg_path in gpkg_paths {
        let Ok(gpkg) = Connection::open_with_flags(&gpkg_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        else {
            continue;
        };
        let Ok(table_name) = gpkg.query_row(
            "SELECT table_name FROM gpkg_contents WHERE data_type = 'features' LIMIT 1",
            [],
            |r| r.get::<_, String>(0),
        ) else {
            continue;
        };
        let Ok(geom_col) = gpkg.query_row(
            "SELECT column_name FROM gpkg_geometry_columns WHERE table_name = ?1 LIMIT 1",
            [&table_name],
            |r| r.get::<_, String>(0),
        ) else {
            continue;
        };
        if !is_safe_ident(&table_name) || !is_safe_ident(&geom_col) {
            continue;
        }

        let pragma_sql = format!("PRAGMA table_info({table_name})");
        let Ok(mut p_stmt) = gpkg.prepare(&pragma_sql) else {
            continue;
        };
        let cols: Vec<String> = p_stmt
            .query_map([], |r| r.get::<_, String>(1))
            .ok()
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .collect();
        let lower_map: HashMap<String, String> =
            cols.iter().map(|c| (c.to_ascii_lowercase(), c.clone())).collect();

        let code_col = ["cd_bairro", "cd_subdist", "cd_dist", "cd_setor"]
            .iter()
            .find_map(|c| lower_map.get(*c).cloned());
        let Some(code_col) = code_col else {
            continue;
        };

        files_read += 1;
        let query_sql = format!(
            "SELECT {code_col}, {geom_col} FROM {table_name} WHERE {geom_col} IS NOT NULL"
        );
        let Ok(mut g_stmt) = gpkg.prepare(&query_sql) else {
            continue;
        };
        let Ok(rows) = g_stmt.query_map([], |r| {
            let code = r
                .get::<_, String>(0)
                .or_else(|_| r.get::<_, i64>(0).map(|i| i.to_string()))
                .unwrap_or_default()
                .trim()
                .to_owned();
            let blob: Vec<u8> = r.get(1)?;
            Ok((code, blob))
        }) else {
            continue;
        };

        for item in rows.flatten() {
            let (code, blob) = item;
            if code.is_empty() {
                continue;
            }
            let Some(tid) = idx.by_code.get(&code) else {
                continue;
            };
            if loaded_ids.contains(tid) {
                continue;
            }
            let Some((level, mun_id)) = idx.sub_mun_meta.get(tid) else {
                continue;
            };
            let Ok(decoded) = decode_gpkg_geometry(&blob) else {
                continue;
            };
            if let Some(poly) = SubMunicipalPolygon::from_decoded(
                tid.clone(),
                mun_id.clone(),
                level.clone(),
                decoded,
            ) {
                loaded_ids.insert(tid.clone());
                by_mun.entry(mun_id.clone()).or_default().push(poly);
                polys_added += 1;
            }
        }
    }

    (files_read, polys_added)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FacilityGeoReport {
    pub geojson_files_read: usize,
    pub gpkg_files_read: usize,
    pub polygons_loaded: usize,
    pub facilities_checked: usize,
    pub facilities_missing_coords: usize,
    pub facilities_invalid_coords: usize,
    pub facilities_reassigned: usize,
    pub municipalities_touched: usize,
    pub reassigned_by_level: BTreeMap<String, usize>,
}

fn is_valid_brazil_coord(lat: f64, lon: f64) -> bool {
    lat.is_finite()
        && lon.is_finite()
        && (-35.0..=6.0).contains(&lat)
        && (-75.0..=-32.0).contains(&lon)
}

/// Reatribui `public_facilities` com `lat`/`lon` válidos que hoje estão ligados ao nível
/// `municipality` para o polígono sub-municipal real (`neighborhood` > `rpa_or_district` > `census_tract`).
pub async fn sync_facility_geo_db(
    db: &CivicSqlDb,
    static_dir: &Path,
    raw_dir: &Path,
    online: bool,
    download_missing: bool,
    uf_filter: Option<&str>,
) -> StoreResult<FacilityGeoReport> {
    db.init_schema()?;

    if download_missing && online {
        let ibge_dir = source_cache_dir(raw_dir, "ibge");
        let bairros_gpkg = ibge_dir.join("BR_bairros_CD2022.gpkg");
        if !bairros_gpkg.is_file()
            && let Ok(client) = build_http_client(180)
        {
            let _ = stream_download_to_cache(&client, &[IBGE_BAIRROS_GPKG_URL], &bairros_gpkg).await;
        }
    }

    let idx = load_territory_index(db)?;
    let mut by_mun: HashMap<String, Vec<SubMunicipalPolygon>> = HashMap::new();
    let mut loaded_ids: HashSet<String> = HashSet::new();

    let (geojson_files_read, geojson_polys) =
        load_geojson_polygons(static_dir, &idx, uf_filter, &mut by_mun, &mut loaded_ids);
    let (gpkg_files_read, gpkg_polys) =
        load_gpkg_polygons(raw_dir, &idx, &mut by_mun, &mut loaded_ids);

    // Ordena por prioridade (`neighborhood` > `rpa_or_district` > `census_tract`)
    for polys in by_mun.values_mut() {
        polys.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.territory_id.cmp(&b.territory_id)));
    }
    let grid_by_mun: HashMap<&String, SpatialPolygonGrid<'_>> = by_mun
        .iter()
        .filter_map(|(mun, polys)| SpatialPolygonGrid::build(polys).map(|g| (mun, g)))
        .collect();

    let uf_parent = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| format!("br-{}", u.to_ascii_lowercase()));

    let facilities_missing_coords: usize = if let Some(ref pid) = uf_parent {
        db.query_opt(
            "SELECT COUNT(*)
             FROM public_facilities pf
             JOIN territories t ON t.id = pf.territory_id
             WHERE t.level = 'municipality'
               AND t.parent_id = ?1
               AND (pf.lat IS NULL OR pf.lon IS NULL)",
            &[SqlParam::from(pid)],
        )?
        .and_then(|r| r.get_i64(0).ok())
        .unwrap_or(0)
        .max(0) as usize
    } else {
        db.query_opt(
            "SELECT COUNT(*)
             FROM public_facilities pf
             JOIN territories t ON t.id = pf.territory_id
             WHERE t.level = 'municipality'
               AND (pf.lat IS NULL OR pf.lon IS NULL)",
            &[],
        )?
        .and_then(|r| r.get_i64(0).ok())
        .unwrap_or(0)
        .max(0) as usize
    };

    let candidates: Vec<(String, String, f64, f64)> = if let Some(ref pid) = uf_parent {
        db.query_rows(
            "SELECT pf.id, pf.territory_id, pf.lat, pf.lon
             FROM public_facilities pf
             JOIN territories t ON t.id = pf.territory_id
             WHERE t.level = 'municipality'
               AND t.parent_id = ?1
               AND pf.lat IS NOT NULL
               AND pf.lon IS NOT NULL",
            &[SqlParam::from(pid)],
        )?
    } else {
        db.query_rows(
            "SELECT pf.id, pf.territory_id, pf.lat, pf.lon
             FROM public_facilities pf
             JOIN territories t ON t.id = pf.territory_id
             WHERE t.level = 'municipality'
               AND pf.lat IS NOT NULL
               AND pf.lon IS NOT NULL",
            &[],
        )?
    }
    .into_iter()
    .filter_map(|r| {
        Some((
            r.get_string(0).ok()?,
            r.get_string(1).ok()?,
            r.get_f64(2).ok()?,
            r.get_f64(3).ok()?,
        ))
    })
    .collect();

    let mut facilities_invalid_coords = 0_usize;
    let mut updates: Vec<(String, String, String, String)> = Vec::new();
    for (fid, mun_tid, lat, lon) in &candidates {
        if !is_valid_brazil_coord(*lat, *lon) {
            facilities_invalid_coords += 1;
            continue;
        }
        let Some(grid) = grid_by_mun.get(mun_tid) else {
            continue;
        };
        if let Some(hit) = grid.query(*lon, *lat) {
            updates.push((
                fid.clone(),
                hit.territory_id.clone(),
                hit.level.clone(),
                mun_tid.clone(),
            ));
        }
    }

    let mut touched_muns: HashSet<String> = HashSet::new();
    let mut reassigned_by_level: BTreeMap<String, usize> = BTreeMap::new();

    if !updates.is_empty() {
        db.in_transaction(|tx| {
            for (fid, target_tid, lvl, mun_tid) in &updates {
                let changed = tx.execute(
                    "UPDATE public_facilities SET territory_id = ?1 WHERE id = ?2",
                    &[
                        SqlParam::from(target_tid),
                        SqlParam::from(fid),
                    ],
                )?;
                if changed > 0 {
                    touched_muns.insert(mun_tid.clone());
                    *reassigned_by_level.entry(lvl.clone()).or_insert(0) += 1;
                }
            }
            Ok(())
        })?;
    }

    let facilities_reassigned = reassigned_by_level.values().sum();

    Ok(FacilityGeoReport {
        geojson_files_read,
        gpkg_files_read,
        polygons_loaded: geojson_polys + gpkg_polys,
        facilities_checked: candidates.len(),
        facilities_missing_coords,
        facilities_invalid_coords,
        facilities_reassigned,
        municipalities_touched: touched_muns.len(),
        reassigned_by_level,
    })
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;
    use capiba_store::db::open_connection;
    use capiba_store::ledger_repo::utc_now_iso;

    #[test]
    fn ray_casting_handles_polygon_with_hole_and_bbox() {
        let poly = PolygonWithHoles::from_rings(vec![
            vec![
                [-35.0, -8.2],
                [-34.8, -8.2],
                [-34.8, -8.0],
                [-35.0, -8.0],
                [-35.0, -8.2],
            ],
            // Buraco interno
            vec![
                [-34.95, -8.15],
                [-34.85, -8.15],
                [-34.85, -8.05],
                [-34.95, -8.05],
                [-34.95, -8.15],
            ],
        ])
        .expect("poly");

        assert!(poly.contains(-34.98, -8.10));
        assert!(!poly.contains(-34.90, -8.10)); // dentro do buraco!
        assert!(!poly.contains(-35.50, -8.10)); // fora da bbox!
    }

    #[tokio::test]
    async fn sync_facility_geo_reassigns_municipal_facility_via_geojson_and_gpkg() {
        let tmp = std::env::temp_dir().join(format!("capiba-facgeo-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let static_dir = tmp.join("static");
        let mun_dir = static_dir.join("municipalities");
        let raw_dir = tmp.join("raw");
        std::fs::create_dir_all(&mun_dir).expect("mkdir mun");
        std::fs::create_dir_all(&raw_dir).expect("mkdir raw");
        let db_path = tmp.join("test.db");
        crate::run_offline_fixture(&db_path, &static_dir).expect("seed fixture");

        let conn = open_connection(&db_path).expect("open");
        let now = utc_now_iso();
        conn.execute(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
             VALUES ('br-pe-recife-ibgeb-2611606001', 'br-pe-recife', 'neighborhood', 'Boa Vista Teste', '2611606001', ?1)
             ON CONFLICT DO NOTHING",
            [&now],
        )
        .expect("ins bairro");
        conn.execute(
            "INSERT INTO public_facilities (
                id, territory_id, facility_type, managing_sphere, policy_domain_code,
                name, lat, lon, source_name, updated_at
             ) VALUES (
                'fac-geo-test-1', 'br-pe-recife', 'ubs', 'municipal', 'saude',
                'UBS Teste Geo', -8.06, -34.88, 'CNES', ?1
             )",
            [&now],
        )
        .expect("ins fac 1");
        conn.execute(
            "INSERT INTO public_facilities (
                id, territory_id, facility_type, managing_sphere, policy_domain_code,
                name, lat, lon, source_name, updated_at
             ) VALUES (
                'fac-geo-outside', 'br-pe-recife', 'ubs', 'municipal', 'saude',
                'UBS Fora Poligono', -8.30, -35.20, 'CNES', ?1
             )",
            [&now],
        )
        .expect("ins fac 2");
        conn.execute(
            "INSERT INTO public_facilities (
                id, territory_id, facility_type, managing_sphere, policy_domain_code,
                name, lat, lon, source_name, updated_at
             ) VALUES (
                'fac-geo-missing', 'br-pe-recife', 'ubs', 'municipal', 'saude',
                'UBS Sem Coord', NULL, NULL, 'CNES', ?1
             )",
            [&now],
        )
        .expect("ins fac 3");
        conn.execute(
            "INSERT INTO public_facilities (
                id, territory_id, facility_type, managing_sphere, policy_domain_code,
                name, lat, lon, source_name, updated_at
             ) VALUES (
                'fac-geo-invalid', 'br-pe-recife', 'ubs', 'municipal', 'saude',
                'UBS Coord Invalida', 0.0, 0.0, 'CNES', ?1
             )",
            [&now],
        )
        .expect("ins fac 4");

        let geojson = serde_json::json!({
            "type": "FeatureCollection",
            "features": [{
                "type": "Feature",
                "id": "br-pe-recife-ibgeb-2611606001",
                "properties": { "territory_id": "br-pe-recife-ibgeb-2611606001" },
                "geometry": {
                    "type": "Polygon",
                    "coordinates": [[
                        [-34.92, -8.10],
                        [-34.85, -8.10],
                        [-34.85, -8.02],
                        [-34.92, -8.02],
                        [-34.92, -8.10]
                    ]]
                }
            }]
        });
        std::fs::write(
            mun_dir.join("br-pe-recife.geojson"),
            serde_json::to_vec(&geojson).unwrap(),
        )
        .unwrap();

        let db = CivicSqlDb::open_sqlite(&db_path).expect("open sql db");
        let rep = sync_facility_geo_db(&db, &static_dir, &raw_dir, false, false, Some("PE"))
            .await
            .expect("sync facility geo");

        assert_eq!(rep.geojson_files_read, 1);
        assert_eq!(rep.polygons_loaded, 1);
        assert_eq!(rep.facilities_missing_coords, 1);
        assert_eq!(rep.facilities_invalid_coords, 1);
        assert_eq!(rep.facilities_reassigned, 1);
        assert_eq!(rep.reassigned_by_level.get("neighborhood"), Some(&1));

        let (new_tid1, preserved_ts): (String, String) = conn
            .query_row(
                "SELECT territory_id, updated_at FROM public_facilities WHERE id = 'fac-geo-test-1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(new_tid1, "br-pe-recife-ibgeb-2611606001");
        assert_eq!(preserved_ts, now);

        let new_tid2: String = conn
            .query_row(
                "SELECT territory_id FROM public_facilities WHERE id = 'fac-geo-outside'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(new_tid2, "br-pe-recife");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn spatial_polygon_grid_matches_linear_scan_with_priorities_and_holes() {
        let district = SubMunicipalPolygon::from_decoded(
            String::from("br-pe-recife-rpa1"),
            String::from("br-pe-recife"),
            String::from("rpa_or_district"),
            DecodedGeometry::Polygon(vec![vec![
                [-35.0, -8.2],
                [-34.7, -8.2],
                [-34.7, -7.9],
                [-35.0, -7.9],
                [-35.0, -8.2],
            ]]),
        )
        .expect("district");

        let neighborhood_with_hole = SubMunicipalPolygon::from_decoded(
            String::from("br-pe-recife-boa-vista"),
            String::from("br-pe-recife"),
            String::from("neighborhood"),
            DecodedGeometry::Polygon(vec![
                vec![
                    [-34.92, -8.10],
                    [-34.84, -8.10],
                    [-34.84, -8.02],
                    [-34.92, -8.02],
                    [-34.92, -8.10],
                ],
                vec![
                    [-34.89, -8.07],
                    [-34.87, -8.07],
                    [-34.87, -8.05],
                    [-34.89, -8.05],
                    [-34.89, -8.07],
                ],
            ]),
        )
        .expect("neighborhood");

        let census_tract = SubMunicipalPolygon::from_decoded(
            String::from("br-pe-recife-sc1"),
            String::from("br-pe-recife"),
            String::from("census_tract"),
            DecodedGeometry::Polygon(vec![vec![
                [-34.80, -8.00],
                [-34.74, -8.00],
                [-34.74, -7.94],
                [-34.80, -7.94],
                [-34.80, -8.00],
            ]]),
        )
        .expect("census");

        let mut polys = vec![census_tract, district, neighborhood_with_hole];
        polys.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| a.territory_id.cmp(&b.territory_id))
        });

        let grid = SpatialPolygonGrid::build(&polys).expect("grid");
        let probe_points = [
            (-34.85, -8.03),  // inside neighborhood & district -> neighborhood wins
            (-34.88, -8.06),  // inside hole of neighborhood, inside district -> district wins
            (-34.76, -7.96),  // inside census_tract & district -> district wins (`priority` 2 > 1)
            (-34.999, -8.199),// near outer corner
            (-35.20, -8.50),  // outside overall bbox
            (-34.70, -7.90),  // upper-right bbox edge
        ];

        for (lon, lat) in probe_points {
            let linear = polys
                .iter()
                .find(|p| p.contains(lon, lat))
                .map(|p| p.territory_id.as_str());
            let indexed = grid
                .query(lon, lat)
                .map(|p| p.territory_id.as_str());
            assert_eq!(indexed, linear, "mismatch at ({lon}, {lat})");
        }
    }
}
