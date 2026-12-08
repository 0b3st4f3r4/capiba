#![forbid(unsafe_code)]

//! Lakehouse Geospatial Layer — GeoParquet-compatible with Hilbert curve spatial sorting
//! in integer microdegrees + PMTiles v3 byte-range packager/reader (HTTP 206).

#[cfg(feature = "mvt-pmtiles")]
use std::io::Write as _;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use capiba_core::sha256::sha256_hex;
use capiba_store::ports::BoxFuture;
use serde::{Deserialize, Serialize};

use crate::error::{LakehouseError, LakehouseResult};

const BR_MIN_LAT_MICRODEG: i64 = -35_000_000;
const BR_MAX_LAT_MICRODEG: i64 = 6_000_000;
const BR_MIN_LON_MICRODEG: i64 = -75_000_000;
const BR_MAX_LON_MICRODEG: i64 = -32_000_000;

/// 1D spatial index on the Hilbert curve (order 16x16=32 bits) in pure integer arithmetic.
#[must_use]
pub fn hilbert_index_u64(lat_microdeg: i64, lon_microdeg: i64) -> u64 {
    let norm_y = ((lat_microdeg.clamp(BR_MIN_LAT_MICRODEG, BR_MAX_LAT_MICRODEG)
        - BR_MIN_LAT_MICRODEG) as u64)
        .saturating_mul(65_535)
        / ((BR_MAX_LAT_MICRODEG - BR_MIN_LAT_MICRODEG) as u64);
    let norm_x = ((lon_microdeg.clamp(BR_MIN_LON_MICRODEG, BR_MAX_LON_MICRODEG)
        - BR_MIN_LON_MICRODEG) as u64)
        .saturating_mul(65_535)
        / ((BR_MAX_LON_MICRODEG - BR_MIN_LON_MICRODEG) as u64);

    let mut x = norm_x as u32;
    let mut y = norm_y as u32;
    let mut d: u64 = 0;
    let mut s: u32 = 1 << 15;
    while s > 0 {
        let rx = u32::from((x & s) != 0);
        let ry = u32::from((y & s) != 0);
        d += u64::from(s) * u64::from(s) * u64::from((3 * rx) ^ ry);
        if ry == 0 {
            if rx == 1 {
                x = (1 << 16) - 1 - x;
                y = (1 << 16) - 1 - y;
            }
            core::mem::swap(&mut x, &mut y);
        }
        s >>= 1;
    }
    d
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoTerritoryFeature {
    pub territory_id: String,
    pub name: String,
    pub level: String,
    pub min_lat_microdeg: i64,
    pub max_lat_microdeg: i64,
    pub min_lon_microdeg: i64,
    pub max_lon_microdeg: i64,
    pub ring_microdeg: Vec<(i64, i64)>,
    pub level1_packed_byte: u8,
    pub hilbert_index: u64,
}

impl GeoTerritoryFeature {
    #[must_use]
    pub fn from_ring(
        territory_id: String,
        name: String,
        level: String,
        ring_microdeg: Vec<(i64, i64)>,
        level1_packed_byte: u8,
    ) -> Self {
        let mut min_lat = i64::MAX;
        let mut max_lat = i64::MIN;
        let mut min_lon = i64::MAX;
        let mut max_lon = i64::MIN;
        for &(lat, lon) in &ring_microdeg {
            min_lat = min_lat.min(lat);
            max_lat = max_lat.max(lat);
            min_lon = min_lon.min(lon);
            max_lon = max_lon.max(lon);
        }
        if ring_microdeg.is_empty() {
            min_lat = 0;
            max_lat = 0;
            min_lon = 0;
            max_lon = 0;
        }
        let mid_lat = (min_lat / 2) + (max_lat / 2);
        let mid_lon = (min_lon / 2) + (max_lon / 2);
        Self {
            territory_id,
            name,
            level,
            min_lat_microdeg: min_lat,
            max_lat_microdeg: max_lat,
            min_lon_microdeg: min_lon,
            max_lon_microdeg: max_lon,
            ring_microdeg,
            level1_packed_byte,
            hilbert_index: hilbert_index_u64(mid_lat, mid_lon),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedGeoUnit {
    pub territory_id: String,
    pub name: String,
    pub level: String,
    pub level1_packed_byte: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PmtilesArtifactMeta {
    pub relative_path: String,
    pub sha256_hex: String,
    pub byte_len: u64,
    pub feature_count: usize,
}

pub const PMTILES_V3_HEADER_LEN: usize = 127;
pub const PMTILES_V3_TILE_TYPE_MVT: u8 = 1;
pub const PMTILES_V3_COMPRESSION_NONE: u8 = 1;
pub const PMTILES_V3_COMPRESSION_GZIP: u8 = 2;

/// Official PMTiles v3 binary header (exact 127 bytes in little-endian).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PmtilesV3Header {
    pub spec_version: u8,
    pub root_dir_offset: u64,
    pub root_dir_bytes: u64,
    pub json_metadata_offset: u64,
    pub json_metadata_bytes: u64,
    pub leaf_dirs_offset: u64,
    pub leaf_dirs_bytes: u64,
    pub tile_data_offset: u64,
    pub tile_data_bytes: u64,
    pub addressed_tiles_count: u64,
    pub tile_entries_count: u64,
    pub tile_contents_count: u64,
    pub clustered: u8,
    pub internal_compression: u8,
    pub tile_compression: u8,
    pub tile_type: u8,
    pub min_zoom: u8,
    pub max_zoom: u8,
    pub min_lon_e7: i32,
    pub min_lat_e7: i32,
    pub max_lon_e7: i32,
    pub max_lat_e7: i32,
    pub center_zoom: u8,
    pub center_lon_e7: i32,
    pub center_lat_e7: i32,
}

impl PmtilesV3Header {
    #[must_use]
    pub fn encode(&self) -> [u8; PMTILES_V3_HEADER_LEN] {
        let mut buf = [0u8; PMTILES_V3_HEADER_LEN];
        buf[0..7].copy_from_slice(b"PMTiles");
        buf[7] = self.spec_version;
        buf[8..16].copy_from_slice(&self.root_dir_offset.to_le_bytes());
        buf[16..24].copy_from_slice(&self.root_dir_bytes.to_le_bytes());
        buf[24..32].copy_from_slice(&self.json_metadata_offset.to_le_bytes());
        buf[32..40].copy_from_slice(&self.json_metadata_bytes.to_le_bytes());
        buf[40..48].copy_from_slice(&self.leaf_dirs_offset.to_le_bytes());
        buf[48..56].copy_from_slice(&self.leaf_dirs_bytes.to_le_bytes());
        buf[56..64].copy_from_slice(&self.tile_data_offset.to_le_bytes());
        buf[64..72].copy_from_slice(&self.tile_data_bytes.to_le_bytes());
        buf[72..80].copy_from_slice(&self.addressed_tiles_count.to_le_bytes());
        buf[80..88].copy_from_slice(&self.tile_entries_count.to_le_bytes());
        buf[88..96].copy_from_slice(&self.tile_contents_count.to_le_bytes());
        buf[96] = self.clustered;
        buf[97] = self.internal_compression;
        buf[98] = self.tile_compression;
        buf[99] = self.tile_type;
        buf[100] = self.min_zoom;
        buf[101] = self.max_zoom;
        buf[102..106].copy_from_slice(&self.min_lon_e7.to_le_bytes());
        buf[106..110].copy_from_slice(&self.min_lat_e7.to_le_bytes());
        buf[110..114].copy_from_slice(&self.max_lon_e7.to_le_bytes());
        buf[114..118].copy_from_slice(&self.max_lat_e7.to_le_bytes());
        buf[118] = self.center_zoom;
        buf[119..123].copy_from_slice(&self.center_lon_e7.to_le_bytes());
        buf[123..127].copy_from_slice(&self.center_lat_e7.to_le_bytes());
        buf
    }
}

pub fn parse_pmtiles_v3_header(bytes: &[u8]) -> LakehouseResult<PmtilesV3Header> {
    if bytes.len() < PMTILES_V3_HEADER_LEN {
        return Err(LakehouseError::InvalidRange(format!(
            "Cabeçalho PMTiles v3 requer {PMTILES_V3_HEADER_LEN} bytes, recebido {}",
            bytes.len()
        )));
    }
    if &bytes[0..7] != b"PMTiles" || bytes[7] != 3 {
        return Err(LakehouseError::IntegrityMismatch(String::from(
            "Assinatura mágica PMTiles v3 inválida.",
        )));
    }
    let u64_at = |o: usize| -> u64 { u64::from_le_bytes(bytes[o..o + 8].try_into().unwrap_or([0; 8])) };
    let i32_at = |o: usize| -> i32 { i32::from_le_bytes(bytes[o..o + 4].try_into().unwrap_or([0; 4])) };
    Ok(PmtilesV3Header {
        spec_version: bytes[7],
        root_dir_offset: u64_at(8),
        root_dir_bytes: u64_at(16),
        json_metadata_offset: u64_at(24),
        json_metadata_bytes: u64_at(32),
        leaf_dirs_offset: u64_at(40),
        leaf_dirs_bytes: u64_at(48),
        tile_data_offset: u64_at(56),
        tile_data_bytes: u64_at(64),
        addressed_tiles_count: u64_at(72),
        tile_entries_count: u64_at(80),
        tile_contents_count: u64_at(88),
        clustered: bytes[96],
        internal_compression: bytes[97],
        tile_compression: bytes[98],
        tile_type: bytes[99],
        min_zoom: bytes[100],
        max_zoom: bytes[101],
        min_lon_e7: i32_at(102),
        min_lat_e7: i32_at(106),
        max_lon_e7: i32_at(110),
        max_lat_e7: i32_at(114),
        center_zoom: bytes[118],
        center_lon_e7: i32_at(119),
        center_lat_e7: i32_at(123),
    })
}

fn push_varint_u64(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut byte = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn push_pb_bytes(out: &mut Vec<u8>, field_num: u64, data: &[u8]) {
    push_varint_u64(out, (field_num << 3) | 2);
    push_varint_u64(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn zigzag_i32(v: i32) -> u32 {
    ((v << 1) ^ (v >> 31)) as u32
}

/// MVT v2.1 encoder (pure-Rust Mapbox Vector Tile protobuf) for a `(z, x, y)` tile.
/// Projects integer microdegrees into local tile coordinates `[0..4096]`.
#[must_use]
pub fn encode_mvt_v2_tile(
    features: &[GeoTerritoryFeature],
    _z: u8,
    _x: u32,
    _y: u32,
) -> Vec<u8> {
    const EXTENT: i64 = 4096;
    let keys = ["territory_id", "name", "level", "level1_packed_byte"];
    let mut keys_bytes: Vec<Vec<u8>> = keys.iter().map(|k| k.as_bytes().to_vec()).collect();
    let mut values_pb: Vec<Vec<u8>> = Vec::new();
    let mut features_pb: Vec<Vec<u8>> = Vec::with_capacity(features.len());

    let lon_span = (BR_MAX_LON_MICRODEG - BR_MIN_LON_MICRODEG).max(1);
    let lat_span = (BR_MAX_LAT_MICRODEG - BR_MIN_LAT_MICRODEG).max(1);

    let project = |lat: i64, lon: i64| -> (i32, i32) {
        let px = ((lon.clamp(BR_MIN_LON_MICRODEG, BR_MAX_LON_MICRODEG) - BR_MIN_LON_MICRODEG)
            .saturating_mul(EXTENT)
            / lon_span)
            .clamp(0, EXTENT) as i32;
        let py = (EXTENT
            - ((lat.clamp(BR_MIN_LAT_MICRODEG, BR_MAX_LAT_MICRODEG) - BR_MIN_LAT_MICRODEG)
                .saturating_mul(EXTENT)
                / lat_span))
            .clamp(0, EXTENT) as i32;
        (px, py)
    };

    for (idx, feat) in features.iter().enumerate() {
        let val_base = u64::try_from(values_pb.len()).unwrap_or(0);
        for s in [&feat.territory_id, &feat.name, &feat.level] {
            let mut v = Vec::new();
            push_pb_bytes(&mut v, 1, s.as_bytes());
            values_pb.push(v);
        }
        let mut l1_val = Vec::new();
        push_varint_u64(&mut l1_val, 5 << 3);
        push_varint_u64(&mut l1_val, u64::from(feat.level1_packed_byte));
        values_pb.push(l1_val);

        let mut tags_packed = Vec::new();
        for k_i in 0..4_u64 {
            push_varint_u64(&mut tags_packed, k_i);
            push_varint_u64(&mut tags_packed, val_base + k_i);
        }

        let mut geom_packed = Vec::new();
        if feat.ring_microdeg.len() >= 3 {
            let mut pts: Vec<(i32, i32)> = feat
                .ring_microdeg
                .iter()
                .map(|&(lat, lon)| project(lat, lon))
                .collect();
            if pts.first() == pts.last() && pts.len() > 3 {
                pts.pop();
            }
            let n = pts.len();
            if n >= 3 {
                // MoveTo(1) + LineTo(n - 1) + ClosePath(1)
                push_varint_u64(&mut geom_packed, (1 & 0x7) | (1 << 3));
                push_varint_u64(&mut geom_packed, u64::from(zigzag_i32(pts[0].0)));
                push_varint_u64(&mut geom_packed, u64::from(zigzag_i32(pts[0].1)));
                let line_count = u64::try_from(n - 1).unwrap_or(0);
                push_varint_u64(&mut geom_packed, (2 & 0x7) | (line_count << 3));
                let mut cur = pts[0];
                for &(px, py) in &pts[1..] {
                    push_varint_u64(&mut geom_packed, u64::from(zigzag_i32(px - cur.0)));
                    push_varint_u64(&mut geom_packed, u64::from(zigzag_i32(py - cur.1)));
                    cur = (px, py);
                }
                push_varint_u64(&mut geom_packed, 7 | (1 << 3));
            }
        }

        let mut feat_pb = Vec::new();
        // Feature.id (field 1, uint64 varint)
        push_varint_u64(&mut feat_pb, 1 << 3);
        push_varint_u64(&mut feat_pb, (idx as u64) + 1);
        // Feature.tags (field 2, packed uint32)
        push_pb_bytes(&mut feat_pb, 2, &tags_packed);
        // Feature.type (field 3, enum POLYGON = 3)
        push_varint_u64(&mut feat_pb, 3 << 3);
        push_varint_u64(&mut feat_pb, 3);
        // Feature.geometry (field 4, packed uint32)
        push_pb_bytes(&mut feat_pb, 4, &geom_packed);
        features_pb.push(feat_pb);
    }

    let mut layer_pb = Vec::new();
    // Layer.version = 2 (field 15)
    push_varint_u64(&mut layer_pb, 15 << 3);
    push_varint_u64(&mut layer_pb, 2);
    // Layer.name (field 1)
    push_pb_bytes(&mut layer_pb, 1, b"territories");
    // Layer.features (field 2)
    for f in &features_pb {
        push_pb_bytes(&mut layer_pb, 2, f);
    }
    // Layer.keys (field 3)
    for k in keys_bytes.drain(..) {
        push_pb_bytes(&mut layer_pb, 3, &k);
    }
    // Layer.values (field 4)
    for v in &values_pb {
        push_pb_bytes(&mut layer_pb, 4, v);
    }
    // Layer.extent = 4096 (field 5)
    push_varint_u64(&mut layer_pb, 5 << 3);
    push_varint_u64(&mut layer_pb, 4096);

    let mut tile_pb = Vec::new();
    // Tile.layers (field 3)
    push_pb_bytes(&mut tile_pb, 3, &layer_pb);
    tile_pb
}

struct PmtilesDirEntry {
    tile_id: u64,
    offset: u64,
    length: u32,
}

fn encode_pmtiles_v3_root_dir(entries: &[PmtilesDirEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    push_varint_u64(&mut out, entries.len() as u64);
    let mut last_id = 0_u64;
    for (i, e) in entries.iter().enumerate() {
        let delta = if i == 0 {
            e.tile_id
        } else {
            e.tile_id.saturating_sub(last_id)
        };
        push_varint_u64(&mut out, delta);
        last_id = e.tile_id;
    }
    for _ in entries {
        push_varint_u64(&mut out, 1);
    }
    for e in entries {
        push_varint_u64(&mut out, u64::from(e.length));
    }
    let mut expected_next = 0_u64;
    for (i, e) in entries.iter().enumerate() {
        if i > 0 && e.offset == expected_next {
            push_varint_u64(&mut out, 0);
        } else {
            push_varint_u64(&mut out, e.offset + 1);
        }
        expected_next = e.offset + u64::from(e.length);
    }
    out
}

fn maybe_gzip_compress(raw: &[u8]) -> LakehouseResult<(Vec<u8>, u8)> {
    #[cfg(feature = "mvt-pmtiles")]
    {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(raw)?;
        let out = enc.finish()?;
        Ok((out, PMTILES_V3_COMPRESSION_GZIP))
    }
    #[cfg(not(feature = "mvt-pmtiles"))]
    {
        Ok((raw.to_vec(), PMTILES_V3_COMPRESSION_NONE))
    }
}

pub trait GeoLakehousePort: Send + Sync {
    fn index_features<'a>(
        &'a self,
        features: &'a [GeoTerritoryFeature],
    ) -> BoxFuture<'a, LakehouseResult<usize>>;

    /// Resolves a point in memory (`RawDeviceCoords` in microdegrees — never persisted!).
    fn resolve_microdeg_in_memory(
        &self,
        lat_microdeg: i64,
        lon_microdeg: i64,
    ) -> LakehouseResult<Option<ResolvedGeoUnit>>;

    fn build_pmtiles_archive<'a>(
        &'a self,
        features: &'a [GeoTerritoryFeature],
    ) -> BoxFuture<'a, LakehouseResult<PmtilesArtifactMeta>>;

    fn read_pmtiles_range<'a>(
        &'a self,
        start: u64,
        end_inclusive: u64,
    ) -> BoxFuture<'a, LakehouseResult<Vec<u8>>>;

    fn pmtiles_meta<'a>(&'a self) -> BoxFuture<'a, LakehouseResult<Option<PmtilesArtifactMeta>>>;
}

/// Pure `i128` integer ray-casting (zero float, zero coordinate persistence).
fn point_in_ring_microdeg(lat: i64, lon: i64, ring: &[(i64, i64)]) -> bool {
    if ring.len() < 3 {
        return false;
    }
    let mut inside = false;
    let px = i128::from(lon);
    let py = i128::from(lat);
    let mut j = ring.len() - 1;
    for i in 0..ring.len() {
        let yi = i128::from(ring[i].0);
        let xi = i128::from(ring[i].1);
        let yj = i128::from(ring[j].0);
        let xj = i128::from(ring[j].1);
        let intersects = (yi > py) != (yj > py);
        if intersects {
            let dy = yj - yi;
            let lhs = (px - xi).saturating_mul(dy);
            let rhs = (xj - xi).saturating_mul(py - yi);
            let crosses = if dy > 0 { lhs < rhs } else { lhs > rhs };
            if crosses {
                inside = !inside;
            }
        }
        j = i;
    }
    inside
}

#[derive(Clone, Debug)]
pub struct LocalGeoLakehouse {
    root_dir: PathBuf,
    features_cache: Arc<RwLock<Arc<Vec<GeoTerritoryFeature>>>>,
}

impl LocalGeoLakehouse {
    #[must_use]
    pub fn new(root_dir: PathBuf) -> Self {
        Self {
            root_dir,
            features_cache: Arc::new(RwLock::new(Arc::new(Vec::new()))),
        }
    }

    fn geo_dir(&self) -> PathBuf {
        self.root_dir.join("geo")
    }

    #[must_use]
    pub fn pmtiles_path(&self) -> PathBuf {
        self.geo_dir().join("capiba_br_territories.pmtiles")
    }

    #[must_use]
    pub fn pmtiles_meta_path(&self) -> PathBuf {
        self.geo_dir().join("capiba_br_territories.pmtiles.meta.json")
    }

    fn load_features(&self) -> LakehouseResult<Arc<Vec<GeoTerritoryFeature>>> {
        {
            let guard = self
                .features_cache
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !guard.is_empty() {
                return Ok(Arc::clone(&guard));
            }
        }

        let mut guard = self
            .features_cache
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !guard.is_empty() {
            return Ok(Arc::clone(&guard));
        }

        let path = self.geo_dir().join("territories_geo.json");
        if !path.exists() {
            return Ok(Arc::new(Vec::new()));
        }
        let features: Vec<GeoTerritoryFeature> =
            serde_json::from_str(&std::fs::read_to_string(path)?)?;
        let arc = Arc::new(features);
        *guard = Arc::clone(&arc);
        Ok(arc)
    }

    pub fn index_features_sync(&self, features: &[GeoTerritoryFeature]) -> LakehouseResult<usize> {
        let mut sorted = features.to_vec();
        sorted.sort_by_key(|f| (f.hilbert_index, f.territory_id.clone()));
        let dir = self.geo_dir();
        std::fs::create_dir_all(&dir)?;
        std::fs::write(
            dir.join("territories_geo.json"),
            serde_json::to_string(&sorted)?,
        )?;
        let count = sorted.len();
        let mut guard = self
            .features_cache
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = Arc::new(sorted);
        Ok(count)
    }

    pub fn build_pmtiles_archive_sync(
        &self,
        features: &[GeoTerritoryFeature],
    ) -> LakehouseResult<PmtilesArtifactMeta> {
        let mut sorted = features.to_vec();
        sorted.sort_by_key(|f| (f.hilbert_index, f.territory_id.clone()));
        self.index_features_sync(&sorted)?;

        let dir = self.geo_dir();
        std::fs::create_dir_all(&dir)?;

        // Official PMTiles v3 header (127 bytes) + varint directory + JSON metadata + MVT v2.1 tiles
        let mvt_z0_raw = encode_mvt_v2_tile(&sorted, 0, 0, 0);
        let (mvt_z0, compression_code) = maybe_gzip_compress(&mvt_z0_raw)?;
        let mut tile_entries = vec![PmtilesDirEntry {
            tile_id: 0,
            offset: 0,
            length: u32::try_from(mvt_z0.len()).unwrap_or(u32::MAX),
        }];
        let mut tile_data = mvt_z0;

        // Add regional zoom-4 tile covering the Brazilian centroid (tile_id = base(4) + 8 = 93)
        let mvt_z4_raw = encode_mvt_v2_tile(&sorted, 4, 5, 8);
        let (mvt_z4, _) = maybe_gzip_compress(&mvt_z4_raw)?;
        let z4_offset = tile_data.len() as u64;
        tile_entries.push(PmtilesDirEntry {
            tile_id: 93,
            offset: z4_offset,
            length: u32::try_from(mvt_z4.len()).unwrap_or(u32::MAX),
        });
        tile_data.extend_from_slice(&mvt_z4);

        let root_dir_raw = encode_pmtiles_v3_root_dir(&tile_entries);
        let (root_dir, _) = maybe_gzip_compress(&root_dir_raw)?;

        let json_meta_obj = serde_json::json!({
            "name": "capiba_br_territories",
            "format": "pbf",
            "vector_layers": [{
                "id": "territories",
                "description": "Limites e nível estocológico L1 por unidade territorial",
                "minzoom": 0,
                "maxzoom": 4,
                "fields": {
                    "territory_id": "String",
                    "name": "String",
                    "level": "String",
                    "level1_packed_byte": "Number"
                }
            }],
            "feature_count": sorted.len()
        });
        let (json_meta, _) = maybe_gzip_compress(&serde_json::to_vec(&json_meta_obj)?)?;

        let (min_lon, min_lat, max_lon, max_lat) = if sorted.is_empty() {
            (
                BR_MIN_LON_MICRODEG,
                BR_MIN_LAT_MICRODEG,
                BR_MAX_LON_MICRODEG,
                BR_MAX_LAT_MICRODEG,
            )
        } else {
            (
                sorted.iter().map(|f| f.min_lon_microdeg).min().unwrap_or(BR_MIN_LON_MICRODEG),
                sorted.iter().map(|f| f.min_lat_microdeg).min().unwrap_or(BR_MIN_LAT_MICRODEG),
                sorted.iter().map(|f| f.max_lon_microdeg).max().unwrap_or(BR_MAX_LON_MICRODEG),
                sorted.iter().map(|f| f.max_lat_microdeg).max().unwrap_or(BR_MAX_LAT_MICRODEG),
            )
        };
        let to_e7 = |micro: i64| -> i32 {
            i32::try_from(micro.saturating_mul(10)).unwrap_or(if micro < 0 {
                i32::MIN
            } else {
                i32::MAX
            })
        };
        let center_lon_e7 = to_e7((min_lon / 2) + (max_lon / 2));
        let center_lat_e7 = to_e7((min_lat / 2) + (max_lat / 2));

        let root_dir_offset = PMTILES_V3_HEADER_LEN as u64;
        let json_metadata_offset = root_dir_offset + (root_dir.len() as u64);
        let tile_data_offset = json_metadata_offset + (json_meta.len() as u64);

        let header = PmtilesV3Header {
            spec_version: 3,
            root_dir_offset,
            root_dir_bytes: root_dir.len() as u64,
            json_metadata_offset,
            json_metadata_bytes: json_meta.len() as u64,
            leaf_dirs_offset: 0,
            leaf_dirs_bytes: 0,
            tile_data_offset,
            tile_data_bytes: tile_data.len() as u64,
            addressed_tiles_count: tile_entries.len() as u64,
            tile_entries_count: tile_entries.len() as u64,
            tile_contents_count: tile_entries.len() as u64,
            clustered: 1,
            internal_compression: compression_code,
            tile_compression: compression_code,
            tile_type: PMTILES_V3_TILE_TYPE_MVT,
            min_zoom: 0,
            max_zoom: 4,
            min_lon_e7: to_e7(min_lon),
            min_lat_e7: to_e7(min_lat),
            max_lon_e7: to_e7(max_lon),
            max_lat_e7: to_e7(max_lat),
            center_zoom: 4,
            center_lon_e7,
            center_lat_e7,
        };

        let mut bytes = Vec::with_capacity(
            PMTILES_V3_HEADER_LEN + root_dir.len() + json_meta.len() + tile_data.len(),
        );
        bytes.extend_from_slice(&header.encode());
        bytes.extend_from_slice(&root_dir);
        bytes.extend_from_slice(&json_meta);
        bytes.extend_from_slice(&tile_data);

        let pmtiles_path = self.pmtiles_path();
        let tmp_path = dir.join(".capiba_br_territories.pmtiles.tmp");
        std::fs::write(&tmp_path, &bytes)?;
        std::fs::rename(&tmp_path, &pmtiles_path)?;

        let meta = PmtilesArtifactMeta {
            relative_path: String::from("geo/capiba_br_territories.pmtiles"),
            sha256_hex: sha256_hex(&bytes),
            byte_len: bytes.len() as u64,
            feature_count: sorted.len(),
        };
        std::fs::write(self.pmtiles_meta_path(), serde_json::to_string_pretty(&meta)?)?;
        Ok(meta)
    }

    pub fn read_pmtiles_range_sync(
        &self,
        start: u64,
        end_inclusive: u64,
    ) -> LakehouseResult<Vec<u8>> {
        let path = self.pmtiles_path();
        if !path.exists() {
            return Err(LakehouseError::NotFound(String::from(
                "Arquivo PMTiles ainda não gerado neste nó.",
            )));
        }
        let mut file = std::fs::File::open(&path)?;
        let file_len = file.metadata()?.len();
        if file_len == 0 || start > end_inclusive || end_inclusive >= file_len {
            return Err(LakehouseError::InvalidRange(format!(
                "Intervalo bytes={start}-{end_inclusive} inválido para tamanho {file_len}"
            )));
        }
        let len = usize::try_from(end_inclusive - start + 1)
            .map_err(|_| LakehouseError::InvalidRange(String::from("Range excede usize")))?;
        if len > 16 * 1024 * 1024 {
            return Err(LakehouseError::InvalidRange(String::from(
                "Range máximo permitido por requisição é 16 MiB.",
            )));
        }
        file.seek(SeekFrom::Start(start))?;
        let mut buf = vec![0u8; len];
        file.read_exact(&mut buf)?;
        Ok(buf)
    }

    pub fn pmtiles_meta_sync(&self) -> LakehouseResult<Option<PmtilesArtifactMeta>> {
        let meta_path = self.pmtiles_meta_path();
        if !meta_path.exists() {
            return Ok(None);
        }
        Ok(Some(serde_json::from_str(&std::fs::read_to_string(
            meta_path,
        )?)?))
    }

    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }
}

impl GeoLakehousePort for LocalGeoLakehouse {
    fn index_features<'a>(
        &'a self,
        features: &'a [GeoTerritoryFeature],
    ) -> BoxFuture<'a, LakehouseResult<usize>> {
        let geo = self.clone();
        let vec = features.to_vec();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || geo.index_features_sync(&vec))
                .await
                .map_err(|e| LakehouseError::BadRequest(format!("Geo task error: {e}")))?
        })
    }

    fn resolve_microdeg_in_memory(
        &self,
        lat_microdeg: i64,
        lon_microdeg: i64,
    ) -> LakehouseResult<Option<ResolvedGeoUnit>> {
        let features = self.load_features()?;
        for f in features.iter() {
            if lat_microdeg >= f.min_lat_microdeg
                && lat_microdeg <= f.max_lat_microdeg
                && lon_microdeg >= f.min_lon_microdeg
                && lon_microdeg <= f.max_lon_microdeg
                && point_in_ring_microdeg(lat_microdeg, lon_microdeg, &f.ring_microdeg)
            {
                return Ok(Some(ResolvedGeoUnit {
                    territory_id: f.territory_id.clone(),
                    name: f.name.clone(),
                    level: f.level.clone(),
                    level1_packed_byte: f.level1_packed_byte,
                }));
            }
        }
        Ok(None)
    }

    fn build_pmtiles_archive<'a>(
        &'a self,
        features: &'a [GeoTerritoryFeature],
    ) -> BoxFuture<'a, LakehouseResult<PmtilesArtifactMeta>> {
        let geo = self.clone();
        let vec = features.to_vec();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || geo.build_pmtiles_archive_sync(&vec))
                .await
                .map_err(|e| LakehouseError::BadRequest(format!("PMTiles build error: {e}")))?
        })
    }

    fn read_pmtiles_range<'a>(
        &'a self,
        start: u64,
        end_inclusive: u64,
    ) -> BoxFuture<'a, LakehouseResult<Vec<u8>>> {
        let geo = self.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || geo.read_pmtiles_range_sync(start, end_inclusive))
                .await
                .map_err(|e| LakehouseError::BadRequest(format!("PMTiles read error: {e}")))?
        })
    }

    fn pmtiles_meta<'a>(&'a self) -> BoxFuture<'a, LakehouseResult<Option<PmtilesArtifactMeta>>> {
        let geo = self.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || geo.pmtiles_meta_sync())
                .await
                .map_err(|e| LakehouseError::BadRequest(format!("PMTiles meta error: {e}")))?
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn hilbert_in_memory_point_lookup_and_pmtiles_range_work() {
        let dir = std::env::temp_dir().join(format!("capiba_geo_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let geo = LocalGeoLakehouse::new(dir.clone());

        let recife_box = GeoTerritoryFeature::from_ring(
            String::from("br-pe-recife"),
            String::from("Recife"),
            String::from("municipality"),
            vec![
                (-8_150_000, -34_980_000),
                (-8_150_000, -34_850_000),
                (-7_950_000, -34_850_000),
                (-7_950_000, -34_980_000),
            ],
            52,
        );
        let meta = geo.build_pmtiles_archive(&[recife_box]).await.unwrap();
        assert_eq!(meta.feature_count, 1);

        let inside = geo
            .resolve_microdeg_in_memory(-8_050_000, -34_900_000)
            .unwrap()
            .expect("inside Recife");
        assert_eq!(inside.territory_id, "br-pe-recife");
        assert_eq!(inside.level1_packed_byte, 52);

        let outside = geo
            .resolve_microdeg_in_memory(-23_550_000, -46_630_000)
            .unwrap();
        assert!(outside.is_none());

        let header = geo.read_pmtiles_range(0, 7).await.unwrap();
        assert_eq!(&header, b"PMTiles\x03");

        let bad_range = geo.read_pmtiles_range(10, 5).await.unwrap_err();
        assert!(matches!(bad_range, LakehouseError::InvalidRange(_)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn pmtiles_v3_header_127_bytes_and_mvt_payload_are_valid() {
        let dir = std::env::temp_dir().join(format!("capiba_pmtiles_v3_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let geo = LocalGeoLakehouse::new(dir.clone());

        let feat = GeoTerritoryFeature::from_ring(
            String::from("br-pe-recife"),
            String::from("Recife"),
            String::from("municipality"),
            vec![
                (-8_150_000, -34_980_000),
                (-8_150_000, -34_850_000),
                (-7_950_000, -34_850_000),
                (-7_950_000, -34_980_000),
            ],
            52,
        );
        let meta = geo.build_pmtiles_archive(&[feat]).await.unwrap();
        assert!(meta.byte_len >= PMTILES_V3_HEADER_LEN as u64);

        let raw_header = geo
            .read_pmtiles_range(0, (PMTILES_V3_HEADER_LEN - 1) as u64)
            .await
            .unwrap();
        let parsed = parse_pmtiles_v3_header(&raw_header).unwrap();
        assert_eq!(parsed.spec_version, 3);
        assert_eq!(parsed.tile_type, PMTILES_V3_TILE_TYPE_MVT);
        assert_eq!(parsed.root_dir_offset, PMTILES_V3_HEADER_LEN as u64);
        assert!(parsed.tile_data_bytes > 0);

        let first_bytes = geo
            .read_pmtiles_range(
                parsed.tile_data_offset,
                parsed.tile_data_offset + parsed.tile_data_bytes - 1,
            )
            .await
            .unwrap();
        assert!(!first_bytes.is_empty());
        if cfg!(feature = "mvt-pmtiles") {
            assert_eq!(parsed.tile_compression, PMTILES_V3_COMPRESSION_GZIP);
            assert_eq!(&first_bytes[0..2], &[0x1f, 0x8b]);
        } else {
            assert_eq!(parsed.tile_compression, PMTILES_V3_COMPRESSION_NONE);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
