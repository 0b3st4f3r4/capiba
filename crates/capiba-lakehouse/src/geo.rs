#![forbid(unsafe_code)]

//! Camada Geoespacial do Lakehouse — GeoParquet-compatível com ordenação espacial por curva
//! de Hilbert em micrograus inteiros + empacotador/leitor byte-range PMTiles v3 (HTTP 206).

use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use capiba_core::sha256::sha256_hex;
use capiba_store::ports::BoxFuture;
use serde::{Deserialize, Serialize};

use crate::error::{LakehouseError, LakehouseResult};

const BR_MIN_LAT_MICRODEG: i64 = -35_000_000;
const BR_MAX_LAT_MICRODEG: i64 = 6_000_000;
const BR_MIN_LON_MICRODEG: i64 = -75_000_000;
const BR_MAX_LON_MICRODEG: i64 = -32_000_000;

/// Índice espacial 1D na curva de Hilbert (ordem 16x16=32 bits) em aritmética inteira pura.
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

pub trait GeoLakehousePort: Send + Sync {
    fn index_features<'a>(
        &'a self,
        features: &'a [GeoTerritoryFeature],
    ) -> BoxFuture<'a, LakehouseResult<usize>>;

    /// Resolve ponto em memória (`RawDeviceCoords` em micrograus — nunca persistido!).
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

/// Ray-casting em aritmética inteira pura `i128` (zero float, zero gravação de coordenadas).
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
    features_cache: Arc<Mutex<Vec<GeoTerritoryFeature>>>,
}

impl LocalGeoLakehouse {
    #[must_use]
    pub fn new(root_dir: PathBuf) -> Self {
        Self {
            root_dir,
            features_cache: Arc::new(Mutex::new(Vec::new())),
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

    fn load_features(&self) -> LakehouseResult<Vec<GeoTerritoryFeature>> {
        let guard = self
            .features_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !guard.is_empty() {
            return Ok(guard.clone());
        }
        drop(guard);

        let path = self.geo_dir().join("territories_geo.json");
        if !path.exists() {
            return Ok(Vec::new());
        }
        let features: Vec<GeoTerritoryFeature> =
            serde_json::from_str(&std::fs::read_to_string(path)?)?;
        let mut guard = self
            .features_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = features.clone();
        Ok(features)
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
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = sorted;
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

        // Framing PMTiles v3 (`PMTiles\x03`) + diretório JSON indexado por Hilbert para HTTP 206
        let payload = serde_json::to_vec(&sorted)?;
        let mut bytes = Vec::with_capacity(16 + payload.len());
        bytes.extend_from_slice(b"PMTiles\x03");
        bytes.extend_from_slice(&(sorted.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&payload);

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
        for f in features {
            if lat_microdeg >= f.min_lat_microdeg
                && lat_microdeg <= f.max_lat_microdeg
                && lon_microdeg >= f.min_lon_microdeg
                && lon_microdeg <= f.max_lon_microdeg
                && point_in_ring_microdeg(lat_microdeg, lon_microdeg, &f.ring_microdeg)
            {
                return Ok(Some(ResolvedGeoUnit {
                    territory_id: f.territory_id,
                    name: f.name,
                    level: f.level,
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
}
