#![forbid(unsafe_code)]

//! Class (ii) Contextual Vector Layers & Point-in-Polygon Counter (`geo/contextual_layers/`).
//!
//! Invariants:
//! - Pure Rust (`#![forbid(unsafe_code)]`), zero floating-point arithmetic (`f32`/`f64`).
//! - Coordinates are strictly integer microdegrees (`i64`, ray-casting in `i128` after bbox pre-filter).
//! - Exclusively computes exact point counts (`COUNT`) of georeferenced civic points inside
//!   contextual polygons (watershed basins, biomes, conservation units, indigenous lands, concessions).
//! - Proportional area proration across polygons is strictly prohibited (`area_proration_prohibited: true`).
//! - Deterministic JSONL/JSON persistence sealed by SHA-256 under `geo/contextual_layers/`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use capiba_core::sha256::sha256_hex;
use serde::{Deserialize, Serialize};

use crate::error::{LakehouseError, LakehouseResult};
use crate::geo::hilbert_index_u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextualLayerKind {
    WatershedBasin,
    Biome,
    ConservationUnit,
    IndigenousLand,
    ConcessionArea,
}

impl ContextualLayerKind {
    pub const ALL: [Self; 5] = [
        Self::WatershedBasin,
        Self::Biome,
        Self::ConservationUnit,
        Self::IndigenousLand,
        Self::ConcessionArea,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WatershedBasin => "watershed_basin",
            Self::Biome => "biome",
            Self::ConservationUnit => "conservation_unit",
            Self::IndigenousLand => "indigenous_land",
            Self::ConcessionArea => "concession_area",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CivicPointKind {
    PublicFacilityCnes,
    PublicFacilityInep,
    PublicFacilitySuas,
    AnaSnisbDam,
    SenappenUnit,
}

impl CivicPointKind {
    pub const ALL: [Self; 5] = [
        Self::PublicFacilityCnes,
        Self::PublicFacilityInep,
        Self::PublicFacilitySuas,
        Self::AnaSnisbDam,
        Self::SenappenUnit,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PublicFacilityCnes => "public_facility_cnes",
            Self::PublicFacilityInep => "public_facility_inep",
            Self::PublicFacilitySuas => "public_facility_suas",
            Self::AnaSnisbDam => "ana_snisb_dam",
            Self::SenappenUnit => "senappen_unit",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoreferencedCivicPoint {
    pub point_id: String,
    pub kind: CivicPointKind,
    pub label: String,
    pub territory_id: Option<String>,
    pub lat_microdeg: i64,
    pub lon_microdeg: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextualPolygonFeature {
    pub feature_id: String,
    pub layer_kind: ContextualLayerKind,
    pub name: String,
    pub source_code: String,
    pub min_lat_microdeg: i64,
    pub max_lat_microdeg: i64,
    pub min_lon_microdeg: i64,
    pub max_lon_microdeg: i64,
    pub ring_microdeg: Vec<(i64, i64)>,
    #[serde(default)]
    pub holes_microdeg: Vec<Vec<(i64, i64)>>,
    pub hilbert_index: u64,
}

impl ContextualPolygonFeature {
    #[must_use]
    pub fn from_ring(
        feature_id: impl Into<String>,
        layer_kind: ContextualLayerKind,
        name: impl Into<String>,
        source_code: impl Into<String>,
        ring_microdeg: Vec<(i64, i64)>,
    ) -> Self {
        Self::from_rings_with_holes(
            feature_id,
            layer_kind,
            name,
            source_code,
            ring_microdeg,
            Vec::new(),
        )
    }

    #[must_use]
    pub fn from_rings_with_holes(
        feature_id: impl Into<String>,
        layer_kind: ContextualLayerKind,
        name: impl Into<String>,
        source_code: impl Into<String>,
        ring_microdeg: Vec<(i64, i64)>,
        holes_microdeg: Vec<Vec<(i64, i64)>>,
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
            feature_id: feature_id.into(),
            layer_kind,
            name: name.into(),
            source_code: source_code.into(),
            min_lat_microdeg: min_lat,
            max_lat_microdeg: max_lat,
            min_lon_microdeg: min_lon,
            max_lon_microdeg: max_lon,
            ring_microdeg,
            holes_microdeg,
            hilbert_index: hilbert_index_u64(mid_lat, mid_lon),
        }
    }

    /// Bounding-box pre-filter followed by exact `i128` ray-casting (outer ring minus interior holes).
    #[must_use]
    pub fn contains_point(&self, lat_microdeg: i64, lon_microdeg: i64) -> bool {
        if self.ring_microdeg.len() < 3 {
            return false;
        }
        if lat_microdeg < self.min_lat_microdeg
            || lat_microdeg > self.max_lat_microdeg
            || lon_microdeg < self.min_lon_microdeg
            || lon_microdeg > self.max_lon_microdeg
        {
            return false;
        }
        if !point_in_ring_i128(lat_microdeg, lon_microdeg, &self.ring_microdeg, true) {
            return false;
        }
        for hole in &self.holes_microdeg {
            if point_in_ring_i128(lat_microdeg, lon_microdeg, hole, false) {
                return false;
            }
        }
        true
    }
}

#[inline]
fn point_on_segment_i128(
    px: i128,
    py: i128,
    xi: i128,
    yi: i128,
    xj: i128,
    yj: i128,
) -> bool {
    if px < xi.min(xj) || px > xi.max(xj) || py < yi.min(yj) || py > yi.max(yj) {
        return false;
    }
    let cross = (px - xi)
        .saturating_mul(yj - yi)
        .saturating_sub((py - yi).saturating_mul(xj - xi));
    cross == 0
}

/// Pure `i128` integer ray-casting (zero float).
/// When `include_boundary` is `true`, vertices and edges belong to the polygon;
/// when `false` (used for interior exclusion holes), boundary points remain outside the hole.
fn point_in_ring_i128(
    lat: i64,
    lon: i64,
    ring: &[(i64, i64)],
    include_boundary: bool,
) -> bool {
    if ring.len() < 3 {
        return false;
    }
    let px = i128::from(lon);
    let py = i128::from(lat);
    let mut inside = false;
    let mut j = ring.len() - 1;
    for i in 0..ring.len() {
        let yi = i128::from(ring[i].0);
        let xi = i128::from(ring[i].1);
        let yj = i128::from(ring[j].0);
        let xj = i128::from(ring[j].1);

        if point_on_segment_i128(px, py, xi, yi, xj, yj) {
            return include_boundary;
        }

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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextualFeaturePointCount {
    pub feature_id: String,
    pub feature_name: String,
    pub source_code: String,
    pub layer_kind: ContextualLayerKind,
    pub total_points_count: u64,
    pub counts_by_point_kind: BTreeMap<CivicPointKind, u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PointInPolygonLayerReport {
    pub layer_kind: ContextualLayerKind,
    /// Class (ii) invariant: area proration is strictly prohibited (`always true`).
    pub area_proration_prohibited: bool,
    pub features_evaluated: usize,
    pub points_evaluated: usize,
    pub matched_points_total: u64,
    pub unmatched_points_total: u64,
    pub counts_by_feature: Vec<ContextualFeaturePointCount>,
    pub counts_by_point_kind: BTreeMap<CivicPointKind, u64>,
    pub layer_sha256_hex: String,
    pub report_sha256_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextualLayerManifest {
    pub schema_version: u32,
    pub layer_kind: ContextualLayerKind,
    pub area_proration_prohibited: bool,
    pub feature_count: usize,
    pub features_relative_path: String,
    pub features_sha256_hex: String,
    pub layer_sha256_hex: String,
}

fn canonicalize_features(
    layer_kind: ContextualLayerKind,
    features: &[ContextualPolygonFeature],
) -> LakehouseResult<Vec<ContextualPolygonFeature>> {
    let mut seen_ids = BTreeSet::new();
    let mut out = Vec::with_capacity(features.len());
    for feat in features {
        if feat.layer_kind != layer_kind {
            return Err(LakehouseError::BadRequest(format!(
                "Feature '{}' possui camada {:?}, esperado {:?}.",
                feat.feature_id, feat.layer_kind, layer_kind
            )));
        }
        if feat.feature_id.trim().is_empty() {
            return Err(LakehouseError::BadRequest(String::from(
                "feature_id não pode ser vazio em camada contextual.",
            )));
        }
        if feat.ring_microdeg.len() < 3 {
            return Err(LakehouseError::BadRequest(format!(
                "Polígono '{}' requer ao menos 3 vértices.",
                feat.feature_id
            )));
        }
        if !seen_ids.insert(feat.feature_id.clone()) {
            return Err(LakehouseError::BadRequest(format!(
                "feature_id duplicado '{}' na camada {:?}.",
                feat.feature_id, layer_kind
            )));
        }
        let rebuilt = ContextualPolygonFeature::from_rings_with_holes(
            feat.feature_id.trim(),
            feat.layer_kind,
            feat.name.trim(),
            feat.source_code.trim(),
            feat.ring_microdeg.clone(),
            feat.holes_microdeg.clone(),
        );
        out.push(rebuilt);
    }
    out.sort_by(|a, b| {
        a.hilbert_index
            .cmp(&b.hilbert_index)
            .then_with(|| a.feature_id.cmp(&b.feature_id))
    });
    Ok(out)
}

fn serialize_features_jsonl(features: &[ContextualPolygonFeature]) -> LakehouseResult<String> {
    let mut out = String::new();
    for feat in features {
        out.push_str(&serde_json::to_string(feat)?);
        out.push('\n');
    }
    Ok(out)
}

fn compute_layer_sha256(
    layer_kind: ContextualLayerKind,
    features: &[ContextualPolygonFeature],
) -> LakehouseResult<String> {
    let jsonl = serialize_features_jsonl(features)?;
    let canonical = format!(
        "capiba:contextual_layer:v1|kind={}|area_proration_prohibited=true|{}",
        layer_kind.as_str(),
        jsonl
    );
    Ok(sha256_hex(canonical.as_bytes()))
}

fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> LakehouseResult<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact");
    let tmp_path = path.with_file_name(format!(".{file_name}.{}.tmp", std::process::id()));
    std::fs::write(&tmp_path, bytes)?;
    std::fs::rename(&tmp_path, path)?;
    Ok(())
}

/// Evaluates exact `COUNT` point-in-polygon memberships in pure integer microdegrees (`i64`/`i128`).
pub fn evaluate_points_against_features(
    layer_kind: ContextualLayerKind,
    features: &[ContextualPolygonFeature],
    points: &[GeoreferencedCivicPoint],
) -> LakehouseResult<PointInPolygonLayerReport> {
    let sorted_features = canonicalize_features(layer_kind, features)?;
    let layer_sha256_hex = compute_layer_sha256(layer_kind, &sorted_features)?;

    let mut per_feature_counts: Vec<(u64, BTreeMap<CivicPointKind, u64>)> =
        vec![(0, BTreeMap::new()); sorted_features.len()];
    let mut total_by_kind: BTreeMap<CivicPointKind, u64> = BTreeMap::new();
    let mut matched_points_total: u64 = 0;

    for pt in points {
        let mut matched_any = false;
        for (idx, feat) in sorted_features.iter().enumerate() {
            if feat.contains_point(pt.lat_microdeg, pt.lon_microdeg) {
                matched_any = true;
                let entry = &mut per_feature_counts[idx];
                entry.0 = entry.0.saturating_add(1);
                *entry.1.entry(pt.kind).or_insert(0) += 1;
            }
        }
        if matched_any {
            matched_points_total = matched_points_total.saturating_add(1);
            *total_by_kind.entry(pt.kind).or_insert(0) += 1;
        }
    }

    let points_evaluated = points.len();
    let unmatched_points_total =
        u64::try_from(points_evaluated).unwrap_or(u64::MAX).saturating_sub(matched_points_total);

    let counts_by_feature: Vec<ContextualFeaturePointCount> = sorted_features
        .iter()
        .zip(per_feature_counts)
        .map(|(feat, (total_points_count, counts_by_point_kind))| ContextualFeaturePointCount {
            feature_id: feat.feature_id.clone(),
            feature_name: feat.name.clone(),
            source_code: feat.source_code.clone(),
            layer_kind,
            total_points_count,
            counts_by_point_kind,
        })
        .collect();

    let report_body_json = serde_json::to_string(&(
        layer_kind,
        true,
        sorted_features.len(),
        points_evaluated,
        matched_points_total,
        unmatched_points_total,
        &counts_by_feature,
        &total_by_kind,
        &layer_sha256_hex,
    ))?;
    let report_sha256_hex = sha256_hex(report_body_json.as_bytes());

    Ok(PointInPolygonLayerReport {
        layer_kind,
        area_proration_prohibited: true,
        features_evaluated: sorted_features.len(),
        points_evaluated,
        matched_points_total,
        unmatched_points_total,
        counts_by_feature,
        counts_by_point_kind: total_by_kind,
        layer_sha256_hex,
        report_sha256_hex,
    })
}

#[derive(Clone, Debug)]
pub struct LocalContextualLayersStore {
    root_dir: PathBuf,
}

impl LocalContextualLayersStore {
    #[must_use]
    pub fn new(root_dir: PathBuf) -> Self {
        Self { root_dir }
    }

    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    #[must_use]
    pub fn base_dir(&self) -> PathBuf {
        self.root_dir.join("geo").join("contextual_layers")
    }

    #[must_use]
    pub fn layer_dir(&self, layer_kind: ContextualLayerKind) -> PathBuf {
        self.base_dir().join(layer_kind.as_str())
    }

    /// Deterministically persists contextual polygon features under `geo/contextual_layers/<layer>/`
    /// sealed with SHA-256.
    pub fn save_layer_features(
        &self,
        layer_kind: ContextualLayerKind,
        features: &[ContextualPolygonFeature],
    ) -> LakehouseResult<ContextualLayerManifest> {
        let sorted = canonicalize_features(layer_kind, features)?;
        let jsonl = serialize_features_jsonl(&sorted)?;
        let features_sha256_hex = sha256_hex(jsonl.as_bytes());
        let layer_sha256_hex = compute_layer_sha256(layer_kind, &sorted)?;

        let dir = self.layer_dir(layer_kind);
        let rel_path = String::from("features.jsonl");
        atomic_write_bytes(&dir.join(&rel_path), jsonl.as_bytes())?;

        let manifest = ContextualLayerManifest {
            schema_version: 1,
            layer_kind,
            area_proration_prohibited: true,
            feature_count: sorted.len(),
            features_relative_path: rel_path,
            features_sha256_hex,
            layer_sha256_hex,
        };
        atomic_write_bytes(
            &dir.join("manifest.json"),
            &serde_json::to_vec_pretty(&manifest)?,
        )?;
        Ok(manifest)
    }

    /// Reads contextual polygon features from `geo/contextual_layers/<layer>/`, verifying SHA-256.
    pub fn load_layer_features(
        &self,
        layer_kind: ContextualLayerKind,
    ) -> LakehouseResult<Vec<ContextualPolygonFeature>> {
        let dir = self.layer_dir(layer_kind);
        let manifest_path = dir.join("manifest.json");
        if !manifest_path.exists() {
            return Err(LakehouseError::NotFound(format!(
                "Manifesto de camada contextual {:?} não encontrado em {}",
                layer_kind,
                manifest_path.display()
            )));
        }
        let manifest: ContextualLayerManifest =
            serde_json::from_str(&std::fs::read_to_string(&manifest_path)?)?;
        if !manifest.area_proration_prohibited || manifest.layer_kind != layer_kind {
            return Err(LakehouseError::IntegrityMismatch(format!(
                "Manifesto contextual inválido para {:?}",
                layer_kind
            )));
        }
        let features_path = dir.join(&manifest.features_relative_path);
        if !features_path.exists() {
            return Err(LakehouseError::NotFound(format!(
                "Arquivo de polígonos contextuais ausente: {}",
                features_path.display()
            )));
        }
        let raw_bytes = std::fs::read(&features_path)?;
        let actual_sha = sha256_hex(&raw_bytes);
        if actual_sha != manifest.features_sha256_hex {
            return Err(LakehouseError::IntegrityMismatch(format!(
                "Camada contextual {:?} adulterada: esperado={}, obtido={actual_sha}",
                layer_kind, manifest.features_sha256_hex
            )));
        }
        let raw_str = String::from_utf8(raw_bytes).map_err(|e| {
            LakehouseError::IntegrityMismatch(format!(
                "UTF-8 inválido em camada contextual {:?}: {e}",
                layer_kind
            ))
        })?;
        let mut features = Vec::new();
        for line in raw_str.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            features.push(serde_json::from_str(trimmed)?);
        }
        let canonical = canonicalize_features(layer_kind, &features)?;
        let recomputed_layer_sha = compute_layer_sha256(layer_kind, &canonical)?;
        if recomputed_layer_sha != manifest.layer_sha256_hex
            || canonical.len() != manifest.feature_count
        {
            return Err(LakehouseError::IntegrityMismatch(format!(
                "Integridade da camada contextual {:?} falhou na validação de hash/contagem.",
                layer_kind
            )));
        }
        Ok(canonical)
    }

    /// Loads persisted features for `layer_kind`, counts `points`, and persists the SHA-256-sealed report.
    pub fn evaluate_and_persist_report(
        &self,
        layer_kind: ContextualLayerKind,
        points: &[GeoreferencedCivicPoint],
    ) -> LakehouseResult<PointInPolygonLayerReport> {
        let features = self.load_layer_features(layer_kind)?;
        let report = evaluate_points_against_features(layer_kind, &features, points)?;
        let dir = self.layer_dir(layer_kind);
        let report_bytes = serde_json::to_vec_pretty(&report)?;
        let file_sha = sha256_hex(&report_bytes);
        atomic_write_bytes(&dir.join("report.json"), &report_bytes)?;
        atomic_write_bytes(&dir.join("report.sha256"), file_sha.as_bytes())?;
        Ok(report)
    }

    /// Reads and verifies a persisted `PointInPolygonLayerReport` under `geo/contextual_layers/<layer>/`.
    pub fn load_persisted_report(
        &self,
        layer_kind: ContextualLayerKind,
    ) -> LakehouseResult<PointInPolygonLayerReport> {
        let dir = self.layer_dir(layer_kind);
        let report_path = dir.join("report.json");
        let sha_path = dir.join("report.sha256");
        if !report_path.exists() || !sha_path.exists() {
            return Err(LakehouseError::NotFound(format!(
                "Relatório contextual {:?} não encontrado em {}",
                layer_kind,
                dir.display()
            )));
        }
        let report_bytes = std::fs::read(&report_path)?;
        let expected_sha = std::fs::read_to_string(&sha_path)?;
        let actual_sha = sha256_hex(&report_bytes);
        if actual_sha != expected_sha.trim() {
            return Err(LakehouseError::IntegrityMismatch(format!(
                "Relatório contextual {:?} adulterado: esperado={}, obtido={actual_sha}",
                layer_kind,
                expected_sha.trim()
            )));
        }
        let report: PointInPolygonLayerReport = serde_json::from_slice(&report_bytes)?;
        if !report.area_proration_prohibited || report.layer_kind != layer_kind {
            return Err(LakehouseError::IntegrityMismatch(format!(
                "Relatório contextual {:?} violou invariante area_proration_prohibited=true.",
                layer_kind
            )));
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_tmp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "capiba_ctx_layers_{tag}_{}_{}",
            std::process::id(),
            nanos
        ))
    }

    #[test]
    fn point_in_polygon_bbox_ray_casting_and_holes_work_in_integer_microdegrees() {
        // Concave L-shaped watershed polygon + interior exclusion hole
        let basin = ContextualPolygonFeature::from_rings_with_holes(
            "basin-capibaribe",
            ContextualLayerKind::WatershedBasin,
            "Bacia do Capibaribe",
            "ANA-OTTO-391",
            vec![
                (-8_200_000, -35_200_000),
                (-8_200_000, -34_800_000),
                (-7_900_000, -34_800_000),
                (-7_900_000, -35_000_000),
                (-8_050_000, -35_000_000),
                (-8_050_000, -35_200_000),
            ],
            vec![vec![
                (-8_150_000, -34_950_000),
                (-8_150_000, -34_850_000),
                (-8_100_000, -34_850_000),
                (-8_100_000, -34_950_000),
            ]],
        );

        let points = vec![
            // Inside lower-right arm (outside hole) -> MATCH
            GeoreferencedCivicPoint {
                point_id: String::from("p1"),
                kind: CivicPointKind::PublicFacilityCnes,
                label: String::from("UPA Caxangá"),
                territory_id: Some(String::from("br-pe-recife")),
                lat_microdeg: -8_000_000,
                lon_microdeg: -34_900_000,
            },
            // On outer boundary edge -> MATCH
            GeoreferencedCivicPoint {
                point_id: String::from("p2"),
                kind: CivicPointKind::AnaSnisbDam,
                label: String::from("Barragem Carpina"),
                territory_id: Some(String::from("br-pe-carpina")),
                lat_microdeg: -8_200_000,
                lon_microdeg: -35_000_000,
            },
            // Inside concavity cutout (within bbox, outside polygon) -> NO MATCH
            GeoreferencedCivicPoint {
                point_id: String::from("p3"),
                kind: CivicPointKind::PublicFacilityInep,
                label: String::from("Escola Fora Concavidade"),
                territory_id: Some(String::from("br-pe-limoeiro")),
                lat_microdeg: -7_950_000,
                lon_microdeg: -35_100_000,
            },
            // Inside interior exclusion hole -> NO MATCH
            GeoreferencedCivicPoint {
                point_id: String::from("p4"),
                kind: CivicPointKind::PublicFacilitySuas,
                label: String::from("CRAS Ilha Excluída"),
                territory_id: Some(String::from("br-pe-recife")),
                lat_microdeg: -8_125_000,
                lon_microdeg: -34_900_000,
            },
            // Completely outside bbox -> NO MATCH
            GeoreferencedCivicPoint {
                point_id: String::from("p5"),
                kind: CivicPointKind::SenappenUnit,
                label: String::from("Unidade SP"),
                territory_id: Some(String::from("br-sp-sao-paulo")),
                lat_microdeg: -23_550_000,
                lon_microdeg: -46_630_000,
            },
        ];

        let report = evaluate_points_against_features(
            ContextualLayerKind::WatershedBasin,
            &[basin],
            &points,
        )
        .unwrap();

        assert!(report.area_proration_prohibited);
        assert_eq!(report.features_evaluated, 1);
        assert_eq!(report.points_evaluated, 5);
        assert_eq!(report.matched_points_total, 2);
        assert_eq!(report.unmatched_points_total, 3);
        assert_eq!(report.counts_by_feature[0].total_points_count, 2);
        assert_eq!(
            report.counts_by_point_kind.get(&CivicPointKind::PublicFacilityCnes),
            Some(&1)
        );
        assert_eq!(
            report.counts_by_point_kind.get(&CivicPointKind::AnaSnisbDam),
            Some(&1)
        );
    }

    #[test]
    fn contextual_layers_persist_deterministically_and_verify_sha256() {
        let dir = unique_tmp_dir("persist");
        let _ = std::fs::remove_dir_all(&dir);
        let store = LocalContextualLayersStore::new(dir.clone());

        let biome_caatinga = ContextualPolygonFeature::from_ring(
            "biome-caatinga",
            ContextualLayerKind::Biome,
            "Caatinga",
            "IBGE-BIOMA-CAATINGA",
            vec![
                (-9_000_000, -40_000_000),
                (-9_000_000, -36_000_000),
                (-7_000_000, -36_000_000),
                (-7_000_000, -40_000_000),
            ],
        );
        let biome_mata = ContextualPolygonFeature::from_ring(
            "biome-mata-atlantica",
            ContextualLayerKind::Biome,
            "Mata Atlântica",
            "IBGE-BIOMA-MATA",
            vec![
                (-9_000_000, -36_000_000),
                (-9_000_000, -34_500_000),
                (-7_000_000, -34_500_000),
                (-7_000_000, -36_000_000),
            ],
        );

        // Save in reverse order vs forward order -> identical manifest hashes
        let m1 = store
            .save_layer_features(
                ContextualLayerKind::Biome,
                &[biome_caatinga.clone(), biome_mata.clone()],
            )
            .unwrap();
        let m2 = store
            .save_layer_features(ContextualLayerKind::Biome, &[biome_mata, biome_caatinga])
            .unwrap();
        assert_eq!(m1.features_sha256_hex, m2.features_sha256_hex);
        assert_eq!(m1.layer_sha256_hex, m2.layer_sha256_hex);
        assert!(m1.area_proration_prohibited);

        let expected_features_path = dir
            .join("geo")
            .join("contextual_layers")
            .join("biome")
            .join("features.jsonl");
        assert!(expected_features_path.exists());

        let points = vec![
            GeoreferencedCivicPoint {
                point_id: String::from("dam-1"),
                kind: CivicPointKind::AnaSnisbDam,
                label: String::from("Açude Saco"),
                territory_id: Some(String::from("br-pe-serra-talhada")),
                lat_microdeg: -8_000_000,
                lon_microdeg: -38_300_000,
            },
            GeoreferencedCivicPoint {
                point_id: String::from("sen-1"),
                kind: CivicPointKind::SenappenUnit,
                label: String::from("Presídio Litoral"),
                territory_id: Some(String::from("br-pe-itamaraca")),
                lat_microdeg: -7_750_000,
                lon_microdeg: -34_830_000,
            },
        ];

        let report = store
            .evaluate_and_persist_report(ContextualLayerKind::Biome, &points)
            .unwrap();
        assert!(report.area_proration_prohibited);
        assert_eq!(report.matched_points_total, 2);

        let loaded_report = store.load_persisted_report(ContextualLayerKind::Biome).unwrap();
        assert_eq!(loaded_report, report);

        // Tampering with features.jsonl must trigger IntegrityMismatch
        std::fs::write(&expected_features_path, b"{\"tampered\":1}\n").unwrap();
        let err = store.load_layer_features(ContextualLayerKind::Biome).unwrap_err();
        assert!(matches!(err, LakehouseError::IntegrityMismatch(_)));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
