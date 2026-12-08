//! Official Axis E connector for IBGE Census 2022 intraurban neighborhood geometries (`BR_bairros_CD2022.gpkg`).
//!
//! Parses WKB `Polygon` / `MultiPolygon` geometries in `#![forbid(unsafe_code)]` Rust,
//! applies Douglas-Peucker simplification for lightweight GeoJSON, and updates centroids & provenance.

mod geometry;
mod gpkg;
mod multilayer;
mod sync_geojson;
#[cfg(test)]
mod tests;

pub use geometry::{DecodedGeometry, decode_gpkg_geometry, simplify_ring};
pub use gpkg::IBGE_UF_GPKG_BASE_URL;
#[allow(unused_imports)]
pub(crate) use gpkg::is_rural_sector;
pub use multilayer::{
    RuralBatchReport, ensure_municipality_multilayer_geojson_db,
    sync_ibge_multilayer_rural_batch_db,
};
#[cfg(feature = "sqlite")]
pub use multilayer::{ensure_municipality_multilayer_geojson, sync_ibge_multilayer_rural_batch};
pub use sync_geojson::{
    IBGE_BAIRROS_GPKG_URL, IbgeBairrosGeoJsonReport, sync_ibge_bairros_geojson_db,
};
#[cfg(feature = "sqlite")]
pub use sync_geojson::sync_ibge_bairros_geojson;
