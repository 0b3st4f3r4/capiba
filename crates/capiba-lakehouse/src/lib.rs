#![forbid(unsafe_code)]

//! Capiba Stochological Public Lakehouse (`crates/capiba-lakehouse`).
//!
//! Implements the 5 zero-PII public layers over open file-based storage:
//! - [`bronze`]: Immutable CAS addressed by `payload_sha256`.
//! - [`iceberg`]: Silver/Gold tables compatible with Apache Iceberg v2 (`INT64`, 4-state Codd) and
//!   Pure-TCB operators from [`capiba_stoch`] (`Bitemporal`, `LPA2v`, `core::diagnose`, `Level1Cue`).
//! - [`geo`]: GeoParquet/Hilbert in integer microdegrees + PMTiles v3 byte-range packages (`HTTP 206`).
//! - [`graph`]: Deterministic CSR corporate graph in pure Rust (`QSA × PNCP × TSE × Amendments`).
//! - [`vector`]: Hybrid BM25 + vector search under the 4 stochological locks for connected LLM usage.

pub mod bronze;
pub mod contextual_layers;
pub mod diagnostics;
pub mod error;
pub mod geo;
pub mod graph;
pub mod iceberg;
#[cfg(feature = "iceberg-arrow")]
pub mod iceberg_parquet;
#[cfg(feature = "s3-object-store")]
pub mod s3_bronze;
pub mod vector;

pub use contextual_layers::{
    CivicPointKind, ContextualLayerKind, ContextualPolygonFeature, GeoreferencedCivicPoint,
    LocalContextualLayersStore, PointInPolygonLayerReport,
};
pub use iceberg::historical_ibge::{
    self, HistoricalSeriesPoint, HistoricalSeriesReport, Ibge1989To2017BridgeEntry,
    IbgeHistoricalBridgeTable,
};

use std::path::{Path, PathBuf};
use std::sync::Arc;

use capiba_store::ledger_repo::utc_now_iso;

use crate::bronze::{BronzeCasPort, LocalFsBronzeCas};
use crate::error::LakehouseResult;
use crate::geo::{GeoLakehousePort, LocalGeoLakehouse};
use crate::graph::{CivicGraphPort, CsrCivicGraph};
use crate::iceberg::{FileIcebergCatalog, IcebergLakehousePort, LakehouseForkManifest, compute_fork_manifest_hash};
use crate::vector::{HybridVectorLakehousePort, LocalHybridVectorStore};

#[derive(Clone, Debug)]
pub struct CapibaLakehouse {
    pub root_dir: PathBuf,
    pub bronze: Arc<dyn BronzeCasPort>,
    pub iceberg: FileIcebergCatalog,
    pub geo: LocalGeoLakehouse,
    pub contextual_layers: LocalContextualLayersStore,
    pub graph: CsrCivicGraph,
    pub vector: LocalHybridVectorStore,
}

impl CapibaLakehouse {
    #[must_use]
    pub fn open_local(root_dir: PathBuf) -> Self {
        let bronze: Arc<dyn BronzeCasPort> = Arc::new(LocalFsBronzeCas::new(root_dir.clone()));
        Self::open_with_bronze(root_dir, bronze)
    }

    #[must_use]
    pub fn open_with_bronze(root_dir: PathBuf, bronze: Arc<dyn BronzeCasPort>) -> Self {
        Self {
            bronze,
            iceberg: FileIcebergCatalog::new(root_dir.clone()),
            geo: LocalGeoLakehouse::new(root_dir.clone()),
            contextual_layers: LocalContextualLayersStore::new(root_dir.clone()),
            graph: CsrCivicGraph::new(),
            vector: LocalHybridVectorStore::new(root_dir.clone()),
            root_dir,
        }
    }

    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub async fn build_full_fork_manifest(&self) -> LakehouseResult<LakehouseForkManifest> {
        let iceberg_tables = self.iceberg.build_iceberg_refs().await?;
        let bronze_objects = self.bronze.list_objects().await?;
        let pmtiles_sha256 = self.geo.pmtiles_meta().await?.map(|m| m.sha256_hex);
        let g_stats = self.graph.stats();
        let graph_sha256 = (!g_stats.graph_sha256_hex.is_empty()).then_some(g_stats.graph_sha256_hex);
        let vector_collections = self.vector.collection_versions()?;

        let (bronze_root_sha256_hex, manifest_sha256_hex) = compute_fork_manifest_hash(
            &iceberg_tables,
            &bronze_objects,
            pmtiles_sha256.as_deref(),
            graph_sha256.as_deref(),
            &vector_collections,
        );

        Ok(LakehouseForkManifest {
            format_version: 1,
            generated_at: utc_now_iso(),
            zero_float_policy: true,
            codd_4state_policy: true,
            iceberg_tables,
            bronze_objects_count: bronze_objects.len(),
            bronze_root_sha256_hex,
            pmtiles_sha256_hex: pmtiles_sha256,
            graph_sha256_hex: graph_sha256,
            vector_collections,
            manifest_sha256_hex,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn open_with_bronze_accepts_custom_port_and_builds_manifest() {
        let dir = std::env::temp_dir().join(format!("capiba_lk_port_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let bronze: Arc<dyn BronzeCasPort> = Arc::new(LocalFsBronzeCas::new(dir.clone()));
        let lk = CapibaLakehouse::open_with_bronze(dir.clone(), bronze);
        let obj = lk
            .bronze
            .put_immutable_sync("A", "pncp_contracts", br#"{"ok":true}"#)
            .expect("put_immutable_sync via Arc<dyn BronzeCasPort>");
        assert_eq!(obj.axis, "A");
        let manifest = lk.build_full_fork_manifest().await.expect("manifest");
        assert_eq!(manifest.bronze_objects_count, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
