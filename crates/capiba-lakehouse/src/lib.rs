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

use capiba_store::env_file::{EnvSource, get_env_var};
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

    pub fn open_from_env_source(root_dir: PathBuf, env: &EnvSource) -> LakehouseResult<Self> {
        let Some(bucket) = env.get("CAPIBA_BRONZE_S3_BUCKET") else {
            return Ok(Self::open_local(root_dir));
        };
        Self::open_s3_from_options(
            root_dir,
            &bucket,
            env.get("CAPIBA_BRONZE_S3_REGION").as_deref(),
            env.get("CAPIBA_BRONZE_S3_ENDPOINT").as_deref(),
            env.get("CAPIBA_BRONZE_S3_ACCESS_KEY_ID").as_deref(),
            env.get("CAPIBA_BRONZE_S3_SECRET_ACCESS_KEY").as_deref(),
            env.get("CAPIBA_BRONZE_S3_PREFIX").as_deref(),
        )
    }

    pub fn open_from_env(root_dir: PathBuf) -> LakehouseResult<Self> {
        let Some(bucket) = get_env_var("CAPIBA_BRONZE_S3_BUCKET") else {
            return Ok(Self::open_local(root_dir));
        };
        Self::open_s3_from_options(
            root_dir,
            &bucket,
            get_env_var("CAPIBA_BRONZE_S3_REGION").as_deref(),
            get_env_var("CAPIBA_BRONZE_S3_ENDPOINT").as_deref(),
            get_env_var("CAPIBA_BRONZE_S3_ACCESS_KEY_ID").as_deref(),
            get_env_var("CAPIBA_BRONZE_S3_SECRET_ACCESS_KEY").as_deref(),
            get_env_var("CAPIBA_BRONZE_S3_PREFIX").as_deref(),
        )
    }

    fn open_s3_from_options(
        root_dir: PathBuf,
        bucket: &str,
        region: Option<&str>,
        endpoint: Option<&str>,
        access_key_id: Option<&str>,
        secret_access_key: Option<&str>,
        prefix: Option<&str>,
    ) -> LakehouseResult<Self> {
        #[cfg(feature = "s3-object-store")]
        {
            let region = region
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("us-east-1");
            let prefix = prefix
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("capiba");
            let bronze = crate::s3_bronze::ObjectStoreBronzeCas::from_s3_config(
                bucket,
                region,
                endpoint,
                access_key_id,
                secret_access_key,
                prefix,
            )?;
            Ok(Self::open_with_bronze(root_dir, Arc::new(bronze)))
        }
        #[cfg(not(feature = "s3-object-store"))]
        {
            let _ = (bucket, region, endpoint, access_key_id, secret_access_key, prefix);
            let _ = root_dir;
            Err(crate::error::LakehouseError::BadRequest(String::from(
                "CAPIBA_BRONZE_S3_BUCKET requer compilação com --features s3-object-store.",
            )))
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

    #[test]
    fn open_from_env_source_defaults_to_local_when_bucket_unset() {
        let dir = std::env::temp_dir().join(format!("capiba_lk_env_local_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let env = EnvSource::parse("CAPIBA_BRONZE_S3_REGION=us-east-1\n");
        let lk = CapibaLakehouse::open_from_env_source(dir.clone(), &env)
            .expect("open_from_env_source local");
        assert_eq!(lk.root_dir(), dir.as_path());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_from_env_source_handles_s3_bucket_according_to_feature() {
        let dir = std::env::temp_dir().join(format!("capiba_lk_env_s3_{}", std::process::id()));
        let env = EnvSource::parse(
            "CAPIBA_BRONZE_S3_BUCKET=capiba-bronze-test\n\
             CAPIBA_BRONZE_S3_REGION=us-east-1\n\
             CAPIBA_BRONZE_S3_ENDPOINT=http://127.0.0.1:9000\n\
             CAPIBA_BRONZE_S3_ACCESS_KEY_ID=minioadmin\n\
             CAPIBA_BRONZE_S3_SECRET_ACCESS_KEY=minioadmin\n\
             CAPIBA_BRONZE_S3_PREFIX=capiba-e2e\n",
        );
        let res = CapibaLakehouse::open_from_env_source(dir, &env);
        #[cfg(feature = "s3-object-store")]
        assert!(res.is_ok(), "s3 feature should build ObjectStoreBronzeCas: {res:?}");
        #[cfg(not(feature = "s3-object-store"))]
        assert!(matches!(res, Err(crate::error::LakehouseError::BadRequest(_))));
    }
}
