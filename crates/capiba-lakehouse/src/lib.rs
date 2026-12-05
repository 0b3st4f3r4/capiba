#![forbid(unsafe_code)]

//! Lakehouse Público Estocológico do Capiba (`crates/capiba-lakehouse`).
//!
//! Implementa as 5 camadas públicas zero-PII sobre armazenamento aberto baseado em arquivos:
//! - [`bronze`]: CAS imutável endereçado por `payload_sha256`.
//! - [`iceberg`]: Tabelas Prata/Ouro compatíveis com Apache Iceberg v2 (`INT64`, Codd 4-estados) e
//!   operadores Pure-TCB de [`capiba_stoch`] (`Bitemporal`, `LPA2v`, `core::diagnose`, `Level1Cue`).
//! - [`geo`]: GeoParquet/Hilbert em micrograus inteiros + pacotes byte-range PMTiles v3 (`HTTP 206`).
//! - [`graph`]: Grafo societário CSR determinístico em Rust puro (`QSA × PNCP × TSE × Emendas`).
//! - [`vector`]: Busca híbrida BM25 + vetorial sob as 4 travas estocológicas para LLM conectada.

pub mod bronze;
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

use std::path::{Path, PathBuf};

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
    pub bronze: LocalFsBronzeCas,
    pub iceberg: FileIcebergCatalog,
    pub geo: LocalGeoLakehouse,
    pub graph: CsrCivicGraph,
    pub vector: LocalHybridVectorStore,
}

impl CapibaLakehouse {
    #[must_use]
    pub fn open_local(root_dir: PathBuf) -> Self {
        Self {
            bronze: LocalFsBronzeCas::new(root_dir.clone()),
            iceberg: FileIcebergCatalog::new(root_dir.clone()),
            geo: LocalGeoLakehouse::new(root_dir.clone()),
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
