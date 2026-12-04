#![forbid(unsafe_code)]

//! Portas hexagonais de armazenamento do Capiba (`CivicOltpStore` e `IdentityVaultStore`).
//!
//! Mantém segregação física absoluta entre dados cívicos públicos (`CivicOltpStore`) e dados de
//! identidade cidadã LGPD (`IdentityVaultStore`), permitindo alternar backends (`sqlite` vs
//! `postgres`) sem alterar handlers HTTP nem regras estocológicas.

use std::future::Future;
use std::pin::Pin;

use capiba_core::ledger::ChainVerification;
use serde::{Deserialize, Serialize};

use crate::auth_repo::{CitizenAccount, EligibilityResult};
use crate::capital_repo::EquivocationCertificateOut;
use crate::error::StoreResult;
use crate::ledger_repo::{
    CheckpointProofBundle, IncrementalLedgerVerification, LedgerCheckpointOut, LedgerEntryOut,
};
use crate::reputation_repo::{ReputationProfileOut, ReputationRankingItemOut};
use crate::territory_repo::{
    OscRehabStateOut, TerritoryDossierOut, TerritoryProvenanceReportOut,
};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OltpBackendKind {
    SqliteWal,
    PostgresMvcc,
}

impl OltpBackendKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SqliteWal => "sqlite_wal",
            Self::PostgresMvcc => "postgres_mvcc",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OltpHealthOut {
    pub backend: OltpBackendKind,
    pub ledger_valid: bool,
    pub ledger_entries: usize,
    pub ledger_delta_checked: usize,
    pub ledger_verify_mode: String,
    pub ledger_error: Option<String>,
    pub municipalities_catalog_count: i64,
    pub active_municipalities_count: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PublicCdcBatch {
    pub entries: Vec<LedgerEntryOut>,
    pub last_seq: i64,
    pub has_more: bool,
}

pub trait TerritoryStorePort: Send + Sync {
    fn get_territory_dossier<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<TerritoryDossierOut>>;

    fn get_provenance<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<TerritoryProvenanceReportOut>>;

    fn refresh_territory_snapshot<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<()>>;

    fn refresh_all_snapshots<'a>(
        &'a self,
        limit: Option<usize>,
    ) -> BoxFuture<'a, StoreResult<usize>>;

    fn list_reputation_rankings<'a>(
        &'a self,
        entity_type: &'a str,
        query: Option<&'a str>,
        territory_scope_id: Option<&'a str>,
        limit: usize,
        min_quorum: Option<i64>,
    ) -> BoxFuture<'a, StoreResult<Vec<ReputationRankingItemOut>>>;

    fn get_reputation_profile<'a>(
        &'a self,
        entity_type: &'a str,
        entity_id: &'a str,
        min_quorum: Option<i64>,
    ) -> BoxFuture<'a, StoreResult<ReputationProfileOut>>;
}

pub trait LedgerStorePort: Send + Sync {
    fn verify_incremental_from_checkpoint<'a>(
        &'a self,
    ) -> BoxFuture<'a, StoreResult<IncrementalLedgerVerification>>;

    fn verify_full_chain<'a>(&'a self) -> BoxFuture<'a, StoreResult<ChainVerification>>;

    fn latest_checkpoint<'a>(&'a self) -> BoxFuture<'a, StoreResult<Option<LedgerCheckpointOut>>>;

    fn get_checkpoint_proof<'a>(
        &'a self,
        checkpoint_id: i64,
    ) -> BoxFuture<'a, StoreResult<CheckpointProofBundle>>;
}

pub trait CapitalStorePort: Send + Sync {
    fn list_equivocation_certificates<'a>(
        &'a self,
        entity_type: Option<&'a str>,
        entity_id: Option<&'a str>,
        territory_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Vec<EquivocationCertificateOut>>>;
}

pub trait RehabGovernancePort: Send + Sync {
    fn get_osc_rehab_state<'a>(
        &'a self,
        org_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<OscRehabStateOut>>;

    fn vote_osc_quarantine<'a>(
        &'a self,
        org_id: &'a str,
        voter_org_id: &'a str,
        fraud_digest_hex: &'a str,
    ) -> BoxFuture<'a, StoreResult<OscRehabStateOut>>;
}

pub trait CivicOltpStore:
    TerritoryStorePort + LedgerStorePort + CapitalStorePort + RehabGovernancePort + Send + Sync
{
    fn backend_kind(&self) -> OltpBackendKind;

    fn health_check<'a>(&'a self) -> BoxFuture<'a, StoreResult<OltpHealthOut>>;

    fn export_public_cdc_since<'a>(
        &'a self,
        last_exported_seq: i64,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<PublicCdcBatch>>;
}

/// Cofre isolado de identidade LGPD: nunca implementa `export_public_cdc_since` nem expõe PII ao Lakehouse.
pub trait IdentityVaultStore: Send + Sync {
    fn authenticate_token<'a>(
        &'a self,
        raw_token: &'a str,
    ) -> BoxFuture<'a, StoreResult<Option<CitizenAccount>>>;

    fn check_territory_eligibility<'a>(
        &'a self,
        account: &'a CitizenAccount,
        target_territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<EligibilityResult>>;
}
