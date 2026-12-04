#![forbid(unsafe_code)]

//! Implementação SQLite WAL das portas hexagonais [`CivicOltpStore`] e [`IdentityVaultStore`].

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use capiba_core::ledger::ChainVerification;

use crate::auth_repo::{
    CitizenAccount, EligibilityResult, check_territory_eligibility, get_citizen_by_token,
};
use crate::capital_repo::{EquivocationCertificateOut, list_equivocation_certificates};
use crate::db::{
    Connection, open_connection, open_identity_connection, open_readonly_connection,
};
use crate::error::{StoreError, StoreResult};
use crate::ledger_repo::{
    CheckpointProofBundle, IncrementalLedgerVerification, LedgerCheckpointOut,
    export_public_cdc_since, get_checkpoint_proof, latest_checkpoint, verify_chain,
    verify_chain_incremental,
};
use crate::ports::{
    BoxFuture, CapitalStorePort, CivicOltpStore, IdentityVaultStore, LedgerStorePort,
    OltpBackendKind, OltpHealthOut, PublicCdcBatch, RehabGovernancePort, TerritoryStorePort,
};
use crate::reputation_repo::{
    ReputationProfileOut, ReputationRankingItemOut, get_entity_reputation_profile,
    get_reputation_rankings_scoped, refresh_all_territory_stoch_snapshots,
    refresh_territory_stoch_snapshot,
};
use crate::territory_repo::{
    OscRehabStateOut, TerritoryDossierOut, TerritoryProvenanceReportOut,
    count_municipalities_catalog, get_osc_rehab_state, get_territory_dossier,
    get_territory_provenance, vote_osc_quarantine,
};

#[derive(Clone)]
pub struct SqliteCivicStore {
    db_path: PathBuf,
    read_only: bool,
    write_lock: Arc<Mutex<()>>,
}

impl SqliteCivicStore {
    #[must_use]
    pub fn new(db_path: PathBuf, read_only: bool) -> Self {
        Self {
            db_path,
            read_only,
            write_lock: Arc::new(Mutex::new(())),
        }
    }

    async fn run_read<T, F>(&self, f: F) -> StoreResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> StoreResult<T> + Send + 'static,
    {
        let db_path = self.db_path.clone();
        let read_only = self.read_only;
        tokio::task::spawn_blocking(move || {
            let conn = if read_only {
                open_readonly_connection(&db_path)?
            } else {
                open_connection(&db_path)?
            };
            f(&conn)
        })
        .await
        .map_err(|e| StoreError::BadRequest(format!("Erro interno em task de leitura: {e}")))?
    }

    async fn run_write<T, F>(&self, f: F) -> StoreResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> StoreResult<T> + Send + 'static,
    {
        if self.read_only {
            return Err(StoreError::Auth {
                status: 403,
                message: String::from(
                    "Operação de escrita recusada em réplica somente-leitura (NodeRole::ReadReplica).",
                ),
            });
        }
        let db_path = self.db_path.clone();
        let lock = Arc::clone(&self.write_lock);
        tokio::task::spawn_blocking(move || {
            let _guard = lock
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut conn = open_connection(&db_path)?;
            f(&mut conn)
        })
        .await
        .map_err(|e| StoreError::BadRequest(format!("Erro interno em task de escrita: {e}")))?
    }
}

impl TerritoryStorePort for SqliteCivicStore {
    fn get_territory_dossier<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<TerritoryDossierOut>> {
        let tid = territory_id.to_owned();
        Box::pin(self.run_read(move |conn| get_territory_dossier(conn, &tid)))
    }

    fn get_provenance<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<TerritoryProvenanceReportOut>> {
        let tid = territory_id.to_owned();
        Box::pin(self.run_read(move |conn| get_territory_provenance(conn, &tid)))
    }

    fn refresh_territory_snapshot<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<()>> {
        let tid = territory_id.to_owned();
        Box::pin(self.run_write(move |conn| refresh_territory_stoch_snapshot(conn, &tid)))
    }

    fn refresh_all_snapshots<'a>(
        &'a self,
        limit: Option<usize>,
    ) -> BoxFuture<'a, StoreResult<usize>> {
        Box::pin(self.run_write(move |conn| refresh_all_territory_stoch_snapshots(conn, limit)))
    }

    fn list_reputation_rankings<'a>(
        &'a self,
        entity_type: &'a str,
        query: Option<&'a str>,
        territory_scope_id: Option<&'a str>,
        limit: usize,
        min_quorum: Option<i64>,
    ) -> BoxFuture<'a, StoreResult<Vec<ReputationRankingItemOut>>> {
        let et = entity_type.to_owned();
        let q = query.map(str::to_owned);
        let scope = territory_scope_id.map(str::to_owned);
        Box::pin(self.run_read(move |conn| {
            get_reputation_rankings_scoped(conn, &et, q.as_deref(), scope.as_deref(), limit, min_quorum)
        }))
    }

    fn get_reputation_profile<'a>(
        &'a self,
        entity_type: &'a str,
        entity_id: &'a str,
        min_quorum: Option<i64>,
    ) -> BoxFuture<'a, StoreResult<ReputationProfileOut>> {
        let et = entity_type.to_owned();
        let eid = entity_id.to_owned();
        Box::pin(self.run_read(move |conn| get_entity_reputation_profile(conn, &et, &eid, min_quorum)))
    }
}

impl LedgerStorePort for SqliteCivicStore {
    fn verify_incremental_from_checkpoint<'a>(
        &'a self,
    ) -> BoxFuture<'a, StoreResult<IncrementalLedgerVerification>> {
        Box::pin(self.run_read(verify_chain_incremental))
    }

    fn verify_full_chain<'a>(&'a self) -> BoxFuture<'a, StoreResult<ChainVerification>> {
        Box::pin(self.run_read(verify_chain))
    }

    fn latest_checkpoint<'a>(&'a self) -> BoxFuture<'a, StoreResult<Option<LedgerCheckpointOut>>> {
        Box::pin(self.run_read(latest_checkpoint))
    }

    fn get_checkpoint_proof<'a>(
        &'a self,
        checkpoint_id: i64,
    ) -> BoxFuture<'a, StoreResult<CheckpointProofBundle>> {
        Box::pin(self.run_read(move |conn| get_checkpoint_proof(conn, checkpoint_id)))
    }
}

impl CapitalStorePort for SqliteCivicStore {
    fn list_equivocation_certificates<'a>(
        &'a self,
        entity_type: Option<&'a str>,
        entity_id: Option<&'a str>,
        territory_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Vec<EquivocationCertificateOut>>> {
        let et = entity_type.map(str::to_owned);
        let eid = entity_id.map(str::to_owned);
        let tid = territory_id.map(str::to_owned);
        Box::pin(self.run_read(move |conn| {
            list_equivocation_certificates(conn, et.as_deref(), eid.as_deref(), tid.as_deref())
        }))
    }
}

impl RehabGovernancePort for SqliteCivicStore {
    fn get_osc_rehab_state<'a>(
        &'a self,
        org_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<OscRehabStateOut>> {
        let oid = org_id.to_owned();
        Box::pin(self.run_read(move |conn| get_osc_rehab_state(conn, &oid)))
    }

    fn vote_osc_quarantine<'a>(
        &'a self,
        org_id: &'a str,
        voter_org_id: &'a str,
        fraud_digest_hex: &'a str,
    ) -> BoxFuture<'a, StoreResult<OscRehabStateOut>> {
        let oid = org_id.to_owned();
        let vid = voter_org_id.to_owned();
        let digest = fraud_digest_hex.to_owned();
        Box::pin(self.run_write(move |conn| vote_osc_quarantine(conn, &oid, &vid, &digest, None)))
    }
}

impl CivicOltpStore for SqliteCivicStore {
    fn backend_kind(&self) -> OltpBackendKind {
        OltpBackendKind::SqliteWal
    }

    fn health_check<'a>(&'a self) -> BoxFuture<'a, StoreResult<OltpHealthOut>> {
        Box::pin(self.run_read(|conn| {
            let ver = verify_chain_incremental(conn)?;
            let catalog_cnt = count_municipalities_catalog(conn)?;
            let active_mun_cnt: i64 = conn.query_row(
                "SELECT COUNT(*) FROM territories m
                 WHERE m.level = 'municipality'
                   AND EXISTS (SELECT 1 FROM authority_territories at WHERE at.territory_id = m.id)",
                [],
                |r| r.get(0),
            )?;
            Ok(OltpHealthOut {
                backend: OltpBackendKind::SqliteWal,
                ledger_valid: ver.valid,
                ledger_entries: ver.checked_entries,
                ledger_delta_checked: ver.delta_checked_entries,
                ledger_verify_mode: ver.verify_mode,
                ledger_error: ver.error,
                municipalities_catalog_count: catalog_cnt,
                active_municipalities_count: active_mun_cnt,
            })
        }))
    }

    fn export_public_cdc_since<'a>(
        &'a self,
        last_exported_seq: i64,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<PublicCdcBatch>> {
        Box::pin(self.run_read(move |conn| {
            let (entries, has_more) = export_public_cdc_since(conn, last_exported_seq, limit)?;
            let last_seq = entries.last().map(|e| e.seq).unwrap_or(last_exported_seq);
            Ok(PublicCdcBatch {
                entries,
                last_seq,
                has_more,
            })
        }))
    }
}

#[derive(Clone)]
pub struct SqliteIdentityStore {
    identity_db_path: PathBuf,
    civic_db_path: PathBuf,
}

impl SqliteIdentityStore {
    #[must_use]
    pub fn new(identity_db_path: PathBuf, civic_db_path: PathBuf) -> Self {
        Self {
            identity_db_path,
            civic_db_path,
        }
    }
}

impl IdentityVaultStore for SqliteIdentityStore {
    fn authenticate_token<'a>(
        &'a self,
        raw_token: &'a str,
    ) -> BoxFuture<'a, StoreResult<Option<CitizenAccount>>> {
        let id_path = self.identity_db_path.clone();
        let tok = raw_token.to_owned();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let id_conn = open_identity_connection(&id_path)?;
                get_citizen_by_token(&id_conn, &tok)
            })
            .await
            .map_err(|e| StoreError::BadRequest(format!("Erro interno em task de identidade: {e}")))?
        })
    }

    fn check_territory_eligibility<'a>(
        &'a self,
        account: &'a CitizenAccount,
        target_territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<EligibilityResult>> {
        let id_path = self.identity_db_path.clone();
        let pub_path = self.civic_db_path.clone();
        let acc = account.clone();
        let target = target_territory_id.to_owned();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let id_conn = open_identity_connection(&id_path)?;
                let pub_conn = open_readonly_connection(&pub_path)?;
                check_territory_eligibility(&id_conn, &pub_conn, &acc, &target)
            })
            .await
            .map_err(|e| StoreError::BadRequest(format!("Erro interno em task de elegibilidade: {e}")))?
        })
    }
}
