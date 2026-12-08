#![forbid(unsafe_code)]

//! Lightweight internal scheduler (incremental ETL on SQLite/PostgreSQL + periodic PQC Merkle anchor)
//! and `PRAGMA wal_checkpoint(TRUNCATE)` helper on graceful shutdown (SQLite only).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use capiba_core::sha256::sha256_hex;
use capiba_etl::lakehouse_sync::{default_lakehouse_dir, sync_lakehouse_from_db};
use capiba_federation::LockFreeMetrics;
use capiba_stoch::crdt::StoreCarryQueue;
use capiba_store::env_file::EnvSource;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::federation_sync_repo::FederationOutboxEvent;
#[cfg(feature = "sqlite")]
use capiba_store::ledger_repo::{create_signed_checkpoint, latest_checkpoint, verify_chain};
use capiba_store::ledger_repo::{LedgerCheckpointOut, utc_now_iso};
use capiba_store::ports::CivicOltpStore;
use capiba_store::pqc::{HybridKeypair, HybridSignatureEnvelope};
use capiba_store::sql_db::CivicSqlDb;
#[cfg(feature = "sqlite")]
use capiba_store::sqlite_adapter::SqliteCivicStore;
use serde::{Deserialize, Serialize};

use crate::error::federation_err_to_store;
use crate::federation_client::{
    DistributedFrostCeremonyInput, DistributedFrostCeremonyOutcome, FederationClientConfig,
    FederationHttpClient,
};
use crate::mtls::{MtlsConfig, build_federation_http_client};
use crate::state::FederationRuntime;
use crate::sync::{DtnRetryTracker, run_s2_sync_cycle_with_client_and_retries};

pub const DEFAULT_MERKLE_ANCHOR_PATH: &str = "data/merkle_anchors.jsonl";
const PG_SCHEDULER_ETL_LOCK_KEY: i64 = 824_197_632_001;
const PG_SCHEDULER_MERKLE_LOCK_KEY: i64 = 824_197_632_002;

#[derive(Clone, Debug)]
pub struct SchedulerConfig {
    pub enabled: bool,
    pub etl_cron_hours: u64,
    pub merkle_anchor_hours: u64,
    pub merkle_anchor_path: PathBuf,
    pub backup_dir: Option<PathBuf>,
    pub s2_sync_interval_secs: u64,
    pub static_data_dir: PathBuf,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self::new_default()
    }
}

impl SchedulerConfig {
    pub fn new_default() -> Self {
        Self {
            enabled: true,
            etl_cron_hours: 0,
            merkle_anchor_hours: 0,
            merkle_anchor_path: PathBuf::from(DEFAULT_MERKLE_ANCHOR_PATH),
            backup_dir: None,
            s2_sync_interval_secs: 0,
            static_data_dir: PathBuf::from("data/static"),
        }
    }
}

impl SchedulerConfig {
    pub fn from_env_source(env: &EnvSource) -> Self {
        let enabled = env.get_bool("CAPIBA_SCHEDULER_ENABLED", true);
        let etl_cron_hours = env.get_u64("CAPIBA_ETL_CRON_HOURS", 0);
        let merkle_anchor_hours = env.get_u64("CAPIBA_MERKLE_ANCHOR_HOURS", 0);
        let merkle_anchor_path = env
            .get("CAPIBA_MERKLE_ANCHOR_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_MERKLE_ANCHOR_PATH));
        let backup_dir = env
            .get("CAPIBA_BACKUP_DIR")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let s2_sync_interval_secs = env.get_u64("CAPIBA_S2_SYNC_INTERVAL_SECS", 0);
        let static_data_dir = env
            .get("CAPIBA_STATIC_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("data/static"));

        Self {
            enabled,
            etl_cron_hours,
            merkle_anchor_hours,
            merkle_anchor_path,
            backup_dir,
            s2_sync_interval_secs,
            static_data_dir,
        }
    }

    pub fn from_env() -> Self {
        Self::from_env_source(&EnvSource::load_default())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MerkleAnchorRecord {
    pub anchored_at: String,
    pub checkpoint_id: i64,
    pub seq_start: i64,
    pub seq_end: i64,
    pub entry_count: i64,
    pub merkle_root: String,
    pub last_entry_hash: String,
    pub signature_scheme: String,
    pub key_fingerprint_sha256: String,
    pub signed_message: String,
    pub signature_envelope: HybridSignatureEnvelope,
    pub external_anchor_ref: Option<String>,
}

fn write_merkle_anchor_record(
    anchor_path: &Path,
    keypair: &HybridKeypair,
    cp: LedgerCheckpointOut,
) -> StoreResult<MerkleAnchorRecord> {
    let signed_message = format!(
        "capiba:merkle_anchor:v1|cp={}|seq={}..{}|root={}|last={}",
        cp.id, cp.seq_start, cp.seq_end, cp.merkle_root, cp.last_entry_hash
    );
    let envelope = keypair.sign(signed_message.as_bytes())?;
    let pub_info = keypair.public_key_info();

    let record = MerkleAnchorRecord {
        anchored_at: utc_now_iso(),
        checkpoint_id: cp.id,
        seq_start: cp.seq_start,
        seq_end: cp.seq_end,
        entry_count: cp.entry_count,
        merkle_root: cp.merkle_root,
        last_entry_hash: cp.last_entry_hash,
        signature_scheme: pub_info.signature_scheme,
        key_fingerprint_sha256: pub_info.key_fingerprint_sha256,
        signed_message,
        signature_envelope: envelope,
        external_anchor_ref: cp.external_anchor_ref,
    };

    if let Some(parent) = anchor_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| {
            StoreError::BadRequest(format!(
                "Falha ao criar diretório de âncoras Merkle {}: {e}",
                parent.display()
            ))
        })?;
    }

    let line = serde_json::to_string(&record).map_err(|e| {
        StoreError::BadRequest(format!("Falha ao serializar âncora Merkle JSONL: {e}"))
    })?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(anchor_path)
        .map_err(|e| {
            StoreError::BadRequest(format!(
                "Falha ao abrir arquivo de âncoras {}: {e}",
                anchor_path.display()
            ))
        })?;
    writeln!(file, "{line}").map_err(|e| {
        StoreError::BadRequest(format!(
            "Falha ao gravar âncora Merkle em {}: {e}",
            anchor_path.display()
        ))
    })?;

    Ok(record)
}

/// Creates a PQC Merkle checkpoint (`ed25519+ml-dsa-65`) via [`CivicOltpStore`] if there are
/// new entries in `audit_ledger` and appends an auditable JSONL line to `anchor_path`.
pub async fn run_merkle_anchor_once_store(
    oltp: &dyn CivicOltpStore,
    anchor_path: &Path,
    keypair: Arc<HybridKeypair>,
) -> StoreResult<Option<MerkleAnchorRecord>> {
    let anchor_ref = format!("jsonl:{}", anchor_path.display());
    let cp = match oltp
        .create_signed_checkpoint(Some(&anchor_ref), Some(Arc::clone(&keypair)), None)
        .await
    {
        Ok(cp) => cp,
        Err(StoreError::BadRequest(_)) => return Ok(None),
        Err(e) => return Err(e),
    };
    write_merkle_anchor_record(anchor_path, &keypair, cp).map(Some)
}

/// Creates a PQC Merkle checkpoint (`ed25519+ml-dsa-65`) on [`CivicSqlDb`] (SQLite or PostgreSQL)
/// if there are new entries in `audit_ledger` and appends an auditable JSONL line to `anchor_path`.
pub fn run_merkle_anchor_once_db(
    db: &CivicSqlDb,
    anchor_path: &Path,
    keypair: &HybridKeypair,
) -> StoreResult<Option<MerkleAnchorRecord>> {
    let anchor_ref = format!("jsonl:{}", anchor_path.display());
    let cp_res = if !db.is_postgres() {
        #[cfg(feature = "sqlite")]
        {
            db.with_sqlite_conn(|conn| {
                create_signed_checkpoint(conn, Some(&anchor_ref), Some(keypair), None)
            })
        }
        #[cfg(not(feature = "sqlite"))]
        {
            Err(StoreError::BadRequest(String::from(
                "Backend SQLite indisponível sem a feature 'sqlite'.",
            )))
        }
    } else {
        #[cfg(feature = "postgres")]
        {
            db.run_pg_blocking(|store| {
                let anchor_ref_owned = anchor_ref.clone();
                Box::pin(async move {
                    store
                        .create_signed_checkpoint(Some(&anchor_ref_owned), Some(keypair), None)
                        .await
                })
            })
        }
        #[cfg(not(feature = "postgres"))]
        {
            unreachable!("is_postgres() só é verdadeiro com feature postgres habilitada")
        }
    };
    let cp = match cp_res {
        Ok(cp) => cp,
        Err(StoreError::BadRequest(_)) => return Ok(None),
        Err(e) => return Err(e),
    };
    write_merkle_anchor_record(anchor_path, keypair, cp).map(Some)
}

/// Creates a PQC Merkle checkpoint (`ed25519+ml-dsa-65`) if there are new entries in `audit_ledger`
/// and appends an auditable JSONL line to `anchor_path` (path-based SQLite wrapper).
#[cfg(feature = "sqlite")]
pub fn run_merkle_anchor_once(
    db_path: &Path,
    anchor_path: &Path,
    keypair: &HybridKeypair,
) -> StoreResult<Option<MerkleAnchorRecord>> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    run_merkle_anchor_once_db(&db, anchor_path, keypair)
}

/// Reads the last `max_entries` valid anchors from the public JSONL file (if it exists).
pub fn read_merkle_anchors(anchor_path: &Path, max_entries: usize) -> Vec<MerkleAnchorRecord> {
    let Ok(raw) = fs::read_to_string(anchor_path) else {
        return Vec::new();
    };
    let mut parsed: Vec<MerkleAnchorRecord> = raw
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                None
            } else {
                serde_json::from_str::<MerkleAnchorRecord>(trimmed).ok()
            }
        })
        .collect();
    if parsed.len() > max_entries {
        parsed = parsed.split_off(parsed.len() - max_entries);
    }
    parsed
}

/// Starts internal periodic background jobs (disabled when `hours == 0`).
#[cfg(feature = "sqlite")]
pub fn spawn_background_jobs(
    db_path: PathBuf,
    keypair: Arc<HybridKeypair>,
    cfg: SchedulerConfig,
) -> Vec<tokio::task::JoinHandle<()>> {
    spawn_background_jobs_with_sync(db_path, keypair, cfg, None)
}

#[derive(Clone)]
pub struct S2SyncJobContext {
    pub node_id: String,
    pub ed_seed: [u8; 32],
    pub mtls: MtlsConfig,
    pub metrics: Arc<LockFreeMetrics>,
}

#[derive(Clone)]
pub struct FederationJobContext {
    pub mtls: MtlsConfig,
    pub client_cfg: FederationClientConfig,
    pub local_base_url: Option<String>,
    pub metrics: Arc<LockFreeMetrics>,
}

async fn read_ledger_head_from_store(oltp: &dyn CivicOltpStore) -> StoreResult<(String, u64)> {
    if let Some(cp) = oltp.latest_checkpoint().await? {
        let seq = u64::try_from(cp.seq_end.max(1)).unwrap_or(1);
        return Ok((cp.merkle_root, seq));
    }
    let ver = oltp.verify_full_chain().await?;
    let seq = u64::try_from(ver.checked_entries.max(1)).unwrap_or(1);
    Ok((ver.last_entry_hash, seq))
}

async fn read_ledger_head_from_db(db: &CivicSqlDb) -> StoreResult<(String, u64)> {
    if !db.is_postgres() {
        #[cfg(feature = "sqlite")]
        {
            let db_clone = db.clone();
            return tokio::task::spawn_blocking(move || {
                db_clone.with_sqlite_conn(|conn| {
                    if let Some(cp) = latest_checkpoint(conn)? {
                        let seq = u64::try_from(cp.seq_end.max(1)).unwrap_or(1);
                        return Ok((cp.merkle_root, seq));
                    }
                    let ver = verify_chain(conn)?;
                    let seq = u64::try_from(ver.checked_entries.max(1)).unwrap_or(1);
                    Ok((ver.last_entry_hash, seq))
                })
            })
            .await
            .map_err(|e| StoreError::BadRequest(format!("Erro ao ler ledger para FROST: {e}")))?;
        }
        #[cfg(not(feature = "sqlite"))]
        {
            return Err(StoreError::BadRequest(String::from(
                "Backend SQLite indisponível sem a feature 'sqlite'.",
            )));
        }
    }
    #[cfg(feature = "postgres")]
    {
        let pool = db.pg_pool().ok_or_else(|| {
            StoreError::BadRequest(String::from("Pool Postgres ausente em CivicSqlDb"))
        })?;
        let pg_store = capiba_store::postgres_adapter::PostgresCivicStore::from_pool(
            pool.clone(),
            db.is_read_only(),
        );
        return read_ledger_head_from_store(&pg_store).await;
    }
    #[cfg(not(feature = "postgres"))]
    {
        unreachable!("is_postgres() só é verdadeiro com feature postgres habilitada")
    }
}

/// Reads the current ledger head via [`CivicOltpStore`] and triggers a distributed FROST ceremony.
pub async fn run_distributed_frost_ceremony_once_store(
    client: &FederationHttpClient,
    oltp: &dyn CivicOltpStore,
    coordinator_url: &str,
    client_cfg: &FederationClientConfig,
    threshold: u16,
) -> StoreResult<DistributedFrostCeremonyOutcome> {
    let (merkle_root_hex, ledger_seq) = read_ledger_head_from_store(oltp).await?;
    let assembly_id_hex = hex::encode(capiba_core::sha256::sha256(
        format!(
            "capiba:assembly:v2|{}|{}|{}",
            coordinator_url, client_cfg.territory_scope, client_cfg.frost_epoch
        )
        .as_bytes(),
    ));
    client
        .run_distributed_frost_ceremony(&DistributedFrostCeremonyInput {
            coordinator_url: coordinator_url.to_owned(),
            peers: client_cfg.peers.clone(),
            epoch: client_cfg.frost_epoch,
            threshold,
            checkpoint_id: None,
            territory_scope: client_cfg.territory_scope.clone(),
            merkle_root_hex,
            ledger_seq,
            valid_ts: None,
            tx_ts: None,
            ceremony_id_hex: None,
            assembly_id_hex: Some(assembly_id_hex),
            ucan_cid_hex: None,
            attempt: None,
            verify_on_peers: true,
        })
        .await
}

/// Reads the current ledger head via [`CivicSqlDb`] (SQLite or PostgreSQL) and triggers a
/// distributed FROST `round1 -> round2 -> super-checkpoint` ceremony via [`FederationHttpClient`].
pub async fn run_distributed_frost_ceremony_once_db(
    client: &FederationHttpClient,
    db: &CivicSqlDb,
    coordinator_url: &str,
    client_cfg: &FederationClientConfig,
    threshold: u16,
) -> StoreResult<DistributedFrostCeremonyOutcome> {
    let (merkle_root_hex, ledger_seq) = read_ledger_head_from_db(db).await?;
    let assembly_id_hex = hex::encode(capiba_core::sha256::sha256(
        format!(
            "capiba:assembly:v2|{}|{}|{}",
            coordinator_url, client_cfg.territory_scope, client_cfg.frost_epoch
        )
        .as_bytes(),
    ));
    client
        .run_distributed_frost_ceremony(&DistributedFrostCeremonyInput {
            coordinator_url: coordinator_url.to_owned(),
            peers: client_cfg.peers.clone(),
            epoch: client_cfg.frost_epoch,
            threshold,
            checkpoint_id: None,
            territory_scope: client_cfg.territory_scope.clone(),
            merkle_root_hex,
            ledger_seq,
            valid_ts: None,
            tx_ts: None,
            ceremony_id_hex: None,
            assembly_id_hex: Some(assembly_id_hex),
            ucan_cid_hex: None,
            attempt: None,
            verify_on_peers: true,
        })
        .await
}

/// Reads the current SQLite ledger head (`latest_checkpoint` / `verify_chain`) and triggers a
/// distributed FROST `round1 -> round2 -> super-checkpoint` ceremony via [`FederationHttpClient`].
#[cfg(feature = "sqlite")]
pub async fn run_distributed_frost_ceremony_once(
    client: &FederationHttpClient,
    db_path: &Path,
    coordinator_url: &str,
    client_cfg: &FederationClientConfig,
    threshold: u16,
) -> StoreResult<DistributedFrostCeremonyOutcome> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    run_distributed_frost_ceremony_once_db(client, &db, coordinator_url, client_cfg, threshold)
        .await
}

/// Starts internal periodic background jobs + S2 synchronizer (periodic pull +
/// urgent push via `StoreCarryQueue`) when `s2_sync_interval_secs > 0`.
#[cfg(feature = "sqlite")]
pub fn spawn_background_jobs_with_sync(
    db_path: PathBuf,
    keypair: Arc<HybridKeypair>,
    cfg: SchedulerConfig,
    s2_ctx: Option<S2SyncJobContext>,
) -> Vec<tokio::task::JoinHandle<()>> {
    spawn_background_jobs_with_federation(db_path, keypair, cfg, s2_ctx, None)
}

/// Starts internal periodic jobs + S2 synchronizer + active FROST orchestrator and
/// solar/allostatic poller on [`CivicSqlDb`] and [`CivicOltpStore`] (SQLite or PostgreSQL).
pub fn spawn_background_jobs_with_store(
    db: CivicSqlDb,
    oltp: Arc<dyn CivicOltpStore>,
    db_path_hint: PathBuf,
    keypair: Arc<HybridKeypair>,
    cfg: SchedulerConfig,
    s2_ctx: Option<S2SyncJobContext>,
    fed_ctx: Option<FederationJobContext>,
) -> Vec<tokio::task::JoinHandle<()>> {
    static NEVER_SHUTDOWN: std::sync::OnceLock<tokio::sync::watch::Sender<bool>> =
        std::sync::OnceLock::new();
    let rx = NEVER_SHUTDOWN
        .get_or_init(|| tokio::sync::watch::channel(false).0)
        .subscribe();
    spawn_background_jobs_with_store_and_shutdown(
        db,
        oltp,
        db_path_hint,
        keypair,
        cfg,
        s2_ctx,
        fed_ctx,
        rx,
    )
}

/// Same as [`spawn_background_jobs_with_store`], accepting a cooperative shutdown `watch`
/// receiver so all background loops exit cleanly before WAL checkpoint / redb backup.
#[allow(clippy::too_many_arguments)]
pub fn spawn_background_jobs_with_store_and_shutdown(
    db: CivicSqlDb,
    oltp: Arc<dyn CivicOltpStore>,
    db_path_hint: PathBuf,
    keypair: Arc<HybridKeypair>,
    cfg: SchedulerConfig,
    s2_ctx: Option<S2SyncJobContext>,
    fed_ctx: Option<FederationJobContext>,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> Vec<tokio::task::JoinHandle<()>> {
    let mut handles = Vec::new();
    if !cfg.enabled {
        tracing::info!("Agendador interno desativado explicitamente via CAPIBA_SCHEDULER_ENABLED=false");
        return handles;
    }

    if cfg.etl_cron_hours > 0 {
        let db_etl = db.clone();
        let oltp_etl = Arc::clone(&oltp);
        let db_hint = db_path_hint.clone();
        let static_dir = if cfg.static_data_dir.as_os_str().is_empty() {
            PathBuf::from("data/static")
        } else {
            cfg.static_data_dir.clone()
        };
        let hours = cfg.etl_cron_hours;
        let mut job_shutdown = shutdown.clone();
        tracing::info!(
            interval_hours = hours,
            backend = oltp_etl.backend_kind().as_str(),
            "Agendador interno de ETL incremental habilitado"
        );
        handles.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(hours.saturating_mul(3600)));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await; // pula tick imediato no startup
            loop {
                if *job_shutdown.borrow() {
                    break;
                }
                tokio::select! {
                    _ = ticker.tick() => {}
                    changed = job_shutdown.changed() => {
                        if changed.is_err() || *job_shutdown.borrow() {
                            break;
                        }
                        continue;
                    }
                }
                let db_tick = db_etl.clone();
                let oltp_tick = Arc::clone(&oltp_etl);
                let hint_tick = db_hint.clone();
                let static_tick = static_dir.clone();
                match db_etl
                    .try_with_advisory_lock_async(PG_SCHEDULER_ETL_LOCK_KEY, || async move {
                        let alerts = oltp_tick.evaluate_qsa_risk_alerts(None).await?;
                        let notifs_cnt = oltp_tick.sync_notifications_for_territory(None).await?;
                        let lk_dir = default_lakehouse_dir(&hint_tick);
                        match sync_lakehouse_from_db(&db_tick, &static_tick, Some(&lk_dir)).await {
                            Ok(lk) => {
                                tracing::info!(
                                    qsa_alerts = alerts.len(),
                                    algedonic_notifications_added = notifs_cnt,
                                    lakehouse_silver = lk.silver_rows_written,
                                    lakehouse_vector = lk.vector_chunks_upserted,
                                    "Ciclo agendado de reavaliação QSA/notificações e Lakehouse concluído"
                                );
                            }
                            Err(e) => {
                                tracing::warn!(
                                    qsa_alerts = alerts.len(),
                                    algedonic_notifications_added = notifs_cnt,
                                    error = %e,
                                    "QSA/notificações concluídos, mas falhou sincronização Lakehouse agendada"
                                );
                            }
                        }
                        Ok(())
                    })
                    .await
                {
                    Ok(true) => {}
                    Ok(false) => {
                        tracing::debug!("Ciclo ETL ignorado nesta réplica (lock advisory mantido por outro pod)");
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "Erro no ciclo agendado de ETL incremental");
                    }
                }
            }
        }));
    }

    if cfg.merkle_anchor_hours > 0 {
        let db_anchor = db.clone();
        let oltp_anchor = Arc::clone(&oltp);
        let anchor_path = cfg.merkle_anchor_path;
        let hours = cfg.merkle_anchor_hours;
        let mut job_shutdown = shutdown.clone();
        tracing::info!(
            interval_hours = hours,
            anchor_path = %anchor_path.display(),
            backend = oltp_anchor.backend_kind().as_str(),
            "Agendador de âncora pública Merkle PQC habilitado"
        );
        handles.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(hours.saturating_mul(3600)));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await; // pula tick imediato no startup
            loop {
                if *job_shutdown.borrow() {
                    break;
                }
                tokio::select! {
                    _ = ticker.tick() => {}
                    changed = job_shutdown.changed() => {
                        if changed.is_err() || *job_shutdown.borrow() {
                            break;
                        }
                        continue;
                    }
                }
                let path_clone = anchor_path.clone();
                let kp_clone = Arc::clone(&keypair);
                let oltp_tick = Arc::clone(&oltp_anchor);
                match db_anchor
                    .try_with_advisory_lock_async(PG_SCHEDULER_MERKLE_LOCK_KEY, || async move {
                        match run_merkle_anchor_once_store(oltp_tick.as_ref(), &path_clone, kp_clone).await? {
                            Some(rec) => {
                                tracing::info!(
                                    checkpoint_id = rec.checkpoint_id,
                                    seq_end = rec.seq_end,
                                    merkle_root = %rec.merkle_root,
                                    "Âncora pública Merkle PQC gravada em JSONL"
                                );
                            }
                            None => {
                                tracing::info!("Âncora Merkle PQC: nenhuma nova entrada desde o último checkpoint");
                            }
                        }
                        Ok(())
                    })
                    .await
                {
                    Ok(true) => {}
                    Ok(false) => {
                        tracing::debug!("Âncora Merkle PQC ignorada nesta réplica (lock advisory mantido por outro pod)");
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "Erro ao gerar âncora Merkle PQC");
                    }
                }
            }
        }));
    }

    if cfg.s2_sync_interval_secs > 0
        && let Some(ctx) = s2_ctx
    {
        let interval_secs = cfg.s2_sync_interval_secs;
        let db_s2 = db.clone();
        let oltp_s2 = Arc::clone(&oltp);
        let mut job_shutdown = shutdown.clone();
        tracing::info!(
            interval_secs,
            node_id = %ctx.node_id,
            backend = oltp_s2.backend_kind().as_str(),
            "Sincronizador periódico S2 (pull + StoreCarryQueue push) habilitado"
        );
        handles.push(tokio::spawn(async move {
            let client = match build_federation_http_client(&ctx.mtls) {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(error = %e, "Falha ao construir cliente mTLS único do sincronizador S2");
                    return;
                }
            };
            let mut dtn_queue: StoreCarryQueue<FederationOutboxEvent> =
                StoreCarryQueue::new(256, 192).expect("valid StoreCarryQueue bounds");
            let mut retry_tracker = DtnRetryTracker::default();
            let node_hash = sha256_hex(ctx.node_id.as_bytes());
            let node_seed_byte = node_hash.as_bytes().first().copied().unwrap_or(0);
            let mut consecutive_failures: u32 = 0;
            let mut tick_idx: u64 = 0;
            loop {
                if *job_shutdown.borrow() {
                    break;
                }
                let jitter_ms = (u64::from(node_seed_byte)
                    .wrapping_mul(17)
                    .wrapping_add(tick_idx.wrapping_mul(37)))
                    % (interval_secs.clamp(1, 15) * 200);
                let backoff_mult = 1_u64 << consecutive_failures.min(2);
                let wait_secs = interval_secs.saturating_mul(backoff_mult).min(300);
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(wait_secs) + Duration::from_millis(jitter_ms)) => {}
                    changed = job_shutdown.changed() => {
                        if changed.is_err() || *job_shutdown.borrow() {
                            break;
                        }
                        continue;
                    }
                }
                tick_idx = tick_idx.wrapping_add(1);
                match run_s2_sync_cycle_with_client_and_retries(
                    &db_s2,
                    Some(oltp_s2.as_ref()),
                    &ctx.node_id,
                    ctx.ed_seed,
                    &client,
                    &ctx.metrics,
                    &mut dtn_queue,
                    Some(&mut retry_tracker),
                )
                .await
                {
                    Ok(stats) => {
                        consecutive_failures = 0;
                        if stats.pulled_events > 0 || stats.pushed_events > 0 {
                            tracing::info!(
                                pulled = stats.pulled_events,
                                pushed = stats.pushed_events,
                                equivocations = stats.equivocations_detected,
                                "Ciclo S2 concluído"
                            );
                        }
                    }
                    Err(e) => {
                        consecutive_failures = consecutive_failures.saturating_add(1);
                        tracing::warn!(
                            error = %e,
                            consecutive_failures,
                            "Erro no ciclo de sincronização S2"
                        );
                    }
                }
            }
        }));
    }

    if let Some(ctx) = fed_ctx {
        spawn_solar_poll_job(&ctx, &mut handles, shutdown.clone());
        spawn_frost_orchestrator_job_with_store(oltp, &ctx, &mut handles, shutdown);
    }

    handles
}

/// Starts internal periodic jobs + S2 synchronizer + active FROST orchestrator and
/// solar/allostatic poller when configured via environment variables (path-based SQLite wrapper).
#[cfg(feature = "sqlite")]
pub fn spawn_background_jobs_with_federation(
    db_path: PathBuf,
    keypair: Arc<HybridKeypair>,
    cfg: SchedulerConfig,
    s2_ctx: Option<S2SyncJobContext>,
    fed_ctx: Option<FederationJobContext>,
) -> Vec<tokio::task::JoinHandle<()>> {
    let db = match CivicSqlDb::open_sqlite(&db_path) {
        Ok(db) => db,
        Err(e) => {
            tracing::warn!(db = %db_path.display(), error = %e, "Falha ao abrir SQLite para agendador");
            return Vec::new();
        }
    };
    let oltp: Arc<dyn CivicOltpStore> = Arc::new(SqliteCivicStore::new(db_path.clone(), false));
    spawn_background_jobs_with_store(db, oltp, db_path, keypair, cfg, s2_ctx, fed_ctx)
}

fn spawn_solar_poll_job(
    ctx: &FederationJobContext,
    handles: &mut Vec<tokio::task::JoinHandle<()>>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    if ctx.client_cfg.solar_poll_interval_secs == 0 {
        return;
    }
    let Some(source) = ctx.client_cfg.solar_telemetry_source.clone() else {
        return;
    };
    let target_urls = ctx
        .client_cfg
        .resolved_solar_targets(ctx.local_base_url.as_deref());
    if target_urls.is_empty() {
        tracing::warn!(
            "CAPIBA_SOLAR_POLL_INTERVAL_SECS ativo, mas nenhum par alvo solar foi configurado"
        );
        return;
    }
    let client = match FederationHttpClient::new(&ctx.mtls) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "Falha ao inicializar cliente mTLS para poller solar");
            return;
        }
    };
    let interval_secs = ctx.client_cfg.solar_poll_interval_secs;
    let metrics = Arc::clone(&ctx.metrics);
    tracing::info!(
        interval_secs,
        targets = target_urls.len(),
        "Poller periódico do watchdog solar/alostático habilitado"
    );
    handles.push(tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;
        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                _ = ticker.tick() => {}
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                    continue;
                }
            }
            match client
                .run_solar_poll_cycle(&source, &target_urls, &metrics)
                .await
            {
                Ok(outcome) => {
                    tracing::info!(
                        submitted_peers = outcome.submitted_peers.len(),
                        voltage_scaled = outcome.sample.voltage_scaled,
                        soc_scaled = outcome.sample.soc_scaled,
                        bus_powered = outcome.sample.bus_powered,
                        "Ciclo de telemetria solar/alostática submetido"
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "Falha ao ler/submeter telemetria solar real"
                    );
                }
            }
        }
    }));
}

fn spawn_frost_orchestrator_job_with_store(
    oltp: Arc<dyn CivicOltpStore>,
    ctx: &FederationJobContext,
    handles: &mut Vec<tokio::task::JoinHandle<()>>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    if ctx.client_cfg.ceremony_interval_secs == 0 || ctx.client_cfg.peers.is_empty() {
        return;
    }
    let threshold = ctx.client_cfg.frost_threshold.unwrap_or(3);
    if threshold < 2 || ctx.client_cfg.peers.len() < usize::from(threshold) {
        tracing::warn!(
            threshold,
            peers = ctx.client_cfg.peers.len(),
            "Orquestrador FROST periódico desabilitado: quórum inválido para peers configurados"
        );
        return;
    }
    let Some(coord_url) = ctx
        .client_cfg
        .coordinator_url
        .clone()
        .or_else(|| ctx.local_base_url.clone())
        .or_else(|| ctx.client_cfg.peers.first().map(|p| p.base_url.clone()))
    else {
        return;
    };
    let client = match FederationHttpClient::new(&ctx.mtls) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "Falha ao inicializar cliente mTLS para orquestrador FROST");
            return;
        }
    };
    let interval_secs = ctx.client_cfg.ceremony_interval_secs;
    let client_cfg = ctx.client_cfg.clone();
    let metrics = Arc::clone(&ctx.metrics);
    tracing::info!(
        interval_secs,
        epoch = client_cfg.frost_epoch,
        threshold,
        peers = client_cfg.peers.len(),
        coordinator = %coord_url,
        backend = oltp.backend_kind().as_str(),
        "Orquestrador HTTP periódico de cerimônias FROST habilitado"
    );
    handles.push(tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;
        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                _ = ticker.tick() => {}
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                    continue;
                }
            }
            if metrics
                .solar_kappa_scale_millionths
                .load(std::sync::atomic::Ordering::Acquire)
                == 0
            {
                tracing::warn!(
                    "Orquestrador FROST periódico pausado por PreLvdShutdown solar (kappa=0)"
                );
                continue;
            }
            match run_distributed_frost_ceremony_once_store(
                &client,
                oltp.as_ref(),
                &coord_url,
                &client_cfg,
                threshold,
            )
            .await
            {
                Ok(res) => {
                    tracing::info!(
                        checkpoint_id = %res.finalized_envelope.checkpoint_id,
                        epoch = res.finalized_envelope.epoch,
                        attempt = res.finalized_envelope.attempt,
                        signers = ?res.finalized_envelope.participating_signers,
                        "Cerimônia FROST distribuída + SuperCheckpoint concluída"
                    );
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "Falha no ciclo agendado de cerimônia FROST distribuída"
                    );
                }
            }
        }
    }));
}

/// In-process atomic backup receipt for `capiba_custody.redb` and `merkle_anchors.jsonl`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CustodyAndAnchorsBackupReceipt {
    pub backed_up_at: String,
    pub custody_backup_path: PathBuf,
    pub custody_sha256_hex: String,
    pub control_active_seq: u64,
    pub control_total_sealed: u64,
    pub anchors_backup_path: Option<PathBuf>,
    pub anchors_sha256_hex: Option<String>,
}

fn atomic_copy_file(src: &Path, dst: &Path) -> StoreResult<String> {
    let bytes = fs::read(src).map_err(|e| {
        StoreError::BadRequest(format!("Falha ao ler arquivo para backup {}: {e}", src.display()))
    })?;
    let digest = sha256_hex(&bytes);
    if let Some(parent) = dst.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| {
            StoreError::BadRequest(format!(
                "Falha ao criar diretório de backup {}: {e}",
                parent.display()
            ))
        })?;
    }
    let tmp_name = format!(
        ".{}.tmp.{}",
        dst.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("backup"),
        std::process::id()
    );
    let tmp_path = dst.with_file_name(tmp_name);
    fs::write(&tmp_path, &bytes).map_err(|e| {
        StoreError::BadRequest(format!(
            "Falha ao gravar arquivo temporário de backup {}: {e}",
            tmp_path.display()
        ))
    })?;
    fs::rename(&tmp_path, dst).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        StoreError::BadRequest(format!(
            "Falha ao mover backup atômico para {}: {e}",
            dst.display()
        ))
    })?;
    Ok(digest)
}

/// Verifies and performs an atomic in-process snapshot of `redb` custody (under `Mutex<FederationRuntime>`)
/// via `CustodyLedger::snapshot_verified_to` and atomically copies `merkle_anchors.jsonl` to `backup_dir`.
pub fn backup_custody_and_anchors_once(
    federation: &Arc<Mutex<FederationRuntime>>,
    custody_path: &Path,
    anchor_path: &Path,
    backup_dir: &Path,
) -> StoreResult<CustodyAndAnchorsBackupReceipt> {
    fs::create_dir_all(backup_dir).map_err(|e| {
        StoreError::BadRequest(format!(
            "Falha ao criar diretório de backup {}: {e}",
            backup_dir.display()
        ))
    })?;

    let receipt = {
        let rt = federation
            .lock()
            .map_err(|_| StoreError::Crypto(String::from("Mutex da federação corrompido.")))?;
        let custody_filename = custody_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("capiba_custody.redb");
        let dest = backup_dir.join(custody_filename);
        rt.custody_ledger
            .snapshot_verified_to(&dest)
            .map_err(|e| federation_err_to_store(capiba_federation::FederationError::from(e)))?
    };

    let (anchors_backup_path, anchors_sha256_hex) = if anchor_path.is_file() {
        let anchor_filename = anchor_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("merkle_anchors.jsonl");
        let dest = backup_dir.join(anchor_filename);
        let digest = atomic_copy_file(anchor_path, &dest)?;
        (Some(dest), Some(digest))
    } else {
        (None, None)
    };

    Ok(CustodyAndAnchorsBackupReceipt {
        backed_up_at: utc_now_iso(),
        custody_backup_path: receipt.destination_path.into(),
        custody_sha256_hex: receipt.sha256_hex,
        control_active_seq: receipt.heads.control_active_seq,
        control_total_sealed: receipt.heads.control_total_sealed,
        anchors_backup_path,
        anchors_sha256_hex,
    })
}

/// Runs `PRAGMA optimize;` and `PRAGMA wal_checkpoint(TRUNCATE)` on graceful server shutdown
/// only when `!db.is_postgres()` (safe no-op on PostgreSQL).
pub fn checkpoint_wal_on_shutdown_db(db: &CivicSqlDb, label: Option<&Path>) {
    if db.is_postgres() {
        return;
    }
    match db.checkpoint_wal() {
        Ok(()) => tracing::info!(
            db = %label.map(|p| p.display().to_string()).unwrap_or_else(|| String::from("sqlite")),
            "PRAGMA optimize + wal_checkpoint(TRUNCATE) concluído com sucesso no shutdown"
        ),
        Err(e) => tracing::warn!(
            db = %label.map(|p| p.display().to_string()).unwrap_or_else(|| String::from("sqlite")),
            error = %e,
            "Falha ao executar PRAGMA optimize + wal_checkpoint(TRUNCATE) no shutdown"
        ),
    }
}

/// Runs `PRAGMA optimize;` and `PRAGMA wal_checkpoint(TRUNCATE)` on graceful server shutdown.
#[cfg(feature = "sqlite")]
pub fn checkpoint_wal_on_shutdown(db_path: &Path) {
    match CivicSqlDb::open_sqlite(db_path) {
        Ok(db) => checkpoint_wal_on_shutdown_db(&db, Some(db_path)),
        Err(e) => tracing::warn!(
            db = %db_path.display(),
            error = %e,
            "Não foi possível abrir SQLite para checkpoint WAL no shutdown"
        ),
    }
}
