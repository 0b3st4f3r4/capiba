#![forbid(unsafe_code)]

//! Agendador interno leve (ETL incremental sobre SQLite WAL + âncora periódica Merkle PQC)
//! e utilitário de `PRAGMA wal_checkpoint(TRUNCATE)` no graceful shutdown.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use capiba_core::sha256::sha256_hex;
use capiba_federation::LockFreeMetrics;
use capiba_stoch::crdt::StoreCarryQueue;
use capiba_store::capital_repo::evaluate_qsa_risk_alerts;
use capiba_store::db::open_connection;
use capiba_store::env_file::EnvSource;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::federation_sync_repo::FederationOutboxEvent;
use capiba_store::ledger_repo::{create_signed_checkpoint, latest_checkpoint, utc_now_iso, verify_chain};
use capiba_store::pqc::{HybridKeypair, HybridSignatureEnvelope};
use serde::{Deserialize, Serialize};

use crate::error::federation_err_to_store;
use crate::federation_client::{
    DistributedFrostCeremonyInput, DistributedFrostCeremonyOutcome, FederationClientConfig,
    FederationHttpClient,
};
use crate::mtls::MtlsConfig;
use crate::state::FederationRuntime;
use crate::sync::run_s2_sync_cycle;

pub const DEFAULT_MERKLE_ANCHOR_PATH: &str = "data/merkle_anchors.jsonl";

#[derive(Clone, Debug, Default)]
pub struct SchedulerConfig {
    pub etl_cron_hours: u64,
    pub merkle_anchor_hours: u64,
    pub merkle_anchor_path: PathBuf,
    pub backup_dir: Option<PathBuf>,
    pub s2_sync_interval_secs: u64,
}

impl SchedulerConfig {
    pub fn new_default() -> Self {
        Self {
            etl_cron_hours: 0,
            merkle_anchor_hours: 0,
            merkle_anchor_path: PathBuf::from(DEFAULT_MERKLE_ANCHOR_PATH),
            backup_dir: None,
            s2_sync_interval_secs: 0,
        }
    }
}

impl SchedulerConfig {
    pub fn from_env_source(env: &EnvSource) -> Self {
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

        Self {
            etl_cron_hours,
            merkle_anchor_hours,
            merkle_anchor_path,
            backup_dir,
            s2_sync_interval_secs,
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

/// Cria um checkpoint Merkle PQC (`ed25519+ml-dsa-65`) caso existam novas entradas no `audit_ledger`
/// e anexa uma linha JSONL auditável em `anchor_path`.
pub fn run_merkle_anchor_once(
    db_path: &Path,
    anchor_path: &Path,
    keypair: &HybridKeypair,
) -> StoreResult<Option<MerkleAnchorRecord>> {
    let conn = open_connection(db_path)?;
    let anchor_ref = format!("jsonl:{}", anchor_path.display());
    let cp = match create_signed_checkpoint(&conn, Some(&anchor_ref), Some(keypair), None) {
        Ok(cp) => cp,
        Err(StoreError::BadRequest(_)) => return Ok(None),
        Err(e) => return Err(e),
    };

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

    Ok(Some(record))
}

/// Lê as últimas `max_entries` âncoras válidas do arquivo JSONL público (se existir).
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

/// Inicia os jobs periódicos internos em background (desabilitados quando `hours == 0`).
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

/// Lê a cabeça atual do ledger SQLite (`latest_checkpoint` / `verify_chain`) e dispara uma
/// cerimônia distribuída FROST `round1 -> round2 -> super-checkpoint` via [`FederationHttpClient`].
pub async fn run_distributed_frost_ceremony_once(
    client: &FederationHttpClient,
    db_path: &Path,
    coordinator_url: &str,
    client_cfg: &FederationClientConfig,
    threshold: u16,
) -> StoreResult<DistributedFrostCeremonyOutcome> {
    let db_clone = db_path.to_path_buf();
    let (merkle_root_hex, ledger_seq) = tokio::task::spawn_blocking(move || {
        let conn = open_connection(&db_clone)?;
        if let Some(cp) = latest_checkpoint(&conn)? {
            let seq = u64::try_from(cp.seq_end.max(1)).unwrap_or(1);
            return Ok::<_, StoreError>((cp.merkle_root, seq));
        }
        let ver = verify_chain(&conn)?;
        let seq = u64::try_from(ver.checked_entries.max(1)).unwrap_or(1);
        Ok::<_, StoreError>((ver.last_entry_hash, seq))
    })
    .await
    .map_err(|e| StoreError::BadRequest(format!("Erro ao ler ledger para FROST: {e}")))??;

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
            assembly_id_hex: None,
            ucan_cid_hex: None,
            attempt: None,
            verify_on_peers: true,
        })
        .await
}

/// Inicia os jobs periódicos internos em background + sincronizador S2 (pull periódico +
/// push urgente via `StoreCarryQueue`) quando `s2_sync_interval_secs > 0`.
pub fn spawn_background_jobs_with_sync(
    db_path: PathBuf,
    keypair: Arc<HybridKeypair>,
    cfg: SchedulerConfig,
    s2_ctx: Option<S2SyncJobContext>,
) -> Vec<tokio::task::JoinHandle<()>> {
    spawn_background_jobs_with_federation(db_path, keypair, cfg, s2_ctx, None)
}

/// Inicia os jobs periódicos internos + sincronizador S2 + orquestrador ativo FROST e poller
/// solar/alostático quando configurados via variáveis de ambiente.
pub fn spawn_background_jobs_with_federation(
    db_path: PathBuf,
    keypair: Arc<HybridKeypair>,
    cfg: SchedulerConfig,
    s2_ctx: Option<S2SyncJobContext>,
    fed_ctx: Option<FederationJobContext>,
) -> Vec<tokio::task::JoinHandle<()>> {
    let mut handles = Vec::new();

    if cfg.etl_cron_hours > 0 {
        let db = db_path.clone();
        let hours = cfg.etl_cron_hours;
        tracing::info!(
            interval_hours = hours,
            db = %db.display(),
            "Agendador interno de ETL incremental habilitado"
        );
        handles.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(hours.saturating_mul(3600)));
            ticker.tick().await; // pula tick imediato no startup
            loop {
                ticker.tick().await;
                let db_clone = db.clone();
                match tokio::task::spawn_blocking(move || -> StoreResult<(usize, usize)> {
                    let conn = open_connection(&db_clone)?;
                    let alerts = evaluate_qsa_risk_alerts(&conn, None)?;
                    let notifs = capiba_store::notifications_repo::sync_notifications_from_data(&conn, None)?;
                    Ok((alerts.len(), notifs))
                })
                .await
                {
                    Ok(Ok((alerts_cnt, notifs_cnt))) => {
                        let static_dir = capiba_store::env_file::get_env_var("CAPIBA_STATIC_DATA_DIR")
                            .map(PathBuf::from)
                            .unwrap_or_else(|| PathBuf::from("data/static"));
                        match capiba_etl::lakehouse_sync::sync_lakehouse(&db, &static_dir, None).await {
                            Ok(lk) => {
                                tracing::info!(
                                    qsa_alerts = alerts_cnt,
                                    algedonic_notifications_added = notifs_cnt,
                                    lakehouse_silver = lk.silver_rows_written,
                                    lakehouse_vector = lk.vector_chunks_upserted,
                                    "Ciclo agendado de reavaliação QSA/WAL e Lakehouse concluído"
                                );
                            }
                            Err(e) => {
                                tracing::warn!(
                                    qsa_alerts = alerts_cnt,
                                    algedonic_notifications_added = notifs_cnt,
                                    error = %e,
                                    "QSA/WAL concluído, mas falhou sincronização Lakehouse agendada"
                                );
                            }
                        }
                    }
                    Ok(Err(e)) => {
                        tracing::warn!(error = %e, "Erro no ciclo agendado de ETL incremental");
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "Falha de task no agendador de ETL");
                    }
                }
            }
        }));
    }

    if cfg.merkle_anchor_hours > 0 {
        let db = db_path.clone();
        let anchor_path = cfg.merkle_anchor_path;
        let hours = cfg.merkle_anchor_hours;
        tracing::info!(
            interval_hours = hours,
            anchor_path = %anchor_path.display(),
            "Agendador de âncora pública Merkle PQC habilitado"
        );
        handles.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(hours.saturating_mul(3600)));
            ticker.tick().await; // pula tick imediato no startup
            loop {
                ticker.tick().await;
                let db_clone = db.clone();
                let path_clone = anchor_path.clone();
                let kp_clone = Arc::clone(&keypair);
                match tokio::task::spawn_blocking(move || {
                    run_merkle_anchor_once(&db_clone, &path_clone, &kp_clone)
                })
                .await
                {
                    Ok(Ok(Some(rec))) => {
                        tracing::info!(
                            checkpoint_id = rec.checkpoint_id,
                            seq_end = rec.seq_end,
                            merkle_root = %rec.merkle_root,
                            "Âncora pública Merkle PQC gravada em JSONL"
                        );
                    }
                    Ok(Ok(None)) => {
                        tracing::info!("Âncora Merkle PQC: nenhuma nova entrada desde o último checkpoint");
                    }
                    Ok(Err(e)) => {
                        tracing::warn!(error = %e, "Erro ao gerar âncora Merkle PQC");
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "Falha de task no agendador de âncora Merkle");
                    }
                }
            }
        }));
    }

    if cfg.s2_sync_interval_secs > 0
        && let Some(ctx) = s2_ctx
    {
        let interval_secs = cfg.s2_sync_interval_secs;
        let db = db_path.clone();
        tracing::info!(
            interval_secs,
            node_id = %ctx.node_id,
            "Sincronizador periódico S2 (pull + StoreCarryQueue push) habilitado"
        );
        handles.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
            ticker.tick().await;
            let mut dtn_queue: StoreCarryQueue<FederationOutboxEvent> =
                StoreCarryQueue::new(256, 192).expect("valid StoreCarryQueue bounds");
            loop {
                ticker.tick().await;
                match run_s2_sync_cycle(
                    &db,
                    &ctx.node_id,
                    ctx.ed_seed,
                    &ctx.mtls,
                    &ctx.metrics,
                    &mut dtn_queue,
                )
                .await
                {
                    Ok(stats) if stats.pulled_events > 0 || stats.pushed_events > 0 => {
                        tracing::info!(
                            pulled = stats.pulled_events,
                            pushed = stats.pushed_events,
                            equivocations = stats.equivocations_detected,
                            "Ciclo S2 concluído"
                        );
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, "Erro no ciclo de sincronização S2");
                    }
                }
            }
        }));
    }

    if let Some(ctx) = fed_ctx {
        spawn_solar_poll_job(&ctx, &mut handles);
        spawn_frost_orchestrator_job(&db_path, &ctx, &mut handles);
    }

    handles
}

fn spawn_solar_poll_job(
    ctx: &FederationJobContext,
    handles: &mut Vec<tokio::task::JoinHandle<()>>,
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
        ticker.tick().await;
        loop {
            ticker.tick().await;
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

fn spawn_frost_orchestrator_job(
    db_path: &Path,
    ctx: &FederationJobContext,
    handles: &mut Vec<tokio::task::JoinHandle<()>>,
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
    let db = db_path.to_path_buf();
    tracing::info!(
        interval_secs,
        epoch = client_cfg.frost_epoch,
        threshold,
        peers = client_cfg.peers.len(),
        coordinator = %coord_url,
        "Orquestrador HTTP periódico de cerimônias FROST habilitado"
    );
    handles.push(tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
        ticker.tick().await;
        loop {
            ticker.tick().await;
            match run_distributed_frost_ceremony_once(
                &client,
                &db,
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

/// Recibo de backup atômico in-process de `capiba_custody.redb` e `merkle_anchors.jsonl`.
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

/// Verifica e realiza snapshot atômico in-process da custódia `redb` (sob o `Mutex<FederationRuntime>`)
/// via `CustodyLedger::snapshot_verified_to` e copia `merkle_anchors.jsonl` atomicamente para `backup_dir`.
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

/// Executa `PRAGMA optimize;` e `PRAGMA wal_checkpoint(TRUNCATE)` no encerramento gracioso do servidor.
pub fn checkpoint_wal_on_shutdown(db_path: &Path) {
    match open_connection(db_path) {
        Ok(conn) => {
            match conn.execute_batch("PRAGMA optimize; PRAGMA wal_checkpoint(TRUNCATE);") {
                Ok(()) => tracing::info!(
                    db = %db_path.display(),
                    "PRAGMA optimize + wal_checkpoint(TRUNCATE) concluído com sucesso no shutdown"
                ),
                Err(e) => tracing::warn!(
                    db = %db_path.display(),
                    error = %e,
                    "Falha ao executar PRAGMA optimize + wal_checkpoint(TRUNCATE) no shutdown"
                ),
            }
        }
        Err(e) => tracing::warn!(
            db = %db_path.display(),
            error = %e,
            "Não foi possível abrir SQLite para checkpoint WAL no shutdown"
        ),
    }
}
