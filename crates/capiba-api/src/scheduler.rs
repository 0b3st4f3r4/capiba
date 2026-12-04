#![forbid(unsafe_code)]

//! Agendador interno leve (ETL incremental sobre SQLite WAL + âncora periódica Merkle PQC)
//! e utilitário de `PRAGMA wal_checkpoint(TRUNCATE)` no graceful shutdown.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use capiba_store::capital_repo::evaluate_qsa_risk_alerts;
use capiba_store::db::open_connection;
use capiba_store::env_file::EnvSource;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::{create_signed_checkpoint, utc_now_iso};
use capiba_store::pqc::{HybridKeypair, HybridSignatureEnvelope};
use serde::{Deserialize, Serialize};

pub const DEFAULT_MERKLE_ANCHOR_PATH: &str = "data/merkle_anchors.jsonl";

#[derive(Clone, Debug)]
pub struct SchedulerConfig {
    pub etl_cron_hours: u64,
    pub merkle_anchor_hours: u64,
    pub merkle_anchor_path: PathBuf,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            etl_cron_hours: 0,
            merkle_anchor_hours: 0,
            merkle_anchor_path: PathBuf::from(DEFAULT_MERKLE_ANCHOR_PATH),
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

        Self {
            etl_cron_hours,
            merkle_anchor_hours,
            merkle_anchor_path,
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
                        tracing::info!(
                            qsa_alerts = alerts_cnt,
                            algedonic_notifications_added = notifs_cnt,
                            "Ciclo agendado de reavaliação QSA/WAL concluído"
                        );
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
        let db = db_path;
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

    handles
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
