//! Persistence for append-only `audit_ledger` and Merkle checkpoints with hybrid PQC signatures.

use std::collections::BTreeMap;

use capiba_core::ledger::{
    ChainVerification, GENESIS_HASH, LedgerRecord, compute_entry_hash, compute_merkle_root,
    verify_records_from,
};
use capiba_core::sha256::sha256_hex;
use chrono::Utc;
#[cfg(feature = "sqlite")]
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{StoreError, StoreResult};
use crate::pqc::{
    HYBRID_SIGNATURE_SCHEME, HybridKeypair, HybridSignatureEnvelope, PQC_KEY_EPOCH_EVENT_TYPE,
    PqcKeyEpoch, verify_with_key_epochs,
};
use crate::sql_db::{CivicSqlDb, SqlExec, SqlParam};
#[cfg(feature = "sqlite")]
use crate::sql_db::SqliteConnRef;

const PG_LEDGER_XACT_LOCK_KEY: i64 = 7_242_001;
const PG_FROST_NONCE_XACT_LOCK_KEY: i64 = 7_242_002;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MerkleAnchorLogOut {
    pub id: i64,
    pub checkpoint_id: i64,
    pub seq_start: i64,
    pub seq_end: i64,
    pub entry_count: i64,
    pub merkle_root: String,
    pub last_entry_hash: String,
    pub anchor_backend: String,
    pub external_anchor_ref: Option<String>,
    pub signature_scheme: Option<String>,
    pub signature_hex: Option<String>,
    pub payload_json: String,
    pub created_at: String,
}

fn ha_table_exists(tx: &impl SqlExec, table_name: &str) -> StoreResult<bool> {
    if tx.is_postgres() {
        return Ok(true);
    }
    Ok(tx
        .query_opt(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1 LIMIT 1",
            &[SqlParam::from(table_name)],
        )?
        .is_some())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerEntryOut {
    pub seq: i64,
    pub event_type: String,
    pub entity_id: String,
    pub payload_json: String,
    pub payload_hash: String,
    pub prev_hash: String,
    pub entry_hash: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncrementalLedgerVerification {
    pub valid: bool,
    pub checked_entries: usize,
    pub delta_checked_entries: usize,
    pub last_entry_hash: String,
    pub error: Option<String>,
    pub checkpoint_seq_end: Option<i64>,
    pub verify_mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckpointProofBundle {
    pub checkpoint: LedgerCheckpointOut,
    pub leaf_hashes: Vec<String>,
    pub entries: Vec<LedgerEntryOut>,
    pub merkle_root_matches: bool,
    pub chain_valid: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerCheckpointOut {
    pub id: i64,
    pub seq_start: i64,
    pub seq_end: i64,
    pub entry_count: i64,
    pub merkle_root: String,
    pub last_entry_hash: String,
    pub external_anchor_ref: Option<String>,
    pub signature_scheme: Option<String>,
    pub signature_hex: Option<String>,
    pub created_at: String,
}

pub fn utc_now_iso() -> String {
    Utc::now().format("%Y-%m-%dT%H:%M:%S+00:00").to_string()
}

/// Serializes any JSON value with recursively sorted keys and no superfluous whitespace.
pub fn canonical_json(value: &Value) -> String {
    fn sort_value(v: &Value) -> Value {
        match v {
            Value::Object(map) => {
                let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
                for (k, val) in map {
                    sorted.insert(k.clone(), sort_value(val));
                }
                let mut out = serde_json::Map::new();
                for (k, val) in sorted {
                    out.insert(k, val);
                }
                Value::Object(out)
            }
            Value::Array(arr) => Value::Array(arr.iter().map(sort_value).collect()),
            other => other.clone(),
        }
    }
    serde_json::to_string(&sort_value(value)).unwrap_or_else(|_| String::from("{}"))
}

pub fn append_event_tx(
    tx: &impl SqlExec,
    event_type: &str,
    entity_id: &str,
    payload: &Value,
    created_at: Option<&str>,
) -> StoreResult<LedgerEntryOut> {
    if tx.is_postgres() {
        let _ = tx.query_opt(
            "SELECT pg_advisory_xact_lock(?1)",
            &[SqlParam::from(PG_LEDGER_XACT_LOCK_KEY)],
        )?;
    }

    let ts = created_at.map(String::from).unwrap_or_else(utc_now_iso);
    let payload_str = canonical_json(payload);
    let payload_hash = sha256_hex(payload_str.as_bytes());

    let last = tx
        .query_opt(
            "SELECT seq, entry_hash FROM audit_ledger ORDER BY seq DESC LIMIT 1",
            &[],
        )?
        .map(|r| Ok::<_, StoreError>((r.get_i64(0)?, r.get_string(1)?)))
        .transpose()?;

    let (next_seq, prev_hash) = match last {
        None => (1, String::from(GENESIS_HASH)),
        Some((seq, hash)) => (seq + 1, hash),
    };

    let entry_hash = compute_entry_hash(
        next_seq,
        event_type,
        entity_id,
        &payload_hash,
        &prev_hash,
        &ts,
    );

    tx.execute(
        "INSERT INTO audit_ledger (
            seq, event_type, entity_id, payload_json,
            payload_hash, prev_hash, entry_hash, created_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        &[
            SqlParam::from(next_seq),
            SqlParam::from(event_type),
            SqlParam::from(entity_id),
            SqlParam::from(&payload_str),
            SqlParam::from(&payload_hash),
            SqlParam::from(&prev_hash),
            SqlParam::from(&entry_hash),
            SqlParam::from(&ts),
        ],
    )?;

    Ok(LedgerEntryOut {
        seq: next_seq,
        event_type: String::from(event_type),
        entity_id: String::from(entity_id),
        payload_json: payload_str,
        payload_hash,
        prev_hash,
        entry_hash,
        created_at: ts,
    })
}

pub fn append_event_db(
    db: &CivicSqlDb,
    event_type: &str,
    entity_id: &str,
    payload: &Value,
    created_at: Option<&str>,
) -> StoreResult<LedgerEntryOut> {
    db.in_transaction(|tx| append_event_tx(tx, event_type, entity_id, payload, created_at))
}

#[cfg(feature = "sqlite")]
pub fn append_event(
    conn: &Connection,
    event_type: &str,
    entity_id: &str,
    payload: &Value,
    created_at: Option<&str>,
) -> StoreResult<LedgerEntryOut> {
    append_event_tx(
        &SqliteConnRef(conn),
        event_type,
        entity_id,
        payload,
        created_at,
    )
}

pub fn verify_chain_db(db: &impl SqlExec) -> StoreResult<ChainVerification> {
    const PAGE_SIZE: i64 = 5_000;
    let mut last_seq: i64 = 0;
    let mut expected_seq: i64 = 1;
    let mut expected_prev = String::from(GENESIS_HASH);
    let mut total_checked: usize = 0;

    loop {
        let rows = db.query_rows(
            "SELECT seq, event_type, entity_id, payload_json,
                    payload_hash, prev_hash, entry_hash, created_at
             FROM audit_ledger
             WHERE seq > ?1
             ORDER BY seq ASC
             LIMIT ?2",
            &[SqlParam::from(last_seq), SqlParam::from(PAGE_SIZE)],
        )?;
        if rows.is_empty() {
            break;
        }
        let records = rows
            .iter()
            .map(|r| {
                Ok(LedgerRecord {
                    seq: r.get_i64(0)?,
                    event_type: r.get_string(1)?,
                    entity_id: r.get_string(2)?,
                    payload_json: r.get_string(3)?,
                    payload_hash: r.get_string(4)?,
                    prev_hash: r.get_string(5)?,
                    entry_hash: r.get_string(6)?,
                    created_at: r.get_string(7)?,
                })
            })
            .collect::<StoreResult<Vec<_>>>()?;

        let page_len = records.len();
        let page_ver = verify_records_from(&records, expected_seq, &expected_prev);
        if !page_ver.valid {
            return Ok(ChainVerification {
                valid: false,
                checked_entries: total_checked + page_ver.checked_entries,
                last_entry_hash: page_ver.last_entry_hash,
                error: page_ver.error,
            });
        }
        total_checked += page_ver.checked_entries;
        expected_seq += page_ver.checked_entries as i64;
        expected_prev = page_ver.last_entry_hash;
        last_seq = records.last().map(|r| r.seq).unwrap_or(last_seq);

        if (page_len as i64) < PAGE_SIZE {
            break;
        }
    }

    Ok(ChainVerification {
        valid: true,
        checked_entries: total_checked,
        last_entry_hash: expected_prev,
        error: None,
    })
}

#[cfg(feature = "sqlite")]
pub fn verify_chain(conn: &Connection) -> StoreResult<ChainVerification> {
    verify_chain_db(&SqliteConnRef(conn))
}

pub fn create_signed_checkpoint_tx(
    tx: &impl SqlExec,
    external_anchor_ref: Option<&str>,
    keypair: Option<&HybridKeypair>,
    created_at: Option<&str>,
) -> StoreResult<LedgerCheckpointOut> {
    if tx.is_postgres() {
        let _ = tx.query_opt(
            "SELECT pg_advisory_xact_lock(?1)",
            &[SqlParam::from(PG_LEDGER_XACT_LOCK_KEY)],
        )?;
    }

    let last_end: Option<i64> = tx
        .query_opt("SELECT MAX(seq_end) FROM ledger_checkpoints", &[])?
        .and_then(|r| r.get_opt_i64(0).ok().flatten());
    let seq_start = last_end.map(|v| v + 1).unwrap_or(1);

    let ledger_rows = tx.query_rows(
        "SELECT seq, entry_hash FROM audit_ledger WHERE seq >= ?1 ORDER BY seq ASC",
        &[SqlParam::from(seq_start)],
    )?;
    let rows = ledger_rows
        .iter()
        .map(|r| Ok((r.get_i64(0)?, r.get_string(1)?)))
        .collect::<StoreResult<Vec<(i64, String)>>>()?;

    if rows.is_empty() {
        return Err(StoreError::BadRequest(String::from(
            "Nenhuma nova entrada no ledger para gerar checkpoint.",
        )));
    }

    let actual_start = rows[0].0;
    let actual_end = rows[rows.len() - 1].0;
    let hashes: Vec<String> = rows.into_iter().map(|(_, h)| h).collect();
    let merkle_root = compute_merkle_root(&hashes).ok_or_else(|| {
        StoreError::BadRequest(String::from("Falha ao calcular Merkle root."))
    })?;
    let last_entry_hash = hashes[hashes.len() - 1].clone();
    let entry_count = hashes.len() as i64;
    let ts = created_at.map(String::from).unwrap_or_else(utc_now_iso);

    let (sig_scheme, sig_hex) = if let Some(kp) = keypair {
        let sign_msg = format!(
            "checkpoint|{actual_start}|{actual_end}|{merkle_root}|{last_entry_hash}|{ts}"
        );
        let env = kp.sign(sign_msg.as_bytes())?;
        (Some(env.signature_scheme), Some(env.combined_signature_hex))
    } else {
        (None, None)
    };

    let inserted = tx
        .query_opt(
            "INSERT INTO ledger_checkpoints (
                seq_start, seq_end, entry_count, merkle_root, last_entry_hash,
                external_anchor_ref, signature_scheme, signature_hex, created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
            RETURNING id",
            &[
                SqlParam::from(actual_start),
                SqlParam::from(actual_end),
                SqlParam::from(entry_count),
                SqlParam::from(&merkle_root),
                SqlParam::from(&last_entry_hash),
                SqlParam::from(external_anchor_ref),
                SqlParam::from(sig_scheme.as_deref()),
                SqlParam::from(sig_hex.as_deref()),
                SqlParam::from(&ts),
            ],
        )?
        .ok_or_else(|| {
            StoreError::BadRequest(String::from("Falha ao inserir checkpoint do ledger."))
        })?;
    let id = inserted.get_i64(0)?;
    let cp = LedgerCheckpointOut {
        id,
        seq_start: actual_start,
        seq_end: actual_end,
        entry_count,
        merkle_root,
        last_entry_hash,
        external_anchor_ref: external_anchor_ref.map(String::from),
        signature_scheme: sig_scheme,
        signature_hex: sig_hex,
        created_at: ts,
    };

    if ha_table_exists(tx, "merkle_anchors_log")? {
        let backend_label = if tx.is_postgres() { "postgres" } else { "sqlite" };
        let payload_str = serde_json::json!({
            "checkpoint_id": cp.id,
            "seq_start": cp.seq_start,
            "seq_end": cp.seq_end,
            "entry_count": cp.entry_count,
            "merkle_root": cp.merkle_root,
            "last_entry_hash": cp.last_entry_hash,
            "anchor_backend": backend_label,
            "external_anchor_ref": cp.external_anchor_ref,
        })
        .to_string();
        tx.execute(
            "INSERT INTO merkle_anchors_log (
                checkpoint_id, seq_start, seq_end, entry_count, merkle_root, last_entry_hash,
                anchor_backend, external_anchor_ref, signature_scheme, signature_hex,
                payload_json, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT (checkpoint_id) DO NOTHING",
            &[
                SqlParam::from(cp.id),
                SqlParam::from(cp.seq_start),
                SqlParam::from(cp.seq_end),
                SqlParam::from(cp.entry_count),
                SqlParam::from(&cp.merkle_root),
                SqlParam::from(&cp.last_entry_hash),
                SqlParam::from(backend_label),
                SqlParam::from(cp.external_anchor_ref.as_deref()),
                SqlParam::from(cp.signature_scheme.as_deref()),
                SqlParam::from(cp.signature_hex.as_deref()),
                SqlParam::from(&payload_str),
                SqlParam::from(&cp.created_at),
            ],
        )?;
    }

    Ok(cp)
}

pub fn create_signed_checkpoint_db(
    db: &CivicSqlDb,
    external_anchor_ref: Option<&str>,
    keypair: Option<&HybridKeypair>,
    created_at: Option<&str>,
) -> StoreResult<LedgerCheckpointOut> {
    db.in_transaction(|tx| {
        create_signed_checkpoint_tx(tx, external_anchor_ref, keypair, created_at)
    })
}

#[cfg(feature = "sqlite")]
pub fn create_signed_checkpoint(
    conn: &Connection,
    external_anchor_ref: Option<&str>,
    keypair: Option<&HybridKeypair>,
    created_at: Option<&str>,
) -> StoreResult<LedgerCheckpointOut> {
    create_signed_checkpoint_tx(
        &SqliteConnRef(conn),
        external_anchor_ref,
        keypair,
        created_at,
    )
}

#[cfg(feature = "sqlite")]
pub fn latest_checkpoint(conn: &Connection) -> StoreResult<Option<LedgerCheckpointOut>> {
    let row = conn
        .query_row(
            "SELECT id, seq_start, seq_end, entry_count, merkle_root, last_entry_hash,
                    external_anchor_ref, signature_scheme, signature_hex, created_at
             FROM ledger_checkpoints
             ORDER BY id DESC LIMIT 1",
            [],
            |r| {
                Ok(LedgerCheckpointOut {
                    id: r.get(0)?,
                    seq_start: r.get(1)?,
                    seq_end: r.get(2)?,
                    entry_count: r.get(3)?,
                    merkle_root: r.get(4)?,
                    last_entry_hash: r.get(5)?,
                    external_anchor_ref: r.get(6)?,
                    signature_scheme: r.get(7)?,
                    signature_hex: r.get(8)?,
                    created_at: r.get(9)?,
                })
            },
        )
        .optional()?;
    Ok(row)
}

/// Verifies only the delta of `audit_ledger` since the last signed checkpoint,
/// avoiding synchronous O(N) scans on healthchecks and mutations.
#[cfg(feature = "sqlite")]
pub fn verify_chain_incremental(conn: &Connection) -> StoreResult<IncrementalLedgerVerification> {
    let Some(cp) = latest_checkpoint(conn)? else {
        let ver = verify_chain(conn)?;
        return Ok(IncrementalLedgerVerification {
            valid: ver.valid,
            checked_entries: ver.checked_entries,
            delta_checked_entries: ver.checked_entries,
            last_entry_hash: ver.last_entry_hash,
            error: ver.error,
            checkpoint_seq_end: None,
            verify_mode: String::from("full"),
        });
    };

    let cp_hash_in_ledger: Option<String> = conn
        .query_row(
            "SELECT entry_hash FROM audit_ledger WHERE seq = ?1",
            [cp.seq_end],
            |r| r.get(0),
        )
        .optional()?;

    let Some(actual_cp_hash) = cp_hash_in_ledger else {
        return Ok(IncrementalLedgerVerification {
            valid: false,
            checked_entries: 0,
            delta_checked_entries: 0,
            last_entry_hash: String::from(GENESIS_HASH),
            error: Some(format!(
                "Checkpoint #{} aponta para seq_end={} ausente no audit_ledger.",
                cp.id, cp.seq_end
            )),
            checkpoint_seq_end: Some(cp.seq_end),
            verify_mode: String::from("incremental"),
        });
    };

    if actual_cp_hash != cp.last_entry_hash {
        return Ok(IncrementalLedgerVerification {
            valid: false,
            checked_entries: usize::try_from(cp.seq_end.max(0)).unwrap_or(0),
            delta_checked_entries: 0,
            last_entry_hash: actual_cp_hash,
            error: Some(format!(
                "Divergência no checkpoint #{} (seq_end={}): last_entry_hash não confere.",
                cp.id, cp.seq_end
            )),
            checkpoint_seq_end: Some(cp.seq_end),
            verify_mode: String::from("incremental"),
        });
    }

    let mut stmt = conn.prepare(
        "SELECT seq, event_type, entity_id, payload_json,
                payload_hash, prev_hash, entry_hash, created_at
         FROM audit_ledger
         WHERE seq > ?1
         ORDER BY seq ASC",
    )?;
    let delta: Vec<LedgerRecord> = stmt
        .query_map([cp.seq_end], |r| {
            Ok(LedgerRecord {
                seq: r.get(0)?,
                event_type: r.get(1)?,
                entity_id: r.get(2)?,
                payload_json: r.get(3)?,
                payload_hash: r.get(4)?,
                prev_hash: r.get(5)?,
                entry_hash: r.get(6)?,
                created_at: r.get(7)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let base_count = usize::try_from(cp.seq_end.max(0)).unwrap_or(0);
    if delta.is_empty() {
        return Ok(IncrementalLedgerVerification {
            valid: true,
            checked_entries: base_count,
            delta_checked_entries: 0,
            last_entry_hash: cp.last_entry_hash,
            error: None,
            checkpoint_seq_end: Some(cp.seq_end),
            verify_mode: String::from("incremental"),
        });
    }

    let delta_ver = verify_records_from(&delta, cp.seq_end + 1, &cp.last_entry_hash);
    Ok(IncrementalLedgerVerification {
        valid: delta_ver.valid,
        checked_entries: base_count.saturating_add(delta_ver.checked_entries),
        delta_checked_entries: delta_ver.checked_entries,
        last_entry_hash: delta_ver.last_entry_hash,
        error: delta_ver.error,
        checkpoint_seq_end: Some(cp.seq_end),
        verify_mode: String::from("incremental"),
    })
}

/// Verifies the post-quantum hybrid signature (`ed25519+ml-dsa-65`) of a Merkle checkpoint
/// against the active in-memory keypair (`None` when unsigned internally or using an external scheme).
#[must_use]
pub fn verify_checkpoint_hybrid_sig(
    cp: &LedgerCheckpointOut,
    keypair: &HybridKeypair,
) -> Option<bool> {
    verify_checkpoint_hybrid_sig_with_epochs(cp, keypair, &[])
}

/// Verifies a Merkle checkpoint's hybrid PQC signature using the active keypair and any
/// historical `PqcKeyEpoch` entries recorded in `audit_ledger` (`EVO-B13`).
#[must_use]
pub fn verify_checkpoint_hybrid_sig_with_epochs(
    cp: &LedgerCheckpointOut,
    keypair: &HybridKeypair,
    epochs: &[PqcKeyEpoch],
) -> Option<bool> {
    let (Some(scheme), Some(sig_hex)) = (
        cp.signature_scheme.as_deref(),
        cp.signature_hex.as_deref(),
    ) else {
        return None;
    };
    if scheme != HYBRID_SIGNATURE_SCHEME {
        return None;
    }
    let Ok(combined) = hex::decode(sig_hex.trim()) else {
        return Some(false);
    };
    if combined.len() <= 64 {
        return Some(false);
    }
    let envelope = HybridSignatureEnvelope {
        signature_scheme: String::from(scheme),
        ed25519_signature_hex: hex::encode(&combined[..64]),
        ml_dsa_65_signature_hex: hex::encode(&combined[64..]),
        combined_signature_hex: String::from(sig_hex.trim()),
    };
    let msg = format!(
        "checkpoint|{}|{}|{}|{}|{}",
        cp.seq_start, cp.seq_end, cp.merkle_root, cp.last_entry_hash, cp.created_at
    );
    Some(verify_with_key_epochs(
        keypair,
        epochs,
        cp.seq_end,
        msg.as_bytes(),
        &envelope,
    ))
}

/// Appends a `PqcKeyEpoch` record to `audit_ledger` (`pqc_signing_key_epoch`) without adding new tables.
pub fn record_pqc_key_epoch_tx(
    tx: &impl SqlExec,
    kp: &HybridKeypair,
    valid_from_seq: i64,
    valid_until_seq: Option<i64>,
    rotated_from_fingerprint: Option<&str>,
    reason: Option<&str>,
    created_at: Option<&str>,
) -> StoreResult<PqcKeyEpoch> {
    let pub_info = kp.public_key_info();
    let ts = created_at.map(String::from).unwrap_or_else(utc_now_iso);
    let epoch_id = format!(
        "epoch-{}-{}",
        valid_from_seq.max(0),
        &pub_info.key_fingerprint_sha256[..12.min(pub_info.key_fingerprint_sha256.len())]
    );
    let epoch = PqcKeyEpoch {
        epoch_id: epoch_id.clone(),
        valid_from_seq,
        valid_until_seq,
        public_key: pub_info,
        rotated_from_fingerprint: rotated_from_fingerprint.map(String::from),
        reason: reason.map(String::from),
        registered_at: ts.clone(),
    };
    let payload = serde_json::to_value(&epoch)
        .map_err(|e| StoreError::Crypto(format!("Erro ao serializar PqcKeyEpoch: {e}")))?;
    let _ = append_event_tx(tx, PQC_KEY_EPOCH_EVENT_TYPE, &epoch_id, &payload, Some(&ts))?;
    Ok(epoch)
}

#[cfg(feature = "sqlite")]
pub fn record_pqc_key_epoch(
    conn: &Connection,
    kp: &HybridKeypair,
    valid_from_seq: i64,
    valid_until_seq: Option<i64>,
    rotated_from_fingerprint: Option<&str>,
    reason: Option<&str>,
    created_at: Option<&str>,
) -> StoreResult<PqcKeyEpoch> {
    record_pqc_key_epoch_tx(
        &SqliteConnRef(conn),
        kp,
        valid_from_seq,
        valid_until_seq,
        rotated_from_fingerprint,
        reason,
        created_at,
    )
}

/// Lists all recorded `PqcKeyEpoch` entries in chronological `audit_ledger` sequence order.
pub fn list_pqc_key_epochs_db(db: &impl SqlExec) -> StoreResult<Vec<PqcKeyEpoch>> {
    let rows = db.query_rows(
        "SELECT payload_json FROM audit_ledger WHERE event_type = ?1 ORDER BY seq ASC",
        &[SqlParam::from(PQC_KEY_EPOCH_EVENT_TYPE)],
    )?;
    let mut out = Vec::new();
    for row in rows {
        let raw = row.get_string(0)?;
        if let Ok(epoch) = serde_json::from_str::<PqcKeyEpoch>(&raw) {
            out.push(epoch);
        }
    }
    Ok(out)
}

#[cfg(feature = "sqlite")]
pub fn list_pqc_key_epochs(conn: &Connection) -> StoreResult<Vec<PqcKeyEpoch>> {
    list_pqc_key_epochs_db(&SqliteConnRef(conn))
}

/// Lists signed Merkle checkpoints chronologically (`id ASC`), bounded by `limit`.
#[cfg(feature = "sqlite")]
pub fn list_checkpoints(conn: &Connection, limit: usize) -> StoreResult<Vec<LedgerCheckpointOut>> {
    let clamped = i64::try_from(limit.clamp(1, 5_000)).unwrap_or(1_000);
    let mut stmt = conn.prepare(
        "SELECT id, seq_start, seq_end, entry_count, merkle_root, last_entry_hash,
                external_anchor_ref, signature_scheme, signature_hex, created_at
         FROM ledger_checkpoints
         ORDER BY id ASC
         LIMIT ?1",
    )?;
    let rows = stmt
        .query_map([clamped], |r| {
            Ok(LedgerCheckpointOut {
                id: r.get(0)?,
                seq_start: r.get(1)?,
                seq_end: r.get(2)?,
                entry_count: r.get(3)?,
                merkle_root: r.get(4)?,
                last_entry_hash: r.get(5)?,
                external_anchor_ref: r.get(6)?,
                signature_scheme: r.get(7)?,
                signature_hex: r.get(8)?,
                created_at: r.get(9)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Returns the full Merkle proof bundle + range entries for a checkpoint
/// for zero-trust client-side verification in `capiba_wasm.wasm`.
#[cfg(feature = "sqlite")]
pub fn get_checkpoint_proof(
    conn: &Connection,
    checkpoint_id: i64,
) -> StoreResult<CheckpointProofBundle> {
    let cp = conn
        .query_row(
            "SELECT id, seq_start, seq_end, entry_count, merkle_root, last_entry_hash,
                    external_anchor_ref, signature_scheme, signature_hex, created_at
             FROM ledger_checkpoints
             WHERE id = ?1",
            [checkpoint_id],
            |r| {
                Ok(LedgerCheckpointOut {
                    id: r.get(0)?,
                    seq_start: r.get(1)?,
                    seq_end: r.get(2)?,
                    entry_count: r.get(3)?,
                    merkle_root: r.get(4)?,
                    last_entry_hash: r.get(5)?,
                    external_anchor_ref: r.get(6)?,
                    signature_scheme: r.get(7)?,
                    signature_hex: r.get(8)?,
                    created_at: r.get(9)?,
                })
            },
        )
        .optional()?
        .ok_or_else(|| StoreError::NotFound(format!("Checkpoint #{checkpoint_id} não encontrado.")))?;

    let expected_prev = if cp.seq_start <= 1 {
        String::from(GENESIS_HASH)
    } else {
        conn.query_row(
            "SELECT entry_hash FROM audit_ledger WHERE seq = ?1",
            [cp.seq_start - 1],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .unwrap_or_default()
    };

    let mut stmt = conn.prepare(
        "SELECT seq, event_type, entity_id, payload_json,
                payload_hash, prev_hash, entry_hash, created_at
         FROM audit_ledger
         WHERE seq BETWEEN ?1 AND ?2
         ORDER BY seq ASC",
    )?;
    let entries: Vec<LedgerEntryOut> = stmt
        .query_map(params![cp.seq_start, cp.seq_end], |r| {
            Ok(LedgerEntryOut {
                seq: r.get(0)?,
                event_type: r.get(1)?,
                entity_id: r.get(2)?,
                payload_json: r.get(3)?,
                payload_hash: r.get(4)?,
                prev_hash: r.get(5)?,
                entry_hash: r.get(6)?,
                created_at: r.get(7)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let leaf_hashes: Vec<String> = entries.iter().map(|e| e.entry_hash.clone()).collect();
    let merkle_root_matches = compute_merkle_root(&leaf_hashes).as_deref() == Some(cp.merkle_root.as_str());

    let records: Vec<LedgerRecord> = entries
        .iter()
        .map(|e| LedgerRecord {
            seq: e.seq,
            event_type: e.event_type.clone(),
            entity_id: e.entity_id.clone(),
            payload_json: e.payload_json.clone(),
            payload_hash: e.payload_hash.clone(),
            prev_hash: e.prev_hash.clone(),
            entry_hash: e.entry_hash.clone(),
            created_at: e.created_at.clone(),
        })
        .collect();
    let chain_valid = !expected_prev.is_empty()
        && records.len() as i64 == cp.entry_count
        && verify_records_from(&records, cp.seq_start, &expected_prev).valid;

    Ok(CheckpointProofBundle {
        checkpoint: cp,
        leaf_hashes,
        entries,
        merkle_root_matches,
        chain_valid,
    })
}

/// Exports an append-only batch of sanitized public events (zero PII) for the Iceberg Silver layer.
#[cfg(feature = "sqlite")]
pub fn export_public_cdc_since(
    conn: &Connection,
    last_exported_seq: i64,
    limit: usize,
) -> StoreResult<(Vec<LedgerEntryOut>, bool)> {
    let clamped_limit = limit.clamp(1, 5_000);
    let fetch_limit = i64::try_from(clamped_limit + 1).unwrap_or(5_001);
    let mut stmt = conn.prepare(
        "SELECT seq, event_type, entity_id, payload_json,
                payload_hash, prev_hash, entry_hash, created_at
         FROM audit_ledger
         WHERE seq > ?1
         ORDER BY seq ASC
         LIMIT ?2",
    )?;
    let mut entries: Vec<LedgerEntryOut> = stmt
        .query_map(params![last_exported_seq, fetch_limit], |r| {
            Ok(LedgerEntryOut {
                seq: r.get(0)?,
                event_type: r.get(1)?,
                entity_id: r.get(2)?,
                payload_json: r.get(3)?,
                payload_hash: r.get(4)?,
                prev_hash: r.get(5)?,
                entry_hash: r.get(6)?,
                created_at: r.get(7)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let has_more = entries.len() > clamped_limit;
    if has_more {
        entries.truncate(clamped_limit);
    }
    Ok((entries, has_more))
}

/// Atomically records single-use FROST nonce consumption in `frost_consumed_nonces`.
///
/// Returns `Ok(true)` if the nonce was newly consumed, or `Ok(false)` if this
/// `nonce_consumption_id_hex` (or a higher/equal `attempt` for the same `(assembly_id, ucan_cid, guardian_id)`)
/// was already consumed (blocking cross-replica replay and `R0` rollback).
pub fn consume_frost_nonce_tx(
    tx: &impl SqlExec,
    nonce_consumption_id_hex: &str,
    ceremony_id_hex: Option<&str>,
    assembly_id_hex: &str,
    ucan_cid_hex: &str,
    attempt: u64,
    guardian_id: u16,
) -> StoreResult<bool> {
    let cid = nonce_consumption_id_hex.trim();
    let aid = assembly_id_hex.trim();
    let ucid = ucan_cid_hex.trim();
    if cid.is_empty() || aid.is_empty() || ucid.is_empty() || attempt == 0 {
        return Err(StoreError::BadRequest(String::from(
            "Parâmetros inválidos para consumo atômico de nonce FROST.",
        )));
    }
    let attempt_i64 = i64::try_from(attempt).map_err(|_| {
        StoreError::BadRequest(String::from("attempt FROST excede i64::MAX."))
    })?;
    let guardian_i64 = i64::from(guardian_id);
    if tx.is_postgres() {
        let _ = tx.query_opt(
            "SELECT pg_advisory_xact_lock(?1)",
            &[SqlParam::from(PG_FROST_NONCE_XACT_LOCK_KEY)],
        )?;
    }

    let max_prev: Option<i64> = tx
        .query_opt(
            "SELECT MAX(attempt) FROM frost_consumed_nonces
             WHERE assembly_id_hex = ?1 AND ucan_cid_hex = ?2 AND guardian_id = ?3",
            &[
                SqlParam::from(aid),
                SqlParam::from(ucid),
                SqlParam::from(guardian_i64),
            ],
        )?
        .and_then(|r| r.get_opt_i64(0).ok().flatten());
    if max_prev.is_some_and(|prev| attempt_i64 <= prev) {
        return Ok(false);
    }

    let now = utc_now_iso();
    let inserted = tx.execute(
        "INSERT INTO frost_consumed_nonces (
            nonce_consumption_id_hex, ceremony_id_hex, assembly_id_hex, ucan_cid_hex,
            attempt, guardian_id, consumed_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT (nonce_consumption_id_hex) DO NOTHING",
        &[
            SqlParam::from(cid),
            SqlParam::from(ceremony_id_hex.map(str::trim).filter(|s| !s.is_empty())),
            SqlParam::from(aid),
            SqlParam::from(ucid),
            SqlParam::from(attempt_i64),
            SqlParam::from(guardian_i64),
            SqlParam::from(&now),
        ],
    )?;
    Ok(inserted > 0)
}

pub fn consume_frost_nonce_db(
    db: &CivicSqlDb,
    nonce_consumption_id_hex: &str,
    ceremony_id_hex: Option<&str>,
    assembly_id_hex: &str,
    ucan_cid_hex: &str,
    attempt: u64,
    guardian_id: u16,
) -> StoreResult<bool> {
    db.in_transaction(|tx| {
        consume_frost_nonce_tx(
            tx,
            nonce_consumption_id_hex,
            ceremony_id_hex,
            assembly_id_hex,
            ucan_cid_hex,
            attempt,
            guardian_id,
        )
    })
}

pub fn is_frost_nonce_consumed_db(
    db: &CivicSqlDb,
    nonce_consumption_id_hex: &str,
) -> StoreResult<bool> {
    let cid = nonce_consumption_id_hex.trim();
    if cid.is_empty() {
        return Ok(false);
    }
    Ok(db
        .query_opt(
            "SELECT 1 FROM frost_consumed_nonces WHERE nonce_consumption_id_hex = ?1 LIMIT 1",
            &[SqlParam::from(cid)],
        )?
        .is_some())
}

pub fn frost_nonce_highest_attempt_db(
    db: &CivicSqlDb,
    assembly_id_hex: &str,
    ucan_cid_hex: &str,
    guardian_id: u16,
) -> StoreResult<Option<u64>> {
    let row = db.query_opt(
        "SELECT MAX(attempt) FROM frost_consumed_nonces
         WHERE assembly_id_hex = ?1 AND ucan_cid_hex = ?2 AND guardian_id = ?3",
        &[
            SqlParam::from(assembly_id_hex.trim()),
            SqlParam::from(ucan_cid_hex.trim()),
            SqlParam::from(i64::from(guardian_id)),
        ],
    )?;
    Ok(row
        .and_then(|r| r.get_opt_i64(0).ok().flatten())
        .and_then(|v| u64::try_from(v).ok()))
}

pub fn store_frost_pending_nonce_db(
    db: &CivicSqlDb,
    ceremony_id_hex: &str,
    guardian_id: u16,
    assembly_id_hex: &str,
    ucan_cid_hex: &str,
    attempt: u64,
    sealed_nonce_hex: &str,
) -> StoreResult<()> {
    let attempt_i64 = i64::try_from(attempt).map_err(|_| {
        StoreError::BadRequest(String::from("attempt FROST excede i64::MAX."))
    })?;
    let now = utc_now_iso();
    let inserted = db.execute(
        "INSERT INTO frost_pending_nonces (
            ceremony_id_hex, guardian_id, assembly_id_hex, ucan_cid_hex,
            attempt, sealed_nonce_hex, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT (ceremony_id_hex, guardian_id) DO NOTHING",
        &[
            SqlParam::from(ceremony_id_hex.trim()),
            SqlParam::from(i64::from(guardian_id)),
            SqlParam::from(assembly_id_hex.trim()),
            SqlParam::from(ucan_cid_hex.trim()),
            SqlParam::from(attempt_i64),
            SqlParam::from(sealed_nonce_hex.trim()),
            SqlParam::from(&now),
        ],
    )?;
    if inserted == 0 {
        return Err(StoreError::Conflict(String::from(
            "Nonce FROST Round-1 pendente já registrado para (ceremony_id, guardian_id).",
        )));
    }
    Ok(())
}

pub fn take_frost_pending_nonce_db(
    db: &CivicSqlDb,
    ceremony_id_hex: &str,
    guardian_id: u16,
) -> StoreResult<Option<(String, String, u64, String)>> {
    let row = db.query_opt(
        "DELETE FROM frost_pending_nonces
         WHERE ceremony_id_hex = ?1 AND guardian_id = ?2
         RETURNING assembly_id_hex, ucan_cid_hex, attempt, sealed_nonce_hex",
        &[
            SqlParam::from(ceremony_id_hex.trim()),
            SqlParam::from(i64::from(guardian_id)),
        ],
    )?;
    let Some(r) = row else {
        return Ok(None);
    };
    let aid = r.get_string(0)?;
    let ucid = r.get_string(1)?;
    let att_i64 = r.get_i64(2)?;
    let att = u64::try_from(att_i64).map_err(|_| {
        StoreError::Crypto(String::from("attempt inválido em frost_pending_nonces."))
    })?;
    let sealed = r.get_string(3)?;
    Ok(Some((aid, ucid, att, sealed)))
}

pub fn delete_frost_pending_nonce_db(
    db: &CivicSqlDb,
    ceremony_id_hex: &str,
    guardian_id: u16,
) -> StoreResult<bool> {
    let affected = db.execute(
        "DELETE FROM frost_pending_nonces WHERE ceremony_id_hex = ?1 AND guardian_id = ?2",
        &[
            SqlParam::from(ceremony_id_hex.trim()),
            SqlParam::from(i64::from(guardian_id)),
        ],
    )?;
    Ok(affected > 0)
}

pub fn record_merkle_anchor_tx(
    tx: &impl SqlExec,
    checkpoint_id: i64,
    anchor_backend: &str,
    external_anchor_ref: Option<&str>,
    payload_json: &str,
) -> StoreResult<MerkleAnchorLogOut> {
    let cp_row = tx
        .query_opt(
            "SELECT id, seq_start, seq_end, entry_count, merkle_root, last_entry_hash,
                    external_anchor_ref, signature_scheme, signature_hex, created_at
             FROM ledger_checkpoints WHERE id = ?1",
            &[SqlParam::from(checkpoint_id)],
        )?
        .ok_or_else(|| {
            StoreError::NotFound(format!("Checkpoint #{checkpoint_id} não encontrado."))
        })?;
    let seq_start = cp_row.get_i64(1)?;
    let seq_end = cp_row.get_i64(2)?;
    let entry_count = cp_row.get_i64(3)?;
    let merkle_root = cp_row.get_string(4)?;
    let last_entry_hash = cp_row.get_string(5)?;
    let cp_ext_ref = cp_row.get_opt_string(6)?;
    let signature_scheme = cp_row.get_opt_string(7)?;
    let signature_hex = cp_row.get_opt_string(8)?;
    let created_at = cp_row.get_string(9)?;
    let eff_ref = external_anchor_ref
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or(cp_ext_ref);
    let backend_clean = anchor_backend.trim();
    let backend = if backend_clean.is_empty() {
        if tx.is_postgres() { "postgres" } else { "sqlite" }
    } else {
        backend_clean
    };
    let payload_clean = if payload_json.trim().is_empty() {
        "{}"
    } else {
        payload_json.trim()
    };

    tx.execute(
        "INSERT INTO merkle_anchors_log (
            checkpoint_id, seq_start, seq_end, entry_count, merkle_root, last_entry_hash,
            anchor_backend, external_anchor_ref, signature_scheme, signature_hex,
            payload_json, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
         ON CONFLICT (checkpoint_id) DO NOTHING",
        &[
            SqlParam::from(checkpoint_id),
            SqlParam::from(seq_start),
            SqlParam::from(seq_end),
            SqlParam::from(entry_count),
            SqlParam::from(&merkle_root),
            SqlParam::from(&last_entry_hash),
            SqlParam::from(backend),
            SqlParam::from(eff_ref.as_deref()),
            SqlParam::from(signature_scheme.as_deref()),
            SqlParam::from(signature_hex.as_deref()),
            SqlParam::from(payload_clean),
            SqlParam::from(&created_at),
        ],
    )?;

    let row = tx
        .query_opt(
            "SELECT id, checkpoint_id, seq_start, seq_end, entry_count, merkle_root, last_entry_hash,
                    anchor_backend, external_anchor_ref, signature_scheme, signature_hex,
                    payload_json, created_at
             FROM merkle_anchors_log
             WHERE checkpoint_id = ?1",
            &[SqlParam::from(checkpoint_id)],
        )?
        .ok_or_else(|| {
            StoreError::Database(String::from("Falha ao ler merkle_anchors_log após inserção."))
        })?;
    Ok(MerkleAnchorLogOut {
        id: row.get_i64(0)?,
        checkpoint_id: row.get_i64(1)?,
        seq_start: row.get_i64(2)?,
        seq_end: row.get_i64(3)?,
        entry_count: row.get_i64(4)?,
        merkle_root: row.get_string(5)?,
        last_entry_hash: row.get_string(6)?,
        anchor_backend: row.get_string(7)?,
        external_anchor_ref: row.get_opt_string(8)?,
        signature_scheme: row.get_opt_string(9)?,
        signature_hex: row.get_opt_string(10)?,
        payload_json: row.get_string(11)?,
        created_at: row.get_string(12)?,
    })
}

pub fn list_merkle_anchors_db(
    db: &CivicSqlDb,
    limit: usize,
) -> StoreResult<Vec<MerkleAnchorLogOut>> {
    let lim = i64::try_from(limit.clamp(1, 5_000)).unwrap_or(5_000);
    let rows = db.query_rows(
        "SELECT id, checkpoint_id, seq_start, seq_end, entry_count, merkle_root, last_entry_hash,
                anchor_backend, external_anchor_ref, signature_scheme, signature_hex,
                payload_json, created_at
         FROM merkle_anchors_log
         ORDER BY id DESC
         LIMIT ?1",
        &[SqlParam::from(lim)],
    )?;
    rows.into_iter()
        .map(|r| {
            Ok(MerkleAnchorLogOut {
                id: r.get_i64(0)?,
                checkpoint_id: r.get_i64(1)?,
                seq_start: r.get_i64(2)?,
                seq_end: r.get_i64(3)?,
                entry_count: r.get_i64(4)?,
                merkle_root: r.get_string(5)?,
                last_entry_hash: r.get_string(6)?,
                anchor_backend: r.get_string(7)?,
                external_anchor_ref: r.get_opt_string(8)?,
                signature_scheme: r.get_opt_string(9)?,
                signature_hex: r.get_opt_string(10)?,
                payload_json: r.get_string(11)?,
                created_at: r.get_string(12)?,
            })
        })
        .collect()
}

#[cfg(all(test, feature = "sqlite"))]
mod checkpoint_sig_tests {
    use super::*;
    use crate::db::{init_schema, open_connection};
    use serde_json::json;

    #[test]
    fn verify_checkpoint_hybrid_sig_detects_tampering_and_none_for_unsigned() {
        let conn = open_connection(std::path::Path::new(":memory:")).expect("mem db");
        init_schema(&conn).expect("schema");
        let kp = HybridKeypair::from_seed_material("test-checkpoint-sig-seed-v1").expect("kp");
        let tx = crate::sql_db::SqliteConnRef(&conn);
        append_event_tx(&tx, "test_ev", "br-pe-recife", &json!({"ok": true}), None)
            .expect("append");
        let cp = create_signed_checkpoint_tx(&tx, None, Some(&kp), Some("2026-12-01T00:00:00+00:00"))
            .expect("checkpoint");
        assert_eq!(verify_checkpoint_hybrid_sig(&cp, &kp), Some(true));

        let mut tampered = cp.clone();
        tampered.merkle_root = String::from("0").repeat(64);
        assert_eq!(verify_checkpoint_hybrid_sig(&tampered, &kp), Some(false));

        let mut unsigned = cp;
        unsigned.signature_scheme = None;
        unsigned.signature_hex = None;
        assert_eq!(verify_checkpoint_hybrid_sig(&unsigned, &kp), None);
    }
}
