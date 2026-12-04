//! Persistência do `audit_ledger` append-only e checkpoints Merkle com assinatura híbrida PQC.

use std::collections::BTreeMap;

use capiba_core::ledger::{
    ChainVerification, GENESIS_HASH, LedgerRecord, compute_entry_hash, compute_merkle_root,
    verify_records,
};
use capiba_core::sha256::sha256_hex;
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{StoreError, StoreResult};
use crate::pqc::HybridKeypair;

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

/// Serializa qualquer JSON com chaves ordenadas recursivamente e sem espaços supérfluos.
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

pub fn append_event(
    conn: &Connection,
    event_type: &str,
    entity_id: &str,
    payload: &Value,
    created_at: Option<&str>,
) -> StoreResult<LedgerEntryOut> {
    let ts = created_at.map(String::from).unwrap_or_else(utc_now_iso);
    let payload_str = canonical_json(payload);
    let payload_hash = sha256_hex(payload_str.as_bytes());

    let last: Option<(i64, String)> = conn
        .query_row(
            "SELECT seq, entry_hash FROM audit_ledger ORDER BY seq DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;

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

    conn.execute(
        "INSERT INTO audit_ledger (
            seq, event_type, entity_id, payload_json,
            payload_hash, prev_hash, entry_hash, created_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            next_seq,
            event_type,
            entity_id,
            payload_str,
            payload_hash,
            prev_hash,
            entry_hash,
            ts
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

pub fn verify_chain(conn: &Connection) -> StoreResult<ChainVerification> {
    let mut stmt = conn.prepare(
        "SELECT seq, event_type, entity_id, payload_json,
                payload_hash, prev_hash, entry_hash, created_at
         FROM audit_ledger
         ORDER BY seq ASC",
    )?;
    let records: Vec<LedgerRecord> = stmt
        .query_map([], |r| {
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

    Ok(verify_records(&records))
}

pub fn create_signed_checkpoint(
    conn: &Connection,
    external_anchor_ref: Option<&str>,
    keypair: Option<&HybridKeypair>,
    created_at: Option<&str>,
) -> StoreResult<LedgerCheckpointOut> {
    let last_end: Option<i64> = conn
        .query_row("SELECT MAX(seq_end) FROM ledger_checkpoints", [], |r| r.get(0))
        .optional()?
        .flatten();
    let seq_start = last_end.map(|v| v + 1).unwrap_or(1);

    let mut stmt = conn.prepare(
        "SELECT seq, entry_hash FROM audit_ledger WHERE seq >= ?1 ORDER BY seq ASC",
    )?;
    let rows: Vec<(i64, String)> = stmt
        .query_map([seq_start], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;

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

    conn.execute(
        "INSERT INTO ledger_checkpoints (
            seq_start, seq_end, entry_count, merkle_root, last_entry_hash,
            external_anchor_ref, signature_scheme, signature_hex, created_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            actual_start,
            actual_end,
            entry_count,
            merkle_root,
            last_entry_hash,
            external_anchor_ref,
            sig_scheme,
            sig_hex,
            ts
        ],
    )?;
    let id = conn.last_insert_rowid();

    Ok(LedgerCheckpointOut {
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
    })
}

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
