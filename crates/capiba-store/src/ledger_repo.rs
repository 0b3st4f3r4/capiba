//! Persistência do `audit_ledger` append-only e checkpoints Merkle com assinatura híbrida PQC.

use std::collections::BTreeMap;

use capiba_core::ledger::{
    ChainVerification, GENESIS_HASH, LedgerRecord, compute_entry_hash, compute_merkle_root,
    verify_records, verify_records_from,
};
use capiba_core::sha256::sha256_hex;
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{StoreError, StoreResult};
use crate::pqc::{HYBRID_SIGNATURE_SCHEME, HybridKeypair, HybridSignatureEnvelope};
use crate::sql_db::{CivicSqlDb, SqlExec, SqlParam, SqliteConnRef};

const PG_LEDGER_XACT_LOCK_KEY: i64 = 7_242_001;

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
    let rows = db.query_rows(
        "SELECT seq, event_type, entity_id, payload_json,
                payload_hash, prev_hash, entry_hash, created_at
         FROM audit_ledger
         ORDER BY seq ASC",
        &[],
    )?;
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

    Ok(verify_records(&records))
}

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

/// Verifica apenas o delta do `audit_ledger` desde o último checkpoint assinado,
/// evitando varredura O(N) síncrona em healthchecks e mutações.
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

/// Verifica a assinatura híbrida pós-quântica (`ed25519+ml-dsa-65`) do último checkpoint Merkle
/// usando a chave ativa em memória (`None` quando o checkpoint não tem assinatura interna ou usa esquema externo).
#[must_use]
pub fn verify_checkpoint_hybrid_sig(
    cp: &LedgerCheckpointOut,
    keypair: &HybridKeypair,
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
    Some(keypair.verify(msg.as_bytes(), &envelope))
}

/// Retorna o pacote completo de prova Merkle + entradas do intervalo de um checkpoint
/// para verificação client-side zero-trust em `capiba_wasm.wasm`.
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

/// Exporta lote append-only de eventos públicos sanitizados (zero PII) para a Prata Iceberg.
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

#[cfg(test)]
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
