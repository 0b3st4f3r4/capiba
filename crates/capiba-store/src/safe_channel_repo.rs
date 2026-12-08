//! Native zero-log dead-drop channel over rotating `super_bucket = 0..7` (2G / shared devices).
//!
//! Stores strictly blinded ciphertexts (`payload_b64`, padded `>= 128` bytes) with zero IP,
//! device, or citizen identifiers.

use capiba_core::sha256::sha256_hex;
use serde::{Deserialize, Serialize};

use crate::error::{StoreError, StoreResult};
use crate::ledger_repo::utc_now_iso;
use crate::sql_db::{CivicSqlDb, SqlParam};

pub const SUPER_BUCKET_COUNT: i64 = 8;
pub const MIN_DEAD_DROP_PADDED_LEN: i64 = 128;
pub const MAX_DEAD_DROP_PADDED_LEN: i64 = 4096;
pub const MAX_DEAD_DROP_FEED_LIMIT: usize = 64;

#[derive(Debug, Clone, Deserialize)]
pub struct AppendDeadDropInput {
    pub super_bucket: i64,
    pub day_epoch: i64,
    pub box_id: String,
    pub payload_b64: String,
    pub padded_len: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeadDropEntryOut {
    pub seq: i64,
    pub super_bucket: i64,
    pub day_epoch: i64,
    pub box_id: String,
    pub payload_b64: String,
    pub padded_len: i64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeadDropFeedOut {
    pub super_bucket: i64,
    pub next_after_seq: i64,
    pub entries: Vec<DeadDropEntryOut>,
}

/// Computes current UTC day epoch (`unix_secs / 86_400`).
#[must_use]
pub fn current_day_epoch() -> i64 {
    chrono::Utc::now().timestamp().max(0) / 86_400
}

/// Rotatively maps `(recipient_seed, day_epoch)` into `super_bucket = 0..7`.
#[must_use]
pub fn compute_super_bucket(recipient_seed: &str, day_epoch: i64) -> i64 {
    let input = format!("{}:{day_epoch}", recipient_seed.trim());
    let hex = sha256_hex(input.as_bytes());
    let head = u64::from_str_radix(&hex[..16], 16).unwrap_or(0);
    i64::try_from(head % (SUPER_BUCKET_COUNT as u64)).unwrap_or(0)
}

fn validate_super_bucket(bucket: i64) -> StoreResult<()> {
    if !(0..SUPER_BUCKET_COUNT).contains(&bucket) {
        return Err(StoreError::BadRequest(format!(
            "super_bucket inválido ({bucket}): deve estar entre 0 e 7."
        )));
    }
    Ok(())
}

/// Stores an opaque padded ciphertext packet in `protected_signal_dead_drops` without
/// tracking sender metadata.
pub fn append_dead_drop_db(
    db: &CivicSqlDb,
    input: &AppendDeadDropInput,
) -> StoreResult<DeadDropEntryOut> {
    validate_super_bucket(input.super_bucket)?;
    let box_id = input.box_id.trim();
    if box_id.is_empty()
        || box_id.len() > 64
        || !box_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(StoreError::BadRequest(String::from(
            "box_id inválido para dead-drop.",
        )));
    }
    let payload = input.payload_b64.trim();
    if payload.is_empty() || payload.len() > 8192 {
        return Err(StoreError::BadRequest(String::from(
            "payload_b64 ausente ou excede teto do canal seguro.",
        )));
    }
    if !(MIN_DEAD_DROP_PADDED_LEN..=MAX_DEAD_DROP_PADDED_LEN).contains(&input.padded_len) {
        return Err(StoreError::BadRequest(format!(
            "padded_len ({}) deve estar entre {} e {}.",
            input.padded_len, MIN_DEAD_DROP_PADDED_LEN, MAX_DEAD_DROP_PADDED_LEN
        )));
    }
    if input.day_epoch < 0 {
        return Err(StoreError::BadRequest(String::from(
            "day_epoch deve ser não negativo.",
        )));
    }

    let now = utc_now_iso();
    let row = db
        .query_opt(
            "INSERT INTO protected_signal_dead_drops (
                super_bucket, day_epoch, box_id, payload_b64, padded_len, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             RETURNING seq",
            &[
                SqlParam::from(input.super_bucket),
                SqlParam::from(input.day_epoch),
                SqlParam::from(box_id),
                SqlParam::from(payload),
                SqlParam::from(input.padded_len),
                SqlParam::from(now.as_str()),
            ],
        )?
        .ok_or_else(|| {
            StoreError::BadRequest(String::from("Falha ao registrar pacote no canal seguro."))
        })?;
    let seq: i64 = row.get_by_name("seq")?;

    Ok(DeadDropEntryOut {
        seq,
        super_bucket: input.super_bucket,
        day_epoch: input.day_epoch,
        box_id: box_id.to_owned(),
        payload_b64: payload.to_owned(),
        padded_len: input.padded_len,
        created_at: now,
    })
}

/// Reads compact encrypted feed entries from `super_bucket` (`limit <= 64`).
pub fn fetch_dead_drop_feed_db(
    db: &CivicSqlDb,
    super_bucket: i64,
    after_seq: i64,
    limit: usize,
) -> StoreResult<DeadDropFeedOut> {
    validate_super_bucket(super_bucket)?;
    let clamped_limit = i64::try_from(limit.clamp(1, MAX_DEAD_DROP_FEED_LIMIT)).unwrap_or(64);
    let rows = db.query_rows(
        "SELECT seq, super_bucket, day_epoch, box_id, payload_b64, padded_len, created_at
         FROM protected_signal_dead_drops
         WHERE super_bucket = ?1 AND seq > ?2
         ORDER BY seq ASC
         LIMIT ?3",
        &[
            SqlParam::from(super_bucket),
            SqlParam::from(after_seq.max(0)),
            SqlParam::from(clamped_limit),
        ],
    )?;

    let mut entries = Vec::with_capacity(rows.len());
    for r in rows {
        entries.push(DeadDropEntryOut {
            seq: r.get_by_name("seq")?,
            super_bucket: r.get_by_name("super_bucket")?,
            day_epoch: r.get_by_name("day_epoch")?,
            box_id: r.get_by_name("box_id")?,
            payload_b64: r.get_by_name("payload_b64")?,
            padded_len: r.get_by_name("padded_len")?,
            created_at: r.get_by_name("created_at")?,
        });
    }
    let next_after_seq = entries.last().map_or(after_seq.max(0), |e| e.seq);
    Ok(DeadDropFeedOut {
        super_bucket,
        next_after_seq,
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sql_db::CivicSqlDb;

    #[test]
    fn dead_drop_rotative_bucket_and_roundtrip() {
        let db = CivicSqlDb::open_sqlite(std::path::Path::new(":memory:")).expect("open mem db");
        db.init_schema().expect("init schema");
        let b1 = compute_super_bucket("pk_collegiate_a", 20_790);
        let b2 = compute_super_bucket("pk_collegiate_a", 20_790);
        assert_eq!(b1, b2);
        assert!((0..8).contains(&b1));

        let saved = append_dead_drop_db(
            &db,
            &AppendDeadDropInput {
                super_bucket: b1,
                day_epoch: 20_790,
                box_id: String::from("box_alpha_01"),
                payload_b64: String::from("dGVzdF9jaXBoZXJ0ZXh0X2Jsb2JfMTI4X2J5dGVzX3BhZGRlZA=="),
                padded_len: 128,
            },
        )
        .expect("append dead drop");
        assert!(saved.seq >= 1);

        let feed = fetch_dead_drop_feed_db(&db, b1, 0, 16).expect("fetch feed");
        assert_eq!(feed.entries.len(), 1);
        assert_eq!(feed.entries[0].box_id, "box_alpha_01");
        assert_eq!(feed.next_after_seq, saved.seq);
    }
}
