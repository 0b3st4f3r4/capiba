//! Native zero-log dead-drop channel over rotating `super_bucket = 0..7` (2G / shared devices).
//!
//! Stores strictly blinded ciphertexts (`payload_b64`, fixed padded steps `128|512|1024|2048|4096`
//! bytes) with monotonic per-bucket `bucket_seq`, circular FIFO retention (`<= 64` per bucket),
//! optional `box_quota_hmac`, and zero `box_id` / second-precision timestamps in feeds.

use capiba_core::sha256::{hmac_sha256_hex, sha256};
use serde::{Deserialize, Serialize};

use crate::error::{StoreError, StoreResult};
use crate::sql_db::{CivicSqlDb, SqlParam};

pub const SUPER_BUCKET_COUNT: i64 = 8;
pub const MIN_DEAD_DROP_PADDED_LEN: i64 = 128;
pub const MAX_DEAD_DROP_PADDED_LEN: i64 = 4096;
pub const VALID_DEAD_DROP_PADDED_LENS: [i64; 5] = [128, 512, 1024, 2048, 4096];
pub const MAX_DEAD_DROP_FEED_LIMIT: usize = 64;
pub const MAX_DEAD_DROP_BUCKET_CAPACITY: i64 = 64;
pub const MAX_DEAD_DROP_PER_BOX_EPOCH: i64 = 8;

#[derive(Debug, Clone, Deserialize)]
pub struct AppendDeadDropInput {
    pub super_bucket: i64,
    pub day_epoch: i64,
    #[serde(default)]
    pub box_id: Option<String>,
    #[serde(default)]
    pub box_quota_hmac: Option<String>,
    pub payload_b64: String,
    pub padded_len: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeadDropEntryOut {
    pub seq: i64,
    pub bucket_seq: i64,
    pub super_bucket: i64,
    pub day_epoch: i64,
    pub payload_b64: String,
    pub padded_len: i64,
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

/// Rotatively maps `(recipient_seed, day_epoch)` into `super_bucket = 0..7`
/// using `sha256(input)[0] & 0x07` (exact match with JS `digest[0] & 0x07`).
#[must_use]
pub fn compute_super_bucket(recipient_seed: &str, day_epoch: i64) -> i64 {
    let input = format!("{}:{day_epoch}", recipient_seed.trim());
    let digest = sha256(input.as_bytes());
    i64::from(digest[0] & 0x07)
}

fn validate_super_bucket(bucket: i64) -> StoreResult<()> {
    if !(0..SUPER_BUCKET_COUNT).contains(&bucket) {
        return Err(StoreError::BadRequest(format!(
            "super_bucket inválido ({bucket}): deve estar entre 0 e 7."
        )));
    }
    Ok(())
}

fn resolve_box_quota_hmac(input: &AppendDeadDropInput) -> StoreResult<String> {
    if let Some(raw_hmac) = input
        .box_quota_hmac
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if raw_hmac.len() > 128 || !raw_hmac.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(StoreError::BadRequest(String::from(
                "box_quota_hmac inválido para dead-drop.",
            )));
        }
        return Ok(raw_hmac.to_ascii_lowercase());
    }
    if let Some(raw_box) = input
        .box_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if raw_box.len() > 64
            || !raw_box
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(StoreError::BadRequest(String::from(
                "box_id inválido para dead-drop.",
            )));
        }
        return Ok(hmac_sha256_hex(
            b"capiba:safe-channel:box-quota:v2",
            format!("{raw_box}:{}", input.day_epoch).as_bytes(),
        ));
    }
    Ok(String::new())
}

/// Stores an opaque padded ciphertext packet in `protected_signal_dead_drops` with
/// per-bucket `bucket_seq`, strict fixed padding steps, circular FIFO (`<= 64`), and zero `box_id` exposure.
pub fn append_dead_drop_db(
    db: &CivicSqlDb,
    input: &AppendDeadDropInput,
) -> StoreResult<DeadDropEntryOut> {
    validate_super_bucket(input.super_bucket)?;
    let box_quota_hmac = resolve_box_quota_hmac(input)?;
    let payload = input.payload_b64.trim();
    if payload.is_empty() || payload.len() > 8192 {
        return Err(StoreError::BadRequest(String::from(
            "payload_b64 ausente ou excede teto do canal seguro.",
        )));
    }
    if !VALID_DEAD_DROP_PADDED_LENS.contains(&input.padded_len) {
        return Err(StoreError::BadRequest(format!(
            "padded_len ({}) deve ser um degrau fixo ({:?}).",
            input.padded_len, VALID_DEAD_DROP_PADDED_LENS
        )));
    }
    if input.day_epoch < 0 {
        return Err(StoreError::BadRequest(String::from(
            "day_epoch deve ser não negativo.",
        )));
    }

    let epoch_marker = format!("epoch:{}", input.day_epoch);
    let bucket_seq = db.in_transaction(|tx| {
        if !box_quota_hmac.is_empty() {
            let box_cnt = tx
                .query_opt(
                    "SELECT COUNT(*) FROM protected_signal_dead_drops
                     WHERE box_quota_hmac = ?1 AND day_epoch = ?2",
                    &[
                        SqlParam::from(box_quota_hmac.as_str()),
                        SqlParam::from(input.day_epoch),
                    ],
                )?
                .and_then(|r| r.get_i64(0).ok())
                .unwrap_or(0);
            if box_cnt >= MAX_DEAD_DROP_PER_BOX_EPOCH {
                return Err(StoreError::Auth {
                    status: 429,
                    message: format!(
                        "Cota diária do canal seguro excedida para esta caixa nesta época ({MAX_DEAD_DROP_PER_BOX_EPOCH} pacotes)."
                    ),
                });
            }
        }

        let next_row = tx
            .query_opt(
                "SELECT COALESCE(MAX(bucket_seq), 0) + 1 AS next_seq
                 FROM protected_signal_dead_drops
                 WHERE super_bucket = ?1",
                &[SqlParam::from(input.super_bucket)],
            )?
            .ok_or_else(|| {
                StoreError::BadRequest(String::from("Falha ao calcular bucket_seq do canal seguro."))
            })?;
        let next_seq: i64 = next_row.get_by_name("next_seq")?;

        tx.execute(
            "INSERT INTO protected_signal_dead_drops (
                super_bucket, bucket_seq, day_epoch, box_id, box_quota_hmac,
                payload_b64, padded_len, created_at
             ) VALUES (?1, ?2, ?3, '', ?4, ?5, ?6, ?7)",
            &[
                SqlParam::from(input.super_bucket),
                SqlParam::from(next_seq),
                SqlParam::from(input.day_epoch),
                SqlParam::from(box_quota_hmac.as_str()),
                SqlParam::from(payload),
                SqlParam::from(input.padded_len),
                SqlParam::from(epoch_marker.as_str()),
            ],
        )?;

        tx.execute(
            "DELETE FROM protected_signal_dead_drops
             WHERE super_bucket = ?1
               AND bucket_seq NOT IN (
                   SELECT bucket_seq
                   FROM protected_signal_dead_drops
                   WHERE super_bucket = ?1
                   ORDER BY bucket_seq DESC
                   LIMIT ?2
               )",
            &[
                SqlParam::from(input.super_bucket),
                SqlParam::from(MAX_DEAD_DROP_BUCKET_CAPACITY),
            ],
        )?;

        Ok(next_seq)
    })?;

    Ok(DeadDropEntryOut {
        seq: bucket_seq,
        bucket_seq,
        super_bucket: input.super_bucket,
        day_epoch: input.day_epoch,
        payload_b64: payload.to_owned(),
        padded_len: input.padded_len,
    })
}

/// Reads compact encrypted feed entries from `super_bucket` (`limit <= 64`)
/// without exposing `box_id` or second-precision timestamps.
pub fn fetch_dead_drop_feed_db(
    db: &CivicSqlDb,
    super_bucket: i64,
    after_seq: i64,
    limit: usize,
) -> StoreResult<DeadDropFeedOut> {
    validate_super_bucket(super_bucket)?;
    let clamped_limit = i64::try_from(limit.clamp(1, MAX_DEAD_DROP_FEED_LIMIT)).unwrap_or(64);
    let rows = db.query_rows(
        "SELECT bucket_seq, super_bucket, day_epoch, payload_b64, padded_len
         FROM protected_signal_dead_drops
         WHERE super_bucket = ?1 AND bucket_seq > ?2
         ORDER BY bucket_seq ASC
         LIMIT ?3",
        &[
            SqlParam::from(super_bucket),
            SqlParam::from(after_seq.max(0)),
            SqlParam::from(clamped_limit),
        ],
    )?;

    let mut entries = Vec::with_capacity(rows.len());
    for r in rows {
        let bucket_seq: i64 = r.get_by_name("bucket_seq")?;
        entries.push(DeadDropEntryOut {
            seq: bucket_seq,
            bucket_seq,
            super_bucket: r.get_by_name("super_bucket")?,
            day_epoch: r.get_by_name("day_epoch")?,
            payload_b64: r.get_by_name("payload_b64")?,
            padded_len: r.get_by_name("padded_len")?,
        });
    }
    let next_after_seq = entries.last().map_or(after_seq.max(0), |e| e.bucket_seq);
    Ok(DeadDropFeedOut {
        super_bucket,
        next_after_seq,
        entries,
    })
}

#[cfg(all(test, feature = "sqlite"))]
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
        // Must match sha256("pk_collegiate_a:20790")[0] & 0x07
        let expected = i64::from(sha256(b"pk_collegiate_a:20790")[0] & 0x07);
        assert_eq!(b1, expected);

        let saved = append_dead_drop_db(
            &db,
            &AppendDeadDropInput {
                super_bucket: b1,
                day_epoch: 20_790,
                box_id: Some(String::from("box_alpha_01")),
                box_quota_hmac: None,
                payload_b64: String::from("dGVzdF9jaXBoZXJ0ZXh0X2Jsb2JfMTI4X2J5dGVzX3BhZGRlZA=="),
                padded_len: 128,
            },
        )
        .expect("append dead drop");
        assert_eq!(saved.bucket_seq, 1);
        assert_eq!(saved.seq, 1);

        let feed = fetch_dead_drop_feed_db(&db, b1, 0, 16).expect("fetch feed");
        assert_eq!(feed.entries.len(), 1);
        assert_eq!(feed.entries[0].bucket_seq, 1);
        assert_eq!(feed.next_after_seq, 1);
        let json = serde_json::to_string(&feed.entries[0]).expect("serialize");
        assert!(!json.contains("box_id"));
        assert!(!json.contains("created_at"));
    }

    #[test]
    fn dead_drop_enforces_fixed_padded_steps_and_fifo_64_cap() {
        let db = CivicSqlDb::open_sqlite(std::path::Path::new(":memory:")).expect("open mem db");
        db.init_schema().expect("init schema");

        // Reject non-step padded_len
        assert!(
            append_dead_drop_db(
                &db,
                &AppendDeadDropInput {
                    super_bucket: 2,
                    day_epoch: 20_790,
                    box_id: None,
                    box_quota_hmac: None,
                    payload_b64: String::from("abc123"),
                    padded_len: 300,
                }
            )
            .is_err()
        );

        // Insert 66 items into bucket 2 -> FIFO cap keeps 64 newest (bucket_seq 3..=66)
        for i in 0..66 {
            let entry = append_dead_drop_db(
                &db,
                &AppendDeadDropInput {
                    super_bucket: 2,
                    day_epoch: 20_790,
                    box_id: None,
                    box_quota_hmac: None,
                    payload_b64: format!("cGFja2V0X3tpfQ==_{i}"),
                    padded_len: 512,
                },
            )
            .expect("append item");
            assert_eq!(entry.bucket_seq, i + 1);
        }

        let feed = fetch_dead_drop_feed_db(&db, 2, 0, 64).expect("fetch full bucket");
        assert_eq!(feed.entries.len(), 64);
        assert_eq!(feed.entries.first().map(|e| e.bucket_seq), Some(3));
        assert_eq!(feed.entries.last().map(|e| e.bucket_seq), Some(66));
    }

    #[test]
    fn dead_drop_enforces_box_quota_hmac_count_against_fifo_64_flood() {
        let db = CivicSqlDb::open_sqlite(std::path::Path::new(":memory:")).expect("open mem db");
        db.init_schema().expect("init schema");

        // Victim submits 1 legitimate message into bucket 5 under victim box quota
        let victim_hmac = hmac_sha256_hex(b"salt", b"victim_box:20791");
        let victim_entry = append_dead_drop_db(
            &db,
            &AppendDeadDropInput {
                super_bucket: 5,
                day_epoch: 20_791,
                box_id: None,
                box_quota_hmac: Some(victim_hmac),
                payload_b64: String::from("dmljdGltX3BheWxvYWQ="),
                padded_len: 128,
            },
        )
        .expect("victim append");

        // Attacker with one box_quota_hmac cannot flood past MAX_DEAD_DROP_PER_BOX_EPOCH (8 < 64)
        let attacker_hmac = hmac_sha256_hex(b"salt", b"attacker_box:20791");
        for i in 0..MAX_DEAD_DROP_PER_BOX_EPOCH {
            append_dead_drop_db(
                &db,
                &AppendDeadDropInput {
                    super_bucket: 5,
                    day_epoch: 20_791,
                    box_id: None,
                    box_quota_hmac: Some(attacker_hmac.clone()),
                    payload_b64: format!("YXR0YWNrX3tpfQ==_{i}"),
                    padded_len: 128,
                },
            )
            .expect("within daily box quota");
        }
        let flood_err = append_dead_drop_db(
            &db,
            &AppendDeadDropInput {
                super_bucket: 5,
                day_epoch: 20_791,
                box_id: None,
                box_quota_hmac: Some(attacker_hmac),
                payload_b64: String::from("Zmxvb2RfOV9ibG9ja2Vk"),
                padded_len: 128,
            },
        )
        .expect_err("9th packet in same box_quota_hmac + day_epoch must be rate-limited");
        assert!(matches!(flood_err, StoreError::Auth { status: 429, .. }));

        // Victim message was NOT evicted by FIFO-64!
        let feed = fetch_dead_drop_feed_db(&db, 5, 0, 64).expect("fetch feed");
        assert!(
            feed.entries.iter().any(|e| e.bucket_seq == victim_entry.bucket_seq),
            "victim dead-drop must survive attacker quota block"
        );
    }
}
