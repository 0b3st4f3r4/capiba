#![forbid(unsafe_code)]

use std::sync::Arc;

use capiba_core::ledger::{
    ChainVerification, GENESIS_HASH, LedgerRecord, compute_entry_hash, compute_merkle_root,
    verify_records, verify_records_from,
};
use capiba_core::civic_stoch::SpentCapabilities;
use capiba_core::sha256::sha256_hex;
use chrono::{DateTime, Utc};
use deadpool_postgres::GenericClient;
use serde_json::{Value, json};

use crate::error::{StoreError, StoreResult};
use crate::ledger_repo::{
    CheckpointProofBundle, IncrementalLedgerVerification, LedgerCheckpointOut, LedgerEntryOut,
    MerkleAnchorLogOut, canonical_json, utc_now_iso,
};
use crate::ports::{BoxFuture, LedgerStorePort, OutboxSignerContext};
use crate::pqc::{HybridKeypair, PQC_KEY_EPOCH_EVENT_TYPE, PqcKeyEpoch};

use super::{PostgresCivicStore, pg_err, vault_notif_fed::pg_emit_outbox_event};

pub(crate) const PG_LEDGER_XACT_LOCK_KEY: i64 = 7_242_001;
const PG_FROST_NONCE_XACT_LOCK_KEY: i64 = 7_242_002;

pub(crate) async fn pg_append_ledger_event<C: GenericClient + Sync>(
    client: &C,
    event_type: &str,
    entity_id: &str,
    payload: &Value,
    created_at: Option<&str>,
) -> StoreResult<LedgerEntryOut> {
    client
        .query_one("SELECT pg_advisory_xact_lock($1)", &[&PG_LEDGER_XACT_LOCK_KEY])
        .await
        .map_err(|e| pg_err("ledger_lock", e))?;
    let ts = created_at.map(String::from).unwrap_or_else(utc_now_iso);
    let payload_str = canonical_json(payload);
    let payload_hash = sha256_hex(payload_str.as_bytes());

    let last_row = client
        .query_opt(
            "SELECT seq, entry_hash FROM audit_ledger ORDER BY seq DESC LIMIT 1",
            &[],
        )
        .await
        .map_err(|e| pg_err("ledger_last", e))?;
    let (next_seq, prev_hash) = match last_row {
        None => (1_i64, String::from(GENESIS_HASH)),
        Some(r) => (r.get::<_, i64>(0) + 1, r.get::<_, String>(1)),
    };
    let entry_hash =
        compute_entry_hash(next_seq, event_type, entity_id, &payload_hash, &prev_hash, &ts);
    client
        .execute(
            "INSERT INTO audit_ledger (
                seq, event_type, entity_id, payload_json,
                payload_hash, prev_hash, entry_hash, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            &[
                &next_seq,
                &event_type,
                &entity_id,
                &payload_str,
                &payload_hash,
                &prev_hash,
                &entry_hash,
                &ts,
            ],
        )
        .await
        .map_err(|e| pg_err("ledger_insert", e))?;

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

pub(crate) async fn pg_create_signed_checkpoint<C: GenericClient + Sync>(
    client: &C,
    external_anchor_ref: Option<&str>,
    keypair: Option<&HybridKeypair>,
    created_at: Option<&str>,
) -> StoreResult<LedgerCheckpointOut> {
    client
        .query_one("SELECT pg_advisory_xact_lock($1)", &[&PG_LEDGER_XACT_LOCK_KEY])
        .await
        .map_err(|e| pg_err("cp_lock", e))?;
    let last_end_opt: Option<i64> = client
        .query_one("SELECT MAX(seq_end) FROM ledger_checkpoints", &[])
        .await
        .map_err(|e| pg_err("cp_max", e))?
        .get(0);
    let seq_start = last_end_opt.map(|v| v + 1).unwrap_or(1);

    let rows = client
        .query(
            "SELECT seq, entry_hash FROM audit_ledger WHERE seq >= $1 ORDER BY seq ASC",
            &[&seq_start],
        )
        .await
        .map_err(|e| pg_err("cp_entries", e))?;
    if rows.is_empty() {
        return Err(StoreError::BadRequest(String::from(
            "Nenhuma nova entrada no ledger para gerar checkpoint.",
        )));
    }
    let actual_start: i64 = rows[0].get(0);
    let actual_end: i64 = rows[rows.len() - 1].get(0);
    let hashes: Vec<String> = rows.into_iter().map(|r| r.get(1)).collect();
    let merkle_root = compute_merkle_root(&hashes)
        .ok_or_else(|| StoreError::BadRequest(String::from("Falha ao calcular Merkle root.")))?;
    let last_entry_hash = hashes[hashes.len() - 1].clone();
    let entry_count = hashes.len() as i64;
    let ts = created_at.map(String::from).unwrap_or_else(utc_now_iso);

    let (sig_scheme, sig_hex) = if let Some(kp) = keypair {
        let sign_msg =
            format!("checkpoint|{actual_start}|{actual_end}|{merkle_root}|{last_entry_hash}|{ts}");
        let env = kp.sign(sign_msg.as_bytes())?;
        (Some(env.signature_scheme), Some(env.combined_signature_hex))
    } else {
        (None, None)
    };

    let id_row = client
        .query_one(
            "INSERT INTO ledger_checkpoints (
                seq_start, seq_end, entry_count, merkle_root, last_entry_hash,
                external_anchor_ref, signature_scheme, signature_hex, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             RETURNING id",
            &[
                &actual_start,
                &actual_end,
                &entry_count,
                &merkle_root,
                &last_entry_hash,
                &external_anchor_ref,
                &sig_scheme,
                &sig_hex,
                &ts,
            ],
        )
        .await
        .map_err(|e| pg_err("cp_insert", e))?;
    let id: i64 = id_row.get(0);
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

    let anchor_payload = json!({
        "checkpoint_id": cp.id,
        "seq_start": cp.seq_start,
        "seq_end": cp.seq_end,
        "entry_count": cp.entry_count,
        "merkle_root": cp.merkle_root,
        "last_entry_hash": cp.last_entry_hash,
        "anchor_backend": "postgres",
        "external_anchor_ref": cp.external_anchor_ref,
    })
    .to_string();
    client
        .execute(
            "INSERT INTO merkle_anchors_log (
                checkpoint_id, seq_start, seq_end, entry_count, merkle_root, last_entry_hash,
                anchor_backend, external_anchor_ref, signature_scheme, signature_hex,
                payload_json, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
             ON CONFLICT (checkpoint_id) DO NOTHING",
            &[
                &cp.id,
                &cp.seq_start,
                &cp.seq_end,
                &cp.entry_count,
                &cp.merkle_root,
                &cp.last_entry_hash,
                &"postgres",
                &cp.external_anchor_ref,
                &cp.signature_scheme,
                &cp.signature_hex,
                &anchor_payload,
                &cp.created_at,
            ],
        )
        .await
        .map_err(|e| pg_err("cp_anchor_insert", e))?;

    Ok(cp)
}

pub(crate) async fn pg_latest_checkpoint<C: GenericClient + Sync>(
    client: &C,
) -> StoreResult<Option<LedgerCheckpointOut>> {
    let opt = client
        .query_opt(
            "SELECT id, seq_start, seq_end, entry_count, merkle_root, last_entry_hash,
                    external_anchor_ref, signature_scheme, signature_hex, created_at
             FROM ledger_checkpoints
             ORDER BY id DESC LIMIT 1",
            &[],
        )
        .await
        .map_err(|e| pg_err("cp_latest", e))?;
    Ok(opt.map(|r| LedgerCheckpointOut {
        id: r.get(0),
        seq_start: r.get(1),
        seq_end: r.get(2),
        entry_count: r.get(3),
        merkle_root: r.get(4),
        last_entry_hash: r.get(5),
        external_anchor_ref: r.get(6),
        signature_scheme: r.get(7),
        signature_hex: r.get(8),
        created_at: r.get(9),
    }))
}

pub(crate) async fn pg_list_pqc_key_epochs<C: GenericClient + Sync>(
    client: &C,
) -> StoreResult<Vec<PqcKeyEpoch>> {
    let rows = client
        .query(
            "SELECT payload_json FROM audit_ledger WHERE event_type = $1 ORDER BY seq ASC",
            &[&PQC_KEY_EPOCH_EVENT_TYPE],
        )
        .await
        .map_err(|e| pg_err("pqc_epochs", e))?;
    let mut out = Vec::new();
    for r in rows {
        let raw: String = r.get(0);
        if let Ok(epoch) = serde_json::from_str::<PqcKeyEpoch>(&raw) {
            out.push(epoch);
        }
    }
    Ok(out)
}

pub(crate) async fn pg_verify_full_chain<C: GenericClient + Sync>(
    client: &C,
) -> StoreResult<ChainVerification> {
    let rows = client
        .query(
            "SELECT seq, event_type, entity_id, payload_json,
                    payload_hash, prev_hash, entry_hash, created_at
             FROM audit_ledger
             ORDER BY seq ASC",
            &[],
        )
        .await
        .map_err(|e| pg_err("verify_full", e))?;
    let records: Vec<LedgerRecord> = rows
        .into_iter()
        .map(|r| LedgerRecord {
            seq: r.get(0),
            event_type: r.get(1),
            entity_id: r.get(2),
            payload_json: r.get(3),
            payload_hash: r.get(4),
            prev_hash: r.get(5),
            entry_hash: r.get(6),
            created_at: r.get(7),
        })
        .collect();
    Ok(verify_records(&records))
}

pub(crate) async fn pg_verify_incremental_from_checkpoint<C: GenericClient + Sync>(
    client: &C,
) -> StoreResult<IncrementalLedgerVerification> {
    let Some(cp) = pg_latest_checkpoint(client).await? else {
        let ver = pg_verify_full_chain(client).await?;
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

    let cp_hash_row = client
        .query_opt(
            "SELECT entry_hash FROM audit_ledger WHERE seq = $1",
            &[&cp.seq_end],
        )
        .await
        .map_err(|e| pg_err("verify_cp_hash", e))?;
    let Some(actual_cp_hash) = cp_hash_row.map(|r| r.get::<_, String>(0)) else {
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

    let delta_rows = client
        .query(
            "SELECT seq, event_type, entity_id, payload_json,
                    payload_hash, prev_hash, entry_hash, created_at
             FROM audit_ledger
             WHERE seq > $1
             ORDER BY seq ASC",
            &[&cp.seq_end],
        )
        .await
        .map_err(|e| pg_err("verify_delta", e))?;
    let delta: Vec<LedgerRecord> = delta_rows
        .into_iter()
        .map(|r| LedgerRecord {
            seq: r.get(0),
            event_type: r.get(1),
            entity_id: r.get(2),
            payload_json: r.get(3),
            payload_hash: r.get(4),
            prev_hash: r.get(5),
            entry_hash: r.get(6),
            created_at: r.get(7),
        })
        .collect();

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

pub(crate) async fn pg_consume_capability<C: GenericClient + Sync>(
    client: &C,
    capability_id_hex: &str,
    expires_at: &str,
) -> StoreResult<bool> {
    let decoded = hex::decode(capability_id_hex.trim())
        .map_err(|_| StoreError::BadRequest(String::from("capability_id_hex inválido.")))?;
    let cap_bytes: [u8; 32] = decoded.try_into().map_err(|_| {
        StoreError::BadRequest(String::from(
            "capability_id_hex deve representar exatamente 32 bytes.",
        ))
    })?;
    let canonical_id = hex::encode(cap_bytes);

    let exp_dt = DateTime::parse_from_rfc3339(expires_at.trim()).map_err(|_| {
        StoreError::BadRequest(String::from("expires_at inválido (esperado RFC3339)."))
    })?;
    if exp_dt.with_timezone(&Utc) <= Utc::now() {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Capacidade expirada."),
        });
    }

    let mut set = SpentCapabilities::new();
    let _ = set.consume(cap_bytes);
    let exp_trimmed = expires_at.trim();
    let rows = client
        .execute(
            "INSERT INTO consumed_capabilities (capability_id, expires_at)
             VALUES ($1, $2)
             ON CONFLICT(capability_id) DO NOTHING",
            &[&canonical_id, &exp_trimmed],
        )
        .await
        .map_err(|e| pg_err("consume_cap", e))?;
    Ok(rows > 0)
}

impl LedgerStorePort for PostgresCivicStore {
    fn verify_incremental_from_checkpoint<'a>(
        &'a self,
    ) -> BoxFuture<'a, StoreResult<IncrementalLedgerVerification>> {
        Box::pin(async move {
            let client = self.client().await?;
            pg_verify_incremental_from_checkpoint(&client).await
        })
    }

    fn verify_full_chain<'a>(&'a self) -> BoxFuture<'a, StoreResult<ChainVerification>> {
        Box::pin(async move {
            let client = self.client().await?;
            pg_verify_full_chain(&client).await
        })
    }

    fn latest_checkpoint<'a>(&'a self) -> BoxFuture<'a, StoreResult<Option<LedgerCheckpointOut>>> {
        Box::pin(async move {
            let client = self.client().await?;
            pg_latest_checkpoint(&client).await
        })
    }

    fn list_checkpoints<'a>(
        &'a self,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<LedgerCheckpointOut>>> {
        Box::pin(async move {
            let client = self.client().await?;
            let clamped = i64::try_from(limit.clamp(1, 5_000)).unwrap_or(1_000);
            let rows = client
                .query(
                    "SELECT id, seq_start, seq_end, entry_count, merkle_root, last_entry_hash,
                            external_anchor_ref, signature_scheme, signature_hex, created_at
                     FROM ledger_checkpoints
                     ORDER BY id ASC
                     LIMIT $1",
                    &[&clamped],
                )
                .await
                .map_err(|e| pg_err("list_cps", e))?;
            Ok(rows
                .into_iter()
                .map(|r| LedgerCheckpointOut {
                    id: r.get(0),
                    seq_start: r.get(1),
                    seq_end: r.get(2),
                    entry_count: r.get(3),
                    merkle_root: r.get(4),
                    last_entry_hash: r.get(5),
                    external_anchor_ref: r.get(6),
                    signature_scheme: r.get(7),
                    signature_hex: r.get(8),
                    created_at: r.get(9),
                })
                .collect())
        })
    }

    fn list_pqc_key_epochs<'a>(&'a self) -> BoxFuture<'a, StoreResult<Vec<PqcKeyEpoch>>> {
        Box::pin(async move {
            let client = self.client().await?;
            pg_list_pqc_key_epochs(&client).await
        })
    }

    fn register_pqc_key_epoch<'a>(
        &'a self,
        kp: Arc<HybridKeypair>,
        valid_from_seq: i64,
        valid_until_seq: Option<i64>,
        rotated_from_fingerprint: Option<&'a str>,
        reason: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<PqcKeyEpoch>> {
        let prev_fp = rotated_from_fingerprint.map(str::to_owned);
        let rsn = reason.map(str::to_owned);
        Box::pin(async move {
            self.ensure_writable()?;
            let mut client = self.client().await?;
            let tx = client
                .transaction()
                .await
                .map_err(|e| pg_err("epoch_tx", e))?;
            let pub_info = kp.public_key_info();
            let ts = utc_now_iso();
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
                rotated_from_fingerprint: prev_fp,
                reason: rsn,
                registered_at: ts.clone(),
            };
            let payload = serde_json::to_value(&epoch)
                .map_err(|e| StoreError::Crypto(format!("Erro ao serializar PqcKeyEpoch: {e}")))?;
            let _ = pg_append_ledger_event(&tx, PQC_KEY_EPOCH_EVENT_TYPE, &epoch_id, &payload, Some(&ts)).await?;
            tx.commit().await.map_err(|e| pg_err("epoch_commit", e))?;
            Ok(epoch)
        })
    }

    fn create_signed_checkpoint<'a>(
        &'a self,
        external_anchor_ref: Option<&'a str>,
        keypair: Option<Arc<HybridKeypair>>,
        created_at: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<LedgerCheckpointOut>> {
        let anchor = external_anchor_ref.map(str::to_owned);
        let ts = created_at.map(str::to_owned);
        Box::pin(async move {
            self.ensure_writable()?;
            let mut client = self.client().await?;
            let tx = client
                .transaction()
                .await
                .map_err(|e| pg_err("cp_tx", e))?;
            let cp = pg_create_signed_checkpoint(
                &tx,
                anchor.as_deref(),
                keypair.as_deref(),
                ts.as_deref(),
            )
            .await?;
            tx.commit().await.map_err(|e| pg_err("cp_commit", e))?;
            Ok(cp)
        })
    }

    fn get_checkpoint_proof<'a>(
        &'a self,
        checkpoint_id: i64,
    ) -> BoxFuture<'a, StoreResult<CheckpointProofBundle>> {
        Box::pin(async move {
            let client = self.client().await?;
            let cp_opt = client
                .query_opt(
                    "SELECT id, seq_start, seq_end, entry_count, merkle_root, last_entry_hash,
                            external_anchor_ref, signature_scheme, signature_hex, created_at
                     FROM ledger_checkpoints
                     WHERE id = $1",
                    &[&checkpoint_id],
                )
                .await
                .map_err(|e| pg_err("proof_cp", e))?;
            let Some(cpr) = cp_opt else {
                return Err(StoreError::NotFound(format!(
                    "Checkpoint #{checkpoint_id} não encontrado."
                )));
            };
            let cp = LedgerCheckpointOut {
                id: cpr.get(0),
                seq_start: cpr.get(1),
                seq_end: cpr.get(2),
                entry_count: cpr.get(3),
                merkle_root: cpr.get(4),
                last_entry_hash: cpr.get(5),
                external_anchor_ref: cpr.get(6),
                signature_scheme: cpr.get(7),
                signature_hex: cpr.get(8),
                created_at: cpr.get(9),
            };

            let expected_prev = if cp.seq_start <= 1 {
                String::from(GENESIS_HASH)
            } else {
                client
                    .query_opt(
                        "SELECT entry_hash FROM audit_ledger WHERE seq = $1",
                        &[&(cp.seq_start - 1)],
                    )
                    .await
                    .map_err(|e| pg_err("proof_prev", e))?
                    .map(|r| r.get::<_, String>(0))
                    .unwrap_or_default()
            };

            let entry_rows = client
                .query(
                    "SELECT seq, event_type, entity_id, payload_json,
                            payload_hash, prev_hash, entry_hash, created_at
                     FROM audit_ledger
                     WHERE seq BETWEEN $1 AND $2
                     ORDER BY seq ASC",
                    &[&cp.seq_start, &cp.seq_end],
                )
                .await
                .map_err(|e| pg_err("proof_entries", e))?;
            let entries: Vec<LedgerEntryOut> = entry_rows
                .into_iter()
                .map(|r| LedgerEntryOut {
                    seq: r.get(0),
                    event_type: r.get(1),
                    entity_id: r.get(2),
                    payload_json: r.get(3),
                    payload_hash: r.get(4),
                    prev_hash: r.get(5),
                    entry_hash: r.get(6),
                    created_at: r.get(7),
                })
                .collect();

            let leaf_hashes: Vec<String> = entries.iter().map(|e| e.entry_hash.clone()).collect();
            let merkle_root_matches =
                compute_merkle_root(&leaf_hashes).as_deref() == Some(cp.merkle_root.as_str());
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
        })
    }

    fn append_event<'a>(
        &'a self,
        event_type: &'a str,
        entity_id: &'a str,
        payload: &'a Value,
        created_at: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<LedgerEntryOut>> {
        let et = event_type.to_owned();
        let eid = entity_id.to_owned();
        let pl = payload.clone();
        let ts = created_at.map(str::to_owned);
        Box::pin(async move {
            self.append_ledger_event(&et, &eid, &pl, ts.as_deref())
                .await
        })
    }

    fn consume_capability<'a>(
        &'a self,
        capability_id_hex: &'a str,
        expires_at: &'a str,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<bool>> {
        let cap = capability_id_hex.to_owned();
        let exp = expires_at.to_owned();
        let ctx_opt = outbox_ctx.cloned();
        Box::pin(async move {
            self.ensure_writable()?;
            let mut client = self.client().await?;
            let tx = client
                .transaction()
                .await
                .map_err(|e| pg_err("cap_tx", e))?;
            let fresh = pg_consume_capability(&tx, &cap, &exp).await?;
            if fresh && let Some(ref ctx) = ctx_opt {
                let _ = pg_emit_outbox_event(
                    &tx,
                    ctx,
                    "consumed_capabilities",
                    &cap,
                    &cap,
                    &json!({
                        "capability_id": cap,
                        "expires_at": exp,
                    }),
                    false,
                )
                .await?;
            }
            tx.commit().await.map_err(|e| pg_err("cap_commit", e))?;
            Ok(fresh)
        })
    }

    fn consume_frost_nonce<'a>(
        &'a self,
        nonce_consumption_id_hex: &'a str,
        ceremony_id_hex: Option<&'a str>,
        assembly_id_hex: &'a str,
        ucan_cid_hex: &'a str,
        attempt: u64,
        guardian_id: u16,
    ) -> BoxFuture<'a, StoreResult<bool>> {
        let cid = nonce_consumption_id_hex.trim().to_owned();
        let cer_id = ceremony_id_hex
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let aid = assembly_id_hex.trim().to_owned();
        let ucid = ucan_cid_hex.trim().to_owned();
        Box::pin(async move {
            self.ensure_writable()?;
            if cid.is_empty() || aid.is_empty() || ucid.is_empty() || attempt == 0 {
                return Err(StoreError::BadRequest(String::from(
                    "Parâmetros inválidos para consumo atômico de nonce FROST.",
                )));
            }
            let attempt_i64 = i64::try_from(attempt).map_err(|_| {
                StoreError::BadRequest(String::from("attempt FROST excede i64::MAX."))
            })?;
            let guardian_i32 = i32::from(guardian_id);
            let mut client = self.client().await?;
            let tx = client
                .transaction()
                .await
                .map_err(|e| pg_err("frost_nonce_tx", e))?;
            tx.query_one(
                "SELECT pg_advisory_xact_lock($1)",
                &[&PG_FROST_NONCE_XACT_LOCK_KEY],
            )
            .await
            .map_err(|e| pg_err("frost_nonce_lock", e))?;

            let max_prev: Option<i64> = tx
                .query_opt(
                    "SELECT MAX(attempt) FROM frost_consumed_nonces
                     WHERE assembly_id_hex = $1 AND ucan_cid_hex = $2 AND guardian_id = $3",
                    &[&aid, &ucid, &guardian_i32],
                )
                .await
                .map_err(|e| pg_err("frost_nonce_max", e))?
                .and_then(|r| r.get(0));
            if max_prev.is_some_and(|prev| attempt_i64 <= prev) {
                return Ok(false);
            }
            let now = utc_now_iso();
            let inserted = tx
                .execute(
                    "INSERT INTO frost_consumed_nonces (
                        nonce_consumption_id_hex, ceremony_id_hex, assembly_id_hex, ucan_cid_hex,
                        attempt, guardian_id, consumed_at
                     ) VALUES ($1, $2, $3, $4, $5, $6, $7)
                     ON CONFLICT (nonce_consumption_id_hex) DO NOTHING",
                    &[&cid, &cer_id, &aid, &ucid, &attempt_i64, &guardian_i32, &now],
                )
                .await
                .map_err(|e| pg_err("frost_nonce_insert", e))?;
            tx.commit()
                .await
                .map_err(|e| pg_err("frost_nonce_commit", e))?;
            Ok(inserted > 0)
        })
    }

    fn record_merkle_anchor<'a>(
        &'a self,
        checkpoint_id: i64,
        anchor_backend: &'a str,
        external_anchor_ref: Option<&'a str>,
        payload_json: &'a str,
    ) -> BoxFuture<'a, StoreResult<MerkleAnchorLogOut>> {
        let backend = anchor_backend.trim().to_owned();
        let ext_ref = external_anchor_ref
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let payload = if payload_json.trim().is_empty() {
            String::from("{}")
        } else {
            payload_json.trim().to_owned()
        };
        Box::pin(async move {
            self.ensure_writable()?;
            let mut client = self.client().await?;
            let tx = client
                .transaction()
                .await
                .map_err(|e| pg_err("anchor_tx", e))?;
            let cp_row = tx
                .query_opt(
                    "SELECT seq_start, seq_end, entry_count, merkle_root, last_entry_hash,
                            external_anchor_ref, signature_scheme, signature_hex, created_at
                     FROM ledger_checkpoints WHERE id = $1",
                    &[&checkpoint_id],
                )
                .await
                .map_err(|e| pg_err("anchor_cp", e))?
                .ok_or_else(|| {
                    StoreError::NotFound(format!("Checkpoint #{checkpoint_id} não encontrado."))
                })?;
            let seq_start: i64 = cp_row.get(0);
            let seq_end: i64 = cp_row.get(1);
            let entry_count: i64 = cp_row.get(2);
            let merkle_root: String = cp_row.get(3);
            let last_entry_hash: String = cp_row.get(4);
            let cp_ext_ref: Option<String> = cp_row.get(5);
            let signature_scheme: Option<String> = cp_row.get(6);
            let signature_hex: Option<String> = cp_row.get(7);
            let created_at: String = cp_row.get(8);
            let eff_ref = ext_ref.or(cp_ext_ref);
            let eff_backend = if backend.is_empty() {
                String::from("postgres")
            } else {
                backend
            };

            tx.execute(
                "INSERT INTO merkle_anchors_log (
                    checkpoint_id, seq_start, seq_end, entry_count, merkle_root, last_entry_hash,
                    anchor_backend, external_anchor_ref, signature_scheme, signature_hex,
                    payload_json, created_at
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
                 ON CONFLICT (checkpoint_id) DO NOTHING",
                &[
                    &checkpoint_id,
                    &seq_start,
                    &seq_end,
                    &entry_count,
                    &merkle_root,
                    &last_entry_hash,
                    &eff_backend,
                    &eff_ref,
                    &signature_scheme,
                    &signature_hex,
                    &payload,
                    &created_at,
                ],
            )
            .await
            .map_err(|e| pg_err("anchor_insert", e))?;

            let row = tx
                .query_one(
                    "SELECT id, checkpoint_id, seq_start, seq_end, entry_count, merkle_root, last_entry_hash,
                            anchor_backend, external_anchor_ref, signature_scheme, signature_hex,
                            payload_json, created_at
                     FROM merkle_anchors_log
                     WHERE checkpoint_id = $1",
                    &[&checkpoint_id],
                )
                .await
                .map_err(|e| pg_err("anchor_fetch", e))?;
            tx.commit()
                .await
                .map_err(|e| pg_err("anchor_commit", e))?;
            Ok(MerkleAnchorLogOut {
                id: row.get(0),
                checkpoint_id: row.get(1),
                seq_start: row.get(2),
                seq_end: row.get(3),
                entry_count: row.get(4),
                merkle_root: row.get(5),
                last_entry_hash: row.get(6),
                anchor_backend: row.get(7),
                external_anchor_ref: row.get(8),
                signature_scheme: row.get(9),
                signature_hex: row.get(10),
                payload_json: row.get(11),
                created_at: row.get(12),
            })
        })
    }

    fn list_merkle_anchors<'a>(
        &'a self,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<MerkleAnchorLogOut>>> {
        let lim = i64::try_from(limit.clamp(1, 5_000)).unwrap_or(5_000);
        Box::pin(async move {
            let client = self.client().await?;
            let rows = client
                .query(
                    "SELECT id, checkpoint_id, seq_start, seq_end, entry_count, merkle_root, last_entry_hash,
                            anchor_backend, external_anchor_ref, signature_scheme, signature_hex,
                            payload_json, created_at
                     FROM merkle_anchors_log
                     ORDER BY id DESC
                     LIMIT $1",
                    &[&lim],
                )
                .await
                .map_err(|e| pg_err("list_anchors", e))?;
            Ok(rows
                .into_iter()
                .map(|r| MerkleAnchorLogOut {
                    id: r.get(0),
                    checkpoint_id: r.get(1),
                    seq_start: r.get(2),
                    seq_end: r.get(3),
                    entry_count: r.get(4),
                    merkle_root: r.get(5),
                    last_entry_hash: r.get(6),
                    anchor_backend: r.get(7),
                    external_anchor_ref: r.get(8),
                    signature_scheme: r.get(9),
                    signature_hex: r.get(10),
                    payload_json: r.get(11),
                    created_at: r.get(12),
                })
                .collect())
        })
    }
}
