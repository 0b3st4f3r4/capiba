//! Host-side bitemporal two-tape custody ledger backed by `redb` (2PC + immediate durability)
//! and keyed RFC 2104 `HMAC-SHA256` per-read integrity verification.
//!
//! Preserves strict linear `SPENT_UCANS` anti-replay records and `REFUSED_R2_TARGETS` across
//! `rollback_r0`, keeps `CONTROL_TAPE`, `CONTINGENCY_TAPE`, and `REOPEN_LOG` immutable, and
//! guards counter-inductive frame reopenings behind positive custodian escrow.

mod codec;
mod error;
mod tables;

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use capiba_core::sha256::{Sha256, hex_encode};
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::{RngCore, SeedableRng};
use redb::{Database, Durability, ReadableTable};

pub use self::codec::{
    CounterInductiveReopen, CustodyBackupReceipt, CustodyHeads, TapeRecord,
};
pub use self::error::CustodyError;
pub use self::tables::{
    CARE_LEDGER_STATE, CEREMONY_ATTEMPTS, CONTINGENCY_TAPE, CONTROL_TAPE, DELEGATION_SEQS,
    EMERGENCY_LEASES, GUARDIAN_EPOCH_KEYS, META, R0_SNAPSHOTS, REFUSED_R2_TARGETS, REOPEN_LOG,
    SPENT_UCANS, VAULT_SEAL_INDEX,
};

use self::codec::{
    SnapshotRecord, build_reopen_record, build_tape_record, compute_key_tag,
    decode_authenticated_blob, decode_heads, decode_reopen_record, decode_snapshot,
    decode_tape_record, encode_authenticated_blob, encode_ceremony_attempt, encode_deleg_seq,
    encode_heads, encode_reopen_record, encode_snapshot, encode_tape_record,
    encode_vault_seal_index, ensure_bitemporal, seal_guardian_epoch_payload,
    verify_and_unseal_guardian_epoch_payload, verify_ceremony_attempt, verify_deleg_seq,
    verify_prev_link, verify_tag, verify_vault_seal_index,
};
use self::error::map_storage;
use self::tables::{
    DOMAIN_CARE_LEDGER, DOMAIN_CONTINGENCY, DOMAIN_CONTROL, DOMAIN_EMERGENCY_LEASE,
    DOMAIN_R2_REFUSAL, DOMAIN_UCAN, META_HEADS_KEY,
};

#[cfg(test)]
const DEFAULT_LOCAL_MAC_KEY: [u8; 32] = *b"stoch-custody:default-mac-key-v1";

/// Encodes `(domain_hash, epoch_hash)` (e.g., `(assembly_id, ucan_cid)`) into a 64-byte key
/// for [`CEREMONY_ATTEMPTS`].
#[must_use]
pub fn ceremony_attempt_key(domain_hash: &[u8; 32], epoch_hash: &[u8; 32]) -> [u8; 64] {
    let mut out = [0_u8; 64];
    out[..32].copy_from_slice(domain_hash);
    out[32..].copy_from_slice(epoch_hash);
    out
}

/// Host custody ledger wrapping `redb` (2PC + `Durability::Immediate`) and keyed `HMAC-SHA256`.
pub struct CustodyLedger {
    db: Database,
    db_path: PathBuf,
    mac_key: [u8; 32],
    io_gate: RwLock<()>,
    snapshot_temp_seq: AtomicU64,
}

impl CustodyLedger {
    /// Test-only helper opening a custody database under a fixed local fixture key.
    /// Non-test callers must supply an externally managed key via [`Self::open_with_key`].
    #[cfg(test)]
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CustodyError> {
        Self::open_with_key(path, DEFAULT_LOCAL_MAC_KEY)
    }

    /// Opens or initializes a custody database at `path` authenticated with `mac_key`
    /// (`RFC 2104` `HMAC-SHA256`), verifying existing metadata integrity under that key.
    pub fn open_with_key(path: impl AsRef<Path>, mac_key: [u8; 32]) -> Result<Self, CustodyError> {
        let db_path = path.as_ref().to_path_buf();
        let db = Database::create(&db_path).map_err(map_storage)?;
        {
            let mut tx = db.begin_write().map_err(map_storage)?;
            tx.set_durability(Durability::Immediate);
            tx.set_two_phase_commit(true);
            {
                let _ = tx.open_table(CONTROL_TAPE).map_err(map_storage)?;
                let _ = tx.open_table(CONTINGENCY_TAPE).map_err(map_storage)?;
                let _ = tx.open_table(REOPEN_LOG).map_err(map_storage)?;
                let _ = tx.open_table(SPENT_UCANS).map_err(map_storage)?;
                let _ = tx.open_table(REFUSED_R2_TARGETS).map_err(map_storage)?;
                let _ = tx.open_table(R0_SNAPSHOTS).map_err(map_storage)?;
                let _ = tx.open_table(DELEGATION_SEQS).map_err(map_storage)?;
                let _ = tx.open_table(CEREMONY_ATTEMPTS).map_err(map_storage)?;
                let _ = tx.open_table(GUARDIAN_EPOCH_KEYS).map_err(map_storage)?;
                let _ = tx.open_table(EMERGENCY_LEASES).map_err(map_storage)?;
                let _ = tx.open_table(CARE_LEDGER_STATE).map_err(map_storage)?;
                let _ = tx.open_table(VAULT_SEAL_INDEX).map_err(map_storage)?;
                let mut meta = tx.open_table(META).map_err(map_storage)?;
                let existing = meta
                    .get(META_HEADS_KEY)
                    .map_err(map_storage)?
                    .map(|g| decode_heads(&mac_key, g.value()));
                match existing {
                    Some(res) => {
                        let _ = res?;
                    }
                    None => {
                        let init = CustodyHeads {
                            control_active_seq: 0,
                            control_total_sealed: 0,
                            contingency_active_seq: 0,
                            contingency_total_sealed: 0,
                            reopen_total: 0,
                        };
                        let bytes = encode_heads(&mac_key, &init)?;
                        meta.insert(META_HEADS_KEY, bytes.as_slice())
                            .map_err(map_storage)?;
                    }
                }
            }
            tx.commit().map_err(map_storage)?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600)).map_err(|e| {
                CustodyError::Storage(format!(
                    "Falha ao aplicar permissão 0o600 em '{}': {e}",
                    db_path.display()
                ))
            })?;
        }
        Ok(Self {
            db,
            db_path,
            mac_key,
            io_gate: RwLock::new(()),
            snapshot_temp_seq: AtomicU64::new(0),
        })
    }

    fn begin_durable_write(
        &self,
    ) -> Result<(redb::WriteTransaction, std::sync::RwLockReadGuard<'_, ()>), CustodyError> {
        let gate = self
            .io_gate
            .read()
            .map_err(|_| CustodyError::Storage("custody io_gate poisoned".to_string()))?;
        let mut tx = self.db.begin_write().map_err(map_storage)?;
        tx.set_durability(Durability::Immediate);
        tx.set_two_phase_commit(true);
        Ok((tx, gate))
    }

    /// Reads and `HMAC`-verifies the current operational heads and seal totals.
    pub fn heads(&self) -> Result<CustodyHeads, CustodyError> {
        let tx = self.db.begin_read().map_err(map_storage)?;
        let meta = tx.open_table(META).map_err(map_storage)?;
        let guard = meta
            .get(META_HEADS_KEY)
            .map_err(map_storage)?
            .ok_or(CustodyError::MissingRecord("custody heads metadata absent"))?;
        decode_heads(&self.mac_key, guard.value())
    }

    /// Appends a bitemporal record (`valid_ts <= tx_ts`) to [`CONTROL_TAPE`] with 2PC durability.
    pub fn append_control(
        &self,
        valid_ts: u64,
        tx_ts: u64,
        payload: &[u8],
    ) -> Result<TapeRecord, CustodyError> {
        self.append_tape(true, valid_ts, tx_ts, payload)
    }

    /// Appends a bitemporal record (`valid_ts <= tx_ts`) to [`CONTINGENCY_TAPE`] with 2PC durability.
    pub fn append_contingency(
        &self,
        valid_ts: u64,
        tx_ts: u64,
        payload: &[u8],
    ) -> Result<TapeRecord, CustodyError> {
        self.append_tape(false, valid_ts, tx_ts, payload)
    }

    /// Atomically appends a bitemporal record (`valid_ts <= tx_ts`) to [`CONTROL_TAPE`] and records
    /// an HMAC-authenticated secondary index mapping `seal_id -> control_seq` in [`VAULT_SEAL_INDEX`].
    pub fn append_control_indexed_vault_seal(
        &self,
        seal_id: &str,
        valid_ts: u64,
        tx_ts: u64,
        payload: &[u8],
    ) -> Result<TapeRecord, CustodyError> {
        self.append_tape_with_optional_vault_seal(true, Some(seal_id), valid_ts, tx_ts, payload)
    }

    fn append_tape(
        &self,
        is_control: bool,
        valid_ts: u64,
        tx_ts: u64,
        payload: &[u8],
    ) -> Result<TapeRecord, CustodyError> {
        self.append_tape_with_optional_vault_seal(is_control, None, valid_ts, tx_ts, payload)
    }

    fn append_tape_with_optional_vault_seal(
        &self,
        is_control: bool,
        vault_seal_id: Option<&str>,
        valid_ts: u64,
        tx_ts: u64,
        payload: &[u8],
    ) -> Result<TapeRecord, CustodyError> {
        ensure_bitemporal(valid_ts, tx_ts)?;
        let domain = if is_control {
            DOMAIN_CONTROL
        } else {
            DOMAIN_CONTINGENCY
        };
        let (tx, _gate) = self.begin_durable_write()?;
        let record = {
            let mut meta = tx.open_table(META).map_err(map_storage)?;
            let mut heads = {
                let raw = meta
                    .get(META_HEADS_KEY)
                    .map_err(map_storage)?
                    .ok_or(CustodyError::MissingRecord("custody heads missing"))?;
                decode_heads(&self.mac_key, raw.value())?
            };

            let mut tape = tx
                .open_table(if is_control {
                    CONTROL_TAPE
                } else {
                    CONTINGENCY_TAPE
                })
                .map_err(map_storage)?;

            let prev_seq = if is_control {
                heads.control_active_seq
            } else {
                heads.contingency_active_seq
            };
            let prev_hash = if prev_seq == 0 {
                [0_u8; 32]
            } else {
                let raw_prev = tape
                    .get(prev_seq)
                    .map_err(map_storage)?
                    .ok_or(CustodyError::IntegrityCorruption(
                        "active head sequence missing from tape",
                    ))?;
                decode_tape_record(&self.mac_key, domain, prev_seq, raw_prev.value())?.seal_hash
            };

            let total_ref = if is_control {
                &mut heads.control_total_sealed
            } else {
                &mut heads.contingency_total_sealed
            };
            let new_seq = total_ref.checked_add(1).ok_or(CustodyError::Overflow)?;
            *total_ref = new_seq;
            if is_control {
                heads.control_active_seq = new_seq;
            } else {
                heads.contingency_active_seq = new_seq;
            }

            let record = build_tape_record(
                &self.mac_key,
                domain,
                new_seq,
                valid_ts,
                tx_ts,
                prev_seq,
                prev_hash,
                payload,
            )?;
            let encoded = encode_tape_record(&record);
            tape.insert(new_seq, encoded.as_slice())
                .map_err(map_storage)?;

            let heads_bytes = encode_heads(&self.mac_key, &heads)?;
            meta.insert(META_HEADS_KEY, heads_bytes.as_slice())
                .map_err(map_storage)?;
            if is_control && let Some(seal_id) = vault_seal_id {
                let encoded_idx = encode_vault_seal_index(&self.mac_key, seal_id, record.seq)?;
                let mut idx_table = tx.open_table(VAULT_SEAL_INDEX).map_err(map_storage)?;
                idx_table
                    .insert(seal_id, &encoded_idx)
                    .map_err(map_storage)?;
            }
            record
        };
        tx.commit().map_err(map_storage)?;
        Ok(record)
    }

    /// Looks up a vault seal in [`VAULT_SEAL_INDEX`] (verifying HMAC) and returns its
    /// authenticated [`CONTROL_TAPE`] record in O(1), or `None` for legacy unindexed seals.
    pub fn lookup_vault_seal_record(&self, seal_id: &str) -> Result<Option<TapeRecord>, CustodyError> {
        let tx = self.db.begin_read().map_err(map_storage)?;
        let table = tx.open_table(VAULT_SEAL_INDEX).map_err(map_storage)?;
        match table.get(seal_id).map_err(map_storage)? {
            Some(guard) => {
                let seq = verify_vault_seal_index(&self.mac_key, seal_id, guard.value())?;
                drop(table);
                drop(tx);
                self.read_control(seq).map(Some)
            }
            None => Ok(None),
        }
    }

    /// Reads and `HMAC`-verifies control record `seq` (rejects tampering via `IntegrityCorruption`).
    pub fn read_control(&self, seq: u64) -> Result<TapeRecord, CustodyError> {
        self.read_tape(true, seq)
    }

    /// Reads and `HMAC`-verifies contingency record `seq` (rejects tampering via `IntegrityCorruption`).
    pub fn read_contingency(&self, seq: u64) -> Result<TapeRecord, CustodyError> {
        self.read_tape(false, seq)
    }

    fn read_tape(&self, is_control: bool, seq: u64) -> Result<TapeRecord, CustodyError> {
        let domain = if is_control {
            DOMAIN_CONTROL
        } else {
            DOMAIN_CONTINGENCY
        };
        let tx = self.db.begin_read().map_err(map_storage)?;
        let tape = tx
            .open_table(if is_control {
                CONTROL_TAPE
            } else {
                CONTINGENCY_TAPE
            })
            .map_err(map_storage)?;
        let guard = tape
            .get(seq)
            .map_err(map_storage)?
            .ok_or(CustodyError::MissingRecord("tape sequence absent"))?;
        decode_tape_record(&self.mac_key, domain, seq, guard.value())
    }

    /// Atomically consumes a linear `UCAN` identifier if unseen, returning `ReplayRejected` if spent.
    pub fn consume_ucan(&self, ucan_id: &[u8; 32]) -> Result<(), CustodyError> {
        let (tx, _gate) = self.begin_durable_write()?;
        {
            let mut table = tx.open_table(SPENT_UCANS).map_err(map_storage)?;
            let existing = table.get(ucan_id).map_err(map_storage)?.map(|g| *g.value());
            if let Some(tag) = existing {
                verify_tag(&self.mac_key, DOMAIN_UCAN, ucan_id, &tag)?;
                return Err(CustodyError::ReplayRejected(*ucan_id));
            }
            let tag = compute_key_tag(&self.mac_key, DOMAIN_UCAN, ucan_id)?;
            table.insert(ucan_id, &tag).map_err(map_storage)?;
        }
        tx.commit().map_err(map_storage)?;
        Ok(())
    }

    /// Checks and `HMAC`-verifies whether `ucan_id` is marked spent.
    pub fn is_ucan_spent(&self, ucan_id: &[u8; 32]) -> Result<bool, CustodyError> {
        let tx = self.db.begin_read().map_err(map_storage)?;
        let table = tx.open_table(SPENT_UCANS).map_err(map_storage)?;
        match table.get(ucan_id).map_err(map_storage)? {
            Some(tag) => {
                verify_tag(&self.mac_key, DOMAIN_UCAN, ucan_id, tag.value())?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Records a persistent peaceful lineage refusal target (`REFUSED_R2_TARGETS`).
    pub fn refuse_r2_target(&self, target_id: &[u8; 32]) -> Result<(), CustodyError> {
        let (tx, _gate) = self.begin_durable_write()?;
        {
            let mut table = tx.open_table(REFUSED_R2_TARGETS).map_err(map_storage)?;
            let existing = table
                .get(target_id)
                .map_err(map_storage)?
                .map(|g| *g.value());
            if let Some(tag) = existing {
                verify_tag(&self.mac_key, DOMAIN_R2_REFUSAL, target_id, &tag)?;
                return Ok(());
            }
            let tag = compute_key_tag(&self.mac_key, DOMAIN_R2_REFUSAL, target_id)?;
            table.insert(target_id, &tag).map_err(map_storage)?;
        }
        tx.commit().map_err(map_storage)?;
        Ok(())
    }

    /// Checks and `HMAC`-verifies whether `target_id` is recorded in `REFUSED_R2_TARGETS`.
    pub fn is_r2_refused(&self, target_id: &[u8; 32]) -> Result<bool, CustodyError> {
        let tx = self.db.begin_read().map_err(map_storage)?;
        let table = tx.open_table(REFUSED_R2_TARGETS).map_err(map_storage)?;
        match table.get(target_id).map_err(map_storage)? {
            Some(tag) => {
                verify_tag(&self.mac_key, DOMAIN_R2_REFUSAL, target_id, tag.value())?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Hot-revokes a prior peaceful lineage refusal (`r2-unrefuse`), leaving `SPENT_UCANS`
    /// and all sealed tape records intact.
    ///
    /// Returns `Ok(true)` if an existing verified refusal entry was removed, `Ok(false)` if absent.
    pub fn unrefuse_r2_target(&self, target_id: &[u8; 32]) -> Result<bool, CustodyError> {
        let (tx, _gate) = self.begin_durable_write()?;
        let removed = {
            let mut table = tx.open_table(REFUSED_R2_TARGETS).map_err(map_storage)?;
            let existing = table
                .get(target_id)
                .map_err(map_storage)?
                .map(|g| *g.value());
            if let Some(tag) = existing {
                verify_tag(&self.mac_key, DOMAIN_R2_REFUSAL, target_id, &tag)?;
                let _ = table.remove(target_id).map_err(map_storage)?;
                true
            } else {
                false
            }
        };
        tx.commit().map_err(map_storage)?;
        Ok(removed)
    }

    /// Reads and `HMAC`-verifies the persisted monotonic delegation sequence for `sovereign_id`
    /// (`0` if no transport delegation has yet been persisted).
    pub fn delegation_seq(&self, sovereign_id: &[u8; 32]) -> Result<u64, CustodyError> {
        let tx = self.db.begin_read().map_err(map_storage)?;
        let table = tx.open_table(DELEGATION_SEQS).map_err(map_storage)?;
        match table.get(sovereign_id).map_err(map_storage)? {
            Some(raw) => verify_deleg_seq(&self.mac_key, sovereign_id, raw.value()),
            None => Ok(0),
        }
    }

    /// Persists strictly monotonic `next_seq > current` for `sovereign_id` under 2PC durability.
    ///
    /// Rejects non-increasing or replayed sequences with `CustodyError::ReplayRejected`.
    pub fn advance_delegation_seq(
        &self,
        sovereign_id: &[u8; 32],
        next_seq: u64,
    ) -> Result<(), CustodyError> {
        let (tx, _gate) = self.begin_durable_write()?;
        {
            let mut table = tx.open_table(DELEGATION_SEQS).map_err(map_storage)?;
            let existing = table
                .get(sovereign_id)
                .map_err(map_storage)?
                .map(|g| *g.value());
            let current = match existing {
                Some(raw) => verify_deleg_seq(&self.mac_key, sovereign_id, &raw)?,
                None => 0,
            };
            if next_seq <= current {
                return Err(CustodyError::ReplayRejected(*sovereign_id));
            }
            let encoded = encode_deleg_seq(&self.mac_key, sovereign_id, next_seq)?;
            table.insert(sovereign_id, &encoded).map_err(map_storage)?;
        }
        tx.commit().map_err(map_storage)?;
        Ok(())
    }

    /// Persists an authenticated `R0` recovery checkpoint capturing active control/contingency heads.
    pub fn create_r0_snapshot(&self, snapshot_id: u64) -> Result<CustodyHeads, CustodyError> {
        let (tx, _gate) = self.begin_durable_write()?;
        let heads = {
            let meta = tx.open_table(META).map_err(map_storage)?;
            let heads = {
                let raw = meta
                    .get(META_HEADS_KEY)
                    .map_err(map_storage)?
                    .ok_or(CustodyError::MissingRecord("custody heads missing"))?;
                decode_heads(&self.mac_key, raw.value())?
            };
            let control_tape = tx.open_table(CONTROL_TAPE).map_err(map_storage)?;
            let contingency_tape = tx.open_table(CONTINGENCY_TAPE).map_err(map_storage)?;

            let control_hash = if heads.control_active_seq == 0 {
                [0_u8; 32]
            } else {
                let raw = control_tape
                    .get(heads.control_active_seq)
                    .map_err(map_storage)?
                    .ok_or(CustodyError::IntegrityCorruption("active control seal absent"))?;
                decode_tape_record(&self.mac_key, DOMAIN_CONTROL, heads.control_active_seq, raw.value())?
                    .seal_hash
            };
            let contingency_hash = if heads.contingency_active_seq == 0 {
                [0_u8; 32]
            } else {
                let raw = contingency_tape
                    .get(heads.contingency_active_seq)
                    .map_err(map_storage)?
                    .ok_or(CustodyError::IntegrityCorruption("active contingency seal absent"))?;
                decode_tape_record(
                    &self.mac_key,
                    DOMAIN_CONTINGENCY,
                    heads.contingency_active_seq,
                    raw.value(),
                )?
                .seal_hash
            };

            let snap = SnapshotRecord {
                snapshot_id,
                control_head_seq: heads.control_active_seq,
                control_head_hash: control_hash,
                contingency_head_seq: heads.contingency_active_seq,
                contingency_head_hash: contingency_hash,
            };
            let encoded = encode_snapshot(&self.mac_key, &snap)?;
            let mut snapshots = tx.open_table(R0_SNAPSHOTS).map_err(map_storage)?;
            snapshots
                .insert(snapshot_id, encoded.as_slice())
                .map_err(map_storage)?;
            heads
        };
        tx.commit().map_err(map_storage)?;
        Ok(heads)
    }

    /// Rewinds active operational heads to `snapshot_id` without clearing `SPENT_UCANS`,
    /// `REFUSED_R2_TARGETS`, `REOPEN_LOG`, or historical sealed tape records.
    pub fn rollback_r0(&self, snapshot_id: u64) -> Result<CustodyHeads, CustodyError> {
        let (tx, _gate) = self.begin_durable_write()?;
        let new_heads = {
            let mut meta = tx.open_table(META).map_err(map_storage)?;
            let mut heads = {
                let raw = meta
                    .get(META_HEADS_KEY)
                    .map_err(map_storage)?
                    .ok_or(CustodyError::MissingRecord("custody heads missing"))?;
                decode_heads(&self.mac_key, raw.value())?
            };
            let snapshots = tx.open_table(R0_SNAPSHOTS).map_err(map_storage)?;
            let raw_snap = snapshots
                .get(snapshot_id)
                .map_err(map_storage)?
                .ok_or(CustodyError::MissingRecord("r0 snapshot_id absent"))?;
            let snap = decode_snapshot(&self.mac_key, snapshot_id, raw_snap.value())?;

            let control_tape = tx.open_table(CONTROL_TAPE).map_err(map_storage)?;
            let contingency_tape = tx.open_table(CONTINGENCY_TAPE).map_err(map_storage)?;

            if snap.control_head_seq > 0 {
                let raw = control_tape
                    .get(snap.control_head_seq)
                    .map_err(map_storage)?
                    .ok_or(CustodyError::IntegrityCorruption("snapshot control seal absent"))?;
                let rec =
                    decode_tape_record(&self.mac_key, DOMAIN_CONTROL, snap.control_head_seq, raw.value())?;
                if rec.seal_hash != snap.control_head_hash {
                    return Err(CustodyError::IntegrityCorruption(
                        "snapshot control hash mismatch",
                    ));
                }
            }
            if snap.contingency_head_seq > 0 {
                let raw = contingency_tape
                    .get(snap.contingency_head_seq)
                    .map_err(map_storage)?
                    .ok_or(CustodyError::IntegrityCorruption(
                        "snapshot contingency seal absent",
                    ))?;
                let rec = decode_tape_record(
                    &self.mac_key,
                    DOMAIN_CONTINGENCY,
                    snap.contingency_head_seq,
                    raw.value(),
                )?;
                if rec.seal_hash != snap.contingency_head_hash {
                    return Err(CustodyError::IntegrityCorruption(
                        "snapshot contingency hash mismatch",
                    ));
                }
            }

            heads.control_active_seq = snap.control_head_seq;
            heads.contingency_active_seq = snap.contingency_head_seq;
            let encoded = encode_heads(&self.mac_key, &heads)?;
            meta.insert(META_HEADS_KEY, encoded.as_slice())
                .map_err(map_storage)?;
            heads
        };
        tx.commit().map_err(map_storage)?;
        Ok(new_heads)
    }

    /// Appends an attested counter-inductive reopening strictly downstream of sealed history,
    /// requiring `escrow_deposit > 0`, non-empty rationale, `valid_ts <= tx_ts`, causal ordering
    /// after `prior_control`, and exponentially escalating anti-churn escrow per reopened seal.
    pub fn append_counter_inductive_reopen(
        &self,
        valid_ts: u64,
        tx_ts: u64,
        escrow_deposit: u64,
        prior_control_seq: u64,
        rationale: &[u8],
    ) -> Result<CounterInductiveReopen, CustodyError> {
        ensure_bitemporal(valid_ts, tx_ts)?;
        if escrow_deposit == 0 {
            return Err(CustodyError::ZeroEscrow);
        }
        if rationale.iter().all(u8::is_ascii_whitespace) {
            return Err(CustodyError::EmptyRationale);
        }
        let (tx, _gate) = self.begin_durable_write()?;
        let rec = {
            let mut meta = tx.open_table(META).map_err(map_storage)?;
            let mut heads = {
                let raw = meta
                    .get(META_HEADS_KEY)
                    .map_err(map_storage)?
                    .ok_or(CustodyError::MissingRecord("custody heads missing"))?;
                decode_heads(&self.mac_key, raw.value())?
            };

            let control_tape = tx.open_table(CONTROL_TAPE).map_err(map_storage)?;
            if prior_control_seq == 0 {
                return Err(CustodyError::MissingRecord(
                    "reopen must cite an existing control seal >= 1",
                ));
            }
            let prior_raw = control_tape
                .get(prior_control_seq)
                .map_err(map_storage)?
                .ok_or(CustodyError::MissingRecord("prior control seal absent"))?;
            let prior_control =
                decode_tape_record(&self.mac_key, DOMAIN_CONTROL, prior_control_seq, prior_raw.value())?;
            if valid_ts < prior_control.valid_ts || tx_ts < prior_control.tx_ts {
                return Err(CustodyError::ReopenPrecedesPriorSeal {
                    valid_ts,
                    tx_ts,
                    prior_valid_ts: prior_control.valid_ts,
                    prior_tx_ts: prior_control.tx_ts,
                });
            }

            let mut reopen_log = tx.open_table(REOPEN_LOG).map_err(map_storage)?;
            let mut r_same_seal = 0_u64;
            for seq in 1..=heads.reopen_total {
                let raw_entry = reopen_log
                    .get(seq)
                    .map_err(map_storage)?
                    .ok_or(CustodyError::IntegrityCorruption("prior reopen entry absent"))?;
                let existing = decode_reopen_record(&self.mac_key, seq, raw_entry.value())?;
                if existing.prior_control_seq == prior_control_seq {
                    r_same_seal = r_same_seal.checked_add(1).ok_or(CustodyError::Overflow)?;
                }
            }
            let shift = u32::try_from(r_same_seal.min(20)).unwrap_or(20);
            let min_escrow = 1_u64 << shift;
            if escrow_deposit < min_escrow {
                return Err(CustodyError::InsufficientReopenEscrow {
                    required: min_escrow,
                    provided: escrow_deposit,
                });
            }

            let prev_seq = heads.reopen_total;
            let prev_hash = if prev_seq == 0 {
                [0_u8; 32]
            } else {
                let raw_prev = reopen_log
                    .get(prev_seq)
                    .map_err(map_storage)?
                    .ok_or(CustodyError::IntegrityCorruption("prior reopen entry absent"))?;
                decode_reopen_record(&self.mac_key, prev_seq, raw_prev.value())?.seal_hash
            };

            let new_seq = heads.reopen_total.checked_add(1).ok_or(CustodyError::Overflow)?;
            heads.reopen_total = new_seq;

            let rec = build_reopen_record(
                &self.mac_key,
                new_seq,
                valid_ts,
                tx_ts,
                escrow_deposit,
                prior_control_seq,
                prior_control.seal_hash,
                prev_seq,
                prev_hash,
                rationale,
            )?;
            let bytes = encode_reopen_record(&rec);
            reopen_log
                .insert(new_seq, bytes.as_slice())
                .map_err(map_storage)?;
            let heads_bytes = encode_heads(&self.mac_key, &heads)?;
            meta.insert(META_HEADS_KEY, heads_bytes.as_slice())
                .map_err(map_storage)?;
            rec
        };
        tx.commit().map_err(map_storage)?;
        Ok(rec)
    }

    /// Reads and `HMAC`-verifies reopening entry `seq`.
    pub fn read_reopen(&self, seq: u64) -> Result<CounterInductiveReopen, CustodyError> {
        let tx = self.db.begin_read().map_err(map_storage)?;
        let table = tx.open_table(REOPEN_LOG).map_err(map_storage)?;
        let guard = table
            .get(seq)
            .map_err(map_storage)?
            .ok_or(CustodyError::MissingRecord("reopen entry absent"))?;
        decode_reopen_record(&self.mac_key, seq, guard.value())
    }

    /// Computes the minimum required anti-churn escrow for the next reopening of `prior_control_seq`.
    pub fn next_min_escrow_for_control_seq(
        &self,
        prior_control_seq: u64,
    ) -> Result<u64, CustodyError> {
        let tx = self.db.begin_read().map_err(map_storage)?;
        let meta = tx.open_table(META).map_err(map_storage)?;
        let raw_heads = meta
            .get(META_HEADS_KEY)
            .map_err(map_storage)?
            .ok_or(CustodyError::MissingRecord("custody heads missing"))?;
        let heads = decode_heads(&self.mac_key, raw_heads.value())?;
        let reopen_log = tx.open_table(REOPEN_LOG).map_err(map_storage)?;
        let mut r_same_seal = 0_u64;
        for seq in 1..=heads.reopen_total {
            let guard = reopen_log
                .get(seq)
                .map_err(map_storage)?
                .ok_or(CustodyError::IntegrityCorruption("prior reopen entry absent"))?;
            let existing = decode_reopen_record(&self.mac_key, seq, guard.value())?;
            if existing.prior_control_seq == prior_control_seq {
                r_same_seal = r_same_seal.checked_add(1).ok_or(CustodyError::Overflow)?;
            }
        }
        let shift = u32::try_from(r_same_seal.min(20)).unwrap_or(20);
        Ok(1_u64 << shift)
    }

    /// Returns ascending reopening sequence numbers referencing `prior_control_seq`, HMAC-verifying each record.
    pub fn reopen_seqs_for_control_seq(
        &self,
        prior_control_seq: u64,
    ) -> Result<Vec<u64>, CustodyError> {
        let tx = self.db.begin_read().map_err(map_storage)?;
        let meta = tx.open_table(META).map_err(map_storage)?;
        let raw_heads = meta
            .get(META_HEADS_KEY)
            .map_err(map_storage)?
            .ok_or(CustodyError::MissingRecord("custody heads missing"))?;
        let heads = decode_heads(&self.mac_key, raw_heads.value())?;
        let reopen_log = tx.open_table(REOPEN_LOG).map_err(map_storage)?;
        let mut seqs = Vec::new();
        for seq in 1..=heads.reopen_total {
            let guard = reopen_log
                .get(seq)
                .map_err(map_storage)?
                .ok_or(CustodyError::IntegrityCorruption("prior reopen entry absent"))?;
            let existing = decode_reopen_record(&self.mac_key, seq, guard.value())?;
            if existing.prior_control_seq == prior_control_seq {
                seqs.push(seq);
            }
        }
        Ok(seqs)
    }

    /// Walks and cryptographically verifies every record across `CONTROL_TAPE`,
    /// `CONTINGENCY_TAPE`, `REOPEN_LOG`, `SPENT_UCANS`, `REFUSED_R2_TARGETS`, and `R0_SNAPSHOTS`.
    pub fn verify_full_chain(&self) -> Result<CustodyHeads, CustodyError> {
        let tx = self.db.begin_read().map_err(map_storage)?;
        let meta = tx.open_table(META).map_err(map_storage)?;
        let raw_heads = meta
            .get(META_HEADS_KEY)
            .map_err(map_storage)?
            .ok_or(CustodyError::MissingRecord("custody heads missing"))?;
        let heads = decode_heads(&self.mac_key, raw_heads.value())?;

        let control_tape = tx.open_table(CONTROL_TAPE).map_err(map_storage)?;
        let mut control_hashes = Vec::with_capacity(
            usize::try_from(heads.control_total_sealed).unwrap_or(0),
        );
        for seq in 1..=heads.control_total_sealed {
            let guard = control_tape
                .get(seq)
                .map_err(map_storage)?
                .ok_or(CustodyError::IntegrityCorruption("missing control seal in chain"))?;
            let rec = decode_tape_record(&self.mac_key, DOMAIN_CONTROL, seq, guard.value())?;
            verify_prev_link(rec.prev_seq, rec.prev_hash, seq, &control_hashes)?;
            control_hashes.push(rec.seal_hash);
        }

        let contingency_tape = tx.open_table(CONTINGENCY_TAPE).map_err(map_storage)?;
        let mut contingency_hashes = Vec::with_capacity(
            usize::try_from(heads.contingency_total_sealed).unwrap_or(0),
        );
        for seq in 1..=heads.contingency_total_sealed {
            let guard = contingency_tape
                .get(seq)
                .map_err(map_storage)?
                .ok_or(CustodyError::IntegrityCorruption("missing contingency seal in chain"))?;
            let rec = decode_tape_record(&self.mac_key, DOMAIN_CONTINGENCY, seq, guard.value())?;
            verify_prev_link(rec.prev_seq, rec.prev_hash, seq, &contingency_hashes)?;
            contingency_hashes.push(rec.seal_hash);
        }

        let reopen_log = tx.open_table(REOPEN_LOG).map_err(map_storage)?;
        let mut prev_reopen_hash = [0_u8; 32];
        for seq in 1..=heads.reopen_total {
            let guard = reopen_log
                .get(seq)
                .map_err(map_storage)?
                .ok_or(CustodyError::IntegrityCorruption("missing reopen entry in chain"))?;
            let rec = decode_reopen_record(&self.mac_key, seq, guard.value())?;
            if rec.prev_seq != seq - 1 || rec.prev_hash != prev_reopen_hash {
                return Err(CustodyError::IntegrityCorruption(
                    "reopen chain backlink mismatch",
                ));
            }
            let idx = usize::try_from(rec.prior_control_seq - 1)
                .map_err(|_| CustodyError::Overflow)?;
            let expected_ctrl = control_hashes.get(idx).ok_or(
                CustodyError::IntegrityCorruption("reopen prior_control_seq out of range"),
            )?;
            if *expected_ctrl != rec.prior_control_hash {
                return Err(CustodyError::IntegrityCorruption(
                    "reopen prior_control_hash mismatch",
                ));
            }
            prev_reopen_hash = rec.seal_hash;
        }

        let spent_ucans = tx.open_table(SPENT_UCANS).map_err(map_storage)?;
        for entry in spent_ucans.iter().map_err(map_storage)? {
            let (k, v) = entry.map_err(map_storage)?;
            verify_tag(&self.mac_key, DOMAIN_UCAN, k.value(), v.value())?;
        }

        let refused_r2 = tx.open_table(REFUSED_R2_TARGETS).map_err(map_storage)?;
        for entry in refused_r2.iter().map_err(map_storage)? {
            let (k, v) = entry.map_err(map_storage)?;
            verify_tag(&self.mac_key, DOMAIN_R2_REFUSAL, k.value(), v.value())?;
        }

        let snapshots = tx.open_table(R0_SNAPSHOTS).map_err(map_storage)?;
        for entry in snapshots.iter().map_err(map_storage)? {
            let (k, v) = entry.map_err(map_storage)?;
            let _ = decode_snapshot(&self.mac_key, k.value(), v.value())?;
        }

        let deleg_seqs = tx.open_table(DELEGATION_SEQS).map_err(map_storage)?;
        for entry in deleg_seqs.iter().map_err(map_storage)? {
            let (k, v) = entry.map_err(map_storage)?;
            let _ = verify_deleg_seq(&self.mac_key, k.value(), v.value())?;
        }

        let ceremony_attempts = tx.open_table(CEREMONY_ATTEMPTS).map_err(map_storage)?;
        for entry in ceremony_attempts.iter().map_err(map_storage)? {
            let (k, v) = entry.map_err(map_storage)?;
            let _ = verify_ceremony_attempt(&self.mac_key, k.value(), v.value())?;
        }

        let guardian_epochs = tx.open_table(GUARDIAN_EPOCH_KEYS).map_err(map_storage)?;
        for entry in guardian_epochs.iter().map_err(map_storage)? {
            let (k, v) = entry.map_err(map_storage)?;
            let _ = verify_and_unseal_guardian_epoch_payload(&self.mac_key, k.value(), v.value())?;
        }

        let leases = tx.open_table(EMERGENCY_LEASES).map_err(map_storage)?;
        for entry in leases.iter().map_err(map_storage)? {
            let (k, v) = entry.map_err(map_storage)?;
            let _ = decode_authenticated_blob(&self.mac_key, DOMAIN_EMERGENCY_LEASE, k.value(), v.value())?;
        }

        let care_ledgers = tx.open_table(CARE_LEDGER_STATE).map_err(map_storage)?;
        for entry in care_ledgers.iter().map_err(map_storage)? {
            let (k, v) = entry.map_err(map_storage)?;
            let _ = decode_authenticated_blob(
                &self.mac_key,
                DOMAIN_CARE_LEDGER,
                k.value().as_bytes(),
                v.value(),
            )?;
        }

        let vault_seal_idx = tx.open_table(VAULT_SEAL_INDEX).map_err(map_storage)?;
        for entry in vault_seal_idx.iter().map_err(map_storage)? {
            let (k, v) = entry.map_err(map_storage)?;
            let seq = verify_vault_seal_index(&self.mac_key, k.value(), v.value())?;
            if seq == 0 || seq > heads.control_total_sealed {
                return Err(CustodyError::IntegrityCorruption(
                    "vault_seal_index sequence out of control tape bounds",
                ));
            }
        }

        Ok(heads)
    }

    /// Reads and `HMAC`-verifies the durable FROST ceremony retry counter for `key`
    /// (`0` if no attempt has been recorded yet).
    pub fn get_ceremony_attempt(&self, key: &[u8; 64]) -> Result<u64, CustodyError> {
        let tx = self.db.begin_read().map_err(map_storage)?;
        let table = tx.open_table(CEREMONY_ATTEMPTS).map_err(map_storage)?;
        match table.get(key).map_err(map_storage)? {
            Some(raw) => verify_ceremony_attempt(&self.mac_key, key, raw.value()),
            None => Ok(0),
        }
    }

    /// Atomically increments and persists the durable FROST ceremony retry counter for `key`
    /// under 2PC + `Durability::Immediate`, returning the newly committed attempt number.
    pub fn increment_ceremony_attempt(&self, key: &[u8; 64]) -> Result<u64, CustodyError> {
        let (tx, _gate) = self.begin_durable_write()?;
        let next = {
            let mut table = tx.open_table(CEREMONY_ATTEMPTS).map_err(map_storage)?;
            let existing = table.get(key).map_err(map_storage)?.map(|g| *g.value());
            let current = match existing {
                Some(raw) => verify_ceremony_attempt(&self.mac_key, key, &raw)?,
                None => 0,
            };
            let next = current.checked_add(1).ok_or(CustodyError::Overflow)?;
            let encoded = encode_ceremony_attempt(&self.mac_key, key, next)?;
            table.insert(key, &encoded).map_err(map_storage)?;
            next
        };
        tx.commit().map_err(map_storage)?;
        Ok(next)
    }

    /// Atomically advances the durable ceremony attempt for `key` to `next_attempt > current`,
    /// rejecting stale or replayed attempts with [`CustodyError::ReplayRejected`].
    pub fn advance_ceremony_attempt(
        &self,
        key: &[u8; 64],
        next_attempt: u64,
    ) -> Result<u64, CustodyError> {
        let (tx, _gate) = self.begin_durable_write()?;
        {
            let mut table = tx.open_table(CEREMONY_ATTEMPTS).map_err(map_storage)?;
            let existing = table.get(key).map_err(map_storage)?.map(|g| *g.value());
            let current = match existing {
                Some(raw) => verify_ceremony_attempt(&self.mac_key, key, &raw)?,
                None => 0,
            };
            if next_attempt <= current {
                let mut key_prefix = [0_u8; 32];
                key_prefix.copy_from_slice(&key[..32]);
                return Err(CustodyError::ReplayRejected(key_prefix));
            }
            let encoded = encode_ceremony_attempt(&self.mac_key, key, next_attempt)?;
            table.insert(key, &encoded).map_err(map_storage)?;
        }
        tx.commit().map_err(map_storage)?;
        Ok(next_attempt)
    }

    /// Verifies the full custody chain, reads active heads/tips, and atomically snapshots the
    /// custody `redb` database file to `dest_path` via a same-directory temporary file +
    /// `fs::rename`, returning a SHA-256 integrity receipt.
    pub fn snapshot_verified_to(&self, dest_path: &Path) -> Result<CustodyBackupReceipt, CustodyError> {
        if dest_path == self.db_path {
            return Err(CustodyError::Storage(
                "snapshot destination cannot equal live custody db path".to_string(),
            ));
        }
        if let (Ok(src_canon), Ok(dst_canon)) =
            (fs::canonicalize(&self.db_path), fs::canonicalize(dest_path))
            && src_canon == dst_canon
        {
            return Err(CustodyError::Storage(
                "snapshot destination cannot resolve to live custody db path".to_string(),
            ));
        }

        let _snapshot_guard = self
            .io_gate
            .write()
            .map_err(|_| CustodyError::Storage("custody snapshot lock poisoned".to_string()))?;

        let heads = self.verify_full_chain()?;
        let control_tip_hash_hex = if heads.control_active_seq == 0 {
            hex_encode(&[0_u8; 32])
        } else {
            let rec = self.read_control(heads.control_active_seq)?;
            hex_encode(&rec.seal_hash)
        };
        let contingency_tip_hash_hex = if heads.contingency_active_seq == 0 {
            hex_encode(&[0_u8; 32])
        } else {
            let rec = self.read_contingency(heads.contingency_active_seq)?;
            hex_encode(&rec.seal_hash)
        };

        let parent = dest_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(map_storage)?;

        let seq = self.snapshot_temp_seq.fetch_add(1, Ordering::Relaxed);
        let file_name = dest_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("custody.redb");
        let tmp_path = parent.join(format!(".{file_name}.snap.{}.{seq}.tmp", std::process::id()));

        let copy_res: Result<(String, u64), CustodyError> = (|| {
            let mut src = File::open(&self.db_path).map_err(map_storage)?;
            let mut tmp = File::create(&tmp_path).map_err(map_storage)?;
            let mut hasher = Sha256::new();
            let mut buf = [0_u8; 64 * 1024];
            let mut total_bytes: u64 = 0;

            loop {
                let n = src.read(&mut buf).map_err(map_storage)?;
                if n == 0 {
                    break;
                }
                let slice = &buf[..n];
                hasher.update(slice);
                tmp.write_all(slice).map_err(map_storage)?;
                let n_u64 = u64::try_from(n).map_err(|_| CustodyError::Overflow)?;
                total_bytes = total_bytes.checked_add(n_u64).ok_or(CustodyError::Overflow)?;
            }
            tmp.flush().map_err(map_storage)?;
            tmp.sync_all().map_err(map_storage)?;
            drop(tmp);

            fs::rename(&tmp_path, dest_path).map_err(map_storage)?;
            let digest = hasher.finalize();
            Ok((hex_encode(&digest), total_bytes))
        })();

        match copy_res {
            Ok((sha256_hex, byte_size)) => {
                let timestamp_unix = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                Ok(CustodyBackupReceipt {
                    destination_path: dest_path.display().to_string(),
                    sha256_hex,
                    byte_size,
                    timestamp_unix,
                    heads,
                    control_tip_hash_hex,
                    contingency_tip_hash_hex,
                })
            }
            Err(err) => {
                let _ = fs::remove_file(&tmp_path);
                Err(err)
            }
        }
    }

    /// Encrypts (XOR keystream + HMAC-SHA256 derived from `mac_key`) and persists a
    /// serialized guardian epoch key state in [`GUARDIAN_EPOCH_KEYS`] under 2PC durability.
    pub fn seal_guardian_epoch_blob(&self, epoch: u64, plaintext: &[u8]) -> Result<(), CustodyError> {
        let mut nonce = [0_u8; 32];
        let mut rng = ChaCha20Rng::from_entropy();
        rng.fill_bytes(&mut nonce);
        let sealed = seal_guardian_epoch_payload(&self.mac_key, epoch, nonce, plaintext);

        let (tx, _gate) = self.begin_durable_write()?;
        {
            let mut table = tx.open_table(GUARDIAN_EPOCH_KEYS).map_err(map_storage)?;
            table.insert(epoch, sealed.as_slice()).map_err(map_storage)?;
        }
        tx.commit().map_err(map_storage)?;
        Ok(())
    }

    /// Reads, HMAC-verifies, and decrypts the sealed guardian epoch state for `epoch`.
    pub fn unseal_guardian_epoch_blob(&self, epoch: u64) -> Result<Option<Vec<u8>>, CustodyError> {
        let tx = self.db.begin_read().map_err(map_storage)?;
        let table = tx.open_table(GUARDIAN_EPOCH_KEYS).map_err(map_storage)?;
        match table.get(epoch).map_err(map_storage)? {
            Some(guard) => {
                let pt = verify_and_unseal_guardian_epoch_payload(
                    &self.mac_key,
                    epoch,
                    guard.value(),
                )?;
                Ok(Some(pt))
            }
            None => Ok(None),
        }
    }

    /// Lists all persisted guardian epoch identifiers after verifying their HMAC tags.
    pub fn list_guardian_epochs(&self) -> Result<Vec<u64>, CustodyError> {
        let tx = self.db.begin_read().map_err(map_storage)?;
        let table = tx.open_table(GUARDIAN_EPOCH_KEYS).map_err(map_storage)?;
        let mut epochs = Vec::new();
        for entry in table.iter().map_err(map_storage)? {
            let (k, v) = entry.map_err(map_storage)?;
            let epoch = k.value();
            let _ = verify_and_unseal_guardian_epoch_payload(&self.mac_key, epoch, v.value())?;
            epochs.push(epoch);
        }
        Ok(epochs)
    }

    /// Persists an HMAC-authenticated serialized emergency lease into [`EMERGENCY_LEASES`].
    pub fn put_emergency_lease_bytes(
        &self,
        lease_id: &[u8; 32],
        payload: &[u8],
    ) -> Result<(), CustodyError> {
        let encoded =
            encode_authenticated_blob(&self.mac_key, DOMAIN_EMERGENCY_LEASE, lease_id, payload)?;
        let (tx, _gate) = self.begin_durable_write()?;
        {
            let mut table = tx.open_table(EMERGENCY_LEASES).map_err(map_storage)?;
            table
                .insert(lease_id, encoded.as_slice())
                .map_err(map_storage)?;
        }
        tx.commit().map_err(map_storage)?;
        Ok(())
    }

    /// Reads and HMAC-verifies a serialized emergency lease from [`EMERGENCY_LEASES`].
    pub fn get_emergency_lease_bytes(
        &self,
        lease_id: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, CustodyError> {
        let tx = self.db.begin_read().map_err(map_storage)?;
        let table = tx.open_table(EMERGENCY_LEASES).map_err(map_storage)?;
        match table.get(lease_id).map_err(map_storage)? {
            Some(guard) => {
                let pt = decode_authenticated_blob(
                    &self.mac_key,
                    DOMAIN_EMERGENCY_LEASE,
                    lease_id,
                    guard.value(),
                )?;
                Ok(Some(pt))
            }
            None => Ok(None),
        }
    }

    /// Lists and HMAC-verifies all stored emergency lease byte records from [`EMERGENCY_LEASES`].
    pub fn list_emergency_lease_bytes(&self) -> Result<Vec<Vec<u8>>, CustodyError> {
        let tx = self.db.begin_read().map_err(map_storage)?;
        let table = tx.open_table(EMERGENCY_LEASES).map_err(map_storage)?;
        let mut out = Vec::new();
        for entry in table.iter().map_err(map_storage)? {
            let (k, v) = entry.map_err(map_storage)?;
            let pt = decode_authenticated_blob(
                &self.mac_key,
                DOMAIN_EMERGENCY_LEASE,
                k.value(),
                v.value(),
            )?;
            out.push(pt);
        }
        Ok(out)
    }

    /// Persists an HMAC-authenticated serialized [`CARE_LEDGER_STATE`] record under `ledger_key`.
    pub fn put_care_ledger_bytes(
        &self,
        ledger_key: &str,
        payload: &[u8],
    ) -> Result<(), CustodyError> {
        let encoded = encode_authenticated_blob(
            &self.mac_key,
            DOMAIN_CARE_LEDGER,
            ledger_key.as_bytes(),
            payload,
        )?;
        let (tx, _gate) = self.begin_durable_write()?;
        {
            let mut table = tx.open_table(CARE_LEDGER_STATE).map_err(map_storage)?;
            table
                .insert(ledger_key, encoded.as_slice())
                .map_err(map_storage)?;
        }
        tx.commit().map_err(map_storage)?;
        Ok(())
    }

    /// Reads and HMAC-verifies a serialized [`CARE_LEDGER_STATE`] record under `ledger_key`.
    pub fn get_care_ledger_bytes(&self, ledger_key: &str) -> Result<Option<Vec<u8>>, CustodyError> {
        let tx = self.db.begin_read().map_err(map_storage)?;
        let table = tx.open_table(CARE_LEDGER_STATE).map_err(map_storage)?;
        match table.get(ledger_key).map_err(map_storage)? {
            Some(guard) => {
                let pt = decode_authenticated_blob(
                    &self.mac_key,
                    DOMAIN_CARE_LEDGER,
                    ledger_key.as_bytes(),
                    guard.value(),
                )?;
                Ok(Some(pt))
            }
            None => Ok(None),
        }
    }

    /// Lists and HMAC-verifies all stored `(ledger_key, payload)` records from [`CARE_LEDGER_STATE`].
    pub fn list_all_care_ledger_bytes(&self) -> Result<Vec<(String, Vec<u8>)>, CustodyError> {
        let tx = self.db.begin_read().map_err(map_storage)?;
        let table = tx.open_table(CARE_LEDGER_STATE).map_err(map_storage)?;
        let mut out = Vec::new();
        for entry in table.iter().map_err(map_storage)? {
            let (k, v) = entry.map_err(map_storage)?;
            let key_str = k.value().to_owned();
            let pt = decode_authenticated_blob(
                &self.mac_key,
                DOMAIN_CARE_LEDGER,
                key_str.as_bytes(),
                v.value(),
            )?;
            out.push((key_str, pt));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod vault_seal_index_tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn vault_seal_index_atomically_indexes_control_record_and_verifies_chain() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1);
        let dir = std::env::temp_dir().join(format!("capiba_vault_idx_{unique}"));
        let ledger = CustodyLedger::open_with_key(&dir, [0x61_u8; 32]).expect("open");

        let payload = b"capiba:vault-custody:v1|seal_id=seal-1|evidence_sha256=aa|receipt_sha256=bb|ledger_seq=7";
        let rec = ledger
            .append_control_indexed_vault_seal("seal-1", 100, 100, payload)
            .expect("indexed append");
        let found = ledger
            .lookup_vault_seal_record("seal-1")
            .expect("lookup")
            .expect("present");
        assert_eq!(found, rec);
        assert!(ledger.lookup_vault_seal_record("missing").expect("miss").is_none());

        let heads = ledger.verify_full_chain().expect("chain valid");
        assert_eq!(heads.control_active_seq, rec.seq);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dir)
                .expect("custody file metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "custody ledger db must have 0o600 permissions");
        }

        drop(ledger);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
