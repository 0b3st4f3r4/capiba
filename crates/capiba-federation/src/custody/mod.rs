//! Host-side bitemporal two-tape custody ledger backed by a pluggable [`CustodyKvBackend`]
//! (default `redb` with 2PC + immediate durability, or transactional SQL/in-memory stores)
//! and keyed RFC 2104 `HMAC-SHA256` per-read integrity verification.
//!
//! Preserves strict linear `SPENT_UCANS` anti-replay records and `REFUSED_R2_TARGETS` across
//! `rollback_r0`, keeps `CONTROL_TAPE`, `CONTINGENCY_TAPE`, and `REOPEN_LOG` immutable, and
//! guards counter-inductive frame reopenings behind positive custodian escrow.

mod backend;
mod codec;
mod error;
mod tables;

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use capiba_core::sha256::{Sha256, hex_encode, sha256};
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::{RngCore, SeedableRng};
use serde_json::json;
use zeroize::Zeroize;

pub use self::backend::{
    CustodyKvBackend, CustodyReadOps, CustodyWriteOps, InMemoryCustodyBackend, RedbCustodyBackend,
};
pub use self::codec::{
    CounterInductiveReopen, CustodyBackupReceipt, CustodyHeads, TapeRecord,
};
pub use self::error::CustodyError;
pub use self::tables::{
    CARE_LEDGER_STATE, CEREMONY_ATTEMPTS, CONTINGENCY_TAPE, CONTROL_TAPE, DELEGATION_SEQS,
    EMERGENCY_LEASES, GUARDIAN_EPOCH_KEYS, META, R0_SNAPSHOTS, REFUSED_R2_TARGETS, REOPEN_LOG,
    SPENT_UCANS, VAULT_SEAL_INDEX,
};

use self::backend::{
    TBL_CARE_LEDGER_STATE, TBL_CEREMONY_ATTEMPTS, TBL_CONTINGENCY_TAPE, TBL_CONTROL_TAPE,
    TBL_DELEGATION_SEQS, TBL_EMERGENCY_LEASES, TBL_GUARDIAN_EPOCH_KEYS, TBL_META, TBL_R0_SNAPSHOTS,
    TBL_REFUSED_R2_TARGETS, TBL_REOPEN_LOG, TBL_SPENT_UCANS, TBL_VAULT_SEAL_INDEX,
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

fn as_array_32(bytes: &[u8]) -> Result<&[u8; 32], CustodyError> {
    bytes
        .try_into()
        .map_err(|_| CustodyError::IntegrityCorruption("expected 32-byte custody record"))
}

fn as_array_40(bytes: &[u8]) -> Result<&[u8; 40], CustodyError> {
    bytes
        .try_into()
        .map_err(|_| CustodyError::IntegrityCorruption("expected 40-byte custody record"))
}

/// Host custody ledger wrapping a [`CustodyKvBackend`] and keyed `HMAC-SHA256` verification.
pub struct CustodyLedger {
    backend: Arc<dyn CustodyKvBackend>,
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

    /// Opens or initializes a local `redb` custody database at `path` authenticated with
    /// `mac_key` (`RFC 2104` `HMAC-SHA256`), verifying existing metadata integrity under that key.
    pub fn open_with_key(path: impl AsRef<Path>, mac_key: [u8; 32]) -> Result<Self, CustodyError> {
        let backend = Arc::new(RedbCustodyBackend::open(path)?);
        Self::open_with_backend(backend, mac_key)
    }

    /// Opens or initializes a [`CustodyLedger`] over any transactional [`CustodyKvBackend`]
    /// (such as [`RedbCustodyBackend`], [`InMemoryCustodyBackend`], or an external SQL backend),
    /// verifying or bootstrapping `META_HEADS_KEY` under `mac_key`.
    pub fn open_with_backend(
        backend: Arc<dyn CustodyKvBackend>,
        mac_key: [u8; 32],
    ) -> Result<Self, CustodyError> {
        let mut found_existing = false;
        backend.exec_read(&mut |tx| {
            if let Some(raw) = tx.get(TBL_META, META_HEADS_KEY.as_bytes())? {
                let _ = decode_heads(&mac_key, &raw)?;
                found_existing = true;
            }
            Ok(())
        })?;
        if !found_existing {
            backend.exec_write(&mut |tx| {
                let existing = tx
                    .get(TBL_META, META_HEADS_KEY.as_bytes())?
                    .map(|raw| decode_heads(&mac_key, &raw));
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
                        tx.insert(TBL_META, META_HEADS_KEY.as_bytes(), bytes.as_slice())?;
                    }
                }
                Ok(())
            })?;
        }
        Ok(Self {
            backend,
            mac_key,
            io_gate: RwLock::new(()),
            snapshot_temp_seq: AtomicU64::new(0),
        })
    }

    /// Returns the identifier of the underlying storage backend (`"redb"`, `"postgres_custody"`, etc.).
    #[must_use]
    pub fn backend_name(&self) -> &'static str {
        self.backend.backend_name()
    }

    fn run_read<T>(
        &self,
        mut f: impl FnMut(&dyn CustodyReadOps) -> Result<T, CustodyError>,
    ) -> Result<T, CustodyError> {
        let mut out: Option<T> = None;
        self.backend.exec_read(&mut |tx| {
            out = Some(f(tx)?);
            Ok(())
        })?;
        out.ok_or_else(|| CustodyError::Storage("custody read produced no value".to_owned()))
    }

    fn run_durable_write<T>(
        &self,
        mut f: impl FnMut(&mut dyn CustodyWriteOps) -> Result<T, CustodyError>,
    ) -> Result<T, CustodyError> {
        let _gate = self
            .io_gate
            .read()
            .map_err(|_| CustodyError::Storage("custody io_gate poisoned".to_owned()))?;
        let mut out: Option<T> = None;
        self.backend.exec_write(&mut |tx| {
            out = Some(f(tx)?);
            Ok(())
        })?;
        out.ok_or_else(|| CustodyError::Storage("custody write produced no value".to_owned()))
    }

    fn read_heads_tx(&self, tx: &dyn CustodyReadOps) -> Result<CustodyHeads, CustodyError> {
        let raw = tx
            .get(TBL_META, META_HEADS_KEY.as_bytes())?
            .ok_or(CustodyError::MissingRecord("custody heads metadata absent"))?;
        decode_heads(&self.mac_key, &raw)
    }

    /// Reads and `HMAC`-verifies the current operational heads and seal totals.
    pub fn heads(&self) -> Result<CustodyHeads, CustodyError> {
        self.run_read(|tx| self.read_heads_tx(tx))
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
        let (tape_tbl, domain) = if is_control {
            (TBL_CONTROL_TAPE, DOMAIN_CONTROL)
        } else {
            (TBL_CONTINGENCY_TAPE, DOMAIN_CONTINGENCY)
        };
        self.run_durable_write(|tx| {
            let mut heads = self.read_heads_tx(tx)?;

            let prev_seq = if is_control {
                heads.control_active_seq
            } else {
                heads.contingency_active_seq
            };
            let prev_hash = if prev_seq == 0 {
                [0_u8; 32]
            } else {
                let raw_prev = tx
                    .get(tape_tbl, &prev_seq.to_be_bytes())?
                    .ok_or(CustodyError::IntegrityCorruption(
                        "active head sequence missing from tape",
                    ))?;
                decode_tape_record(&self.mac_key, domain, prev_seq, &raw_prev)?.seal_hash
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
            tx.insert(tape_tbl, &new_seq.to_be_bytes(), encoded.as_slice())?;

            let heads_bytes = encode_heads(&self.mac_key, &heads)?;
            tx.insert(TBL_META, META_HEADS_KEY.as_bytes(), heads_bytes.as_slice())?;
            if is_control && let Some(seal_id) = vault_seal_id {
                let encoded_idx = encode_vault_seal_index(&self.mac_key, seal_id, record.seq)?;
                tx.insert(TBL_VAULT_SEAL_INDEX, seal_id.as_bytes(), &encoded_idx)?;
            }
            Ok(record)
        })
    }

    /// Looks up a vault seal in [`VAULT_SEAL_INDEX`] (verifying HMAC) and returns its
    /// authenticated [`CONTROL_TAPE`] record in O(1), or `None` for legacy unindexed seals.
    pub fn lookup_vault_seal_record(
        &self,
        seal_id: &str,
    ) -> Result<Option<TapeRecord>, CustodyError> {
        self.run_read(|tx| match tx.get(TBL_VAULT_SEAL_INDEX, seal_id.as_bytes())? {
            Some(raw_idx) => {
                let seq = verify_vault_seal_index(&self.mac_key, seal_id, as_array_40(&raw_idx)?)?;
                let raw_tape = tx
                    .get(TBL_CONTROL_TAPE, &seq.to_be_bytes())?
                    .ok_or(CustodyError::MissingRecord("tape sequence absent"))?;
                decode_tape_record(&self.mac_key, DOMAIN_CONTROL, seq, &raw_tape).map(Some)
            }
            None => Ok(None),
        })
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
        let (tbl, domain) = if is_control {
            (TBL_CONTROL_TAPE, DOMAIN_CONTROL)
        } else {
            (TBL_CONTINGENCY_TAPE, DOMAIN_CONTINGENCY)
        };
        self.run_read(|tx| {
            let raw = tx
                .get(tbl, &seq.to_be_bytes())?
                .ok_or(CustodyError::MissingRecord("tape sequence absent"))?;
            decode_tape_record(&self.mac_key, domain, seq, &raw)
        })
    }

    /// Atomically consumes a linear `UCAN` identifier if unseen, returning `ReplayRejected` if spent.
    pub fn consume_ucan(&self, ucan_id: &[u8; 32]) -> Result<(), CustodyError> {
        self.run_durable_write(|tx| {
            if let Some(existing) = tx.get(TBL_SPENT_UCANS, ucan_id)? {
                verify_tag(&self.mac_key, DOMAIN_UCAN, ucan_id, as_array_32(&existing)?)?;
                return Err(CustodyError::ReplayRejected(*ucan_id));
            }
            let tag = compute_key_tag(&self.mac_key, DOMAIN_UCAN, ucan_id)?;
            tx.insert(TBL_SPENT_UCANS, ucan_id, &tag)?;
            Ok(())
        })
    }

    /// Checks and `HMAC`-verifies whether `ucan_id` is marked spent.
    pub fn is_ucan_spent(&self, ucan_id: &[u8; 32]) -> Result<bool, CustodyError> {
        self.run_read(|tx| match tx.get(TBL_SPENT_UCANS, ucan_id)? {
            Some(tag) => {
                verify_tag(&self.mac_key, DOMAIN_UCAN, ucan_id, as_array_32(&tag)?)?;
                Ok(true)
            }
            None => Ok(false),
        })
    }

    /// Records a persistent peaceful lineage refusal target (`REFUSED_R2_TARGETS`).
    pub fn refuse_r2_target(&self, target_id: &[u8; 32]) -> Result<(), CustodyError> {
        self.run_durable_write(|tx| {
            if let Some(existing) = tx.get(TBL_REFUSED_R2_TARGETS, target_id)? {
                verify_tag(&self.mac_key, DOMAIN_R2_REFUSAL, target_id, as_array_32(&existing)?)?;
                return Ok(());
            }
            let tag = compute_key_tag(&self.mac_key, DOMAIN_R2_REFUSAL, target_id)?;
            tx.insert(TBL_REFUSED_R2_TARGETS, target_id, &tag)?;
            Ok(())
        })
    }

    /// Checks and `HMAC`-verifies whether `target_id` is recorded in `REFUSED_R2_TARGETS`.
    pub fn is_r2_refused(&self, target_id: &[u8; 32]) -> Result<bool, CustodyError> {
        self.run_read(|tx| match tx.get(TBL_REFUSED_R2_TARGETS, target_id)? {
            Some(tag) => {
                verify_tag(&self.mac_key, DOMAIN_R2_REFUSAL, target_id, as_array_32(&tag)?)?;
                Ok(true)
            }
            None => Ok(false),
        })
    }

    /// Hot-revokes a prior peaceful lineage refusal (`r2-unrefuse`), leaving `SPENT_UCANS`
    /// and all sealed tape records intact.
    ///
    /// Returns `Ok(true)` if an existing verified refusal entry was removed, `Ok(false)` if absent.
    pub fn unrefuse_r2_target(&self, target_id: &[u8; 32]) -> Result<bool, CustodyError> {
        self.run_durable_write(|tx| {
            if let Some(existing) = tx.get(TBL_REFUSED_R2_TARGETS, target_id)? {
                verify_tag(&self.mac_key, DOMAIN_R2_REFUSAL, target_id, as_array_32(&existing)?)?;
                let _ = tx.remove(TBL_REFUSED_R2_TARGETS, target_id)?;
                Ok(true)
            } else {
                Ok(false)
            }
        })
    }

    /// Reads and `HMAC`-verifies the persisted monotonic delegation sequence for `sovereign_id`
    /// (`0` if no transport delegation has yet been persisted).
    pub fn delegation_seq(&self, sovereign_id: &[u8; 32]) -> Result<u64, CustodyError> {
        self.run_read(|tx| match tx.get(TBL_DELEGATION_SEQS, sovereign_id)? {
            Some(raw) => verify_deleg_seq(&self.mac_key, sovereign_id, as_array_40(&raw)?),
            None => Ok(0),
        })
    }

    /// Persists strictly monotonic `next_seq > current` for `sovereign_id` under 2PC durability.
    ///
    /// Rejects non-increasing or replayed sequences with `CustodyError::ReplayRejected`.
    pub fn advance_delegation_seq(
        &self,
        sovereign_id: &[u8; 32],
        next_seq: u64,
    ) -> Result<(), CustodyError> {
        self.run_durable_write(|tx| {
            let current = match tx.get(TBL_DELEGATION_SEQS, sovereign_id)? {
                Some(raw) => verify_deleg_seq(&self.mac_key, sovereign_id, as_array_40(&raw)?)?,
                None => 0,
            };
            if next_seq <= current {
                return Err(CustodyError::ReplayRejected(*sovereign_id));
            }
            let encoded = encode_deleg_seq(&self.mac_key, sovereign_id, next_seq)?;
            tx.insert(TBL_DELEGATION_SEQS, sovereign_id, &encoded)?;
            Ok(())
        })
    }

    /// Persists an authenticated `R0` recovery checkpoint capturing active control/contingency heads.
    pub fn create_r0_snapshot(&self, snapshot_id: u64) -> Result<CustodyHeads, CustodyError> {
        self.run_durable_write(|tx| {
            let heads = self.read_heads_tx(tx)?;

            let control_hash = if heads.control_active_seq == 0 {
                [0_u8; 32]
            } else {
                let raw = tx
                    .get(TBL_CONTROL_TAPE, &heads.control_active_seq.to_be_bytes())?
                    .ok_or(CustodyError::IntegrityCorruption("active control seal absent"))?;
                decode_tape_record(
                    &self.mac_key,
                    DOMAIN_CONTROL,
                    heads.control_active_seq,
                    &raw,
                )?
                .seal_hash
            };
            let contingency_hash = if heads.contingency_active_seq == 0 {
                [0_u8; 32]
            } else {
                let raw = tx
                    .get(
                        TBL_CONTINGENCY_TAPE,
                        &heads.contingency_active_seq.to_be_bytes(),
                    )?
                    .ok_or(CustodyError::IntegrityCorruption(
                        "active contingency seal absent",
                    ))?;
                decode_tape_record(
                    &self.mac_key,
                    DOMAIN_CONTINGENCY,
                    heads.contingency_active_seq,
                    &raw,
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
            tx.insert(
                TBL_R0_SNAPSHOTS,
                &snapshot_id.to_be_bytes(),
                encoded.as_slice(),
            )?;
            Ok(heads)
        })
    }

    /// Rewinds active operational heads to `snapshot_id` without clearing `SPENT_UCANS`,
    /// `REFUSED_R2_TARGETS`, `REOPEN_LOG`, or historical sealed tape records.
    pub fn rollback_r0(&self, snapshot_id: u64) -> Result<CustodyHeads, CustodyError> {
        self.run_durable_write(|tx| {
            let mut heads = self.read_heads_tx(tx)?;
            let raw_snap = tx
                .get(TBL_R0_SNAPSHOTS, &snapshot_id.to_be_bytes())?
                .ok_or(CustodyError::MissingRecord("r0 snapshot_id absent"))?;
            let snap = decode_snapshot(&self.mac_key, snapshot_id, &raw_snap)?;

            if snap.control_head_seq > 0 {
                let raw = tx
                    .get(TBL_CONTROL_TAPE, &snap.control_head_seq.to_be_bytes())?
                    .ok_or(CustodyError::IntegrityCorruption("snapshot control seal absent"))?;
                let rec = decode_tape_record(
                    &self.mac_key,
                    DOMAIN_CONTROL,
                    snap.control_head_seq,
                    &raw,
                )?;
                if rec.seal_hash != snap.control_head_hash {
                    return Err(CustodyError::IntegrityCorruption(
                        "snapshot control hash mismatch",
                    ));
                }
            }
            if snap.contingency_head_seq > 0 {
                let raw = tx
                    .get(TBL_CONTINGENCY_TAPE, &snap.contingency_head_seq.to_be_bytes())?
                    .ok_or(CustodyError::IntegrityCorruption(
                        "snapshot contingency seal absent",
                    ))?;
                let rec = decode_tape_record(
                    &self.mac_key,
                    DOMAIN_CONTINGENCY,
                    snap.contingency_head_seq,
                    &raw,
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
            tx.insert(TBL_META, META_HEADS_KEY.as_bytes(), encoded.as_slice())?;
            Ok(heads)
        })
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
        self.run_durable_write(|tx| {
            let mut heads = self.read_heads_tx(tx)?;

            if prior_control_seq == 0 {
                return Err(CustodyError::MissingRecord(
                    "reopen must cite an existing control seal >= 1",
                ));
            }
            let prior_raw = tx
                .get(TBL_CONTROL_TAPE, &prior_control_seq.to_be_bytes())?
                .ok_or(CustodyError::MissingRecord("prior control seal absent"))?;
            let prior_control =
                decode_tape_record(&self.mac_key, DOMAIN_CONTROL, prior_control_seq, &prior_raw)?;
            if valid_ts < prior_control.valid_ts || tx_ts < prior_control.tx_ts {
                return Err(CustodyError::ReopenPrecedesPriorSeal {
                    valid_ts,
                    tx_ts,
                    prior_valid_ts: prior_control.valid_ts,
                    prior_tx_ts: prior_control.tx_ts,
                });
            }

            let mut r_same_seal = 0_u64;
            for seq in 1..=heads.reopen_total {
                let raw_entry = tx
                    .get(TBL_REOPEN_LOG, &seq.to_be_bytes())?
                    .ok_or(CustodyError::IntegrityCorruption("prior reopen entry absent"))?;
                let existing = decode_reopen_record(&self.mac_key, seq, &raw_entry)?;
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
                let raw_prev = tx
                    .get(TBL_REOPEN_LOG, &prev_seq.to_be_bytes())?
                    .ok_or(CustodyError::IntegrityCorruption("prior reopen entry absent"))?;
                decode_reopen_record(&self.mac_key, prev_seq, &raw_prev)?.seal_hash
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
            tx.insert(TBL_REOPEN_LOG, &new_seq.to_be_bytes(), bytes.as_slice())?;
            let heads_bytes = encode_heads(&self.mac_key, &heads)?;
            tx.insert(TBL_META, META_HEADS_KEY.as_bytes(), heads_bytes.as_slice())?;
            Ok(rec)
        })
    }

    /// Reads and `HMAC`-verifies reopening entry `seq`.
    pub fn read_reopen(&self, seq: u64) -> Result<CounterInductiveReopen, CustodyError> {
        self.run_read(|tx| {
            let raw = tx
                .get(TBL_REOPEN_LOG, &seq.to_be_bytes())?
                .ok_or(CustodyError::MissingRecord("reopen entry absent"))?;
            decode_reopen_record(&self.mac_key, seq, &raw)
        })
    }

    /// Computes the minimum required anti-churn escrow for the next reopening of `prior_control_seq`.
    pub fn next_min_escrow_for_control_seq(
        &self,
        prior_control_seq: u64,
    ) -> Result<u64, CustodyError> {
        self.run_read(|tx| {
            let heads = self.read_heads_tx(tx)?;
            let mut r_same_seal = 0_u64;
            for seq in 1..=heads.reopen_total {
                let raw = tx
                    .get(TBL_REOPEN_LOG, &seq.to_be_bytes())?
                    .ok_or(CustodyError::IntegrityCorruption("prior reopen entry absent"))?;
                let existing = decode_reopen_record(&self.mac_key, seq, &raw)?;
                if existing.prior_control_seq == prior_control_seq {
                    r_same_seal = r_same_seal.checked_add(1).ok_or(CustodyError::Overflow)?;
                }
            }
            let shift = u32::try_from(r_same_seal.min(20)).unwrap_or(20);
            Ok(1_u64 << shift)
        })
    }

    /// Returns ascending reopening sequence numbers referencing `prior_control_seq`, HMAC-verifying each record.
    pub fn reopen_seqs_for_control_seq(
        &self,
        prior_control_seq: u64,
    ) -> Result<Vec<u64>, CustodyError> {
        self.run_read(|tx| {
            let heads = self.read_heads_tx(tx)?;
            let mut seqs = Vec::new();
            for seq in 1..=heads.reopen_total {
                let raw = tx
                    .get(TBL_REOPEN_LOG, &seq.to_be_bytes())?
                    .ok_or(CustodyError::IntegrityCorruption("prior reopen entry absent"))?;
                let existing = decode_reopen_record(&self.mac_key, seq, &raw)?;
                if existing.prior_control_seq == prior_control_seq {
                    seqs.push(seq);
                }
            }
            Ok(seqs)
        })
    }

    /// Walks and cryptographically verifies every record across `CONTROL_TAPE`,
    /// `CONTINGENCY_TAPE`, `REOPEN_LOG`, `SPENT_UCANS`, `REFUSED_R2_TARGETS`, and `R0_SNAPSHOTS`.
    pub fn verify_full_chain(&self) -> Result<CustodyHeads, CustodyError> {
        self.run_read(|tx| {
            let heads = self.read_heads_tx(tx)?;

            let mut control_hashes = Vec::with_capacity(
                usize::try_from(heads.control_total_sealed).unwrap_or(0),
            );
            for seq in 1..=heads.control_total_sealed {
                let raw = tx
                    .get(TBL_CONTROL_TAPE, &seq.to_be_bytes())?
                    .ok_or(CustodyError::IntegrityCorruption("missing control seal in chain"))?;
                let rec = decode_tape_record(&self.mac_key, DOMAIN_CONTROL, seq, &raw)?;
                verify_prev_link(rec.prev_seq, rec.prev_hash, seq, &control_hashes)?;
                control_hashes.push(rec.seal_hash);
            }

            let mut contingency_hashes = Vec::with_capacity(
                usize::try_from(heads.contingency_total_sealed).unwrap_or(0),
            );
            for seq in 1..=heads.contingency_total_sealed {
                let raw = tx
                    .get(TBL_CONTINGENCY_TAPE, &seq.to_be_bytes())?
                    .ok_or(CustodyError::IntegrityCorruption(
                        "missing contingency seal in chain",
                    ))?;
                let rec = decode_tape_record(&self.mac_key, DOMAIN_CONTINGENCY, seq, &raw)?;
                verify_prev_link(rec.prev_seq, rec.prev_hash, seq, &contingency_hashes)?;
                contingency_hashes.push(rec.seal_hash);
            }

            let mut prev_reopen_hash = [0_u8; 32];
            for seq in 1..=heads.reopen_total {
                let raw = tx
                    .get(TBL_REOPEN_LOG, &seq.to_be_bytes())?
                    .ok_or(CustodyError::IntegrityCorruption("missing reopen entry in chain"))?;
                let rec = decode_reopen_record(&self.mac_key, seq, &raw)?;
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

            for (k, v) in tx.iter(TBL_SPENT_UCANS)? {
                verify_tag(&self.mac_key, DOMAIN_UCAN, as_array_32(&k)?, as_array_32(&v)?)?;
            }

            for (k, v) in tx.iter(TBL_REFUSED_R2_TARGETS)? {
                verify_tag(&self.mac_key, DOMAIN_R2_REFUSAL, as_array_32(&k)?, as_array_32(&v)?)?;
            }

            for (k, v) in tx.iter(TBL_R0_SNAPSHOTS)? {
                let arr: [u8; 8] = k
                    .try_into()
                    .map_err(|_| CustodyError::IntegrityCorruption("invalid snapshot id key"))?;
                let _ = decode_snapshot(&self.mac_key, u64::from_be_bytes(arr), &v)?;
            }

            for (k, v) in tx.iter(TBL_DELEGATION_SEQS)? {
                let id_arr: [u8; 32] = k
                    .try_into()
                    .map_err(|_| CustodyError::IntegrityCorruption("invalid deleg key"))?;
                let _ = verify_deleg_seq(&self.mac_key, &id_arr, as_array_40(&v)?)?;
            }

            for (k, v) in tx.iter(TBL_CEREMONY_ATTEMPTS)? {
                let k_arr: [u8; 64] = k
                    .try_into()
                    .map_err(|_| CustodyError::IntegrityCorruption("invalid ceremony key"))?;
                let _ = verify_ceremony_attempt(&self.mac_key, &k_arr, as_array_40(&v)?)?;
            }

            for (k, v) in tx.iter(TBL_GUARDIAN_EPOCH_KEYS)? {
                let arr: [u8; 8] = k
                    .try_into()
                    .map_err(|_| CustodyError::IntegrityCorruption("invalid epoch key"))?;
                let _ = verify_and_unseal_guardian_epoch_payload(
                    &self.mac_key,
                    u64::from_be_bytes(arr),
                    &v,
                )?;
            }

            for (k, v) in tx.iter(TBL_EMERGENCY_LEASES)? {
                let _ = decode_authenticated_blob(
                    &self.mac_key,
                    DOMAIN_EMERGENCY_LEASE,
                    &k,
                    &v,
                )?;
            }

            for (k, v) in tx.iter(TBL_CARE_LEDGER_STATE)? {
                let _ = decode_authenticated_blob(&self.mac_key, DOMAIN_CARE_LEDGER, &k, &v)?;
            }

            for (k, v) in tx.iter(TBL_VAULT_SEAL_INDEX)? {
                let seal_id = std::str::from_utf8(&k)
                    .map_err(|_| CustodyError::IntegrityCorruption("invalid vault seal id key"))?;
                let seq = verify_vault_seal_index(&self.mac_key, seal_id, as_array_40(&v)?)?;
                if seq == 0 || seq > heads.control_total_sealed {
                    return Err(CustodyError::IntegrityCorruption(
                        "vault_seal_index sequence out of control tape bounds",
                    ));
                }
            }

            Ok(heads)
        })
    }

    /// Reads and `HMAC`-verifies the durable FROST ceremony retry counter for `key`
    /// (`0` if no attempt has been recorded yet).
    pub fn get_ceremony_attempt(&self, key: &[u8; 64]) -> Result<u64, CustodyError> {
        self.run_read(|tx| match tx.get(TBL_CEREMONY_ATTEMPTS, key)? {
            Some(raw) => verify_ceremony_attempt(&self.mac_key, key, as_array_40(&raw)?),
            None => Ok(0),
        })
    }

    /// Atomically increments and persists the durable FROST ceremony retry counter for `key`,
    /// returning the newly committed attempt number.
    pub fn increment_ceremony_attempt(&self, key: &[u8; 64]) -> Result<u64, CustodyError> {
        self.run_durable_write(|tx| {
            let current = match tx.get(TBL_CEREMONY_ATTEMPTS, key)? {
                Some(raw) => verify_ceremony_attempt(&self.mac_key, key, as_array_40(&raw)?)?,
                None => 0,
            };
            let next = current.checked_add(1).ok_or(CustodyError::Overflow)?;
            let encoded = encode_ceremony_attempt(&self.mac_key, key, next)?;
            tx.insert(TBL_CEREMONY_ATTEMPTS, key, &encoded)?;
            Ok(next)
        })
    }

    /// Atomically advances the durable ceremony attempt for `key` to `next_attempt > current`,
    /// rejecting stale or replayed attempts with [`CustodyError::ReplayRejected`].
    pub fn advance_ceremony_attempt(
        &self,
        key: &[u8; 64],
        next_attempt: u64,
    ) -> Result<u64, CustodyError> {
        self.run_durable_write(|tx| {
            let current = match tx.get(TBL_CEREMONY_ATTEMPTS, key)? {
                Some(raw) => verify_ceremony_attempt(&self.mac_key, key, as_array_40(&raw)?)?,
                None => 0,
            };
            if next_attempt <= current {
                let mut key_prefix = [0_u8; 32];
                key_prefix.copy_from_slice(&key[..32]);
                return Err(CustodyError::ReplayRejected(key_prefix));
            }
            let encoded = encode_ceremony_attempt(&self.mac_key, key, next_attempt)?;
            tx.insert(TBL_CEREMONY_ATTEMPTS, key, &encoded)?;
            Ok(next_attempt)
        })
    }

    /// Verifies the full custody chain, reads active heads/tips, and atomically snapshots
    /// either the live `redb` database file (when file-backed) or a signed canonical receipt
    /// (when SQL/remote-backed) to `dest_path`, returning a SHA-256 integrity receipt.
    pub fn snapshot_verified_to(&self, dest_path: &Path) -> Result<CustodyBackupReceipt, CustodyError> {
        if let Some(db_path) = self.backend.snapshot_file_path() {
            if dest_path == db_path {
                return Err(CustodyError::Storage(
                    "snapshot destination cannot equal live custody db path".to_string(),
                ));
            }
            if let (Ok(src_canon), Ok(dst_canon)) =
                (fs::canonicalize(db_path), fs::canonicalize(dest_path))
                && src_canon == dst_canon
            {
                return Err(CustodyError::Storage(
                    "snapshot destination cannot resolve to live custody db path".to_string(),
                ));
            }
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
        let timestamp_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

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

        let write_res: Result<(String, u64), CustodyError> = if let Some(db_path) =
            self.backend.snapshot_file_path()
        {
            (|| {
                let mut src = File::open(db_path).map_err(map_storage)?;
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
            })()
        } else {
            (|| {
                let payload = serde_json::to_vec_pretty(&json!({
                    "schema": "capiba-custody-snapshot-receipt/v1",
                    "backend": self.backend.backend_name(),
                    "timestamp_unix": timestamp_unix,
                    "heads": heads,
                    "control_tip_hash_hex": control_tip_hash_hex,
                    "contingency_tip_hash_hex": contingency_tip_hash_hex,
                }))
                .map_err(|e| CustodyError::Storage(format!("custody snapshot json encode: {e}")))?;
                let mut tmp = File::create(&tmp_path).map_err(map_storage)?;
                tmp.write_all(&payload).map_err(map_storage)?;
                tmp.flush().map_err(map_storage)?;
                tmp.sync_all().map_err(map_storage)?;
                drop(tmp);
                fs::rename(&tmp_path, dest_path).map_err(map_storage)?;
                let digest = sha256(&payload);
                let byte_size = u64::try_from(payload.len()).map_err(|_| CustodyError::Overflow)?;
                Ok((hex_encode(&digest), byte_size))
            })()
        };

        match write_res {
            Ok((sha256_hex, byte_size)) => Ok(CustodyBackupReceipt {
                destination_path: dest_path.display().to_string(),
                sha256_hex,
                byte_size,
                timestamp_unix,
                heads,
                control_tip_hash_hex,
                contingency_tip_hash_hex,
            }),
            Err(err) => {
                let _ = fs::remove_file(&tmp_path);
                Err(err)
            }
        }
    }

    /// Encrypts (XOR keystream + HMAC-SHA256 derived from `mac_key`) and persists a
    /// serialized guardian epoch key state in [`GUARDIAN_EPOCH_KEYS`] with durability.
    pub fn seal_guardian_epoch_blob(&self, epoch: u64, plaintext: &[u8]) -> Result<(), CustodyError> {
        let mut nonce = [0_u8; 32];
        let mut rng = ChaCha20Rng::from_entropy();
        rng.fill_bytes(&mut nonce);
        let sealed = seal_guardian_epoch_payload(&self.mac_key, epoch, nonce, plaintext);

        self.run_durable_write(|tx| {
            tx.insert(
                TBL_GUARDIAN_EPOCH_KEYS,
                &epoch.to_be_bytes(),
                sealed.as_slice(),
            )
        })
    }

    /// Reads, HMAC-verifies, and decrypts the sealed guardian epoch state for `epoch`.
    pub fn unseal_guardian_epoch_blob(&self, epoch: u64) -> Result<Option<Vec<u8>>, CustodyError> {
        self.run_read(|tx| match tx.get(TBL_GUARDIAN_EPOCH_KEYS, &epoch.to_be_bytes())? {
            Some(raw) => {
                let pt = verify_and_unseal_guardian_epoch_payload(&self.mac_key, epoch, &raw)?;
                Ok(Some(pt))
            }
            None => Ok(None),
        })
    }

    /// Lists all persisted guardian epoch identifiers after verifying their HMAC tags.
    pub fn list_guardian_epochs(&self) -> Result<Vec<u64>, CustodyError> {
        self.run_read(|tx| {
            let mut epochs = Vec::new();
            for (k, v) in tx.iter(TBL_GUARDIAN_EPOCH_KEYS)? {
                let arr: [u8; 8] = k
                    .try_into()
                    .map_err(|_| CustodyError::IntegrityCorruption("invalid epoch key"))?;
                let epoch = u64::from_be_bytes(arr);
                let _ = verify_and_unseal_guardian_epoch_payload(&self.mac_key, epoch, &v)?;
                epochs.push(epoch);
            }
            epochs.sort_unstable();
            Ok(epochs)
        })
    }

    /// Persists an HMAC-authenticated serialized emergency lease into [`EMERGENCY_LEASES`].
    pub fn put_emergency_lease_bytes(
        &self,
        lease_id: &[u8; 32],
        payload: &[u8],
    ) -> Result<(), CustodyError> {
        let encoded =
            encode_authenticated_blob(&self.mac_key, DOMAIN_EMERGENCY_LEASE, lease_id, payload)?;
        self.run_durable_write(|tx| tx.insert(TBL_EMERGENCY_LEASES, lease_id, encoded.as_slice()))
    }

    /// Reads and HMAC-verifies a serialized emergency lease from [`EMERGENCY_LEASES`].
    pub fn get_emergency_lease_bytes(
        &self,
        lease_id: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, CustodyError> {
        self.run_read(|tx| match tx.get(TBL_EMERGENCY_LEASES, lease_id)? {
            Some(raw) => {
                let pt = decode_authenticated_blob(
                    &self.mac_key,
                    DOMAIN_EMERGENCY_LEASE,
                    lease_id,
                    &raw,
                )?;
                Ok(Some(pt))
            }
            None => Ok(None),
        })
    }

    /// Lists and HMAC-verifies all active/stored emergency leases from [`EMERGENCY_LEASES`].
    pub fn list_emergency_lease_bytes(&self) -> Result<Vec<Vec<u8>>, CustodyError> {
        self.run_read(|tx| {
            let mut out = Vec::new();
            for (k, v) in tx.iter(TBL_EMERGENCY_LEASES)? {
                let pt = decode_authenticated_blob(
                    &self.mac_key,
                    DOMAIN_EMERGENCY_LEASE,
                    &k,
                    &v,
                )?;
                out.push(pt);
            }
            Ok(out)
        })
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
        self.run_durable_write(|tx| {
            tx.insert(
                TBL_CARE_LEDGER_STATE,
                ledger_key.as_bytes(),
                encoded.as_slice(),
            )
        })
    }

    /// Reads and HMAC-verifies a serialized [`CARE_LEDGER_STATE`] record under `ledger_key`.
    pub fn get_care_ledger_bytes(&self, ledger_key: &str) -> Result<Option<Vec<u8>>, CustodyError> {
        self.run_read(
            |tx| match tx.get(TBL_CARE_LEDGER_STATE, ledger_key.as_bytes())? {
                Some(raw) => {
                    let pt = decode_authenticated_blob(
                        &self.mac_key,
                        DOMAIN_CARE_LEDGER,
                        ledger_key.as_bytes(),
                        &raw,
                    )?;
                    Ok(Some(pt))
                }
                None => Ok(None),
            },
        )
    }

    /// Lists and HMAC-verifies all stored `(ledger_key, payload)` records from [`CARE_LEDGER_STATE`].
    pub fn list_all_care_ledger_bytes(&self) -> Result<Vec<(String, Vec<u8>)>, CustodyError> {
        self.run_read(|tx| {
            let mut out = Vec::new();
            for (k, v) in tx.iter(TBL_CARE_LEDGER_STATE)? {
                let key_str = String::from_utf8(k)
                    .map_err(|_| CustodyError::IntegrityCorruption("invalid care ledger key"))?;
                let pt = decode_authenticated_blob(
                    &self.mac_key,
                    DOMAIN_CARE_LEDGER,
                    key_str.as_bytes(),
                    &v,
                )?;
                out.push((key_str, pt));
            }
            Ok(out)
        })
    }
}

impl Drop for CustodyLedger {
    fn drop(&mut self) {
        self.mac_key.zeroize();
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

    #[test]
    fn in_memory_custody_backend_supports_full_lifecycle() {
        let backend = Arc::new(InMemoryCustodyBackend::new());
        let ledger = CustodyLedger::open_with_backend(backend, [0x52_u8; 32]).expect("open mem");
        assert_eq!(ledger.backend_name(), "in_memory");

        let c1 = ledger
            .append_control_indexed_vault_seal("seal-mem-1", 10, 10, b"ctrl-1")
            .expect("c1");
        let _snap = ledger.create_r0_snapshot(1).expect("snap");
        let c2 = ledger.append_control(20, 20, b"ctrl-2").expect("c2");
        assert_eq!(c2.prev_seq, c1.seq);

        let rolled = ledger.rollback_r0(1).expect("rollback");
        assert_eq!(rolled.control_active_seq, c1.seq);

        let ucan = [0x99_u8; 32];
        ledger.consume_ucan(&ucan).expect("first ucan");
        assert!(matches!(
            ledger.consume_ucan(&ucan),
            Err(CustodyError::ReplayRejected(_))
        ));

        let r2 = [0x77_u8; 32];
        ledger.refuse_r2_target(&r2).expect("refuse r2");
        assert!(ledger.is_r2_refused(&r2).expect("is refused"));

        let reopen = ledger
            .append_counter_inductive_reopen(30, 30, 1, c1.seq, b"justificativa valida")
            .expect("reopen");
        assert_eq!(reopen.prior_control_seq, c1.seq);

        assert_eq!(
            ledger
                .lookup_vault_seal_record("seal-mem-1")
                .expect("lookup")
                .expect("some")
                .seq,
            c1.seq
        );
        let verified = ledger.verify_full_chain().expect("verify full chain");
        assert_eq!(verified.reopen_total, 1);
    }
}
