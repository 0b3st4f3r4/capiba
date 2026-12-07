//! Pluggable transactional KV storage backends for [`super::CustodyLedger`].
//!
//! Provides:
//! - [`RedbCustodyBackend`] (`2PC` + `Durability::Immediate`, `0o600` Unix permissions) for local/VPS
//! - [`InMemoryCustodyBackend`] (transactional in-memory store for tests)
//! - [`CustodyKvBackend`] trait allowing external adapters (e.g., PostgreSQL/SQLite `SqlCustodyBackend`)

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use redb::{Database, Durability, ReadableTable};

use super::error::{CustodyError, map_storage};
use super::tables::{
    CARE_LEDGER_STATE, CEREMONY_ATTEMPTS, CONTINGENCY_TAPE, CONTROL_TAPE, DELEGATION_SEQS,
    EMERGENCY_LEASES, GUARDIAN_EPOCH_KEYS, META, R0_SNAPSHOTS, REFUSED_R2_TARGETS, REOPEN_LOG,
    SPENT_UCANS, VAULT_SEAL_INDEX,
};

pub(crate) const TBL_CONTROL_TAPE: &str = "control_tape";
pub(crate) const TBL_CONTINGENCY_TAPE: &str = "contingency_tape";
pub(crate) const TBL_REOPEN_LOG: &str = "reopen_log";
pub(crate) const TBL_SPENT_UCANS: &str = "spent_ucans";
pub(crate) const TBL_REFUSED_R2_TARGETS: &str = "refused_r2_targets";
pub(crate) const TBL_R0_SNAPSHOTS: &str = "r0_snapshots";
pub(crate) const TBL_DELEGATION_SEQS: &str = "delegation_seqs";
pub(crate) const TBL_CEREMONY_ATTEMPTS: &str = "ceremony_attempts";
pub(crate) const TBL_GUARDIAN_EPOCH_KEYS: &str = "guardian_epoch_keys";
pub(crate) const TBL_EMERGENCY_LEASES: &str = "emergency_leases";
pub(crate) const TBL_CARE_LEDGER_STATE: &str = "care_ledger_state";
pub(crate) const TBL_VAULT_SEAL_INDEX: &str = "vault_seal_index";
pub(crate) const TBL_META: &str = "custody_meta";

/// Owned `(key, value)` pair returned by [`CustodyReadOps::iter`].
pub type CustodyKvRows = Vec<(Vec<u8>, Vec<u8>)>;

/// Read-only KV operations exposed inside a [`CustodyKvBackend::exec_read`] transaction.
pub trait CustodyReadOps {
    /// Fetches raw bytes for `(table, key)` if present.
    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>, CustodyError>;

    /// Iterates over all `(key, value)` pairs currently stored in `table`.
    fn iter(&self, table: &str) -> Result<CustodyKvRows, CustodyError>;
}

/// Read-write KV operations exposed inside an atomic [`CustodyKvBackend::exec_write`] transaction.
pub trait CustodyWriteOps: CustodyReadOps {
    /// Inserts or replaces `(table, key) -> value`.
    fn insert(&mut self, table: &str, key: &[u8], value: &[u8]) -> Result<(), CustodyError>;

    /// Removes `(table, key)`, returning `true` if a prior value existed.
    fn remove(&mut self, table: &str, key: &[u8]) -> Result<bool, CustodyError>;
}

/// Abstract durable KV backend for [`super::CustodyLedger`].
pub trait CustodyKvBackend: Send + Sync {
    /// Human-readable backend identifier (`"redb"`, `"in_memory"`, `"postgres_custody"`, etc.).
    fn backend_name(&self) -> &'static str;

    /// Returns the local filesystem database path when backed by a single file (e.g., `redb`),
    /// or `None` when backed by a remote/SQL store.
    fn snapshot_file_path(&self) -> Option<&Path>;

    /// Executes `f` inside a consistent read transaction.
    fn exec_read(
        &self,
        f: &mut dyn FnMut(&dyn CustodyReadOps) -> Result<(), CustodyError>,
    ) -> Result<(), CustodyError>;

    /// Executes `f` inside an atomic, durable write transaction (rolled back if `f` returns `Err`).
    fn exec_write(
        &self,
        f: &mut dyn FnMut(&mut dyn CustodyWriteOps) -> Result<(), CustodyError>,
    ) -> Result<(), CustodyError>;
}

/// Local `redb` backend preserving `Durability::Immediate`, `2PC`, and Unix `0o600` file permissions.
pub struct RedbCustodyBackend {
    db: Database,
    db_path: PathBuf,
}

impl RedbCustodyBackend {
    /// Opens or creates a `redb` custody database at `path`, initializing all 13 custody tables
    /// and enforcing `0o600` owner-only permissions on Unix.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CustodyError> {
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
                let _ = tx.open_table(META).map_err(map_storage)?;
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
        Ok(Self { db, db_path })
    }
}

fn decode_u64_key(key: &[u8]) -> Result<u64, CustodyError> {
    let arr: [u8; 8] = key
        .try_into()
        .map_err(|_| CustodyError::Storage("custody u64 key must be 8 bytes".to_owned()))?;
    Ok(u64::from_be_bytes(arr))
}

fn decode_32_key(key: &[u8]) -> Result<&[u8; 32], CustodyError> {
    key.try_into()
        .map_err(|_| CustodyError::Storage("custody 32-byte key length mismatch".to_owned()))
}

fn decode_64_key(key: &[u8]) -> Result<&[u8; 64], CustodyError> {
    key.try_into()
        .map_err(|_| CustodyError::Storage("custody 64-byte key length mismatch".to_owned()))
}

fn decode_str_key(key: &[u8]) -> Result<&str, CustodyError> {
    std::str::from_utf8(key)
        .map_err(|_| CustodyError::Storage("custody string key must be valid UTF-8".to_owned()))
}

fn decode_32_val(val: &[u8]) -> Result<&[u8; 32], CustodyError> {
    val.try_into()
        .map_err(|_| CustodyError::Storage("custody 32-byte value length mismatch".to_owned()))
}

fn decode_40_val(val: &[u8]) -> Result<&[u8; 40], CustodyError> {
    val.try_into()
        .map_err(|_| CustodyError::Storage("custody 40-byte value length mismatch".to_owned()))
}

macro_rules! redb_get_entry {
    ($tx:expr, $def:expr, $key:expr) => {{
        let t = $tx.open_table($def).map_err(map_storage)?;
        Ok(t.get($key).map_err(map_storage)?.map(|g| g.value().to_vec()))
    }};
}

macro_rules! redb_iter_entries {
    ($tx:expr, $def:expr, $key_bytes:expr) => {{
        let t = $tx.open_table($def).map_err(map_storage)?;
        let mut rows = Vec::new();
        for entry in t.iter().map_err(map_storage)? {
            let (k, v) = entry.map_err(map_storage)?;
            rows.push(($key_bytes(k.value()), v.value().to_vec()));
        }
        Ok(rows)
    }};
}

macro_rules! impl_redb_read_ops {
    ($struct_name:ident) => {
        impl CustodyReadOps for $struct_name {
            fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>, CustodyError> {
                match table {
                    TBL_CONTROL_TAPE => redb_get_entry!(self.tx, CONTROL_TAPE, decode_u64_key(key)?),
                    TBL_CONTINGENCY_TAPE => {
                        redb_get_entry!(self.tx, CONTINGENCY_TAPE, decode_u64_key(key)?)
                    }
                    TBL_REOPEN_LOG => redb_get_entry!(self.tx, REOPEN_LOG, decode_u64_key(key)?),
                    TBL_R0_SNAPSHOTS => {
                        redb_get_entry!(self.tx, R0_SNAPSHOTS, decode_u64_key(key)?)
                    }
                    TBL_GUARDIAN_EPOCH_KEYS => {
                        redb_get_entry!(self.tx, GUARDIAN_EPOCH_KEYS, decode_u64_key(key)?)
                    }
                    TBL_SPENT_UCANS => redb_get_entry!(self.tx, SPENT_UCANS, decode_32_key(key)?),
                    TBL_REFUSED_R2_TARGETS => {
                        redb_get_entry!(self.tx, REFUSED_R2_TARGETS, decode_32_key(key)?)
                    }
                    TBL_DELEGATION_SEQS => {
                        redb_get_entry!(self.tx, DELEGATION_SEQS, decode_32_key(key)?)
                    }
                    TBL_CEREMONY_ATTEMPTS => {
                        redb_get_entry!(self.tx, CEREMONY_ATTEMPTS, decode_64_key(key)?)
                    }
                    TBL_EMERGENCY_LEASES => {
                        redb_get_entry!(self.tx, EMERGENCY_LEASES, decode_32_key(key)?)
                    }
                    TBL_CARE_LEDGER_STATE => {
                        redb_get_entry!(self.tx, CARE_LEDGER_STATE, decode_str_key(key)?)
                    }
                    TBL_META => redb_get_entry!(self.tx, META, decode_str_key(key)?),
                    TBL_VAULT_SEAL_INDEX => {
                        redb_get_entry!(self.tx, VAULT_SEAL_INDEX, decode_str_key(key)?)
                    }
                    other => Err(CustodyError::Storage(format!(
                        "unknown custody table '{other}'"
                    ))),
                }
            }

            fn iter(&self, table: &str) -> Result<CustodyKvRows, CustodyError> {
                let u64_k = |v: u64| v.to_be_bytes().to_vec();
                let bytes_k = |v: &[u8]| v.to_vec();
                let str_k = |v: &str| v.as_bytes().to_vec();
                match table {
                    TBL_CONTROL_TAPE => redb_iter_entries!(self.tx, CONTROL_TAPE, u64_k),
                    TBL_CONTINGENCY_TAPE => redb_iter_entries!(self.tx, CONTINGENCY_TAPE, u64_k),
                    TBL_REOPEN_LOG => redb_iter_entries!(self.tx, REOPEN_LOG, u64_k),
                    TBL_R0_SNAPSHOTS => redb_iter_entries!(self.tx, R0_SNAPSHOTS, u64_k),
                    TBL_GUARDIAN_EPOCH_KEYS => {
                        redb_iter_entries!(self.tx, GUARDIAN_EPOCH_KEYS, u64_k)
                    }
                    TBL_SPENT_UCANS => redb_iter_entries!(self.tx, SPENT_UCANS, bytes_k),
                    TBL_REFUSED_R2_TARGETS => {
                        redb_iter_entries!(self.tx, REFUSED_R2_TARGETS, bytes_k)
                    }
                    TBL_DELEGATION_SEQS => redb_iter_entries!(self.tx, DELEGATION_SEQS, bytes_k),
                    TBL_CEREMONY_ATTEMPTS => {
                        redb_iter_entries!(self.tx, CEREMONY_ATTEMPTS, bytes_k)
                    }
                    TBL_EMERGENCY_LEASES => redb_iter_entries!(self.tx, EMERGENCY_LEASES, bytes_k),
                    TBL_CARE_LEDGER_STATE => redb_iter_entries!(self.tx, CARE_LEDGER_STATE, str_k),
                    TBL_META => redb_iter_entries!(self.tx, META, str_k),
                    TBL_VAULT_SEAL_INDEX => redb_iter_entries!(self.tx, VAULT_SEAL_INDEX, str_k),
                    other => Err(CustodyError::Storage(format!(
                        "unknown custody table '{other}'"
                    ))),
                }
            }
        }
    };
}

struct RedbReadTx {
    tx: redb::ReadTransaction,
}
impl_redb_read_ops!(RedbReadTx);

struct RedbWriteTx {
    tx: redb::WriteTransaction,
}
impl_redb_read_ops!(RedbWriteTx);

impl CustodyWriteOps for RedbWriteTx {
    fn insert(&mut self, table: &str, key: &[u8], value: &[u8]) -> Result<(), CustodyError> {
        match table {
            TBL_CONTROL_TAPE | TBL_CONTINGENCY_TAPE | TBL_REOPEN_LOG | TBL_R0_SNAPSHOTS
            | TBL_GUARDIAN_EPOCH_KEYS => {
                let def = match table {
                    TBL_CONTROL_TAPE => CONTROL_TAPE,
                    TBL_CONTINGENCY_TAPE => CONTINGENCY_TAPE,
                    TBL_REOPEN_LOG => REOPEN_LOG,
                    TBL_R0_SNAPSHOTS => R0_SNAPSHOTS,
                    _ => GUARDIAN_EPOCH_KEYS,
                };
                let mut t = self.tx.open_table(def).map_err(map_storage)?;
                let _ = t.insert(decode_u64_key(key)?, value).map_err(map_storage)?;
            }
            TBL_SPENT_UCANS | TBL_REFUSED_R2_TARGETS => {
                let def = if table == TBL_SPENT_UCANS {
                    SPENT_UCANS
                } else {
                    REFUSED_R2_TARGETS
                };
                let mut t = self.tx.open_table(def).map_err(map_storage)?;
                let _ = t
                    .insert(decode_32_key(key)?, decode_32_val(value)?)
                    .map_err(map_storage)?;
            }
            TBL_DELEGATION_SEQS => {
                let mut t = self.tx.open_table(DELEGATION_SEQS).map_err(map_storage)?;
                let _ = t
                    .insert(decode_32_key(key)?, decode_40_val(value)?)
                    .map_err(map_storage)?;
            }
            TBL_CEREMONY_ATTEMPTS => {
                let mut t = self.tx.open_table(CEREMONY_ATTEMPTS).map_err(map_storage)?;
                let _ = t
                    .insert(decode_64_key(key)?, decode_40_val(value)?)
                    .map_err(map_storage)?;
            }
            TBL_EMERGENCY_LEASES => {
                let mut t = self.tx.open_table(EMERGENCY_LEASES).map_err(map_storage)?;
                let _ = t.insert(decode_32_key(key)?, value).map_err(map_storage)?;
            }
            TBL_CARE_LEDGER_STATE | TBL_META => {
                let def = if table == TBL_CARE_LEDGER_STATE {
                    CARE_LEDGER_STATE
                } else {
                    META
                };
                let mut t = self.tx.open_table(def).map_err(map_storage)?;
                let _ = t.insert(decode_str_key(key)?, value).map_err(map_storage)?;
            }
            TBL_VAULT_SEAL_INDEX => {
                let mut t = self.tx.open_table(VAULT_SEAL_INDEX).map_err(map_storage)?;
                let _ = t
                    .insert(decode_str_key(key)?, decode_40_val(value)?)
                    .map_err(map_storage)?;
            }
            other => {
                return Err(CustodyError::Storage(format!(
                    "unknown custody table '{other}'"
                )));
            }
        }
        Ok(())
    }

    fn remove(&mut self, table: &str, key: &[u8]) -> Result<bool, CustodyError> {
        match table {
            TBL_CONTROL_TAPE | TBL_CONTINGENCY_TAPE | TBL_REOPEN_LOG | TBL_R0_SNAPSHOTS
            | TBL_GUARDIAN_EPOCH_KEYS => {
                let def = match table {
                    TBL_CONTROL_TAPE => CONTROL_TAPE,
                    TBL_CONTINGENCY_TAPE => CONTINGENCY_TAPE,
                    TBL_REOPEN_LOG => REOPEN_LOG,
                    TBL_R0_SNAPSHOTS => R0_SNAPSHOTS,
                    _ => GUARDIAN_EPOCH_KEYS,
                };
                let mut t = self.tx.open_table(def).map_err(map_storage)?;
                Ok(t.remove(decode_u64_key(key)?).map_err(map_storage)?.is_some())
            }
            TBL_SPENT_UCANS | TBL_REFUSED_R2_TARGETS => {
                let def = if table == TBL_SPENT_UCANS {
                    SPENT_UCANS
                } else {
                    REFUSED_R2_TARGETS
                };
                let mut t = self.tx.open_table(def).map_err(map_storage)?;
                Ok(t.remove(decode_32_key(key)?).map_err(map_storage)?.is_some())
            }
            TBL_DELEGATION_SEQS => {
                let mut t = self.tx.open_table(DELEGATION_SEQS).map_err(map_storage)?;
                Ok(t.remove(decode_32_key(key)?).map_err(map_storage)?.is_some())
            }
            TBL_CEREMONY_ATTEMPTS => {
                let mut t = self.tx.open_table(CEREMONY_ATTEMPTS).map_err(map_storage)?;
                Ok(t.remove(decode_64_key(key)?).map_err(map_storage)?.is_some())
            }
            TBL_EMERGENCY_LEASES => {
                let mut t = self.tx.open_table(EMERGENCY_LEASES).map_err(map_storage)?;
                Ok(t.remove(decode_32_key(key)?).map_err(map_storage)?.is_some())
            }
            TBL_CARE_LEDGER_STATE | TBL_META => {
                let def = if table == TBL_CARE_LEDGER_STATE {
                    CARE_LEDGER_STATE
                } else {
                    META
                };
                let mut t = self.tx.open_table(def).map_err(map_storage)?;
                Ok(t.remove(decode_str_key(key)?).map_err(map_storage)?.is_some())
            }
            TBL_VAULT_SEAL_INDEX => {
                let mut t = self.tx.open_table(VAULT_SEAL_INDEX).map_err(map_storage)?;
                Ok(t.remove(decode_str_key(key)?).map_err(map_storage)?.is_some())
            }
            other => Err(CustodyError::Storage(format!(
                "unknown custody table '{other}'"
            ))),
        }
    }
}

impl CustodyKvBackend for RedbCustodyBackend {
    fn backend_name(&self) -> &'static str {
        "redb"
    }

    fn snapshot_file_path(&self) -> Option<&Path> {
        Some(self.db_path.as_path())
    }

    fn exec_read(
        &self,
        f: &mut dyn FnMut(&dyn CustodyReadOps) -> Result<(), CustodyError>,
    ) -> Result<(), CustodyError> {
        let tx = self.db.begin_read().map_err(map_storage)?;
        let reader = RedbReadTx { tx };
        f(&reader)
    }

    fn exec_write(
        &self,
        f: &mut dyn FnMut(&mut dyn CustodyWriteOps) -> Result<(), CustodyError>,
    ) -> Result<(), CustodyError> {
        let mut tx = self.db.begin_write().map_err(map_storage)?;
        tx.set_durability(Durability::Immediate);
        tx.set_two_phase_commit(true);
        let mut writer = RedbWriteTx { tx };
        f(&mut writer)?;
        writer.tx.commit().map_err(map_storage)?;
        Ok(())
    }
}

type MemTables = BTreeMap<String, BTreeMap<Vec<u8>, Vec<u8>>>;

/// Transactional in-memory [`CustodyKvBackend`] useful for stateless unit tests.
#[derive(Default)]
pub struct InMemoryCustodyBackend {
    tables: RwLock<MemTables>,
}

impl InMemoryCustodyBackend {
    /// Creates an empty in-memory custody KV store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

struct MemReadView<'a> {
    tables: &'a MemTables,
}

impl CustodyReadOps for MemReadView<'_> {
    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>, CustodyError> {
        Ok(self.tables.get(table).and_then(|t| t.get(key).cloned()))
    }

    fn iter(&self, table: &str) -> Result<CustodyKvRows, CustodyError> {
        Ok(self
            .tables
            .get(table)
            .map(|t| t.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default())
    }
}

struct MemWriteView {
    staged: MemTables,
}

impl CustodyReadOps for MemWriteView {
    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>, CustodyError> {
        Ok(self.staged.get(table).and_then(|t| t.get(key).cloned()))
    }

    fn iter(&self, table: &str) -> Result<CustodyKvRows, CustodyError> {
        Ok(self
            .staged
            .get(table)
            .map(|t| t.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default())
    }
}

impl CustodyWriteOps for MemWriteView {
    fn insert(&mut self, table: &str, key: &[u8], value: &[u8]) -> Result<(), CustodyError> {
        self.staged
            .entry(table.to_owned())
            .or_default()
            .insert(key.to_vec(), value.to_vec());
        Ok(())
    }

    fn remove(&mut self, table: &str, key: &[u8]) -> Result<bool, CustodyError> {
        Ok(self
            .staged
            .get_mut(table)
            .and_then(|t| t.remove(key))
            .is_some())
    }
}

impl CustodyKvBackend for InMemoryCustodyBackend {
    fn backend_name(&self) -> &'static str {
        "in_memory"
    }

    fn snapshot_file_path(&self) -> Option<&Path> {
        None
    }

    fn exec_read(
        &self,
        f: &mut dyn FnMut(&dyn CustodyReadOps) -> Result<(), CustodyError>,
    ) -> Result<(), CustodyError> {
        let guard = self
            .tables
            .read()
            .map_err(|_| CustodyError::Storage("in-memory custody RwLock poisoned".to_owned()))?;
        let view = MemReadView { tables: &guard };
        f(&view)
    }

    fn exec_write(
        &self,
        f: &mut dyn FnMut(&mut dyn CustodyWriteOps) -> Result<(), CustodyError>,
    ) -> Result<(), CustodyError> {
        let mut guard = self
            .tables
            .write()
            .map_err(|_| CustodyError::Storage("in-memory custody RwLock poisoned".to_owned()))?;
        let mut view = MemWriteView {
            staged: guard.clone(),
        };
        f(&mut view)?;
        *guard = view.staged;
        Ok(())
    }
}
