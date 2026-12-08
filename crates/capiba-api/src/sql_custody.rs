#![forbid(unsafe_code)]

//! Transactional SQL [`CustodyKvBackend`] over `custody_ledger_kv` (`CivicSqlDb`: PostgreSQL or SQLite).
//!
//! Enables stateless multi-replica API pods on k3s without local `redb` `flock` contention,
//! using `pg_advisory_xact_lock` on PostgreSQL writes to preserve strict bitemporal ordering.

use std::path::Path;

use capiba_federation::{CustodyError, CustodyKvBackend, CustodyReadOps, CustodyWriteOps};
use capiba_store::error::StoreResult;
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam, SqlTx};

const PG_CUSTODY_XACT_LOCK_KEY: i64 = 824_197_631_001;

const ENSURE_CUSTODY_KV_SQL: &str = "CREATE TABLE IF NOT EXISTS custody_ledger_kv (
    table_name TEXT NOT NULL,
    key_hex TEXT NOT NULL,
    value_hex TEXT NOT NULL,
    PRIMARY KEY (table_name, key_hex)
)";

/// Dual-SQL KV backend implementing [`CustodyKvBackend`] over `custody_ledger_kv`.
pub struct SqlCustodyBackend {
    db: CivicSqlDb,
}

impl SqlCustodyBackend {
    /// Creates a [`SqlCustodyBackend`] over `db`, ensuring `custody_ledger_kv` exists
    /// when `db` is writable so [`capiba_federation::CustodyLedger::open_with_backend`]
    /// succeeds even before full schema bootstrap runs.
    pub fn new(db: CivicSqlDb) -> StoreResult<Self> {
        if !db.is_read_only() {
            db.execute(ENSURE_CUSTODY_KV_SQL, &[])?;
        }
        Ok(Self { db })
    }
}

fn map_store_err(e: impl std::fmt::Display) -> CustodyError {
    CustodyError::Storage(e.to_string())
}

fn sql_custody_get(
    exec: &impl SqlExec,
    table: &str,
    key: &[u8],
) -> Result<Option<Vec<u8>>, CustodyError> {
    let key_hex = hex::encode(key);
    let row = exec
        .query_opt(
            "SELECT value_hex FROM custody_ledger_kv WHERE table_name = ?1 AND key_hex = ?2",
            &[SqlParam::from(table), SqlParam::from(key_hex)],
        )
        .map_err(map_store_err)?;
    match row {
        Some(r) => {
            let val_hex = r.get_string(0).map_err(map_store_err)?;
            let bytes = hex::decode(val_hex.trim())
                .map_err(|_| CustodyError::IntegrityCorruption("invalid hex value in custody_ledger_kv"))?;
            Ok(Some(bytes))
        }
        None => Ok(None),
    }
}

type CustodyEntry = (Vec<u8>, Vec<u8>);

fn sql_custody_iter(
    exec: &impl SqlExec,
    table: &str,
) -> Result<Vec<CustodyEntry>, CustodyError> {
    let rows = exec
        .query_rows(
            "SELECT key_hex, value_hex FROM custody_ledger_kv WHERE table_name = ?1 ORDER BY key_hex ASC",
            &[SqlParam::from(table)],
        )
        .map_err(map_store_err)?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let k_hex = r.get_string(0).map_err(map_store_err)?;
        let v_hex = r.get_string(1).map_err(map_store_err)?;
        let k = hex::decode(k_hex.trim())
            .map_err(|_| CustodyError::IntegrityCorruption("invalid hex key in custody_ledger_kv"))?;
        let v = hex::decode(v_hex.trim())
            .map_err(|_| CustodyError::IntegrityCorruption("invalid hex value in custody_ledger_kv"))?;
        out.push((k, v));
    }
    Ok(out)
}

struct SqlReadView<'a> {
    db: &'a CivicSqlDb,
}

impl CustodyReadOps for SqlReadView<'_> {
    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>, CustodyError> {
        sql_custody_get(self.db, table, key)
    }

    fn iter(&self, table: &str) -> Result<Vec<(Vec<u8>, Vec<u8>)>, CustodyError> {
        sql_custody_iter(self.db, table)
    }
}

struct SqlWriteView<'a> {
    tx: &'a SqlTx<'a>,
}

impl CustodyReadOps for SqlWriteView<'_> {
    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>, CustodyError> {
        sql_custody_get(self.tx, table, key)
    }

    fn iter(&self, table: &str) -> Result<Vec<(Vec<u8>, Vec<u8>)>, CustodyError> {
        sql_custody_iter(self.tx, table)
    }
}

impl CustodyWriteOps for SqlWriteView<'_> {
    fn insert(&mut self, table: &str, key: &[u8], value: &[u8]) -> Result<(), CustodyError> {
        let key_hex = hex::encode(key);
        let val_hex = hex::encode(value);
        self.tx
            .execute(
                "INSERT INTO custody_ledger_kv (table_name, key_hex, value_hex)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(table_name, key_hex) DO UPDATE SET value_hex = EXCLUDED.value_hex",
                &[
                    SqlParam::from(table),
                    SqlParam::from(key_hex),
                    SqlParam::from(val_hex),
                ],
            )
            .map_err(map_store_err)?;
        Ok(())
    }

    fn remove(&mut self, table: &str, key: &[u8]) -> Result<bool, CustodyError> {
        let key_hex = hex::encode(key);
        let removed = self
            .tx
            .execute(
                "DELETE FROM custody_ledger_kv WHERE table_name = ?1 AND key_hex = ?2",
                &[SqlParam::from(table), SqlParam::from(key_hex)],
            )
            .map_err(map_store_err)?;
        Ok(removed > 0)
    }
}

impl CustodyKvBackend for SqlCustodyBackend {
    fn backend_name(&self) -> &'static str {
        if self.db.is_postgres() {
            "postgres_custody"
        } else {
            "sqlite_custody"
        }
    }

    fn snapshot_file_path(&self) -> Option<&Path> {
        None
    }

    fn exec_read(
        &self,
        f: &mut dyn FnMut(&dyn CustodyReadOps) -> Result<(), CustodyError>,
    ) -> Result<(), CustodyError> {
        let view = SqlReadView { db: &self.db };
        f(&view)
    }

    fn exec_write(
        &self,
        f: &mut dyn FnMut(&mut dyn CustodyWriteOps) -> Result<(), CustodyError>,
    ) -> Result<(), CustodyError> {
        let mut inner_err: Option<CustodyError> = None;
        let store_res = self.db.in_transaction(|tx| {
            if tx.is_postgres() {
                tx.execute(
                    "SELECT pg_advisory_xact_lock(?1)",
                    &[SqlParam::Int(PG_CUSTODY_XACT_LOCK_KEY)],
                )?;
            }
            let mut view = SqlWriteView { tx };
            if let Err(err) = f(&mut view) {
                inner_err = Some(err);
                return Err(capiba_store::error::StoreError::BadRequest(String::from(
                    "custody write aborted",
                )));
            }
            Ok(())
        });
        if let Some(err) = inner_err {
            return Err(err);
        }
        store_res.map_err(map_store_err)
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;
    use capiba_federation::{CustodyLedger, ceremony_attempt_key};
    use std::sync::Arc;

    #[test]
    fn shared_sql_custody_backend_synchronizes_independent_handles_without_flock() {
        let tmp = std::env::temp_dir().join(format!(
            "capiba_sql_custody_{}.db",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp);

        let db_a = CivicSqlDb::open_sqlite(&tmp).expect("open db a");
        let db_b = CivicSqlDb::open_sqlite(&tmp).expect("open db b");
        let mac_key = [0x44_u8; 32];

        let ledger_a = CustodyLedger::open_with_backend(
            Arc::new(SqlCustodyBackend::new(db_a).expect("backend a")),
            mac_key,
        )
        .expect("ledger a");
        let ledger_b = CustodyLedger::open_with_backend(
            Arc::new(SqlCustodyBackend::new(db_b).expect("backend b")),
            mac_key,
        )
        .expect("ledger b");
        assert_eq!(ledger_a.backend_name(), "sqlite_custody");

        let c1 = ledger_a
            .append_control_indexed_vault_seal("seal-sql-1", 100, 100, b"payload-a")
            .expect("append a");
        assert_eq!(
            ledger_b
                .lookup_vault_seal_record("seal-sql-1")
                .expect("lookup b")
                .expect("present")
                .seq,
            c1.seq
        );

        let ucan = [0x55_u8; 32];
        ledger_a.consume_ucan(&ucan).expect("consume a");
        assert!(matches!(
            ledger_b.consume_ucan(&ucan),
            Err(CustodyError::ReplayRejected(_))
        ));

        let ckey = ceremony_attempt_key(&[0x11_u8; 32], &[0x22_u8; 32]);
        assert_eq!(ledger_a.increment_ceremony_attempt(&ckey).expect("inc a"), 1);
        assert_eq!(ledger_b.increment_ceremony_attempt(&ckey).expect("inc b"), 2);

        let heads = ledger_b.verify_full_chain().expect("verify full chain");
        assert_eq!(heads.control_active_seq, 1);

        let receipt_path = std::env::temp_dir().join(format!(
            "capiba_sql_custody_receipt_{}.json",
            std::process::id()
        ));
        let receipt = ledger_a
            .snapshot_verified_to(&receipt_path)
            .expect("receipt snapshot");
        assert_eq!(receipt.sha256_hex.len(), 64);

        let _ = std::fs::remove_file(&receipt_path);
        let _ = std::fs::remove_file(&tmp);
    }
}
