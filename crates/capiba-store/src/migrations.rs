#![forbid(unsafe_code)]

//! Dual-SQL versioned migration tracking (`schema_migrations`) with serialized
//! `pg_advisory_lock` + bounded `lock_timeout` for zero-downtime multi-replica boots.

use capiba_core::sha256::sha256_hex;
#[cfg(feature = "postgres")]
use deadpool_postgres::GenericClient;
#[cfg(feature = "sqlite")]
use rusqlite::{Connection, params};

use crate::error::StoreResult;
use crate::ledger_repo::utc_now_iso;

pub const PG_CIVIC_MIGRATION_LOCK_KEY: i64 = 824_197_630_001;
pub const PG_IDENTITY_MIGRATION_LOCK_KEY: i64 = 824_197_630_002;
pub const PG_MIGRATION_LOCK_TIMEOUT: &str = "3s";
pub const MIGRATION_0004_VERSION: &str = "0004_phase2_fiscal_regulators_concessions";
pub const MIGRATION_0004_DESCRIPTION: &str = "Phase 2: authority_units taxonomy/scopes, contractors cnpj_root_8, signal target_subject_kind & 6 new civic tables";

/// Records an applied migration checksum into SQLite's `schema_migrations` table (idempotent).
#[cfg(feature = "sqlite")]
pub fn record_sqlite_migration(
    conn: &Connection,
    version: &str,
    description: &str,
    sql_body: &str,
) -> StoreResult<()> {
    let checksum = sha256_hex(sql_body.as_bytes());
    let now = utc_now_iso();
    conn.execute(
        "INSERT INTO schema_migrations (version, description, checksum_sha256, applied_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(version) DO UPDATE SET
            description = EXCLUDED.description,
            checksum_sha256 = EXCLUDED.checksum_sha256,
            applied_at = EXCLUDED.applied_at",
        params![version, description, checksum, now],
    )?;
    Ok(())
}

/// Executes PostgreSQL DDL under an exclusive session advisory lock and `SET lock_timeout = '3s'`,
/// guaranteeing serialized Expand-Migrate-Contract schema application and always releasing the lock.
#[cfg(feature = "postgres")]
pub async fn run_pg_serialized_migration(
    client: &impl GenericClient,
    lock_key: i64,
    version: &str,
    description: &str,
    sql_body: &str,
) -> StoreResult<()> {
    use crate::postgres_adapter::pg_err;

    client
        .execute("SELECT pg_advisory_lock($1)", &[&lock_key])
        .await
        .map_err(|e| pg_err("advisory_lock", e))?;

    let apply_res: StoreResult<()> = async {
        client
            .batch_execute(&format!("SET lock_timeout = '{PG_MIGRATION_LOCK_TIMEOUT}'"))
            .await
            .map_err(|e| pg_err("set_lock_timeout", e))?;
        client
            .batch_execute(sql_body)
            .await
            .map_err(|e| pg_err("apply_migration_ddl", e))?;

        let checksum = sha256_hex(sql_body.as_bytes());
        let now = utc_now_iso();
        client
            .execute(
                "INSERT INTO schema_migrations (version, description, checksum_sha256, applied_at)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT(version) DO UPDATE SET
                    description = EXCLUDED.description,
                    checksum_sha256 = EXCLUDED.checksum_sha256,
                    applied_at = EXCLUDED.applied_at",
                &[&version, &description, &checksum, &now],
            )
            .await
            .map_err(|e| pg_err("record_pg_migration", e))?;
        Ok(())
    }
    .await;

    let _ = client.batch_execute("RESET lock_timeout").await;
    let unlock_res = client
        .execute("SELECT pg_advisory_unlock($1)", &[&lock_key])
        .await;

    apply_res?;
    unlock_res.map_err(|e| pg_err("advisory_unlock", e))?;
    Ok(())
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use crate::db::{init_identity_schema, init_schema, open_connection, open_identity_connection};
    use std::path::Path;

    #[test]
    fn sqlite_init_records_schema_migrations_idempotently() {
        let conn = open_connection(Path::new(":memory:")).expect("open mem");
        init_schema(&conn).expect("init_schema 1");
        init_schema(&conn).expect("init_schema 2");

        let (ver, sha): (String, String) = conn
            .query_row(
                "SELECT version, checksum_sha256 FROM schema_migrations WHERE version = '0001_civic_baseline'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("civic migration row");
        assert_eq!(ver, "0001_civic_baseline");
        assert_eq!(sha.len(), 64);

        let ver4: String = conn
            .query_row(
                "SELECT version FROM schema_migrations WHERE version = '0004_phase2_fiscal_regulators_concessions'",
                [],
                |r| r.get(0),
            )
            .expect("phase2 migration row");
        assert_eq!(ver4, super::MIGRATION_0004_VERSION);

        let id_conn = open_identity_connection(Path::new(":memory:")).expect("open id mem");
        init_identity_schema(&id_conn).expect("init_identity_schema 1");
        init_identity_schema(&id_conn).expect("init_identity_schema 2");

        let (id_ver, id_sha): (String, String) = id_conn
            .query_row(
                "SELECT version, checksum_sha256 FROM schema_migrations WHERE version = '0001_identity_baseline'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("identity migration row");
        assert_eq!(id_ver, "0001_identity_baseline");
        assert_eq!(id_sha.len(), 64);
    }
}
