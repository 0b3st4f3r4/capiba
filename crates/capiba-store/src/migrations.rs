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
pub const MIGRATION_0005_VERSION: &str = "0005_carcara_collected_track";
pub const MIGRATION_0005_DESCRIPTION: &str = "Carcara community collector track: carcara_collected trust_tier + verbal consent provenance + identity opt-in columns";
pub const MIGRATION_0005_IDENTITY_VERSION: &str = "0005_identity_carcara_opt_in";
pub const MIGRATION_0005_IDENTITY_DESCRIPTION: &str = "Identity vault: Carcara community collector opt-in/revocation columns on citizen_accounts";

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

        let ver5: String = conn
            .query_row(
                "SELECT version FROM schema_migrations WHERE version = '0005_carcara_collected_track'",
                [],
                |r| r.get(0),
            )
            .expect("carcara migration row");
        assert_eq!(ver5, super::MIGRATION_0005_VERSION);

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

    #[test]
    fn sqlite_upgrades_legacy_algedonic_signals_to_support_carcara_collected() {
        let conn = open_connection(Path::new(":memory:")).expect("open mem");
        init_schema(&conn).expect("init_schema baseline");
        // Seed valid FK targets before simulating a pre-0005 algedonic_signals table
        conn.execute_batch(
            "INSERT OR IGNORE INTO territories (id, parent_id, level, name, created_at)
             VALUES ('br-pe-mig', NULL, 'municipality', 'Recife', '2026-01-01T00:00:00+00:00');
             INSERT INTO authority_units (id, name, branch, scope_level, unit_kind, sla_days, created_at)
             VALUES ('au-mig', 'Prefeitura', 'executive', 'municipal', 'executive_head', 15, '2026-01-01T00:00:00+00:00');
             PRAGMA foreign_keys = OFF;
             DROP TABLE algedonic_signals;
             CREATE TABLE algedonic_signals (
                 id TEXT PRIMARY KEY,
                 protocol_code TEXT NOT NULL UNIQUE,
                 territory_id TEXT NOT NULL,
                 facility_id TEXT,
                 policy_domain_code TEXT NOT NULL,
                 demand_nature TEXT NOT NULL,
                 federative_sphere TEXT NOT NULL,
                 primary_authority_unit_id TEXT NOT NULL,
                 current_escalation_stage INTEGER NOT NULL DEFAULT 1,
                 severity INTEGER NOT NULL,
                 summary TEXT NOT NULL,
                 external_protocol_channel TEXT,
                 external_protocol_code TEXT,
                 location_verification_status TEXT NOT NULL DEFAULT 'not_provided',
                 reporter_pseudonym_hash TEXT NOT NULL,
                 reporter_pep_declared INTEGER NOT NULL DEFAULT 0,
                 author_corroborate_nullifier TEXT,
                 author_attest_nullifier TEXT,
                 trust_tier TEXT NOT NULL DEFAULT 'logged' CHECK (trust_tier IN ('logged', 'flagged_anomaly', 'corroborated')),
                 algedonic_score_x100 INTEGER NOT NULL DEFAULT 0,
                 created_at TEXT NOT NULL,
                 updated_at TEXT NOT NULL,
                 sla_due_at TEXT
             );
             INSERT INTO algedonic_signals (
                 id, protocol_code, territory_id, policy_domain_code, demand_nature,
                 federative_sphere, primary_authority_unit_id, severity, summary,
                 reporter_pseudonym_hash, trust_tier, created_at, updated_at
             ) VALUES (
                 'sig-legacy-1', 'CAP-2026-LEG1', 'br-pe-mig', 'saude', 'service_or_infrastructure_gap',
                 'municipal', 'au-mig', 3, 'Relato antigo preservado.', 'hash-1', 'logged',
                 '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00'
             );
             PRAGMA foreign_keys = ON;",
        )
        .expect("seed legacy algedonic_signals");

        init_schema(&conn).expect("upgrade legacy algedonic_signals");

        let preserved: String = conn
            .query_row(
                "SELECT summary FROM algedonic_signals WHERE id = 'sig-legacy-1'",
                [],
                |r| r.get(0),
            )
            .expect("legacy row preserved");
        assert_eq!(preserved, "Relato antigo preservado.");

        conn.execute(
            "INSERT INTO algedonic_signals (
                 id, protocol_code, territory_id, policy_domain_code, demand_nature,
                 federative_sphere, primary_authority_unit_id, severity, summary,
                 reporter_pseudonym_hash, carcara_collected, carcara_verbal_consent,
                 trust_tier, created_at, updated_at
             ) VALUES (
                 'sig-carcara-1', 'CAP-2026-CAR1', 'br-pe-mig', 'saude', 'service_or_infrastructure_gap',
                 'municipal', 'au-mig', 3, 'Coleta comunitaria pos-migracao.',
                 'hash-2', 1, 1, 'carcara_collected',
                 '2026-01-02T00:00:00+00:00', '2026-01-02T00:00:00+00:00'
             )",
            [],
        )
        .expect("insert carcara_collected after upgrade");
    }
}
