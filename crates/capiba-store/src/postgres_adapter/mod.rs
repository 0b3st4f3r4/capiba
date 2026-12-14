#![forbid(unsafe_code)]

//! PostgreSQL MVCC implementation (via `deadpool-postgres` / `tokio-postgres`) of the
//! [`CivicOltpStore`] and [`IdentityVaultStore`] hexagonal ports.
//!
//! Maintains 1:1 mathematical and stochological parity with [`crate::sqlite_adapter::SqliteCivicStore`]
//! and passes the same [`crate::conformance`] suite.

mod capital;
mod identity;
mod ledger;
mod signals;
mod territory;
mod tls;
mod vault_notif_fed;

use capiba_core::civic_stoch::{ExilePhase, RehabLattice};
use capiba_core::sha256::sha256;
use deadpool_postgres::{
    Config as PgPoolConfig, GenericClient, ManagerConfig, Pool, PoolConfig as ManagedPoolConfig,
    RecyclingMethod, Runtime, Timeouts,
};
use serde_json::{Value, json};

use self::tls::{MakeRustlsConnect, infer_default_ssl_mode};

use crate::db::DEFAULT_POLICY_DOMAINS;
use crate::error::{StoreError, StoreResult};
use crate::federation_sync_repo::{FederationOutboxEvent, NewOutboxEvent};
use crate::ledger_repo::{LedgerCheckpointOut, LedgerEntryOut, utc_now_iso};
use crate::ports::{
    BoxFuture, CivicOltpStore, OltpBackendKind, OltpHealthOut, PublicCdcBatch, RehabGovernancePort,
};
use crate::pqc::HybridKeypair;
use crate::sql_db::CivicSqlDb;
use crate::territory_repo::{
    OscRehabStateOut, StoredRehabLogEntry, decode_hex32, default_osc_rehab_policy, phase_to_str,
    replay_rehab_logs, to_osc_rehab_out,
};

pub const POSTGRES_SCHEMA_SQL: &str = include_str!("../../../../sql/schema_postgres.sql");
pub const POSTGRES_IDENTITY_SCHEMA_SQL: &str =
    include_str!("../../../../sql/identity_schema_postgres.sql");

pub(crate) fn pg_err(context: &str, err: impl std::fmt::Display) -> StoreError {
    StoreError::Database(format!("PostgreSQL ({context}): {err}"))
}

fn parse_pool_env_u64(key: &str, default: u64, min: u64, max: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|v| v.clamp(min, max))
        .unwrap_or(default)
}

pub(crate) fn build_pg_pool(database_url: &str) -> StoreResult<Pool> {
    let url = database_url.trim();
    if url.is_empty() {
        return Err(StoreError::BadRequest(String::from(
            "URL PostgreSQL vazia.",
        )));
    }
    let max_size = parse_pool_env_u64("CAPIBA_PG_POOL_MAX_SIZE", 16, 2, 128) as usize;
    let wait_secs = parse_pool_env_u64("CAPIBA_PG_POOL_WAIT_SECS", 10, 1, 120);
    let create_secs = parse_pool_env_u64("CAPIBA_PG_POOL_CREATE_SECS", 10, 1, 120);
    let recycle_secs = parse_pool_env_u64("CAPIBA_PG_POOL_RECYCLE_SECS", 5, 1, 60);

    let mut cfg = PgPoolConfig::new();
    cfg.url = Some(url.to_owned());
    cfg.ssl_mode = infer_default_ssl_mode(url);
    cfg.manager = Some(ManagerConfig {
        recycling_method: RecyclingMethod::Fast,
    });
    cfg.pool = Some(ManagedPoolConfig {
        max_size,
        timeouts: Timeouts {
            wait: Some(std::time::Duration::from_secs(wait_secs)),
            create: Some(std::time::Duration::from_secs(create_secs)),
            recycle: Some(std::time::Duration::from_secs(recycle_secs)),
        },
        ..Default::default()
    });
    let tls = MakeRustlsConnect::from_env()?;
    cfg.create_pool(Some(Runtime::Tokio1), tls)
        .map_err(|e| pg_err("create_pool", e))
}

pub(crate) async fn init_pg_civic_schema(client: &impl GenericClient) -> StoreResult<()> {
    crate::migrations::run_pg_serialized_migration(
        client,
        crate::migrations::PG_CIVIC_MIGRATION_LOCK_KEY,
        "0001_civic_baseline",
        "Civic PostgreSQL baseline schema + custody_ledger_kv + schema_migrations",
        POSTGRES_SCHEMA_SQL,
    )
    .await?;
    crate::migrations::run_pg_serialized_migration(
        client,
        crate::migrations::PG_CIVIC_MIGRATION_LOCK_KEY,
        "0002_phase1_micro_macro_and_safe_channel",
        "DAG regional meshes, rollup snapshots, RACI federative locks & safe-channel dead drops",
        POSTGRES_SCHEMA_SQL,
    )
    .await?;
    crate::migrations::run_pg_serialized_migration(
        client,
        crate::migrations::PG_CIVIC_MIGRATION_LOCK_KEY,
        "0003_patch_p0_hardening",
        "P0 hardening: territory cycle guard, RACI UPDATE triggers, embargo status, rollup data epoch & safe-channel v2",
        POSTGRES_SCHEMA_SQL,
    )
    .await?;
    crate::migrations::run_pg_serialized_migration(
        client,
        crate::migrations::PG_CIVIC_MIGRATION_LOCK_KEY,
        crate::migrations::MIGRATION_0004_VERSION,
        crate::migrations::MIGRATION_0004_DESCRIPTION,
        POSTGRES_SCHEMA_SQL,
    )
    .await?;
    crate::migrations::run_pg_serialized_migration(
        client,
        crate::migrations::PG_CIVIC_MIGRATION_LOCK_KEY,
        crate::migrations::MIGRATION_0005_VERSION,
        crate::migrations::MIGRATION_0005_DESCRIPTION,
        POSTGRES_SCHEMA_SQL,
    )
    .await?;
    for &(code, label, loa, sub, prio, desc) in DEFAULT_POLICY_DOMAINS {
        client
            .execute(
                "INSERT INTO policy_domains (code, popular_label, loa_function_code, loa_subfunction_codes, pilot_priority, description)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT(code) DO NOTHING",
                &[&code, &label, &loa, &sub, &(prio as i32), &desc],
            )
            .await
            .map_err(|e| pg_err("seed_domains", e))?;
    }
    Ok(())
}

pub(crate) fn parse_json_obj(raw: Option<String>) -> Value {
    raw.and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}))
}

#[derive(Clone)]
pub struct PostgresCivicStore {
    pub(crate) pool: Pool,
    pub(crate) read_only: bool,
}

impl PostgresCivicStore {
    pub fn connect(database_url: &str, read_only: bool) -> StoreResult<Self> {
        let pool = build_pg_pool(database_url)?;
        Ok(Self { pool, read_only })
    }

    #[must_use]
    pub fn from_pool(pool: Pool, read_only: bool) -> Self {
        Self { pool, read_only }
    }

    #[must_use]
    pub fn pool(&self) -> &Pool {
        &self.pool
    }

    #[must_use]
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    #[must_use]
    pub fn sql_db(&self) -> CivicSqlDb {
        CivicSqlDb::from_pg_pool(self.pool.clone(), self.read_only)
    }

    pub(crate) async fn client(&self) -> StoreResult<deadpool_postgres::Object> {
        self.pool.get().await.map_err(|e| pg_err("pool_get", e))
    }

    pub(crate) fn ensure_writable(&self) -> StoreResult<()> {
        if self.read_only {
            Err(StoreError::Auth {
                status: 403,
                message: String::from(
                    "Operação de escrita recusada em réplica somente-leitura (NodeRole::ReadReplica).",
                ),
            })
        } else {
            Ok(())
        }
    }

    pub async fn init_schema(&self) -> StoreResult<()> {
        self.ensure_writable()?;
        let client = self.client().await?;
        init_pg_civic_schema(&client).await
    }

    pub async fn enqueue_outbox_event(
        &self,
        input: &NewOutboxEvent,
        node_signing_key: Option<&ed25519_dalek::SigningKey>,
    ) -> StoreResult<FederationOutboxEvent> {
        self.ensure_writable()?;
        let client = self.client().await?;
        vault_notif_fed::pg_enqueue_outbox_event(&client, input, node_signing_key).await
    }

    pub async fn build_signal_sync_payload(&self, signal_id: &str) -> StoreResult<Value> {
        let client = self.client().await?;
        vault_notif_fed::pg_build_signal_sync_payload(&client, signal_id).await
    }

    pub async fn append_ledger_event(
        &self,
        event_type: &str,
        entity_id: &str,
        payload: &Value,
        created_at: Option<&str>,
    ) -> StoreResult<LedgerEntryOut> {
        self.ensure_writable()?;
        let mut client = self.client().await?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| pg_err("ledger_tx", e))?;
        let entry =
            ledger::pg_append_ledger_event(&tx, event_type, entity_id, payload, created_at).await?;
        tx.commit().await.map_err(|e| pg_err("ledger_commit", e))?;
        Ok(entry)
    }

    pub async fn create_signed_checkpoint(
        &self,
        external_anchor_ref: Option<&str>,
        keypair: Option<&HybridKeypair>,
        created_at: Option<&str>,
    ) -> StoreResult<LedgerCheckpointOut> {
        self.ensure_writable()?;
        let mut client = self.client().await?;
        let tx = client
            .transaction()
            .await
            .map_err(|e| pg_err("cp_tx", e))?;
        let cp = ledger::pg_create_signed_checkpoint(&tx, external_anchor_ref, keypair, created_at)
            .await?;
        tx.commit().await.map_err(|e| pg_err("cp_commit", e))?;
        Ok(cp)
    }

    pub async fn get_territory_ancestry_pg(
        &self,
        territory_id: &str,
    ) -> StoreResult<Vec<String>> {
        let client = self.client().await?;
        territory::pg_get_territory_ancestry(&client, territory_id).await
    }
}

pub(crate) async fn pg_load_and_replay_rehab<C: GenericClient + Sync>(
    client: &C,
    org_id: &str,
) -> StoreResult<(RehabLattice, Vec<StoredRehabLogEntry>, u64, String)> {
    let exists = client
        .query_opt("SELECT id FROM community_orgs WHERE id = $1", &[&org_id])
        .await
        .map_err(|e| pg_err("rehab_org", e))?;
    if exists.is_none() {
        return Err(StoreError::NotFound(format!("OSC inexistente: {org_id}")));
    }
    let policy = default_osc_rehab_policy();
    let subject_id = sha256(org_id.as_bytes());
    let lattice = RehabLattice::new_active_for(subject_id);

    let row = client
        .query_opt(
            "SELECT fraud_votes_json, rehab_votes_json, vigil_ticks, updated_at
             FROM community_org_rehab_states WHERE org_id = $1",
            &[&org_id],
        )
        .await
        .map_err(|e| pg_err("rehab_state", e))?;
    let Some(r) = row else {
        return Ok((lattice, Vec::new(), 0, utc_now_iso()));
    };
    let fv_raw: String = r.get(0);
    let vigil_ticks_i64: i64 = r.get(2);
    let updated_at: String = r.get(3);
    let logs: Vec<StoredRehabLogEntry> = serde_json::from_str(&fv_raw).unwrap_or_default();
    let (replayed, _) = replay_rehab_logs(org_id, policy, &logs, &updated_at)?;
    Ok((replayed, logs, vigil_ticks_i64.max(0) as u64, updated_at))
}

pub(crate) async fn pg_persist_rehab_lattice<C: GenericClient + Sync>(
    client: &C,
    org_id: &str,
    lattice: &RehabLattice,
    logs: &[StoredRehabLogEntry],
    vigil_ticks: u64,
    now_str: &str,
) -> StoreResult<()> {
    let subject_hex = hex::encode(lattice.subject_id());
    let phase_str = phase_to_str(lattice.phase());
    let logs_json = serde_json::to_string(logs)?;
    let fraud_digests: Vec<String> = logs
        .iter()
        .filter_map(|e| e.fraud_digest_hex.clone())
        .collect();
    let fraud_digests_json = serde_json::to_string(&fraud_digests)?;
    let gen_i64 = lattice.generation() as i64;
    let ticks_i64 = vigil_ticks as i64;

    client
        .execute(
            "INSERT INTO community_org_rehab_states (
                org_id, subject_id_hex, generation, phase,
                attested_fraud_logs_json, fraud_votes_json, rehab_votes_json,
                vigil_ticks, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, '[]', $7, $8)
             ON CONFLICT(org_id) DO UPDATE SET
                generation = excluded.generation,
                phase = excluded.phase,
                attested_fraud_logs_json = excluded.attested_fraud_logs_json,
                fraud_votes_json = excluded.fraud_votes_json,
                vigil_ticks = excluded.vigil_ticks,
                updated_at = excluded.updated_at",
            &[
                &org_id,
                &subject_hex,
                &gen_i64,
                &phase_str,
                &fraud_digests_json,
                &logs_json,
                &ticks_i64,
                &now_str,
            ],
        )
        .await
        .map_err(|e| pg_err("rehab_upsert", e))?;
    let next_verif = if lattice.phase() == ExilePhase::Active {
        "verified"
    } else {
        "suspended"
    };
    client
        .execute(
            "UPDATE community_orgs SET verification_status = $1 WHERE id = $2",
            &[&next_verif, &org_id],
        )
        .await
        .map_err(|e| pg_err("rehab_org_upd", e))?;
    Ok(())
}

impl RehabGovernancePort for PostgresCivicStore {
    fn get_osc_rehab_state<'a>(
        &'a self,
        org_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<OscRehabStateOut>> {
        let oid = org_id.to_owned();
        Box::pin(async move {
            let client = self.client().await?;
            let policy = default_osc_rehab_policy();
            let (lattice, logs, vigil_ticks, updated_at) =
                pg_load_and_replay_rehab(&client, &oid).await?;
            let (_, pharma_entered_at) = replay_rehab_logs(&oid, policy, &logs, &updated_at)?;
            Ok(to_osc_rehab_out(
                &oid,
                &lattice,
                vigil_ticks,
                updated_at,
                pharma_entered_at,
            ))
        })
    }

    fn vote_osc_quarantine<'a>(
        &'a self,
        org_id: &'a str,
        voter_org_id: &'a str,
        fraud_digest_hex: &'a str,
        action_nullifier: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<OscRehabStateOut>> {
        let oid = org_id.to_owned();
        let vid = voter_org_id.to_owned();
        let digest_hex = fraud_digest_hex.to_owned();
        let nullif = action_nullifier.map(str::to_owned);
        Box::pin(async move {
            self.ensure_writable()?;
            if oid == vid {
                return Err(StoreError::Conflict(String::from(
                    "Auto-atestação proibida no RehabLattice.",
                )));
            }
            let policy = default_osc_rehab_policy();
            let digest = decode_hex32(&digest_hex, "fraud_digest_hex")?;

            let mut client = self.client().await?;
            let tx = client
                .transaction()
                .await
                .map_err(|e| pg_err("rehab_tx", e))?;
            territory::pg_ensure_verified_active_osc(&tx, &vid).await?;
            let now_str = utc_now_iso();
            if let Some(n) = nullif.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                tx.execute(
                    "INSERT INTO osc_rehab_vote_nullifiers (
                        org_id, action_kind, action_nullifier, voter_org_id, created_at
                     ) VALUES ($1, 'quarantine', $2, $3, $4)",
                    &[&oid, &n, &vid, &now_str],
                )
                .await
                .map_err(|e| {
                    if e.as_db_error()
                        .is_some_and(|d| *d.code() == tokio_postgres::error::SqlState::UNIQUE_VIOLATION)
                    {
                        StoreError::Conflict(String::from(
                            "Este cidadão já votou nesta ação de governança desta OSC (anti-Sybil).",
                        ))
                    } else {
                        pg_err("rehab_quarantine_nullif", e)
                    }
                })?;
            }
            let (mut lattice, mut logs, vigil_ticks, _) =
                pg_load_and_replay_rehab(&tx, &oid).await?;

            let voter_id = sha256(vid.as_bytes());
            let quarantined = lattice
                .vote_quarantine_verified(&policy, voter_id, ExilePhase::Active, digest)
                .map_err(|e| StoreError::Conflict(format!("Erro CRDT RehabLattice: {e:?}")))?;
            let next_vigil_ticks = if quarantined { 0 } else { vigil_ticks };

            logs.push(StoredRehabLogEntry {
                kind: String::from("quarantine"),
                voter_id_hex: hex::encode(voter_id),
                fraud_digest_hex: Some(hex::encode(digest)),
                vigil_ticks: next_vigil_ticks,
                recorded_at: Some(now_str.clone()),
                phase_after: Some(String::from(phase_to_str(lattice.phase()))),
            });

            pg_persist_rehab_lattice(&tx, &oid, &lattice, &logs, next_vigil_ticks, &now_str)
                .await?;
            let (_, pharma_entered_at) = replay_rehab_logs(&oid, policy, &logs, &now_str)?;
            let phase_str = phase_to_str(lattice.phase());
            ledger::pg_append_ledger_event(
                &tx,
                "osc_quarantine_voted",
                &oid,
                &json!({
                    "org_id": oid,
                    "voter_org_id": vid,
                    "fraud_digest_hex": hex::encode(digest),
                    "quarantined_now": quarantined,
                    "generation": lattice.generation(),
                    "phase": phase_str,
                }),
                Some(&now_str),
            )
            .await?;
            tx.commit().await.map_err(|e| pg_err("rehab_commit", e))?;

            Ok(to_osc_rehab_out(
                &oid,
                &lattice,
                next_vigil_ticks,
                now_str,
                pharma_entered_at,
            ))
        })
    }

    fn vote_osc_rehab_advance<'a>(
        &'a self,
        org_id: &'a str,
        voter_org_id: &'a str,
        vigil_ticks: u64,
        action_nullifier: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<OscRehabStateOut>> {
        let oid = org_id.to_owned();
        let vid = voter_org_id.to_owned();
        let nullif = action_nullifier.map(str::to_owned);
        Box::pin(async move {
            self.ensure_writable()?;
            if oid == vid {
                return Err(StoreError::Conflict(String::from(
                    "Auto-atestação proibida no RehabLattice.",
                )));
            }
            let policy = default_osc_rehab_policy();

            let mut client = self.client().await?;
            let tx = client
                .transaction()
                .await
                .map_err(|e| pg_err("rehab_adv_tx", e))?;
            territory::pg_ensure_verified_active_osc(&tx, &vid).await?;
            let now_str = utc_now_iso();
            if let Some(n) = nullif.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                tx.execute(
                    "INSERT INTO osc_rehab_vote_nullifiers (
                        org_id, action_kind, action_nullifier, voter_org_id, created_at
                     ) VALUES ($1, 'rehab_advance', $2, $3, $4)",
                    &[&oid, &n, &vid, &now_str],
                )
                .await
                .map_err(|e| {
                    if e.as_db_error()
                        .is_some_and(|d| *d.code() == tokio_postgres::error::SqlState::UNIQUE_VIOLATION)
                    {
                        StoreError::Conflict(String::from(
                            "Este cidadão já votou nesta ação de governança desta OSC (anti-Sybil).",
                        ))
                    } else {
                        pg_err("rehab_adv_nullif", e)
                    }
                })?;
            }
            let (mut lattice, mut logs, stored_vigil_ticks, _) =
                pg_load_and_replay_rehab(&tx, &oid).await?;
            let effective_vigil = stored_vigil_ticks.max(vigil_ticks);

            let voter_id = sha256(vid.as_bytes());
            let next_phase = lattice
                .vote_advance_verified(&policy, voter_id, ExilePhase::Active, effective_vigil)
                .map_err(|e| StoreError::Conflict(format!("Erro CRDT RehabLattice: {e:?}")))?;

            logs.push(StoredRehabLogEntry {
                kind: String::from("advance"),
                voter_id_hex: hex::encode(voter_id),
                fraud_digest_hex: None,
                vigil_ticks: effective_vigil,
                recorded_at: Some(now_str.clone()),
                phase_after: Some(String::from(phase_to_str(next_phase))),
            });

            pg_persist_rehab_lattice(&tx, &oid, &lattice, &logs, effective_vigil, &now_str)
                .await?;
            let (_, pharma_entered_at) = replay_rehab_logs(&oid, policy, &logs, &now_str)?;
            let phase_str = phase_to_str(next_phase);
            ledger::pg_append_ledger_event(
                &tx,
                "osc_rehab_advance_voted",
                &oid,
                &json!({
                    "org_id": oid,
                    "voter_org_id": vid,
                    "vigil_ticks": effective_vigil,
                    "generation": lattice.generation(),
                    "phase": phase_str,
                }),
                Some(&now_str),
            )
            .await?;
            tx.commit()
                .await
                .map_err(|e| pg_err("rehab_adv_commit", e))?;

            Ok(to_osc_rehab_out(
                &oid,
                &lattice,
                effective_vigil,
                now_str,
                pharma_entered_at,
            ))
        })
    }
}

impl CivicOltpStore for PostgresCivicStore {
    fn backend_kind(&self) -> OltpBackendKind {
        OltpBackendKind::PostgresMvcc
    }

    fn health_check<'a>(&'a self) -> BoxFuture<'a, StoreResult<OltpHealthOut>> {
        Box::pin(async move {
            let client = self.client().await?;
            let ver = ledger::pg_verify_incremental_from_checkpoint(&client).await?;
            let catalog_cnt: i64 = client
                .query_one("SELECT COUNT(*)::BIGINT FROM municipalities_catalog", &[])
                .await
                .map_err(|e| pg_err("health_cat", e))?
                .get(0);
            let active_mun_cnt: i64 = client
                .query_one(
                    "SELECT COUNT(*)::BIGINT FROM territories m
                     WHERE m.level = 'municipality'
                       AND EXISTS (SELECT 1 FROM authority_territories at WHERE at.territory_id = m.id)",
                    &[],
                )
                .await
                .map_err(|e| pg_err("health_active", e))?
                .get(0);
            Ok(OltpHealthOut {
                backend: OltpBackendKind::PostgresMvcc,
                ledger_valid: ver.valid,
                ledger_entries: ver.checked_entries,
                ledger_delta_checked: ver.delta_checked_entries,
                ledger_verify_mode: ver.verify_mode,
                ledger_error: ver.error,
                municipalities_catalog_count: catalog_cnt,
                active_municipalities_count: active_mun_cnt,
            })
        })
    }

    fn export_public_cdc_since<'a>(
        &'a self,
        last_exported_seq: i64,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<PublicCdcBatch>> {
        Box::pin(async move {
            let client = self.client().await?;
            let clamped_limit = limit.clamp(1, 5_000);
            let fetch_limit = i64::try_from(clamped_limit + 1).unwrap_or(5_001);
            let rows = client
                .query(
                    "SELECT seq, event_type, entity_id, payload_json,
                            payload_hash, prev_hash, entry_hash, created_at
                     FROM audit_ledger
                     WHERE seq > $1
                     ORDER BY seq ASC
                     LIMIT $2",
                    &[&last_exported_seq, &fetch_limit],
                )
                .await
                .map_err(|e| pg_err("cdc_export", e))?;
            let mut entries: Vec<LedgerEntryOut> = rows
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
            let has_more = entries.len() > clamped_limit;
            if has_more {
                entries.truncate(clamped_limit);
            }
            let last_seq = entries.last().map(|e| e.seq).unwrap_or(last_exported_seq);
            Ok(PublicCdcBatch {
                entries,
                last_seq,
                has_more,
            })
        })
    }
}

pub use identity::PostgresIdentityStore;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conformance::{
        ConformanceFixtureIds, run_identity_conformance_suite, run_oltp_conformance_suite,
    };
    use crate::ports::TerritoryStorePort;

    #[test]
    fn postgres_schemas_preserve_pii_segregation_and_immutability_triggers() {
        assert!(POSTGRES_SCHEMA_SQL.contains("BIGSERIAL PRIMARY KEY"));
        assert!(POSTGRES_SCHEMA_SQL.contains("capiba_audit_ledger_immutable"));
        assert!(POSTGRES_SCHEMA_SQL.contains("capiba_no_delete_legal_authority_target"));
        assert!(!POSTGRES_SCHEMA_SQL.contains("CREATE TABLE IF NOT EXISTS citizen_accounts"));
        assert!(!POSTGRES_SCHEMA_SQL.contains("CREATE TABLE IF NOT EXISTS citizen_sessions"));

        assert!(POSTGRES_IDENTITY_SCHEMA_SQL.contains("CREATE TABLE IF NOT EXISTS citizen_accounts"));
        assert!(POSTGRES_IDENTITY_SCHEMA_SQL.contains("CREATE TABLE IF NOT EXISTS citizen_sessions"));
        assert!(!POSTGRES_IDENTITY_SCHEMA_SQL.contains("audit_ledger"));
    }

    #[tokio::test]
    async fn postgres_civic_store_and_identity_store_pass_oltp_conformance_suite() {
        let _pg_guard = crate::pg_test_lock().lock().await;
        let require_pg = std::env::var("CAPIBA_REQUIRE_PG_TESTS").as_deref() == Ok("1");
        let pg_url = match std::env::var("CAPIBA_TEST_POSTGRES_URL") {
            Ok(v) if !v.trim().is_empty() => v,
            _ if require_pg => {
                panic!("CAPIBA_REQUIRE_PG_TESTS=1 exige CAPIBA_TEST_POSTGRES_URL definida");
            }
            _ => return,
        };
        let store = PostgresCivicStore::connect(&pg_url, false).expect("connect pg civic");
        store.init_schema().await.expect("init pg schema");

        let client = store.client().await.expect("pg client");
        client
            .batch_execute(
                "TRUNCATE TABLE federation_applied_events, federation_peer_cursors, federation_outbox_events,
                 federation_peers, algedonic_notifications, temporal_vault_seals,
                 s3star_witness_attestations, field_audits_s3star, contract_facilities,
                 public_contracts, contractor_partners_qsa, contractors,
                 community_org_rehab_states, equivocation_certificates, signal_community_attestations,
                 consumed_capabilities, authority_events, signal_corroborations,
                 signal_authority_targets, algedonic_signals, community_orgs,
                 territory_stoch_snapshots, territory_indicators, budget_execution_loa,
                 authority_territories, authority_units, public_facilities,
                 competence_routing_rules, ledger_checkpoints, audit_ledger, territories
                 RESTART IDENTITY CASCADE;",
            )
            .await
            .expect("truncate pg test");

        client
            .batch_execute(
                "INSERT INTO territories (id, parent_id, level, name, created_at) VALUES
                    ('br-ba-salvador', NULL, 'municipality', 'Salvador', '2026-01-01T00:00:00Z');
                 INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at) VALUES
                    ('br-ba-salvador', 'populacao_total', 24180050000, 'hab', 2022, 'IBGE', '2026-01-01T00:00:00Z');
                 INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, sla_days, active, created_at) VALUES
                    ('sec-salvador', 'Secretaria Municipal Salvador', 'executive', 'secretariat_or_ministry', 'municipal', 1, 15, 1, '2026-01-01T00:00:00Z');
                 INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role) VALUES
                    ('sec-salvador', 'br-ba-salvador', 'primary');
                 INSERT INTO competence_routing_rules (id, policy_domain_code, demand_nature, federative_sphere, target_unit_kind, target_scope_level, authority_unit_id, raci_role, activation_stage, include_top_k_legislators, notes) VALUES
                    ('r-conf-edu', 'educacao', 'service_or_infrastructure_gap', 'municipal', 'secretariat_or_ministry', 'municipal', 'sec-salvador', 'primary_executor', 1, 0, 'Conf');
                 INSERT INTO community_orgs (id, name, territory_id, org_type, verification_status, created_at) VALUES
                    ('org-a', 'Coletivo A', 'br-ba-salvador', 'movimento_popular', 'verified', '2026-01-01T00:00:00Z'),
                    ('org-b', 'Coletivo B', 'br-ba-salvador', 'movimento_popular', 'verified', '2026-01-01T00:00:00Z');",
            )
            .await
            .expect("seed pg civic");
        drop(client);

        let kp = HybridKeypair::from_seed_material("pg-conformance-seed").expect("kp");
        store
            .append_ledger_event("ev_1", "e1", &json!({"n": 1}), None)
            .await
            .expect("ev1");
        store
            .append_ledger_event("ev_2", "e2", &json!({"n": 2}), None)
            .await
            .expect("ev2");
        let cp = store
            .create_signed_checkpoint(Some("pg-conf-1"), Some(&kp), None)
            .await
            .expect("cp");
        store
            .append_ledger_event("ev_3", "e3", &json!({"n": 3}), None)
            .await
            .expect("ev3");

        run_oltp_conformance_suite(
            &store,
            &ConformanceFixtureIds {
                checkpoint_id: cp.id,
                total_ledger_entries: 3,
                codd_unknown_territory_id: String::from("br-ba-salvador"),
                codd_unknown_territory_name: String::from("Salvador"),
                osc_org_id: String::from("org-a"),
                voter_org_id: String::from("org-b"),
            },
        )
        .await
        .expect("pg conformance suite");

        let health = store.health_check().await.expect("health");
        assert_eq!(health.backend, OltpBackendKind::PostgresMvcc);

        let id_url = match std::env::var("CAPIBA_TEST_IDENTITY_POSTGRES_URL") {
            Ok(v) if !v.trim().is_empty() => Some(v),
            _ if require_pg => {
                panic!(
                    "CAPIBA_REQUIRE_PG_TESTS=1 exige CAPIBA_TEST_IDENTITY_POSTGRES_URL definida"
                );
            }
            _ => None,
        };
        if let Some(id_url) = id_url {
            let id_store =
                PostgresIdentityStore::connect(&id_url, store.clone()).expect("connect id pg");
            id_store.init_identity_schema().await.expect("init id schema");
            let id_client = id_store.identity_pool.get().await.expect("id client");
            id_client
                .batch_execute(
                    "TRUNCATE TABLE govbr_pending_signups, govbr_oauth_states, citizen_email_challenges,
                     territorial_pass_daily_counters, citizen_profile_updates, citizen_temporary_stays,
                     citizen_sessions, citizen_accounts CASCADE;",
                )
                .await
                .expect("truncate id");
            drop(id_client);

            run_identity_conformance_suite(&id_store, "br-ba-salvador")
                .await
                .expect("pg identity conformance");
        }

        // Wave 1B-2b Postgres parity checks: truncation guard, LOA materiality/basis, states overview, mandate attribution window
        let client = store.client().await.expect("pg client 1b2b");
        client
            .batch_execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at) VALUES
                    ('br-ba-state', NULL, 'state', 'Bahia', '29', '{\"uf\":\"BA\"}', '2026-01-01T00:00:00Z'),
                    ('br-ba-small', 'br-ba-state', 'municipality', 'Ibiquera', '2912509', '{\"uf\":\"BA\"}', '2026-01-01T00:00:00Z');
                 UPDATE territories SET parent_id = 'br-ba-state', metadata_json = '{\"uf\":\"BA\"}' WHERE id = 'br-ba-salvador';
                 INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, is_provisional, updated_at) VALUES
                    ('br-ba-salvador', 'ideb_anos_iniciais', 56000, 'nota', 2023, 'INEP', 0, '2026-01-01T00:00:00Z'),
                    ('br-ba-small', 'ideb_anos_iniciais', 42000, 'nota', 2023, 'INEP', 1, '2026-01-01T00:00:00Z'),
                    ('br-ba-small', 'populacao_total', 38000000, 'hab', 2022, 'IBGE', 0, '2026-01-01T00:00:00Z');
                 INSERT INTO territory_data_provenance (territory_id, axis_code, source_code, source_label, status, records_count, is_truncated, checked_at) VALUES
                    ('br-ba-small', 'B', 'cnes_datasus', 'CNES', 'ingested', 25, 1, '2026-01-01T00:00:00Z');
                 INSERT INTO budget_execution_loa (territory_id, policy_domain_code, fiscal_year, loa_function_code, authorized_cents, paid_cents, source_name, budget_basis, updated_at) VALUES
                    ('br-ba-small', 'educacao', 2025, '12', 95000000, 85500000, 'SICONFI', 'dca_committed', '2026-01-01T00:00:00Z'),
                    ('br-ba-small', 'assistencia_social', 2025, '08', 5000000, 1000000, 'SICONFI', 'dca_committed', '2026-01-01T00:00:00Z');
                 INSERT INTO mandates (id, authority_unit_id, holder_name, role_title, term_start, term_end, status, created_at) VALUES
                    ('pg-mand-ended', 'sec-salvador', 'Ex Gestor', 'Secretário', '2021-01-01', '2024-12-31', 'ended', '2021-01-01T00:00:00Z');",
            )
            .await
            .expect("seed pg 1b2b");
        drop(client);

        let sm_oi = store
            .evaluate_official_outcome_index(Some("br-ba-small"))
            .await
            .expect("pg small oi")
            .expect("pg small some");
        assert!(sm_oi.truncated_sources.iter().any(|s| s == "cnes_datasus"));
        assert_eq!(sm_oi.indicators.cnes_per_100k, None);
        assert!(sm_oi.indicators.loa_material_vital_alert);
        assert_eq!(sm_oi.indicators.loa_budget_basis.as_deref(), Some("dca_committed"));
        assert!(sm_oi.indicators.low_stability_flags.iter().any(|f| f == "small_population_lt_5k"));
        assert!(
            sm_oi
                .epistemic_blind_spot
                .as_ref()
                .is_some_and(|b| b.official_vulnerability_markers == 1)
        );
        // Isolated municipality with population >= 5k and truncated CNES (0 facilities): must not trigger false positive
        let client_tr = store.client().await.expect("pg client trunc");
        client_tr
            .batch_execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at) VALUES
                    ('br-ba-trunc', 'br-ba-state', 'municipality', 'Teste Truncado', '2999999', '{\"uf\":\"BA\"}', '2026-01-01T00:00:00Z');
                 INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at) VALUES
                    ('br-ba-trunc', 'populacao_total', 500000000, 'hab', 2022, 'IBGE', '2026-01-01T00:00:00Z');
                 INSERT INTO territory_data_provenance (territory_id, axis_code, source_code, source_label, status, records_count, is_truncated, checked_at) VALUES
                    ('br-ba-trunc', 'B', 'cnes_datasus', 'CNES', 'ingested', 10, 1, '2026-01-01T00:00:00Z');",
            )
            .await
            .expect("seed pg trunc");
        drop(client_tr);
        let tr_oi = store
            .evaluate_official_outcome_index(Some("br-ba-trunc"))
            .await
            .expect("pg trunc oi")
            .expect("pg trunc some");
        let tr_bs = tr_oi.epistemic_blind_spot.as_ref().expect("pg trunc bs");
        assert!(!tr_bs.warning);
        assert_eq!(tr_bs.official_vulnerability_markers, 0);

        let cmp = store
            .compare_municipalities(&[String::from("br-ba-small")])
            .await
            .expect("pg compare small");
        assert_eq!(cmp.len(), 1);
        assert_eq!(cmp[0].unavailable_sources, 0);
        assert_eq!(cmp[0].data_status_label, "Auditado");
        assert_eq!(
            cmp[0].source_statuses.get("cnes_datasus").map(String::as_str),
            Some("ingested")
        );

        let states = store.get_states_overview().await.expect("pg states");
        let ba = states.iter().find(|s| s.uf == "BA").expect("pg BA");
        assert_eq!(ba.data_status_label, "Auditado");
        let ba_sum = ba.ideb_early_years_summary.as_ref().expect("pg BA ideb summary");
        assert_eq!(ba_sum.min, Some(4.2));
        assert_eq!(ba_sum.max, Some(5.6));
        assert_eq!(ba_sum.worst_municipality_id.as_deref(), Some("br-ba-small"));

        // Mandate time-window parity on Postgres (post-term resolution does not count toward ended mandate)
        let client = store.client().await.expect("pg client mandate window");
        client
            .batch_execute(
                "INSERT INTO algedonic_signals (id, protocol_code, territory_id, policy_domain_code, demand_nature, federative_sphere, primary_authority_unit_id, severity, algedonic_score_x100, summary, reporter_pseudonym_hash, trust_tier, sla_due_at, created_at, updated_at) VALUES
                    ('pg-sig-late', 'PG-LR', 'br-ba-salvador', 'educacao', 'service_or_infrastructure_gap', 'municipal', 'sec-salvador', 4, 400, 'Resolvido após término.', 'pg-rep', 'resolved_confirmed', '2024-11-15T00:00:00Z', '2024-11-01T10:00:00Z', '2025-02-01T10:00:00Z');
                 INSERT INTO authority_events (id, signal_id, authority_unit_id, event_kind, stage, summary, verified_by_authority, response_kind, created_at) VALUES
                    ('pg-ev-25', 'pg-sig-late', 'sec-salvador', 'authority_response', 1, 'Resposta pós-mandato.', 1, 'substantive_response', '2025-02-01T09:00:00Z');",
            )
            .await
            .expect("seed pg mandate window");
        drop(client);

        let ended = store
            .list_reputation_rankings("mandate", None, None, 20, Some(1), Some("ended"))
            .await
            .expect("pg ended mandates");
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].entity_id, "pg-mand-ended");
        assert_eq!(ended[0].reputation.confirmed_resolutions, 0);
        assert_eq!(ended[0].reputation.responses_total, 0);

        let ended_prof = store
            .get_reputation_profile("mandate", "pg-mand-ended", Some(1))
            .await
            .expect("pg ended prof");
        assert_eq!(ended_prof.reputation.confirmed_resolutions, 0);
        assert_eq!(ended_prof.reputation.responses_total, 0);
        assert_eq!(ended_prof.reputation.overdue_or_escalated, 1);

        let dossier = store
            .get_territory_dossier("br-ba-small")
            .await
            .expect("pg dossier");
        assert_eq!(dossier.flagged_anomaly_count, 0);
    }

    #[tokio::test]
    async fn postgres_carcara_opt_in_legacy_identity_migration_and_sumula227_suppression() {
        use std::sync::Arc;
        use crate::algedonia_repo::{
            ContractSubjectTargetInput, SubmitSignalInput, SubmitSignalWithTargetInput,
        };
        use crate::auth_repo::{
            ProfileUpdatePolicy, RegisterCitizenInput, UpdateCitizenProfileInput,
            current_epoch_day,
        };
        use crate::ports::{IdentityVaultStore, SignalStorePort};
        use crate::pqc::HybridKeypair;

        let _pg_guard = crate::pg_test_lock().lock().await;
        let require_pg = std::env::var("CAPIBA_REQUIRE_PG_TESTS").as_deref() == Ok("1");
        let (pg_url, id_url) = match (
            std::env::var("CAPIBA_TEST_POSTGRES_URL"),
            std::env::var("CAPIBA_TEST_IDENTITY_POSTGRES_URL"),
        ) {
            (Ok(c), Ok(i)) if !c.trim().is_empty() && !i.trim().is_empty() => (c, i),
            _ if require_pg => {
                panic!(
                    "CAPIBA_REQUIRE_PG_TESTS=1 exige CAPIBA_TEST_POSTGRES_URL e CAPIBA_TEST_IDENTITY_POSTGRES_URL"
                );
            }
            _ => return,
        };

        let store = PostgresCivicStore::connect(&pg_url, false).expect("connect pg civic");
        store.init_schema().await.expect("init pg civic schema");
        let id_store =
            PostgresIdentityStore::connect(&id_url, store.clone()).expect("connect pg identity");
        id_store
            .init_identity_schema()
            .await
            .expect("init pg identity baseline");

        // 1. Simulate a legacy Postgres identity DB that already applied 0001_identity_baseline
        //    before Carcara columns existed, then verify init_identity_schema() upgrades it cleanly.
        let id_client = id_store.id_client().await.expect("pg id client");
        id_client
            .batch_execute(
                "DELETE FROM schema_migrations WHERE version = '0005_identity_carcara_opt_in';
                 ALTER TABLE citizen_accounts
                     DROP COLUMN IF EXISTS carcara_enabled,
                     DROP COLUMN IF EXISTS carcara_term_version,
                     DROP COLUMN IF EXISTS carcara_accepted_at,
                     DROP COLUMN IF EXISTS carcara_revoked_at;",
            )
            .await
            .expect("simulate legacy pg identity schema");
        drop(id_client);

        id_store
            .init_identity_schema()
            .await
            .expect("upgrade legacy pg identity schema with 0005");

        let id_client = id_store.id_client().await.expect("pg id client 2");
        id_client
            .batch_execute("TRUNCATE TABLE citizen_accounts CASCADE;")
            .await
            .expect("truncate pg identity");
        drop(id_client);

        // Seed minimal territory + authority unit in civic DB
        let client = store.client().await.expect("pg civic client");
        client
            .batch_execute(
                "INSERT INTO territories (id, parent_id, level, name, created_at) VALUES
                    ('br-pe-pg-carcara', NULL, 'municipality', 'Recife PG', '2026-01-01T00:00:00Z')
                 ON CONFLICT (id) DO NOTHING;
                 INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, sla_days, active, created_at) VALUES
                    ('sec-pg-carcara', 'Secretaria Municipal PG', 'executive', 'secretariat_or_ministry', 'municipal', 1, 15, 1, '2026-01-01T00:00:00Z')
                 ON CONFLICT (id) DO NOTHING;
                 INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role) VALUES
                    ('sec-pg-carcara', 'br-pe-pg-carcara', 'primary')
                 ON CONFLICT DO NOTHING;
                 INSERT INTO competence_routing_rules (id, policy_domain_code, demand_nature, federative_sphere, target_unit_kind, target_scope_level, authority_unit_id, raci_role, activation_stage, include_top_k_legislators, notes) VALUES
                    ('r-pg-carcara-saude', 'saude', 'service_or_infrastructure_gap', 'municipal', 'secretariat_or_ministry', 'municipal', 'sec-pg-carcara', 'primary_executor', 1, 0, 'PG Carcara'),
                    ('r-pg-carcara-orc', 'orcamento_integridade_administracao', 'service_or_infrastructure_gap', 'municipal', 'secretariat_or_ministry', 'municipal', 'sec-pg-carcara', 'primary_executor', 1, 0, 'PG Carcara')
                 ON CONFLICT (id) DO NOTHING;
                 DELETE FROM algedonic_signals WHERE territory_id = 'br-pe-pg-carcara';",
            )
            .await
            .expect("seed pg carcara territory");
        drop(client);

        // 2. Register, verify CPF + email login (regression test for shifted password_hash column),
        //    enable Carcara opt-in (regression test for shifted address_hash column), and issue pass.
        let salt = "pg-carcara-salt-test";
        let reg_acc = id_store
            .register_citizen_account_only(
                RegisterCitizenInput {
                    cpf_raw: String::from("52998224725"),
                    display_name: String::from("Coletora Carcara PG"),
                    email: Some(String::from("carcara.pg@capiba.org.br")),
                    password: String::from("SenhaForteCarcara#2026"),
                    two_factor_email_enabled: Some(false),
                    housing_status: String::from("fixed_residence"),
                    cep: Some(String::from("50030-230")),
                    address_street: Some(String::from("Rua do Bom Jesus, 10")),
                    address_neighborhood: String::from("Recife"),
                    address_city: String::from("Recife"),
                    address_state: String::from("PE"),
                    reference_facility_id: None,
                    territory_id: Some(String::from("br-pe-pg-carcara")),
                    public_exposure_status: String::from("none"),
                    public_exposure_role: None,
                    public_exposure_org: None,
                    public_exposure_relationship: None,
                    lgpd_consent_accepted: Some(true),
                    lgpd_consent_version: Some(String::from("lgpd-v1-2026")),
                },
                salt,
            )
            .await
            .expect("pg register carcara citizen");
        assert!(!reg_acc.carcara_enabled);

        let by_cpf = id_store
            .verify_citizen_credentials("52998224725", "SenhaForteCarcara#2026", salt)
            .await
            .expect("pg login by CPF");
        assert_eq!(by_cpf.id, reg_acc.id);

        let by_email = id_store
            .verify_citizen_credentials(
                "carcara.pg@capiba.org.br",
                "SenhaForteCarcara#2026",
                salt,
            )
            .await
            .expect("pg login by email");
        assert_eq!(by_email.id, reg_acc.id);

        let (updated, _quota) = id_store
            .update_citizen_profile(
                &reg_acc.id,
                UpdateCitizenProfileInput {
                    carcara_enabled: Some(true),
                    carcara_term_version: Some(String::from("carcara-v1-2026")),
                    carcara_term_accepted: Some(true),
                    ..Default::default()
                },
                salt,
                ProfileUpdatePolicy::default(),
            )
            .await
            .expect("pg update profile carcara opt-in");
        assert!(updated.carcara_enabled);
        assert_eq!(
            updated.carcara_term_version.as_deref(),
            Some("carcara-v1-2026")
        );

        let kp = Arc::new(
            HybridKeypair::from_seed_material("pg-carcara-test-signing-seed-material-2026")
                .expect("hybrid kp"),
        );
        let pass = id_store
            .issue_territorial_eligibility_pass(
                kp,
                &updated,
                "br-pe-pg-carcara",
                &hex::encode([42u8; 32]),
                current_epoch_day(),
                None,
                None,
            )
            .await
            .expect("pg issue carcara eligibility pass");
        assert!(pass.actor_carcara_enabled);

        // 3. Submit non-contract + public_contract carcara_collected signals on Postgres.
        let pub_input = SubmitSignalWithTargetInput {
            base: SubmitSignalInput {
                preassigned_signal_id: Some(String::from("pg-carcara-pub-1")),
                territory_id: String::from("br-pe-pg-carcara"),
                facility_id: None,
                policy_domain_code: Some(String::from("saude")),
                demand_nature: String::from("service_or_infrastructure_gap"),
                federative_sphere: Some(String::from("municipal")),
                severity: 2,
                summary: String::from(
                    "Posto sem dipirona para moradores idosos da comunidade.",
                ),
                external_protocol_channel: None,
                external_protocol_code: None,
                location_verification_status: String::from("not_provided"),
                reporter_pseudonym_hash: String::from("pg-carcara-rep-1"),
                reporter_pep_declared: false,
                author_corroborate_nullifier: Some(String::from("pg-carcara-nul-1")),
                author_attest_nullifier: None,
                protective_mode: false,
                carcara_collected: true,
                carcara_verbal_consent: true,
            },
            subject: ContractSubjectTargetInput::default(),
        };
        let public_sig = store
            .submit_signal_with_target(&pub_input, None)
            .await
            .expect("pg submit public carcara signal");
        assert_eq!(public_sig.trust_tier, "carcara_collected");
        assert!(public_sig.carcara_collected);
        assert!(public_sig.carcara_verbal_consent);

        let ctr_input = SubmitSignalWithTargetInput {
            base: SubmitSignalInput {
                preassigned_signal_id: Some(String::from("pg-carcara-ctr-1")),
                territory_id: String::from("br-pe-pg-carcara"),
                facility_id: None,
                policy_domain_code: Some(String::from(
                    "orcamento_integridade_administracao",
                )),
                demand_nature: String::from("service_or_infrastructure_gap"),
                federative_sphere: Some(String::from("municipal")),
                severity: 3,
                summary: String::from(
                    "Obra contratada paralisada sem execucao no bairro PG.",
                ),
                external_protocol_channel: None,
                external_protocol_code: None,
                location_verification_status: String::from("not_provided"),
                reporter_pseudonym_hash: String::from("pg-carcara-rep-1"),
                reporter_pep_declared: false,
                author_corroborate_nullifier: Some(String::from("pg-carcara-nul-2")),
                author_attest_nullifier: None,
                protective_mode: false,
                carcara_collected: true,
                carcara_verbal_consent: true,
            },
            subject: ContractSubjectTargetInput {
                target_subject_kind: Some(String::from("public_contract")),
                contractor_cnpj: Some(String::from("12345678000195")),
                ..Default::default()
            },
        };
        let contract_sig = store
            .submit_signal_with_target(&ctr_input, None)
            .await
            .expect("pg submit contract carcara signal");
        assert_eq!(contract_sig.trust_tier, "carcara_collected");

        // 4. Regression check: Postgres list_signals_page MUST suppress pre-quorum public_contract
        //    carcara_collected signals (Sumula 227 STJ), while exposing non-contract carcara_collected!
        let (rows, total) = store
            .list_signals_page(
                Some("br-pe-pg-carcara"),
                None,
                Some("carcara_collected"),
                None,
                50,
                0,
            )
            .await
            .expect("pg list carcara signals");
        assert_eq!(total, 1, "only non-contract carcara signal must be listed");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, "pg-carcara-pub-1");
        assert!(rows[0].carcara_collected);
        assert!(rows[0].carcara_verbal_consent);
        assert!(
            rows.iter().all(|r| r.id != "pg-carcara-ctr-1"),
            "Sumula 227 MUST suppress pre-quorum carcara_collected contract signal on Postgres"
        );

        // 5. OPEN_TIERS check: find_similar_open_signals surfaces carcara_collected for neighbor corroboration
        let similar = store
            .find_similar_open_signals("br-pe-pg-carcara", Some("saude"), None, 10)
            .await
            .expect("pg similar open signals");
        assert!(
            similar.iter().any(|s| s.id == "pg-carcara-pub-1"),
            "find_similar_open_signals must include carcara_collected signals"
        );
    }
}
