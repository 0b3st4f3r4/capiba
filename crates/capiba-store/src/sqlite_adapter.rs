#![forbid(unsafe_code)]

//! SQLite WAL implementation of the hexagonal ports [`CivicOltpStore`] and [`IdentityVaultStore`].

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use capiba_core::geo::RawDeviceCoords;
use capiba_core::ledger::{ChainVerification, GENESIS_HASH};
use ed25519_dalek::SigningKey;
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};

use crate::algedonia_repo::{
    CommunityAttestationInput, CommunityAttestationReceipt, MediatedEntityProfileOut,
    MediatedSignalInput, OverdueReviewSweepOut, ReopenPrecheckOut, ReopenSignalInput,
    ReopenSignalReceipt, RetractSignalInput, RetractSignalReceipt, SignalDetailOut,
    SignalReceiptOut, SignalSummaryOut, SubmitSignalInput, SubmitSignalWithTargetInput,
    commit_reopen_resolved_signal,
    confirm_community_resolution, contest_authority_response, corroborate_signal_full,
    escalate_overdue_signal, generate_verifiable_dossier, get_mediated_entity_profile,
    get_signal_detail, list_signals, list_signals_page, precheck_reopen_signal,
    record_authority_response, record_reopen_attestation_only, retract_signal,
    submit_community_attestation, submit_mediated_signal, submit_signal,
    submit_signal_with_target, sweep_overdue_response_reviews,
};
use crate::auth_repo::{
    CitizenAccount, CompleteGovBrRegistrationInput, EligibilityResult, EmailOtpChallengeCreated,
    GovBrClaimsInput, GovBrLoginOutcome, GovBrOAuthState, ProfileUpdatePolicy, ProfileUpdateQuota,
    RegisterCitizenInput, TemporaryStayOut, TerritorialEligibilityPass, UpdateCitizenProfileInput,
    build_citizen_profile_json_with_policy_and_key, cancel_temporary_stay,
    check_territory_eligibility, complete_govbr_registration, consume_govbr_oauth_state,
    create_email_2fa_challenge, create_govbr_oauth_state, create_session_for_account,
    create_temporary_stay_with_at_rest_key, decrypt_citizen_account_pii, delete_citizen_account,
    encrypt_citizen_account_pii_in_sqlite, export_citizen_data_with_at_rest_key,
    get_citizen_by_token_with_at_rest_key, get_govbr_pending_signup_preview,
    issue_territorial_eligibility_pass_scoped_with_pepper, purge_expired_identity_records,
    register_citizen_account_only_with_at_rest_key, register_citizen_with_at_rest_key,
    resend_email_2fa_challenge, resolve_or_prepare_govbr_login, revoke_session,
    update_citizen_profile_with_at_rest_key, verify_citizen_credentials_with_at_rest_key,
    verify_email_2fa_challenge,
};
use crate::capital_repo::{
    ContractAuditOut, EquivocationCertificateOut, FieldAuditQuorumOut, FiscalEdgeKind,
    FiscalFlowEdgeInput, FiscalFlowEdgeOut, FiscalFlowSummaryOut, LoaExecutionOut,
    ParliamentaryAmendmentOut, QsaRiskAlertOut, RecordFieldAuditInput, evaluate_qsa_risk_alerts,
    get_loa_execution, get_silent_high_value_audit_queue_scoped, list_contracts_with_audit_scoped,
    list_equivocation_certificates, list_fiscal_flow_edges, list_parliamentary_amendments,
    record_s3star_field_audit_or_quorum, summarize_fiscal_flow_edges, upsert_fiscal_flow_edge,
};
use crate::comparison_repo::{
    DidThreeLevelResult, MunicipalityComparisonItem, StateOverviewOut, compare_municipalities,
    evaluate_did_3_level_for_municipality, get_states_overview,
};
use crate::db::{
    Connection, open_connection, open_identity_connection, open_readonly_connection,
};
use crate::error::{StoreError, StoreResult};
use crate::federation_sync_repo::{
    ApplyFederatedEventOutcome, FederationOutboxEvent, FederationPeerRow, NewOutboxEvent,
    advance_peer_cursor, apply_federated_event, build_signal_sync_payload, enqueue_outbox_event,
    fetch_outbox_since, trusted_peer_keys_from_db, upsert_federation_peer,
};
use crate::geo_repo::{
    CatalogCityMatch, DeviceLocationResolution, LocationVerification,
    find_nearest_catalog_municipality, resolve_device_location, verify_device_in_territory,
};
use crate::ledger_repo::{
    CheckpointProofBundle, IncrementalLedgerVerification, LedgerCheckpointOut, LedgerEntryOut,
    MerkleAnchorLogOut, append_event, consume_frost_nonce_tx, create_signed_checkpoint,
    export_public_cdc_since, get_checkpoint_proof, latest_checkpoint, list_checkpoints,
    list_merkle_anchors_db, list_pqc_key_epochs, record_merkle_anchor_tx, record_pqc_key_epoch,
    utc_now_iso, verify_chain, verify_chain_incremental,
};
use crate::notifications_repo::{
    AlgedonicNotificationsFeedOut, NotificationQuery, list_algedonic_notifications,
    sync_notifications_from_data,
};
use crate::official_index::{OfficialOutcomeIndexOut, evaluate_official_outcome_index};
use crate::ports::{
    ApplyFederatedBatchOut, BoxFuture, CapitalStorePort, CivicOltpStore, FederationStorePort,
    IdentityVaultStore, LedgerStorePort, NotificationStorePort, OltpBackendKind, OltpHealthOut,
    OutboxSignerContext, PreviewRoutingOut, PublicCdcBatch, RegisterOfficialChannelInput,
    RegisterOfficialChannelOut, RehabGovernancePort, ResolvedMunicipalityOut,
    SignalDispatchContextOut, SignalRoutingContextOut, SignalStorePort, SurvivalClockInputs,
    TerritoryFiscalSummaryOut, TerritoryStorePort, VaultStorePort,
};
use crate::pqc::{HybridKeypair, PqcKeyEpoch, consume_capability};
use crate::reputation_repo::{
    ReputationProfileOut, ReputationRankingItemOut, SimilarSignalOut, StructuralLoadOut,
    evaluate_structural_load, find_similar_open_signals, get_entity_reputation_profile,
    get_reputation_rankings_with_status, refresh_all_territory_stoch_snapshots,
    refresh_territory_stoch_snapshot,
};
use crate::routing_repo::{
    TERRITORY_SUBTREE_SQL, add_co_responsible_authority, get_territory_ancestry,
    infer_dimensions_from_facility, resolve_matrix_targets,
};
use crate::territory_repo::{
    AuthorityUnitOut, CatalogMunicipalityOut, CommunityOrgOut, ContractedSubjectsForTerritoryOut,
    MunicipalitySummaryOut, OscRehabStateOut, PolicyDomainOut, PublicFacilityOut,
    TerritoryDossierOut, TerritoryOut, TerritoryProvenanceReportOut, TopMandateOut,
    count_municipalities_catalog, get_osc_rehab_state, get_territory_dossier,
    get_territory_provenance, list_active_municipalities, list_authorities, list_community_orgs,
    list_contracted_subjects_for_territory, list_domains, list_facilities, list_territories,
    list_territories_in_subtree, list_top_territory_mandates, search_municipalities_catalog,
    upsert_data_provenance, vote_osc_quarantine_with_nullifier,
    vote_osc_rehab_advance_with_nullifier,
};
use crate::vault_repo::{
    SealVaultInput, VaultSealReceiptOut, VaultVerificationOut, seal_temporal_vault_evidence,
    verify_temporal_vault_seal,
};

#[cfg(unix)]
fn file_identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path)
        .ok()
        .map(|meta| (meta.dev(), meta.ino()))
}

struct PooledConn {
    conn: Connection,
    #[cfg(unix)]
    file_id: Option<(u64, u64)>,
}

impl PooledConn {
    fn from_opened(conn: Connection, path: &Path) -> Self {
        #[cfg(unix)]
        let file_id = if path.to_str() == Some(":memory:") {
            None
        } else {
            file_identity(path)
        };
        Self {
            conn,
            #[cfg(unix)]
            file_id,
        }
    }

    fn matches_path(&self, path: &Path) -> bool {
        if path.to_str() == Some(":memory:") {
            return false;
        }
        #[cfg(unix)]
        {
            self.file_id.is_some() && self.file_id == file_identity(path)
        }
        #[cfg(not(unix))]
        {
            path.exists()
        }
    }

    fn into_clean_for_reuse(mut self, path: &Path) -> Option<Self> {
        if path.to_str() == Some(":memory:") {
            return None;
        }
        if !self.conn.is_autocommit() {
            let _ = self.conn.execute_batch("ROLLBACK");
            if !self.conn.is_autocommit() {
                return None;
            }
        }
        #[cfg(unix)]
        {
            self.file_id = file_identity(path);
            self.file_id?;
        }
        #[cfg(not(unix))]
        if !path.exists() {
            return None;
        }
        let _ = &mut self;
        Some(self)
    }
}

fn configured_read_pool_max() -> usize {
    std::env::var("CAPIBA_SQLITE_READ_POOL_MAX")
        .ok()
        .and_then(|raw| raw.trim().parse::<usize>().ok())
        .map(|v| v.clamp(1, 32))
        .unwrap_or(8)
}

#[derive(Clone)]
struct SqliteReadPool {
    idle: Arc<Mutex<Vec<PooledConn>>>,
    max_idle: usize,
}

impl SqliteReadPool {
    fn new(max_idle: usize) -> Self {
        Self {
            idle: Arc::new(Mutex::new(Vec::with_capacity(max_idle))),
            max_idle,
        }
    }

    fn checkout(&self, path: &Path) -> Option<PooledConn> {
        loop {
            let candidate = {
                let mut guard = self
                    .idle
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.pop()
            }?;
            if candidate.matches_path(path) {
                return Some(candidate);
            }
        }
    }

    fn checkin(&self, pooled: PooledConn, path: &Path) {
        let Some(clean) = pooled.into_clean_for_reuse(path) else {
            return;
        };
        let mut guard = self
            .idle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.len() < self.max_idle {
            guard.push(clean);
        }
    }

    #[cfg(test)]
    fn idle_len(&self) -> usize {
        self.idle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }
}

#[derive(Clone)]
pub struct SqliteCivicStore {
    db_path: PathBuf,
    read_only: bool,
    read_pool: SqliteReadPool,
    write_gate: Arc<tokio::sync::Mutex<Option<PooledConn>>>,
}

impl SqliteCivicStore {
    #[must_use]
    pub fn new(db_path: PathBuf, read_only: bool) -> Self {
        Self {
            db_path,
            read_only,
            read_pool: SqliteReadPool::new(configured_read_pool_max()),
            write_gate: Arc::new(tokio::sync::Mutex::new(None)),
        }
    }

    async fn run_read<T, F>(&self, f: F) -> StoreResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> StoreResult<T> + Send + 'static,
    {
        let db_path = self.db_path.clone();
        let read_only = self.read_only;
        let read_pool = self.read_pool.clone();
        tokio::task::spawn_blocking(move || {
            let pooled = match read_pool.checkout(&db_path) {
                Some(p) => p,
                None => {
                    let conn = if read_only {
                        open_readonly_connection(&db_path)?
                    } else {
                        open_connection(&db_path)?
                    };
                    PooledConn::from_opened(conn, &db_path)
                }
            };
            let res = f(&pooled.conn);
            read_pool.checkin(pooled, &db_path);
            res
        })
        .await
        .map_err(|e| StoreError::BadRequest(format!("Erro interno em task de leitura: {e}")))?
    }

    async fn run_write<T, F>(&self, f: F) -> StoreResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> StoreResult<T> + Send + 'static,
    {
        if self.read_only {
            return Err(StoreError::Auth {
                status: 403,
                message: String::from(
                    "Operação de escrita recusada em réplica somente-leitura (NodeRole::ReadReplica).",
                ),
            });
        }
        let mut guard = self.write_gate.lock().await;
        let existing = guard.take();
        let db_path = self.db_path.clone();
        let join_res = tokio::task::spawn_blocking(move || -> StoreResult<(StoreResult<T>, Option<PooledConn>)> {
            let mut pooled = match existing {
                Some(p) if p.matches_path(&db_path) => p,
                _ => {
                    let conn = open_connection(&db_path)?;
                    PooledConn::from_opened(conn, &db_path)
                }
            };
            let res = f(&mut pooled.conn);
            let next_pooled = pooled.into_clean_for_reuse(&db_path);
            Ok((res, next_pooled))
        })
        .await;
        let (res, next_pooled) = join_res
            .map_err(|e| StoreError::BadRequest(format!("Erro interno em task de escrita: {e}")))??;
        *guard = next_pooled;
        res
    }
}

fn emit_outbox_with_ctx(
    conn: &Connection,
    ctx: &OutboxSignerContext,
    event_type: &str,
    entity_id: &str,
    natural_key: &str,
    payload: &Value,
    urgent: bool,
) -> StoreResult<FederationOutboxEvent> {
    let sk = SigningKey::from_bytes(&ctx.ed_signing_seed_bytes);
    enqueue_outbox_event(
        conn,
        &NewOutboxEvent {
            origin_node_id: ctx.origin_node_id.clone(),
            event_id: None,
            event_type: event_type.to_owned(),
            entity_id: entity_id.to_owned(),
            natural_key: natural_key.to_owned(),
            payload_json: payload.to_string(),
            actor_proof_json: None,
            urgent,
            created_at: None,
        },
        Some(&sk),
    )
}

fn emit_signal_outbox_with_ctx(
    conn: &Connection,
    ctx: &OutboxSignerContext,
    signal_id: &str,
    urgent: bool,
) -> StoreResult<()> {
    let payload = build_signal_sync_payload(conn, signal_id)?;
    let _ = emit_outbox_with_ctx(
        conn,
        ctx,
        "algedonic_signals",
        signal_id,
        signal_id,
        &payload,
        urgent,
    )?;
    Ok(())
}

fn row_to_sqlite_territory(r: &rusqlite::Row<'_>) -> rusqlite::Result<TerritoryOut> {
    let meta_raw: Option<String> = r.get("metadata_json")?;
    let metadata = meta_raw
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));
    Ok(TerritoryOut {
        id: r.get("id")?,
        parent_id: r.get("parent_id")?,
        level: r.get("level")?,
        name: r.get("name")?,
        ibge_code: r.get("ibge_code")?,
        geometry_ref: r.get("geometry_ref")?,
        centroid_lat: r.get("centroid_lat")?,
        centroid_lon: r.get("centroid_lon")?,
        metadata,
    })
}

impl TerritoryStorePort for SqliteCivicStore {
    fn list_policy_domains<'a>(&'a self) -> BoxFuture<'a, StoreResult<Vec<PolicyDomainOut>>> {
        Box::pin(self.run_read(list_domains))
    }

    fn list_territories<'a>(
        &'a self,
        level: Option<&'a str>,
        parent_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Vec<TerritoryOut>>> {
        let lvl = level.map(str::to_owned);
        let pid = parent_id.map(str::to_owned);
        Box::pin(self.run_read(move |conn| list_territories(conn, lvl.as_deref(), pid.as_deref())))
    }

    fn list_territories_in_subtree<'a>(
        &'a self,
        root_territory_id: &'a str,
        level: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Vec<TerritoryOut>>> {
        let root = root_territory_id.to_owned();
        let lvl = level.map(str::to_owned);
        Box::pin(self.run_read(move |conn| list_territories_in_subtree(conn, &root, lvl.as_deref())))
    }

    fn get_territory_by_id<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<Option<TerritoryOut>>> {
        let tid = territory_id.to_owned();
        Box::pin(self.run_read(move |conn| {
            let row = conn
                .query_row(
                    "SELECT * FROM territories WHERE id = ?1",
                    [&tid],
                    row_to_sqlite_territory,
                )
                .optional()?;
            Ok(row)
        }))
    }

    fn get_territory_ancestry<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<Vec<String>>> {
        let tid = territory_id.to_owned();
        Box::pin(self.run_read(move |conn| get_territory_ancestry(conn, &tid)))
    }

    fn resolve_territory_by_name<'a>(
        &'a self,
        territory_id: Option<&'a str>,
        municipality_id: Option<&'a str>,
        city_name: Option<&'a str>,
        uf: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Option<String>>> {
        let tid_in = territory_id.map(str::to_owned);
        let mid_in = municipality_id.map(str::to_owned);
        let city_in = city_name.map(str::to_owned);
        let uf_in = uf.map(str::to_owned);
        Box::pin(self.run_read(move |conn| {
            for candidate in [tid_in.as_deref(), mid_in.as_deref()].into_iter().flatten() {
                let trimmed = candidate.trim();
                if !trimmed.is_empty() {
                    let exists: bool = conn
                        .query_row(
                            "SELECT EXISTS(SELECT 1 FROM territories WHERE id = ?1)",
                            [trimmed],
                            |r| r.get(0),
                        )
                        .unwrap_or(false);
                    if exists {
                        return Ok(Some(trimmed.to_owned()));
                    }
                }
            }
            if let Some(city) = city_in.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                if let Some(uf_str) = uf_in.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    let uf_upper = uf_str.to_ascii_uppercase();
                    let slug_prefix = format!("br-{}-", uf_str.to_ascii_lowercase());
                    let found: Option<String> = conn
                        .query_row(
                            "SELECT id FROM territories
                             WHERE level = 'municipality'
                               AND lower(name) = lower(?1)
                               AND (id LIKE ?2 || '%' OR upper(coalesce(json_extract(metadata_json, '$.uf'), '')) = ?3)
                             LIMIT 1",
                            params![city, slug_prefix, uf_upper],
                            |r| r.get(0),
                        )
                        .optional()?;
                    if found.is_some() {
                        return Ok(found);
                    }
                }
                let found: Option<String> = conn
                    .query_row(
                        "SELECT id FROM territories WHERE level = 'municipality' AND lower(name) = lower(?1) LIMIT 1",
                        [city],
                        |r| r.get(0),
                    )
                    .optional()?;
                if found.is_some() {
                    return Ok(found);
                }
            }
            Ok(None)
        }))
    }

    fn resolve_municipality_info<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<Option<ResolvedMunicipalityOut>>> {
        let tid = territory_id.trim().to_owned();
        Box::pin(self.run_read(move |conn| {
            if tid.is_empty() {
                return Ok(None);
            }
            #[derive(Clone)]
            struct RowData {
                id: String,
                parent_id: Option<String>,
                level: String,
                name: String,
                ibge_code: Option<String>,
                centroid_lat: Option<f64>,
                centroid_lon: Option<f64>,
                metadata_json: String,
            }

            let fetch_row = |id_lookup: &str| -> StoreResult<Option<RowData>> {
                Ok(conn
                    .query_row(
                        "SELECT id, parent_id, level, name, ibge_code, centroid_lat, centroid_lon, metadata_json
                         FROM territories WHERE id = ?1",
                        [id_lookup],
                        |r| {
                            Ok(RowData {
                                id: r.get(0)?,
                                parent_id: r.get(1)?,
                                level: r.get(2)?,
                                name: r.get(3)?,
                                ibge_code: r.get(4)?,
                                centroid_lat: r.get(5)?,
                                centroid_lon: r.get(6)?,
                                metadata_json: r.get(7)?,
                            })
                        },
                    )
                    .optional()?)
            };

            let fetch_by_ibge = |ibge_lookup: &str| -> StoreResult<Option<RowData>> {
                Ok(conn
                    .query_row(
                        "SELECT id, parent_id, level, name, ibge_code, centroid_lat, centroid_lon, metadata_json
                         FROM territories WHERE ibge_code = ?1 AND level = 'municipality' LIMIT 1",
                        [ibge_lookup],
                        |r| {
                            Ok(RowData {
                                id: r.get(0)?,
                                parent_id: r.get(1)?,
                                level: r.get(2)?,
                                name: r.get(3)?,
                                ibge_code: r.get(4)?,
                                centroid_lat: r.get(5)?,
                                centroid_lon: r.get(6)?,
                                metadata_json: r.get(7)?,
                            })
                        },
                    )
                    .optional()?)
            };

            let found_row = match fetch_row(&tid)? {
                Some(row) => Some(row),
                None if tid.len() == 7 && tid.chars().all(|c| c.is_ascii_digit()) => {
                    fetch_by_ibge(&tid)?
                }
                None => None,
            };

            if let Some(mut cur) = found_row {
                let sub_lat = cur.centroid_lat;
                let sub_lon = cur.centroid_lon;
                for _ in 0..4 {
                    if cur.level == "municipality" || cur.level == "state" || cur.level == "country"
                    {
                        break;
                    }
                    let Some(parent) = cur.parent_id.as_deref() else {
                        break;
                    };
                    if let Some(parent_row) = fetch_row(parent)? {
                        cur = parent_row;
                    } else {
                        break;
                    }
                }

                let meta_val = serde_json::from_str::<Value>(&cur.metadata_json).ok();
                let mut uf = meta_val
                    .as_ref()
                    .and_then(|v| v.get("uf").and_then(Value::as_str))
                    .map(|s| s.trim().to_ascii_uppercase())
                    .filter(|s| s.len() == 2)
                    .or_else(|| {
                        cur.parent_id
                            .as_deref()
                            .and_then(|p| p.strip_prefix("br-"))
                            .filter(|s| s.len() == 2)
                            .map(str::to_ascii_uppercase)
                    });

                if uf.is_none() && cur.level == "state" {
                    uf = cur
                        .id
                        .strip_prefix("br-")
                        .filter(|s| s.len() == 2)
                        .map(str::to_ascii_uppercase);
                }

                let mut state_name: Option<String> = None;
                let mut region: Option<String> = None;
                let mut lat = cur.centroid_lat.or(sub_lat);
                let mut lon = cur.centroid_lon.or(sub_lon);

                if let Some(ref ibge) = cur.ibge_code
                    && let Ok((c_uf, c_st, c_reg, c_lat, c_lon)) = conn.query_row(
                        "SELECT uf, state_name, region_name, centroid_lat, centroid_lon
                         FROM municipalities_catalog WHERE ibge_code = ?1",
                        [ibge],
                        |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, String>(2)?,
                                r.get::<_, Option<f64>>(3)?,
                                r.get::<_, Option<f64>>(4)?,
                            ))
                        },
                    )
                {
                    uf = Some(c_uf);
                    state_name = Some(c_st);
                    region = Some(c_reg);
                    if lat.is_none() {
                        lat = c_lat;
                    }
                    if lon.is_none() {
                        lon = c_lon;
                    }
                }

                return Ok(Some(ResolvedMunicipalityOut {
                    requested_territory_id: tid,
                    municipality_id: cur.id,
                    city_name: cur.name,
                    uf,
                    state_name,
                    region,
                    ibge_code: cur.ibge_code,
                    lat,
                    lon,
                }));
            }

            if tid.len() == 7
                && tid.chars().all(|c| c.is_ascii_digit())
                && let Ok((name, uf, state_name, region, c_lat, c_lon)) = conn.query_row(
                    "SELECT name, uf, state_name, region_name, centroid_lat, centroid_lon
                     FROM municipalities_catalog WHERE ibge_code = ?1",
                    [&tid],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, Option<f64>>(4)?,
                            r.get::<_, Option<f64>>(5)?,
                        ))
                    },
                )
            {
                let mun_id = format!("br-{}-{tid}", uf.to_ascii_lowercase());
                return Ok(Some(ResolvedMunicipalityOut {
                    requested_territory_id: tid.clone(),
                    municipality_id: mun_id,
                    city_name: name,
                    uf: Some(uf),
                    state_name: Some(state_name),
                    region: Some(region),
                    ibge_code: Some(tid),
                    lat: c_lat,
                    lon: c_lon,
                }));
            }

            Ok(None)
        }))
    }

    fn get_territory_dossier<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<TerritoryDossierOut>> {
        let tid = territory_id.to_owned();
        Box::pin(self.run_read(move |conn| get_territory_dossier(conn, &tid)))
    }

    fn get_provenance<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<TerritoryProvenanceReportOut>> {
        let tid = territory_id.to_owned();
        Box::pin(self.run_read(move |conn| get_territory_provenance(conn, &tid)))
    }

    fn list_facilities<'a>(
        &'a self,
        territory_id: Option<&'a str>,
        facility_type: Option<&'a str>,
        policy_domain_code: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Vec<PublicFacilityOut>>> {
        let tid = territory_id.map(str::to_owned);
        let ft = facility_type.map(str::to_owned);
        let dom = policy_domain_code.map(str::to_owned);
        Box::pin(self.run_read(move |conn| {
            list_facilities(conn, tid.as_deref(), ft.as_deref(), dom.as_deref())
        }))
    }

    fn list_authorities<'a>(
        &'a self,
        branch: Option<&'a str>,
        scope_level: Option<&'a str>,
        unit_kind: Option<&'a str>,
        territory_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Vec<AuthorityUnitOut>>> {
        let br = branch.map(str::to_owned);
        let sl = scope_level.map(str::to_owned);
        let uk = unit_kind.map(str::to_owned);
        let tid = territory_id.map(str::to_owned);
        Box::pin(self.run_read(move |conn| {
            list_authorities(
                conn,
                br.as_deref(),
                sl.as_deref(),
                uk.as_deref(),
                tid.as_deref(),
            )
        }))
    }

    fn get_authority_channels<'a>(
        &'a self,
        authority_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<Option<Value>>> {
        let aid = authority_id.to_owned();
        Box::pin(self.run_read(move |conn| {
            let raw: Option<String> = conn
                .query_row(
                    "SELECT official_channels_json FROM authority_units WHERE id = ?1",
                    [&aid],
                    |r| r.get(0),
                )
                .optional()?;
            Ok(raw.map(|s| serde_json::from_str::<Value>(&s).unwrap_or_else(|_| json!({}))))
        }))
    }

    fn list_community_orgs<'a>(
        &'a self,
        territory_id: Option<&'a str>,
        verified_only: bool,
    ) -> BoxFuture<'a, StoreResult<Vec<CommunityOrgOut>>> {
        let tid = territory_id.map(str::to_owned);
        Box::pin(self.run_read(move |conn| list_community_orgs(conn, tid.as_deref(), verified_only)))
    }

    fn list_active_municipalities<'a>(
        &'a self,
    ) -> BoxFuture<'a, StoreResult<Vec<MunicipalitySummaryOut>>> {
        Box::pin(self.run_read(list_active_municipalities))
    }

    fn compare_municipalities<'a>(
        &'a self,
        territory_ids: &'a [String],
    ) -> BoxFuture<'a, StoreResult<Vec<MunicipalityComparisonItem>>> {
        let ids = territory_ids.to_vec();
        Box::pin(self.run_read(move |conn| compare_municipalities(conn, &ids)))
    }

    fn get_states_overview<'a>(&'a self) -> BoxFuture<'a, StoreResult<Vec<StateOverviewOut>>> {
        Box::pin(self.run_read(get_states_overview))
    }

    fn count_municipalities_catalog<'a>(&'a self) -> BoxFuture<'a, StoreResult<i64>> {
        Box::pin(self.run_read(count_municipalities_catalog))
    }

    fn search_municipalities_catalog<'a>(
        &'a self,
        query: Option<&'a str>,
        uf: Option<&'a str>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<CatalogMunicipalityOut>>> {
        let q = query.map(str::to_owned);
        let u = uf.map(str::to_owned);
        Box::pin(self.run_read(move |conn| {
            search_municipalities_catalog(conn, q.as_deref(), u.as_deref(), limit)
        }))
    }

    fn refresh_territory_snapshot<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<()>> {
        let tid = territory_id.to_owned();
        Box::pin(self.run_write(move |conn| refresh_territory_stoch_snapshot(conn, &tid)))
    }

    fn refresh_all_snapshots<'a>(
        &'a self,
        limit: Option<usize>,
    ) -> BoxFuture<'a, StoreResult<usize>> {
        Box::pin(self.run_write(move |conn| refresh_all_territory_stoch_snapshots(conn, limit)))
    }

    fn list_reputation_rankings<'a>(
        &'a self,
        entity_type: &'a str,
        query: Option<&'a str>,
        territory_scope_id: Option<&'a str>,
        limit: usize,
        min_quorum: Option<i64>,
        mandate_status: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Vec<ReputationRankingItemOut>>> {
        let et = entity_type.to_owned();
        let q = query.map(str::to_owned);
        let scope = territory_scope_id.map(str::to_owned);
        let ms = mandate_status.map(str::to_owned);
        Box::pin(self.run_read(move |conn| {
            get_reputation_rankings_with_status(
                conn,
                &et,
                q.as_deref(),
                scope.as_deref(),
                limit,
                min_quorum,
                ms.as_deref(),
            )
        }))
    }

    fn get_reputation_profile<'a>(
        &'a self,
        entity_type: &'a str,
        entity_id: &'a str,
        min_quorum: Option<i64>,
    ) -> BoxFuture<'a, StoreResult<ReputationProfileOut>> {
        let et = entity_type.to_owned();
        let eid = entity_id.to_owned();
        Box::pin(self.run_read(move |conn| get_entity_reputation_profile(conn, &et, &eid, min_quorum)))
    }

    fn evaluate_official_outcome_index<'a>(
        &'a self,
        territory_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Option<OfficialOutcomeIndexOut>>> {
        let tid = territory_id.map(str::to_owned);
        Box::pin(self.run_read(move |conn| evaluate_official_outcome_index(conn, tid.as_deref())))
    }

    fn evaluate_structural_load<'a>(
        &'a self,
        territory_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<StructuralLoadOut>> {
        let tid = territory_id.map(str::to_owned);
        Box::pin(self.run_read(move |conn| evaluate_structural_load(conn, tid.as_deref())))
    }

    fn list_top_territory_mandates<'a>(
        &'a self,
        territory_id: &'a str,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<TopMandateOut>>> {
        let tid = territory_id.to_owned();
        Box::pin(self.run_read(move |conn| list_top_territory_mandates(conn, &tid, limit)))
    }

    fn resolve_device_location<'a>(
        &'a self,
        coords: RawDeviceCoords,
    ) -> BoxFuture<'a, StoreResult<DeviceLocationResolution>> {
        Box::pin(self.run_read(move |conn| resolve_device_location(conn, &coords)))
    }

    fn find_nearest_catalog_municipality<'a>(
        &'a self,
        coords: RawDeviceCoords,
        max_radius_m: u64,
    ) -> BoxFuture<'a, StoreResult<Option<CatalogCityMatch>>> {
        Box::pin(self.run_read(move |conn| {
            find_nearest_catalog_municipality(conn, &coords, max_radius_m)
        }))
    }

    fn verify_device_in_territory<'a>(
        &'a self,
        territory_id: &'a str,
        coords: Option<RawDeviceCoords>,
        facility_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<LocationVerification>> {
        let tid = territory_id.to_owned();
        let fid = facility_id.map(str::to_owned);
        Box::pin(self.run_read(move |conn| {
            verify_device_in_territory(conn, &tid, coords.as_ref(), fid.as_deref())
        }))
    }

    fn register_official_channel<'a>(
        &'a self,
        input: &'a RegisterOfficialChannelInput,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<RegisterOfficialChannelOut>> {
        let inp = input.clone();
        let ctx_opt = outbox_ctx.cloned();
        Box::pin(self.run_write(move |conn| {
            let org_status: Option<String> = conn
                .query_row(
                    "SELECT verification_status FROM community_orgs WHERE id = ?1",
                    [&inp.community_org_id],
                    |r| r.get(0),
                )
                .optional()?;
            if org_status.as_deref() != Some("verified") {
                return Err(StoreError::Auth {
                    status: 403,
                    message: String::from(
                        "Apenas organizações comunitárias verificadas podem registrar canais oficiais.",
                    ),
                });
            }

            let current_raw: String = conn
                .query_row(
                    "SELECT official_channels_json FROM authority_units WHERE id = ?1",
                    [&inp.authority_id],
                    |r| r.get(0),
                )
                .map_err(|_| {
                    StoreError::NotFound(format!("Autoridade inexistente: {}", inp.authority_id))
                })?;

            let mut map = serde_json::from_str::<serde_json::Map<String, Value>>(&current_raw)
                .unwrap_or_default();
            let now = utc_now_iso();
            map.insert(inp.channel_type.clone(), Value::String(inp.channel_value.clone()));
            map.insert(String::from("dominio_validado"), Value::Bool(true));
            map.insert(
                String::from("verified_by_org"),
                Value::String(inp.community_org_id.clone()),
            );
            map.insert(String::from("verified_at"), Value::String(now.clone()));
            let new_json = Value::Object(map).to_string();

            let tx = conn.transaction()?;
            tx.execute(
                "UPDATE authority_units SET official_channels_json = ?1 WHERE id = ?2",
                params![new_json, inp.authority_id],
            )?;

            let primary_terr: Option<String> = tx
                .query_row(
                    "SELECT territory_id FROM authority_territories WHERE authority_unit_id = ?1 LIMIT 1",
                    [&inp.authority_id],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(ref tid) = primary_terr {
                upsert_data_provenance(
                    &tx,
                    tid,
                    "F",
                    "canais_institucionais_verificados",
                    "Canais Oficiais Validados (.gov.br / .leg.br / .mp.br / .jus.br)",
                    "ingested",
                    Some(2026),
                    1,
                    Some(&inp.channel_value),
                    None,
                    &format!(
                        "Canal '{}' validado para {} por {}.",
                        inp.channel_type, inp.authority_id, inp.community_org_id
                    ),
                    &now,
                )?;
            }

            let entry = append_event(
                &tx,
                "official_channel_verified",
                &inp.authority_id,
                &json!({
                    "authority_unit_id": inp.authority_id,
                    "channel_type": inp.channel_type,
                    "channel_value": inp.channel_value,
                    "verified_by_org": inp.community_org_id,
                    "justification": inp.justification,
                }),
                Some(&now),
            )?;
            tx.commit()?;

            if let Some(ref ctx) = ctx_opt {
                let _ = emit_outbox_with_ctx(
                    conn,
                    ctx,
                    "authority_official_channel_registered",
                    &inp.authority_id,
                    &format!("{}:{}", inp.authority_id, inp.channel_type),
                    &json!({
                        "authority_unit_id": inp.authority_id,
                        "channel_type": inp.channel_type,
                        "channel_value": inp.channel_value,
                        "community_org_id": inp.community_org_id,
                        "verified_at": now,
                    }),
                    false,
                )?;
            }

            Ok(RegisterOfficialChannelOut {
                authority_unit_id: inp.authority_id,
                official_channels: serde_json::from_str::<Value>(&new_json)
                    .unwrap_or_else(|_| json!({})),
                ledger_seq: entry.seq,
                entry_hash: entry.entry_hash,
            })
        }))
    }

    fn sync_notifications_for_territory<'a>(
        &'a self,
        territory_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<usize>> {
        let tid = territory_id.map(str::to_owned);
        Box::pin(self.run_write(move |conn| sync_notifications_from_data(conn, tid.as_deref())))
    }

    fn list_contracted_subjects_for_territory<'a>(
        &'a self,
        territory_id: &'a str,
        policy_domain_code: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<ContractedSubjectsForTerritoryOut>> {
        let tid = String::from(territory_id);
        let dom = policy_domain_code.map(str::to_owned);
        Box::pin(self.run_read(move |conn| {
            list_contracted_subjects_for_territory(conn, &tid, dom.as_deref())
        }))
    }

    fn evaluate_did_3_level_for_municipality<'a>(
        &'a self,
        territory_id: &'a str,
        metric_key: &'a str,
        pre_year: i64,
        post_year: i64,
        treated_territory_ids: &'a [String],
    ) -> BoxFuture<'a, StoreResult<DidThreeLevelResult>> {
        let tid = String::from(territory_id);
        let mk = String::from(metric_key);
        let treated = treated_territory_ids.to_vec();
        Box::pin(self.run_read(move |conn| {
            evaluate_did_3_level_for_municipality(conn, &tid, &mk, pre_year, post_year, &treated)
        }))
    }
}

impl SignalStorePort for SqliteCivicStore {
    fn preview_routing<'a>(
        &'a self,
        territory_id: &'a str,
        facility_id: Option<&'a str>,
        policy_domain_code: Option<&'a str>,
        demand_nature: &'a str,
        federative_sphere: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<PreviewRoutingOut>> {
        let tid = territory_id.to_owned();
        let fid = facility_id.map(str::to_owned);
        let dom = policy_domain_code.map(str::to_owned);
        let nat = demand_nature.to_owned();
        let sph = federative_sphere.map(str::to_owned);
        Box::pin(self.run_read(move |conn| {
            let (domain_code, sphere, managing_auth_id) = infer_dimensions_from_facility(
                conn,
                fid.as_deref(),
                dom.as_deref(),
                sph.as_deref(),
            )?;
            let targets = resolve_matrix_targets(
                conn,
                &tid,
                &domain_code,
                &nat,
                &sphere,
                managing_auth_id.as_deref(),
            )?;
            Ok(PreviewRoutingOut {
                policy_domain_code: domain_code,
                federative_sphere: sphere,
                managing_authority_id: managing_auth_id,
                targets,
            })
        }))
    }

    fn get_signal_routing_context<'a>(
        &'a self,
        signal_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<SignalRoutingContextOut>> {
        let sid = signal_id.to_owned();
        Box::pin(self.run_read(move |conn| {
            let row: Option<(String, String)> = conn
                .query_row(
                    "SELECT territory_id, reporter_pseudonym_hash FROM algedonic_signals WHERE id = ?1",
                    [&sid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((territory_id, reporter_pseudonym_hash)) = row else {
                return Err(StoreError::NotFound(format!("Sinal inexistente: {sid}")));
            };
            Ok(SignalRoutingContextOut {
                territory_id,
                reporter_pseudonym_hash,
            })
        }))
    }

    fn submit_signal<'a>(
        &'a self,
        input: &'a SubmitSignalInput,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<SignalReceiptOut>> {
        let inp = input.clone();
        let ctx_opt = outbox_ctx.cloned();
        Box::pin(self.run_write(move |conn| {
            let urgent = inp.severity >= 4;
            let receipt = submit_signal(conn, &inp, None)?;
            if let Some(ref ctx) = ctx_opt {
                emit_signal_outbox_with_ctx(conn, ctx, &receipt.signal_id, urgent)?;
            }
            Ok(receipt)
        }))
    }

    fn submit_signal_with_target<'a>(
        &'a self,
        input: &'a SubmitSignalWithTargetInput,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<SignalReceiptOut>> {
        let inp = input.clone();
        let ctx_opt = outbox_ctx.cloned();
        Box::pin(self.run_write(move |conn| {
            let urgent = inp.base.severity >= 4;
            let receipt = submit_signal_with_target(conn, &inp, None)?;
            if let Some(ref ctx) = ctx_opt {
                emit_signal_outbox_with_ctx(conn, ctx, &receipt.signal_id, urgent)?;
            }
            Ok(receipt)
        }))
    }

    fn list_signals<'a>(
        &'a self,
        territory_id: Option<&'a str>,
        policy_domain_code: Option<&'a str>,
        trust_tier: Option<&'a str>,
        min_stage: Option<i64>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<SignalSummaryOut>>> {
        let tid = territory_id.map(str::to_owned);
        let dom = policy_domain_code.map(str::to_owned);
        let tier = trust_tier.map(str::to_owned);
        Box::pin(self.run_read(move |conn| {
            list_signals(
                conn,
                tid.as_deref(),
                dom.as_deref(),
                tier.as_deref(),
                min_stage,
                limit,
            )
        }))
    }

    fn list_signals_page<'a>(
        &'a self,
        territory_id: Option<&'a str>,
        policy_domain_code: Option<&'a str>,
        trust_tier: Option<&'a str>,
        min_stage: Option<i64>,
        limit: usize,
        offset: usize,
    ) -> BoxFuture<'a, StoreResult<(Vec<SignalSummaryOut>, i64)>> {
        let tid = territory_id.map(str::to_owned);
        let dom = policy_domain_code.map(str::to_owned);
        let tier = trust_tier.map(str::to_owned);
        Box::pin(self.run_read(move |conn| {
            list_signals_page(
                conn,
                tid.as_deref(),
                dom.as_deref(),
                tier.as_deref(),
                min_stage,
                limit,
                offset,
            )
        }))
    }

    fn find_similar_open_signals<'a>(
        &'a self,
        territory_id: &'a str,
        policy_domain_code: Option<&'a str>,
        facility_id: Option<&'a str>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<SimilarSignalOut>>> {
        let tid = territory_id.to_owned();
        let dom = policy_domain_code.map(str::to_owned);
        let fid = facility_id.map(str::to_owned);
        Box::pin(self.run_read(move |conn| {
            find_similar_open_signals(conn, &tid, dom.as_deref(), fid.as_deref(), limit)
        }))
    }

    fn get_signal_detail<'a>(
        &'a self,
        signal_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<SignalDetailOut>> {
        let sid = signal_id.to_owned();
        Box::pin(self.run_read(move |conn| get_signal_detail(conn, &sid)))
    }

    fn corroborate_signal<'a>(
        &'a self,
        signal_id: &'a str,
        corroborator_type: &'a str,
        corroborator_ref_hash: &'a str,
        community_org_id: Option<&'a str>,
        note: Option<&'a str>,
        action_nullifier: Option<&'a str>,
        actor_pep_declared: bool,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<SignalReceiptOut>> {
        let sid = signal_id.to_owned();
        let ctype = corroborator_type.to_owned();
        let chash = corroborator_ref_hash.to_owned();
        let oid = community_org_id.map(str::to_owned);
        let n = note.map(str::to_owned);
        let nullifier = action_nullifier.map(str::to_owned);
        let ctx_opt = outbox_ctx.cloned();
        Box::pin(self.run_write(move |conn| {
            let receipt = corroborate_signal_full(
                conn,
                &sid,
                &ctype,
                &chash,
                oid.as_deref(),
                n.as_deref(),
                nullifier.as_deref(),
                actor_pep_declared,
                None,
            )?;
            if let Some(ref ctx) = ctx_opt {
                emit_signal_outbox_with_ctx(
                    conn,
                    ctx,
                    &sid,
                    receipt.current_escalation_stage >= 2,
                )?;
            }
            Ok(receipt)
        }))
    }

    fn add_co_responsible_authority<'a>(
        &'a self,
        signal_id: &'a str,
        authority_unit_id: &'a str,
        raci_role: &'a str,
        activation_stage: i64,
        added_by_org_id: &'a str,
        justification: &'a str,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<LedgerEntryOut>> {
        let sid = signal_id.to_owned();
        let aid = authority_unit_id.to_owned();
        let role = raci_role.to_owned();
        let org = added_by_org_id.to_owned();
        let just = justification.to_owned();
        let ctx_opt = outbox_ctx.cloned();
        Box::pin(self.run_write(move |conn| {
            let entry = add_co_responsible_authority(
                conn,
                &sid,
                &aid,
                &role,
                activation_stage,
                &org,
                &just,
            )?;
            if let Some(ref ctx) = ctx_opt {
                emit_signal_outbox_with_ctx(conn, ctx, &sid, false)?;
            }
            Ok(entry)
        }))
    }

    fn generate_verifiable_dossier<'a>(
        &'a self,
        signal_id: &'a str,
        keypair: Option<Arc<HybridKeypair>>,
    ) -> BoxFuture<'a, StoreResult<Value>> {
        let sid = signal_id.to_owned();
        Box::pin(self.run_write(move |conn| {
            generate_verifiable_dossier(conn, &sid, keypair.as_deref())
        }))
    }

    fn get_signal_dispatch_context<'a>(
        &'a self,
        signal_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<SignalDispatchContextOut>> {
        let sid = signal_id.to_owned();
        Box::pin(self.run_read(move |conn| {
            let detail = get_signal_detail(conn, &sid)?;
            let structural_load =
                evaluate_structural_load(conn, Some(&detail.signal.territory_id))?;
            let top_legislators =
                list_top_territory_mandates(conn, &detail.signal.territory_id, 3)?;

            let (ledger_seq, ledger_hash): (i64, String) = conn
                .query_row(
                    "SELECT seq, entry_hash FROM audit_ledger WHERE entity_id = ?1 ORDER BY seq DESC LIMIT 1",
                    [&sid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?
                .or_else(|| {
                    conn.query_row(
                        "SELECT seq, entry_hash FROM audit_ledger ORDER BY seq DESC LIMIT 1",
                        [],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()
                    .ok()
                    .flatten()
                })
                .unwrap_or_else(|| (0, String::from(GENESIS_HASH)));

            let mut authority_channels = BTreeMap::new();
            for t in &detail.targets {
                if authority_channels.contains_key(&t.authority_unit_id) {
                    continue;
                }
                let raw: String = conn
                    .query_row(
                        "SELECT official_channels_json FROM authority_units WHERE id = ?1",
                        [&t.authority_unit_id],
                        |r| r.get(0),
                    )
                    .unwrap_or_else(|_| String::from("{}"));
                let val = serde_json::from_str::<Value>(&raw).unwrap_or_else(|_| json!({}));
                authority_channels.insert(t.authority_unit_id.clone(), val);
            }

            Ok(SignalDispatchContextOut {
                detail,
                structural_load,
                top_legislators,
                ledger_seq,
                ledger_hash,
                authority_channels,
            })
        }))
    }

    fn record_authority_response<'a>(
        &'a self,
        signal_id: &'a str,
        authority_unit_id: &'a str,
        summary: &'a str,
        evidence_hash: Option<&'a str>,
        verified_by_authority: bool,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<LedgerEntryOut>> {
        let sid = signal_id.to_owned();
        let aid = authority_unit_id.to_owned();
        let sum = summary.to_owned();
        let ev = evidence_hash.map(str::to_owned);
        let ctx_opt = outbox_ctx.cloned();
        Box::pin(self.run_write(move |conn| {
            let entry = record_authority_response(
                conn,
                &sid,
                &aid,
                &sum,
                ev.as_deref(),
                verified_by_authority,
            )?;
            if let Some(ref ctx) = ctx_opt {
                emit_signal_outbox_with_ctx(conn, ctx, &sid, false)?;
            }
            Ok(entry)
        }))
    }

    fn contest_authority_response<'a>(
        &'a self,
        signal_id: &'a str,
        community_org_id: &'a str,
        contested_authority_id: &'a str,
        summary: &'a str,
        evidence_hash: Option<&'a str>,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<LedgerEntryOut>> {
        let sid = signal_id.to_owned();
        let oid = community_org_id.to_owned();
        let caid = contested_authority_id.to_owned();
        let sum = summary.to_owned();
        let ev = evidence_hash.map(str::to_owned);
        let ctx_opt = outbox_ctx.cloned();
        Box::pin(self.run_write(move |conn| {
            let entry = contest_authority_response(
                conn,
                &sid,
                &oid,
                &caid,
                &sum,
                ev.as_deref(),
            )?;
            if let Some(ref ctx) = ctx_opt {
                emit_signal_outbox_with_ctx(conn, ctx, &sid, true)?;
            }
            Ok(entry)
        }))
    }

    fn escalate_overdue_signal<'a>(
        &'a self,
        signal_id: &'a str,
        summary: &'a str,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<LedgerEntryOut>> {
        let sid = signal_id.to_owned();
        let sum = summary.to_owned();
        let ctx_opt = outbox_ctx.cloned();
        Box::pin(self.run_write(move |conn| {
            let entry = escalate_overdue_signal(conn, &sid, &sum)?;
            if let Some(ref ctx) = ctx_opt {
                emit_signal_outbox_with_ctx(conn, ctx, &sid, true)?;
            }
            Ok(entry)
        }))
    }

    fn confirm_community_resolution<'a>(
        &'a self,
        signal_id: &'a str,
        community_org_id: &'a str,
        summary: &'a str,
        evidence_hash: Option<&'a str>,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<LedgerEntryOut>> {
        let sid = signal_id.to_owned();
        let oid = community_org_id.to_owned();
        let sum = summary.to_owned();
        let ev = evidence_hash.map(str::to_owned);
        let ctx_opt = outbox_ctx.cloned();
        Box::pin(self.run_write(move |conn| {
            let entry = confirm_community_resolution(conn, &sid, &oid, &sum, ev.as_deref())?;
            if let Some(ref ctx) = ctx_opt {
                emit_signal_outbox_with_ctx(conn, ctx, &sid, false)?;
            }
            Ok(entry)
        }))
    }

    fn submit_community_attestation<'a>(
        &'a self,
        input: &'a CommunityAttestationInput,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<CommunityAttestationReceipt>> {
        let inp = input.clone();
        let ctx_opt = outbox_ctx.cloned();
        Box::pin(self.run_write(move |conn| {
            let receipt = submit_community_attestation(conn, &inp)?;
            if let Some(ref ctx) = ctx_opt {
                emit_signal_outbox_with_ctx(
                    conn,
                    ctx,
                    &inp.signal_id,
                    inp.action_kind == "contest",
                )?;
            }
            Ok(receipt)
        }))
    }

    fn get_survival_clock_inputs<'a>(
        &'a self,
        territory_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<SurvivalClockInputs>> {
        let scope = territory_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        Box::pin(self.run_read(move |conn| {
            let scope_tid = scope.as_deref();
            let now_utc = chrono::Utc::now();
            let now_iso = now_utc.format("%Y-%m-%dT%H:%M:%S+00:00").to_string();
            let cutoff_iso = (now_utc - chrono::Duration::days(365))
                .format("%Y-%m-%dT%H:%M:%S+00:00")
                .to_string();
            let response_latencies: Vec<(String, String)> = if let Some(tid) = scope_tid {
                let sql = format!(
                    "SELECT s.created_at, MIN(ae.created_at) AS first_resp_at
                     FROM authority_events ae
                     JOIN algedonic_signals s ON s.id = ae.signal_id
                     WHERE s.territory_id IN ({TERRITORY_SUBTREE_SQL})
                       AND ae.event_kind = 'authority_response'
                       AND ae.response_kind = 'substantive_response'
                       AND s.created_at >= ?2
                       AND s.trust_tier NOT IN ('escalated', 'flagged_anomaly')
                       AND NOT EXISTS (
                           SELECT 1 FROM authority_events c
                           WHERE c.signal_id = s.id
                             AND c.event_kind = 'response_contested_by_community'
                       )
                     GROUP BY s.id, s.created_at
                     ORDER BY first_resp_at DESC LIMIT 5000"
                );
                conn.prepare(&sql)?
                    .query_map(rusqlite::params![tid, cutoff_iso.as_str()], |r| {
                        Ok((r.get(0)?, r.get(1)?))
                    })?
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                conn.prepare(
                    "SELECT s.created_at, MIN(ae.created_at) AS first_resp_at
                     FROM authority_events ae
                     JOIN algedonic_signals s ON s.id = ae.signal_id
                     WHERE ae.event_kind = 'authority_response'
                       AND s.created_at >= ?1
                       AND s.trust_tier NOT IN ('escalated', 'flagged_anomaly')
                       AND NOT EXISTS (
                           SELECT 1 FROM authority_events c
                           WHERE c.signal_id = s.id
                             AND c.event_kind = 'response_contested_by_community'
                       )
                     GROUP BY s.id, s.created_at
                     ORDER BY first_resp_at DESC LIMIT 5000",
                )?
                .query_map([cutoff_iso.as_str()], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<Vec<_>, _>>()?
            };

            let active_sla_days: Vec<i64> = if let Some(tid) = scope_tid {
                let sql = format!(
                    "SELECT DISTINCT u.sla_days
                     FROM authority_units u
                     JOIN authority_territories at ON at.authority_unit_id = u.id
                     WHERE u.active = 1 AND at.territory_id IN ({TERRITORY_SUBTREE_SQL})"
                );
                conn.prepare(&sql)?
                    .query_map([tid], |r| r.get(0))?
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                conn.prepare("SELECT sla_days FROM authority_units WHERE active = 1")?
                    .query_map([], |r| r.get(0))?
                    .collect::<Result<Vec<_>, _>>()?
            };

            let open_signals: Vec<(i64, String, Option<String>)> = if let Some(tid) = scope_tid {
                let sql = format!(
                    "SELECT severity, policy_domain_code, sla_due_at
                     FROM algedonic_signals
                     WHERE territory_id IN ({TERRITORY_SUBTREE_SQL})
                       AND (
                           trust_tier NOT IN ('resolved_confirmed', 'flagged_anomaly', 'response_under_review', 'mediated_institutional', 'retracted')
                           OR (trust_tier = 'response_under_review' AND sla_due_at IS NOT NULL AND sla_due_at < ?2)
                       )"
                );
                conn.prepare(&sql)?
                    .query_map(rusqlite::params![tid, now_iso.as_str()], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                    })?
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                conn.prepare(
                    "SELECT severity, policy_domain_code, sla_due_at
                     FROM algedonic_signals
                     WHERE trust_tier NOT IN ('resolved_confirmed', 'flagged_anomaly', 'response_under_review', 'mediated_institutional', 'retracted')
                        OR (trust_tier = 'response_under_review' AND sla_due_at IS NOT NULL AND sla_due_at < ?1)",
                )?
                .query_map([now_iso.as_str()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<Result<Vec<_>, _>>()?
            };

            let (contested_or_unanswered_raw, total_responded_or_open_raw): (i64, i64) =
                if let Some(tid) = scope_tid {
                    let sql = format!(
                        "SELECT
                            COALESCE(SUM(CASE
                                WHEN s.trust_tier NOT IN ('resolved_confirmed', 'flagged_anomaly', 'retracted')
                                  AND (
                                      s.trust_tier = 'escalated'
                                      OR EXISTS (
                                          SELECT 1 FROM authority_events c
                                          WHERE c.signal_id = s.id
                                            AND c.event_kind = 'response_contested_by_community'
                                      )
                                      OR NOT EXISTS (
                                          SELECT 1 FROM authority_events a
                                          WHERE a.signal_id = s.id
                                            AND a.event_kind = 'authority_response'
                                            AND a.response_kind = 'substantive_response'
                                      )
                                  )
                                THEN 1 ELSE 0 END), 0),
                            COUNT(*)
                         FROM algedonic_signals s
                         WHERE s.territory_id IN ({TERRITORY_SUBTREE_SQL})
                           AND s.trust_tier NOT IN ('flagged_anomaly', 'retracted')
                           AND s.created_at >= ?2"
                    );
                    conn.prepare(&sql)?.query_row(
                        rusqlite::params![tid, cutoff_iso.as_str()],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )?
                } else {
                    conn.prepare(
                        "SELECT
                            COALESCE(SUM(CASE
                                WHEN s.trust_tier NOT IN ('resolved_confirmed', 'flagged_anomaly', 'retracted')
                                  AND (
                                      s.trust_tier = 'escalated'
                                      OR EXISTS (
                                          SELECT 1 FROM authority_events c
                                          WHERE c.signal_id = s.id
                                            AND c.event_kind = 'response_contested_by_community'
                                      )
                                      OR NOT EXISTS (
                                          SELECT 1 FROM authority_events a
                                          WHERE a.signal_id = s.id
                                            AND a.event_kind = 'authority_response'
                                            AND a.response_kind = 'substantive_response'
                                      )
                                  )
                                THEN 1 ELSE 0 END), 0),
                            COUNT(*)
                         FROM algedonic_signals s
                         WHERE s.trust_tier NOT IN ('flagged_anomaly', 'retracted')
                           AND s.created_at >= ?1",
                    )?
                    .query_row([cutoff_iso.as_str()], |r| Ok((r.get(0)?, r.get(1)?)))?
                };

            let corroborated_open_created_at: Vec<String> = if let Some(tid) = scope_tid {
                let sql = format!(
                    "SELECT created_at
                     FROM algedonic_signals
                     WHERE territory_id IN ({TERRITORY_SUBTREE_SQL})
                       AND (
                           trust_tier IN ('corroborated', 'alert_ready', 'dispatched', 'escalated', 'reopened')
                           OR (trust_tier = 'response_under_review' AND sla_due_at IS NOT NULL AND sla_due_at < ?2)
                       )
                     ORDER BY created_at ASC LIMIT 2000"
                );
                conn.prepare(&sql)?
                    .query_map(rusqlite::params![tid, now_iso.as_str()], |r| r.get(0))?
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                conn.prepare(
                    "SELECT created_at
                     FROM algedonic_signals
                     WHERE trust_tier IN ('corroborated', 'alert_ready', 'dispatched', 'escalated', 'reopened')
                        OR (trust_tier = 'response_under_review' AND sla_due_at IS NOT NULL AND sla_due_at < ?1)
                     ORDER BY created_at ASC LIMIT 2000",
                )?
                .query_map([now_iso.as_str()], |r| r.get(0))?
                .collect::<Result<Vec<_>, _>>()?
            };

            Ok(SurvivalClockInputs {
                response_latencies,
                active_sla_days,
                open_signals,
                contested_or_unanswered_count: u64::try_from(contested_or_unanswered_raw.max(0))
                    .unwrap_or(0),
                total_responded_or_open_count: u64::try_from(total_responded_or_open_raw.max(0))
                    .unwrap_or(0),
                corroborated_open_created_at,
            })
        }))
    }

    fn get_mediated_entity_profile<'a>(
        &'a self,
        entity_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<Option<MediatedEntityProfileOut>>> {
        let eid = entity_id.to_owned();
        Box::pin(self.run_read(move |conn| get_mediated_entity_profile(conn, &eid)))
    }

    fn submit_mediated_signal<'a>(
        &'a self,
        input: &'a MediatedSignalInput,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<SignalReceiptOut>> {
        let inp = input.clone();
        let ctx_opt = outbox_ctx.cloned();
        Box::pin(self.run_write(move |conn| {
            let receipt = submit_mediated_signal(conn, &inp, None)?;
            if let Some(ref ctx) = ctx_opt {
                emit_signal_outbox_with_ctx(conn, ctx, &receipt.signal_id, false)?;
            }
            Ok(receipt)
        }))
    }

    fn precheck_reopen_signal<'a>(
        &'a self,
        input: &'a ReopenSignalInput,
    ) -> BoxFuture<'a, StoreResult<ReopenPrecheckOut>> {
        let inp = input.clone();
        Box::pin(self.run_read(move |conn| precheck_reopen_signal(conn, &inp)))
    }

    fn record_reopen_attestation_only<'a>(
        &'a self,
        input: &'a ReopenSignalInput,
    ) -> BoxFuture<'a, StoreResult<ReopenSignalReceipt>> {
        let inp = input.clone();
        Box::pin(self.run_write(move |conn| record_reopen_attestation_only(conn, &inp)))
    }

    fn commit_reopen_resolved_signal<'a>(
        &'a self,
        input: &'a ReopenSignalInput,
        reopen_log_seq: u64,
        reopen_seal_hash: &'a str,
        prior_control_seq: u64,
        escrow_deposit: u64,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<ReopenSignalReceipt>> {
        let inp = input.clone();
        let seal = reopen_seal_hash.to_owned();
        let ctx_opt = outbox_ctx.cloned();
        Box::pin(self.run_write(move |conn| {
            let receipt = commit_reopen_resolved_signal(
                conn,
                &inp,
                reopen_log_seq,
                &seal,
                prior_control_seq,
                escrow_deposit,
            )?;
            if let Some(ref ctx) = ctx_opt {
                emit_signal_outbox_with_ctx(conn, ctx, &inp.signal_id, true)?;
            }
            Ok(receipt)
        }))
    }

    fn retract_signal<'a>(
        &'a self,
        input: &'a RetractSignalInput,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<RetractSignalReceipt>> {
        let inp = input.clone();
        let ctx_opt = outbox_ctx.cloned();
        Box::pin(self.run_write(move |conn| {
            let receipt = retract_signal(conn, &inp)?;
            if let Some(ref ctx) = ctx_opt {
                emit_signal_outbox_with_ctx(conn, ctx, &inp.signal_id, false)?;
            }
            Ok(receipt)
        }))
    }

    fn sweep_overdue_response_reviews<'a>(
        &'a self,
        territory_id: Option<&'a str>,
        limit: usize,
        outbox_ctx: Option<&'a OutboxSignerContext>,
    ) -> BoxFuture<'a, StoreResult<OverdueReviewSweepOut>> {
        let scope = territory_id.map(str::to_owned);
        let ctx_opt = outbox_ctx.cloned();
        Box::pin(self.run_write(move |conn| {
            let out = sweep_overdue_response_reviews(conn, scope.as_deref(), limit)?;
            if let Some(ref ctx) = ctx_opt {
                for sid in &out.escalated_signal_ids {
                    emit_signal_outbox_with_ctx(conn, ctx, sid, true)?;
                }
            }
            Ok(out)
        }))
    }
}

impl LedgerStorePort for SqliteCivicStore {
    fn verify_incremental_from_checkpoint<'a>(
        &'a self,
    ) -> BoxFuture<'a, StoreResult<IncrementalLedgerVerification>> {
        Box::pin(self.run_read(verify_chain_incremental))
    }

    fn verify_full_chain<'a>(&'a self) -> BoxFuture<'a, StoreResult<ChainVerification>> {
        Box::pin(self.run_read(verify_chain))
    }

    fn latest_checkpoint<'a>(&'a self) -> BoxFuture<'a, StoreResult<Option<LedgerCheckpointOut>>> {
        Box::pin(self.run_read(latest_checkpoint))
    }

    fn list_checkpoints<'a>(
        &'a self,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<LedgerCheckpointOut>>> {
        Box::pin(self.run_read(move |conn| list_checkpoints(conn, limit)))
    }

    fn list_pqc_key_epochs<'a>(&'a self) -> BoxFuture<'a, StoreResult<Vec<PqcKeyEpoch>>> {
        Box::pin(self.run_read(list_pqc_key_epochs))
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
        Box::pin(self.run_write(move |conn| {
            record_pqc_key_epoch(
                conn,
                kp.as_ref(),
                valid_from_seq,
                valid_until_seq,
                prev_fp.as_deref(),
                rsn.as_deref(),
                None,
            )
        }))
    }

    fn create_signed_checkpoint<'a>(
        &'a self,
        external_anchor_ref: Option<&'a str>,
        keypair: Option<Arc<HybridKeypair>>,
        created_at: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<LedgerCheckpointOut>> {
        let anchor = external_anchor_ref.map(str::to_owned);
        let ts = created_at.map(str::to_owned);
        Box::pin(self.run_write(move |conn| {
            create_signed_checkpoint(conn, anchor.as_deref(), keypair.as_deref(), ts.as_deref())
        }))
    }

    fn get_checkpoint_proof<'a>(
        &'a self,
        checkpoint_id: i64,
    ) -> BoxFuture<'a, StoreResult<CheckpointProofBundle>> {
        Box::pin(self.run_read(move |conn| get_checkpoint_proof(conn, checkpoint_id)))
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
        Box::pin(self.run_write(move |conn| append_event(conn, &et, &eid, &pl, ts.as_deref())))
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
        Box::pin(self.run_write(move |conn| {
            let fresh = consume_capability(conn, &cap, &exp)?;
            if fresh && let Some(ref ctx) = ctx_opt {
                let _ = emit_outbox_with_ctx(
                    conn,
                    ctx,
                    "consumed_capabilities",
                    &cap,
                    &cap,
                    &json!({
                        "capability_id": cap,
                        "expires_at": exp,
                    }),
                    false,
                )?;
            }
            Ok(fresh)
        }))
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
        let cid = nonce_consumption_id_hex.to_owned();
        let cer_id = ceremony_id_hex.map(str::to_owned);
        let aid = assembly_id_hex.to_owned();
        let ucid = ucan_cid_hex.to_owned();
        Box::pin(self.run_write(move |conn| {
            let tx = conn.transaction()?;
            let sql_tx = crate::sql_db::SqliteConnRef(&tx);
            let consumed = consume_frost_nonce_tx(
                &sql_tx,
                &cid,
                cer_id.as_deref(),
                &aid,
                &ucid,
                attempt,
                guardian_id,
            )?;
            tx.commit()?;
            Ok(consumed)
        }))
    }

    fn record_merkle_anchor<'a>(
        &'a self,
        checkpoint_id: i64,
        anchor_backend: &'a str,
        external_anchor_ref: Option<&'a str>,
        payload_json: &'a str,
    ) -> BoxFuture<'a, StoreResult<MerkleAnchorLogOut>> {
        let backend = anchor_backend.to_owned();
        let ext_ref = external_anchor_ref.map(str::to_owned);
        let payload = payload_json.to_owned();
        Box::pin(self.run_write(move |conn| {
            let tx = conn.transaction()?;
            let sql_tx = crate::sql_db::SqliteConnRef(&tx);
            let out = record_merkle_anchor_tx(
                &sql_tx,
                checkpoint_id,
                &backend,
                ext_ref.as_deref(),
                &payload,
            )?;
            tx.commit()?;
            Ok(out)
        }))
    }

    fn list_merkle_anchors<'a>(
        &'a self,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<MerkleAnchorLogOut>>> {
        Box::pin(self.run_read(move |conn| {
            let lim = i64::try_from(limit.clamp(1, 5_000)).unwrap_or(5_000);
            let mut stmt = conn.prepare(
                "SELECT id, checkpoint_id, seq_start, seq_end, entry_count, merkle_root, last_entry_hash,
                        anchor_backend, external_anchor_ref, signature_scheme, signature_hex,
                        payload_json, created_at
                 FROM merkle_anchors_log
                 ORDER BY id DESC
                 LIMIT ?1",
            )?;
            let rows = stmt
                .query_map([lim], |r| {
                    Ok(MerkleAnchorLogOut {
                        id: r.get(0)?,
                        checkpoint_id: r.get(1)?,
                        seq_start: r.get(2)?,
                        seq_end: r.get(3)?,
                        entry_count: r.get(4)?,
                        merkle_root: r.get(5)?,
                        last_entry_hash: r.get(6)?,
                        anchor_backend: r.get(7)?,
                        external_anchor_ref: r.get(8)?,
                        signature_scheme: r.get(9)?,
                        signature_hex: r.get(10)?,
                        payload_json: r.get(11)?,
                        created_at: r.get(12)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            let _ = list_merkle_anchors_db;
            Ok(rows)
        }))
    }
}

impl CapitalStorePort for SqliteCivicStore {
    fn list_equivocation_certificates<'a>(
        &'a self,
        entity_type: Option<&'a str>,
        entity_id: Option<&'a str>,
        territory_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Vec<EquivocationCertificateOut>>> {
        let et = entity_type.map(str::to_owned);
        let eid = entity_id.map(str::to_owned);
        let tid = territory_id.map(str::to_owned);
        Box::pin(self.run_read(move |conn| {
            list_equivocation_certificates(conn, et.as_deref(), eid.as_deref(), tid.as_deref())
        }))
    }

    fn list_contracts_with_audit_scoped<'a>(
        &'a self,
        contractor_id: Option<&'a str>,
        authority_unit_id: Option<&'a str>,
        policy_domain_code: Option<&'a str>,
        territory_id: Option<&'a str>,
        divergence_only: bool,
    ) -> BoxFuture<'a, StoreResult<Vec<ContractAuditOut>>> {
        let cid = contractor_id.map(str::to_owned);
        let aid = authority_unit_id.map(str::to_owned);
        let dom = policy_domain_code.map(str::to_owned);
        let tid = territory_id.map(str::to_owned);
        Box::pin(self.run_read(move |conn| {
            list_contracts_with_audit_scoped(
                conn,
                cid.as_deref(),
                aid.as_deref(),
                dom.as_deref(),
                tid.as_deref(),
                divergence_only,
            )
        }))
    }

    fn get_silent_high_value_audit_queue_scoped<'a>(
        &'a self,
        min_value_cents: Option<i64>,
        territory_id: Option<&'a str>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<ContractAuditOut>>> {
        let tid = territory_id.map(str::to_owned);
        Box::pin(self.run_read(move |conn| {
            get_silent_high_value_audit_queue_scoped(conn, min_value_cents, tid.as_deref(), limit)
        }))
    }

    fn get_loa_execution<'a>(
        &'a self,
        territory_id: Option<&'a str>,
        policy_domain_code: Option<&'a str>,
        fiscal_year: Option<i64>,
    ) -> BoxFuture<'a, StoreResult<Vec<LoaExecutionOut>>> {
        let tid = territory_id.map(str::to_owned);
        let dom = policy_domain_code.map(str::to_owned);
        Box::pin(self.run_read(move |conn| {
            get_loa_execution(conn, tid.as_deref(), dom.as_deref(), fiscal_year)
        }))
    }

    fn list_parliamentary_amendments<'a>(
        &'a self,
        territory_id: Option<&'a str>,
        policy_domain_code: Option<&'a str>,
        fiscal_year: Option<i64>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<ParliamentaryAmendmentOut>>> {
        let tid = territory_id.map(str::to_owned);
        let dom = policy_domain_code.map(str::to_owned);
        Box::pin(self.run_read(move |conn| {
            list_parliamentary_amendments(conn, tid.as_deref(), dom.as_deref(), fiscal_year, limit)
        }))
    }

    fn evaluate_qsa_risk_alerts<'a>(
        &'a self,
        territory_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Vec<QsaRiskAlertOut>>> {
        let tid = territory_id.map(str::to_owned);
        Box::pin(self.run_read(move |conn| evaluate_qsa_risk_alerts(conn, tid.as_deref())))
    }

    fn record_s3star_field_audit_or_quorum<'a>(
        &'a self,
        input: &'a RecordFieldAuditInput,
    ) -> BoxFuture<'a, StoreResult<FieldAuditQuorumOut>> {
        let inp = input.clone();
        Box::pin(self.run_write(move |conn| record_s3star_field_audit_or_quorum(conn, &inp)))
    }

    fn get_territory_fiscal_summary<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<TerritoryFiscalSummaryOut>> {
        let tid = territory_id.to_owned();
        Box::pin(self.run_read(move |conn| {
            let (contracts_count, contracts_brl): (i64, f64) = conn
                .query_row(
                    "SELECT COUNT(*), COALESCE(SUM(initial_value_cents + amendments_value_cents), 0) / 100.0
                     FROM public_contracts WHERE territory_id = ?1",
                    [&tid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap_or((0, 0.0));

            let (loa_auth_brl, loa_paid_brl): (f64, f64) = conn
                .query_row(
                    "SELECT COALESCE(SUM(authorized_cents), 0) / 100.0,
                            COALESCE(SUM(paid_cents), 0) / 100.0
                     FROM budget_execution_loa
                     WHERE territory_id = ?1
                       AND fiscal_year = (SELECT MAX(fiscal_year) FROM budget_execution_loa WHERE territory_id = ?1)",
                    [&tid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap_or((0.0, 0.0));

            Ok(TerritoryFiscalSummaryOut {
                contracts_count,
                contracts_brl,
                loa_auth_brl,
                loa_paid_brl,
            })
        }))
    }

    fn upsert_fiscal_flow_edge<'a>(
        &'a self,
        input: &'a FiscalFlowEdgeInput,
    ) -> BoxFuture<'a, StoreResult<FiscalFlowEdgeOut>> {
        let owned = input.clone();
        Box::pin(self.run_write(move |conn| upsert_fiscal_flow_edge(conn, &owned)))
    }

    fn list_fiscal_flow_edges<'a>(
        &'a self,
        territory_id: &'a str,
        fiscal_year: Option<i64>,
        edge_kind: Option<FiscalEdgeKind>,
    ) -> BoxFuture<'a, StoreResult<Vec<FiscalFlowEdgeOut>>> {
        let tid = String::from(territory_id);
        Box::pin(self.run_read(move |conn| list_fiscal_flow_edges(conn, &tid, fiscal_year, edge_kind)))
    }

    fn summarize_fiscal_flow_edges<'a>(
        &'a self,
        territory_id: &'a str,
        fiscal_year: Option<i64>,
    ) -> BoxFuture<'a, StoreResult<FiscalFlowSummaryOut>> {
        let tid = String::from(territory_id);
        Box::pin(self.run_read(move |conn| summarize_fiscal_flow_edges(conn, &tid, fiscal_year)))
    }
}

impl RehabGovernancePort for SqliteCivicStore {
    fn get_osc_rehab_state<'a>(
        &'a self,
        org_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<OscRehabStateOut>> {
        let oid = org_id.to_owned();
        Box::pin(self.run_read(move |conn| get_osc_rehab_state(conn, &oid)))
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
        let digest = fraud_digest_hex.to_owned();
        let nullif = action_nullifier.map(str::to_owned);
        Box::pin(self.run_write(move |conn| {
            vote_osc_quarantine_with_nullifier(conn, &oid, &vid, &digest, None, nullif.as_deref())
        }))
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
        Box::pin(self.run_write(move |conn| {
            vote_osc_rehab_advance_with_nullifier(
                conn,
                &oid,
                &vid,
                vigil_ticks,
                None,
                nullif.as_deref(),
            )
        }))
    }
}

impl NotificationStorePort for SqliteCivicStore {
    fn list_algedonic_notifications<'a>(
        &'a self,
        territory_id: Option<&'a str>,
        polarity: Option<&'a str>,
        category: Option<&'a str>,
        before_id: Option<i64>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<AlgedonicNotificationsFeedOut>> {
        let tid = territory_id.map(str::to_owned);
        let pol = polarity.map(str::to_owned);
        let cat = category.map(str::to_owned);
        Box::pin(self.run_read(move |conn| {
            list_algedonic_notifications(
                conn,
                &NotificationQuery {
                    territory_id: tid.as_deref(),
                    polarity: pol.as_deref(),
                    category: cat.as_deref(),
                    before_id,
                    limit,
                },
            )
        }))
    }
}

impl VaultStorePort for SqliteCivicStore {
    fn seal_temporal_vault_evidence<'a>(
        &'a self,
        kp: Arc<HybridKeypair>,
        input: &'a SealVaultInput,
    ) -> BoxFuture<'a, StoreResult<VaultSealReceiptOut>> {
        let inp = input.clone();
        Box::pin(self.run_write(move |conn| seal_temporal_vault_evidence(conn, kp.as_ref(), &inp)))
    }

    fn verify_temporal_vault_seal<'a>(
        &'a self,
        kp: Arc<HybridKeypair>,
        seal_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<VaultVerificationOut>> {
        let sid = seal_id.to_owned();
        Box::pin(self.run_read(move |conn| verify_temporal_vault_seal(conn, kp.as_ref(), &sid)))
    }
}

impl FederationStorePort for SqliteCivicStore {
    fn upsert_federation_peer<'a>(
        &'a self,
        peer: &'a FederationPeerRow,
    ) -> BoxFuture<'a, StoreResult<()>> {
        let p = peer.clone();
        Box::pin(self.run_write(move |conn| upsert_federation_peer(conn, &p)))
    }

    fn fetch_outbox_since<'a>(
        &'a self,
        since_seq: i64,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<FederationOutboxEvent>>> {
        Box::pin(self.run_read(move |conn| fetch_outbox_since(conn, since_seq, limit)))
    }

    fn apply_federated_events_batch<'a>(
        &'a self,
        events: &'a [FederationOutboxEvent],
    ) -> BoxFuture<'a, StoreResult<ApplyFederatedBatchOut>> {
        let evs = events.to_vec();
        Box::pin(self.run_write(move |conn| {
            let trusted = trusted_peer_keys_from_db(conn)?;
            let mut applied_count = 0usize;
            let mut equivocations_detected = 0usize;
            let mut outcomes: Vec<ApplyFederatedEventOutcome> = Vec::with_capacity(evs.len());
            for ev in &evs {
                let outcome = apply_federated_event(conn, ev, &trusted)?;
                if outcome.applied {
                    applied_count += 1;
                }
                if outcome.equivocation_detected {
                    equivocations_detected += 1;
                }
                let _ = advance_peer_cursor(conn, &ev.origin_node_id, ev.seq)?;
                outcomes.push(outcome);
            }
            Ok(ApplyFederatedBatchOut {
                applied_count,
                equivocations_detected,
                outcomes,
            })
        }))
    }

    fn emit_outbox_event<'a>(
        &'a self,
        outbox_ctx: &'a OutboxSignerContext,
        event_type: &'a str,
        entity_id: &'a str,
        natural_key: &'a str,
        payload: &'a Value,
        urgent: bool,
    ) -> BoxFuture<'a, StoreResult<FederationOutboxEvent>> {
        let ctx = outbox_ctx.clone();
        let et = event_type.to_owned();
        let eid = entity_id.to_owned();
        let nk = natural_key.to_owned();
        let pl = payload.clone();
        Box::pin(self.run_write(move |conn| {
            emit_outbox_with_ctx(conn, &ctx, &et, &eid, &nk, &pl, urgent)
        }))
    }

    fn create_frost_checkpoint<'a>(
        &'a self,
        checkpoint_id: &'a str,
        territory_scope: &'a str,
        threshold: u16,
        total_signers: u16,
        assembly_id_hex: &'a str,
        ucan_cid_hex: &'a str,
        attempt: u64,
        external_anchor_ref: Option<&'a str>,
        kp: Arc<HybridKeypair>,
    ) -> BoxFuture<'a, StoreResult<LedgerCheckpointOut>> {
        let cpid = checkpoint_id.to_owned();
        let scope = territory_scope.to_owned();
        let aid_hex = assembly_id_hex.to_owned();
        let ucid_hex = ucan_cid_hex.to_owned();
        let anchor = external_anchor_ref.map(str::to_owned);
        Box::pin(self.run_write(move |conn| {
            let tx = conn.transaction()?;
            let last_end: Option<i64> = tx
                .query_row("SELECT MAX(seq_end) FROM ledger_checkpoints", [], |r| r.get(0))
                .optional()?
                .flatten();
            let max_seq: Option<i64> = tx
                .query_row("SELECT MAX(seq) FROM audit_ledger", [], |r| r.get(0))
                .optional()?
                .flatten();
            let has_new_entries = max_seq.is_some_and(|m| m > last_end.unwrap_or(0));
            if !has_new_entries {
                append_event(
                    &tx,
                    "federated_frost_ceremony",
                    &cpid,
                    &json!({
                        "checkpoint_id": cpid,
                        "territory_scope": scope,
                        "threshold": threshold,
                        "total_signers": total_signers,
                        "assembly_id_hex": aid_hex,
                        "ucan_cid_hex": ucid_hex,
                        "attempt": attempt,
                    }),
                    None,
                )?;
            }
            let cp = create_signed_checkpoint(&tx, anchor.as_deref(), Some(kp.as_ref()), None)?;
            tx.commit()?;
            Ok(cp)
        }))
    }
}

impl CivicOltpStore for SqliteCivicStore {
    fn backend_kind(&self) -> OltpBackendKind {
        OltpBackendKind::SqliteWal
    }

    fn health_check<'a>(&'a self) -> BoxFuture<'a, StoreResult<OltpHealthOut>> {
        Box::pin(self.run_read(|conn| {
            let ver = verify_chain_incremental(conn)?;
            let catalog_cnt = count_municipalities_catalog(conn)?;
            let active_mun_cnt: i64 = conn.query_row(
                "SELECT COUNT(*) FROM territories m
                 WHERE m.level = 'municipality'
                   AND EXISTS (SELECT 1 FROM authority_territories at WHERE at.territory_id = m.id)",
                [],
                |r| r.get(0),
            )?;
            Ok(OltpHealthOut {
                backend: OltpBackendKind::SqliteWal,
                ledger_valid: ver.valid,
                ledger_entries: ver.checked_entries,
                ledger_delta_checked: ver.delta_checked_entries,
                ledger_verify_mode: ver.verify_mode,
                ledger_error: ver.error,
                municipalities_catalog_count: catalog_cnt,
                active_municipalities_count: active_mun_cnt,
            })
        }))
    }

    fn export_public_cdc_since<'a>(
        &'a self,
        last_exported_seq: i64,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<PublicCdcBatch>> {
        Box::pin(self.run_read(move |conn| {
            let (entries, has_more) = export_public_cdc_since(conn, last_exported_seq, limit)?;
            let last_seq = entries.last().map(|e| e.seq).unwrap_or(last_exported_seq);
            Ok(PublicCdcBatch {
                entries,
                last_seq,
                has_more,
            })
        }))
    }
}

#[derive(Clone)]
pub struct SqliteIdentityStore {
    identity_db_path: PathBuf,
    civic_db_path: PathBuf,
    identity_at_rest_key: Option<[u8; 32]>,
    id_read_pool: SqliteReadPool,
    civic_read_pool: SqliteReadPool,
    write_gate: Arc<tokio::sync::Mutex<Option<PooledConn>>>,
}

impl SqliteIdentityStore {
    #[must_use]
    pub fn new(identity_db_path: PathBuf, civic_db_path: PathBuf) -> Self {
        Self::new_with_at_rest_key(identity_db_path, civic_db_path, None)
    }

    #[must_use]
    pub fn new_with_at_rest_key(
        identity_db_path: PathBuf,
        civic_db_path: PathBuf,
        identity_at_rest_key: Option<[u8; 32]>,
    ) -> Self {
        let max_idle = configured_read_pool_max();
        Self {
            identity_db_path,
            civic_db_path,
            identity_at_rest_key,
            id_read_pool: SqliteReadPool::new(max_idle),
            civic_read_pool: SqliteReadPool::new(max_idle),
            write_gate: Arc::new(tokio::sync::Mutex::new(None)),
        }
    }

    async fn run_id_read<T, F>(&self, f: F) -> StoreResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> StoreResult<T> + Send + 'static,
    {
        let id_path = self.identity_db_path.clone();
        let id_pool = self.id_read_pool.clone();
        tokio::task::spawn_blocking(move || {
            let id_pooled = match id_pool.checkout(&id_path) {
                Some(p) => p,
                None => PooledConn::from_opened(open_identity_connection(&id_path)?, &id_path),
            };
            let res = f(&id_pooled.conn);
            id_pool.checkin(id_pooled, &id_path);
            res
        })
        .await
        .map_err(|e| StoreError::BadRequest(format!("Erro interno em task de identidade: {e}")))?
    }

    async fn run_id_write<T, F>(&self, f: F) -> StoreResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> StoreResult<T> + Send + 'static,
    {
        let mut guard = self.write_gate.lock().await;
        let existing = guard.take();
        let id_path = self.identity_db_path.clone();
        let join_res = tokio::task::spawn_blocking(move || -> StoreResult<(StoreResult<T>, Option<PooledConn>)> {
            let id_pooled = match existing {
                Some(p) if p.matches_path(&id_path) => p,
                _ => PooledConn::from_opened(open_identity_connection(&id_path)?, &id_path),
            };
            let res = f(&id_pooled.conn);
            let next_pooled = id_pooled.into_clean_for_reuse(&id_path);
            Ok((res, next_pooled))
        })
        .await;
        let (res, next_pooled) = join_res
            .map_err(|e| StoreError::BadRequest(format!("Erro interno em task de identidade: {e}")))??;
        *guard = next_pooled;
        res
    }

    async fn run_dual_read<T, F>(&self, f: F) -> StoreResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection, &Connection) -> StoreResult<T> + Send + 'static,
    {
        let id_path = self.identity_db_path.clone();
        let pub_path = self.civic_db_path.clone();
        let id_pool = self.id_read_pool.clone();
        let civic_pool = self.civic_read_pool.clone();
        tokio::task::spawn_blocking(move || {
            let id_pooled = match id_pool.checkout(&id_path) {
                Some(p) => p,
                None => PooledConn::from_opened(open_identity_connection(&id_path)?, &id_path),
            };
            let pub_pooled = match civic_pool.checkout(&pub_path) {
                Some(p) => p,
                None => PooledConn::from_opened(open_readonly_connection(&pub_path)?, &pub_path),
            };
            let res = f(&id_pooled.conn, &pub_pooled.conn);
            id_pool.checkin(id_pooled, &id_path);
            civic_pool.checkin(pub_pooled, &pub_path);
            res
        })
        .await
        .map_err(|e| StoreError::BadRequest(format!("Erro interno em task dual: {e}")))?
    }

    async fn run_dual_write<T, F>(&self, f: F) -> StoreResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection, &Connection) -> StoreResult<T> + Send + 'static,
    {
        let mut guard = self.write_gate.lock().await;
        let existing = guard.take();
        let id_path = self.identity_db_path.clone();
        let pub_path = self.civic_db_path.clone();
        let civic_pool = self.civic_read_pool.clone();
        let join_res = tokio::task::spawn_blocking(move || -> StoreResult<(StoreResult<T>, Option<PooledConn>)> {
            let id_pooled = match existing {
                Some(p) if p.matches_path(&id_path) => p,
                _ => PooledConn::from_opened(open_identity_connection(&id_path)?, &id_path),
            };
            let pub_pooled = match civic_pool.checkout(&pub_path) {
                Some(p) => p,
                None => PooledConn::from_opened(open_readonly_connection(&pub_path)?, &pub_path),
            };
            let res = f(&id_pooled.conn, &pub_pooled.conn);
            civic_pool.checkin(pub_pooled, &pub_path);
            let next_pooled = id_pooled.into_clean_for_reuse(&id_path);
            Ok((res, next_pooled))
        })
        .await;
        let (res, next_pooled) = join_res
            .map_err(|e| StoreError::BadRequest(format!("Erro interno em task dual: {e}")))??;
        *guard = next_pooled;
        res
    }
}

impl IdentityVaultStore for SqliteIdentityStore {
    fn authenticate_token<'a>(
        &'a self,
        raw_token: &'a str,
    ) -> BoxFuture<'a, StoreResult<Option<CitizenAccount>>> {
        let tok = raw_token.to_owned();
        let key = self.identity_at_rest_key;
        Box::pin(self.run_id_read(move |id_conn| {
            get_citizen_by_token_with_at_rest_key(id_conn, &tok, key.as_ref())
        }))
    }

    fn check_territory_eligibility<'a>(
        &'a self,
        account: &'a CitizenAccount,
        target_territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<EligibilityResult>> {
        let acc = account.clone();
        let target = target_territory_id.to_owned();
        Box::pin(self.run_dual_read(move |id_conn, pub_conn| {
            check_territory_eligibility(id_conn, pub_conn, &acc, &target)
        }))
    }

    fn register_citizen_account_only<'a>(
        &'a self,
        input: RegisterCitizenInput,
        secret_salt: &'a str,
    ) -> BoxFuture<'a, StoreResult<CitizenAccount>> {
        let salt = secret_salt.to_owned();
        let key = self.identity_at_rest_key;
        Box::pin(self.run_dual_write(move |id_conn, pub_conn| {
            register_citizen_account_only_with_at_rest_key(
                id_conn,
                pub_conn,
                input,
                &salt,
                key.as_ref(),
            )
        }))
    }

    fn register_citizen<'a>(
        &'a self,
        input: RegisterCitizenInput,
        secret_salt: &'a str,
    ) -> BoxFuture<'a, StoreResult<(CitizenAccount, String, String)>> {
        let salt = secret_salt.to_owned();
        let key = self.identity_at_rest_key;
        Box::pin(self.run_dual_write(move |id_conn, pub_conn| {
            register_citizen_with_at_rest_key(id_conn, pub_conn, input, &salt, key.as_ref())
        }))
    }

    fn verify_citizen_credentials<'a>(
        &'a self,
        identifier_raw: &'a str,
        password: &'a str,
        secret_salt: &'a str,
    ) -> BoxFuture<'a, StoreResult<CitizenAccount>> {
        let id_raw = identifier_raw.to_owned();
        let pw = password.to_owned();
        let salt = secret_salt.to_owned();
        let key = self.identity_at_rest_key;
        Box::pin(self.run_id_write(move |id_conn| {
            verify_citizen_credentials_with_at_rest_key(
                id_conn,
                &id_raw,
                &pw,
                &salt,
                key.as_ref(),
            )
        }))
    }

    fn create_session_for_account<'a>(
        &'a self,
        account_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<(String, String)>> {
        let aid = account_id.to_owned();
        Box::pin(self.run_id_write(move |id_conn| create_session_for_account(id_conn, &aid)))
    }

    fn revoke_session<'a>(&'a self, raw_token: &'a str) -> BoxFuture<'a, StoreResult<bool>> {
        let tok = raw_token.to_owned();
        Box::pin(self.run_id_write(move |id_conn| revoke_session(id_conn, &tok)))
    }

    fn create_email_2fa_challenge<'a>(
        &'a self,
        account_id: &'a str,
        purpose: &'a str,
        target_email: &'a str,
        secret_salt: &'a str,
    ) -> BoxFuture<'a, StoreResult<EmailOtpChallengeCreated>> {
        let aid = account_id.to_owned();
        let purp = purpose.to_owned();
        let em = target_email.to_owned();
        let salt = secret_salt.to_owned();
        Box::pin(self.run_id_write(move |id_conn| {
            create_email_2fa_challenge(id_conn, &aid, &purp, &em, &salt)
        }))
    }

    fn resend_email_2fa_challenge<'a>(
        &'a self,
        challenge_id: &'a str,
        secret_salt: &'a str,
    ) -> BoxFuture<'a, StoreResult<(CitizenAccount, EmailOtpChallengeCreated)>> {
        let cid = challenge_id.to_owned();
        let salt = secret_salt.to_owned();
        let key = self.identity_at_rest_key;
        Box::pin(self.run_id_write(move |id_conn| {
            let (mut acc, challenge) = resend_email_2fa_challenge(id_conn, &cid, &salt)?;
            decrypt_citizen_account_pii(&mut acc, key.as_ref())?;
            Ok((acc, challenge))
        }))
    }

    fn verify_email_2fa_challenge<'a>(
        &'a self,
        challenge_id: &'a str,
        raw_code: &'a str,
        secret_salt: &'a str,
    ) -> BoxFuture<'a, StoreResult<(CitizenAccount, String)>> {
        let cid = challenge_id.to_owned();
        let code = raw_code.to_owned();
        let salt = secret_salt.to_owned();
        let key = self.identity_at_rest_key;
        Box::pin(self.run_id_write(move |id_conn| {
            let (mut acc, tok) = verify_email_2fa_challenge(id_conn, &cid, &code, &salt)?;
            decrypt_citizen_account_pii(&mut acc, key.as_ref())?;
            Ok((acc, tok))
        }))
    }

    fn build_citizen_profile_json<'a>(
        &'a self,
        account: &'a CitizenAccount,
        policy: ProfileUpdatePolicy,
    ) -> BoxFuture<'a, StoreResult<Value>> {
        let acc = account.clone();
        let key = self.identity_at_rest_key;
        Box::pin(self.run_dual_read(move |id_conn, pub_conn| {
            build_citizen_profile_json_with_policy_and_key(
                id_conn,
                pub_conn,
                &acc,
                policy,
                key.as_ref(),
            )
        }))
    }

    fn export_citizen_data<'a>(
        &'a self,
        account_id: &'a str,
        policy: ProfileUpdatePolicy,
    ) -> BoxFuture<'a, StoreResult<Value>> {
        let aid = account_id.to_owned();
        let key = self.identity_at_rest_key;
        Box::pin(self.run_dual_read(move |id_conn, pub_conn| {
            export_citizen_data_with_at_rest_key(id_conn, pub_conn, &aid, policy, key.as_ref())
        }))
    }

    fn delete_citizen_account<'a>(
        &'a self,
        account_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<Value>> {
        let aid = account_id.to_owned();
        Box::pin(self.run_id_write(move |id_conn| delete_citizen_account(id_conn, &aid)))
    }

    fn purge_expired_identity_records<'a>(&'a self) -> BoxFuture<'a, StoreResult<usize>> {
        Box::pin(self.run_id_write(purge_expired_identity_records))
    }

    fn update_citizen_profile<'a>(
        &'a self,
        account_id: &'a str,
        input: UpdateCitizenProfileInput,
        secret_salt: &'a str,
        policy: ProfileUpdatePolicy,
    ) -> BoxFuture<'a, StoreResult<(CitizenAccount, ProfileUpdateQuota)>> {
        let aid = account_id.to_owned();
        let salt = secret_salt.to_owned();
        let key = self.identity_at_rest_key;
        Box::pin(self.run_dual_write(move |id_conn, pub_conn| {
            update_citizen_profile_with_at_rest_key(
                id_conn,
                pub_conn,
                &aid,
                input,
                &salt,
                policy,
                key.as_ref(),
            )
        }))
    }

    fn issue_territorial_eligibility_pass<'a>(
        &'a self,
        kp: Arc<HybridKeypair>,
        account: &'a CitizenAccount,
        territory_id: &'a str,
        ephemeral_pubkey_hex: &'a str,
        epoch_day: i64,
        action_scope: Option<&'a str>,
        nullifier_pepper: Option<&'a [u8]>,
    ) -> BoxFuture<'a, StoreResult<TerritorialEligibilityPass>> {
        let acc = account.clone();
        let tid = territory_id.to_owned();
        let epk = ephemeral_pubkey_hex.to_owned();
        let scope = action_scope.map(str::to_owned);
        let pepper = nullifier_pepper.map(|p| p.to_vec());
        Box::pin(self.run_dual_write(move |id_conn, pub_conn| {
            issue_territorial_eligibility_pass_scoped_with_pepper(
                id_conn,
                pub_conn,
                kp.as_ref(),
                pepper.as_deref(),
                &acc,
                &tid,
                &epk,
                epoch_day,
                scope.as_deref(),
            )
        }))
    }

    fn create_temporary_stay<'a>(
        &'a self,
        account_id: &'a str,
        territory_id: &'a str,
        stay_reason: &'a str,
        cep: Option<&'a str>,
        duration_days: i64,
    ) -> BoxFuture<'a, StoreResult<TemporaryStayOut>> {
        let aid = account_id.to_owned();
        let tid = territory_id.to_owned();
        let reason = stay_reason.to_owned();
        let cep_opt = cep.map(str::to_owned);
        let key = self.identity_at_rest_key;
        Box::pin(self.run_dual_write(move |id_conn, pub_conn| {
            create_temporary_stay_with_at_rest_key(
                id_conn,
                pub_conn,
                &aid,
                &tid,
                &reason,
                cep_opt.as_deref(),
                duration_days,
                key.as_ref(),
            )
        }))
    }

    fn cancel_temporary_stay<'a>(
        &'a self,
        account_id: &'a str,
        stay_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<bool>> {
        let aid = account_id.to_owned();
        let sid = stay_id.to_owned();
        Box::pin(self.run_id_write(move |id_conn| cancel_temporary_stay(id_conn, &aid, &sid)))
    }

    fn create_govbr_oauth_state<'a>(
        &'a self,
        return_to: &'a str,
    ) -> BoxFuture<'a, StoreResult<GovBrOAuthState>> {
        let rt = return_to.to_owned();
        Box::pin(self.run_id_write(move |id_conn| create_govbr_oauth_state(id_conn, &rt)))
    }

    fn consume_govbr_oauth_state<'a>(
        &'a self,
        state: &'a str,
    ) -> BoxFuture<'a, StoreResult<(String, String, String)>> {
        let st = state.to_owned();
        Box::pin(self.run_id_write(move |id_conn| consume_govbr_oauth_state(id_conn, &st)))
    }

    fn resolve_or_prepare_govbr_login<'a>(
        &'a self,
        claims: GovBrClaimsInput,
        secret_salt: &'a str,
    ) -> BoxFuture<'a, StoreResult<GovBrLoginOutcome>> {
        let salt = secret_salt.to_owned();
        let key = self.identity_at_rest_key;
        Box::pin(self.run_id_write(move |id_conn| {
            let outcome = resolve_or_prepare_govbr_login(id_conn, claims, &salt)?;
            match outcome {
                GovBrLoginOutcome::Authenticated(mut acc) => {
                    if let Some(ref k) = key {
                        encrypt_citizen_account_pii_in_sqlite(id_conn, &acc.id, k)?;
                    }
                    decrypt_citizen_account_pii(&mut acc, key.as_ref())?;
                    Ok(GovBrLoginOutcome::Authenticated(acc))
                }
                other => Ok(other),
            }
        }))
    }

    fn get_govbr_pending_signup_preview<'a>(
        &'a self,
        pending_token: &'a str,
    ) -> BoxFuture<'a, StoreResult<Value>> {
        let tok = pending_token.to_owned();
        Box::pin(self.run_id_read(move |id_conn| get_govbr_pending_signup_preview(id_conn, &tok)))
    }

    fn complete_govbr_registration<'a>(
        &'a self,
        input: CompleteGovBrRegistrationInput,
        secret_salt: &'a str,
    ) -> BoxFuture<'a, StoreResult<(CitizenAccount, String, String)>> {
        let salt = secret_salt.to_owned();
        let key = self.identity_at_rest_key;
        Box::pin(self.run_dual_write(move |id_conn, pub_conn| {
            let (mut acc, tok, exp) =
                complete_govbr_registration(id_conn, pub_conn, input, &salt)?;
            if let Some(ref k) = key {
                encrypt_citizen_account_pii_in_sqlite(id_conn, &acc.id, k)?;
            }
            decrypt_citizen_account_pii(&mut acc, key.as_ref())?;
            Ok((acc, tok, exp))
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::init_schema;
    use crate::ports::LedgerStorePort;

    fn unique_tmp_dir(label: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "capiba_sqlite_pool_{label}_{}_{nanos}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir tmp");
        dir
    }

    #[tokio::test]
    async fn sqlite_civic_store_reuses_pooled_connections_and_serializes_writes() {
        let dir = unique_tmp_dir("reuse");
        let db_path = dir.join("civic.db");
        {
            let conn = open_connection(&db_path).expect("open");
            init_schema(&conn).expect("init_schema");
        }

        let store = SqliteCivicStore::new(db_path, false);

        let mut write_futs = Vec::new();
        for idx in 0..8_usize {
            let s = store.clone();
            write_futs.push(tokio::spawn(async move {
                s.append_event("pool_test_ev", "br-pe-recife", &json!({ "idx": idx }), None)
                    .await
            }));
        }
        for handle in write_futs {
            handle.await.expect("join write").expect("append_event");
        }

        let mut read_futs = Vec::new();
        for _ in 0..8_usize {
            let s = store.clone();
            read_futs.push(tokio::spawn(async move { s.verify_full_chain().await }));
        }
        for handle in read_futs {
            let ver = handle.await.expect("join read").expect("verify_full_chain");
            assert!(ver.valid);
            assert_eq!(ver.checked_entries, 8);
        }

        assert!(store.read_pool.idle_len() >= 1);
        assert!(store.write_gate.lock().await.is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sqlite_civic_store_detects_replaced_db_file_inode() {
        let dir = unique_tmp_dir("inode");
        let db1 = dir.join("civic.db");
        {
            let conn = open_connection(&db1).expect("open db1");
            init_schema(&conn).expect("init db1");
            append_event(&conn, "db1_marker", "br-pe-recife", &json!({ "db": 1 }), None)
                .expect("append db1");
        }

        let store = SqliteCivicStore::new(db1.clone(), false);
        let ver1 = store.verify_full_chain().await.expect("verify db1");
        assert_eq!(ver1.checked_entries, 1);
        assert!(store.read_pool.idle_len() >= 1);

        let db2 = dir.join("civic_replacement.db");
        {
            let conn = open_connection(&db2).expect("open db2");
            init_schema(&conn).expect("init db2");
            append_event(&conn, "db2_marker_a", "br-pe-recife", &json!({ "db": 2 }), None)
                .expect("append db2 a");
            append_event(&conn, "db2_marker_b", "br-pe-recife", &json!({ "db": 2 }), None)
                .expect("append db2 b");
        }
        std::fs::rename(&db2, &db1).expect("atomic replace db1");

        let ver2 = store.verify_full_chain().await.expect("verify replaced db");
        assert_eq!(ver2.checked_entries, 2);

        store
            .append_event("db2_marker_c", "br-pe-recife", &json!({ "db": 2 }), None)
            .await
            .expect("write on replaced db");
        let ver3 = store.verify_full_chain().await.expect("verify after write");
        assert_eq!(ver3.checked_entries, 3);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn sqlite_civic_store_recovers_from_uncommitted_transaction_error() {
        let dir = unique_tmp_dir("rollback");
        let db_path = dir.join("civic.db");
        {
            let conn = open_connection(&db_path).expect("open");
            init_schema(&conn).expect("init_schema");
        }

        let store = SqliteCivicStore::new(db_path, false);

        let err = store
            .run_write(|conn| {
                conn.execute_batch("BEGIN IMMEDIATE;")?;
                conn.execute(
                    "INSERT INTO territories (id, parent_id, level, name, created_at)
                     VALUES ('ghost-tx-test', NULL, 'municipality', 'Ghost', '2026-01-01T00:00:00Z')",
                    params![],
                )?;
                Err::<(), _>(StoreError::BadRequest(String::from("simulated failure mid-tx")))
            })
            .await
            .expect_err("expected simulated error");
        assert!(matches!(err, StoreError::BadRequest(_)));

        let autocommit = store
            .run_write(|conn| Ok(conn.is_autocommit()))
            .await
            .expect("follow-up write");
        assert!(autocommit);

        let ghost_exists = store
            .run_read(|conn| {
                let exists: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM territories WHERE id = 'ghost-tx-test'",
                    params![],
                    |row| row.get(0),
                )?;
                Ok(exists)
            })
            .await
            .expect("read ghost check");
        assert_eq!(ghost_exists, 0);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
