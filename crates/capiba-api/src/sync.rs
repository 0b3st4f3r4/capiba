#![forbid(unsafe_code)]

//! S2 synchronization layer between Capiba nodes: signed emission to dual-SQL outbox (SQLite/Postgres),
//! periodic pull (`GET /api/federation/events`), and urgent push via `StoreCarryQueue` (DTN).

use std::collections::{HashMap, HashSet};
#[cfg(feature = "sqlite")]
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use capiba_core::sha256::sha256_hex;
use capiba_federation::LockFreeMetrics;
use capiba_stoch::crdt::{CrdtError, StoreCarryBundle, StoreCarryQueue};
#[cfg(feature = "sqlite")]
use capiba_store::db::Connection;
use capiba_store::error::{StoreError, StoreResult};
#[cfg(feature = "sqlite")]
use capiba_store::federation_sync_repo::{
    advance_peer_cursor, apply_federated_event, build_signal_sync_payload, enqueue_outbox_event,
    trusted_peer_keys_from_db,
};
use capiba_store::federation_sync_repo::{
    FederationOutboxEvent, FederationPeerRow, NewOutboxEvent, TrustedPeerKey,
};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::ports::CivicOltpStore;
#[cfg(feature = "postgres")]
use capiba_store::ports::FederationStorePort;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::mtls::{MtlsConfig, build_federation_http_client};

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(feature = "sqlite")]
#[allow(clippy::too_many_arguments)]
pub fn emit_outbox_event(
    conn: &Connection,
    origin_node_id: &str,
    ed_seed: &[u8; 32],
    event_type: &str,
    entity_id: &str,
    natural_key: &str,
    payload: &Value,
    urgent: bool,
) -> StoreResult<FederationOutboxEvent> {
    let signing_key = SigningKey::from_bytes(ed_seed);
    enqueue_outbox_event(
        conn,
        &NewOutboxEvent {
            origin_node_id: origin_node_id.to_owned(),
            event_id: None,
            event_type: event_type.to_owned(),
            entity_id: entity_id.to_owned(),
            natural_key: natural_key.to_owned(),
            payload_json: payload.to_string(),
            actor_proof_json: None,
            urgent,
            created_at: None,
        },
        Some(&signing_key),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn emit_outbox_event_db(
    db: &CivicSqlDb,
    origin_node_id: &str,
    ed_seed: &[u8; 32],
    event_type: &str,
    entity_id: &str,
    natural_key: &str,
    payload: &Value,
    urgent: bool,
) -> StoreResult<FederationOutboxEvent> {
    if !db.is_postgres() {
        #[cfg(feature = "sqlite")]
        {
            return db.with_sqlite_conn(|conn| {
                emit_outbox_event(
                    conn,
                    origin_node_id,
                    ed_seed,
                    event_type,
                    entity_id,
                    natural_key,
                    payload,
                    urgent,
                )
            });
        }
        #[cfg(not(feature = "sqlite"))]
        {
            return Err(StoreError::BadRequest(String::from(
                "Backend SQLite indisponível sem a feature 'sqlite'.",
            )));
        }
    }
    #[cfg(feature = "postgres")]
    {
        let input = NewOutboxEvent {
            origin_node_id: origin_node_id.to_owned(),
            event_id: None,
            event_type: event_type.to_owned(),
            entity_id: entity_id.to_owned(),
            natural_key: natural_key.to_owned(),
            payload_json: payload.to_string(),
            actor_proof_json: None,
            urgent,
            created_at: None,
        };
        let sk = SigningKey::from_bytes(ed_seed);
        db.run_pg_blocking(move |store| {
            Box::pin(async move { store.enqueue_outbox_event(&input, Some(&sk)).await })
        })
    }
    #[cfg(not(feature = "postgres"))]
    {
        unreachable!("is_postgres() só é verdadeiro com feature postgres habilitada")
    }
}

#[cfg(feature = "sqlite")]
pub fn emit_signal_outbox_event(
    conn: &Connection,
    origin_node_id: &str,
    ed_seed: &[u8; 32],
    signal_id: &str,
    urgent: bool,
) -> StoreResult<FederationOutboxEvent> {
    let payload = build_signal_sync_payload(conn, signal_id)?;
    emit_outbox_event(
        conn,
        origin_node_id,
        ed_seed,
        "algedonic_signals",
        signal_id,
        signal_id,
        &payload,
        urgent,
    )
}

pub fn emit_signal_outbox_event_db(
    db: &CivicSqlDb,
    origin_node_id: &str,
    ed_seed: &[u8; 32],
    signal_id: &str,
    urgent: bool,
) -> StoreResult<FederationOutboxEvent> {
    if !db.is_postgres() {
        #[cfg(feature = "sqlite")]
        {
            return db.with_sqlite_conn(|conn| {
                emit_signal_outbox_event(conn, origin_node_id, ed_seed, signal_id, urgent)
            });
        }
        #[cfg(not(feature = "sqlite"))]
        {
            return Err(StoreError::BadRequest(String::from(
                "Backend SQLite indisponível sem a feature 'sqlite'.",
            )));
        }
    }
    #[cfg(feature = "postgres")]
    {
        let sid = signal_id.to_owned();
        let node_id = origin_node_id.to_owned();
        let sk = SigningKey::from_bytes(ed_seed);
        db.run_pg_blocking(move |store| {
            Box::pin(async move {
                let payload = store.build_signal_sync_payload(&sid).await?;
                let input = NewOutboxEvent {
                    origin_node_id: node_id,
                    event_id: None,
                    event_type: String::from("algedonic_signals"),
                    entity_id: sid.clone(),
                    natural_key: sid,
                    payload_json: payload.to_string(),
                    actor_proof_json: None,
                    urgent,
                    created_at: None,
                };
                store.enqueue_outbox_event(&input, Some(&sk)).await
            })
        })
    }
    #[cfg(not(feature = "postgres"))]
    {
        unreachable!("is_postgres() só é verdadeiro com feature postgres habilitada")
    }
}

#[cfg(feature = "sqlite")]
pub fn emit_consumed_capability_outbox_event(
    conn: &Connection,
    origin_node_id: &str,
    ed_seed: &[u8; 32],
    capability_id_hex: &str,
    expires_at: &str,
) -> StoreResult<FederationOutboxEvent> {
    emit_outbox_event(
        conn,
        origin_node_id,
        ed_seed,
        "consumed_capabilities",
        capability_id_hex,
        capability_id_hex,
        &json!({
            "capability_id": capability_id_hex,
            "expires_at": expires_at,
        }),
        false,
    )
}

pub fn emit_consumed_capability_outbox_event_db(
    db: &CivicSqlDb,
    origin_node_id: &str,
    ed_seed: &[u8; 32],
    capability_id_hex: &str,
    expires_at: &str,
) -> StoreResult<FederationOutboxEvent> {
    emit_outbox_event_db(
        db,
        origin_node_id,
        ed_seed,
        "consumed_capabilities",
        capability_id_hex,
        capability_id_hex,
        &json!({
            "capability_id": capability_id_hex,
            "expires_at": expires_at,
        }),
        false,
    )
}

#[cfg(feature = "sqlite")]
pub fn emit_capability_pair_for_pass(
    conn: &Connection,
    origin_node_id: &str,
    ed_seed: &[u8; 32],
    scope: &str,
    ephem_pk: &str,
    nonce_val: &str,
    expires_at: &str,
) -> StoreResult<()> {
    let cap_id = sha256_hex(format!("{scope}|{ephem_pk}|{nonce_val}").as_bytes());
    let _ = emit_consumed_capability_outbox_event(
        conn,
        origin_node_id,
        ed_seed,
        &cap_id,
        expires_at,
    )?;
    Ok(())
}

pub fn emit_capability_pair_for_pass_db(
    db: &CivicSqlDb,
    origin_node_id: &str,
    ed_seed: &[u8; 32],
    scope: &str,
    ephem_pk: &str,
    nonce_val: &str,
    expires_at: &str,
) -> StoreResult<()> {
    let cap_id = sha256_hex(format!("{scope}|{ephem_pk}|{nonce_val}").as_bytes());
    let _ = emit_consumed_capability_outbox_event_db(
        db,
        origin_node_id,
        ed_seed,
        &cap_id,
        expires_at,
    )?;
    Ok(())
}

#[derive(Debug, Deserialize)]
struct RemoteEventsPullResp {
    #[serde(default)]
    events: Vec<FederationOutboxEvent>,
}

#[derive(Debug, Serialize)]
struct RemoteEventsPushReq {
    events: Vec<FederationOutboxEvent>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PeerConcentrationAlert {
    pub dominant_host: String,
    pub peers_on_host: usize,
    pub total_active_peers: usize,
    pub share_ppm: i64,
}

#[derive(Debug, Default, Clone)]
pub struct S2SyncCycleStats {
    pub pulled_events: usize,
    pub pushed_events: usize,
    pub equivocations_detected: usize,
    pub total_active_peers: usize,
    pub healthy_peers: usize,
    pub unreachable_peers_ratio_ppm: i64,
    pub throttled_by_solar: bool,
    pub peer_concentration_alert: Option<PeerConcentrationAlert>,
}

fn extract_peer_host(base_url: &str) -> Option<String> {
    let trimmed = base_url.trim();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let authority = without_scheme.split('/').next()?.trim();
    if authority.is_empty() {
        return None;
    }
    let host = if authority.starts_with('[') {
        authority.split(']').next()?.trim_start_matches('[')
    } else {
        authority.split(':').next()?
    };
    let clean = host.trim().to_ascii_lowercase();
    (!clean.is_empty()).then_some(clean)
}

/// Detects concentration of multiple federated peers on the same domain/provider (`DEC-020`)
/// to warn on single-point-of-failure/FROST risk without triggering blind `AlgedonicHalt` over local DNS.
pub fn compute_peer_host_concentration_alert(
    peers: &[FederationPeerRow],
) -> Option<PeerConcentrationAlert> {
    let total = peers.len();
    if total < 3 {
        return None;
    }
    let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for p in peers {
        if let Some(host) = extract_peer_host(&p.base_url) {
            *counts.entry(host).or_insert(0) += 1;
        }
    }
    let (dominant_host, peers_on_host) = counts.into_iter().max_by_key(|(_, c)| *c)?;
    let share_ppm = i64::try_from((peers_on_host as u128 * 1_000_000) / (total as u128))
        .unwrap_or(1_000_000);
    if peers_on_host >= 3 && share_ppm >= 666_666 {
        Some(PeerConcentrationAlert {
            dominant_host,
            peers_on_host,
            total_active_peers: total,
            share_ppm,
        })
    } else {
        None
    }
}

const URGENT_OUTBOX_CURSOR_KEY: &str = "__local_dtn_urgent_outbox__";

/// Loads trusted peers and pending fast-path DTN batch (`urgent = 1`).
/// Non-urgent events are delivered to peers by the incremental pull cycle
/// (`GET /api/federation/events?since_seq=...` via `federation_peer_cursors`),
/// keeping `StoreCarryQueue` dedicated to urgent algedonic priority.
async fn load_peers_and_outbox(
    db: &CivicSqlDb,
    urgent_since_seq: i64,
) -> StoreResult<(
    Vec<FederationPeerRow>,
    Vec<TrustedPeerKey>,
    Vec<FederationOutboxEvent>,
)> {
    let peer_rows = db
        .query_rows_async(
            "SELECT node_id, base_url, role, ed25519_pubkey_hex, mtls_fingerprint, status, last_seen_at
             FROM federation_peers
             ORDER BY node_id ASC",
            &[],
        )
        .await?;
    let mut peers = Vec::with_capacity(peer_rows.len());
    let mut trusted = Vec::new();
    for r in &peer_rows {
        let node_id = r.get_string(0)?;
        let ed25519_pubkey_hex = r.get_string(3)?;
        let status = r.get_string(5)?;
        if status != "revoked" {
            trusted.push(TrustedPeerKey {
                node_id: node_id.clone(),
                ed25519_pubkey_hex: ed25519_pubkey_hex.clone(),
            });
        }
        peers.push(FederationPeerRow {
            node_id,
            base_url: r.get_string(1)?,
            role: r.get_string(2)?,
            ed25519_pubkey_hex,
            mtls_fingerprint: r.get_opt_string(4)?,
            status,
            last_seen_at: r.get_string(6)?,
        });
    }

    let outbox_rows = db
        .query_rows_async(
            "SELECT seq, origin_node_id, origin_seq, event_id, event_type, entity_id,
                    natural_key, payload_json, actor_proof_json, urgent, created_at, node_sig_hex
             FROM federation_outbox_events
             WHERE urgent = 1 AND seq > ?1
             ORDER BY seq ASC
             LIMIT ?2",
            &[SqlParam::Int(urgent_since_seq.max(0)), SqlParam::Int(128)],
        )
        .await?;
    let mut outbox = Vec::with_capacity(outbox_rows.len());
    for r in &outbox_rows {
        outbox.push(FederationOutboxEvent {
            seq: r.get_i64(0)?,
            origin_node_id: r.get_string(1)?,
            origin_seq: r.get_i64(2)?,
            event_id: r.get_string(3)?,
            event_type: r.get_string(4)?,
            entity_id: r.get_string(5)?,
            natural_key: r.get_string(6)?,
            payload_json: r.get_string(7)?,
            actor_proof_json: r.get_string(8)?,
            urgent: r.get_bool(9)?,
            created_at: r.get_string(10)?,
            node_sig_hex: r.get_string(11)?,
        });
    }
    Ok((peers, trusted, outbox))
}

async fn get_peer_cursor_db(db: &CivicSqlDb, peer_node_id: &str) -> StoreResult<i64> {
    let row = db
        .query_opt_async(
            "SELECT last_applied_seq FROM federation_peer_cursors WHERE peer_node_id = ?1",
            &[SqlParam::Text(peer_node_id.trim().to_owned())],
        )
        .await?;
    row.map(|r| r.get_i64(0)).transpose().map(|o| o.unwrap_or(0))
}

async fn advance_peer_cursor_db(
    db: &CivicSqlDb,
    peer_node_id: &str,
    applied_seq: i64,
) -> StoreResult<()> {
    let peer = peer_node_id.trim();
    if peer.is_empty() {
        return Ok(());
    }
    let now_str = utc_now_iso();
    db.execute_async(
        "INSERT INTO federation_peer_cursors (peer_node_id, last_applied_seq, updated_at)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(peer_node_id) DO UPDATE SET
            last_applied_seq = CASE
                WHEN federation_peer_cursors.last_applied_seq >= excluded.last_applied_seq
                THEN federation_peer_cursors.last_applied_seq
                ELSE excluded.last_applied_seq
            END,
            updated_at = excluded.updated_at",
        &[
            SqlParam::Text(peer.to_owned()),
            SqlParam::Int(applied_seq.max(0)),
            SqlParam::Text(now_str),
        ],
    )
    .await?;
    Ok(())
}

const MAX_DTN_PUSH_RETRIES: u32 = 6;
const MAX_DTN_BACKOFF_SECS: u64 = 300;

/// Retry and backoff state per `FederationOutboxEvent.seq` in the S2 DTN queue.
#[derive(Clone, Debug, Default)]
pub struct DtnRetryTracker {
    entries: HashMap<i64, (u32, u64)>,
}

impl DtnRetryTracker {
    #[must_use]
    pub fn failure_count(&self, seq: i64) -> u32 {
        self.entries.get(&seq).map(|(c, _)| *c).unwrap_or(0)
    }

    #[must_use]
    pub fn is_ready(&self, seq: i64, now_epoch: u64) -> bool {
        self.entries
            .get(&seq)
            .is_none_or(|(_, next_epoch)| now_epoch >= *next_epoch)
    }
}

/// Runs a full S2 pull and urgent DTN push cycle reusing a pre-built mTLS HTTP client
/// and applying retry budget + `dtn_shed_total`.
#[allow(clippy::too_many_arguments)]
pub async fn run_s2_sync_cycle_with_client_and_retries(
    db: &CivicSqlDb,
    oltp: Option<&dyn CivicOltpStore>,
    node_id: &str,
    ed_seed: [u8; 32],
    client: &reqwest::Client,
    metrics: &Arc<LockFreeMetrics>,
    dtn_queue: &mut StoreCarryQueue<FederationOutboxEvent>,
    mut retry_tracker: Option<&mut DtnRetryTracker>,
) -> StoreResult<S2SyncCycleStats> {
    let urgent_since_seq = get_peer_cursor_db(db, URGENT_OUTBOX_CURSOR_KEY).await?;
    #[cfg_attr(not(feature = "sqlite"), allow(unused_variables))]
    let (peers, trusted_keys, outbox_events) = load_peers_and_outbox(db, urgent_since_seq).await?;

    let _ = ed_seed; // reserved for future handshake signatures
    let active_peers: Vec<_> = peers
        .into_iter()
        .filter(|p| {
            p.node_id != node_id
                && p.status == "active"
                && !p.base_url.trim().is_empty()
                && (p.base_url.starts_with("http://") || p.base_url.starts_with("https://"))
        })
        .collect();

    metrics.anchors_configured.store(
        u64::try_from(active_peers.len()).unwrap_or(0),
        std::sync::atomic::Ordering::Relaxed,
    );

    let solar_kappa = metrics
        .solar_kappa_scale_millionths
        .load(std::sync::atomic::Ordering::Acquire);
    let pre_lvd_shutdown = solar_kappa == 0;
    let conserve_solar = !pre_lvd_shutdown && solar_kappa <= 350_000;
    let throttled_by_solar = pre_lvd_shutdown || conserve_solar;

    if active_peers.is_empty() {
        return Ok(S2SyncCycleStats {
            throttled_by_solar,
            ..S2SyncCycleStats::default()
        });
    }

    let now_epoch = now_epoch_secs();
    let mut queued_seqs: HashSet<i64> = dtn_queue.iter().map(|q| q.seq).collect();
    for ev in outbox_events {
        if ev.urgent && !queued_seqs.contains(&ev.seq) {
            let ev_seq = ev.seq;
            match dtn_queue.enqueue(
                StoreCarryBundle {
                    payload: ev,
                    expiry_epoch: now_epoch.saturating_add(3600),
                    urgent: true,
                },
                now_epoch,
            ) {
                Ok(()) => {
                    queued_seqs.insert(ev_seq);
                }
                Err(CrdtError::CapacityFull) => {
                    metrics
                        .dtn_shed_total
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                Err(_) => {}
            }
        }
    }

    let mut stats = S2SyncCycleStats {
        total_active_peers: active_peers.len(),
        throttled_by_solar,
        peer_concentration_alert: compute_peer_host_concentration_alert(&active_peers),
        ..S2SyncCycleStats::default()
    };
    let mut healthy_count: u64 = 0;
    let pull_limit: usize = if conserve_solar { 50 } else { 200 };
    let push_batch_cap: usize = if throttled_by_solar { 8 } else { 32 };

    // 1. Incremental pull from each active peer (paused during solar PreLvdShutdown to save power)
    if !pre_lvd_shutdown {
        let mut pull_targets: Vec<(usize, String)> = Vec::with_capacity(active_peers.len());
        for (peer_idx, peer) in active_peers.iter().enumerate() {
            let since_seq = get_peer_cursor_db(db, &peer.node_id).await?;
            let url = format!(
                "{}/api/federation/events?since_seq={}&limit={}",
                peer.base_url.trim_end_matches('/'),
                since_seq,
                pull_limit
            );
            pull_targets.push((peer_idx, url));
        }

        let sem = Arc::new(tokio::sync::Semaphore::new(8));
        let mut join_set: tokio::task::JoinSet<(usize, bool, Option<RemoteEventsPullResp>)> =
            tokio::task::JoinSet::new();
        for (peer_idx, url) in pull_targets {
            let sem_c = Arc::clone(&sem);
            let client_c = client.clone();
            join_set.spawn(async move {
                let Ok(_permit) = sem_c.acquire().await else {
                    return (peer_idx, false, None);
                };
                let Ok(resp) = client_c.get(&url).send().await else {
                    return (peer_idx, false, None);
                };
                if !resp.status().is_success() {
                    return (peer_idx, false, None);
                }
                let body = resp.json::<RemoteEventsPullResp>().await.ok();
                (peer_idx, true, body)
            });
        }

        let mut pull_results: Vec<(usize, bool, Option<RemoteEventsPullResp>)> =
            Vec::with_capacity(active_peers.len());
        while let Some(res) = join_set.join_next().await {
            if let Ok(item) = res {
                pull_results.push(item);
            }
        }
        pull_results.sort_by_key(|(idx, _, _)| *idx);

        for (peer_idx, is_healthy, body_opt) in pull_results {
            if !is_healthy {
                continue;
            }
            healthy_count = healthy_count.saturating_add(1);
            let Some(body) = body_opt else {
                continue;
            };
            if body.events.is_empty() {
                continue;
            }
            let peer = &active_peers[peer_idx];

            let max_pulled_seq = body.events.iter().map(|e| e.seq).max().unwrap_or(0);
            let (applied, eqs) = if let Some(store) = oltp {
                let batch = store.apply_federated_events_batch(&body.events).await?;
                advance_peer_cursor_db(db, &peer.node_id, max_pulled_seq).await?;
                (batch.applied_count, batch.equivocations_detected)
            } else if db.is_postgres() {
                #[cfg(feature = "postgres")]
                {
                    let pool = db.pg_pool().ok_or_else(|| {
                        StoreError::BadRequest(String::from("Pool Postgres ausente em CivicSqlDb"))
                    })?;
                    let pg_store = capiba_store::postgres_adapter::PostgresCivicStore::from_pool(
                        pool.clone(),
                        db.is_read_only(),
                    );
                    let batch = pg_store.apply_federated_events_batch(&body.events).await?;
                    advance_peer_cursor_db(db, &peer.node_id, max_pulled_seq).await?;
                    (batch.applied_count, batch.equivocations_detected)
                }
                #[cfg(not(feature = "postgres"))]
                {
                    unreachable!("is_postgres() só é verdadeiro com feature postgres habilitada")
                }
            } else {
                #[cfg(feature = "sqlite")]
                {
                    let db_apply = db.clone();
                    let trusted_clone = trusted_keys.clone();
                    let peer_id_apply = peer.node_id.clone();
                    let events = body.events;
                    tokio::task::spawn_blocking(move || -> StoreResult<(usize, usize)> {
                        db_apply.with_sqlite_conn(|conn| {
                            let trusted_fresh = if trusted_clone.is_empty() {
                                trusted_peer_keys_from_db(conn)?
                            } else {
                                trusted_clone
                            };
                            let mut applied_cnt = 0usize;
                            let mut eq_cnt = 0usize;
                            for ev in &events {
                                let outcome = apply_federated_event(conn, ev, &trusted_fresh)?;
                                if outcome.applied {
                                    applied_cnt += 1;
                                }
                                if outcome.equivocation_detected {
                                    eq_cnt += 1;
                                }
                                let _ = advance_peer_cursor(conn, &peer_id_apply, ev.seq)?;
                            }
                            Ok((applied_cnt, eq_cnt))
                        })
                    })
                    .await
                    .map_err(|e| StoreError::BadRequest(format!("Erro aplicação S2: {e}")))??
                }
                #[cfg(not(feature = "sqlite"))]
                {
                    return Err(StoreError::BadRequest(String::from(
                        "Backend SQLite indisponível sem a feature 'sqlite'.",
                    )));
                }
            };

            stats.pulled_events += applied;
            stats.equivocations_detected += eqs;
        }

        // Only update peer reachability telemetry when pull probing actually ran
        // (`Not probed != Unreachable`, Codd / `P1-4B2` — prevents false `s_epi = 0` collapse during `PreLvdShutdown`).
        metrics
            .anchors_active
            .store(healthy_count, std::sync::atomic::Ordering::Relaxed);
        let healthy_usize = usize::try_from(healthy_count).unwrap_or(active_peers.len());
        stats.healthy_peers = healthy_usize.min(active_peers.len());
        if !active_peers.is_empty() {
            let unreachable = active_peers.len().saturating_sub(stats.healthy_peers);
            stats.unreachable_peers_ratio_ppm = i64::try_from(
                (unreachable as u128 * 1_000_000) / (active_peers.len() as u128),
            )
            .unwrap_or(1_000_000);
        }
    }

    // 2. Urgent push from DTN StoreCarryQueue (reduced batch under solar constraint,
    // respecting backoff window and retry budget)
    let mut popped_bundles = Vec::new();
    let mut deferred_bundles = Vec::new();
    let max_scan = dtn_queue.len();
    for _ in 0..max_scan {
        if popped_bundles.len() >= push_batch_cap {
            break;
        }
        let Some(bundle) = dtn_queue.pop_ready(now_epoch) else {
            break;
        };
        let ready = retry_tracker
            .as_deref()
            .is_none_or(|rt| rt.is_ready(bundle.payload.seq, now_epoch));
        if ready {
            popped_bundles.push(bundle);
        } else {
            deferred_bundles.push(bundle);
        }
    }
    for bundle in deferred_bundles {
        if let Err(err) = dtn_queue.enqueue(bundle, now_epoch)
            && matches!(err, CrdtError::CapacityFull)
        {
            metrics
                .dtn_shed_total
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
    if !popped_bundles.is_empty() {
        let batch: Vec<FederationOutboxEvent> =
            popped_bundles.iter().map(|b| b.payload.clone()).collect();
        let batch_len = batch.len();
        let req_payload = RemoteEventsPushReq { events: batch };
        let mut delivered_to_any_peer = false;
        for peer in &active_peers {
            let url = format!(
                "{}/api/federation/events/push",
                peer.base_url.trim_end_matches('/')
            );
            if let Ok(resp) = client.post(&url).json(&req_payload).send().await
                && resp.status().is_success()
            {
                delivered_to_any_peer = true;
                stats.pushed_events += batch_len;
            }
        }
        // Advance urgent push cursor as soon as at least one active peer confirms receipt:
        // an isolated/unreachable peer does not block the urgent queue for healthy peers, and disconnected
        // peers recover all events via incremental pull on reconnect.
        if delivered_to_any_peer {
            let mut max_delivered_seq = 0_i64;
            for b in &popped_bundles {
                max_delivered_seq = max_delivered_seq.max(b.payload.seq);
                if let Some(rt) = retry_tracker.as_deref_mut() {
                    rt.entries.remove(&b.payload.seq);
                }
            }
            advance_peer_cursor_db(db, URGENT_OUTBOX_CURSOR_KEY, max_delivered_seq).await?;
        } else {
            let mut max_shed_seq: Option<i64> = None;
            for bundle in popped_bundles {
                let seq = bundle.payload.seq;
                if now_epoch >= bundle.expiry_epoch {
                    if let Some(rt) = retry_tracker.as_deref_mut() {
                        rt.entries.remove(&seq);
                    }
                    metrics
                        .dtn_shed_total
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    max_shed_seq = Some(max_shed_seq.map_or(seq, |m| m.max(seq)));
                    continue;
                }
                let exhausted = if let Some(rt) = retry_tracker.as_deref_mut() {
                    let count = rt.entries.get(&seq).map(|(c, _)| *c).unwrap_or(0) + 1;
                    if count >= MAX_DTN_PUSH_RETRIES {
                        rt.entries.remove(&seq);
                        true
                    } else {
                        let shift = count.saturating_sub(1).min(5);
                        let backoff_secs = (15_u64 << shift).min(MAX_DTN_BACKOFF_SECS);
                        rt.entries.insert(seq, (count, now_epoch.saturating_add(backoff_secs)));
                        false
                    }
                } else {
                    false
                };
                if exhausted {
                    metrics
                        .dtn_shed_total
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    max_shed_seq = Some(max_shed_seq.map_or(seq, |m| m.max(seq)));
                } else if let Err(err) = dtn_queue.enqueue(bundle, now_epoch)
                    && matches!(err, CrdtError::CapacityFull)
                {
                    metrics
                        .dtn_shed_total
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
            if let Some(shed_seq) = max_shed_seq {
                advance_peer_cursor_db(db, URGENT_OUTBOX_CURSOR_KEY, shed_seq).await?;
            }
        }
    }

    Ok(stats)
}

/// Wrapper reusing a pre-built `reqwest::Client` without explicit DTN backoff tracking.
pub async fn run_s2_sync_cycle_with_client(
    db: &CivicSqlDb,
    oltp: Option<&dyn CivicOltpStore>,
    node_id: &str,
    ed_seed: [u8; 32],
    client: &reqwest::Client,
    metrics: &Arc<LockFreeMetrics>,
    dtn_queue: &mut StoreCarryQueue<FederationOutboxEvent>,
) -> StoreResult<S2SyncCycleStats> {
    run_s2_sync_cycle_with_client_and_retries(
        db, oltp, node_id, ed_seed, client, metrics, dtn_queue, None,
    )
    .await
}

/// Runs a full S2 pull from configured peers and urgent push via `StoreCarryQueue`
/// on [`CivicSqlDb`] and (optionally) [`CivicOltpStore`].
pub async fn run_s2_sync_cycle_with_store(
    db: &CivicSqlDb,
    oltp: Option<&dyn CivicOltpStore>,
    node_id: &str,
    ed_seed: [u8; 32],
    mtls_cfg: &MtlsConfig,
    metrics: &Arc<LockFreeMetrics>,
    dtn_queue: &mut StoreCarryQueue<FederationOutboxEvent>,
) -> StoreResult<S2SyncCycleStats> {
    let client = build_federation_http_client(mtls_cfg)?;
    run_s2_sync_cycle_with_client_and_retries(
        db, oltp, node_id, ed_seed, &client, metrics, dtn_queue, None,
    )
    .await
}

/// Runs an S2 cycle using only [`CivicSqlDb`] (SQLite or PostgreSQL).
pub async fn run_s2_sync_cycle_db(
    db: &CivicSqlDb,
    node_id: &str,
    ed_seed: [u8; 32],
    mtls_cfg: &MtlsConfig,
    metrics: &Arc<LockFreeMetrics>,
    dtn_queue: &mut StoreCarryQueue<FederationOutboxEvent>,
) -> StoreResult<S2SyncCycleStats> {
    run_s2_sync_cycle_with_store(db, None, node_id, ed_seed, mtls_cfg, metrics, dtn_queue).await
}

/// File-path SQLite compatibility wrapper (`run_s2_sync_cycle`).
#[cfg(feature = "sqlite")]
pub async fn run_s2_sync_cycle(
    db_path: &Path,
    node_id: &str,
    ed_seed: [u8; 32],
    mtls_cfg: &MtlsConfig,
    metrics: &Arc<LockFreeMetrics>,
    dtn_queue: &mut StoreCarryQueue<FederationOutboxEvent>,
) -> StoreResult<S2SyncCycleStats> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    run_s2_sync_cycle_with_store(&db, None, node_id, ed_seed, mtls_cfg, metrics, dtn_queue).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_peer(id: &str, url: &str) -> FederationPeerRow {
        FederationPeerRow {
            node_id: String::from(id),
            base_url: String::from(url),
            role: String::from("guardian"),
            ed25519_pubkey_hex: String::new(),
            mtls_fingerprint: None,
            status: String::from("active"),
            last_seen_at: String::new(),
        }
    }

    #[test]
    fn detects_peer_host_concentration_without_false_positive_on_diverse_peers() {
        let diverse = vec![
            mk_peer("n1", "https://node1.pe.gov.br:8443"),
            mk_peer("n2", "https://node2.ba.gov.br:8443"),
            mk_peer("n3", "https://node3.ce.gov.br:8443"),
        ];
        assert!(compute_peer_host_concentration_alert(&diverse).is_none());

        let concentrated = vec![
            mk_peer("n1", "https://same-cloud.example.org:8001"),
            mk_peer("n2", "https://same-cloud.example.org:8002"),
            mk_peer("n3", "https://same-cloud.example.org:8003"),
        ];
        let alert = compute_peer_host_concentration_alert(&concentrated).expect("concentration");
        assert_eq!(alert.dominant_host, "same-cloud.example.org");
        assert_eq!(alert.peers_on_host, 3);
        assert_eq!(alert.share_ppm, 1_000_000);
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn dtn_s2_sync_avoids_starvation_after_150_non_urgent_and_preserves_queue_on_push_failure()
    {
        use axum::{Router, routing::{get, post}};
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::net::TcpListener;

        let tmp = std::env::temp_dir().join(format!("capiba_dtn_cursor_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let db_path = tmp.join("node.db");
        {
            let conn = capiba_store::db::open_connection(&db_path).expect("open sqlite");
            capiba_store::db::init_schema(&conn).expect("schema");
        }

        let db = CivicSqlDb::open_sqlite(&db_path).expect("civic sql db");
        let push_ok = Arc::new(AtomicBool::new(false));
        let push_ok_srv = Arc::clone(&push_ok);

        let app = Router::new()
            .route(
                "/api/federation/events",
                get(|| async { axum::Json(serde_json::json!({ "events": [] })) }),
            )
            .route(
                "/api/federation/events/push",
                post(move || {
                    let ok = push_ok_srv.load(Ordering::Relaxed);
                    async move {
                        if ok {
                            (
                                axum::http::StatusCode::OK,
                                axum::Json(serde_json::json!({ "applied_count": 2 })),
                            )
                        } else {
                            (
                                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                                axum::Json(serde_json::json!({ "detail": "down" })),
                            )
                        }
                    }
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        db.execute_async(
            "INSERT INTO federation_peers (node_id, base_url, role, ed25519_pubkey_hex, status, last_seen_at)
             VALUES (?1, ?2, 'guardian', ?3, 'active', ?4)",
            &[
                SqlParam::Text(String::from("peer-1")),
                SqlParam::Text(format!("http://{addr}")),
                SqlParam::Text(hex::encode([0x11_u8; 32])),
                SqlParam::Text(String::from("2026-01-01T00:00:00+00:00")),
            ],
        )
        .await
        .expect("insert peer");

        // Insert 150 non-urgent outbox rows (seq 1..=150) followed by 2 urgent rows (seq 151, 152).
        for i in 1..=152_i64 {
            let urgent = if i >= 151 { 1 } else { 0 };
            db.execute_async(
                "INSERT INTO federation_outbox_events (
                    origin_node_id, origin_seq, event_id, event_type, entity_id,
                    natural_key, payload_json, actor_proof_json, urgent, created_at, node_sig_hex
                 ) VALUES ('node-a', ?1, ?2, 'signal', ?3, ?4, '{}', '{}', ?5, '2026-01-01T00:00:00+00:00', '')",
                &[
                    SqlParam::Int(i),
                    SqlParam::Text(format!("ev-{i}")),
                    SqlParam::Text(format!("ent-{i}")),
                    SqlParam::Text(format!("nk-{i}")),
                    SqlParam::Int(urgent),
                ],
            )
            .await
            .expect("insert outbox");
        }

        let metrics = Arc::new(LockFreeMetrics::new());
        let mut dtn_queue: StoreCarryQueue<FederationOutboxEvent> =
            StoreCarryQueue::new(64, 48).expect("queue");

        // Cycle 1: peer fails HTTP push -> urgent rows seq 151 & 152 must NOT be lost!
        let stats_fail = run_s2_sync_cycle_db(
            &db,
            "node-a",
            [7_u8; 32],
            &MtlsConfig::default(),
            &metrics,
            &mut dtn_queue,
        )
        .await
        .expect("cycle 1");
        assert_eq!(stats_fail.pushed_events, 0);
        assert_eq!(dtn_queue.len(), 2, "failed push must re-enqueue both bundles");
        assert_eq!(
            get_peer_cursor_db(&db, URGENT_OUTBOX_CURSOR_KEY)
                .await
                .expect("cursor 1"),
            0,
            "cursor must not advance when all peers fail"
        );

        // Cycle 2: still failing -> must NOT duplicate seq 151/152 inside dtn_queue.
        let stats_fail_2 = run_s2_sync_cycle_db(
            &db,
            "node-a",
            [7_u8; 32],
            &MtlsConfig::default(),
            &metrics,
            &mut dtn_queue,
        )
        .await
        .expect("cycle 2");
        assert_eq!(stats_fail_2.pushed_events, 0);
        assert_eq!(
            dtn_queue.len(),
            2,
            "retry cycle must not duplicate already-queued urgent bundles"
        );

        // Cycle 3: peer recovers -> delivers both urgent rows and advances cursor to 152.
        push_ok.store(true, Ordering::Relaxed);
        let stats_ok = run_s2_sync_cycle_db(
            &db,
            "node-a",
            [7_u8; 32],
            &MtlsConfig::default(),
            &metrics,
            &mut dtn_queue,
        )
        .await
        .expect("cycle 3");
        assert_eq!(stats_ok.pushed_events, 2);
        assert_eq!(dtn_queue.len(), 0);
        assert_eq!(
            get_peer_cursor_db(&db, URGENT_OUTBOX_CURSOR_KEY)
                .await
                .expect("cursor 3"),
            152
        );

        // Cycle 4 (`CAP-47-4`): kappa=0 (PreLvdShutdown) marca throttled_by_solar=true e pula pull rotineiro,
        // preservando escoamento urgente na fila DTN.
        metrics
            .solar_kappa_scale_millionths
            .store(0, Ordering::Relaxed);
        db.execute(
            "INSERT INTO federation_outbox_events (
                origin_node_id, origin_seq, event_id, event_type, entity_id,
                natural_key, payload_json, actor_proof_json, urgent, created_at, node_sig_hex
             ) VALUES ('node-a', 153, 'ev-153', 'signal', 'ent-153', 'nk-153', '{}', '{}', 1, '2026-01-01T00:00:00+00:00', '')",
            &[],
        )
        .expect("insert outbox 153");
        let stats_solar = run_s2_sync_cycle_db(
            &db,
            "node-a",
            [7_u8; 32],
            &MtlsConfig::default(),
            &metrics,
            &mut dtn_queue,
        )
        .await
        .expect("cycle 4 solar pre-lvd");
        assert!(stats_solar.throttled_by_solar);
        assert_eq!(stats_solar.pulled_events, 0);
        assert_eq!(stats_solar.pushed_events, 1);
        assert_eq!(stats_solar.unreachable_peers_ratio_ppm, 0);
        assert_eq!(metrics.anchors_active.load(Ordering::Relaxed), 1);

        server_task.abort();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn s2_two_peer_pull_convergence_and_dtn_retry_budget_shed() {
        use axum::{Router, routing::{get, post}};
        use tokio::net::TcpListener;

        let tmp = std::env::temp_dir().join(format!("capiba_s2_conv_shed_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let db_path = tmp.join("node_a.db");
        {
            let conn = capiba_store::db::open_connection(&db_path).expect("open sqlite");
            capiba_store::db::init_schema(&conn).expect("schema");
        }
        let db = CivicSqlDb::open_sqlite(&db_path).expect("db");

        let peer_seed = [0x22_u8; 32];
        let peer_sk = SigningKey::from_bytes(&peer_seed);
        let peer_pk_hex = hex::encode(peer_sk.verifying_key().to_bytes());
        let peer_event_db_tmp = tmp.join("peer_b.db");
        let peer_ev = {
            let conn = capiba_store::db::open_connection(&peer_event_db_tmp).expect("peer db");
            capiba_store::db::init_schema(&conn).expect("peer schema");
            emit_outbox_event(
                &conn,
                "peer-b",
                &peer_seed,
                "municipality_activated",
                "br-pe-olinda",
                "nk-conv-1",
                &json!({"territory_id": "br-pe-olinda", "name": "Olinda"}),
                false,
            )
            .expect("peer outbox")
        };
        let peer_ev_clone = peer_ev.clone();

        let app = Router::new()
            .route(
                "/api/federation/events",
                get(move || {
                    let ev = peer_ev_clone.clone();
                    async move { axum::Json(serde_json::json!({ "events": [ev] })) }
                }),
            )
            .route(
                "/api/federation/events/push",
                post(|| async {
                    (
                        axum::http::StatusCode::SERVICE_UNAVAILABLE,
                        axum::Json(serde_json::json!({ "detail": "down" })),
                    )
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        db.execute_async(
            "INSERT INTO federation_peers (node_id, base_url, role, ed25519_pubkey_hex, status, last_seen_at)
             VALUES ('peer-b', ?1, 'guardian', ?2, 'active', '2026-01-01T00:00:00+00:00')",
            &[
                SqlParam::Text(format!("http://{addr}")),
                SqlParam::Text(peer_pk_hex),
            ],
        )
        .await
        .expect("insert peer");
        db.execute_async(
            "INSERT INTO federation_outbox_events (
                origin_node_id, origin_seq, event_id, event_type, entity_id,
                natural_key, payload_json, actor_proof_json, urgent, created_at, node_sig_hex
             ) VALUES ('node-a', 1, 'ev-urg-1', 'signal', 'ent-1', 'nk-1', '{}', '{}', 1, '2026-01-01T00:00:00+00:00', '')",
            &[],
        )
        .await
        .expect("insert urgent");

        let client = build_federation_http_client(&MtlsConfig::default()).expect("client");
        let metrics = Arc::new(LockFreeMetrics::new());
        let mut dtn_queue: StoreCarryQueue<FederationOutboxEvent> =
            StoreCarryQueue::new(16, 12).expect("queue");
        let mut tracker = DtnRetryTracker::default();

        // Fail 1 records failure_count == 1 and schedules backoff in tracker; pull fetches peer-b's event cursor!
        let st1 = run_s2_sync_cycle_with_client_and_retries(
            &db,
            None,
            "node-a",
            [7_u8; 32],
            &client,
            &metrics,
            &mut dtn_queue,
            Some(&mut tracker),
        )
        .await
        .expect("cycle 1");
        assert_eq!(st1.pulled_events, 1);
        assert_eq!(st1.equivocations_detected, 0);
        assert_eq!(get_peer_cursor_db(&db, "peer-b").await.expect("peer cursor"), peer_ev.seq);
        assert_eq!(tracker.failure_count(1), 1);

        // Expire retry window manually to drive budget exhaustion -> sheds bundle and increments dtn_shed_total.
        for _ in 1..MAX_DTN_PUSH_RETRIES {
            tracker.entries.insert(1, (tracker.failure_count(1), 0));
            let _ = run_s2_sync_cycle_with_client_and_retries(
                &db,
                None,
                "node-a",
                [7_u8; 32],
                &client,
                &metrics,
                &mut dtn_queue,
                Some(&mut tracker),
            )
            .await
            .expect("retry cycle");
        }
        assert_eq!(dtn_queue.len(), 0);
        assert_eq!(metrics.dtn_shed_total.load(std::sync::atomic::Ordering::Relaxed), 1);

        server_task.abort();
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
