#![forbid(unsafe_code)]

//! Camada de sincronização S2 entre nós Capiba: emissão assinada no outbox SQLite,
//! pull periódico (`GET /api/federation/events`) e push urgente via `StoreCarryQueue` (DTN).

use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use capiba_core::sha256::sha256_hex;
use capiba_federation::LockFreeMetrics;
use capiba_stoch::crdt::{StoreCarryBundle, StoreCarryQueue};
use capiba_store::db::{Connection, open_connection};
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::federation_sync_repo::{
    FederationOutboxEvent, NewOutboxEvent, TrustedPeerKey, advance_peer_cursor,
    apply_federated_event, build_signal_sync_payload, enqueue_outbox_event, fetch_outbox_since,
    get_peer_cursor, list_federation_peers, trusted_peer_keys_from_db,
};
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

#[derive(Debug, Deserialize)]
struct RemoteEventsPullResp {
    #[serde(default)]
    events: Vec<FederationOutboxEvent>,
}

#[derive(Debug, Serialize)]
struct RemoteEventsPushReq {
    events: Vec<FederationOutboxEvent>,
}

#[derive(Debug, Default, Clone)]
pub struct S2SyncCycleStats {
    pub pulled_events: usize,
    pub pushed_events: usize,
    pub equivocations_detected: usize,
}

/// Executa um ciclo completo de pull S2 de pares configurados e push urgente via `StoreCarryQueue`.
pub async fn run_s2_sync_cycle(
    db_path: &Path,
    node_id: &str,
    ed_seed: [u8; 32],
    mtls_cfg: &MtlsConfig,
    metrics: &Arc<LockFreeMetrics>,
    dtn_queue: &mut StoreCarryQueue<FederationOutboxEvent>,
) -> StoreResult<S2SyncCycleStats> {
    let db_path_pull = db_path.to_path_buf();
    let (peers, trusted_keys, outbox_events) = tokio::task::spawn_blocking(move || {
        let conn = open_connection(&db_path_pull)?;
        let peers = list_federation_peers(&conn)?;
        let trusted = trusted_peer_keys_from_db(&conn)?;
        let outbox = fetch_outbox_since(&conn, 0, 128)?;
        Ok::<_, StoreError>((peers, trusted, outbox))
    })
    .await
    .map_err(|e| StoreError::BadRequest(format!("Erro de tarefa S2 sync: {e}")))??;

    let _ = ed_seed; // reservado para assinaturas de handshake futuro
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

    if active_peers.is_empty() {
        return Ok(S2SyncCycleStats::default());
    }

    let client = build_federation_http_client(mtls_cfg)?;
    let now_epoch = now_epoch_secs();
    for ev in outbox_events {
        if ev.urgent {
            let _ = dtn_queue.enqueue(
                StoreCarryBundle {
                    payload: ev,
                    expiry_epoch: now_epoch.saturating_add(3600),
                    urgent: true,
                },
                now_epoch,
            );
        }
    }

    let mut stats = S2SyncCycleStats::default();
    let mut healthy_count: u64 = 0;

    // 1. Pull incremental de cada par ativo
    for peer in &active_peers {
        let db_clone = db_path.to_path_buf();
        let peer_id = peer.node_id.clone();
        let since_seq = tokio::task::spawn_blocking(move || {
            let conn = open_connection(&db_clone)?;
            get_peer_cursor(&conn, &peer_id)
        })
        .await
        .map_err(|e| StoreError::BadRequest(format!("Erro cursor S2: {e}")))??;

        let url = format!(
            "{}/api/federation/events?since_seq={}&limit=200",
            peer.base_url.trim_end_matches('/'),
            since_seq
        );
        let Ok(resp) = client.get(&url).send().await else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        healthy_count = healthy_count.saturating_add(1);
        let Ok(body) = resp.json::<RemoteEventsPullResp>().await else {
            continue;
        };
        if body.events.is_empty() {
            continue;
        }

        let db_apply = db_path.to_path_buf();
        let trusted_clone: Vec<TrustedPeerKey> = trusted_keys.clone();
        let peer_id_apply = peer.node_id.clone();
        let (applied, eqs) = tokio::task::spawn_blocking(move || -> StoreResult<(usize, usize)> {
            let conn = open_connection(&db_apply)?;
            let mut applied_cnt = 0usize;
            let mut eq_cnt = 0usize;
            for ev in &body.events {
                let outcome = apply_federated_event(&conn, ev, &trusted_clone)?;
                if outcome.applied {
                    applied_cnt += 1;
                }
                if outcome.equivocation_detected {
                    eq_cnt += 1;
                }
                let _ = advance_peer_cursor(&conn, &peer_id_apply, ev.seq)?;
            }
            Ok((applied_cnt, eq_cnt))
        })
        .await
        .map_err(|e| StoreError::BadRequest(format!("Erro aplicação S2: {e}")))??;
        stats.pulled_events += applied;
        stats.equivocations_detected += eqs;
    }

    metrics
        .anchors_active
        .store(healthy_count, std::sync::atomic::Ordering::Relaxed);

    // 2. Push urgente da fila DTN StoreCarryQueue
    let mut batch = Vec::new();
    while let Some(bundle) = dtn_queue.pop_ready(now_epoch) {
        batch.push(bundle.payload);
        if batch.len() >= 32 {
            break;
        }
    }
    if !batch.is_empty() {
        let req_payload = RemoteEventsPushReq {
            events: batch.clone(),
        };
        for peer in &active_peers {
            let url = format!(
                "{}/api/federation/events/push",
                peer.base_url.trim_end_matches('/')
            );
            if let Ok(resp) = client.post(&url).json(&req_payload).send().await
                && resp.status().is_success()
            {
                stats.pushed_events += batch.len();
            }
        }
    }

    Ok(stats)
}
