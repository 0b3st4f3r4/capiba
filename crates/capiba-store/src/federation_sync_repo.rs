//! S2 federated sync repository: peer registry, signed event outbox,
//! per-peer cursors, and paraconsistent event-sourced merge (no destructive LWW).

use std::collections::BTreeMap;
#[cfg(feature = "sqlite")]
use std::collections::BTreeSet;

#[cfg(feature = "sqlite")]
use capiba_core::algedonia::{
    AlgedoniaConfig, compute_algedonic_score_x100, evaluate_next_trust_tier,
};
#[cfg(feature = "sqlite")]
use capiba_core::civic_stoch::{
    ExilePhase, RehabLattice, SignedWitness, WitnessOutcome, cross_witness_reconcile,
};
#[cfg(feature = "sqlite")]
use capiba_core::reputation::SCALE;
#[cfg(feature = "sqlite")]
use capiba_core::sha256::sha256;
use capiba_core::sha256::sha256_hex;
#[cfg(feature = "sqlite")]
use capiba_stoch::crdt::EquivocationCertificate;
#[cfg(feature = "sqlite")]
use ed25519_dalek::{Signer, SigningKey};
#[cfg(feature = "sqlite")]
use fips204::ml_dsa_65;
#[cfg(feature = "sqlite")]
use fips204::traits::{SerDes, Verifier as PqcVerifier};
#[cfg(feature = "sqlite")]
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
#[cfg(feature = "sqlite")]
use serde_json::json;
#[cfg(feature = "sqlite")]
use uuid::Uuid;

#[cfg(feature = "sqlite")]
use crate::algedonia_repo::{
    COMMUNITY_QUORUM_THRESHOLD, activate_escalation_stage, community_attestation_message,
    witness_issuer_bytes,
};
#[cfg(feature = "sqlite")]
use crate::capital_repo::persist_equivocation_certificate;
use crate::error::{StoreError, StoreResult};
use crate::ledger_repo::LedgerEntryOut;
#[cfg(feature = "sqlite")]
use crate::ledger_repo::{append_event, utc_now_iso};
use crate::pqc::verify_ed25519_strict_hex;
#[cfg(feature = "sqlite")]
use crate::territory_repo::{
    StoredRehabLogEntry, default_osc_rehab_policy, load_and_replay_rehab_lattice,
    persist_rehab_lattice,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FederationPeerRow {
    pub node_id: String,
    pub base_url: String,
    pub role: String,
    pub ed25519_pubkey_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtls_fingerprint: Option<String>,
    pub status: String,
    pub last_seen_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustedPeerKey {
    pub node_id: String,
    pub ed25519_pubkey_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FederationOutboxEvent {
    pub seq: i64,
    pub origin_node_id: String,
    pub origin_seq: i64,
    pub event_id: String,
    pub event_type: String,
    pub entity_id: String,
    pub natural_key: String,
    pub payload_json: String,
    pub actor_proof_json: String,
    pub urgent: bool,
    pub created_at: String,
    pub node_sig_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewOutboxEvent {
    pub origin_node_id: String,
    #[serde(default)]
    pub event_id: Option<String>,
    pub event_type: String,
    pub entity_id: String,
    pub natural_key: String,
    pub payload_json: String,
    #[serde(default)]
    pub actor_proof_json: Option<String>,
    #[serde(default)]
    pub urgent: bool,
    #[serde(default)]
    pub created_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyFederatedEventOutcome {
    pub event_id: String,
    pub applied: bool,
    pub equivocation_detected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_entry: Option<LedgerEntryOut>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederatedSignalRecord {
    pub id: String,
    pub protocol_code: String,
    pub territory_id: String,
    #[serde(default)]
    pub facility_id: Option<String>,
    pub policy_domain_code: String,
    pub demand_nature: String,
    pub federative_sphere: String,
    pub primary_authority_unit_id: String,
    pub current_escalation_stage: i64,
    pub severity: i64,
    pub summary: String,
    #[serde(default)]
    pub external_protocol_channel: Option<String>,
    #[serde(default)]
    pub external_protocol_code: Option<String>,
    #[serde(default = "default_location_verification_status")]
    pub location_verification_status: String,
    pub reporter_pseudonym_hash: String,
    #[serde(default)]
    pub reporter_pep_declared: bool,
    #[serde(default)]
    pub carcara_collected: bool,
    #[serde(default)]
    pub carcara_verbal_consent: bool,
    #[serde(default)]
    pub author_corroborate_nullifier: Option<String>,
    #[serde(default)]
    pub author_attest_nullifier: Option<String>,
    pub trust_tier: String,
    pub algedonic_score_x100: i64,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default)]
    pub sla_due_at: Option<String>,
}

fn default_location_verification_status() -> String {
    String::from("not_provided")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederatedCommunityOrgRecord {
    pub id: String,
    pub name: String,
    pub territory_id: String,
    #[serde(default = "default_org_type")]
    pub org_type: String,
    #[serde(default = "default_pending_status")]
    pub verification_status: String,
    #[serde(default)]
    pub public_key_pem: Option<String>,
    #[serde(default = "default_empty_json_obj")]
    pub contact_public_json: String,
    pub created_at: String,
}

fn default_org_type() -> String {
    String::from("associacao_comunitaria")
}

fn default_pending_status() -> String {
    String::from("pending")
}

fn default_empty_json_obj() -> String {
    String::from("{}")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederatedSignalTargetRecord {
    pub id: String,
    pub authority_unit_id: String,
    #[serde(default)]
    pub mandate_id: Option<String>,
    pub raci_role: String,
    pub activation_stage: i64,
    pub assignment_origin: String,
    #[serde(default)]
    pub added_by_org_id: Option<String>,
    #[serde(default)]
    pub justification: String,
    #[serde(default = "default_planned_status")]
    pub status: String,
    pub created_at: String,
    pub updated_at: String,
}

fn default_planned_status() -> String {
    String::from("planned")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederatedCorroborationRecord {
    pub corroborator_type: String,
    pub corroborator_ref_hash: String,
    #[serde(default)]
    pub community_org_id: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub actor_pep_declared: bool,
    #[serde(default)]
    pub action_nullifier: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederatedAuthorityEventRecord {
    pub id: String,
    pub authority_unit_id: String,
    #[serde(default)]
    pub community_org_id: Option<String>,
    pub event_kind: String,
    pub stage: i64,
    pub summary: String,
    #[serde(default)]
    pub evidence_hash: Option<String>,
    #[serde(default)]
    pub verified_by_authority: bool,
    #[serde(default)]
    pub response_kind: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederatedCommunityAttestationRecord {
    pub id: String,
    pub action_kind: String,
    #[serde(default)]
    pub contested_authority_id: Option<String>,
    pub actor_pubkey_hex: String,
    pub actor_signature_hex: String,
    pub summary: String,
    #[serde(default)]
    pub evidence_hash: Option<String>,
    #[serde(default)]
    pub actor_pep_declared: bool,
    #[serde(default)]
    pub action_nullifier: Option<String>,
    pub created_at: String,
}

pub(crate) fn resolve_federated_response_kind(
    raw: Option<&str>,
    event_kind: &str,
    evidence_hash: Option<&str>,
) -> &'static str {
    match raw.map(str::trim) {
        Some("protocol_only") => "protocol_only",
        Some("substantive_response") => "substantive_response",
        _ if event_kind == "authority_response"
            && evidence_hash
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none() =>
        {
            "protocol_only"
        }
        _ => "substantive_response",
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FederatedSignalPayload {
    #[serde(default)]
    pub signal: Option<FederatedSignalRecord>,
    #[serde(default)]
    pub community_orgs: Vec<FederatedCommunityOrgRecord>,
    #[serde(default)]
    pub targets: Vec<FederatedSignalTargetRecord>,
    #[serde(default)]
    pub corroborations: Vec<FederatedCorroborationRecord>,
    #[serde(default)]
    pub authority_events: Vec<FederatedAuthorityEventRecord>,
    #[serde(default)]
    pub community_attestations: Vec<FederatedCommunityAttestationRecord>,
}

pub(crate) fn normalize_ed25519_pubkey_hex(raw: &str) -> StoreResult<String> {
    let clean = raw.trim().to_ascii_lowercase();
    let bytes = hex::decode(&clean).map_err(|_| {
        StoreError::BadRequest(String::from("ed25519_pubkey_hex inválido (hex esperado)."))
    })?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        StoreError::BadRequest(String::from(
            "ed25519_pubkey_hex deve conter exatamente 32 bytes (64 hex).",
        ))
    })?;
    ed25519_dalek::VerifyingKey::from_bytes(&arr).map_err(|_| {
        StoreError::BadRequest(String::from("ed25519_pubkey_hex não é uma chave Ed25519 válida."))
    })?;
    Ok(clean)
}

pub(crate) fn normalize_mtls_fingerprint(raw: Option<&str>) -> Option<String> {
    raw.map(|s| s.trim().replace(':', "").to_ascii_lowercase())
        .filter(|s| !s.is_empty())
}

/// Performs a key-union JSON merge, preserving all existing keys in the target object.
pub fn merge_json_key_union(existing_json: &str, incoming_json: &str) -> String {
    let mut merged: BTreeMap<String, Value> = match serde_json::from_str::<Value>(existing_json) {
        Ok(Value::Object(map)) => map.into_iter().collect(),
        _ => BTreeMap::new(),
    };
    if let Ok(Value::Object(inc_map)) = serde_json::from_str::<Value>(incoming_json) {
        for (k, v) in inc_map {
            merged.entry(k).or_insert(v);
        }
    }
    let out: Map<String, Value> = merged.into_iter().collect();
    Value::Object(out).to_string()
}

/// Builds the canonical message signed by the originating node of an S2 event.
#[allow(clippy::too_many_arguments)]
pub fn federation_event_signing_message(
    origin_node_id: &str,
    origin_seq: i64,
    event_id: &str,
    event_type: &str,
    entity_id: &str,
    natural_key: &str,
    payload_json: &str,
    actor_proof_json: &str,
    urgent: bool,
    created_at: &str,
) -> Vec<u8> {
    let payload_sha = sha256_hex(payload_json.as_bytes());
    let proof_sha = sha256_hex(actor_proof_json.as_bytes());
    let urgent_bit = if urgent { 1 } else { 0 };
    format!(
        "capiba:fed-s2-event:v1|{origin_node_id}|{origin_seq}|{event_id}|{event_type}|{entity_id}|{natural_key}|{payload_sha}|{proof_sha}|{urgent_bit}|{created_at}"
    )
    .into_bytes()
}

#[cfg(feature = "sqlite")]
pub fn upsert_federation_peer(conn: &Connection, peer: &FederationPeerRow) -> StoreResult<()> {
    let node_id = peer.node_id.trim();
    let base_url = peer.base_url.trim();
    let role = peer.role.trim();
    let status = peer.status.trim();
    if node_id.is_empty() || base_url.is_empty() || role.is_empty() || status.is_empty() {
        return Err(StoreError::BadRequest(String::from(
            "node_id, base_url, role e status são obrigatórios em federation_peers.",
        )));
    }
    let pubkey_hex = normalize_ed25519_pubkey_hex(&peer.ed25519_pubkey_hex)?;
    let mtls_fp = normalize_mtls_fingerprint(peer.mtls_fingerprint.as_deref());
    let last_seen = if peer.last_seen_at.trim().is_empty() {
        utc_now_iso()
    } else {
        peer.last_seen_at.trim().to_owned()
    };

    conn.execute(
        "INSERT INTO federation_peers (
            node_id, base_url, role, ed25519_pubkey_hex, mtls_fingerprint, status, last_seen_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(node_id) DO UPDATE SET
            base_url = excluded.base_url,
            role = excluded.role,
            ed25519_pubkey_hex = excluded.ed25519_pubkey_hex,
            mtls_fingerprint = COALESCE(excluded.mtls_fingerprint, federation_peers.mtls_fingerprint),
            status = excluded.status,
            last_seen_at = excluded.last_seen_at",
        params![
            node_id,
            base_url,
            role,
            pubkey_hex,
            mtls_fp,
            status,
            last_seen
        ],
    )?;
    Ok(())
}

#[cfg(feature = "sqlite")]
pub fn list_federation_peers(conn: &Connection) -> StoreResult<Vec<FederationPeerRow>> {
    let mut stmt = conn.prepare(
        "SELECT node_id, base_url, role, ed25519_pubkey_hex, mtls_fingerprint, status, last_seen_at
         FROM federation_peers
         ORDER BY node_id ASC",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(FederationPeerRow {
                node_id: r.get(0)?,
                base_url: r.get(1)?,
                role: r.get(2)?,
                ed25519_pubkey_hex: r.get(3)?,
                mtls_fingerprint: r.get(4)?,
                status: r.get(5)?,
                last_seen_at: r.get(6)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

#[cfg(feature = "sqlite")]
pub fn trusted_peer_keys_from_db(conn: &Connection) -> StoreResult<Vec<TrustedPeerKey>> {
    let mut stmt = conn.prepare(
        "SELECT node_id, ed25519_pubkey_hex
         FROM federation_peers
         WHERE status != 'revoked'
         ORDER BY node_id ASC",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(TrustedPeerKey {
                node_id: r.get(0)?,
                ed25519_pubkey_hex: r.get(1)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

#[cfg(feature = "sqlite")]
pub fn enqueue_outbox_event(
    conn: &Connection,
    input: &NewOutboxEvent,
    node_signing_key: Option<&SigningKey>,
) -> StoreResult<FederationOutboxEvent> {
    let origin_node_id = input.origin_node_id.trim();
    let event_type = input.event_type.trim();
    let entity_id = input.entity_id.trim();
    let natural_key = input.natural_key.trim();
    if origin_node_id.is_empty()
        || event_type.is_empty()
        || entity_id.is_empty()
        || natural_key.is_empty()
    {
        return Err(StoreError::BadRequest(String::from(
            "origin_node_id, event_type, entity_id e natural_key são obrigatórios no outbox.",
        )));
    }

    let event_id = input
        .event_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    if let Some(existing) = conn
        .query_row(
            "SELECT seq, origin_node_id, origin_seq, event_id, event_type, entity_id,
                    natural_key, payload_json, actor_proof_json, urgent, created_at, node_sig_hex
             FROM federation_outbox_events
             WHERE event_id = ?1",
            [&event_id],
            row_to_outbox_event,
        )
        .optional()?
    {
        return Ok(existing);
    }

    let origin_seq: i64 = conn.query_row(
        "SELECT COALESCE(MAX(origin_seq), 0) + 1
         FROM federation_outbox_events
         WHERE origin_node_id = ?1",
        [origin_node_id],
        |r| r.get(0),
    )?;
    let created_at = input
        .created_at
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(utc_now_iso);
    let actor_proof_json = input
        .actor_proof_json
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| String::from("{}"));

    let node_sig_hex = if let Some(sk) = node_signing_key {
        let msg = federation_event_signing_message(
            origin_node_id,
            origin_seq,
            &event_id,
            event_type,
            entity_id,
            natural_key,
            &input.payload_json,
            &actor_proof_json,
            input.urgent,
            &created_at,
        );
        hex::encode(sk.sign(&msg).to_bytes())
    } else {
        String::new()
    };

    conn.execute(
        "INSERT INTO federation_outbox_events (
            origin_node_id, origin_seq, event_id, event_type, entity_id,
            natural_key, payload_json, actor_proof_json, urgent, created_at, node_sig_hex
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            origin_node_id,
            origin_seq,
            event_id,
            event_type,
            entity_id,
            natural_key,
            input.payload_json,
            actor_proof_json,
            if input.urgent { 1 } else { 0 },
            created_at,
            node_sig_hex
        ],
    )?;
    let seq = conn.last_insert_rowid();

    Ok(FederationOutboxEvent {
        seq,
        origin_node_id: String::from(origin_node_id),
        origin_seq,
        event_id,
        event_type: String::from(event_type),
        entity_id: String::from(entity_id),
        natural_key: String::from(natural_key),
        payload_json: input.payload_json.clone(),
        actor_proof_json,
        urgent: input.urgent,
        created_at,
        node_sig_hex,
    })
}

#[cfg(feature = "sqlite")]
fn row_to_outbox_event(r: &rusqlite::Row<'_>) -> rusqlite::Result<FederationOutboxEvent> {
    Ok(FederationOutboxEvent {
        seq: r.get(0)?,
        origin_node_id: r.get(1)?,
        origin_seq: r.get(2)?,
        event_id: r.get(3)?,
        event_type: r.get(4)?,
        entity_id: r.get(5)?,
        natural_key: r.get(6)?,
        payload_json: r.get(7)?,
        actor_proof_json: r.get(8)?,
        urgent: r.get::<_, i64>(9)? != 0,
        created_at: r.get(10)?,
        node_sig_hex: r.get(11)?,
    })
}

#[cfg(feature = "sqlite")]
pub fn fetch_outbox_since(
    conn: &Connection,
    since_seq: i64,
    limit: usize,
) -> StoreResult<Vec<FederationOutboxEvent>> {
    let clamped_limit = limit.clamp(1, 5_000) as i64;
    let mut stmt = conn.prepare(
        "SELECT seq, origin_node_id, origin_seq, event_id, event_type, entity_id,
                natural_key, payload_json, actor_proof_json, urgent, created_at, node_sig_hex
         FROM federation_outbox_events
         WHERE seq > ?1
         ORDER BY seq ASC
         LIMIT ?2",
    )?;
    let rows = stmt
        .query_map(params![since_seq, clamped_limit], row_to_outbox_event)?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

#[cfg(feature = "sqlite")]
pub fn get_peer_cursor(conn: &Connection, peer_node_id: &str) -> StoreResult<i64> {
    let seq: Option<i64> = conn
        .query_row(
            "SELECT last_applied_seq FROM federation_peer_cursors WHERE peer_node_id = ?1",
            [peer_node_id.trim()],
            |r| r.get(0),
        )
        .optional()?;
    Ok(seq.unwrap_or(0))
}

#[cfg(feature = "sqlite")]
pub fn advance_peer_cursor(
    conn: &Connection,
    peer_node_id: &str,
    applied_seq: i64,
) -> StoreResult<i64> {
    let peer = peer_node_id.trim();
    if peer.is_empty() {
        return Err(StoreError::BadRequest(String::from(
            "peer_node_id não pode ser vazio.",
        )));
    }
    let now_str = utc_now_iso();
    conn.execute(
        "INSERT INTO federation_peer_cursors (peer_node_id, last_applied_seq, updated_at)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(peer_node_id) DO UPDATE SET
            last_applied_seq = MAX(federation_peer_cursors.last_applied_seq, excluded.last_applied_seq),
            updated_at = excluded.updated_at",
        params![peer, applied_seq.max(0), now_str],
    )?;
    get_peer_cursor(conn, peer)
}

pub(crate) fn verify_federated_event_signature(
    event: &FederationOutboxEvent,
    trusted_peer_pks: &[TrustedPeerKey],
) -> StoreResult<()> {
    let Some(peer_key) = trusted_peer_pks
        .iter()
        .find(|p| p.node_id == event.origin_node_id)
    else {
        return Err(StoreError::Auth {
            status: 403,
            message: format!(
                "Nó originador '{}' não consta na lista de pares confiáveis.",
                event.origin_node_id
            ),
        });
    };
    let msg = federation_event_signing_message(
        &event.origin_node_id,
        event.origin_seq,
        &event.event_id,
        &event.event_type,
        &event.entity_id,
        &event.natural_key,
        &event.payload_json,
        &event.actor_proof_json,
        event.urgent,
        &event.created_at,
    );
    if !verify_ed25519_strict_hex(&peer_key.ed25519_pubkey_hex, &msg, &event.node_sig_hex) {
        return Err(StoreError::Auth {
            status: 401,
            message: format!(
                "Assinatura Ed25519 inválida para evento federado '{}' do nó '{}'.",
                event.event_id, event.origin_node_id
            ),
        });
    }
    Ok(())
}

/// Builds the full event-sourced payload of an algedonic signal for S2 replication.
#[cfg(feature = "sqlite")]
pub fn build_signal_sync_payload(conn: &Connection, signal_id: &str) -> StoreResult<Value> {
    let signal: Option<FederatedSignalRecord> = conn
        .query_row(
            "SELECT id, protocol_code, territory_id, facility_id, policy_domain_code,
                    demand_nature, federative_sphere, primary_authority_unit_id,
                    current_escalation_stage, severity, summary,
                    external_protocol_channel, external_protocol_code,
                    location_verification_status, reporter_pseudonym_hash, reporter_pep_declared,
                    carcara_collected, carcara_verbal_consent,
                    author_corroborate_nullifier, author_attest_nullifier,
                    trust_tier, algedonic_score_x100, created_at, updated_at, sla_due_at
             FROM algedonic_signals WHERE id = ?1",
            [signal_id],
            |r| {
                Ok(FederatedSignalRecord {
                    id: r.get(0)?,
                    protocol_code: r.get(1)?,
                    territory_id: r.get(2)?,
                    facility_id: r.get(3)?,
                    policy_domain_code: r.get(4)?,
                    demand_nature: r.get(5)?,
                    federative_sphere: r.get(6)?,
                    primary_authority_unit_id: r.get(7)?,
                    current_escalation_stage: r.get(8)?,
                    severity: r.get(9)?,
                    summary: r.get(10)?,
                    external_protocol_channel: r.get(11)?,
                    external_protocol_code: r.get(12)?,
                    location_verification_status: r.get(13)?,
                    reporter_pseudonym_hash: r.get(14)?,
                    reporter_pep_declared: r.get::<_, i64>(15)? != 0,
                    carcara_collected: r.get::<_, Option<i64>>(16)?.unwrap_or(0) != 0,
                    carcara_verbal_consent: r.get::<_, Option<i64>>(17)?.unwrap_or(0) != 0,
                    author_corroborate_nullifier: r.get(18)?,
                    author_attest_nullifier: r.get(19)?,
                    trust_tier: r.get(20)?,
                    algedonic_score_x100: r.get(21)?,
                    created_at: r.get(22)?,
                    updated_at: r.get(23)?,
                    sla_due_at: r.get(24)?,
                })
            },
        )
        .optional()?;

    let Some(signal) = signal else {
        return Err(StoreError::NotFound(format!(
            "Sinal inexistente: {signal_id}"
        )));
    };

    let mut t_stmt = conn.prepare(
        "SELECT id, authority_unit_id, mandate_id, raci_role, activation_stage,
                assignment_origin, added_by_org_id, justification, status, created_at, updated_at
         FROM signal_authority_targets
         WHERE signal_id = ?1
         ORDER BY activation_stage ASC, id ASC",
    )?;
    let targets = t_stmt
        .query_map([signal_id], |r| {
            Ok(FederatedSignalTargetRecord {
                id: r.get(0)?,
                authority_unit_id: r.get(1)?,
                mandate_id: r.get(2)?,
                raci_role: r.get(3)?,
                activation_stage: r.get(4)?,
                assignment_origin: r.get(5)?,
                added_by_org_id: r.get(6)?,
                justification: r.get(7)?,
                status: r.get(8)?,
                created_at: r.get(9)?,
                updated_at: r.get(10)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut c_stmt = conn.prepare(
        "SELECT corroborator_type, corroborator_ref_hash, community_org_id, note, actor_pep_declared, action_nullifier, created_at
         FROM signal_corroborations
         WHERE signal_id = ?1
         ORDER BY created_at ASC, id ASC",
    )?;
    let corroborations = c_stmt
        .query_map([signal_id], |r| {
            Ok(FederatedCorroborationRecord {
                corroborator_type: r.get(0)?,
                corroborator_ref_hash: r.get(1)?,
                community_org_id: r.get(2)?,
                note: r.get(3)?,
                actor_pep_declared: r.get::<_, i64>(4)? != 0,
                action_nullifier: r.get(5)?,
                created_at: r.get(6)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut e_stmt = conn.prepare(
        "SELECT id, authority_unit_id, community_org_id, event_kind, stage,
                summary, evidence_hash, verified_by_authority, response_kind, created_at
         FROM authority_events
         WHERE signal_id = ?1
         ORDER BY created_at ASC, id ASC",
    )?;
    let authority_events = e_stmt
        .query_map([signal_id], |r| {
            Ok(FederatedAuthorityEventRecord {
                id: r.get(0)?,
                authority_unit_id: r.get(1)?,
                community_org_id: r.get(2)?,
                event_kind: r.get(3)?,
                stage: r.get(4)?,
                summary: r.get(5)?,
                evidence_hash: r.get(6)?,
                verified_by_authority: r.get::<_, i64>(7)? != 0,
                response_kind: r.get(8)?,
                created_at: r.get(9)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut a_stmt = conn.prepare(
        "SELECT id, action_kind, contested_authority_id, actor_pubkey_hex,
                actor_signature_hex, summary, evidence_hash, actor_pep_declared, action_nullifier, created_at
         FROM signal_community_attestations
         WHERE signal_id = ?1
         ORDER BY created_at ASC, id ASC",
    )?;
    let community_attestations = a_stmt
        .query_map([signal_id], |r| {
            Ok(FederatedCommunityAttestationRecord {
                id: r.get(0)?,
                action_kind: r.get(1)?,
                contested_authority_id: r.get(2)?,
                actor_pubkey_hex: r.get(3)?,
                actor_signature_hex: r.get(4)?,
                summary: r.get(5)?,
                evidence_hash: r.get(6)?,
                actor_pep_declared: r.get::<_, i64>(7)? != 0,
                action_nullifier: r.get(8)?,
                created_at: r.get(9)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let payload = FederatedSignalPayload {
        signal: Some(signal),
        community_orgs: Vec::new(),
        targets,
        corroborations,
        authority_events,
        community_attestations,
    };
    serde_json::to_value(payload).map_err(StoreError::Serialization)
}

/// Applies a federated S2 event atomically, idempotently (`event_id`), and paraconsistently.
#[cfg(feature = "sqlite")]
pub fn apply_federated_event(
    conn: &Connection,
    event: &FederationOutboxEvent,
    trusted_peer_pks: &[TrustedPeerKey],
) -> StoreResult<ApplyFederatedEventOutcome> {
    verify_federated_event_signature(event, trusted_peer_pks)?;

    let sp_name = format!(
        "capiba_fed_apply_{}",
        sha256_hex(event.event_id.as_bytes())
            .chars()
            .take(12)
            .collect::<String>()
    );
    conn.execute_batch(&format!("SAVEPOINT {sp_name};"))?;

    let res = apply_federated_event_inner(conn, event);
    match res {
        Ok(outcome) => {
            conn.execute_batch(&format!("RELEASE SAVEPOINT {sp_name};"))?;
            Ok(outcome)
        }
        Err(err) => {
            let _ = conn.execute_batch(&format!(
                "ROLLBACK TO SAVEPOINT {sp_name}; RELEASE SAVEPOINT {sp_name};"
            ));
            Err(err)
        }
    }
}

#[cfg(feature = "sqlite")]
fn apply_federated_event_inner(
    conn: &Connection,
    event: &FederationOutboxEvent,
) -> StoreResult<ApplyFederatedEventOutcome> {
    let now_str = utc_now_iso();
    let inserted = conn.execute(
        "INSERT OR IGNORE INTO federation_applied_events (
            event_id, origin_node_id, origin_seq, event_type, entity_id, applied_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            event.event_id,
            event.origin_node_id,
            event.origin_seq,
            event.event_type,
            event.entity_id,
            now_str
        ],
    )?;

    if inserted == 0 {
        return Ok(ApplyFederatedEventOutcome {
            event_id: event.event_id.clone(),
            applied: false,
            equivocation_detected: false,
            ledger_entry: None,
            detail: String::from("Evento já aplicado anteriormente (idempotente por event_id)."),
        });
    }

    let payload: Value = serde_json::from_str(&event.payload_json)?;
    let mut equivocation_detected = false;
    let detail: String;

    match event.event_type.as_str() {
        "consumed_capabilities" => {
            let capability_id = payload
                .get("capability_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(event.entity_id.as_str());
            let expires_at = payload
                .get("expires_at")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&event.created_at);
            conn.execute(
                "INSERT OR IGNORE INTO consumed_capabilities (capability_id, expires_at)
                 VALUES (?1, ?2)",
                params![capability_id, expires_at],
            )?;
            detail = format!("Capacidade consumida '{capability_id}' aplicada (G-Set).");
        }
        "community_org_rehab_states" => {
            apply_rehab_state_event(conn, event, &payload, &now_str)?;
            detail = format!(
                "Estado CRDT RehabLattice aplicado para OSC '{}'.",
                event.entity_id
            );
        }
        "authority_official_channel_registered" => {
            apply_official_channel_event(conn, event, &payload)?;
            detail = format!(
                "Canal oficial mesclado por união de chaves JSON para autoridade '{}'.",
                event.entity_id
            );
        }
        "municipality_activated" => {
            apply_municipality_activated_event(conn, event, &payload, &now_str)?;
            detail = format!("Ativação municipal idempotente aplicada para '{}'.", event.entity_id);
        }
        "algedonic_signals" => {
            let (eq, msg) = apply_algedonic_signal_event(conn, event, &payload, &now_str)?;
            equivocation_detected = eq;
            detail = msg;
        }
        "fork_manifest" => {
            detail = verify_fork_manifest_payload(&payload)?;
        }
        "contestation_record" => {
            detail = verify_contestation_record_payload(&payload)?;
        }
        other => {
            return Err(StoreError::BadRequest(format!(
                "event_type federado não suportado: '{other}'."
            )));
        }
    }

    let ledger_entry = append_event(
        conn,
        "federated_event_ingested",
        &event.entity_id,
        &json!({
            "event_id": event.event_id,
            "origin_node_id": event.origin_node_id,
            "origin_seq": event.origin_seq,
            "event_type": event.event_type,
            "natural_key": event.natural_key,
            "node_sig_hex": event.node_sig_hex,
            "equivocation_detected": equivocation_detected,
        }),
        Some(&now_str),
    )?;

    Ok(ApplyFederatedEventOutcome {
        event_id: event.event_id.clone(),
        applied: true,
        equivocation_detected,
        ledger_entry: Some(ledger_entry),
        detail,
    })
}

pub(crate) fn decode_hex32_store(hex_str: &str, label: &str) -> StoreResult<[u8; 32]> {
    let bytes = hex::decode(hex_str.trim())
        .map_err(|_| StoreError::BadRequest(format!("{label} inválido (hex 32 bytes esperado).")))?;
    bytes
        .try_into()
        .map_err(|_| StoreError::BadRequest(format!("{label} deve ter exatamente 32 bytes.")))
}

#[cfg(feature = "sqlite")]
#[derive(Deserialize)]
struct FederatedForkManifestPayload {
    fork_id: String,
    target_id_hex: String,
    parent_merkle_root_hex: String,
    parent_custody_seq: u64,
    parent_custody_seal_hash_hex: String,
    epoch: u64,
    reason: String,
    delta_status_zero: bool,
    issuer_ed25519_public_key_hex: String,
    signature_hex: String,
    #[serde(default)]
    ml_dsa_65_public_key_hex: Option<String>,
    #[serde(default)]
    ml_dsa_65_signature_hex: Option<String>,
}

#[cfg(feature = "sqlite")]
fn verify_fork_manifest_payload(payload: &Value) -> StoreResult<String> {
    let m: FederatedForkManifestPayload = serde_json::from_value(payload.clone())?;
    if !m.delta_status_zero {
        return Err(StoreError::Auth {
            status: 403,
            message: String::from("ForkManifest exige delta_status_zero=true."),
        });
    }
    if m.fork_id.trim().is_empty() || m.reason.trim().is_empty() {
        return Err(StoreError::BadRequest(String::from(
            "ForkManifest exige fork_id e reason não vazios.",
        )));
    }
    let _ = decode_hex32_store(&m.target_id_hex, "target_id_hex")?;
    let _ = decode_hex32_store(&m.parent_merkle_root_hex, "parent_merkle_root_hex")?;
    let _ = decode_hex32_store(
        &m.parent_custody_seal_hash_hex,
        "parent_custody_seal_hash_hex",
    )?;

    let signing_msg = format!(
        "capiba:fork-manifest:v1|{}|{}|{}|{}|{}|{}|{}|{}",
        m.fork_id,
        m.target_id_hex.trim(),
        m.parent_merkle_root_hex.trim(),
        m.parent_custody_seq,
        m.parent_custody_seal_hash_hex.trim(),
        m.epoch,
        m.delta_status_zero,
        m.reason,
    );
    if !verify_ed25519_strict_hex(
        &m.issuer_ed25519_public_key_hex,
        signing_msg.as_bytes(),
        &m.signature_hex,
    ) {
        return Err(StoreError::Auth {
            status: 401,
            message: format!(
                "Assinatura Ed25519 inválida no ForkManifest '{}'.",
                m.fork_id
            ),
        });
    }

    match (&m.ml_dsa_65_public_key_hex, &m.ml_dsa_65_signature_hex) {
        (Some(pk_hex), Some(sig_hex)) => {
            let pk_vec = hex::decode(pk_hex.trim()).map_err(|_| StoreError::Auth {
                status: 401,
                message: String::from("ml_dsa_65_public_key_hex inválido no ForkManifest."),
            })?;
            let pk_arr: [u8; ml_dsa_65::PK_LEN] = pk_vec.try_into().map_err(|_| StoreError::Auth {
                status: 401,
                message: String::from("Tamanho inválido de ml_dsa_65_public_key_hex no ForkManifest."),
            })?;
            let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr).map_err(|_| StoreError::Auth {
                status: 401,
                message: String::from("Chave ML-DSA-65 inválida no ForkManifest."),
            })?;
            let sig_vec = hex::decode(sig_hex.trim()).map_err(|_| StoreError::Auth {
                status: 401,
                message: String::from("ml_dsa_65_signature_hex inválido no ForkManifest."),
            })?;
            let sig_arr: [u8; ml_dsa_65::SIG_LEN] = sig_vec.try_into().map_err(|_| StoreError::Auth {
                status: 401,
                message: String::from("Tamanho inválido de ml_dsa_65_signature_hex no ForkManifest."),
            })?;
            if !pk.verify(signing_msg.as_bytes(), &sig_arr, b"capiba-pqc-v1") {
                return Err(StoreError::Auth {
                    status: 401,
                    message: format!(
                        "Assinatura ML-DSA-65 inválida no ForkManifest '{}'.",
                        m.fork_id
                    ),
                });
            }
        }
        (None, None) => {}
        _ => {
            return Err(StoreError::Auth {
                status: 401,
                message: String::from("Campos parciais de ML-DSA-65 rejeitados no ForkManifest."),
            });
        }
    }

    Ok(format!(
        "ForkManifest '{}' (epoch={}) verificado com delta_status_zero=true e ancorado no ledger.",
        m.fork_id, m.epoch
    ))
}

#[cfg(feature = "sqlite")]
#[derive(Deserialize)]
struct FederatedContestationRecordPayload {
    issuer_pk_hex: String,
    epoch: u64,
    target_seal_hash_hex: String,
    delta_status_zero: bool,
    statement: String,
    signature_hex: String,
}

#[cfg(feature = "sqlite")]
fn verify_contestation_record_payload(payload: &Value) -> StoreResult<String> {
    const DOMAIN_CONTESTATION: &[u8] = b"stoch-host/contestation/v1";
    let rec: FederatedContestationRecordPayload = serde_json::from_value(payload.clone())?;
    if !rec.delta_status_zero || rec.statement.trim().is_empty() {
        return Err(StoreError::Auth {
            status: 403,
            message: String::from(
                "ContestationRecord exige delta_status_zero=true e statement não vazio.",
            ),
        });
    }
    let _ = decode_hex32_store(&rec.issuer_pk_hex, "issuer_pk_hex")?;
    let target_hash = decode_hex32_store(&rec.target_seal_hash_hex, "target_seal_hash_hex")?;
    let stmt_bytes = rec.statement.as_bytes();
    let mut msg = Vec::with_capacity(DOMAIN_CONTESTATION.len() + 40 + stmt_bytes.len());
    msg.extend_from_slice(DOMAIN_CONTESTATION);
    msg.extend_from_slice(&rec.epoch.to_le_bytes());
    msg.extend_from_slice(&target_hash);
    msg.extend_from_slice(stmt_bytes);
    if !verify_ed25519_strict_hex(&rec.issuer_pk_hex, &msg, &rec.signature_hex) {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Assinatura Ed25519 inválida em ContestationRecord federado."),
        });
    }
    Ok(format!(
        "ContestationRecord (epoch={}, target={}) verificado com delta_status_zero=true e ancorado.",
        rec.epoch, rec.target_seal_hash_hex
    ))
}

#[cfg(feature = "sqlite")]
fn apply_rehab_state_event(
    conn: &Connection,
    event: &FederationOutboxEvent,
    payload: &Value,
    now_str: &str,
) -> StoreResult<()> {
    let org_id = payload
        .get("org_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(event.entity_id.as_str());

    if let Some(org_meta) = payload.get("community_org").and_then(Value::as_object) {
        let name = org_meta
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("Organização Comunitária");
        let territory_id = org_meta
            .get("territory_id")
            .and_then(Value::as_str)
            .unwrap_or("");
        let org_type = org_meta
            .get("org_type")
            .and_then(Value::as_str)
            .unwrap_or("associacao_comunitaria");
        let created_at = org_meta
            .get("created_at")
            .and_then(Value::as_str)
            .unwrap_or(now_str);
        if !territory_id.is_empty() {
            conn.execute(
                "INSERT OR IGNORE INTO community_orgs (
                    id, name, territory_id, org_type, verification_status, created_at
                 ) VALUES (?1, ?2, ?3, ?4, 'pending', ?5)",
                params![org_id, name, territory_id, org_type, created_at],
            )?;
        }
    }

    let policy = default_osc_rehab_policy();
    let (mut local_lattice, local_logs, local_vigil, _) =
        load_and_replay_rehab_lattice(conn, org_id, policy)?;

    let remote_logs: Vec<StoredRehabLogEntry> = if let Some(arr) = payload.get("logs") {
        serde_json::from_value(arr.clone()).unwrap_or_default()
    } else if let Some(raw_str) = payload.get("fraud_votes_json").and_then(Value::as_str) {
        serde_json::from_str(raw_str).unwrap_or_default()
    } else if let Some(arr) = payload.get("fraud_votes_json").and_then(Value::as_array) {
        serde_json::from_value(Value::Array(arr.clone())).unwrap_or_default()
    } else {
        Vec::new()
    };

    let remote_vigil = payload
        .get("vigil_ticks")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let subject_id = sha256(org_id.as_bytes());
    let mut remote_lattice = RehabLattice::new_active_for(subject_id);

    for ev in &remote_logs {
        let voter_id = decode_hex32_store(&ev.voter_id_hex, "voter_id_hex")?;
        match ev.kind.as_str() {
            "quarantine" => {
                let d_hex = ev.fraud_digest_hex.as_deref().unwrap_or("");
                let digest = decode_hex32_store(d_hex, "fraud_digest_hex")?;
                let _ = remote_lattice.vote_quarantine_verified(
                    &policy,
                    voter_id,
                    ExilePhase::Active,
                    digest,
                );
            }
            "advance" => {
                let _ = remote_lattice.vote_advance_verified(
                    &policy,
                    voter_id,
                    ExilePhase::Active,
                    ev.vigil_ticks,
                );
            }
            _ => {}
        }
    }

    let merged_vigil = local_vigil.max(remote_vigil);
    local_lattice
        .join_with_policy(&remote_lattice, &policy, merged_vigil)
        .map_err(|e| StoreError::Conflict(format!("Erro CRDT RehabLattice::join_with_policy: {e:?}")))?;

    let mut merged_logs = local_logs;
    for ev in remote_logs {
        if !merged_logs.contains(&ev) {
            merged_logs.push(ev);
        }
    }

    persist_rehab_lattice(conn, org_id, &local_lattice, &merged_logs, merged_vigil, now_str)?;
    Ok(())
}

#[cfg(feature = "sqlite")]
fn apply_official_channel_event(
    conn: &Connection,
    event: &FederationOutboxEvent,
    payload: &Value,
) -> StoreResult<()> {
    let authority_id = payload
        .get("authority_unit_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(event.entity_id.as_str());

    let current_raw: Option<String> = conn
        .query_row(
            "SELECT official_channels_json FROM authority_units WHERE id = ?1",
            [authority_id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(current_raw) = current_raw else {
        return Err(StoreError::NotFound(format!(
            "Autoridade inexistente: {authority_id}"
        )));
    };

    let incoming_obj = if let Some(ch_obj) = payload
        .get("channels")
        .or_else(|| payload.get("official_channels"))
        .or_else(|| payload.get("official_channels_json"))
    {
        if let Some(s) = ch_obj.as_str() {
            s.to_owned()
        } else {
            ch_obj.to_string()
        }
    } else if let (Some(ct), Some(cv)) = (
        payload.get("channel_type").and_then(Value::as_str),
        payload.get("channel_value").and_then(Value::as_str),
    ) {
        let mut patch = Map::new();
        patch.insert(ct.trim().to_lowercase(), Value::String(cv.trim().to_owned()));
        patch.insert(String::from("dominio_validado"), Value::Bool(true));
        if let Some(org) = payload.get("community_org_id").and_then(Value::as_str) {
            patch.insert(String::from("verified_by_org"), Value::String(org.to_owned()));
        }
        let vat = payload
            .get("verified_at")
            .and_then(Value::as_str)
            .unwrap_or(&event.created_at);
        patch.insert(String::from("verified_at"), Value::String(vat.to_owned()));
        Value::Object(patch).to_string()
    } else {
        payload.to_string()
    };

    let merged = merge_json_key_union(&current_raw, &incoming_obj);
    conn.execute(
        "UPDATE authority_units SET official_channels_json = ?1 WHERE id = ?2",
        params![merged, authority_id],
    )?;
    Ok(())
}

#[cfg(feature = "sqlite")]
fn apply_municipality_activated_event(
    conn: &Connection,
    event: &FederationOutboxEvent,
    payload: &Value,
    now_str: &str,
) -> StoreResult<()> {
    let territory_id = payload
        .get("territory_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(event.entity_id.as_str());
    let name = payload
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(territory_id);
    let parent_id = payload.get("parent_id").and_then(Value::as_str);
    let ibge_code = payload.get("ibge_code").and_then(Value::as_str);
    let geometry_ref = payload.get("geometry_ref").and_then(Value::as_str);
    let centroid_lat = payload.get("centroid_lat").and_then(Value::as_f64);
    let centroid_lon = payload.get("centroid_lon").and_then(Value::as_f64);
    let metadata_json = payload
        .get("metadata_json")
        .and_then(Value::as_str)
        .unwrap_or("{}");
    let created_at = payload
        .get("created_at")
        .and_then(Value::as_str)
        .unwrap_or(now_str);

    if let Some(pid) = parent_id {
        let parent_exists: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM territories WHERE id = ?1)",
            [pid],
            |r| r.get::<_, i64>(0),
        )? != 0;
        if !parent_exists && pid.starts_with("br-") {
            let _ = conn.execute(
                "INSERT OR IGNORE INTO territories (id, parent_id, level, name, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', ?1)",
                [created_at],
            );
            let state_name = payload
                .get("state_name")
                .and_then(Value::as_str)
                .unwrap_or(pid);
            conn.execute(
                "INSERT OR IGNORE INTO territories (id, parent_id, level, name, created_at)
                 VALUES (?1, 'br', 'state', ?2, ?3)",
                params![pid, state_name, created_at],
            )?;
        }
    }

    conn.execute(
        "INSERT INTO territories (
            id, parent_id, level, name, ibge_code, geometry_ref,
            centroid_lat, centroid_lon, metadata_json, created_at
         ) VALUES (?1, ?2, 'municipality', ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(id) DO UPDATE SET
            geometry_ref = COALESCE(excluded.geometry_ref, territories.geometry_ref),
            centroid_lat = COALESCE(excluded.centroid_lat, territories.centroid_lat),
            centroid_lon = COALESCE(excluded.centroid_lon, territories.centroid_lon),
            metadata_json = CASE
                WHEN territories.metadata_json = '{}' THEN excluded.metadata_json
                ELSE territories.metadata_json
            END",
        params![
            territory_id,
            parent_id,
            name,
            ibge_code,
            geometry_ref,
            centroid_lat,
            centroid_lon,
            metadata_json,
            created_at
        ],
    )?;

    if let (Some(code), Some(uf)) = (ibge_code, payload.get("uf").and_then(Value::as_str)) {
        let state_name = payload
            .get("state_name")
            .and_then(Value::as_str)
            .unwrap_or(uf);
        let region_name = payload
            .get("region_name")
            .and_then(Value::as_str)
            .unwrap_or("Brasil");
        let norm_name = payload
            .get("normalized_name")
            .and_then(Value::as_str)
            .unwrap_or(name);
        conn.execute(
            "INSERT OR IGNORE INTO municipalities_catalog (
                ibge_code, name, uf, state_name, region_name, normalized_name,
                centroid_lat, centroid_lon, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                code,
                name,
                uf,
                state_name,
                region_name,
                norm_name,
                centroid_lat,
                centroid_lon,
                now_str
            ],
        )?;
    }

    Ok(())
}

pub(crate) fn tier_rank(tier: &str) -> u8 {
    match tier {
        "logged" | "carcara_collected" => 0,
        "flagged_anomaly" => 1,
        "corroborated" => 2,
        "alert_ready" => 3,
        "dispatched" => 4,
        "response_under_review" => 5,
        "escalated" => 6,
        "resolved_confirmed" => 7,
        _ => 0,
    }
}

#[allow(clippy::too_many_arguments)]
#[cfg(feature = "sqlite")]
fn persist_equivocation_if_absent(
    conn: &Connection,
    entity_type: &str,
    entity_id: &str,
    territory_id: &str,
    claim_a_ref: &str,
    claim_b_ref: &str,
    kind: &str,
    cert: &EquivocationCertificate,
    now_str: &str,
) -> StoreResult<()> {
    let exists: bool = conn.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM equivocation_certificates
            WHERE entity_type = ?1 AND entity_id = ?2 AND claim_a_ref = ?3 AND claim_b_ref = ?4
         )",
        params![entity_type, entity_id, claim_a_ref, claim_b_ref],
        |r| r.get::<_, i64>(0),
    )? != 0;
    if !exists {
        persist_equivocation_certificate(
            conn,
            entity_type,
            entity_id,
            territory_id,
            claim_a_ref,
            claim_b_ref,
            kind,
            cert,
            now_str,
        )?;
    }
    Ok(())
}

#[cfg(feature = "sqlite")]
fn apply_algedonic_signal_event(
    conn: &Connection,
    event: &FederationOutboxEvent,
    payload: &Value,
    now_str: &str,
) -> StoreResult<(bool, String)> {
    let parsed: FederatedSignalPayload = serde_json::from_value(payload.clone())?;
    let signal_id = parsed
        .signal
        .as_ref()
        .map(|s| s.id.clone())
        .unwrap_or_else(|| event.entity_id.clone());

    for org in &parsed.community_orgs {
        conn.execute(
            "INSERT OR IGNORE INTO community_orgs (
                id, name, territory_id, org_type, verification_status,
                public_key_pem, contact_public_json, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                org.id,
                org.name,
                org.territory_id,
                org.org_type,
                org.verification_status,
                org.public_key_pem,
                org.contact_public_json,
                org.created_at
            ],
        )?;
    }

    if let Some(ref sig_in) = parsed.signal {
        let auth_corr_n = sig_in
            .author_corroborate_nullifier
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let auth_att_n = sig_in
            .author_attest_nullifier
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        conn.execute(
            "INSERT OR IGNORE INTO algedonic_signals (
                id, protocol_code, territory_id, facility_id, policy_domain_code,
                demand_nature, federative_sphere, primary_authority_unit_id,
                current_escalation_stage, severity, summary,
                external_protocol_channel, external_protocol_code,
                location_verification_status, reporter_pseudonym_hash, reporter_pep_declared,
                carcara_collected, carcara_verbal_consent,
                author_corroborate_nullifier, author_attest_nullifier,
                trust_tier, algedonic_score_x100, created_at, updated_at, sla_due_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25)",
            params![
                sig_in.id,
                sig_in.protocol_code,
                sig_in.territory_id,
                sig_in.facility_id,
                sig_in.policy_domain_code,
                sig_in.demand_nature,
                sig_in.federative_sphere,
                sig_in.primary_authority_unit_id,
                sig_in.current_escalation_stage.clamp(1, 4),
                sig_in.severity.clamp(1, 5),
                sig_in.summary,
                sig_in.external_protocol_channel,
                sig_in.external_protocol_code,
                sig_in.location_verification_status,
                sig_in.reporter_pseudonym_hash,
                i64::from(sig_in.reporter_pep_declared),
                i64::from(sig_in.carcara_collected),
                i64::from(sig_in.carcara_collected && sig_in.carcara_verbal_consent),
                auth_corr_n,
                auth_att_n,
                sig_in.trust_tier,
                sig_in.algedonic_score_x100,
                sig_in.created_at,
                sig_in.updated_at,
                sig_in.sla_due_at
            ],
        )?;
        if auth_corr_n.is_some() || auth_att_n.is_some() {
            conn.execute(
                "UPDATE algedonic_signals
                 SET author_corroborate_nullifier = COALESCE(author_corroborate_nullifier, ?1),
                     author_attest_nullifier = COALESCE(author_attest_nullifier, ?2)
                 WHERE id = ?3",
                params![auth_corr_n, auth_att_n, sig_in.id],
            )?;
        }
    }

    struct LocalSignalMergeRow {
        local_stage: i64,
        local_tier: String,
        severity: i64,
        territory_id: String,
        reporter_hash: String,
        local_score_x100: i64,
        author_corroborate_nullifier: Option<String>,
        author_attest_nullifier: Option<String>,
    }
    let local_row: Option<LocalSignalMergeRow> = conn
        .query_row(
            "SELECT current_escalation_stage, trust_tier, severity,
                    territory_id, reporter_pseudonym_hash,
                    algedonic_score_x100, author_corroborate_nullifier, author_attest_nullifier
             FROM algedonic_signals WHERE id = ?1",
            [&signal_id],
            |r| {
                Ok(LocalSignalMergeRow {
                    local_stage: r.get(0)?,
                    local_tier: r.get(1)?,
                    severity: r.get(2)?,
                    territory_id: r.get(3)?,
                    reporter_hash: r.get(4)?,
                    local_score_x100: r.get(5)?,
                    author_corroborate_nullifier: r.get(6)?,
                    author_attest_nullifier: r.get(7)?,
                })
            },
        )
        .optional()?;
    let Some(LocalSignalMergeRow {
        local_stage,
        local_tier,
        severity,
        territory_id,
        reporter_hash,
        local_score_x100,
        author_corroborate_nullifier,
        author_attest_nullifier,
    }) = local_row
    else {
        return Err(StoreError::NotFound(format!(
            "Sinal algedônico inexistente para merge federado: {signal_id}"
        )));
    };

    for tgt in &parsed.targets {
        conn.execute(
            "INSERT OR IGNORE INTO signal_authority_targets (
                id, signal_id, authority_unit_id, mandate_id, raci_role,
                activation_stage, assignment_origin, added_by_org_id,
                justification, status, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                tgt.id,
                signal_id,
                tgt.authority_unit_id,
                tgt.mandate_id,
                tgt.raci_role,
                tgt.activation_stage,
                tgt.assignment_origin,
                tgt.added_by_org_id,
                tgt.justification,
                tgt.status,
                tgt.created_at,
                tgt.updated_at
            ],
        )?;
    }

    for corr in &parsed.corroborations {
        let corr_nullif = corr
            .action_nullifier
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if corr.corroborator_ref_hash == reporter_hash
            || (corr_nullif.is_some() && corr_nullif == author_corroborate_nullifier.as_deref())
        {
            continue;
        }
        if !matches!(corr.corroborator_type.as_str(), "citizen" | "community_org") {
            continue;
        }
        conn.execute(
            "INSERT OR IGNORE INTO signal_corroborations (
                signal_id, corroborator_type, corroborator_ref_hash,
                community_org_id, note, actor_pep_declared, action_nullifier, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                signal_id,
                corr.corroborator_type,
                corr.corroborator_ref_hash,
                corr.community_org_id,
                corr.note,
                i64::from(corr.corroborator_type == "citizen" && corr.actor_pep_declared),
                corr_nullif,
                corr.created_at
            ],
        )?;
    }

    for ev in &parsed.authority_events {
        let eff_response_kind = resolve_federated_response_kind(
            ev.response_kind.as_deref(),
            &ev.event_kind,
            ev.evidence_hash.as_deref(),
        );
        conn.execute(
            "INSERT OR IGNORE INTO authority_events (
                id, signal_id, authority_unit_id, community_org_id,
                event_kind, stage, summary, evidence_hash, verified_by_authority, response_kind, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                ev.id,
                signal_id,
                ev.authority_unit_id,
                ev.community_org_id,
                ev.event_kind,
                ev.stage,
                ev.summary,
                ev.evidence_hash,
                if ev.verified_by_authority { 1 } else { 0 },
                eff_response_kind,
                ev.created_at
            ],
        )?;
    }

    for att in &parsed.community_attestations {
        if !matches!(att.action_kind.as_str(), "contest" | "confirm_resolution") {
            return Err(StoreError::BadRequest(format!(
                "action_kind inválido em atestação federada: '{}'.",
                att.action_kind
            )));
        }
        let norm_pk = att.actor_pubkey_hex.trim().to_ascii_lowercase();
        let norm_sig = att.actor_signature_hex.trim().to_ascii_lowercase();
        let summary_sha = sha256_hex(att.summary.as_bytes());
        let msg = community_attestation_message(
            &signal_id,
            &att.action_kind,
            att.contested_authority_id.as_deref(),
            &summary_sha,
            att.evidence_hash.as_deref(),
        );
        if !verify_ed25519_strict_hex(&norm_pk, msg.as_bytes(), &norm_sig) {
            return Err(StoreError::Auth {
                status: 401,
                message: format!(
                    "Assinatura Ed25519 inválida em atestação federada '{}'.",
                    att.id
                ),
            });
        }
        let att_nullif = att
            .action_nullifier
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if norm_pk == reporter_hash
            || sha256_hex(norm_pk.as_bytes()) == reporter_hash
            || (att_nullif.is_some() && att_nullif == author_attest_nullifier.as_deref())
        {
            continue;
        }
        conn.execute(
            "INSERT OR IGNORE INTO signal_community_attestations (
                id, signal_id, action_kind, contested_authority_id,
                actor_pubkey_hex, actor_signature_hex, summary, evidence_hash,
                actor_pep_declared, action_nullifier, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                att.id,
                signal_id,
                att.action_kind,
                att.contested_authority_id,
                norm_pk,
                norm_sig,
                att.summary,
                att.evidence_hash,
                i64::from(att.actor_pep_declared),
                att_nullif,
                att.created_at
            ],
        )?;
    }

    // Maximum observed stage (non-regressive)
    let max_ev_stage: i64 = conn.query_row(
        "SELECT COALESCE(MAX(stage), 1) FROM authority_events WHERE signal_id = ?1",
        [&signal_id],
        |r| r.get(0),
    )?;
    let incoming_stage = parsed
        .signal
        .as_ref()
        .map(|s| s.current_escalation_stage)
        .unwrap_or(1);
    let max_stage = local_stage.max(incoming_stage).max(max_ev_stage).clamp(1, 4);

    let _ = activate_escalation_stage(conn, &signal_id, max_stage, now_str)?;

    // Load all citizen attestations to detect equivocation per issuer (or action_nullifier)
    type FedAttestRow = (String, String, String, Option<String>, Option<String>);
    let mut att_stmt = conn.prepare(
        "SELECT action_kind, actor_pubkey_hex, summary, evidence_hash, action_nullifier
         FROM signal_community_attestations
         WHERE signal_id = ?1
         ORDER BY created_at ASC, id ASC",
    )?;
    let all_atts: Vec<FedAttestRow> = att_stmt
        .query_map([&signal_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let subject = sha256(signal_id.as_bytes());
    let epoch = max_stage as u64;
    let mut witnesses: Vec<SignedWitness> = Vec::with_capacity(all_atts.len());
    for (kind, pk_hex, sum, ev_h, row_nullif) in &all_atts {
        let Some(issuer_bytes) = witness_issuer_bytes(row_nullif.as_deref(), pk_hex) else {
            continue;
        };
        let cond = if kind == "confirm_resolution" {
            SCALE
        } else {
            0
        };
        let dig = sha256(format!("{kind}|{sum}|{}", ev_h.as_deref().unwrap_or("")).as_bytes());
        witnesses.push(SignedWitness {
            issuer: issuer_bytes,
            subject,
            epoch,
            conductance_millionths: cond,
            digest: dig,
        });
    }

    let mut equivocating_issuers: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut equivocation_detected = false;
    if !witnesses.is_empty() {
        let refs: Vec<(&SignedWitness, ExilePhase)> =
            witnesses.iter().map(|w| (w, ExilePhase::Active)).collect();
        if let Ok(WitnessOutcome::Conflicted { certificates, .. }) =
            cross_witness_reconcile(&subject, epoch, &refs)
        {
            equivocation_detected = true;
            for cert in certificates {
                equivocating_issuers.insert(cert.issuer);
                let issuer_hex = hex::encode(cert.issuer);
                persist_equivocation_if_absent(
                    conn,
                    "signal",
                    &signal_id,
                    &territory_id,
                    &format!("witness:{issuer_hex}:claim_a"),
                    &format!("witness:{issuer_hex}:claim_b"),
                    "citizen_witness_equivocation",
                    &cert,
                    now_str,
                )?;
            }
        }
    }

    let valid_contest_quorum = all_atts
        .iter()
        .filter(|(kind, _, _, _, _)| kind == "contest")
        .filter_map(|(_, pk_hex, _, _, row_nullif)| {
            witness_issuer_bytes(row_nullif.as_deref(), pk_hex)
        })
        .filter(|issuer| !equivocating_issuers.contains(issuer))
        .collect::<BTreeSet<_>>()
        .len()
        >= COMMUNITY_QUORUM_THRESHOLD;

    let valid_confirm_quorum = all_atts
        .iter()
        .filter(|(kind, _, _, _, _)| kind == "confirm_resolution")
        .filter_map(|(_, pk_hex, _, _, row_nullif)| {
            witness_issuer_bytes(row_nullif.as_deref(), pk_hex)
        })
        .filter(|issuer| !equivocating_issuers.contains(issuer))
        .collect::<BTreeSet<_>>()
        .len()
        >= COMMUNITY_QUORUM_THRESHOLD;

    // Inspect authority_events to detect concurrent contestation vs confirmation
    let mut ev_stmt = conn.prepare(
        "SELECT event_kind, stage, response_kind, created_at
         FROM authority_events
         WHERE signal_id = ?1
         ORDER BY created_at ASC, id ASC",
    )?;
    let events_rows: Vec<(String, i64, String, String)> = ev_stmt
        .query_map([&signal_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
        .collect::<Result<Vec<_>, _>>()?;

    let last_auth_resp_at_max_idx = events_rows
        .iter()
        .rposition(|(kind, st, resp_kind, _)| {
            kind == "authority_response" && *st == max_stage && resp_kind == "substantive_response"
        });

    let has_contest_at_max = events_rows.iter().enumerate().any(|(idx, (kind, st, _, _))| {
        matches!(
            kind.as_str(),
            "response_contested_by_community" | "escalated"
        ) && *st == max_stage
            && last_auth_resp_at_max_idx.is_none_or(|resp_idx| idx > resp_idx)
    }) || valid_contest_quorum
        || (local_tier == "escalated" && local_stage == max_stage && last_auth_resp_at_max_idx.is_none())
        || (parsed
            .signal
            .as_ref()
            .is_some_and(|s| s.trust_tier == "escalated" && s.current_escalation_stage == max_stage)
            && last_auth_resp_at_max_idx.is_none());

    let prev_stage = (max_stage - 1).max(1);
    let has_confirm_concurrent = events_rows.iter().enumerate().any(|(idx, (kind, st, _, _))| {
        kind == "community_resolution_confirmed"
            && (*st == max_stage || *st == prev_stage)
            && last_auth_resp_at_max_idx.is_none_or(|resp_idx| idx > resp_idx)
    }) || (valid_confirm_quorum && last_auth_resp_at_max_idx.is_none())
        || (local_tier == "resolved_confirmed" && last_auth_resp_at_max_idx.is_none())
        || (parsed
            .signal
            .as_ref()
            .is_some_and(|s| s.trust_tier == "resolved_confirmed")
            && last_auth_resp_at_max_idx.is_none());

    let has_confirm_after_max_resp = last_auth_resp_at_max_idx.is_some_and(|resp_idx| {
        events_rows.iter().enumerate().any(|(idx, (kind, st, _, _))| {
            idx > resp_idx && kind == "community_resolution_confirmed" && *st == max_stage
        })
    });

    let (cit_cnt, org_cnt): (i64, i64) = conn.query_row(
        "SELECT
            COALESCE(SUM(CASE WHEN corroborator_type = 'citizen' THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN corroborator_type = 'community_org' THEN 1 ELSE 0 END), 0)
         FROM signal_corroborations
         WHERE signal_id = ?1",
        [&signal_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;

    let cfg = AlgedoniaConfig::default();
    let computed_score =
        compute_algedonic_score_x100(severity, cit_cnt, org_cnt, 0, cfg.citizen_score_cap);
    let incoming_score = parsed
        .signal
        .as_ref()
        .map(|s| s.algedonic_score_x100)
        .unwrap_or(0);
    let merged_score_x100 = computed_score.max(local_score_x100).max(incoming_score);

    let next_tier = if has_contest_at_max && has_confirm_concurrent {
        // Concurrent paraconsistent conflict: contestation vs confirmation in the same cycle.
        // Keep the signal open/escalated and record a verifiable EquivocationCertificate.
        equivocation_detected = true;
        let issuer = sha256(format!("fed-conflict:{}", event.origin_node_id).as_bytes());
        let cert = EquivocationCertificate::from_claims(
            issuer,
            subject,
            epoch,
            (0, sha256(format!("contest|stage:{max_stage}").as_bytes())),
            (
                SCALE,
                sha256(format!("confirm_resolution|stage:{max_stage}").as_bytes()),
            ),
        )
        .map_err(|e| StoreError::Conflict(format!("Erro ao construir EquivocationCertificate: {e:?}")))?;
        persist_equivocation_if_absent(
            conn,
            "signal",
            &signal_id,
            &territory_id,
            &format!("stage:{max_stage}:contest"),
            &format!("stage:{max_stage}:confirm_resolution"),
            "federated_concurrent_contest_vs_confirm",
            &cert,
            now_str,
        )?;
        String::from("escalated")
    } else if has_contest_at_max {
        String::from("escalated")
    } else if has_confirm_after_max_resp
        || (has_confirm_concurrent && !has_contest_at_max)
    {
        String::from("resolved_confirmed")
    } else if last_auth_resp_at_max_idx.is_some()
        || local_tier == "response_under_review"
        || parsed
            .signal
            .as_ref()
            .is_some_and(|s| s.trust_tier == "response_under_review")
    {
        String::from("response_under_review")
    } else {
        let mut base = local_tier.clone();
        if let Some(ref sig_in) = parsed.signal
            && tier_rank(&sig_in.trust_tier) > tier_rank(&base)
            && sig_in.trust_tier != "resolved_confirmed"
        {
            base = sig_in.trust_tier.clone();
        }
        evaluate_next_trust_tier(&base, cit_cnt, org_cnt, merged_score_x100, cfg).to_string()
    };

    conn.execute(
        "UPDATE algedonic_signals
         SET current_escalation_stage = ?1,
             trust_tier = ?2,
             algedonic_score_x100 = ?3,
             updated_at = ?4
         WHERE id = ?5",
        params![max_stage, next_tier, merged_score_x100, now_str, signal_id],
    )?;

    let msg = if equivocation_detected {
        format!(
            "Sinal '{signal_id}' mesclado com conflito paraconsistente (mantido '{next_tier}' no estágio {max_stage} com EquivocationCertificate)."
        )
    } else {
        format!(
            "Sinal '{signal_id}' mesclado (estágio={max_stage}, tier='{next_tier}')."
        )
    };
    Ok((equivocation_detected, msg))
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;
    use crate::algedonia_repo::{
        CommunityAttestationInput, SubmitSignalInput, community_attestation_message,
        confirm_community_resolution, contest_authority_response, record_authority_response,
        submit_community_attestation, submit_signal,
    };
    use crate::db::{init_schema, open_connection};
    use crate::ledger_repo::verify_chain;
    use crate::territory_repo::{get_osc_rehab_state, vote_osc_quarantine};
    use std::path::Path;

    fn setup_node_db() -> Connection {
        let conn = open_connection(Path::new(":memory:")).expect("open mem");
        init_schema(&conn).expect("init schema");
        conn.execute_batch(
            "INSERT INTO territories (id, parent_id, level, name, created_at) VALUES
                ('br', NULL, 'country', 'Brasil', '2026-01-01T00:00:00+00:00'),
                ('br-pe', 'br', 'state', 'Pernambuco', '2026-01-01T00:00:00+00:00'),
                ('recife', 'br-pe', 'municipality', 'Recife', '2026-01-01T00:00:00+00:00');
             INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, sla_days, active, created_at) VALUES
                ('sec-educ', 'Secretaria de Educação', 'executive', 'secretariat_or_ministry', 'municipal', 1, 15, 1, '2026-01-01T00:00:00+00:00'),
                ('cgm-rec', 'Controladoria Municipal', 'audit_and_control', 'comptroller_or_ombudsman', 'municipal', 1, 15, 1, '2026-01-01T00:00:00+00:00');
             INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role) VALUES
                ('sec-educ', 'recife', 'primary'),
                ('cgm-rec', 'recife', 'primary');
             INSERT INTO competence_routing_rules (id, policy_domain_code, demand_nature, federative_sphere, target_unit_kind, target_scope_level, authority_unit_id, raci_role, activation_stage, include_top_k_legislators, notes) VALUES
                ('r1', 'educacao', 'service_or_infrastructure_gap', 'municipal', 'secretariat_or_ministry', 'municipal', 'sec-educ', 'primary_executor', 1, 0, 'Primário'),
                ('r2', 'educacao', 'service_or_infrastructure_gap', 'municipal', 'comptroller_or_ombudsman', 'municipal', 'cgm-rec', 'audit_control', 2, 0, 'Controle');
             INSERT INTO community_orgs (id, name, territory_id, org_type, verification_status, created_at) VALUES
                ('org-1', 'Associação Coelhos', 'recife', 'associacao_comunitaria', 'verified', '2026-01-01T00:00:00+00:00'),
                ('org-2', 'Fórum Ibura', 'recife', 'associacao_comunitaria', 'verified', '2026-01-01T00:00:00+00:00'),
                ('org-3', 'Coletivo Várzea', 'recife', 'associacao_comunitaria', 'verified', '2026-01-01T00:00:00+00:00');",
        )
        .expect("seed node");
        conn
    }

    #[test]
    fn peer_registry_outbox_and_cursors_work_idempotently() {
        let conn = setup_node_db();
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());

        upsert_federation_peer(
            &conn,
            &FederationPeerRow {
                node_id: String::from("node-ne"),
                base_url: String::from("https://fed-ne.capiba.org:8443"),
                role: String::from("regional_s1"),
                ed25519_pubkey_hex: pk_hex.clone(),
                mtls_fingerprint: Some(String::from("AA:BB:CC")),
                status: String::from("active"),
                last_seen_at: String::from("2026-01-01T00:00:00+00:00"),
            },
        )
        .expect("upsert peer");
        let peers = list_federation_peers(&conn).expect("list peers");
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].mtls_fingerprint.as_deref(), Some("aabbcc"));

        let ev = enqueue_outbox_event(
            &conn,
            &NewOutboxEvent {
                origin_node_id: String::from("node-ne"),
                event_id: Some(String::from("evt-cap-1")),
                event_type: String::from("consumed_capabilities"),
                entity_id: String::from("cap-abc"),
                natural_key: String::from("cap-abc"),
                payload_json: json!({"capability_id": "cap-abc", "expires_at": "2026-12-31T00:00:00+00:00"}).to_string(),
                actor_proof_json: None,
                urgent: true,
                created_at: None,
            },
            Some(&sk),
        )
        .expect("enqueue");
        let ev_dup = enqueue_outbox_event(
            &conn,
            &NewOutboxEvent {
                origin_node_id: String::from("node-ne"),
                event_id: Some(String::from("evt-cap-1")),
                event_type: String::from("consumed_capabilities"),
                entity_id: String::from("cap-abc"),
                natural_key: String::from("cap-abc"),
                payload_json: String::from("{}"),
                actor_proof_json: None,
                urgent: true,
                created_at: None,
            },
            Some(&sk),
        )
        .expect("idempotent enqueue");
        assert_eq!(ev.seq, ev_dup.seq);

        let fetched = fetch_outbox_since(&conn, 0, 50).expect("fetch");
        assert_eq!(fetched.len(), 1);
        assert_eq!(fetched[0].event_id, "evt-cap-1");

        assert_eq!(get_peer_cursor(&conn, "node-ne").expect("cursor 0"), 0);
        assert_eq!(advance_peer_cursor(&conn, "node-ne", 5).expect("adv 5"), 5);
        // Cursor is monotonic: never goes backwards
        assert_eq!(advance_peer_cursor(&conn, "node-ne", 2).expect("adv 2"), 5);
    }

    #[test]
    fn apply_federated_events_handles_gset_channels_municipality_and_rehab_crdt() {
        let mut node_a = setup_node_db();
        let node_b = setup_node_db();
        let sk_a = SigningKey::from_bytes(&[21u8; 32]);
        let trusted = vec![TrustedPeerKey {
            node_id: String::from("node-a"),
            ed25519_pubkey_hex: hex::encode(sk_a.verifying_key().to_bytes()),
        }];

        // 1. consumed_capabilities (G-Set) + idempotency + invalid signature rejection
        let cap_ev = enqueue_outbox_event(
            &node_a,
            &NewOutboxEvent {
                origin_node_id: String::from("node-a"),
                event_id: Some(String::from("ev-cap-1")),
                event_type: String::from("consumed_capabilities"),
                entity_id: String::from("cap-1"),
                natural_key: String::from("cap-1"),
                payload_json: json!({"capability_id": "cap-1", "expires_at": "2026-12-31T00:00:00+00:00"}).to_string(),
                actor_proof_json: None,
                urgent: false,
                created_at: None,
            },
            Some(&sk_a),
        )
        .expect("enqueue cap");

        let mut tampered_cap = cap_ev.clone();
        tampered_cap.node_sig_hex = String::from("00").repeat(64);
        assert!(matches!(
            apply_federated_event(&node_b, &tampered_cap, &trusted),
            Err(StoreError::Auth { status: 401, .. })
        ));

        let res1 = apply_federated_event(&node_b, &cap_ev, &trusted).expect("apply cap");
        assert!(res1.applied);
        assert!(res1.ledger_entry.is_some());
        let res_dup = apply_federated_event(&node_b, &cap_ev, &trusted).expect("apply dup");
        assert!(!res_dup.applied);

        // 2. authority_official_channel_registered (JSON key-union merge)
        node_b
            .execute(
                "UPDATE authority_units SET official_channels_json = '{\"falabr\":\"https://falabr.cgu.gov.br\",\"authority_ed25519_pubkey_hex\":\"abcd\"}' WHERE id = 'sec-educ'",
                [],
            )
            .expect("seed existing channel");
        let ch_ev = enqueue_outbox_event(
            &node_a,
            &NewOutboxEvent {
                origin_node_id: String::from("node-a"),
                event_id: Some(String::from("ev-ch-1")),
                event_type: String::from("authority_official_channel_registered"),
                entity_id: String::from("sec-educ"),
                natural_key: String::from("sec-educ|esic"),
                payload_json: json!({
                    "authority_unit_id": "sec-educ",
                    "channel_type": "esic",
                    "channel_value": "https://esic.recife.pe.gov.br",
                    "community_org_id": "org-1"
                })
                .to_string(),
                actor_proof_json: None,
                urgent: false,
                created_at: None,
            },
            Some(&sk_a),
        )
        .expect("enqueue ch");
        assert!(apply_federated_event(&node_b, &ch_ev, &trusted).expect("apply ch").applied);
        let merged_ch_raw: String = node_b
            .query_row(
                "SELECT official_channels_json FROM authority_units WHERE id = 'sec-educ'",
                [],
                |r| r.get(0),
            )
            .expect("select channels");
        let merged_ch: Value = serde_json::from_str(&merged_ch_raw).expect("json");
        assert_eq!(merged_ch["falabr"], "https://falabr.cgu.gov.br");
        assert_eq!(merged_ch["authority_ed25519_pubkey_hex"], "abcd");
        assert_eq!(merged_ch["esic"], "https://esic.recife.pe.gov.br");

        // 3. municipality_activated
        let mun_ev = enqueue_outbox_event(
            &node_a,
            &NewOutboxEvent {
                origin_node_id: String::from("node-a"),
                event_id: Some(String::from("ev-mun-1")),
                event_type: String::from("municipality_activated"),
                entity_id: String::from("br-pe-olinda"),
                natural_key: String::from("br-pe-olinda"),
                payload_json: json!({
                    "territory_id": "br-pe-olinda",
                    "parent_id": "br-pe",
                    "name": "Olinda",
                    "uf": "PE",
                    "ibge_code": "2609600"
                })
                .to_string(),
                actor_proof_json: None,
                urgent: false,
                created_at: None,
            },
            Some(&sk_a),
        )
        .expect("enqueue mun");
        assert!(apply_federated_event(&node_b, &mun_ev, &trusted).expect("apply mun").applied);
        let olinda_exists: i64 = node_b
            .query_row(
                "SELECT COUNT(*) FROM territories WHERE id = 'br-pe-olinda'",
                [],
                |r| r.get(0),
            )
            .expect("count olinda");
        assert_eq!(olinda_exists, 1);

        // 4. community_org_rehab_states (RehabLattice::join_with_policy)
        let fraud_digest = hex::encode(sha256(b"fraude-comprovada"));
        let _ = vote_osc_quarantine(&mut node_a, "org-1", "org-2", &fraud_digest, None)
            .expect("vote 1");
        let st_a = vote_osc_quarantine(&mut node_a, "org-1", "org-3", &fraud_digest, None)
            .expect("vote 2 -> quarantined");
        assert_eq!(st_a.phase, "quarantined");

        let fv_json: String = node_a
            .query_row(
                "SELECT fraud_votes_json FROM community_org_rehab_states WHERE org_id = 'org-1'",
                [],
                |r| r.get(0),
            )
            .expect("select fv");
        let rehab_ev = enqueue_outbox_event(
            &node_a,
            &NewOutboxEvent {
                origin_node_id: String::from("node-a"),
                event_id: Some(String::from("ev-rehab-1")),
                event_type: String::from("community_org_rehab_states"),
                entity_id: String::from("org-1"),
                natural_key: String::from("org-1"),
                payload_json: json!({
                    "org_id": "org-1",
                    "fraud_votes_json": fv_json,
                    "vigil_ticks": 0
                })
                .to_string(),
                actor_proof_json: None,
                urgent: true,
                created_at: None,
            },
            Some(&sk_a),
        )
        .expect("enqueue rehab");
        assert!(apply_federated_event(&node_b, &rehab_ev, &trusted).expect("apply rehab").applied);
        let st_b = get_osc_rehab_state(&node_b, "org-1").expect("state b");
        assert_eq!(st_b.phase, "quarantined");
        assert_eq!(st_b.generation, 1);

        let chain = verify_chain(&node_b).expect("verify chain");
        assert!(chain.valid);
        assert_eq!(chain.checked_entries, 4);
    }

    #[test]
    fn paraconsistent_signal_merge_prevents_resolved_confirmed_from_suppressing_contest() {
        let mut node_a = setup_node_db();
        let mut node_b = setup_node_db();
        let sk_a = SigningKey::from_bytes(&[31u8; 32]);
        let sk_b = SigningKey::from_bytes(&[32u8; 32]);
        let trusted_for_b = vec![TrustedPeerKey {
            node_id: String::from("node-a"),
            ed25519_pubkey_hex: hex::encode(sk_a.verifying_key().to_bytes()),
        }];
        let trusted_for_a = vec![TrustedPeerKey {
            node_id: String::from("node-b"),
            ed25519_pubkey_hex: hex::encode(sk_b.verifying_key().to_bytes()),
        }];

        // Create & advance signal on node_a to response_under_review, then sync initial state to node_b
        let sig = submit_signal(
            &mut node_a,
            &SubmitSignalInput {
                territory_id: String::from("recife"),
                summary: String::from("Escola sem energia elétrica há 5 dias."),
                severity: 5,
                reporter_pseudonym_hash: String::from("pseudo-autor"),
                policy_domain_code: Some(String::from("educacao")),
                demand_nature: String::from("service_or_infrastructure_gap"),
                federative_sphere: Some(String::from("municipal")),
                facility_id: None,
                external_protocol_channel: None,
                external_protocol_code: None,
                location_verification_status: String::from("not_provided"),
                ..Default::default()
            },
            None,
        )
        .expect("submit");
        crate::algedonia_repo::corroborate_signal(
            &mut node_a,
            &sig.signal_id,
            "community_org",
            "hash-org-1",
            Some("org-1"),
            Some("Confirmado no local"),
            None,
        )
        .expect("corroborate");
        let ev_sync_1 = sha256_hex(b"oficio-sync-1");
        record_authority_response(
            &mut node_a,
            &sig.signal_id,
            "sec-educ",
            "Equipe enviada.",
            Some(&ev_sync_1),
            true,
        )
        .expect("authority response");

        let base_payload = build_signal_sync_payload(&node_a, &sig.signal_id).expect("payload");
        let base_ev = enqueue_outbox_event(
            &node_a,
            &NewOutboxEvent {
                origin_node_id: String::from("node-a"),
                event_id: Some(String::from("sig-base")),
                event_type: String::from("algedonic_signals"),
                entity_id: sig.signal_id.clone(),
                natural_key: sig.signal_id.clone(),
                payload_json: base_payload.to_string(),
                actor_proof_json: None,
                urgent: true,
                created_at: None,
            },
            Some(&sk_a),
        )
        .expect("enqueue base");
        apply_federated_event(&node_b, &base_ev, &trusted_for_b).expect("sync base to b");

        // Concurrent partition:
        // - node_a contests via signed community attestation quorum (or OSC contest) -> escalated stage 2
        // - node_b confirms resolution -> resolved_confirmed stage 1
        let wit_sk = SigningKey::from_bytes(&[44u8; 32]);
        let wit_pk = hex::encode(wit_sk.verifying_key().to_bytes());
        let att_summary = "Energia continua cortada após suposta visita.";
        let att_msg = community_attestation_message(
            &sig.signal_id,
            "contest",
            Some("sec-educ"),
            &sha256_hex(att_summary.as_bytes()),
            None,
        );
        let att_sig = hex::encode(wit_sk.sign(att_msg.as_bytes()).to_bytes());
        submit_community_attestation(
            &mut node_a,
            &CommunityAttestationInput {
                signal_id: sig.signal_id.clone(),
                action_kind: String::from("contest"),
                contested_authority_id: Some(String::from("sec-educ")),
                actor_pubkey_hex: wit_pk,
                actor_signature_hex: att_sig,
                summary: String::from(att_summary),
                evidence_hash: None,
                action_nullifier: None,
                actor_pep_declared: false,
            },
        )
        .expect("witness contest");
        contest_authority_response(
            &mut node_a,
            &sig.signal_id,
            "org-1",
            "sec-educ",
            "O problema persiste integralmente.",
            None,
        )
        .expect("contest on node_a");

        let ev_confirm_b1 = sha256_hex(b"termo-confirm-node-b-1");
        let ev_confirm_b2 = sha256_hex(b"termo-confirm-node-b-2");
        confirm_community_resolution(
            &mut node_b,
            &sig.signal_id,
            "org-2",
            "Prefeitura alega resolução (canal 1).",
            Some(&ev_confirm_b1),
        )
        .expect("confirm 1 on node_b");
        confirm_community_resolution(
            &mut node_b,
            &sig.signal_id,
            "org-3",
            "Comunidade local confirma conclusão (canal 2).",
            Some(&ev_confirm_b2),
        )
        .expect("confirm 2 on node_b");

        // Now sync BOTH directions:
        // 1) node_a (contest) -> node_b (already resolved_confirmed)
        let contest_payload = build_signal_sync_payload(&node_a, &sig.signal_id).expect("payload a");
        let contest_ev = enqueue_outbox_event(
            &node_a,
            &NewOutboxEvent {
                origin_node_id: String::from("node-a"),
                event_id: Some(String::from("sig-contest-a")),
                event_type: String::from("algedonic_signals"),
                entity_id: sig.signal_id.clone(),
                natural_key: sig.signal_id.clone(),
                payload_json: contest_payload.to_string(),
                actor_proof_json: None,
                urgent: true,
                created_at: None,
            },
            Some(&sk_a),
        )
        .expect("enqueue a");
        let out_b = apply_federated_event(&node_b, &contest_ev, &trusted_for_b).expect("merge on b");
        assert!(out_b.equivocation_detected);

        let (tier_b, stage_b): (String, i64) = node_b
            .query_row(
                "SELECT trust_tier, current_escalation_stage FROM algedonic_signals WHERE id = ?1",
                [&sig.signal_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("row b");
        assert_eq!(tier_b, "escalated");
        assert_eq!(stage_b, 2);

        // 2) node_b (resolved_confirmed) -> node_a (already escalated): MUST NOT overwrite escalated!
        // Build fresh confirm payload from a third isolated replica that only had confirm_resolution
        let confirm_payload = json!({
            "signal": {
                "id": sig.signal_id,
                "protocol_code": sig.protocol_code,
                "territory_id": "recife",
                "facility_id": null,
                "policy_domain_code": "educacao",
                "demand_nature": "service_or_infrastructure_gap",
                "federative_sphere": "municipal",
                "primary_authority_unit_id": "sec-educ",
                "current_escalation_stage": 1,
                "severity": 5,
                "summary": "Escola sem energia elétrica há 5 dias.",
                "location_verification_status": "not_provided",
                "reporter_pseudonym_hash": "pseudo-autor",
                "trust_tier": "resolved_confirmed",
                "algedonic_score_x100": 900,
                "created_at": "2026-01-01T00:00:00+00:00",
                "updated_at": "2099-01-01T00:00:00+00:00"
            },
            "authority_events": [{
                "id": "ev-confirm-late",
                "authority_unit_id": "sec-educ",
                "community_org_id": "org-2",
                "event_kind": "community_resolution_confirmed",
                "stage": 1,
                "summary": "Confirmação concorrente tardia.",
                "verified_by_authority": false,
                "created_at": "2099-01-01T00:00:00+00:00"
            }]
        });
        let confirm_ev = enqueue_outbox_event(
            &node_b,
            &NewOutboxEvent {
                origin_node_id: String::from("node-b"),
                event_id: Some(String::from("sig-confirm-b")),
                event_type: String::from("algedonic_signals"),
                entity_id: sig.signal_id.clone(),
                natural_key: sig.signal_id.clone(),
                payload_json: confirm_payload.to_string(),
                actor_proof_json: None,
                urgent: true,
                created_at: None,
            },
            Some(&sk_b),
        )
        .expect("enqueue b");
        let out_a = apply_federated_event(&node_a, &confirm_ev, &trusted_for_a).expect("merge on a");
        assert!(out_a.equivocation_detected);

        let (tier_a, stage_a): (String, i64) = node_a
            .query_row(
                "SELECT trust_tier, current_escalation_stage FROM algedonic_signals WHERE id = ?1",
                [&sig.signal_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("row a");
        assert_eq!(tier_a, "escalated");
        assert_eq!(stage_a, 2);

        let eq_count_a: i64 = node_a
            .query_row(
                "SELECT COUNT(*) FROM equivocation_certificates WHERE entity_id = ?1",
                [&sig.signal_id],
                |r| r.get(0),
            )
            .expect("eq count a");
        let eq_count_b: i64 = node_b
            .query_row(
                "SELECT COUNT(*) FROM equivocation_certificates WHERE entity_id = ?1",
                [&sig.signal_id],
                |r| r.get(0),
            )
            .expect("eq count b");
        assert!(eq_count_a >= 1);
        assert!(eq_count_b >= 1);
    }

    #[test]
    fn apply_federated_events_preserves_protocol_only_and_nullifier_equivocation() {
        use crate::algedonia_repo::{
            SubmitSignalInput, community_attestation_message, record_authority_response,
            submit_community_attestation, submit_signal,
        };
        use crate::reputation_repo::get_entity_reputation_profile;

        let mut node_a = setup_node_db();
        let node_b = setup_node_db();

        let sk_a = SigningKey::from_bytes(&[31u8; 32]);
        let pk_a = hex::encode(sk_a.verifying_key().to_bytes());
        let trusted = vec![TrustedPeerKey {
            node_id: String::from("node-a"),
            ed25519_pubkey_hex: pk_a,
        }];

        let auth_corr_n = "01".repeat(32);
        let auth_att_n = "02".repeat(32);
        let sig = submit_signal(
            &mut node_a,
            &SubmitSignalInput {
                territory_id: String::from("recife"),
                summary: String::from("Escola sem ventilação adequada."),
                severity: 4,
                reporter_pseudonym_hash: String::from("pseudo-s2-autor"),
                policy_domain_code: Some(String::from("educacao")),
                demand_nature: String::from("service_or_infrastructure_gap"),
                federative_sphere: Some(String::from("municipal")),
                facility_id: None,
                external_protocol_channel: None,
                external_protocol_code: None,
                location_verification_status: String::from("not_provided"),
                author_corroborate_nullifier: Some(auth_corr_n.clone()),
                author_attest_nullifier: Some(auth_att_n.clone()),
                ..Default::default()
            },
            None,
        )
        .expect("submit");
        let corr_nullif = "aa".repeat(32);
        crate::algedonia_repo::corroborate_signal_with_nullifier(
            &mut node_a,
            &sig.signal_id,
            "citizen",
            "hash-cit-1",
            None,
            None,
            Some(corr_nullif.as_str()),
            None,
        )
        .expect("corr citizen");
        crate::algedonia_repo::corroborate_signal(
            &mut node_a,
            &sig.signal_id,
            "community_org",
            "hash-org-1",
            Some("org-1"),
            None,
            None,
        )
        .expect("corr org");

        // 1) Substantive response advances to response_under_review; protocol_only must stay protocol_only across S2 sync
        record_authority_response(
            &mut node_a,
            &sig.signal_id,
            "sec-educ",
            "Triagem protocolada sem evidência.",
            None,
            true,
        )
        .expect("protocol_only on a");

        let snap_proto = build_signal_sync_payload(&node_a, &sig.signal_id).expect("snap proto");
        let ev_proto = enqueue_outbox_event(
            &node_a,
            &NewOutboxEvent {
                origin_node_id: String::from("node-a"),
                event_id: Some(String::from("ev-proto-sync")),
                event_type: String::from("algedonic_signals"),
                entity_id: sig.signal_id.clone(),
                natural_key: sig.signal_id.clone(),
                payload_json: snap_proto.to_string(),
                actor_proof_json: None,
                urgent: false,
                created_at: None,
            },
            Some(&sk_a),
        )
        .expect("enq proto");
        apply_federated_event(&node_b, &ev_proto, &trusted).expect("apply proto");

        let tier_b: String = node_b
            .query_row(
                "SELECT trust_tier FROM algedonic_signals WHERE id = ?1",
                [&sig.signal_id],
                |r| r.get(0),
            )
            .expect("tier_b");
        assert_eq!(tier_b, "alert_ready");
        let synced_nullif: Option<String> = node_b
            .query_row(
                "SELECT action_nullifier FROM signal_corroborations
                 WHERE signal_id = ?1 AND corroborator_ref_hash = 'hash-cit-1'",
                [&sig.signal_id],
                |r| r.get(0),
            )
            .expect("synced_nullif");
        assert_eq!(synced_nullif.as_deref(), Some(corr_nullif.as_str()));

        let (rep_auth_c, rep_auth_a): (Option<String>, Option<String>) = node_b
            .query_row(
                "SELECT author_corroborate_nullifier, author_attest_nullifier
                 FROM algedonic_signals WHERE id = ?1",
                [&sig.signal_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("replicated author nullifiers");
        assert_eq!(rep_auth_c.as_deref(), Some(auth_corr_n.as_str()));
        assert_eq!(rep_auth_a.as_deref(), Some(auth_att_n.as_str()));

        // Federated corroboration carrying the author's own author_corroborate_nullifier MUST be skipped
        let mut self_corr_payload = build_signal_sync_payload(&node_a, &sig.signal_id).expect("snap self");
        self_corr_payload["corroborations"] = json!([{
            "corroborator_type": "citizen",
            "corroborator_ref_hash": "hash-rotated-author-ephem",
            "action_nullifier": auth_corr_n,
            "created_at": "2099-01-01T00:00:00+00:00"
        }]);
        let ev_self_corr = enqueue_outbox_event(
            &node_a,
            &NewOutboxEvent {
                origin_node_id: String::from("node-a"),
                event_id: Some(String::from("ev-self-corr-skip")),
                event_type: String::from("algedonic_signals"),
                entity_id: sig.signal_id.clone(),
                natural_key: sig.signal_id.clone(),
                payload_json: self_corr_payload.to_string(),
                actor_proof_json: None,
                urgent: false,
                created_at: None,
            },
            Some(&sk_a),
        )
        .expect("enq self corr");
        apply_federated_event(&node_b, &ev_self_corr, &trusted).expect("apply self corr");
        let skipped_cnt: i64 = node_b
            .query_row(
                "SELECT COUNT(*) FROM signal_corroborations
                 WHERE signal_id = ?1 AND corroborator_ref_hash = 'hash-rotated-author-ephem'",
                [&sig.signal_id],
                |r| r.get(0),
            )
            .expect("skipped cnt");
        assert_eq!(skipped_cnt, 0);
        let prof_b = get_entity_reputation_profile(&node_b, "authority", "sec-educ", Some(1))
            .expect("rep b");
        assert_eq!(prof_b.reputation.responses_total, 0);

        // 2) Substantive response + rotated-key opposite-side attestations sharing action_nullifier replicate equivocation on peer
        let ev_sub_s2 = sha256_hex(b"ev-substantive-s2");
        record_authority_response(
            &mut node_a,
            &sig.signal_id,
            "sec-educ",
            "Reparo executado com evidência.",
            Some(&ev_sub_s2),
            true,
        )
        .expect("substantive");

        let shared_nullif = "cc".repeat(32);
        let w_sk_a = SigningKey::from_bytes(&[41u8; 32]);
        let w_sk_b = SigningKey::from_bytes(&[42u8; 32]);
        let sum_conf = "Tudo resolvido.";
        let msg_conf = community_attestation_message(
            &sig.signal_id,
            "confirm_resolution",
            None,
            &sha256_hex(sum_conf.as_bytes()),
            None,
        );
        submit_community_attestation(
            &mut node_a,
            &crate::algedonia_repo::CommunityAttestationInput {
                signal_id: sig.signal_id.clone(),
                action_kind: String::from("confirm_resolution"),
                contested_authority_id: None,
                actor_pubkey_hex: hex::encode(w_sk_a.verifying_key().to_bytes()),
                actor_signature_hex: hex::encode(w_sk_a.sign(msg_conf.as_bytes()).to_bytes()),
                summary: String::from(sum_conf),
                evidence_hash: None,
                action_nullifier: Some(shared_nullif.clone()),
                actor_pep_declared: false,
            },
        )
        .expect("att conf a");

        let sum_cont = "Na verdade continua quebrado.";
        let msg_cont = community_attestation_message(
            &sig.signal_id,
            "contest",
            Some("sec-educ"),
            &sha256_hex(sum_cont.as_bytes()),
            Some("ev-cont-1"),
        );
        submit_community_attestation(
            &mut node_a,
            &crate::algedonia_repo::CommunityAttestationInput {
                signal_id: sig.signal_id.clone(),
                action_kind: String::from("contest"),
                contested_authority_id: Some(String::from("sec-educ")),
                actor_pubkey_hex: hex::encode(w_sk_b.verifying_key().to_bytes()),
                actor_signature_hex: hex::encode(w_sk_b.sign(msg_cont.as_bytes()).to_bytes()),
                summary: String::from(sum_cont),
                evidence_hash: Some(String::from("ev-cont-1")),
                action_nullifier: Some(shared_nullif),
                actor_pep_declared: false,
            },
        )
        .expect("att cont b");

        let snap_eq = build_signal_sync_payload(&node_a, &sig.signal_id).expect("snap eq");
        let ev_eq = enqueue_outbox_event(
            &node_a,
            &NewOutboxEvent {
                origin_node_id: String::from("node-a"),
                event_id: Some(String::from("ev-eq-nullif-sync")),
                event_type: String::from("algedonic_signals"),
                entity_id: sig.signal_id.clone(),
                natural_key: sig.signal_id.clone(),
                payload_json: snap_eq.to_string(),
                actor_proof_json: None,
                urgent: true,
                created_at: None,
            },
            Some(&sk_a),
        )
        .expect("enq eq");
        let res_b = apply_federated_event(&node_b, &ev_eq, &trusted).expect("apply eq");
        assert!(res_b.equivocation_detected);
        let eq_cnt_b: i64 = node_b
            .query_row(
                "SELECT COUNT(*) FROM equivocation_certificates WHERE entity_id = ?1",
                [&sig.signal_id],
                |r| r.get(0),
            )
            .expect("eq cnt b");
        assert!(eq_cnt_b >= 1);
    }

    #[test]
    fn apply_federated_events_verifies_fork_manifest_and_contestation_record() {
        let node_a = setup_node_db();
        let node_b = setup_node_db();
        let sk_a = SigningKey::from_bytes(&[41u8; 32]);
        let pk_a = hex::encode(sk_a.verifying_key().to_bytes());
        let trusted = vec![TrustedPeerKey {
            node_id: String::from("node-a"),
            ed25519_pubkey_hex: pk_a,
        }];

        // 1. Valid ForkManifest succeeds and anchors in audit_ledger
        let fork_sk = SigningKey::from_bytes(&[42u8; 32]);
        let target_hex = "11".repeat(32);
        let root_hex = "22".repeat(32);
        let seal_hex = "33".repeat(32);
        let fork_msg = format!(
            "capiba:fork-manifest:v1|fork-1|{target_hex}|{root_hex}|4|{seal_hex}|100|true|Saída pacífica"
        );
        let fork_sig = hex::encode(fork_sk.sign(fork_msg.as_bytes()).to_bytes());
        let valid_fork = json!({
            "fork_id": "fork-1",
            "target_id_hex": target_hex,
            "parent_merkle_root_hex": root_hex,
            "parent_custody_seq": 4,
            "parent_custody_seal_hash_hex": seal_hex,
            "epoch": 100,
            "reason": "Saída pacífica",
            "delta_status_zero": true,
            "issuer_ed25519_public_key_hex": hex::encode(fork_sk.verifying_key().to_bytes()),
            "signature_hex": fork_sig,
        });
        let ev_fork_ok = enqueue_outbox_event(
            &node_a,
            &NewOutboxEvent {
                origin_node_id: String::from("node-a"),
                event_id: Some(String::from("ev-fork-ok")),
                event_type: String::from("fork_manifest"),
                entity_id: String::from("fork-1"),
                natural_key: String::from("fork-1"),
                payload_json: valid_fork.to_string(),
                actor_proof_json: None,
                urgent: false,
                created_at: None,
            },
            Some(&sk_a),
        )
        .expect("enq fork ok");
        let out_fork = apply_federated_event(&node_b, &ev_fork_ok, &trusted).expect("fork ok");
        assert!(out_fork.applied);
        assert!(out_fork.detail.contains("ForkManifest 'fork-1'"));

        // Tampered ForkManifest (delta_status_zero=false) MUST be rejected
        let mut bad_fork = valid_fork.clone();
        bad_fork["delta_status_zero"] = json!(false);
        let ev_fork_bad = enqueue_outbox_event(
            &node_a,
            &NewOutboxEvent {
                origin_node_id: String::from("node-a"),
                event_id: Some(String::from("ev-fork-bad")),
                event_type: String::from("fork_manifest"),
                entity_id: String::from("fork-bad"),
                natural_key: String::from("fork-bad"),
                payload_json: bad_fork.to_string(),
                actor_proof_json: None,
                urgent: false,
                created_at: None,
            },
            Some(&sk_a),
        )
        .expect("enq fork bad");
        let err_fork = apply_federated_event(&node_b, &ev_fork_bad, &trusted)
            .expect_err("delta_status_zero=false must fail");
        assert!(matches!(err_fork, StoreError::Auth { status: 403, .. }));

        // 2. Valid ContestationRecord succeeds; tampered signature fails 401
        let cont_sk = SigningKey::from_bytes(&[43u8; 32]);
        let cont_target = [0x99u8; 32];
        let cont_stmt = "Subnotificação de campo documentada.";
        let mut cont_msg = Vec::new();
        cont_msg.extend_from_slice(b"stoch-host/contestation/v1");
        cont_msg.extend_from_slice(&42u64.to_le_bytes());
        cont_msg.extend_from_slice(&cont_target);
        cont_msg.extend_from_slice(cont_stmt.as_bytes());
        let cont_sig = hex::encode(cont_sk.sign(&cont_msg).to_bytes());
        let valid_cont = json!({
            "issuer_pk_hex": hex::encode(cont_sk.verifying_key().to_bytes()),
            "epoch": 42,
            "target_seal_hash_hex": hex::encode(cont_target),
            "delta_status_zero": true,
            "statement": cont_stmt,
            "signature_hex": cont_sig,
        });
        let ev_cont_ok = enqueue_outbox_event(
            &node_a,
            &NewOutboxEvent {
                origin_node_id: String::from("node-a"),
                event_id: Some(String::from("ev-cont-ok")),
                event_type: String::from("contestation_record"),
                entity_id: String::from("cont-1"),
                natural_key: String::from("cont-1"),
                payload_json: valid_cont.to_string(),
                actor_proof_json: None,
                urgent: false,
                created_at: None,
            },
            Some(&sk_a),
        )
        .expect("enq cont ok");
        let out_cont = apply_federated_event(&node_b, &ev_cont_ok, &trusted).expect("cont ok");
        assert!(out_cont.applied);
        assert!(out_cont.detail.contains("ContestationRecord"));

        let mut bad_cont = valid_cont.clone();
        bad_cont["statement"] = json!("Texto adulterado");
        let ev_cont_bad = enqueue_outbox_event(
            &node_a,
            &NewOutboxEvent {
                origin_node_id: String::from("node-a"),
                event_id: Some(String::from("ev-cont-bad")),
                event_type: String::from("contestation_record"),
                entity_id: String::from("cont-bad"),
                natural_key: String::from("cont-bad"),
                payload_json: bad_cont.to_string(),
                actor_proof_json: None,
                urgent: false,
                created_at: None,
            },
            Some(&sk_a),
        )
        .expect("enq cont bad");
        let err_cont = apply_federated_event(&node_b, &ev_cont_bad, &trusted)
            .expect_err("tampered contestation signature must fail");
        assert!(matches!(err_cont, StoreError::Auth { status: 401, .. }));
    }

    #[test]
    fn carcara_collected_federation_sync_preserves_provenance_and_converges_without_regression() {
        let mut node_a = setup_node_db();
        let node_b = setup_node_db();
        let sk_a = SigningKey::from_bytes(&[51u8; 32]);
        let trusted_for_b = vec![TrustedPeerKey {
            node_id: String::from("node-a"),
            ed25519_pubkey_hex: hex::encode(sk_a.verifying_key().to_bytes()),
        }];

        let sig = submit_signal(
            &mut node_a,
            &SubmitSignalInput {
                territory_id: String::from("recife"),
                summary: String::from("Moradores sem acesso a remedios basicos na UBS local."),
                severity: 2,
                reporter_pseudonym_hash: String::from("carcara-author-hash"),
                policy_domain_code: Some(String::from("educacao")),
                demand_nature: String::from("service_or_infrastructure_gap"),
                federative_sphere: Some(String::from("municipal")),
                facility_id: None,
                external_protocol_channel: None,
                external_protocol_code: None,
                location_verification_status: String::from("not_provided"),
                carcara_collected: true,
                carcara_verbal_consent: true,
                ..Default::default()
            },
            None,
        )
        .expect("submit carcara on node_a");
        assert_eq!(sig.trust_tier, "carcara_collected");

        // 1. Sync initial carcara_collected signal to node_b and verify provenance preserved.
        let init_payload = build_signal_sync_payload(&node_a, &sig.signal_id).expect("payload 1");
        assert_eq!(init_payload["signal"]["carcara_collected"], true);
        assert_eq!(init_payload["signal"]["carcara_verbal_consent"], true);
        let ev1 = enqueue_outbox_event(
            &node_a,
            &NewOutboxEvent {
                origin_node_id: String::from("node-a"),
                event_id: Some(String::from("ev-carcara-init")),
                event_type: String::from("algedonic_signals"),
                entity_id: sig.signal_id.clone(),
                natural_key: sig.signal_id.clone(),
                payload_json: init_payload.to_string(),
                actor_proof_json: None,
                urgent: false,
                created_at: None,
            },
            Some(&sk_a),
        )
        .expect("enqueue ev1");
        apply_federated_event(&node_b, &ev1, &trusted_for_b).expect("apply ev1 on node_b");

        let (tier_b1, carcara_b1, consent_b1): (String, i64, i64) = node_b
            .query_row(
                "SELECT trust_tier, carcara_collected, carcara_verbal_consent
                 FROM algedonic_signals WHERE id = ?1",
                [&sig.signal_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("node_b row 1");
        assert_eq!(tier_b1, "carcara_collected");
        assert_eq!(carcara_b1, 1);
        assert_eq!(consent_b1, 1);

        // 2. Promote signal on node_a via verified OSC corroboration -> corroborated, sync to node_b.
        crate::algedonia_repo::corroborate_signal(
            &mut node_a,
            &sig.signal_id,
            "community_org",
            "org-1",
            Some("org-1"),
            None,
            None,
        )
        .expect("osc corroborate on node_a");
        let promoted_payload =
            build_signal_sync_payload(&node_a, &sig.signal_id).expect("payload 2");
        let ev2 = enqueue_outbox_event(
            &node_a,
            &NewOutboxEvent {
                origin_node_id: String::from("node-a"),
                event_id: Some(String::from("ev-carcara-promoted")),
                event_type: String::from("algedonic_signals"),
                entity_id: sig.signal_id.clone(),
                natural_key: sig.signal_id.clone(),
                payload_json: promoted_payload.to_string(),
                actor_proof_json: None,
                urgent: false,
                created_at: None,
            },
            Some(&sk_a),
        )
        .expect("enqueue ev2");
        apply_federated_event(&node_b, &ev2, &trusted_for_b).expect("apply ev2 on node_b");

        let tier_b2: String = node_b
            .query_row(
                "SELECT trust_tier FROM algedonic_signals WHERE id = ?1",
                [&sig.signal_id],
                |r| r.get(0),
            )
            .expect("node_b row 2");
        assert_eq!(tier_b2, "corroborated");

        // 3. Replaying an older carcara_collected event MUST NOT regress node_b below corroborated!
        let ev3_stale = enqueue_outbox_event(
            &node_a,
            &NewOutboxEvent {
                origin_node_id: String::from("node-a"),
                event_id: Some(String::from("ev-carcara-stale-replay")),
                event_type: String::from("algedonic_signals"),
                entity_id: sig.signal_id.clone(),
                natural_key: sig.signal_id.clone(),
                payload_json: init_payload.to_string(),
                actor_proof_json: None,
                urgent: false,
                created_at: None,
            },
            Some(&sk_a),
        )
        .expect("enqueue ev3");
        apply_federated_event(&node_b, &ev3_stale, &trusted_for_b)
            .expect("apply stale replay on node_b");

        let (tier_b3, carcara_b3): (String, i64) = node_b
            .query_row(
                "SELECT trust_tier, carcara_collected FROM algedonic_signals WHERE id = ?1",
                [&sig.signal_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("node_b row 3");
        assert_eq!(
            tier_b3, "corroborated",
            "stale carcara_collected replay must never regress corroborated"
        );
        assert_eq!(carcara_b3, 1);
    }
}
