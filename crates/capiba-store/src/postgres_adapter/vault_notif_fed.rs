#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::Arc;

use capiba_core::algedonia::{AlgedoniaConfig, compute_algedonic_score_x100, evaluate_next_trust_tier};
use capiba_core::civic_stoch::{
    EquivocationCertificate, ExilePhase, RehabLattice, SignedWitness, WitnessOutcome,
    cross_witness_reconcile,
};
use capiba_core::reputation::SCALE;
use capiba_core::sha256::{sha256, sha256_hex};
use chrono::{Duration, Utc};
use deadpool_postgres::GenericClient;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Map, Value, json};
use tokio_postgres::Row;
use tokio_postgres::types::ToSql;
use uuid::Uuid;

use crate::algedonia_repo::{
    COMMUNITY_QUORUM_THRESHOLD, community_attestation_message, witness_issuer_bytes,
};
use crate::error::{StoreError, StoreResult};
use crate::federation_sync_repo::{
    ApplyFederatedEventOutcome, FederatedAuthorityEventRecord, FederatedCommunityAttestationRecord,
    FederatedCorroborationRecord, FederatedSignalPayload, FederatedSignalRecord,
    FederatedSignalTargetRecord, FederationOutboxEvent, FederationPeerRow, NewOutboxEvent,
    TrustedPeerKey, decode_hex32_store, federation_event_signing_message, merge_json_key_union,
    normalize_ed25519_pubkey_hex, normalize_mtls_fingerprint, resolve_federated_response_kind,
    tier_rank, verify_federated_event_signature,
};
use crate::ledger_repo::{
    LedgerCheckpointOut, canonical_json, utc_now_iso, verify_checkpoint_hybrid_sig_with_epochs,
};
use crate::notifications_repo::{
    AlgedonicNotificationOut, AlgedonicNotificationsFeedOut, NewAlgedonicNotification,
    VALID_CATEGORIES, VALID_POLARITIES,
};
use crate::ports::{
    ApplyFederatedBatchOut, BoxFuture, FederationStorePort, NotificationStorePort,
    OutboxSignerContext, VaultStorePort,
};
use crate::pqc::{
    HybridKeypair, HybridSignatureEnvelope, verify_ed25519_strict_hex, verify_with_key_epochs,
};
use crate::territory_repo::{StoredRehabLogEntry, default_osc_rehab_policy};
use crate::vault_repo::{
    SealVaultInput, VaultSealReceiptOut, VaultVerificationOut, compute_territory_commitment_v2,
    generate_vault_seal_salt_hex, validate_sha256_hex, validate_token_field,
    vault_receipt_signing_message, verify_vault_sealing_signature,
};

use super::capital::{
    pg_evaluate_qsa_risk_alerts, pg_list_contracts_with_audit_scoped,
    pg_persist_equivocation_certificate,
};
use super::ledger::{
    PG_LEDGER_XACT_LOCK_KEY, pg_append_ledger_event, pg_consume_capability,
    pg_create_signed_checkpoint, pg_list_pqc_key_epochs,
};
use super::signals::pg_activate_escalation_stage;
use super::territory::{PG_TERRITORY_SUBTREE_SQL, pg_get_territory_ancestry};
use super::{
    PostgresCivicStore, pg_err, pg_load_and_replay_rehab, pg_persist_rehab_lattice,
};

pub(crate) async fn pg_record_algedonic_notification<C: GenericClient + Sync>(
    client: &C,
    input: &NewAlgedonicNotification<'_>,
) -> StoreResult<bool> {
    if !VALID_CATEGORIES.contains(&input.category) {
        return Err(StoreError::BadRequest(format!(
            "Categoria de notificação inválida: {}",
            input.category
        )));
    }
    if !VALID_POLARITIES.contains(&input.polarity) {
        return Err(StoreError::BadRequest(format!(
            "Polaridade de notificação inválida: {}",
            input.polarity
        )));
    }
    let dedup_key = sha256_hex(input.dedup_seed.as_bytes());
    let severity = i32::try_from(input.severity.clamp(1, 5)).unwrap_or(3);
    let rows = client
        .execute(
            "INSERT INTO algedonic_notifications (
                dedup_key, territory_id, category, polarity, severity,
                title, summary, source_code, entity_type, entity_id,
                payload_sha256, metadata_json, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
             ON CONFLICT(dedup_key) DO NOTHING",
            &[
                &dedup_key,
                &input.territory_id,
                &input.category,
                &input.polarity,
                &severity,
                &input.title,
                &input.summary,
                &input.source_code,
                &input.entity_type,
                &input.entity_id,
                &input.payload_sha256,
                &input.metadata_json,
                &input.created_at,
            ],
        )
        .await
        .map_err(|e| pg_err("record_algedonic_notif", e))?;
    Ok(rows > 0)
}

#[allow(clippy::too_many_arguments)]
async fn pg_record_provenance_notification<C: GenericClient + Sync>(
    client: &C,
    territory_id: &str,
    axis_code: &str,
    source_code: &str,
    source_label: &str,
    status: &str,
    reference_year: Option<i64>,
    records_count: i64,
    payload_sha256: Option<&str>,
    detail: &str,
    checked_at: &str,
) -> StoreResult<bool> {
    let year_txt = reference_year
        .map(|y| y.to_string())
        .unwrap_or_else(|| String::from("s/ano"));
    let hash_part = payload_sha256.unwrap_or("none");
    let count_norm = records_count.max(0);
    let dedup_seed = format!(
        "prov|{territory_id}|{source_code}|{status}|{year_txt}|{count_norm}|{hash_part}"
    );
    let meta = json!({
        "axis_code": axis_code,
        "status": status,
        "reference_year": reference_year,
        "records_count": count_norm,
    })
    .to_string();

    let (category, polarity, severity, title, summary) = if status == "entity_omission_verified" {
        (
            "omission",
            "pain",
            4,
            format!("Omissão oficial verificada · {source_label}"),
            format!("Eixo {axis_code} ({source_label}, ref. {year_txt}): {detail}"),
        )
    } else if status == "ingested" {
        (
            "data_update",
            "info",
            2,
            format!("Dados oficiais atualizados · {source_label}"),
            format!(
                "Eixo {axis_code} ({source_label}, ref. {year_txt}): {count_norm} registro(s) auditados."
            ),
        )
    } else {
        return Ok(false);
    };

    pg_record_algedonic_notification(
        client,
        &NewAlgedonicNotification {
            dedup_seed: &dedup_seed,
            territory_id: Some(territory_id),
            category,
            polarity,
            severity,
            title: &title,
            summary: &summary,
            source_code: Some(source_code),
            entity_type: Some("provenance"),
            entity_id: Some(source_code),
            payload_sha256,
            metadata_json: &meta,
            created_at: checked_at,
        },
    )
    .await
}

pub(crate) async fn pg_sync_notifications_from_data<C: GenericClient + Sync>(
    client: &C,
    territory_id: Option<&str>,
) -> StoreResult<usize> {
    let mut created = 0usize;
    let now = utc_now_iso();
    let scope_tid: Option<&str> = territory_id.map(str::trim).filter(|s| !s.is_empty());

    let prov_rows = if let Some(tid) = scope_tid {
        let sql = format!(
            "SELECT territory_id, axis_code, source_code, source_label, status,
                    reference_year::BIGINT, records_count, payload_sha256, detail, checked_at
             FROM territory_data_provenance
             WHERE territory_id IN ({PG_TERRITORY_SUBTREE_SQL})
               AND status IN ('entity_omission_verified', 'ingested')
             ORDER BY checked_at DESC
             LIMIT 250"
        );
        client
            .query(&sql, &[&tid])
            .await
            .map_err(|e| pg_err("sync_notif_prov_scoped", e))?
    } else {
        client
            .query(
                "SELECT territory_id, axis_code, source_code, source_label, status,
                        reference_year::BIGINT, records_count, payload_sha256, detail, checked_at
                 FROM territory_data_provenance
                 WHERE status IN ('entity_omission_verified', 'ingested')
                 ORDER BY checked_at DESC
                 LIMIT 250",
                &[],
            )
            .await
            .map_err(|e| pg_err("sync_notif_prov_all", e))?
    };

    for r in prov_rows {
        let tid: String = r.get(0);
        let axis_code: String = r.get(1);
        let source_code: String = r.get(2);
        let source_label: String = r.get(3);
        let status: String = r.get(4);
        let reference_year: Option<i64> = r.get(5);
        let records_count: i64 = r.get(6);
        let payload_sha256: Option<String> = r.get(7);
        let detail: String = r.get(8);
        let checked_at: String = r.get(9);
        if pg_record_provenance_notification(
            client,
            &tid,
            &axis_code,
            &source_code,
            &source_label,
            &status,
            reference_year,
            records_count,
            payload_sha256.as_deref(),
            &detail,
            &checked_at,
        )
        .await?
        {
            created += 1;
        }
    }

    let tid_arg = territory_id.map(str::trim).filter(|s| !s.is_empty());
    let contract_scope_tids: Vec<Option<String>> = if let Some(tid) = scope_tid {
        let sql = format!(
            "SELECT DISTINCT territory_id FROM public_contracts WHERE territory_id IN ({PG_TERRITORY_SUBTREE_SQL})"
        );
        client
            .query(&sql, &[&tid])
            .await
            .map_err(|e| pg_err("sync_notif_contract_tids", e))?
            .into_iter()
            .map(|r| Some(r.get(0)))
            .collect()
    } else {
        vec![None]
    };

    for ct_tid in &contract_scope_tids {
        let ct_arg = ct_tid.as_deref();
        if let Ok(div_contracts) =
            pg_list_contracts_with_audit_scoped(client, None, None, None, ct_arg, true).await
        {
            for c in div_contracts.into_iter().take(60) {
                let dedup_seed = format!(
                    "capdiv|{}|{}|{}|{}",
                    c.id, c.paid_value_cents, c.field_audit_irregularities, c.corroborated_signals
                );
                let title = format!("Divergência pago × campo · {}", c.contract_number);
                let summary = format!(
                    "{} ({:.1}% pago · R$ {:.2}): {}",
                    c.contractor_name,
                    c.paid_pct,
                    c.total_value_brl,
                    c.divergence_reasons.join("; ")
                );
                if pg_record_algedonic_notification(
                    client,
                    &NewAlgedonicNotification {
                        dedup_seed: &dedup_seed,
                        territory_id: Some(&c.territory_id),
                        category: "capital_divergence",
                        polarity: "pain",
                        severity: 5,
                        title: &title,
                        summary: &summary,
                        source_code: Some("pncp_contracts"),
                        entity_type: Some("contract"),
                        entity_id: Some(&c.id),
                        payload_sha256: None,
                        metadata_json: "{}",
                        created_at: &now,
                    },
                )
                .await?
                {
                    created += 1;
                }
            }
        }

        if let Ok(qsa_alerts) = pg_evaluate_qsa_risk_alerts(client, ct_arg).await {
            for alert in qsa_alerts.into_iter().take(40) {
                let dedup_seed = format!(
                    "qsa|{}|{}|{}|{}",
                    ct_arg.unwrap_or("br"),
                    alert.alert_kind,
                    alert.partner_doc_hash,
                    alert.contractor_ids.join(",")
                );
                let title = format!("Alerta societário QSA · {}", alert.partner_name);
                let sev = if alert.severity.eq_ignore_ascii_case("high") {
                    4
                } else {
                    3
                };
                if pg_record_algedonic_notification(
                    client,
                    &NewAlgedonicNotification {
                        dedup_seed: &dedup_seed,
                        territory_id: ct_arg.or(tid_arg),
                        category: "qsa_alert",
                        polarity: "pain",
                        severity: sev,
                        title: &title,
                        summary: &alert.detail,
                        source_code: Some("rfb_qsa"),
                        entity_type: Some("contractor"),
                        entity_id: alert.contractor_ids.first().map(String::as_str),
                        payload_sha256: None,
                        metadata_json: "{}",
                        created_at: &now,
                    },
                )
                .await?
                {
                    created += 1;
                }
            }
        }

        if let Ok(all_contracts) =
            pg_list_contracts_with_audit_scoped(client, None, None, None, ct_arg, false).await
        {
            let mut silent: Vec<_> = all_contracts
                .into_iter()
                .filter(|c| {
                    c.total_value_cents >= capiba_core::capital::HIGH_VALUE_SILENCE_CENTS
                        && c.total_signals == 0
                        && c.field_audits_count == 0
                })
                .collect();
            silent.sort_by(|a, b| {
                b.paid_value_cents
                    .cmp(&a.paid_value_cents)
                    .then_with(|| b.total_value_cents.cmp(&a.total_value_cents))
                    .then_with(|| a.id.cmp(&b.id))
            });
            for c in silent.into_iter().take(25) {
                let dedup_seed = format!("s3silent|{}|{}", c.id, c.total_value_cents);
                let title = format!("Silêncio de alto valor (S3*) · {}", c.contract_number);
                let summary = format!(
                    "{} — R$ {:.2} sem relatos nem vistorias em campo.",
                    c.contractor_name, c.total_value_brl
                );
                if pg_record_algedonic_notification(
                    client,
                    &NewAlgedonicNotification {
                        dedup_seed: &dedup_seed,
                        territory_id: Some(&c.territory_id),
                        category: "s3star_silence",
                        polarity: "pain",
                        severity: 3,
                        title: &title,
                        summary: &summary,
                        source_code: Some("s3star_queue"),
                        entity_type: Some("contract"),
                        entity_id: Some(&c.id),
                        payload_sha256: None,
                        metadata_json: "{}",
                        created_at: &now,
                    },
                )
                .await?
                {
                    created += 1;
                }
            }
        }
    }

    let cert_rows = client
        .query(
            "SELECT id, entity_type, entity_id, territory_id, claim_a_ref, claim_b_ref,
                    payload_sha256, created_at
             FROM equivocation_certificates
             ORDER BY created_at DESC, id ASC",
            &[],
        )
        .await
        .map_err(|e| pg_err("sync_notif_certs", e))?;
    let mut cert_kept = 0usize;
    for r in cert_rows {
        if cert_kept >= 40 {
            break;
        }
        let cid: String = r.get(0);
        let etype: String = r.get(1);
        let eid: String = r.get(2);
        let terr_id: String = r.get(3);
        let claim_a: String = r.get(4);
        let claim_b: String = r.get(5);
        let sha: String = r.get(6);
        let created_at: String = r.get(7);
        let in_scope = match scope_tid {
            None => true,
            Some(tid) => {
                terr_id == tid
                    || pg_get_territory_ancestry(client, &terr_id)
                        .await
                        .is_ok_and(|anc| anc.iter().any(|id| id == tid))
            }
        };
        if !in_scope {
            continue;
        }
        cert_kept += 1;
        let dedup_seed = format!("equiv|{cid}|{sha}");
        let title = format!("Certificado de equivocação · {etype}:{eid}");
        let summary = format!("Contradição verificada: {claim_a} vs {claim_b}.");
        if pg_record_algedonic_notification(
            client,
            &NewAlgedonicNotification {
                dedup_seed: &dedup_seed,
                territory_id: Some(&terr_id),
                category: "equivocation",
                polarity: "pain",
                severity: 5,
                title: &title,
                summary: &summary,
                source_code: Some("equivocation_crdt"),
                entity_type: Some(&etype),
                entity_id: Some(&eid),
                payload_sha256: Some(&sha),
                metadata_json: "{}",
                created_at: &created_at,
            },
        )
        .await?
        {
            created += 1;
        }
    }

    let sig_rows = if let Some(tid) = scope_tid {
        let sql = format!(
            "SELECT id, protocol_code, territory_id, trust_tier, severity::BIGINT, summary, updated_at
             FROM algedonic_signals
             WHERE territory_id IN ({PG_TERRITORY_SUBTREE_SQL})
               AND trust_tier IN ('alert_ready', 'escalated', 'resolved_confirmed')
             ORDER BY updated_at DESC
             LIMIT 80"
        );
        client
            .query(&sql, &[&tid])
            .await
            .map_err(|e| pg_err("sync_notif_sigs_scoped", e))?
    } else {
        client
            .query(
                "SELECT id, protocol_code, territory_id, trust_tier, severity::BIGINT, summary, updated_at
                 FROM algedonic_signals
                 WHERE trust_tier IN ('alert_ready', 'escalated', 'resolved_confirmed')
                 ORDER BY updated_at DESC
                 LIMIT 80",
                &[],
            )
            .await
            .map_err(|e| pg_err("sync_notif_sigs_all", e))?
    };

    for r in sig_rows {
        let id: String = r.get(0);
        let pcode: String = r.get(1);
        let tid: String = r.get(2);
        let tier: String = r.get(3);
        let severity: i64 = r.get(4);
        let summary: String = r.get(5);
        let updated_at: String = r.get(6);
        let (polarity, sev, label) = match tier.as_str() {
            "resolved_confirmed" => ("pleasure", 3, "Resolução comunitária confirmada"),
            "escalated" => ("pain", severity.max(4), "Sinal escalonado por contestação/SLA"),
            _ => ("pain", severity.max(3), "Alerta comunitário atingiu quórum"),
        };
        let dedup_seed = format!("sig|{id}|{tier}");
        let title = format!("{label} · {pcode}");
        if pg_record_algedonic_notification(
            client,
            &NewAlgedonicNotification {
                dedup_seed: &dedup_seed,
                territory_id: Some(&tid),
                category: "signal_lifecycle",
                polarity,
                severity: sev,
                title: &title,
                summary: &summary,
                source_code: Some("algedonia_signals"),
                entity_type: Some("signal"),
                entity_id: Some(&id),
                payload_sha256: None,
                metadata_json: "{}",
                created_at: &updated_at,
            },
        )
        .await?
        {
            created += 1;
        }
    }

    Ok(created)
}

impl NotificationStorePort for PostgresCivicStore {
    fn list_algedonic_notifications<'a>(
        &'a self,
        territory_id: Option<&'a str>,
        polarity: Option<&'a str>,
        category: Option<&'a str>,
        before_id: Option<i64>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<AlgedonicNotificationsFeedOut>> {
        Box::pin(async move {
            if let Some(pol) = polarity.map(str::trim).filter(|s| !s.is_empty())
                && !VALID_POLARITIES.contains(&pol)
            {
                return Err(StoreError::BadRequest(format!(
                    "Filtro polarity inválido '{pol}'. Use: pain, pleasure ou info."
                )));
            }
            if let Some(cat) = category.map(str::trim).filter(|s| !s.is_empty())
                && !VALID_CATEGORIES.contains(&cat)
            {
                return Err(StoreError::BadRequest(format!(
                    "Filtro category inválido '{cat}'."
                )));
            }

            let client = self.client().await?;
            let mut base_clauses: Vec<String> = Vec::new();
            let mut str_vals: Vec<String> = Vec::new();
            enum Slot {
                Str(usize),
                I64(i64),
            }
            let mut slots: Vec<Slot> = Vec::new();

            if let Some(tid) = territory_id.map(str::trim).filter(|s| !s.is_empty()) {
                str_vals.push(tid.to_owned());
                slots.push(Slot::Str(str_vals.len() - 1));
                let p = slots.len();
                base_clauses.push(format!(
                    "(n.territory_id = ${p} OR n.territory_id IN (WITH RECURSIVE territory_subtree(id, depth) AS (SELECT id, 0 FROM territories WHERE id = ${p} UNION ALL SELECT t2.id, st.depth + 1 FROM territories t2 JOIN territory_subtree st ON t2.parent_id = st.id WHERE st.depth < 16) SELECT id FROM territory_subtree))"
                ));
            }
            if let Some(cat) = category.map(str::trim).filter(|s| !s.is_empty()) {
                str_vals.push(cat.to_owned());
                slots.push(Slot::Str(str_vals.len() - 1));
                base_clauses.push(format!("n.category = ${}", slots.len()));
            }

            let base_where = if base_clauses.is_empty() {
                String::new()
            } else {
                format!(" WHERE {}", base_clauses.join(" AND "))
            };

            let stats_sql = format!(
                "SELECT
                    COUNT(*)::BIGINT,
                    COALESCE(SUM(CASE WHEN n.polarity = 'pain' THEN 1 ELSE 0 END), 0)::BIGINT,
                    COALESCE(SUM(CASE WHEN n.polarity = 'pleasure' THEN 1 ELSE 0 END), 0)::BIGINT,
                    COALESCE(SUM(CASE WHEN n.polarity = 'info' THEN 1 ELSE 0 END), 0)::BIGINT,
                    COALESCE(MAX(n.id), 0)::BIGINT
                 FROM algedonic_notifications n{base_where}"
            );
            let base_params: Vec<&(dyn ToSql + Sync)> = slots
                .iter()
                .map(|slot| match slot {
                    Slot::Str(i) => &str_vals[*i] as &(dyn ToSql + Sync),
                    Slot::I64(v) => v as &(dyn ToSql + Sync),
                })
                .collect();
            let srow = client
                .query_one(&stats_sql, &base_params)
                .await
                .map_err(|e| pg_err("list_notifs_stats", e))?;
            let total_count: i64 = srow.get(0);
            let pain_count: i64 = srow.get(1);
            let pleasure_count: i64 = srow.get(2);
            let info_count: i64 = srow.get(3);
            let latest_id: i64 = srow.get(4);

            let mut list_clauses = base_clauses;
            if let Some(pol) = polarity.map(str::trim).filter(|s| !s.is_empty()) {
                str_vals.push(pol.to_owned());
                slots.push(Slot::Str(str_vals.len() - 1));
                list_clauses.push(format!("n.polarity = ${}", slots.len()));
            }
            if let Some(bid) = before_id.filter(|&v| v > 0) {
                slots.push(Slot::I64(bid));
                list_clauses.push(format!("n.id < ${}", slots.len()));
            }
            let list_where = if list_clauses.is_empty() {
                String::new()
            } else {
                format!(" WHERE {}", list_clauses.join(" AND "))
            };
            let lim_i64 = limit.clamp(1, 200) as i64;
            slots.push(Slot::I64(lim_i64));
            let p_lim = slots.len();

            let items_sql = format!(
                "SELECT
                    n.id, n.territory_id, t.name, n.category, n.polarity, n.severity::BIGINT,
                    n.title, n.summary, n.source_code, n.entity_type, n.entity_id,
                    n.payload_sha256, n.created_at
                 FROM algedonic_notifications n
                 LEFT JOIN territories t ON t.id = n.territory_id
                 {list_where}
                 ORDER BY n.id DESC
                 LIMIT ${p_lim}"
            );
            let list_params: Vec<&(dyn ToSql + Sync)> = slots
                .iter()
                .map(|slot| match slot {
                    Slot::Str(i) => &str_vals[*i] as &(dyn ToSql + Sync),
                    Slot::I64(v) => v as &(dyn ToSql + Sync),
                })
                .collect();
            let rows = client
                .query(&items_sql, &list_params)
                .await
                .map_err(|e| pg_err("list_notifs_items", e))?;
            let items: Vec<AlgedonicNotificationOut> = rows
                .into_iter()
                .map(|r| AlgedonicNotificationOut {
                    id: r.get(0),
                    territory_id: r.get(1),
                    territory_name: r.get(2),
                    category: r.get(3),
                    polarity: r.get(4),
                    severity: r.get(5),
                    title: r.get(6),
                    summary: r.get(7),
                    source_code: r.get(8),
                    entity_type: r.get(9),
                    entity_id: r.get(10),
                    payload_sha256: r.get(11),
                    created_at: r.get(12),
                })
                .collect();

            Ok(AlgedonicNotificationsFeedOut {
                permanent: true,
                total_count,
                pain_count,
                pleasure_count,
                info_count,
                latest_id,
                items,
            })
        })
    }
}

impl VaultStorePort for PostgresCivicStore {
    fn seal_temporal_vault_evidence<'a>(
        &'a self,
        kp: Arc<HybridKeypair>,
        input: &'a SealVaultInput,
    ) -> BoxFuture<'a, StoreResult<VaultSealReceiptOut>> {
        Box::pin(async move {
            self.ensure_writable()?;
            let norm_sha = validate_sha256_hex(&input.evidence_sha256)?;
            let clean_cat = validate_token_field(&input.category, "category", 128)?;
            let clean_nonce = validate_token_field(&input.nonce, "nonce", 256)?;
            let clean_terr = match input
                .territory_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(t) => Some(validate_token_field(t, "territory_id", 128)?),
                None => None,
            };

            let norm_pk = input.sealing_pubkey_hex.trim().to_ascii_lowercase();
            let norm_sig = input.sealing_signature_hex.trim().to_ascii_lowercase();
            if !verify_vault_sealing_signature(
                &norm_pk,
                &norm_sig,
                &norm_sha,
                clean_terr.as_deref(),
                &clean_cat,
                &clean_nonce,
                input.protective_mode,
            ) {
                return Err(StoreError::Auth {
                    status: 401,
                    message: String::from("Assinatura Ed25519 de selagem no cofre inválida."),
                });
            }

            let mut client = self.client().await?;
            let tx = client
                .transaction()
                .await
                .map_err(|e| pg_err("seal_vault_tx", e))?;

            let mut territory_pop_opt: Option<i64> = None;
            let mut territory_level_opt: Option<String> = None;
            if let Some(ref tid) = clean_terr {
                let level_row = tx
                    .query_opt("SELECT level FROM territories WHERE id = $1", &[&tid])
                    .await
                    .map_err(|e| pg_err("seal_vault_terr", e))?;
                let Some(lrow) = level_row else {
                    return Err(StoreError::NotFound(format!(
                        "Território inexistente: {tid}"
                    )));
                };
                territory_level_opt = Some(lrow.get::<_, String>(0));
                let pop_row = tx
                    .query_opt(
                        "SELECT metric_value_x10000
                         FROM territory_indicators
                         WHERE territory_id = $1 AND metric_key = 'populacao_total'
                         ORDER BY reference_year DESC
                         LIMIT 1",
                        &[&tid],
                    )
                    .await
                    .map_err(|e| pg_err("seal_vault_pop", e))?;
                territory_pop_opt = pop_row
                    .map(|r| (r.get::<_, i64>(0) / 10_000).max(0));
            }

            let should_blind = input.protective_mode
                || (clean_terr.is_some()
                    && capiba_core::privacy::requires_small_cell_suppression_for_level(
                        territory_pop_opt,
                        capiba_core::privacy::MIN_SIGNAL_DISCLOSURE_K,
                        territory_level_opt.as_deref(),
                    ));
            let (territory_commitment, seal_salt_hex) = if should_blind {
                if let Some(ref tid) = clean_terr {
                    let salt_hex = generate_vault_seal_salt_hex();
                    let commitment = compute_territory_commitment_v2(tid, &salt_hex);
                    (Some(commitment), Some(salt_hex))
                } else {
                    (None, None)
                }
            } else {
                (None, None)
            };
            let persisted_terr: Option<String> = if should_blind { None } else { clean_terr };

            let cap_id_hex =
                sha256_hex(format!("capiba:vault:v1|{norm_pk}|{clean_nonce}").as_bytes());
            let expires_at = (Utc::now() + Duration::hours(24)).to_rfc3339();
            if !pg_consume_capability(&tx, &cap_id_hex, &expires_at).await? {
                return Err(StoreError::Auth {
                    status: 401,
                    message: String::from("Nonce de selagem já utilizado (replay bloqueado)."),
                });
            }

            let seal_id = Uuid::new_v4().to_string();
            let now_str = utc_now_iso();

            let ledger_entry = pg_append_ledger_event(
                &tx,
                "temporal_vault_sealed",
                &seal_id,
                &json!({
                    "seal_id": seal_id,
                    "evidence_sha256": norm_sha,
                    "territory_id": persisted_terr,
                    "territory_commitment": territory_commitment,
                    "blinded": should_blind,
                    "category": clean_cat,
                    "sealing_pubkey_hex": norm_pk,
                }),
                Some(&now_str),
            )
            .await?;

            let receipt_payload = json!({
                "version": "capiba:vault-receipt:v1",
                "seal_id": seal_id,
                "evidence_sha256": norm_sha,
                "territory_id": persisted_terr,
                "territory_commitment": territory_commitment,
                "blinded": should_blind,
                "category": clean_cat,
                "sealing_pubkey_hex": norm_pk,
                "sealing_signature_hex": norm_sig,
                "ledger_seq": ledger_entry.seq,
                "ledger_entry_hash": ledger_entry.entry_hash,
                "ledger_payload_hash": ledger_entry.payload_hash,
                "created_at": now_str,
            });
            let receipt_payload_canonical = canonical_json(&receipt_payload);
            let receipt_sha256 = sha256_hex(receipt_payload_canonical.as_bytes());
            let sign_msg = vault_receipt_signing_message(&seal_id, &receipt_sha256);
            let pqc_signature = kp.sign(sign_msg.as_bytes())?;
            let server_public_key = kp.public_key_info();

            let full_receipt = json!({
                "payload": receipt_payload,
                "receipt_sha256": receipt_sha256,
                "pqc_signature": pqc_signature,
                "server_public_key_fingerprint": server_public_key.key_fingerprint_sha256,
            });
            let receipt_json = canonical_json(&full_receipt);

            tx.execute(
                "INSERT INTO temporal_vault_seals (
                    id, evidence_sha256, territory_id, category,
                    sealing_pubkey_hex, sealing_signature_hex,
                    receipt_json, receipt_sha256, ledger_seq, created_at
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
                &[
                    &seal_id,
                    &norm_sha,
                    &persisted_terr,
                    &clean_cat,
                    &norm_pk,
                    &norm_sig,
                    &receipt_json,
                    &receipt_sha256,
                    &ledger_entry.seq,
                    &now_str,
                ],
            )
            .await
            .map_err(|e| pg_err("seal_vault_insert", e))?;

            tx.commit()
                .await
                .map_err(|e| pg_err("seal_vault_commit", e))?;

            Ok(VaultSealReceiptOut {
                seal_id,
                evidence_sha256: norm_sha,
                territory_id: persisted_terr,
                territory_commitment,
                seal_salt_hex,
                blinded: should_blind,
                category: clean_cat,
                sealing_pubkey_hex: norm_pk,
                sealing_signature_hex: norm_sig,
                receipt_json,
                receipt_sha256,
                pqc_signature,
                server_public_key,
                ledger_seq: ledger_entry.seq,
                ledger_entry_hash: ledger_entry.entry_hash,
                created_at: now_str,
            })
        })
    }

    fn verify_temporal_vault_seal<'a>(
        &'a self,
        kp: Arc<HybridKeypair>,
        seal_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<VaultVerificationOut>> {
        Box::pin(async move {
            let client = self.client().await?;
            let row_opt = client
                .query_opt(
                    "SELECT id, evidence_sha256, territory_id, category,
                            sealing_pubkey_hex, sealing_signature_hex,
                            receipt_json, receipt_sha256, ledger_seq, created_at
                     FROM temporal_vault_seals
                     WHERE id = $1",
                    &[&seal_id],
                )
                .await
                .map_err(|e| pg_err("verify_vault_select", e))?;
            let Some(r) = row_opt else {
                return Err(StoreError::NotFound(format!(
                    "Selo do cofre temporal inexistente: {seal_id}"
                )));
            };
            let id: String = r.get(0);
            let evidence_sha256: String = r.get(1);
            let territory_id: Option<String> = r.get(2);
            let category: String = r.get(3);
            let sealing_pubkey_hex: String = r.get(4);
            let sealing_signature_hex: String = r.get(5);
            let receipt_json: String = r.get(6);
            let receipt_sha256: String = r.get(7);
            let ledger_seq: i64 = r.get(8);
            let created_at: String = r.get(9);

            let parsed_receipt: Option<Value> = serde_json::from_str(&receipt_json).ok();
            let payload_opt = parsed_receipt.as_ref().and_then(|v| v.get("payload"));

            let receipt_hash_valid = payload_opt.is_some_and(|payload| {
                let recomputed = sha256_hex(canonical_json(payload).as_bytes());
                let embedded = parsed_receipt
                    .as_ref()
                    .and_then(|v| v.get("receipt_sha256"))
                    .and_then(Value::as_str);
                recomputed == receipt_sha256 && embedded == Some(receipt_sha256.as_str())
            });

            let fields_consistent = payload_opt.is_some_and(|payload| {
                let p_terr = payload.get("territory_id").and_then(Value::as_str);
                payload.get("version").and_then(Value::as_str) == Some("capiba:vault-receipt:v1")
                    && payload.get("seal_id").and_then(Value::as_str) == Some(id.as_str())
                    && payload.get("evidence_sha256").and_then(Value::as_str)
                        == Some(evidence_sha256.as_str())
                    && p_terr == territory_id.as_deref()
                    && payload.get("category").and_then(Value::as_str) == Some(category.as_str())
                    && payload.get("sealing_pubkey_hex").and_then(Value::as_str)
                        == Some(sealing_pubkey_hex.as_str())
                    && payload.get("sealing_signature_hex").and_then(Value::as_str)
                        == Some(sealing_signature_hex.as_str())
                    && payload.get("ledger_seq").and_then(Value::as_i64) == Some(ledger_seq)
                    && payload.get("created_at").and_then(Value::as_str)
                        == Some(created_at.as_str())
            });

            let pqc_epochs = pg_list_pqc_key_epochs(&client).await.unwrap_or_default();
            let pqc_signature_valid = parsed_receipt
                .as_ref()
                .and_then(|v| v.get("pqc_signature"))
                .and_then(|s| serde_json::from_value::<HybridSignatureEnvelope>(s.clone()).ok())
                .is_some_and(|env| {
                    let msg = vault_receipt_signing_message(&id, &receipt_sha256);
                    verify_with_key_epochs(&kp, &pqc_epochs, ledger_seq, msg.as_bytes(), &env)
                });

            let l_opt = client
                .query_opt(
                    "SELECT payload_json, payload_hash, entry_hash
                     FROM audit_ledger
                     WHERE seq = $1 AND event_type = 'temporal_vault_sealed' AND entity_id = $2",
                    &[&ledger_seq, &id],
                )
                .await
                .map_err(|e| pg_err("verify_vault_ledger", e))?;
            let ledger_present = l_opt.is_some_and(|lr| {
                let l_json: String = lr.get(0);
                let l_payload_hash: String = lr.get(1);
                let l_entry_hash: String = lr.get(2);
                let entry_match = payload_opt.is_some_and(|p| {
                    p.get("ledger_entry_hash").and_then(Value::as_str)
                        == Some(l_entry_hash.as_str())
                        && p.get("ledger_payload_hash").and_then(Value::as_str)
                            == Some(l_payload_hash.as_str())
                });
                let content_match =
                    serde_json::from_str::<Value>(&l_json)
                        .ok()
                        .is_some_and(|lv| {
                            lv.get("seal_id").and_then(Value::as_str) == Some(id.as_str())
                                && lv.get("evidence_sha256").and_then(Value::as_str)
                                    == Some(evidence_sha256.as_str())
                                && lv.get("sealing_pubkey_hex").and_then(Value::as_str)
                                    == Some(sealing_pubkey_hex.as_str())
                        });
                entry_match && content_match
            });

            let valid =
                receipt_hash_valid && pqc_signature_valid && ledger_present && fields_consistent;
            let reason = if valid {
                String::from(
                    "Selo íntegro: hash do recibo, assinatura PQC e âncora no audit_ledger verificados.",
                )
            } else {
                let mut issues = Vec::new();
                if !receipt_hash_valid {
                    issues.push("hash do recibo inválido");
                }
                if !fields_consistent {
                    issues.push("divergência entre colunas e recibo");
                }
                if !pqc_signature_valid {
                    issues.push("assinatura PQC inválida");
                }
                if !ledger_present {
                    issues.push("âncora ausente ou divergente no audit_ledger");
                }
                format!(
                    "Falha de verificação do cofre temporal: {}.",
                    issues.join("; ")
                )
            };

            let cp_rows = client
                .query(
                    "SELECT id, seq_start, seq_end, entry_count, merkle_root, last_entry_hash,
                            external_anchor_ref, signature_scheme, signature_hex, created_at
                     FROM ledger_checkpoints
                     WHERE $1 BETWEEN seq_start AND seq_end
                       AND external_anchor_ref IS NOT NULL
                       AND BTRIM(external_anchor_ref) <> ''
                     ORDER BY id DESC",
                    &[&ledger_seq],
                )
                .await
                .unwrap_or_default();
            let externally_anchored = cp_rows.into_iter().any(|r| {
                let cp = LedgerCheckpointOut {
                    id: r.get(0),
                    seq_start: r.get(1),
                    seq_end: r.get(2),
                    entry_count: r.get(3),
                    merkle_root: r.get(4),
                    last_entry_hash: r.get(5),
                    external_anchor_ref: r.get(6),
                    signature_scheme: r.get(7),
                    signature_hex: r.get(8),
                    created_at: r.get(9),
                };
                verify_checkpoint_hybrid_sig_with_epochs(&cp, &kp, &pqc_epochs) == Some(true)
            });

            Ok(VaultVerificationOut {
                seal_id: id,
                valid,
                receipt_hash_valid,
                pqc_signature_valid,
                ledger_present,
                fields_consistent,
                evidence_sha256,
                territory_id,
                category,
                sealing_pubkey_hex,
                receipt_sha256,
                ledger_seq,
                created_at,
                reason,
                externally_anchored,
            })
        })
    }
}

fn row_to_pg_outbox_event(r: &Row) -> FederationOutboxEvent {
    FederationOutboxEvent {
        seq: r.get(0),
        origin_node_id: r.get(1),
        origin_seq: r.get(2),
        event_id: r.get(3),
        event_type: r.get(4),
        entity_id: r.get(5),
        natural_key: r.get(6),
        payload_json: r.get(7),
        actor_proof_json: r.get(8),
        urgent: r.get::<_, i32>(9) != 0,
        created_at: r.get(10),
        node_sig_hex: r.get(11),
    }
}

pub(crate) async fn pg_enqueue_outbox_event<C: GenericClient + Sync>(
    client: &C,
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

    if let Some(r) = client
        .query_opt(
            "SELECT seq, origin_node_id, origin_seq, event_id, event_type, entity_id,
                    natural_key, payload_json, actor_proof_json, urgent, created_at, node_sig_hex
             FROM federation_outbox_events
             WHERE event_id = $1",
            &[&event_id],
        )
        .await
        .map_err(|e| pg_err("outbox_existing", e))?
    {
        return Ok(row_to_pg_outbox_event(&r));
    }

    let origin_seq: i64 = client
        .query_one(
            "SELECT COALESCE(MAX(origin_seq), 0) + 1
             FROM federation_outbox_events
             WHERE origin_node_id = $1",
            &[&origin_node_id],
        )
        .await
        .map_err(|e| pg_err("outbox_origin_seq", e))?
        .get(0);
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

    let urgent_i32 = i32::from(input.urgent);
    let seq: i64 = client
        .query_one(
            "INSERT INTO federation_outbox_events (
                origin_node_id, origin_seq, event_id, event_type, entity_id,
                natural_key, payload_json, actor_proof_json, urgent, created_at, node_sig_hex
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
             RETURNING seq",
            &[
                &origin_node_id,
                &origin_seq,
                &event_id,
                &event_type,
                &entity_id,
                &natural_key,
                &input.payload_json,
                &actor_proof_json,
                &urgent_i32,
                &created_at,
                &node_sig_hex,
            ],
        )
        .await
        .map_err(|e| pg_err("outbox_insert", e))?
        .get(0);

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

pub(crate) async fn pg_emit_outbox_event<C: GenericClient + Sync>(
    client: &C,
    ctx: &OutboxSignerContext,
    event_type: &str,
    entity_id: &str,
    natural_key: &str,
    payload: &Value,
    urgent: bool,
) -> StoreResult<FederationOutboxEvent> {
    let sk = SigningKey::from_bytes(&ctx.ed_signing_seed_bytes);
    pg_enqueue_outbox_event(
        client,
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
    .await
}

pub(crate) async fn pg_build_signal_sync_payload<C: GenericClient + Sync>(
    client: &C,
    signal_id: &str,
) -> StoreResult<Value> {
    let sig_row = client
        .query_opt(
            "SELECT id, protocol_code, territory_id, facility_id, policy_domain_code,
                    demand_nature, federative_sphere, primary_authority_unit_id,
                    current_escalation_stage::BIGINT, severity::BIGINT, summary,
                    external_protocol_channel, external_protocol_code,
                    location_verification_status, reporter_pseudonym_hash, reporter_pep_declared,
                    carcara_collected, carcara_verbal_consent,
                    author_corroborate_nullifier, author_attest_nullifier,
                    trust_tier, algedonic_score_x100, created_at, updated_at, sla_due_at
             FROM algedonic_signals WHERE id = $1",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("build_signal_sync_sig", e))?;
    let Some(sr) = sig_row else {
        return Err(StoreError::NotFound(format!(
            "Sinal inexistente: {signal_id}"
        )));
    };
    let signal = FederatedSignalRecord {
        id: sr.get(0),
        protocol_code: sr.get(1),
        territory_id: sr.get(2),
        facility_id: sr.get(3),
        policy_domain_code: sr.get(4),
        demand_nature: sr.get(5),
        federative_sphere: sr.get(6),
        primary_authority_unit_id: sr.get(7),
        current_escalation_stage: sr.get(8),
        severity: sr.get(9),
        summary: sr.get(10),
        external_protocol_channel: sr.get(11),
        external_protocol_code: sr.get(12),
        location_verification_status: sr.get(13),
        reporter_pseudonym_hash: sr.get(14),
        reporter_pep_declared: sr.get::<_, i32>(15) != 0,
        carcara_collected: sr.get::<_, Option<i32>>(16).unwrap_or(0) != 0,
        carcara_verbal_consent: sr.get::<_, Option<i32>>(17).unwrap_or(0) != 0,
        author_corroborate_nullifier: sr.get(18),
        author_attest_nullifier: sr.get(19),
        trust_tier: sr.get(20),
        algedonic_score_x100: sr.get(21),
        created_at: sr.get(22),
        updated_at: sr.get(23),
        sla_due_at: sr.get(24),
    };

    let targets: Vec<FederatedSignalTargetRecord> = client
        .query(
            "SELECT id, authority_unit_id, mandate_id, raci_role, activation_stage::BIGINT,
                    assignment_origin, added_by_org_id, justification, status, created_at, updated_at
             FROM signal_authority_targets
             WHERE signal_id = $1
             ORDER BY activation_stage ASC, id ASC",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("build_signal_sync_targets", e))?
        .into_iter()
        .map(|r| FederatedSignalTargetRecord {
            id: r.get(0),
            authority_unit_id: r.get(1),
            mandate_id: r.get(2),
            raci_role: r.get(3),
            activation_stage: r.get(4),
            assignment_origin: r.get(5),
            added_by_org_id: r.get(6),
            justification: r.get(7),
            status: r.get(8),
            created_at: r.get(9),
            updated_at: r.get(10),
        })
        .collect();

    let corroborations: Vec<FederatedCorroborationRecord> = client
        .query(
            "SELECT corroborator_type, corroborator_ref_hash, community_org_id, note, actor_pep_declared, action_nullifier, created_at
             FROM signal_corroborations
             WHERE signal_id = $1
             ORDER BY created_at ASC, id ASC",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("build_signal_sync_corr", e))?
        .into_iter()
        .map(|r| FederatedCorroborationRecord {
            corroborator_type: r.get(0),
            corroborator_ref_hash: r.get(1),
            community_org_id: r.get(2),
            note: r.get(3),
            actor_pep_declared: r.get::<_, i32>(4) != 0,
            action_nullifier: r.get(5),
            created_at: r.get(6),
        })
        .collect();

    let authority_events: Vec<FederatedAuthorityEventRecord> = client
        .query(
            "SELECT id, authority_unit_id, community_org_id, event_kind, stage::BIGINT,
                    summary, evidence_hash, verified_by_authority, response_kind, created_at
             FROM authority_events
             WHERE signal_id = $1
             ORDER BY created_at ASC, id ASC",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("build_signal_sync_events", e))?
        .into_iter()
        .map(|r| FederatedAuthorityEventRecord {
            id: r.get(0),
            authority_unit_id: r.get(1),
            community_org_id: r.get(2),
            event_kind: r.get(3),
            stage: r.get(4),
            summary: r.get(5),
            evidence_hash: r.get(6),
            verified_by_authority: r.get::<_, i32>(7) != 0,
            response_kind: r.get(8),
            created_at: r.get(9),
        })
        .collect();

    let community_attestations: Vec<FederatedCommunityAttestationRecord> = client
        .query(
            "SELECT id, action_kind, contested_authority_id, actor_pubkey_hex,
                    actor_signature_hex, summary, evidence_hash, actor_pep_declared, action_nullifier, created_at
             FROM signal_community_attestations
             WHERE signal_id = $1
             ORDER BY created_at ASC, id ASC",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("build_signal_sync_atts", e))?
        .into_iter()
        .map(|r| FederatedCommunityAttestationRecord {
            id: r.get(0),
            action_kind: r.get(1),
            contested_authority_id: r.get(2),
            actor_pubkey_hex: r.get(3),
            actor_signature_hex: r.get(4),
            summary: r.get(5),
            evidence_hash: r.get(6),
            actor_pep_declared: r.get::<_, i32>(7) != 0,
            action_nullifier: r.get(8),
            created_at: r.get(9),
        })
        .collect();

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

pub(crate) async fn pg_emit_signal_outbox_event<C: GenericClient + Sync>(
    client: &C,
    ctx: &OutboxSignerContext,
    signal_id: &str,
    urgent: bool,
) -> StoreResult<()> {
    let payload = pg_build_signal_sync_payload(client, signal_id).await?;
    let _ = pg_emit_outbox_event(
        client,
        ctx,
        "algedonic_signals",
        signal_id,
        signal_id,
        &payload,
        urgent,
    )
    .await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn pg_persist_equivocation_if_absent<C: GenericClient + Sync>(
    client: &C,
    entity_type: &str,
    entity_id: &str,
    territory_id: &str,
    claim_a_ref: &str,
    claim_b_ref: &str,
    kind: &str,
    cert: &EquivocationCertificate,
    now_str: &str,
) -> StoreResult<()> {
    let exists: bool = client
        .query_one(
            "SELECT EXISTS(
                SELECT 1 FROM equivocation_certificates
                WHERE entity_type = $1 AND entity_id = $2 AND claim_a_ref = $3 AND claim_b_ref = $4
             )",
            &[&entity_type, &entity_id, &claim_a_ref, &claim_b_ref],
        )
        .await
        .map_err(|e| pg_err("equiv_exists", e))?
        .get(0);
    if !exists {
        pg_persist_equivocation_certificate(
            client,
            entity_type,
            entity_id,
            territory_id,
            claim_a_ref,
            claim_b_ref,
            kind,
            cert,
            now_str,
        )
        .await?;
    }
    Ok(())
}

async fn pg_apply_rehab_state_event<C: GenericClient + Sync>(
    client: &C,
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
            client
                .execute(
                    "INSERT INTO community_orgs (
                        id, name, territory_id, org_type, verification_status, created_at
                     ) VALUES ($1, $2, $3, $4, 'pending', $5)
                     ON CONFLICT(id) DO NOTHING",
                    &[&org_id, &name, &territory_id, &org_type, &created_at],
                )
                .await
                .map_err(|e| pg_err("apply_rehab_org_insert", e))?;
        }
    }

    let policy = default_osc_rehab_policy();
    let (mut local_lattice, local_logs, local_vigil, _) =
        pg_load_and_replay_rehab(client, org_id).await?;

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

    pg_persist_rehab_lattice(client, org_id, &local_lattice, &merged_logs, merged_vigil, now_str)
        .await
}

async fn pg_apply_official_channel_event<C: GenericClient + Sync>(
    client: &C,
    event: &FederationOutboxEvent,
    payload: &Value,
) -> StoreResult<()> {
    let authority_id = payload
        .get("authority_unit_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(event.entity_id.as_str());

    let row = client
        .query_opt(
            "SELECT official_channels_json FROM authority_units WHERE id = $1",
            &[&authority_id],
        )
        .await
        .map_err(|e| pg_err("apply_channel_select", e))?;
    let Some(r) = row else {
        return Err(StoreError::NotFound(format!(
            "Autoridade inexistente: {authority_id}"
        )));
    };
    let current_raw: String = r.get(0);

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
    client
        .execute(
            "UPDATE authority_units SET official_channels_json = $1 WHERE id = $2",
            &[&merged, &authority_id],
        )
        .await
        .map_err(|e| pg_err("apply_channel_update", e))?;
    Ok(())
}

async fn pg_apply_municipality_activated_event<C: GenericClient + Sync>(
    client: &C,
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
        let parent_exists: bool = client
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM territories WHERE id = $1)",
                &[&pid],
            )
            .await
            .map_err(|e| pg_err("apply_mun_parent_exists", e))?
            .get(0);
        if !parent_exists && pid.starts_with("br-") {
            let _ = client
                .execute(
                    "INSERT INTO territories (id, parent_id, level, name, created_at)
                     VALUES ('br', NULL, 'country', 'Brasil', $1)
                     ON CONFLICT(id) DO NOTHING",
                    &[&created_at],
                )
                .await;
            let state_name = payload
                .get("state_name")
                .and_then(Value::as_str)
                .unwrap_or(pid);
            client
                .execute(
                    "INSERT INTO territories (id, parent_id, level, name, created_at)
                     VALUES ($1, 'br', 'state', $2, $3)
                     ON CONFLICT(id) DO NOTHING",
                    &[&pid, &state_name, &created_at],
                )
                .await
                .map_err(|e| pg_err("apply_mun_state", e))?;
        }
    }

    client
        .execute(
            "INSERT INTO territories (
                id, parent_id, level, name, ibge_code, geometry_ref,
                centroid_lat, centroid_lon, metadata_json, created_at
             ) VALUES ($1, $2, 'municipality', $3, $4, $5, $6, $7, $8, $9)
             ON CONFLICT(id) DO UPDATE SET
                geometry_ref = COALESCE(EXCLUDED.geometry_ref, territories.geometry_ref),
                centroid_lat = COALESCE(EXCLUDED.centroid_lat, territories.centroid_lat),
                centroid_lon = COALESCE(EXCLUDED.centroid_lon, territories.centroid_lon),
                metadata_json = CASE
                    WHEN territories.metadata_json = '{}' THEN EXCLUDED.metadata_json
                    ELSE territories.metadata_json
                END",
            &[
                &territory_id,
                &parent_id,
                &name,
                &ibge_code,
                &geometry_ref,
                &centroid_lat,
                &centroid_lon,
                &metadata_json,
                &created_at,
            ],
        )
        .await
        .map_err(|e| pg_err("apply_mun_insert", e))?;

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
        client
            .execute(
                "INSERT INTO municipalities_catalog (
                    ibge_code, name, uf, state_name, region_name, normalized_name,
                    centroid_lat, centroid_lon, updated_at
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                 ON CONFLICT(ibge_code) DO NOTHING",
                &[
                    &code,
                    &name,
                    &uf,
                    &state_name,
                    &region_name,
                    &norm_name,
                    &centroid_lat,
                    &centroid_lon,
                    &now_str,
                ],
            )
            .await
            .map_err(|e| pg_err("apply_mun_catalog", e))?;
    }
    Ok(())
}

async fn pg_apply_algedonic_signal_event<C: GenericClient + Sync>(
    client: &C,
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
        client
            .execute(
                "INSERT INTO community_orgs (
                    id, name, territory_id, org_type, verification_status,
                    public_key_pem, contact_public_json, created_at
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                 ON CONFLICT(id) DO NOTHING",
                &[
                    &org.id,
                    &org.name,
                    &org.territory_id,
                    &org.org_type,
                    &org.verification_status,
                    &org.public_key_pem,
                    &org.contact_public_json,
                    &org.created_at,
                ],
            )
            .await
            .map_err(|e| pg_err("apply_sig_org", e))?;
    }

    if let Some(ref sig_in) = parsed.signal {
        let stage_i32 = i32::try_from(sig_in.current_escalation_stage.clamp(1, 4)).unwrap_or(1);
        let sev_i32 = i32::try_from(sig_in.severity.clamp(1, 5)).unwrap_or(3);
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
        let rep_pep_i32 = i32::from(sig_in.reporter_pep_declared);
        let carcara_col_i32 = i32::from(sig_in.carcara_collected);
        let carcara_consent_i32 = i32::from(sig_in.carcara_collected && sig_in.carcara_verbal_consent);
        client
            .execute(
                "INSERT INTO algedonic_signals (
                    id, protocol_code, territory_id, facility_id, policy_domain_code,
                    demand_nature, federative_sphere, primary_authority_unit_id,
                    current_escalation_stage, severity, summary,
                    external_protocol_channel, external_protocol_code,
                    location_verification_status, reporter_pseudonym_hash, reporter_pep_declared,
                    carcara_collected, carcara_verbal_consent,
                    author_corroborate_nullifier, author_attest_nullifier,
                    trust_tier, algedonic_score_x100, created_at, updated_at, sla_due_at
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25)
                 ON CONFLICT(id) DO NOTHING",
                &[
                    &sig_in.id,
                    &sig_in.protocol_code,
                    &sig_in.territory_id,
                    &sig_in.facility_id,
                    &sig_in.policy_domain_code,
                    &sig_in.demand_nature,
                    &sig_in.federative_sphere,
                    &sig_in.primary_authority_unit_id,
                    &stage_i32,
                    &sev_i32,
                    &sig_in.summary,
                    &sig_in.external_protocol_channel,
                    &sig_in.external_protocol_code,
                    &sig_in.location_verification_status,
                    &sig_in.reporter_pseudonym_hash,
                    &rep_pep_i32,
                    &carcara_col_i32,
                    &carcara_consent_i32,
                    &auth_corr_n,
                    &auth_att_n,
                    &sig_in.trust_tier,
                    &sig_in.algedonic_score_x100,
                    &sig_in.created_at,
                    &sig_in.updated_at,
                    &sig_in.sla_due_at,
                ],
            )
            .await
            .map_err(|e| pg_err("apply_sig_insert", e))?;
        if auth_corr_n.is_some() || auth_att_n.is_some() {
            client
                .execute(
                    "UPDATE algedonic_signals
                     SET author_corroborate_nullifier = COALESCE(author_corroborate_nullifier, $1),
                         author_attest_nullifier = COALESCE(author_attest_nullifier, $2)
                     WHERE id = $3",
                    &[&auth_corr_n, &auth_att_n, &sig_in.id],
                )
                .await
                .map_err(|e| pg_err("apply_sig_author_nullifs", e))?;
        }
    }

    let local_row = client
        .query_opt(
            "SELECT current_escalation_stage::BIGINT, trust_tier, severity::BIGINT,
                    territory_id, primary_authority_unit_id, reporter_pseudonym_hash,
                    algedonic_score_x100, author_corroborate_nullifier, author_attest_nullifier
             FROM algedonic_signals WHERE id = $1",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("apply_sig_local", e))?;
    let Some(lr) = local_row else {
        return Err(StoreError::NotFound(format!(
            "Sinal algedônico inexistente para merge federado: {signal_id}"
        )));
    };
    let local_stage: i64 = lr.get(0);
    let local_tier: String = lr.get(1);
    let severity: i64 = lr.get(2);
    let territory_id: String = lr.get(3);
    let reporter_hash: String = lr.get(5);
    let local_score_x100: i64 = lr.get(6);
    let author_corroborate_nullifier: Option<String> = lr.get(7);
    let author_attest_nullifier: Option<String> = lr.get(8);

    for tgt in &parsed.targets {
        let act_i32 = i32::try_from(tgt.activation_stage).unwrap_or(1);
        client
            .execute(
                "INSERT INTO signal_authority_targets (
                    id, signal_id, authority_unit_id, mandate_id, raci_role,
                    activation_stage, assignment_origin, added_by_org_id,
                    justification, status, created_at, updated_at
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
                 ON CONFLICT DO NOTHING",
                &[
                    &tgt.id,
                    &signal_id,
                    &tgt.authority_unit_id,
                    &tgt.mandate_id,
                    &tgt.raci_role,
                    &act_i32,
                    &tgt.assignment_origin,
                    &tgt.added_by_org_id,
                    &tgt.justification,
                    &tgt.status,
                    &tgt.created_at,
                    &tgt.updated_at,
                ],
            )
            .await
            .map_err(|e| pg_err("apply_sig_target", e))?;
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
        let corr_pep_i32 =
            i32::from(corr.corroborator_type == "citizen" && corr.actor_pep_declared);
        client
            .execute(
                "INSERT INTO signal_corroborations (
                    signal_id, corroborator_type, corroborator_ref_hash,
                    community_org_id, note, actor_pep_declared, action_nullifier, created_at
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                 ON CONFLICT DO NOTHING",
                &[
                    &signal_id,
                    &corr.corroborator_type,
                    &corr.corroborator_ref_hash,
                    &corr.community_org_id,
                    &corr.note,
                    &corr_pep_i32,
                    &corr_nullif,
                    &corr.created_at,
                ],
            )
            .await
            .map_err(|e| pg_err("apply_sig_corr", e))?;
    }

    for ev in &parsed.authority_events {
        let st_i32 = i32::try_from(ev.stage).unwrap_or(1);
        let ver_i32 = i32::from(ev.verified_by_authority);
        let eff_response_kind = resolve_federated_response_kind(
            ev.response_kind.as_deref(),
            &ev.event_kind,
            ev.evidence_hash.as_deref(),
        );
        client
            .execute(
                "INSERT INTO authority_events (
                    id, signal_id, authority_unit_id, community_org_id,
                    event_kind, stage, summary, evidence_hash, verified_by_authority, response_kind, created_at
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                 ON CONFLICT(id) DO NOTHING",
                &[
                    &ev.id,
                    &signal_id,
                    &ev.authority_unit_id,
                    &ev.community_org_id,
                    &ev.event_kind,
                    &st_i32,
                    &ev.summary,
                    &ev.evidence_hash,
                    &ver_i32,
                    &eff_response_kind,
                    &ev.created_at,
                ],
            )
            .await
            .map_err(|e| pg_err("apply_sig_auth_ev", e))?;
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
        let att_pep_i32 = i32::from(att.actor_pep_declared);
        client
            .execute(
                "INSERT INTO signal_community_attestations (
                    id, signal_id, action_kind, contested_authority_id,
                    actor_pubkey_hex, actor_signature_hex, summary, evidence_hash, actor_pep_declared, action_nullifier, created_at
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                 ON CONFLICT DO NOTHING",
                &[
                    &att.id,
                    &signal_id,
                    &att.action_kind,
                    &att.contested_authority_id,
                    &norm_pk,
                    &norm_sig,
                    &att.summary,
                    &att.evidence_hash,
                    &att_pep_i32,
                    &att_nullif,
                    &att.created_at,
                ],
            )
            .await
            .map_err(|e| pg_err("apply_sig_att", e))?;
    }

    let max_ev_stage: i64 = client
        .query_one(
            "SELECT COALESCE(MAX(stage), 1)::BIGINT FROM authority_events WHERE signal_id = $1",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("apply_sig_max_stage", e))?
        .get(0);
    let incoming_stage = parsed
        .signal
        .as_ref()
        .map(|s| s.current_escalation_stage)
        .unwrap_or(1);
    let max_stage = local_stage.max(incoming_stage).max(max_ev_stage).clamp(1, 4);

    let _ = pg_activate_escalation_stage(client, &signal_id, max_stage, now_str).await?;

    type FedAttestRow = (String, String, String, Option<String>, Option<String>);
    let all_atts: Vec<FedAttestRow> = client
        .query(
            "SELECT action_kind, actor_pubkey_hex, summary, evidence_hash, action_nullifier
             FROM signal_community_attestations
             WHERE signal_id = $1
             ORDER BY created_at ASC, id ASC",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("apply_sig_all_atts", e))?
        .into_iter()
        .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4)))
        .collect();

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
                pg_persist_equivocation_if_absent(
                    client,
                    "signal",
                    &signal_id,
                    &territory_id,
                    &format!("witness:{issuer_hex}:claim_a"),
                    &format!("witness:{issuer_hex}:claim_b"),
                    "citizen_witness_equivocation",
                    &cert,
                    now_str,
                )
                .await?;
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

    let events_rows: Vec<(String, i64, String, String)> = client
        .query(
            "SELECT event_kind, stage::BIGINT, response_kind, created_at
             FROM authority_events
             WHERE signal_id = $1
             ORDER BY created_at ASC, id ASC",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("apply_sig_events", e))?
        .into_iter()
        .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3)))
        .collect();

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

    let c_row = client
        .query_one(
            "SELECT
                COALESCE(SUM(CASE WHEN corroborator_type = 'citizen' THEN 1 ELSE 0 END), 0)::BIGINT,
                COALESCE(SUM(CASE WHEN corroborator_type = 'community_org' THEN 1 ELSE 0 END), 0)::BIGINT
             FROM signal_corroborations
             WHERE signal_id = $1",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("apply_sig_corr_sum", e))?;
    let cit_cnt: i64 = c_row.get(0);
    let org_cnt: i64 = c_row.get(1);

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
        pg_persist_equivocation_if_absent(
            client,
            "signal",
            &signal_id,
            &territory_id,
            &format!("stage:{max_stage}:contest"),
            &format!("stage:{max_stage}:confirm_resolution"),
            "federated_concurrent_contest_vs_confirm",
            &cert,
            now_str,
        )
        .await?;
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

    let max_stage_i32 = i32::try_from(max_stage).unwrap_or(1);
    client
        .execute(
            "UPDATE algedonic_signals
             SET current_escalation_stage = $1,
                 trust_tier = $2,
                 algedonic_score_x100 = $3,
                 updated_at = $4
             WHERE id = $5",
            &[
                &max_stage_i32,
                &next_tier,
                &merged_score_x100,
                &now_str,
                &signal_id,
            ],
        )
        .await
        .map_err(|e| pg_err("apply_sig_upd", e))?;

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

pub(crate) async fn pg_apply_federated_event_inner<C: GenericClient + Sync>(
    client: &C,
    event: &FederationOutboxEvent,
) -> StoreResult<ApplyFederatedEventOutcome> {
    let now_str = utc_now_iso();
    let inserted = client
        .execute(
            "INSERT INTO federation_applied_events (
                event_id, origin_node_id, origin_seq, event_type, entity_id, applied_at
             ) VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT(event_id) DO NOTHING",
            &[
                &event.event_id,
                &event.origin_node_id,
                &event.origin_seq,
                &event.event_type,
                &event.entity_id,
                &now_str,
            ],
        )
        .await
        .map_err(|e| pg_err("apply_fed_dedup", e))?;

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
            client
                .execute(
                    "INSERT INTO consumed_capabilities (capability_id, expires_at)
                     VALUES ($1, $2)
                     ON CONFLICT(capability_id) DO NOTHING",
                    &[&capability_id, &expires_at],
                )
                .await
                .map_err(|e| pg_err("apply_fed_cap", e))?;
            detail = format!("Capacidade consumida '{capability_id}' aplicada (G-Set).");
        }
        "community_org_rehab_states" => {
            pg_apply_rehab_state_event(client, event, &payload, &now_str).await?;
            detail = format!(
                "Estado CRDT RehabLattice aplicado para OSC '{}'.",
                event.entity_id
            );
        }
        "authority_official_channel_registered" => {
            pg_apply_official_channel_event(client, event, &payload).await?;
            detail = format!(
                "Canal oficial mesclado por união de chaves JSON para autoridade '{}'.",
                event.entity_id
            );
        }
        "municipality_activated" => {
            pg_apply_municipality_activated_event(client, event, &payload, &now_str).await?;
            detail = format!(
                "Ativação municipal idempotente aplicada para '{}'.",
                event.entity_id
            );
        }
        "algedonic_signals" => {
            let (eq, msg) = pg_apply_algedonic_signal_event(client, event, &payload, &now_str).await?;
            equivocation_detected = eq;
            detail = msg;
        }
        other => {
            return Err(StoreError::BadRequest(format!(
                "event_type federado não suportado: '{other}'."
            )));
        }
    }

    let ledger_entry = pg_append_ledger_event(
        client,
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
    )
    .await?;

    Ok(ApplyFederatedEventOutcome {
        event_id: event.event_id.clone(),
        applied: true,
        equivocation_detected,
        ledger_entry: Some(ledger_entry),
        detail,
    })
}

impl FederationStorePort for PostgresCivicStore {
    fn upsert_federation_peer<'a>(
        &'a self,
        peer: &'a FederationPeerRow,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async move {
            self.ensure_writable()?;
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
            let client = self.client().await?;
            client
                .execute(
                    "INSERT INTO federation_peers (
                        node_id, base_url, role, ed25519_pubkey_hex, mtls_fingerprint, status, last_seen_at
                     ) VALUES ($1, $2, $3, $4, $5, $6, $7)
                     ON CONFLICT(node_id) DO UPDATE SET
                        base_url = EXCLUDED.base_url,
                        role = EXCLUDED.role,
                        ed25519_pubkey_hex = EXCLUDED.ed25519_pubkey_hex,
                        mtls_fingerprint = COALESCE(EXCLUDED.mtls_fingerprint, federation_peers.mtls_fingerprint),
                        status = EXCLUDED.status,
                        last_seen_at = EXCLUDED.last_seen_at",
                    &[
                        &node_id,
                        &base_url,
                        &role,
                        &pubkey_hex,
                        &mtls_fp,
                        &status,
                        &last_seen,
                    ],
                )
                .await
                .map_err(|e| pg_err("upsert_federation_peer", e))?;
            Ok(())
        })
    }

    fn fetch_outbox_since<'a>(
        &'a self,
        since_seq: i64,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<FederationOutboxEvent>>> {
        Box::pin(async move {
            let client = self.client().await?;
            let clamped = limit.clamp(1, 5_000) as i64;
            let rows = client
                .query(
                    "SELECT seq, origin_node_id, origin_seq, event_id, event_type, entity_id,
                            natural_key, payload_json, actor_proof_json, urgent, created_at, node_sig_hex
                     FROM federation_outbox_events
                     WHERE seq > $1
                     ORDER BY seq ASC
                     LIMIT $2",
                    &[&since_seq, &clamped],
                )
                .await
                .map_err(|e| pg_err("fetch_outbox_since", e))?;
            Ok(rows.iter().map(row_to_pg_outbox_event).collect())
        })
    }

    fn apply_federated_events_batch<'a>(
        &'a self,
        events: &'a [FederationOutboxEvent],
    ) -> BoxFuture<'a, StoreResult<ApplyFederatedBatchOut>> {
        Box::pin(async move {
            self.ensure_writable()?;
            let mut client = self.client().await?;
            let trusted: Vec<TrustedPeerKey> = client
                .query(
                    "SELECT node_id, ed25519_pubkey_hex
                     FROM federation_peers
                     WHERE status != 'revoked'
                     ORDER BY node_id ASC",
                    &[],
                )
                .await
                .map_err(|e| pg_err("trusted_peer_keys", e))?
                .into_iter()
                .map(|r| TrustedPeerKey {
                    node_id: r.get(0),
                    ed25519_pubkey_hex: r.get(1),
                })
                .collect();

            let mut applied_count = 0usize;
            let mut equivocations_detected = 0usize;
            let mut outcomes = Vec::with_capacity(events.len());
            for ev in events {
                verify_federated_event_signature(ev, &trusted)?;
                let tx = client
                    .transaction()
                    .await
                    .map_err(|e| pg_err("apply_fed_tx", e))?;
                let outcome = pg_apply_federated_event_inner(&tx, ev).await?;
                let peer = ev.origin_node_id.trim();
                if !peer.is_empty() {
                    let now_cur = utc_now_iso();
                    let seq_norm = ev.seq.max(0);
                    tx.execute(
                        "INSERT INTO federation_peer_cursors (peer_node_id, last_applied_seq, updated_at)
                         VALUES ($1, $2, $3)
                         ON CONFLICT(peer_node_id) DO UPDATE SET
                            last_applied_seq = GREATEST(federation_peer_cursors.last_applied_seq, EXCLUDED.last_applied_seq),
                            updated_at = EXCLUDED.updated_at",
                        &[&peer, &seq_norm, &now_cur],
                    )
                    .await
                    .map_err(|e| pg_err("advance_peer_cursor", e))?;
                }
                tx.commit()
                    .await
                    .map_err(|e| pg_err("apply_fed_commit", e))?;
                if outcome.applied {
                    applied_count += 1;
                }
                if outcome.equivocation_detected {
                    equivocations_detected += 1;
                }
                outcomes.push(outcome);
            }
            Ok(ApplyFederatedBatchOut {
                applied_count,
                equivocations_detected,
                outcomes,
            })
        })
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
        Box::pin(async move {
            self.ensure_writable()?;
            let client = self.client().await?;
            pg_emit_outbox_event(&client, outbox_ctx, event_type, entity_id, natural_key, payload, urgent)
                .await
        })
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
        Box::pin(async move {
            self.ensure_writable()?;
            let mut client = self.client().await?;
            let tx = client
                .transaction()
                .await
                .map_err(|e| pg_err("frost_cp_tx", e))?;
            tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&PG_LEDGER_XACT_LOCK_KEY])
                .await
                .map_err(|e| pg_err("frost_cp_lock", e))?;
            let last_end: Option<i64> = tx
                .query_one("SELECT MAX(seq_end) FROM ledger_checkpoints", &[])
                .await
                .map_err(|e| pg_err("frost_cp_last", e))?
                .get(0);
            let max_seq: Option<i64> = tx
                .query_one("SELECT MAX(seq) FROM audit_ledger", &[])
                .await
                .map_err(|e| pg_err("frost_cp_max", e))?
                .get(0);
            let has_new_entries = max_seq.is_some_and(|m| m > last_end.unwrap_or(0));
            if !has_new_entries {
                pg_append_ledger_event(
                    &tx,
                    "federated_frost_ceremony",
                    checkpoint_id,
                    &json!({
                        "checkpoint_id": checkpoint_id,
                        "territory_scope": territory_scope,
                        "threshold": threshold,
                        "total_signers": total_signers,
                        "assembly_id_hex": assembly_id_hex,
                        "ucan_cid_hex": ucan_cid_hex,
                        "attempt": attempt,
                    }),
                    None,
                )
                .await?;
            }
            let cp = pg_create_signed_checkpoint(&tx, external_anchor_ref, Some(kp.as_ref()), None)
                .await?;
            tx.commit()
                .await
                .map_err(|e| pg_err("frost_cp_commit", e))?;
            Ok(cp)
        })
    }
}
