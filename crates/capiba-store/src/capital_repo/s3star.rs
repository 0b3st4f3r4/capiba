//! System 3* proactive field audit, citizen witness quorum, and CRDT equivocation certificates.

use std::collections::BTreeSet;

use capiba_core::civic_stoch::{
    ExilePhase, SignedWitness, WitnessOutcome, cross_witness_reconcile,
};
#[cfg(feature = "sqlite")]
use capiba_core::civic_stoch::EquivocationCertificate;
use capiba_core::privacy::sanitize_signal_text;
use capiba_core::reputation::SCALE;
use capiba_core::sha256::{sha256, sha256_hex};
#[cfg(feature = "sqlite")]
use rusqlite::{Connection, OptionalExtension, params, params_from_iter};
use serde::{Deserialize, Serialize};
#[cfg(feature = "sqlite")]
use serde_json::{Value, json};
#[cfg(feature = "sqlite")]
use uuid::Uuid;

#[cfg(feature = "sqlite")]
use super::extract_audit_baseline_and_consumed_from_ledger;
use crate::error::{StoreError, StoreResult};
use crate::ledger_repo::LedgerEntryOut;
#[cfg(feature = "sqlite")]
use crate::ledger_repo::{append_event, canonical_json, utc_now_iso};
use crate::pqc::verify_ed25519_strict_hex;
#[cfg(feature = "sqlite")]
use crate::territory_repo::ensure_verified_active_osc;

pub const S3STAR_CITIZEN_QUORUM: usize = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CitizenAuditWitness {
    pub actor_pubkey_hex: String,
    pub actor_signature_hex: String,
}

#[derive(Debug, Clone, Default)]
pub struct RecordFieldAuditInput {
    pub community_org_id: Option<String>,
    pub actor_pubkey_hex: Option<String>,
    pub actor_signature_hex: Option<String>,
    pub quorum_witnesses: Vec<CitizenAuditWitness>,
    pub territory_id: String,
    pub finding_status: String,
    pub summary: String,
    pub contract_id: Option<String>,
    pub facility_id: Option<String>,
    pub evidence_hash: Option<String>,
    pub action_nullifier: Option<String>,
    pub actor_pep_declared: bool,
}

#[must_use]
pub fn s3star_subject_key(contract_id: Option<&str>, facility_id: Option<&str>) -> String {
    format!(
        "contract:{}|facility:{}",
        normalize_opt_str(contract_id).unwrap_or(""),
        normalize_opt_str(facility_id).unwrap_or("")
    )
}

#[must_use]
pub fn s3star_action_scope(contract_id: Option<&str>, facility_id: Option<&str>) -> String {
    format!(
        "s3star:contract:{};facility:{}",
        normalize_opt_str(contract_id).unwrap_or(""),
        normalize_opt_str(facility_id).unwrap_or("")
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FieldAuditQuorumOut {
    pub sealed: bool,
    pub quorum_count: usize,
    pub quorum_required: usize,
    pub audit_id: Option<String>,
    pub ledger_entry: Option<LedgerEntryOut>,
    #[serde(default)]
    pub actor_pep_declared: bool,
    #[serde(default)]
    pub pep_witness_count: usize,
    #[serde(default)]
    pub single_channel_j1_diagnostic: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EquivocationCertificateOut {
    pub id: String,
    pub entity_type: String,
    pub entity_id: String,
    pub territory_id: String,
    pub claim_a_ref: String,
    pub claim_b_ref: String,
    pub certificate_json: String,
    pub payload_sha256: String,
    pub created_at: String,
}

pub fn s3star_audit_message(
    territory_id: &str,
    contract_id: Option<&str>,
    facility_id: Option<&str>,
    finding_status: &str,
    evidence_hash: &str,
    summary_sha256: &str,
) -> String {
    format!(
        "capiba:s3star:v1|{}|{}|{}|{}|{}|{}",
        territory_id,
        contract_id.unwrap_or(""),
        facility_id.unwrap_or(""),
        finding_status,
        evidence_hash,
        summary_sha256
    )
}

#[allow(clippy::too_many_arguments)]
#[cfg(feature = "sqlite")]
pub(crate) fn persist_equivocation_certificate(
    conn: &Connection,
    entity_type: &str,
    entity_id: &str,
    territory_id: &str,
    claim_a_ref: &str,
    claim_b_ref: &str,
    kind: &str,
    cert: &EquivocationCertificate,
    now_str: &str,
) -> StoreResult<EquivocationCertificateOut> {
    cert.verify()
        .map_err(|e| StoreError::Conflict(format!("Certificado de equivocação inválido: {e:?}")))?;
    let id = Uuid::new_v4().to_string();
    let cert_val = json!({
        "kind": kind,
        "issuer_hex": hex::encode(cert.issuer),
        "subject_hex": hex::encode(cert.subject),
        "epoch": cert.epoch,
        "claim_a": {
            "conductance_millionths": cert.claim_a.0,
            "digest_hex": hex::encode(cert.claim_a.1),
            "ref": claim_a_ref,
        },
        "claim_b": {
            "conductance_millionths": cert.claim_b.0,
            "digest_hex": hex::encode(cert.claim_b.1),
            "ref": claim_b_ref,
        },
    });
    let cert_json = canonical_json(&cert_val);
    let payload_sha256 = sha256_hex(cert_json.as_bytes());

    conn.execute(
        "INSERT INTO equivocation_certificates (
            id, entity_type, entity_id, territory_id, claim_a_ref, claim_b_ref,
            certificate_json, payload_sha256, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            id,
            entity_type,
            entity_id,
            territory_id,
            claim_a_ref,
            claim_b_ref,
            cert_json,
            payload_sha256,
            now_str
        ],
    )?;

    append_event(
        conn,
        "equivocation_certificate_issued",
        entity_id,
        &json!({
            "certificate_id": id,
            "entity_type": entity_type,
            "entity_id": entity_id,
            "territory_id": territory_id,
            "kind": kind,
            "claim_a_ref": claim_a_ref,
            "claim_b_ref": claim_b_ref,
            "payload_sha256": payload_sha256,
        }),
        Some(now_str),
    )?;

    Ok(EquivocationCertificateOut {
        id,
        entity_type: String::from(entity_type),
        entity_id: String::from(entity_id),
        territory_id: String::from(territory_id),
        claim_a_ref: String::from(claim_a_ref),
        claim_b_ref: String::from(claim_b_ref),
        certificate_json: cert_json,
        payload_sha256,
        created_at: String::from(now_str),
    })
}

#[cfg(feature = "sqlite")]
pub fn list_equivocation_certificates(
    conn: &Connection,
    entity_type: Option<&str>,
    entity_id: Option<&str>,
    territory_id: Option<&str>,
) -> StoreResult<Vec<EquivocationCertificateOut>> {
    let mut clauses: Vec<&str> = Vec::new();
    let mut bind: Vec<String> = Vec::new();
    if let Some(et) = entity_type.filter(|s| !s.trim().is_empty()) {
        clauses.push("entity_type = ?");
        bind.push(String::from(et));
    }
    if let Some(eid) = entity_id.filter(|s| !s.trim().is_empty()) {
        clauses.push("entity_id = ?");
        bind.push(String::from(eid));
    }
    if let Some(tid) = territory_id.filter(|s| !s.trim().is_empty()) {
        clauses.push("territory_id = ?");
        bind.push(String::from(tid));
    }
    let mut sql = String::from(
        "SELECT id, entity_type, entity_id, territory_id, claim_a_ref, claim_b_ref,
                certificate_json, payload_sha256, created_at
         FROM equivocation_certificates",
    );
    if !clauses.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&clauses.join(" AND "));
    }
    sql.push_str(" ORDER BY created_at DESC, id ASC");
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params_from_iter(bind.iter()), |r| {
            Ok(EquivocationCertificateOut {
                id: r.get(0)?,
                entity_type: r.get(1)?,
                entity_id: r.get(2)?,
                territory_id: r.get(3)?,
                claim_a_ref: r.get(4)?,
                claim_b_ref: r.get(5)?,
                certificate_json: r.get(6)?,
                payload_sha256: r.get(7)?,
                created_at: r.get(8)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

pub(crate) fn normalize_opt_str(val: Option<&str>) -> Option<&str> {
    val.map(str::trim).filter(|s| !s.is_empty())
}

pub(crate) fn collect_and_verify_s3star_witnesses(
    input: &RecordFieldAuditInput,
    contract_id: Option<&str>,
    facility_id: Option<&str>,
    ev_hash: &str,
    summary_sha: &str,
) -> StoreResult<Vec<CitizenAuditWitness>> {
    let mut collected: Vec<CitizenAuditWitness> = Vec::new();
    let mut seen_pks: BTreeSet<String> = BTreeSet::new();

    if let (Some(pk), Some(sig)) = (
        input.actor_pubkey_hex.as_deref(),
        input.actor_signature_hex.as_deref(),
    ) {
        let norm_pk = pk.trim().to_ascii_lowercase();
        if !norm_pk.is_empty() && seen_pks.insert(norm_pk.clone()) {
            collected.push(CitizenAuditWitness {
                actor_pubkey_hex: norm_pk,
                actor_signature_hex: sig.trim().to_ascii_lowercase(),
            });
        }
    }
    for w in &input.quorum_witnesses {
        let norm_pk = w.actor_pubkey_hex.trim().to_ascii_lowercase();
        if !norm_pk.is_empty() && seen_pks.insert(norm_pk.clone()) {
            collected.push(CitizenAuditWitness {
                actor_pubkey_hex: norm_pk,
                actor_signature_hex: w.actor_signature_hex.trim().to_ascii_lowercase(),
            });
        }
    }

    let msg = s3star_audit_message(
        &input.territory_id,
        contract_id,
        facility_id,
        &input.finding_status,
        ev_hash,
        summary_sha,
    );

    for w in &collected {
        if !verify_ed25519_strict_hex(
            &w.actor_pubkey_hex,
            msg.as_bytes(),
            &w.actor_signature_hex,
        ) {
            return Err(StoreError::Auth {
                status: 401,
                message: format!(
                    "Assinatura Ed25519 inválida para testemunha S3* '{}'.",
                    w.actor_pubkey_hex
                ),
            });
        }
        let _: [u8; 32] = hex::decode(&w.actor_pubkey_hex)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| StoreError::BadRequest(String::from("actor_pubkey_hex inválido.")))?;
    }

    Ok(collected)
}

pub(crate) fn reconcile_batch_s3star_witnesses(
    collected: &[CitizenAuditWitness],
    territory_id: &str,
    contract_id: Option<&str>,
    facility_id: Option<&str>,
    finding_status: &str,
    ev_hash: &str,
    summary_sha: &str,
) -> StoreResult<()> {
    let msg = s3star_audit_message(
        territory_id,
        contract_id,
        facility_id,
        finding_status,
        ev_hash,
        summary_sha,
    );
    let subject_str = contract_id.or(facility_id).unwrap_or(territory_id);
    let subject = sha256(subject_str.as_bytes());
    let conductance = if finding_status == "regular_verified" {
        SCALE
    } else {
        0
    };
    let mut witnesses: Vec<SignedWitness> = Vec::with_capacity(collected.len());
    for w in collected {
        let pk_arr: [u8; 32] = hex::decode(&w.actor_pubkey_hex)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| StoreError::BadRequest(String::from("actor_pubkey_hex inválido.")))?;
        witnesses.push(SignedWitness {
            issuer: pk_arr,
            subject,
            epoch: 1,
            conductance_millionths: conductance,
            digest: sha256(msg.as_bytes()),
        });
    }
    let refs: Vec<(&SignedWitness, ExilePhase)> =
        witnesses.iter().map(|w| (w, ExilePhase::Active)).collect();
    let outcome = cross_witness_reconcile(&subject, 1, &refs)
        .map_err(|e| StoreError::Conflict(format!("Falha na reconciliação CRDT S3*: {e:?}")))?;
    if let WitnessOutcome::Conflicted { .. } = outcome {
        return Err(StoreError::Conflict(String::from(
            "Equivocação detectada entre testemunhas S3*.",
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[cfg(feature = "sqlite")]
fn seal_s3star_field_audit_tx(
    tx: &Connection,
    territory_id: &str,
    contract_id: Option<&str>,
    facility_id: Option<&str>,
    org_id_opt: Option<&str>,
    stored_pk: Option<&str>,
    stored_sig: Option<&str>,
    quorum_count: i64,
    pep_witness_count: i64,
    actor_pep_declared: bool,
    finding_status: &str,
    clean_summary: &str,
    summary_sha: &str,
    evidence_hash: Option<&str>,
    delta_status_zero: bool,
    now_str: &str,
) -> StoreResult<(String, LedgerEntryOut)> {
    let audit_id = Uuid::new_v4().to_string();

    tx.execute(
        "INSERT INTO field_audits_s3star (
            id, contract_id, facility_id, territory_id, community_org_id,
            actor_pubkey_hex, actor_signature_hex, quorum_count, pep_witness_count,
            finding_status, summary, evidence_hash, created_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            audit_id,
            contract_id,
            facility_id,
            territory_id,
            org_id_opt,
            stored_pk,
            stored_sig,
            quorum_count,
            pep_witness_count,
            finding_status,
            clean_summary,
            evidence_hash,
            now_str
        ],
    )?;

    let entity_id = contract_id.or(facility_id).unwrap_or(&audit_id);
    let mut payload = json!({
        "audit_id": audit_id,
        "contract_id": contract_id,
        "facility_id": facility_id,
        "territory_id": territory_id,
        "community_org_id": org_id_opt,
        "actor_pubkey_hex": stored_pk,
        "quorum_count": quorum_count,
        "actor_pep_declared": actor_pep_declared,
        "pep_witness_count": pep_witness_count,
        "finding_status": finding_status,
        "evidence_hash": evidence_hash,
    });
    if delta_status_zero {
        payload["delta_status_zero"] = json!(true);
    }
    if let Some(cid) = contract_id
        && let Some((amend_c, paid_c, ctr_updated_at)) = tx
            .query_row(
                "SELECT amendments_value_cents, paid_value_cents, updated_at
                 FROM public_contracts WHERE id = ?1",
                [cid],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?)),
            )
            .optional()?
    {
        payload["contract_amendments_value_cents_at_audit"] = json!(amend_c);
        payload["contract_paid_value_cents_at_audit"] = json!(paid_c);
        payload["contract_updated_at_at_audit"] = json!(ctr_updated_at);
    }
    if contract_id.is_some() || facility_id.is_some() {
        let subject_key = s3star_subject_key(contract_id, facility_id);
        let mut att_stmt = tx.prepare(
            "SELECT id, created_at
             FROM s3star_witness_attestations
             WHERE subject_key = ?1 AND finding_status = ?2",
        )?;
        let consumed: Vec<Value> = att_stmt
            .query_map(params![subject_key, finding_status], |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "created_at": r.get::<_, String>(1)?,
                }))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        if !consumed.is_empty() {
            payload["consumed_attestations"] = Value::Array(consumed);
        }
    }

    let entry = append_event(
        tx,
        "s3star_field_audit_recorded",
        entity_id,
        &payload,
        Some(now_str),
    )?;

    let (notif_category, notif_polarity, notif_sev, notif_title) = match finding_status {
        "irregularity_found" => (
            "capital_divergence",
            "pain",
            4,
            format!("Vistoria S3*: irregularidade constatada · {entity_id}"),
        ),
        "access_denied" => (
            "capital_divergence",
            "pain",
            4,
            format!("Vistoria S3*: acesso negado em campo · {entity_id}"),
        ),
        _ => (
            "data_update",
            "pleasure",
            2,
            format!("Vistoria S3*: regularidade confirmada · {entity_id}"),
        ),
    };
    let notif_seed = format!("s3audit|{audit_id}|{finding_status}");
    let _ = crate::notifications_repo::record_algedonic_notification(
        tx,
        &crate::notifications_repo::NewAlgedonicNotification {
            dedup_seed: &notif_seed,
            territory_id: Some(territory_id),
            category: notif_category,
            polarity: notif_polarity,
            severity: notif_sev,
            title: &notif_title,
            summary: clean_summary,
            source_code: Some("s3star_field_audit"),
            entity_type: Some(if contract_id.is_some() { "contract" } else { "facility" }),
            entity_id: Some(entity_id),
            payload_sha256: evidence_hash.or(Some(summary_sha)),
            metadata_json: "{}",
            created_at: now_str,
        },
    );

    if finding_status == "irregularity_found" {
        if let Some(cid) = contract_id {
            let ctr_row: Option<(i64, i64, i64, String)> = tx
                .query_row(
                    "SELECT initial_value_cents, amendments_value_cents, paid_value_cents, authority_unit_id
                     FROM public_contracts WHERE id = ?1",
                    [cid],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;
            if let Some((init_c, amend_c, paid_c, auth_unit_id)) = ctr_row {
                let total_c = init_c.saturating_add(amend_c);
                if total_c > 0 && paid_c.saturating_mul(100) >= total_c.saturating_mul(80) {
                    let paid_ppm = paid_c.saturating_mul(SCALE) / total_c;
                    let cert = EquivocationCertificate::from_claims(
                        sha256(auth_unit_id.as_bytes()),
                        sha256(cid.as_bytes()),
                        1,
                        (
                            0,
                            sha256(format!("s3star_irregularity:{audit_id}:{summary_sha}").as_bytes()),
                        ),
                        (
                            paid_ppm,
                            sha256(format!("contract_paid:{cid}:{paid_c}:{total_c}").as_bytes()),
                        ),
                    )
                    .map_err(|e| StoreError::Conflict(format!("Erro EquivocationCertificate: {e:?}")))?;
                    persist_equivocation_certificate(
                        tx,
                        "contract",
                        cid,
                        territory_id,
                        &format!("s3star:{audit_id}"),
                        &format!("contract_paid:{cid}:{paid_ppm}ppm"),
                        "contract_paid_ge_80pct_vs_s3star_irregularity",
                        &cert,
                        now_str,
                    )?;
                }
            }
        }

        // Check contradiction against prior authority claim / facility resolution
        let resolved_claim: Option<(String, String, String, String)> = if let Some(fid) = facility_id {
            tx.query_row(
                "SELECT s.id, ae.authority_unit_id, ae.id, s.trust_tier
                 FROM algedonic_signals s
                 JOIN authority_events ae ON ae.signal_id = s.id
                 WHERE s.facility_id = ?1
                   AND (s.trust_tier = 'resolved_confirmed' OR (ae.event_kind = 'authority_response' AND ae.response_kind = 'substantive_response'))
                 ORDER BY ae.created_at DESC
                 LIMIT 1",
                [fid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?
        } else if let Some(cid) = contract_id {
            tx.query_row(
                "SELECT s.id, ae.authority_unit_id, ae.id, s.trust_tier
                 FROM contract_facilities cf
                 JOIN algedonic_signals s ON s.facility_id = cf.facility_id
                 JOIN authority_events ae ON ae.signal_id = s.id
                 WHERE cf.contract_id = ?1
                   AND (s.trust_tier = 'resolved_confirmed' OR (ae.event_kind = 'authority_response' AND ae.response_kind = 'substantive_response'))
                 ORDER BY ae.created_at DESC
                 LIMIT 1",
                [cid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?
        } else {
            None
        };

        if let Some((sig_id, auth_unit_id, ev_id, tier)) = resolved_claim {
            let cert = EquivocationCertificate::from_claims(
                sha256(auth_unit_id.as_bytes()),
                sha256(sig_id.as_bytes()),
                1,
                (
                    0,
                    sha256(format!("s3star_irregularity:{audit_id}:{summary_sha}").as_bytes()),
                ),
                (
                    SCALE,
                    sha256(format!("authority_claim:{ev_id}:{tier}").as_bytes()),
                ),
            )
            .map_err(|e| StoreError::Conflict(format!("Erro EquivocationCertificate: {e:?}")))?;
            persist_equivocation_certificate(
                tx,
                "signal",
                &sig_id,
                territory_id,
                &format!("s3star:{audit_id}"),
                &format!("authority_event:{ev_id}"),
                "authority_resolved_claim_vs_s3star_irregularity",
                &cert,
                now_str,
            )?;
        }
    }

    Ok((audit_id, entry))
}

pub(crate) fn validate_evidence_hash_anti_slapp(evidence_hash: Option<&str>) -> StoreResult<()> {
    if let Some(ev) = normalize_opt_str(evidence_hash) {
        let lower = ev.to_ascii_lowercase();
        if ev.contains("://")
            || ev.contains('/')
            || ev.contains('\\')
            || ev.contains('?')
            || lower.contains(".gov.br")
            || ev.chars().any(char::is_whitespace)
        {
            return Err(StoreError::BadRequest(String::from(
                "Trava anti-SLAPP S3*: evidence_hash deve ser um resumo criptográfico local (SHA-256), nunca URL, caminho ou anexo .gov.br bruto.",
            )));
        }
    }
    Ok(())
}

pub(crate) fn validate_s3star_input(
    input: &RecordFieldAuditInput,
) -> StoreResult<(Option<&str>, Option<&str>, String, String)> {
    if !matches!(
        input.finding_status.as_str(),
        "regular_verified" | "irregularity_found" | "access_denied"
    ) {
        return Err(StoreError::BadRequest(String::from("finding_status inválido.")));
    }
    let contract_id = normalize_opt_str(input.contract_id.as_deref());
    let facility_id = normalize_opt_str(input.facility_id.as_deref());
    if contract_id.is_none() && facility_id.is_none() {
        return Err(StoreError::BadRequest(String::from(
            "Informe ao menos contract_id ou facility_id para a vistoria Sistema 3*.",
        )));
    }
    validate_evidence_hash_anti_slapp(input.evidence_hash.as_deref())?;
    let clean_summary = sanitize_signal_text(&input.summary)?;
    let summary_sha = sha256_hex(clean_summary.as_str().as_bytes());
    Ok((
        contract_id,
        facility_id,
        clean_summary.as_str().to_owned(),
        summary_sha,
    ))
}

#[cfg(feature = "sqlite")]
pub fn record_s3star_field_audit(
    conn: &mut Connection,
    input: &RecordFieldAuditInput,
) -> StoreResult<(String, LedgerEntryOut)> {
    let (contract_id, facility_id, clean_summary, summary_sha) = validate_s3star_input(input)?;
    let tx = conn.transaction()?;

    let org_id_opt = normalize_opt_str(input.community_org_id.as_deref());
    let now_str = utc_now_iso();

    let (stored_pk, stored_sig, quorum_count, delta_status_zero): (
        Option<String>,
        Option<String>,
        i64,
        bool,
    ) = if let Some(org_id) = org_id_opt {
        ensure_verified_active_osc(&tx, org_id)?;
        (
            input.actor_pubkey_hex.clone(),
            input.actor_signature_hex.clone(),
            1,
            false,
        )
    } else {
        let ev_hash = normalize_opt_str(input.evidence_hash.as_deref()).ok_or_else(|| {
            StoreError::BadRequest(String::from(
                "Vistoria S3* por quórum cidadão exige evidence_hash não vazio.",
            ))
        })?;
        let collected = collect_and_verify_s3star_witnesses(
            input,
            contract_id,
            facility_id,
            ev_hash,
            &summary_sha,
        )?;
        if collected.len() < S3STAR_CITIZEN_QUORUM {
            return Err(StoreError::BadRequest(format!(
                "Vistoria S3* sem OSC verificada exige quórum cidadão de pelo menos {S3STAR_CITIZEN_QUORUM} testemunhas independentes assinadas."
            )));
        }
        reconcile_batch_s3star_witnesses(
            &collected,
            &input.territory_id,
            contract_id,
            facility_id,
            &input.finding_status,
            ev_hash,
            &summary_sha,
        )?;
        let first = collected.first();
        (
            first.map(|w| w.actor_pubkey_hex.clone()),
            first.map(|w| w.actor_signature_hex.clone()),
            collected.len() as i64,
            true,
        )
    };

    let pep_witness_count = i64::from(input.actor_pep_declared);
    let (audit_id, entry) = seal_s3star_field_audit_tx(
        &tx,
        &input.territory_id,
        contract_id,
        facility_id,
        org_id_opt,
        stored_pk.as_deref(),
        stored_sig.as_deref(),
        quorum_count,
        pep_witness_count,
        input.actor_pep_declared,
        &input.finding_status,
        &clean_summary,
        &summary_sha,
        normalize_opt_str(input.evidence_hash.as_deref()),
        delta_status_zero,
        &now_str,
    )?;

    tx.commit()?;
    Ok((audit_id, entry))
}

/// Records a System 3* field audit by a verified CSO, batch citizen quorum (`>= 2`),
/// or incremental accumulation of independent citizen witnesses (`s3star_witness_attestations`).
///
/// When an individual citizen witness (`< 2`) is submitted without a CSO, the attestation is
/// persisted in `s3star_witness_attestations` and reconciled via `cross_witness_reconcile`.
/// Upon reaching `>= S3STAR_CITIZEN_QUORUM` (2) distinct valid witnesses, seals in
/// `field_audits_s3star` and records `delta_status_zero: true` in `audit_ledger`.
#[cfg(feature = "sqlite")]
pub fn record_s3star_field_audit_or_quorum(
    conn: &mut Connection,
    input: &RecordFieldAuditInput,
) -> StoreResult<FieldAuditQuorumOut> {
    let (contract_id, facility_id, clean_summary, summary_sha) = validate_s3star_input(input)?;
    let org_id_opt = normalize_opt_str(input.community_org_id.as_deref());
    let now_str = utc_now_iso();

    let tx = conn.transaction()?;

    if let Some(org_id) = org_id_opt {
        ensure_verified_active_osc(&tx, org_id)?;
        let pep_cnt = i64::from(input.actor_pep_declared);
        let (audit_id, entry) = seal_s3star_field_audit_tx(
            &tx,
            &input.territory_id,
            contract_id,
            facility_id,
            Some(org_id),
            input.actor_pubkey_hex.as_deref(),
            input.actor_signature_hex.as_deref(),
            1,
            pep_cnt,
            input.actor_pep_declared,
            &input.finding_status,
            &clean_summary,
            &summary_sha,
            normalize_opt_str(input.evidence_hash.as_deref()),
            false,
            &now_str,
        )?;
        tx.commit()?;
        return Ok(FieldAuditQuorumOut {
            sealed: true,
            quorum_count: 1,
            quorum_required: S3STAR_CITIZEN_QUORUM,
            audit_id: Some(audit_id),
            ledger_entry: Some(entry),
            actor_pep_declared: input.actor_pep_declared,
            pep_witness_count: usize::from(input.actor_pep_declared),
            single_channel_j1_diagnostic: true,
        });
    }

    let ev_hash = normalize_opt_str(input.evidence_hash.as_deref()).ok_or_else(|| {
        StoreError::BadRequest(String::from(
            "Vistoria S3* por quórum cidadão exige evidence_hash não vazio.",
        ))
    })?;
    let collected = collect_and_verify_s3star_witnesses(
        input,
        contract_id,
        facility_id,
        ev_hash,
        &summary_sha,
    )?;
    if collected.is_empty() {
        return Err(StoreError::BadRequest(String::from(
            "Vistoria S3* sem OSC verificada exige assinatura Ed25519 válida (actor_pubkey_hex + actor_signature_hex).",
        )));
    }

    if collected.len() >= S3STAR_CITIZEN_QUORUM {
        reconcile_batch_s3star_witnesses(
            &collected,
            &input.territory_id,
            contract_id,
            facility_id,
            &input.finding_status,
            ev_hash,
            &summary_sha,
        )?;
        let first = collected.first();
        let pep_cnt = i64::from(input.actor_pep_declared);
        let (audit_id, entry) = seal_s3star_field_audit_tx(
            &tx,
            &input.territory_id,
            contract_id,
            facility_id,
            None,
            first.map(|w| w.actor_pubkey_hex.as_str()),
            first.map(|w| w.actor_signature_hex.as_str()),
            collected.len() as i64,
            pep_cnt,
            input.actor_pep_declared,
            &input.finding_status,
            &clean_summary,
            &summary_sha,
            Some(ev_hash),
            true,
            &now_str,
        )?;
        tx.commit()?;
        return Ok(FieldAuditQuorumOut {
            sealed: true,
            quorum_count: collected.len(),
            quorum_required: S3STAR_CITIZEN_QUORUM,
            audit_id: Some(audit_id),
            ledger_entry: Some(entry),
            actor_pep_declared: input.actor_pep_declared,
            pep_witness_count: usize::from(input.actor_pep_declared),
            single_channel_j1_diagnostic: false,
        });
    }

    // Incremental flow (< quorum in this submission): accumulate in s3star_witness_attestations
    let subject_key = s3star_subject_key(contract_id, facility_id);
    let norm_nullifier = normalize_opt_str(input.action_nullifier.as_deref());
    for w in &collected {
        let existing_nullifier: Option<Option<String>> = tx
            .query_row(
                "SELECT action_nullifier FROM s3star_witness_attestations
                 WHERE subject_key = ?1 AND finding_status = ?2 AND actor_pubkey_hex = ?3",
                params![subject_key, input.finding_status, w.actor_pubkey_hex],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(Some(existing_n)) = existing_nullifier
            && norm_nullifier != Some(existing_n.as_str())
        {
            return Err(StoreError::Conflict(String::from(
                "Conflito de nulificador anti-Sybil ao atualizar testemunho S3*.",
            )));
        }
        let att_id = Uuid::new_v4().to_string();
        tx.execute(
            "INSERT INTO s3star_witness_attestations (
                id, subject_key, territory_id, contract_id, facility_id,
                finding_status, actor_pubkey_hex, actor_signature_hex,
                summary, evidence_hash, actor_pep_declared, action_nullifier, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(subject_key, finding_status, actor_pubkey_hex) DO UPDATE SET
                actor_signature_hex = excluded.actor_signature_hex,
                summary = excluded.summary,
                evidence_hash = excluded.evidence_hash,
                actor_pep_declared = excluded.actor_pep_declared,
                action_nullifier = COALESCE(s3star_witness_attestations.action_nullifier, excluded.action_nullifier),
                created_at = excluded.created_at",
            params![
                att_id,
                subject_key,
                input.territory_id,
                contract_id,
                facility_id,
                input.finding_status,
                w.actor_pubkey_hex,
                w.actor_signature_hex,
                clean_summary,
                ev_hash,
                i64::from(input.actor_pep_declared),
                norm_nullifier,
                now_str
            ],
        )
        .map_err(|e| match e {
            rusqlite::Error::SqliteFailure(err, _)
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                StoreError::Conflict(String::from(
                    "Este cidadão já registrou testemunho S3* neste alvo (anti-Sybil).",
                ))
            }
            other => StoreError::Db(other),
        })?;
    }

    let consumed_attestations = if let Some(eid) = contract_id.or(facility_id) {
        let mut lstmt = tx.prepare(
            "SELECT payload_json
             FROM audit_ledger
             WHERE event_type = 's3star_field_audit_recorded'
               AND entity_id = ?1
             ORDER BY seq DESC
             LIMIT 50",
        )?;
        let payloads: Vec<String> = lstmt
            .query_map([eid], |r| r.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        extract_audit_baseline_and_consumed_from_ledger(&payloads, None).consumed_attestations
    } else {
        BTreeSet::new()
    };

    let mut stmt = tx.prepare(
        "SELECT id, finding_status, actor_pubkey_hex, summary, evidence_hash, action_nullifier, actor_pep_declared, created_at
         FROM s3star_witness_attestations
         WHERE subject_key = ?1
         ORDER BY created_at ASC, id ASC",
    )?;
    type S3StarAttestRow = (String, String, String, String, String, Option<String>, bool, String);
    let rows: Vec<S3StarAttestRow> = stmt
        .query_map([&subject_key], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get::<_, i64>(6)? != 0,
                r.get(7)?,
            ))
        })?
        .collect::<Result<Vec<S3StarAttestRow>, _>>()?
        .into_iter()
        .filter(|(id, _, _, _, _, _, _, created_at)| {
            !consumed_attestations.contains(&(id.clone(), created_at.clone()))
        })
        .collect();
    drop(stmt);

    let subject = sha256(subject_key.as_bytes());
    let mut witnesses: Vec<SignedWitness> = Vec::with_capacity(rows.len());
    for (_id, row_status, pk_hex, row_sum, row_ev, row_nullif, _, _) in &rows {
        let Some(issuer_bytes) =
            crate::algedonia_repo::witness_issuer_bytes(row_nullif.as_deref(), pk_hex)
        else {
            continue;
        };
        let cond = if row_status == "regular_verified" {
            SCALE
        } else {
            0
        };
        let dig = sha256(format!("{row_status}|{row_sum}|{row_ev}").as_bytes());
        witnesses.push(SignedWitness {
            issuer: issuer_bytes,
            subject,
            epoch: 1,
            conductance_millionths: cond,
            digest: dig,
        });
    }

    let refs: Vec<(&SignedWitness, ExilePhase)> =
        witnesses.iter().map(|w| (w, ExilePhase::Active)).collect();
    let outcome = cross_witness_reconcile(&subject, 1, &refs)
        .map_err(|e| StoreError::Conflict(format!("Falha na reconciliação CRDT S3*: {e:?}")))?;

    let mut equivocating_issuers: BTreeSet<[u8; 32]> = BTreeSet::new();
    if let WitnessOutcome::Conflicted { certificates, .. } = outcome {
        for cert in certificates {
            equivocating_issuers.insert(cert.issuer);
            let issuer_hex = hex::encode(cert.issuer);
            persist_equivocation_certificate(
                &tx,
                "s3star_subject",
                &subject_key,
                &input.territory_id,
                &format!("witness:{issuer_hex}:claim_a"),
                &format!("witness:{issuer_hex}:claim_b"),
                "s3star_citizen_witness_equivocation",
                &cert,
                &now_str,
            )?;
        }
    }

    let valid_for_status: BTreeSet<[u8; 32]> = rows
        .iter()
        .filter(|(_, row_status, _, _, _, _, _, _)| row_status == &input.finding_status)
        .filter_map(|(_, _, pk_hex, _, _, row_nullif, _, _)| {
            crate::algedonia_repo::witness_issuer_bytes(row_nullif.as_deref(), pk_hex)
        })
        .filter(|issuer| !equivocating_issuers.contains(issuer))
        .collect();
    let pep_issuers: BTreeSet<[u8; 32]> = rows
        .iter()
        .filter(|(_, row_status, _, _, _, _, is_pep, _)| row_status == &input.finding_status && *is_pep)
        .filter_map(|(_, _, pk_hex, _, _, row_nullif, _, _)| {
            crate::algedonia_repo::witness_issuer_bytes(row_nullif.as_deref(), pk_hex)
        })
        .filter(|issuer| !equivocating_issuers.contains(issuer))
        .collect();

    let submitted_equivocated = collected.iter().any(|w| {
        crate::algedonia_repo::witness_issuer_bytes(norm_nullifier, &w.actor_pubkey_hex)
            .is_some_and(|issuer| equivocating_issuers.contains(&issuer))
    });

    let quorum_count = valid_for_status.len();
    let pep_witness_count = pep_issuers.len();
    if !submitted_equivocated && quorum_count >= S3STAR_CITIZEN_QUORUM {
        let first = collected.first();
        let (audit_id, entry) = seal_s3star_field_audit_tx(
            &tx,
            &input.territory_id,
            contract_id,
            facility_id,
            None,
            first.map(|w| w.actor_pubkey_hex.as_str()),
            first.map(|w| w.actor_signature_hex.as_str()),
            quorum_count as i64,
            pep_witness_count as i64,
            input.actor_pep_declared,
            &input.finding_status,
            &clean_summary,
            &summary_sha,
            Some(ev_hash),
            true,
            &now_str,
        )?;
        tx.commit()?;
        return Ok(FieldAuditQuorumOut {
            sealed: true,
            quorum_count,
            quorum_required: S3STAR_CITIZEN_QUORUM,
            audit_id: Some(audit_id),
            ledger_entry: Some(entry),
            actor_pep_declared: input.actor_pep_declared,
            pep_witness_count,
            single_channel_j1_diagnostic: false,
        });
    }

    tx.commit()?;
    Ok(FieldAuditQuorumOut {
        sealed: false,
        quorum_count,
        quorum_required: S3STAR_CITIZEN_QUORUM,
        audit_id: None,
        ledger_entry: None,
        actor_pep_declared: input.actor_pep_declared,
        pep_witness_count,
        single_channel_j1_diagnostic: false,
    })
}

