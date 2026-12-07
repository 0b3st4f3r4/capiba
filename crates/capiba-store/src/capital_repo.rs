//! Repositório de Rastreabilidade do Capital, Execução LOA e Auditoria Proativa Sistema 3*.

use std::collections::{BTreeMap, BTreeSet};

use capiba_core::capital::{
    ContractAuditInput, HIGH_VALUE_SILENCE_CENTS, ObservabilityStatus, PaidDisbursementState,
    effective_high_value_silence_cents, evaluate_contract_audit_with_disbursement,
};
use capiba_core::civic_stoch::{
    EquivocationCertificate, ExilePhase, SignedWitness, WitnessOutcome, cross_witness_reconcile,
};
use capiba_core::privacy::sanitize_signal_text;
use capiba_core::reputation::SCALE;
use capiba_core::sha256::{sha256, sha256_hex};
use rusqlite::{Connection, OptionalExtension, Row, params, params_from_iter};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::error::{StoreError, StoreResult};
use crate::ledger_repo::{LedgerEntryOut, append_event, canonical_json, utc_now_iso};
use crate::pqc::verify_ed25519_strict_hex;
use crate::territory_repo::ensure_verified_active_osc;

pub(crate) const CORROBORATED_TIERS: &[&str] = &[
    "corroborated",
    "alert_ready",
    "dispatched",
    "response_under_review",
    "escalated",
];

pub(crate) fn ppm_to_pct(ppm: i64) -> f64 {
    ((ppm as f64) / 10_000.0 * 10.0).round() / 10.0
}

pub(crate) fn cents_to_brl(cents: i64) -> f64 {
    ((cents as f64) / 100.0 * 100.0).round() / 100.0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractFacilityRef {
    pub id: String,
    pub name: String,
    pub facility_type: String,
    pub territory_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractAuditOut {
    pub id: String,
    pub contract_number: String,
    pub contractor_id: String,
    pub contractor_name: String,
    pub contractor_cnpj: String,
    pub authority_unit_id: String,
    pub authority_name: String,
    pub territory_id: String,
    pub policy_domain_code: String,
    pub object_summary: String,
    pub initial_value_cents: i64,
    pub amendments_value_cents: i64,
    pub total_value_cents: i64,
    pub paid_value_cents: i64,
    pub total_value_brl: f64,
    pub paid_value_brl: f64,
    pub paid_ratio_ppm: i64,
    pub paid_pct: f64,
    pub amendment_ratio_ppm: i64,
    pub amendment_pct: f64,
    pub facilities: Vec<ContractFacilityRef>,
    pub total_signals: i64,
    pub corroborated_signals: i64,
    pub affected_facilities: i64,
    pub field_audits_count: i64,
    pub field_audit_irregularities: i64,
    pub capital_divergence_alert: bool,
    pub divergence_reasons: Vec<String>,
    pub observability_status: String,
    pub observability_label: String,
    pub start_date: String,
    pub end_date: Option<String>,
    pub status: String,
    pub source_name: String,
    pub source_url: Option<String>,
    #[serde(default)]
    pub applied_silence_threshold_cents: Option<i64>,
    #[serde(default)]
    pub threshold_basis: Option<String>,
    #[serde(default)]
    pub budget_basis: Option<String>,
    #[serde(default)]
    pub paid_disbursement_state: String,
}

pub(crate) fn detect_paid_disbursement_state(
    paid_value_cents: i64,
    source_name: &str,
) -> PaidDisbursementState {
    if paid_value_cents == 0 && source_name.to_ascii_lowercase().contains("pncp") {
        PaidDisbursementState::UnknownSourceOmitted
    } else {
        PaidDisbursementState::Measured
    }
}

pub(crate) const fn paid_disbursement_state_code(state: PaidDisbursementState) -> &'static str {
    match state {
        PaidDisbursementState::Measured => "measured",
        PaidDisbursementState::UnknownSourceOmitted => "unknown_source_omitted",
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoaExecutionOut {
    pub id: i64,
    pub territory_id: String,
    pub territory_name: String,
    pub authority_unit_id: Option<String>,
    pub policy_domain_code: String,
    pub domain_label: String,
    pub fiscal_year: i64,
    pub loa_function_code: String,
    pub authorized_cents: i64,
    pub committed_cents: i64,
    pub liquidated_cents: i64,
    pub paid_cents: i64,
    pub authorized_brl: f64,
    pub paid_brl: f64,
    pub execution_ppm: i64,
    pub execution_pct: f64,
    pub source_name: String,
    pub source_url: Option<String>,
    #[serde(default)]
    pub budget_basis: String,
    #[serde(default)]
    pub reference_period: Option<String>,
    #[serde(default)]
    pub is_provisional: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OversightUnitRef {
    pub id: String,
    pub name: String,
    pub branch: String,
    pub unit_kind: String,
    pub scope_level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignalCapitalContext {
    pub linked_contracts: Vec<ContractAuditOut>,
    pub loa_execution: Vec<LoaExecutionOut>,
    pub financial_oversight_triggered: bool,
    pub financial_oversight_units: Vec<OversightUnitRef>,
}

struct RawContractRow {
    id: String,
    contract_number: String,
    contractor_id: String,
    contractor_name: String,
    contractor_cnpj: String,
    authority_unit_id: String,
    authority_name: String,
    territory_id: String,
    policy_domain_code: String,
    object_summary: String,
    initial_value_cents: i64,
    amendments_value_cents: i64,
    paid_value_cents: i64,
    start_date: String,
    end_date: Option<String>,
    status: String,
    source_name: String,
    source_url: Option<String>,
}

fn parse_raw_contract_row(r: &Row<'_>) -> rusqlite::Result<RawContractRow> {
    Ok(RawContractRow {
        id: r.get("id")?,
        contract_number: r.get("contract_number")?,
        contractor_id: r.get("contractor_id")?,
        contractor_name: r.get("contractor_name")?,
        contractor_cnpj: r.get("contractor_cnpj")?,
        authority_unit_id: r.get("authority_unit_id")?,
        authority_name: r.get("authority_name")?,
        territory_id: r.get("territory_id")?,
        policy_domain_code: r.get("policy_domain_code")?,
        object_summary: r.get("object_summary")?,
        initial_value_cents: r.get("initial_value_cents")?,
        amendments_value_cents: r.get("amendments_value_cents")?,
        paid_value_cents: r.get("paid_value_cents")?,
        start_date: r.get("start_date")?,
        end_date: r.get("end_date")?,
        status: r.get("status")?,
        source_name: r.get("source_name")?,
        source_url: r.get("source_url")?,
    })
}

fn resolve_territory_silence_threshold(
    conn: &Connection,
    territory_id: &str,
) -> StoreResult<(i64, &'static str, Option<String>)> {
    let loa_row: Option<(i64, String)> = conn
        .query_row(
            "SELECT COALESCE(SUM(authorized_cents), 0),
                    CASE
                        WHEN MIN(COALESCE(budget_basis, 'dca_committed')) = 'loa_authorized'
                         AND MAX(COALESCE(budget_basis, 'dca_committed')) = 'loa_authorized'
                        THEN 'loa_authorized'
                        ELSE 'dca_committed'
                    END
             FROM budget_execution_loa
             WHERE territory_id = ?1
             GROUP BY fiscal_year
             HAVING SUM(authorized_cents) > 0
             ORDER BY fiscal_year DESC
             LIMIT 1",
            [territory_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (loa_authorized_cents, budget_basis) = match loa_row {
        Some((cents, basis)) => (Some(cents), Some(basis)),
        None => (None, None),
    };

    let pop_x10000: Option<i64> = if loa_authorized_cents.is_none() {
        conn.query_row(
            "SELECT metric_value_x10000
             FROM territory_indicators
             WHERE territory_id = ?1 AND metric_key = 'populacao_total'
             ORDER BY reference_year DESC, updated_at DESC, id DESC
             LIMIT 1",
            [territory_id],
            |r| r.get(0),
        )
        .optional()?
    } else {
        None
    };
    let population = pop_x10000
        .filter(|&v| v >= 10_000)
        .map(|v| v / 10_000);
    let (threshold, basis) = effective_high_value_silence_cents(loa_authorized_cents, population);
    Ok((threshold, basis, budget_basis))
}

fn evaluate_raw_contract_with_threshold(
    conn: &Connection,
    raw: RawContractRow,
    silence_threshold_cents: i64,
    threshold_basis: &'static str,
    budget_basis: Option<String>,
) -> StoreResult<ContractAuditOut> {
    let mut fac_stmt = conn.prepare(
        "SELECT f.id, f.name, f.facility_type, f.territory_id
         FROM contract_facilities cf
         JOIN public_facilities f ON f.id = cf.facility_id
         WHERE cf.contract_id = ?1",
    )?;
    let facilities: Vec<ContractFacilityRef> = fac_stmt
        .query_map([&raw.id], |r| {
            Ok(ContractFacilityRef {
                id: r.get(0)?,
                name: r.get(1)?,
                facility_type: r.get(2)?,
                territory_id: r.get(3)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut total_signals = 0_i64;
    let mut corroborated_signals = 0_i64;
    let mut affected_facilities = 0_i64;

    if !facilities.is_empty() {
        let c_ph = vec!["?"; CORROBORATED_TIERS.len()].join(",");
        let sql = format!(
            "SELECT
                COUNT(*) AS total_cnt,
                COALESCE(SUM(CASE WHEN trust_tier IN ({c_ph}) THEN 1 ELSE 0 END), 0) AS corr_cnt,
                COUNT(DISTINCT CASE WHEN trust_tier IN ({c_ph}) THEN facility_id END) AS aff_fac_cnt
             FROM algedonic_signals
             WHERE facility_id IN (SELECT facility_id FROM contract_facilities WHERE contract_id = ?)"
        );
        let mut bind: Vec<String> = Vec::with_capacity(CORROBORATED_TIERS.len() * 2 + 1);
        for &t in CORROBORATED_TIERS {
            bind.push(String::from(t));
        }
        for &t in CORROBORATED_TIERS {
            bind.push(String::from(t));
        }
        bind.push(raw.id.clone());
        let stats: (i64, i64, i64) =
            conn.query_row(&sql, params_from_iter(bind.iter()), |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })?;
        total_signals = stats.0;
        corroborated_signals = stats.1;
        affected_facilities = stats.2;
    }

    let (audits_total, audits_irreg): (i64, i64) = conn.query_row(
        "SELECT
            COUNT(*) AS total_audits,
            COALESCE(SUM(CASE WHEN finding_status IN ('irregularity_found', 'access_denied') THEN 1 ELSE 0 END), 0) AS irreg_cnt
         FROM field_audits_s3star
         WHERE contract_id = ?1",
        [&raw.id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;

    let disbursement_state = detect_paid_disbursement_state(raw.paid_value_cents, &raw.source_name);
    let res = evaluate_contract_audit_with_disbursement(
        ContractAuditInput {
            initial_value_cents: raw.initial_value_cents,
            amendments_value_cents: raw.amendments_value_cents,
            paid_value_cents: raw.paid_value_cents,
            total_signals,
            corroborated_signals,
            affected_facilities,
            field_audits_count: audits_total,
            field_audit_irregularities: audits_irreg,
        },
        silence_threshold_cents,
        disbursement_state,
    );

    Ok(ContractAuditOut {
        id: raw.id,
        contract_number: raw.contract_number,
        contractor_id: raw.contractor_id,
        contractor_name: raw.contractor_name,
        contractor_cnpj: raw.contractor_cnpj,
        authority_unit_id: raw.authority_unit_id,
        authority_name: raw.authority_name,
        territory_id: raw.territory_id,
        policy_domain_code: raw.policy_domain_code,
        object_summary: raw.object_summary,
        initial_value_cents: raw.initial_value_cents,
        amendments_value_cents: raw.amendments_value_cents,
        total_value_cents: res.total_value_cents,
        paid_value_cents: raw.paid_value_cents,
        total_value_brl: cents_to_brl(res.total_value_cents),
        paid_value_brl: cents_to_brl(raw.paid_value_cents),
        paid_ratio_ppm: res.paid_ratio_ppm,
        paid_pct: ppm_to_pct(res.paid_ratio_ppm),
        amendment_ratio_ppm: res.amendment_ratio_ppm,
        amendment_pct: ppm_to_pct(res.amendment_ratio_ppm),
        facilities,
        total_signals,
        corroborated_signals,
        affected_facilities,
        field_audits_count: audits_total,
        field_audit_irregularities: audits_irreg,
        capital_divergence_alert: res.capital_divergence_alert,
        divergence_reasons: res.divergence_reasons,
        observability_status: String::from(res.observability_status.as_code()),
        observability_label: String::from(res.observability_status.label_pt()),
        start_date: raw.start_date,
        end_date: raw.end_date,
        status: raw.status,
        source_name: raw.source_name,
        source_url: raw.source_url,
        applied_silence_threshold_cents: Some(silence_threshold_cents),
        threshold_basis: Some(String::from(threshold_basis)),
        budget_basis,
        paid_disbursement_state: String::from(paid_disbursement_state_code(
            res.paid_disbursement_state,
        )),
    })
}

fn evaluate_raw_contract(conn: &Connection, raw: RawContractRow) -> StoreResult<ContractAuditOut> {
    let (threshold, basis, budget_basis) = resolve_territory_silence_threshold(conn, &raw.territory_id)?;
    evaluate_raw_contract_with_threshold(conn, raw, threshold, basis, budget_basis)
}

pub fn list_contracts_with_audit(
    conn: &Connection,
    contractor_id: Option<&str>,
    authority_unit_id: Option<&str>,
    policy_domain_code: Option<&str>,
    divergence_only: bool,
) -> StoreResult<Vec<ContractAuditOut>> {
    list_contracts_with_audit_scoped(
        conn,
        contractor_id,
        authority_unit_id,
        policy_domain_code,
        None,
        divergence_only,
    )
}

pub fn list_contracts_with_audit_scoped(
    conn: &Connection,
    contractor_id: Option<&str>,
    authority_unit_id: Option<&str>,
    policy_domain_code: Option<&str>,
    territory_id: Option<&str>,
    divergence_only: bool,
) -> StoreResult<Vec<ContractAuditOut>> {
    let mut clauses: Vec<&str> = Vec::new();
    let mut bind: Vec<String> = Vec::new();
    if let Some(cid) = contractor_id {
        clauses.push("pc.contractor_id = ?");
        bind.push(String::from(cid));
    }
    if let Some(aid) = authority_unit_id {
        clauses.push("pc.authority_unit_id = ?");
        bind.push(String::from(aid));
    }
    if let Some(dom) = policy_domain_code {
        clauses.push("pc.policy_domain_code = ?");
        bind.push(String::from(dom));
    }
    if let Some(tid) = territory_id.filter(|s| !s.trim().is_empty()) {
        clauses.push(
            "(pc.territory_id = ? OR pc.territory_id IN (SELECT parent_id FROM territories WHERE id = ?))",
        );
        bind.push(String::from(tid));
        bind.push(String::from(tid));
    }

    let mut sql = String::from(
        "SELECT pc.*, c.legal_name AS contractor_name, c.cnpj AS contractor_cnpj, au.name AS authority_name
         FROM public_contracts pc
         JOIN contractors c ON c.id = pc.contractor_id
         JOIN authority_units au ON au.id = pc.authority_unit_id",
    );
    if !clauses.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&clauses.join(" AND "));
    }
    sql.push_str(" ORDER BY (pc.initial_value_cents + pc.amendments_value_cents) DESC, pc.id ASC");

    let mut stmt = conn.prepare(&sql)?;
    let raw_rows: Vec<RawContractRow> = stmt
        .query_map(params_from_iter(bind.iter()), parse_raw_contract_row)?
        .collect::<Result<Vec<_>, _>>()?;

    let mut threshold_cache: BTreeMap<String, (i64, &'static str, Option<String>)> = BTreeMap::new();
    let mut out = Vec::with_capacity(raw_rows.len());
    for raw in raw_rows {
        let (threshold, basis, budget_basis) = if let Some(cached) = threshold_cache.get(&raw.territory_id) {
            cached.clone()
        } else {
            let resolved = resolve_territory_silence_threshold(conn, &raw.territory_id)?;
            threshold_cache.insert(raw.territory_id.clone(), resolved.clone());
            resolved
        };
        let ev = evaluate_raw_contract_with_threshold(conn, raw, threshold, basis, budget_basis)?;
        if !divergence_only || ev.capital_divergence_alert {
            out.push(ev);
        }
    }
    Ok(out)
}

pub fn get_silent_high_value_audit_queue(
    conn: &Connection,
    min_value_cents: Option<i64>,
    limit: usize,
) -> StoreResult<Vec<ContractAuditOut>> {
    get_silent_high_value_audit_queue_scoped(conn, min_value_cents, None, limit)
}

pub fn get_silent_high_value_audit_queue_scoped(
    conn: &Connection,
    min_value_cents: Option<i64>,
    territory_id: Option<&str>,
    limit: usize,
) -> StoreResult<Vec<ContractAuditOut>> {
    let mut silent: Vec<ContractAuditOut> =
        list_contracts_with_audit_scoped(conn, None, None, None, territory_id, false)?
            .into_iter()
            .filter_map(|mut c| {
                if c.capital_divergence_alert || c.total_signals != 0 || c.field_audits_count != 0 {
                    return None;
                }
                let effective_threshold = if let Some(explicit) = min_value_cents {
                    c.applied_silence_threshold_cents = Some(explicit);
                    c.threshold_basis = Some(String::from("explicit_min_value_cents"));
                    c.budget_basis = None;
                    if c.total_value_cents >= explicit {
                        c.observability_status =
                            String::from(ObservabilityStatus::UnverifiedHighValueSilence.as_code());
                        c.observability_label = String::from(
                            ObservabilityStatus::UnverifiedHighValueSilence.label_pt(),
                        );
                    }
                    explicit
                } else {
                    c.applied_silence_threshold_cents
                        .unwrap_or(HIGH_VALUE_SILENCE_CENTS)
                };
                (c.total_value_cents >= effective_threshold).then_some(c)
            })
            .collect();
    silent.sort_by(|a, b| {
        b.paid_value_cents
            .cmp(&a.paid_value_cents)
            .then_with(|| b.total_value_cents.cmp(&a.total_value_cents))
            .then_with(|| a.id.cmp(&b.id))
    });
    silent.truncate(limit);
    Ok(silent)
}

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

        // Verifica contradição com reivindicação prévia de autoridade / resolução no equipamento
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
    let clean_summary = sanitize_signal_text(&input.summary)?;
    let summary_sha = sha256_hex(clean_summary.as_str().as_bytes());
    Ok((
        contract_id,
        facility_id,
        clean_summary.as_str().to_owned(),
        summary_sha,
    ))
}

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

/// Registra vistoria Sistema 3* por OSC verificada, quórum cidadão em lote (`>= 2`),
/// ou acumulação incremental de testemunhas cidadãs independentes (`s3star_witness_attestations`).
///
/// Quando uma testemunha cidadã individual (`< 2`) é enviada sem OSC, a atestação é
/// persistida em `s3star_witness_attestations` e reconciliada via `cross_witness_reconcile`.
/// Ao atingir `>= S3STAR_CITIZEN_QUORUM` (2) testemunhas distintas válidas, sela em
/// `field_audits_s3star` e registra `delta_status_zero: true` no `audit_ledger`.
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

    // Fluxo incremental (< quorum neste envio): acumula em s3star_witness_attestations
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

    let mut stmt = tx.prepare(
        "SELECT id, finding_status, actor_pubkey_hex, summary, evidence_hash, action_nullifier, actor_pep_declared
         FROM s3star_witness_attestations
         WHERE subject_key = ?1
         ORDER BY created_at ASC, id ASC",
    )?;
    type S3StarAttestRow = (String, String, String, String, String, Option<String>, bool);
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
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);

    let subject = sha256(subject_key.as_bytes());
    let mut witnesses: Vec<SignedWitness> = Vec::with_capacity(rows.len());
    for (_id, row_status, pk_hex, row_sum, row_ev, row_nullif, _) in &rows {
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
        .filter(|(_, row_status, _, _, _, _, _)| row_status == &input.finding_status)
        .filter_map(|(_, _, pk_hex, _, _, row_nullif, _)| {
            crate::algedonia_repo::witness_issuer_bytes(row_nullif.as_deref(), pk_hex)
        })
        .filter(|issuer| !equivocating_issuers.contains(issuer))
        .collect();
    let pep_issuers: BTreeSet<[u8; 32]> = rows
        .iter()
        .filter(|(_, row_status, _, _, _, _, is_pep)| row_status == &input.finding_status && *is_pep)
        .filter_map(|(_, _, pk_hex, _, _, row_nullif, _)| {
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

pub fn get_loa_execution(
    conn: &Connection,
    territory_id: Option<&str>,
    policy_domain_code: Option<&str>,
    fiscal_year: Option<i64>,
) -> StoreResult<Vec<LoaExecutionOut>> {
    let mut clauses: Vec<&str> = Vec::new();
    let mut bind: Vec<rusqlite::types::Value> = Vec::new();
    if let Some(tid) = territory_id {
        clauses.push("b.territory_id = ?");
        bind.push(rusqlite::types::Value::Text(String::from(tid)));
    }
    if let Some(dom) = policy_domain_code {
        clauses.push("b.policy_domain_code = ?");
        bind.push(rusqlite::types::Value::Text(String::from(dom)));
    }
    if let Some(fy) = fiscal_year {
        clauses.push("b.fiscal_year = ?");
        bind.push(rusqlite::types::Value::Integer(fy));
    }

    let mut sql = String::from(
        "SELECT b.id, b.territory_id, t.name AS territory_name, b.authority_unit_id,
                b.policy_domain_code, pd.popular_label AS domain_label,
                b.fiscal_year, b.loa_function_code,
                b.authorized_cents, b.committed_cents, b.liquidated_cents, b.paid_cents,
                b.source_name, b.source_url,
                COALESCE(b.budget_basis, 'dca_committed'),
                b.reference_period,
                COALESCE(b.is_provisional, 0)
         FROM budget_execution_loa b
         JOIN policy_domains pd ON pd.code = b.policy_domain_code
         JOIN territories t ON t.id = b.territory_id",
    );
    if !clauses.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&clauses.join(" AND "));
    }
    sql.push_str(" ORDER BY b.fiscal_year DESC, b.authorized_cents DESC");

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params_from_iter(bind.iter()), |r| {
            let auth_c: i64 = r.get(8)?;
            let paid_c: i64 = r.get(11)?;
            let exec_ppm = if auth_c > 0 {
                paid_c.saturating_mul(SCALE) / auth_c
            } else {
                0
            };
            Ok(LoaExecutionOut {
                id: r.get(0)?,
                territory_id: r.get(1)?,
                territory_name: r.get(2)?,
                authority_unit_id: r.get(3)?,
                policy_domain_code: r.get(4)?,
                domain_label: r.get(5)?,
                fiscal_year: r.get(6)?,
                loa_function_code: r.get(7)?,
                authorized_cents: auth_c,
                committed_cents: r.get(9)?,
                liquidated_cents: r.get(10)?,
                paid_cents: paid_c,
                authorized_brl: cents_to_brl(auth_c),
                paid_brl: cents_to_brl(paid_c),
                execution_ppm: exec_ppm,
                execution_pct: ppm_to_pct(exec_ppm),
                source_name: r.get(12)?,
                source_url: r.get(13)?,
                budget_basis: r.get(14)?,
                reference_period: r.get(15)?,
                is_provisional: r.get::<_, i64>(16)? != 0,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

pub fn get_signal_capital_context(
    conn: &Connection,
    signal_id: &str,
) -> StoreResult<SignalCapitalContext> {
    let sig: Option<(Option<String>, String)> = conn
        .query_row(
            "SELECT facility_id, policy_domain_code FROM algedonic_signals WHERE id = ?1",
            [signal_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((facility_id, policy_domain_code)) = sig else {
        return Ok(SignalCapitalContext {
            linked_contracts: Vec::new(),
            loa_execution: Vec::new(),
            financial_oversight_triggered: false,
            financial_oversight_units: Vec::new(),
        });
    };

    let mut linked_contracts = Vec::new();
    if let Some(fid) = facility_id {
        let mut stmt = conn.prepare(
            "SELECT pc.*, c.legal_name AS contractor_name, c.cnpj AS contractor_cnpj, au.name AS authority_name
             FROM contract_facilities cf
             JOIN public_contracts pc ON pc.id = cf.contract_id
             JOIN contractors c ON c.id = pc.contractor_id
             JOIN authority_units au ON au.id = pc.authority_unit_id
             WHERE cf.facility_id = ?1",
        )?;
        let raw_rows: Vec<RawContractRow> = stmt
            .query_map([fid], parse_raw_contract_row)?
            .collect::<Result<Vec<_>, _>>()?;
        for raw in raw_rows {
            linked_contracts.push(evaluate_raw_contract(conn, raw)?);
        }
    }

    let mut loa_execution = get_loa_execution(conn, None, Some(&policy_domain_code), None)?;
    loa_execution.truncate(3);

    let divergence_triggered = linked_contracts.iter().any(|c| c.capital_divergence_alert);
    let mut oversight_units = Vec::new();
    if divergence_triggered {
        let mut stmt = conn.prepare(
            "SELECT id, name, branch, unit_kind, scope_level
             FROM authority_units
             WHERE active = 1
               AND unit_kind IN ('comptroller_or_ombudsman', 'audit_court', 'prosecutor_office')
             ORDER BY CASE unit_kind
                 WHEN 'comptroller_or_ombudsman' THEN 0
                 WHEN 'audit_court' THEN 1
                 ELSE 2
             END, id ASC
             LIMIT 5",
        )?;
        oversight_units = stmt
            .query_map([], |r| {
                Ok(OversightUnitRef {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    branch: r.get(2)?,
                    unit_kind: r.get(3)?,
                    scope_level: r.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
    }

    Ok(SignalCapitalContext {
        linked_contracts,
        loa_execution,
        financial_oversight_triggered: divergence_triggered,
        financial_oversight_units: oversight_units,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParliamentaryAmendmentOut {
    pub id: String,
    pub mandate_id: String,
    pub parliamentarian_name: String,
    pub party_acronym: Option<String>,
    pub territory_id: String,
    pub territory_name: String,
    pub policy_domain_code: String,
    pub domain_label: String,
    pub fiscal_year: i64,
    pub allocated_cents: i64,
    pub paid_cents: i64,
    pub allocated_brl: f64,
    pub paid_brl: f64,
    pub purpose: String,
    pub source_name: String,
}

pub fn list_parliamentary_amendments(
    conn: &Connection,
    territory_id: Option<&str>,
    policy_domain_code: Option<&str>,
    fiscal_year: Option<i64>,
    limit: usize,
) -> StoreResult<Vec<ParliamentaryAmendmentOut>> {
    let mut clauses: Vec<&str> = Vec::new();
    let mut bind: Vec<rusqlite::types::Value> = Vec::new();
    if let Some(tid) = territory_id.filter(|s| !s.trim().is_empty()) {
        clauses.push("pa.territory_id = ?");
        bind.push(rusqlite::types::Value::Text(String::from(tid)));
    }
    if let Some(dom) = policy_domain_code.filter(|s| !s.trim().is_empty()) {
        clauses.push("pa.policy_domain_code = ?");
        bind.push(rusqlite::types::Value::Text(String::from(dom)));
    }
    if let Some(yr) = fiscal_year {
        clauses.push("pa.fiscal_year = ?");
        bind.push(rusqlite::types::Value::Integer(yr));
    }
    let mut sql = String::from(
        "SELECT pa.id, pa.mandate_id, m.holder_name, m.party_acronym,
                pa.territory_id, t.name, pa.policy_domain_code, pd.popular_label,
                pa.fiscal_year, pa.allocated_cents, pa.paid_cents, pa.purpose, pa.source_name
         FROM parliamentary_amendments pa
         JOIN mandates m ON m.id = pa.mandate_id
         JOIN territories t ON t.id = pa.territory_id
         JOIN policy_domains pd ON pd.code = pa.policy_domain_code",
    );
    if !clauses.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&clauses.join(" AND "));
    }
    sql.push_str(" ORDER BY pa.fiscal_year DESC, pa.allocated_cents DESC LIMIT ?");
    bind.push(rusqlite::types::Value::Integer(limit.clamp(1, 200) as i64));

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params_from_iter(bind.iter()), |r| {
            let alloc: i64 = r.get(9)?;
            let paid: i64 = r.get(10)?;
            Ok(ParliamentaryAmendmentOut {
                id: r.get(0)?,
                mandate_id: r.get(1)?,
                parliamentarian_name: r.get(2)?,
                party_acronym: r.get(3)?,
                territory_id: r.get(4)?,
                territory_name: r.get(5)?,
                policy_domain_code: r.get(6)?,
                domain_label: r.get(7)?,
                fiscal_year: r.get(8)?,
                allocated_cents: alloc,
                paid_cents: paid,
                allocated_brl: cents_to_brl(alloc),
                paid_brl: cents_to_brl(paid),
                purpose: r.get(11)?,
                source_name: r.get(12)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QsaRiskAlertOut {
    pub alert_kind: String,
    pub severity: String,
    #[serde(default)]
    pub match_confidence: String,
    pub contractor_ids: Vec<String>,
    pub partner_name: String,
    pub partner_doc_hash: String,
    pub detail: String,
}

/// Classifica confiança documental do sócio no QSA (`DEC-028`):
/// - `full_doc`: CPF/CNPJ sem máscara (`11` ou `14` dígitos);
/// - `masked_doc`: CPF mascarado RFB (`***123456**`) ou `partner_doc_hash` real distinto de hash nominal;
/// - `name_only`: apenas nome ou hash derivado de nome/vazio.
pub(crate) fn classify_partner_doc_confidence(
    cpf_cnpj_socio: Option<&str>,
    partner_doc_hash: &str,
    partner_name: &str,
) -> &'static str {
    if let Some(doc) = cpf_cnpj_socio.map(str::trim).filter(|s| !s.is_empty()) {
        let digits: String = doc.chars().filter(|c| c.is_ascii_digit()).collect();
        if !doc.contains('*') && (digits.len() == 11 || digits.len() == 14) {
            return "full_doc";
        }
        if doc.contains('*') || digits.len() >= 4 {
            return "masked_doc";
        }
    }
    let clean_hash = partner_doc_hash.trim();
    if clean_hash.is_empty() || clean_hash.starts_with("name:") || clean_hash.starts_with("nome:")
    {
        return "name_only";
    }
    let norm_name = capiba_core::cpf::normalize_pt_ascii(partner_name);
    if clean_hash.eq_ignore_ascii_case(&norm_name)
        || clean_hash == sha256_hex(norm_name.as_bytes())
        || clean_hash == sha256_hex(partner_name.trim().as_bytes())
    {
        return "name_only";
    }
    if clean_hash.len() >= 16 && clean_hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return "masked_doc";
    }
    "name_only"
}

fn confidence_rank(conf: &str) -> u8 {
    match conf {
        "full_doc" => 3,
        "masked_doc" => 2,
        _ => 1,
    }
}

/// Constrói alertas determinísticos de QSA compartilhando exatamente a mesma lógica entre SQLite e Postgres (`DEC-028`).
pub(crate) fn build_qsa_risk_alerts(
    qsa_rows: &[(String, String, String, String, Option<String>)],
    mandates: &[(String, String, String, Option<i64>, String)],
) -> Vec<QsaRiskAlertOut> {
    use capiba_core::cpf::normalize_pt_ascii;
    use std::collections::{BTreeMap, BTreeSet};

    struct PartnerDocGroup {
        partner_name: String,
        partner_doc_hash: String,
        max_confidence: &'static str,
        contractor_ids: BTreeSet<String>,
    }

    // Chave por (nome normalizado, partner_doc_hash) para nunca fundir sócios distintos com homonímia.
    let mut by_partner_doc: BTreeMap<(String, String), PartnerDocGroup> = BTreeMap::new();

    for (cid, _cname, pname, pdoc, cpf_cnpj) in qsa_rows {
        let norm = normalize_pt_ascii(pname);
        if norm.len() < 4 {
            continue;
        }
        let conf = classify_partner_doc_confidence(cpf_cnpj.as_deref(), pdoc, pname);
        let entry = by_partner_doc
            .entry((norm, pdoc.clone()))
            .or_insert_with(|| PartnerDocGroup {
                partner_name: pname.clone(),
                partner_doc_hash: pdoc.clone(),
                max_confidence: conf,
                contractor_ids: BTreeSet::new(),
            });
        if confidence_rank(conf) > confidence_rank(entry.max_confidence) {
            entry.max_confidence = conf;
        }
        entry.contractor_ids.insert(cid.clone());
    }

    let mut alerts = Vec::new();
    for g in by_partner_doc.values() {
        if g.contractor_ids.len() >= 2 {
            // Regra estocológica (`DEC-028`): `name_only` NUNCA sobe para severidade `high`.
            let severity = if g.max_confidence == "name_only" {
                "medium"
            } else {
                "high"
            };
            let note = if g.max_confidence == "name_only" {
                "coincidência apenas nominal (possível homonímia — conferir CPF/CNPJ)"
            } else {
                "requer verificação de concentração/conluio"
            };
            alerts.push(QsaRiskAlertOut {
                alert_kind: String::from("shared_partner_across_contractors"),
                severity: String::from(severity),
                match_confidence: String::from(g.max_confidence),
                contractor_ids: g.contractor_ids.iter().cloned().collect(),
                partner_name: g.partner_name.clone(),
                partner_doc_hash: g.partner_doc_hash.clone(),
                detail: format!(
                    "Sócio '{}' aparece simultaneamente no QSA de {} contratadas públicas distintas ({note}).",
                    g.partner_name,
                    g.contractor_ids.len()
                ),
            });
        }
    }

    for (mid, mname, mrole, melection_year, mterm_status) in mandates {
        let mnorm = normalize_pt_ascii(mname);
        if mnorm.split_whitespace().count() < 2 {
            continue;
        }
        for ((norm_k, _), g) in &by_partner_doc {
            if norm_k != &mnorm {
                continue;
            }
            let cycle_info = match melection_year {
                Some(yr) => format!("ciclo TSE {yr}, {mterm_status}"),
                None => mterm_status.clone(),
            };
            alerts.push(QsaRiskAlertOut {
                alert_kind: String::from("potential_mandate_homonymy_review"),
                severity: String::from("medium"),
                match_confidence: String::from("name_only"),
                contractor_ids: g.contractor_ids.iter().cloned().collect(),
                partner_name: g.partner_name.clone(),
                partner_doc_hash: g.partner_doc_hash.clone(),
                detail: format!(
                    "Coincidência nominal entre sócio QSA '{}' e mandato '{mname}' ({mrole}, {cycle_info}, id={mid}) — verificar homonímia/conflito de interesse documentalmente.",
                    g.partner_name
                ),
            });
        }
    }

    alerts
}

/// Motor determinístico de alertas QSA (Receita Federal):
/// 1. `shared_partner_across_contractors`: mesma pessoa/hash figurando no QSA de 2+ contratadas.
/// 2. `potential_mandate_homonymy_review`: coincidência nominal exata (normalizada) entre sócio
///    no QSA e titular em `mandates` — sinalizada explicitamente para verificação documental (homonímia).
pub fn evaluate_qsa_risk_alerts(
    conn: &Connection,
    territory_id: Option<&str>,
) -> StoreResult<Vec<QsaRiskAlertOut>> {
    let sql = if territory_id.is_some() {
        "SELECT DISTINCT q.contractor_id, c.legal_name, q.partner_name, q.partner_doc_hash, q.cpf_cnpj_socio
         FROM contractor_partners_qsa q
         JOIN contractors c ON c.id = q.contractor_id
         JOIN public_contracts pc ON pc.contractor_id = c.id
         WHERE pc.territory_id = ?1"
    } else {
        "SELECT DISTINCT q.contractor_id, c.legal_name, q.partner_name, q.partner_doc_hash, q.cpf_cnpj_socio
         FROM contractor_partners_qsa q
         JOIN contractors c ON c.id = q.contractor_id"
    };

    let mut stmt = conn.prepare(sql)?;
    let rows: Vec<(String, String, String, String, Option<String>)> = if let Some(tid) = territory_id {
        stmt.query_map([tid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?
            .collect::<Result<Vec<_>, _>>()?
    } else {
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?
            .collect::<Result<Vec<_>, _>>()?
    };

    let mut mstmt = conn.prepare(
        "SELECT id, holder_name, role_title, election_year, term_status
         FROM mandates
         WHERE status = 'active'
            OR election_year IN (2022, 2024, 2026)
            OR term_status IN ('in_office', 'elected_transition_2027')",
    )?;
    let mandates: Vec<(String, String, String, Option<i64>, String)> = mstmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?
        .collect::<Result<Vec<_>, _>>()?;

    Ok(build_qsa_risk_alerts(&rows, &mandates))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dec131_pncp_zero_paid_routes_to_unknown_source_omitted_without_zero_claim() {
        let state = detect_paid_disbursement_state(0, "PNCP API v1");
        assert_eq!(state, PaidDisbursementState::UnknownSourceOmitted);
        assert_eq!(
            paid_disbursement_state_code(state),
            "unknown_source_omitted"
        );

        let res = evaluate_contract_audit_with_disbursement(
            ContractAuditInput {
                initial_value_cents: 100_000_000,
                amendments_value_cents: 0,
                paid_value_cents: 0,
                total_signals: 3,
                corroborated_signals: 2,
                affected_facilities: 2,
                field_audits_count: 0,
                field_audit_irregularities: 0,
            },
            HIGH_VALUE_SILENCE_CENTS,
            state,
        );
        assert_eq!(
            res.paid_disbursement_state,
            PaidDisbursementState::UnknownSourceOmitted
        );
        assert!(res.capital_divergence_alert);
        assert!(
            res.divergence_reasons
                .iter()
                .all(|r| !r.contains("0.0% pago")),
            "reasons={:?}",
            res.divergence_reasons
        );
        assert_eq!(
            detect_paid_disbursement_state(0, "Portal Municipal SICONFI"),
            PaidDisbursementState::Measured
        );
    }
}
