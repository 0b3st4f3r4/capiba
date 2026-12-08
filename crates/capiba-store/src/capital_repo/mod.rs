//! Capital Traceability, LOA Execution, and System 3* Proactive Audit Repository.

use std::collections::{BTreeMap, BTreeSet};
#[cfg(feature = "sqlite")]
use std::collections::HashMap;

use capiba_core::capital::{
    ContractAuditInput, PaidDisbursementState, evaluate_contract_audit_with_reopen,
};
#[cfg(feature = "sqlite")]
use capiba_core::capital::{
    HIGH_VALUE_SILENCE_CENTS, ObservabilityStatus, effective_high_value_silence_cents,
};
#[cfg(feature = "sqlite")]
use capiba_core::reputation::SCALE;
use capiba_core::sha256::sha256_hex;
#[cfg(feature = "sqlite")]
use rusqlite::{Connection, OptionalExtension, Row, params_from_iter};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{StoreError, StoreResult};
#[cfg(feature = "sqlite")]
use crate::routing_repo::{JSON_ARRAY_SUBQUERY_SQL, TERRITORY_SUBTREE_SQL, encode_sql_id_list};
use crate::territory_repo::TerritoryIndicatorOut;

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

pub const CONTRACT_TAIL_QUANTILE_KEYS: &[&str] = &[
    "contracts_value_median_brl",
    "contracts_value_p90_brl",
    "contracts_value_p99_brl",
    "contracts_max_share_pct",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ContractTailQuantilesOut {
    pub territory_id: String,
    pub reference_year: i64,
    pub is_provisional: bool,
    #[serde(default)]
    pub reference_period: Option<String>,
    pub source_name: String,
    pub contracts_count: i64,
    pub contracts_value_median_brl: Option<f64>,
    pub contracts_value_p90_brl: Option<f64>,
    pub contracts_value_p99_brl: Option<f64>,
    pub contracts_max_share_pct: Option<f64>,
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
    #[serde(default)]
    pub facility_linkage_status: String,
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
    #[serde(default)]
    pub s3star_reopened: bool,
    #[serde(default)]
    pub s3star_reopen_reasons: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tail_quantiles: Option<ContractTailQuantilesOut>,
}

#[must_use]
pub(crate) const fn facility_linkage_status_code(facilities: &[ContractFacilityRef]) -> &'static str {
    if facilities.is_empty() {
        "unlinked_no_match"
    } else {
        "linked"
    }
}

pub fn extract_contract_year(start_date: &str) -> Option<i64> {
    let trimmed = start_date.trim();
    if let Some(yr) = trimmed
        .get(0..4)
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|y| (2000..=2100).contains(y))
    {
        return Some(yr);
    }
    if trimmed.len() >= 10
        && trimmed.as_bytes()[2] == b'/'
        && trimmed.as_bytes()[5] == b'/'
        && let Some(yr) = trimmed
            .get(6..10)
            .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse::<i64>().ok())
            .filter(|y| (2000..=2100).contains(y))
    {
        return Some(yr);
    }
    None
}

pub(crate) type TailQuantileIndicatorRow = (String, i64, i64, bool, Option<String>, String);

pub(crate) fn build_contract_tail_quantiles_from_rows(
    territory_id: &str,
    rows: &[TailQuantileIndicatorRow],
    counts_by_year: &BTreeMap<i64, i64>,
    fallback_total_count: i64,
) -> Vec<ContractTailQuantilesOut> {
    let mut by_year: BTreeMap<i64, ContractTailQuantilesOut> = BTreeMap::new();
    let mut seen_keys: BTreeSet<(i64, String)> = BTreeSet::new();

    for (metric_key, val_x10000, ref_year, is_prov, ref_period, source_name) in rows {
        if !CONTRACT_TAIL_QUANTILE_KEYS.contains(&metric_key.as_str()) {
            continue;
        }
        if !seen_keys.insert((*ref_year, metric_key.clone())) {
            continue;
        }
        let entry = by_year.entry(*ref_year).or_insert_with(|| ContractTailQuantilesOut {
            territory_id: String::from(territory_id),
            reference_year: *ref_year,
            is_provisional: *is_prov,
            reference_period: ref_period.clone(),
            source_name: source_name.clone(),
            contracts_count: counts_by_year
                .get(ref_year)
                .copied()
                .unwrap_or(fallback_total_count),
            contracts_value_median_brl: None,
            contracts_value_p90_brl: None,
            contracts_value_p99_brl: None,
            contracts_max_share_pct: None,
        });
        entry.is_provisional |= *is_prov;
        if entry.reference_period.is_none() && ref_period.is_some() {
            entry.reference_period = ref_period.clone();
        }
        let val = (*val_x10000 as f64) / 10_000.0;
        match metric_key.as_str() {
            "contracts_value_median_brl" => entry.contracts_value_median_brl = Some(val),
            "contracts_value_p90_brl" => entry.contracts_value_p90_brl = Some(val),
            "contracts_value_p99_brl" => entry.contracts_value_p99_brl = Some(val),
            "contracts_max_share_pct" => entry.contracts_max_share_pct = Some(val),
            _ => {}
        }
    }

    let mut out: Vec<ContractTailQuantilesOut> = by_year.into_values().collect();
    out.sort_by_key(|a| std::cmp::Reverse(a.reference_year));
    out
}

#[must_use]
pub fn build_contract_tail_quantiles_from_indicators(
    territory_id: &str,
    indicators: &[TerritoryIndicatorOut],
    counts_by_year: &BTreeMap<i64, i64>,
    fallback_total_count: i64,
) -> Vec<ContractTailQuantilesOut> {
    let mut rows: Vec<TailQuantileIndicatorRow> = indicators
        .iter()
        .filter(|ind| CONTRACT_TAIL_QUANTILE_KEYS.contains(&ind.metric_key.as_str()))
        .map(|ind| {
            (
                ind.metric_key.clone(),
                ind.metric_value_x10000,
                ind.reference_year,
                ind.is_provisional,
                ind.reference_period.clone(),
                ind.source_name.clone(),
            )
        })
        .collect();
    rows.sort_by(|a, b| a.3.cmp(&b.3).then_with(|| b.2.cmp(&a.2)));
    build_contract_tail_quantiles_from_rows(
        territory_id,
        &rows,
        counts_by_year,
        fallback_total_count,
    )
}

#[must_use]
pub fn select_primary_tail_quantiles(
    by_year: &[ContractTailQuantilesOut],
) -> Option<ContractTailQuantilesOut> {
    by_year
        .iter()
        .max_by(|a, b| {
            (!a.is_provisional)
                .cmp(&(!b.is_provisional))
                .then_with(|| a.reference_year.cmp(&b.reference_year))
        })
        .cloned()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn detect_s3star_reopen_reasons(
    audits_total: i64,
    audits_irreg: i64,
    latest_finding_status: Option<&str>,
    latest_audit_created_at: Option<&str>,
    baseline_amendments_cents: Option<i64>,
    baseline_paid_cents: Option<i64>,
    current_amendments_cents: i64,
    current_paid_cents: i64,
    contract_updated_at: &str,
) -> Vec<String> {
    if audits_total <= 0 || audits_irreg > 0 || latest_finding_status != Some("regular_verified") {
        return Vec::new();
    }
    let mut reasons = Vec::new();
    if baseline_amendments_cents.is_some() || baseline_paid_cents.is_some() {
        if let Some(base_amend) = baseline_amendments_cents
            && current_amendments_cents > base_amend
        {
            reasons.push(format!(
                "Novo aditivo contratual registrado após última vistoria S3* regular (R$ {:.2} -> R$ {:.2}).",
                cents_to_brl(base_amend),
                cents_to_brl(current_amendments_cents)
            ));
        }
        if let Some(base_paid) = baseline_paid_cents
            && current_paid_cents > base_paid
        {
            reasons.push(format!(
                "Novo desembolso/pagamento registrado após última vistoria S3* regular (R$ {:.2} -> R$ {:.2}).",
                cents_to_brl(base_paid),
                cents_to_brl(current_paid_cents)
            ));
        }
    } else if let Some(audit_ts) = latest_audit_created_at
        && contract_updated_at > audit_ts
    {
        if current_amendments_cents > 0 {
            reasons.push(format!(
                "Aditivo contratual ativo em contrato atualizado após última vistoria S3* regular (R$ {:.2}).",
                cents_to_brl(current_amendments_cents)
            ));
        }
        if current_paid_cents > 0 {
            reasons.push(format!(
                "Desembolso registrado em contrato atualizado após última vistoria S3* regular (R$ {:.2}).",
                cents_to_brl(current_paid_cents)
            ));
        }
    }
    reasons
}

pub(crate) struct AuditLedgerBaseline {
    pub(crate) finding_status: Option<String>,
    pub(crate) created_at: Option<String>,
    pub(crate) baseline_amendments_cents: Option<i64>,
    pub(crate) baseline_paid_cents: Option<i64>,
    pub(crate) consumed_attestations: BTreeSet<(String, String)>,
}

struct FirstLedgerAudit {
    finding_status: Option<String>,
    baseline_amendments_cents: Option<i64>,
    baseline_paid_cents: Option<i64>,
}

pub(crate) fn extract_audit_baseline_and_consumed_from_ledger(
    payloads: &[String],
    sql_latest: Option<(&str, &str, &str)>,
) -> AuditLedgerBaseline {
    let mut ledger_audit_ids = BTreeSet::new();
    let mut first_ledger: Option<FirstLedgerAudit> = None;
    let mut consumed = BTreeSet::new();

    for raw_json in payloads {
        let Ok(val) = serde_json::from_str::<Value>(raw_json) else {
            continue;
        };
        if let Some(aid) = val.get("audit_id").and_then(Value::as_str) {
            ledger_audit_ids.insert(String::from(aid));
            if first_ledger.is_none() {
                first_ledger = Some(FirstLedgerAudit {
                    finding_status: val
                        .get("finding_status")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    baseline_amendments_cents: val
                        .get("contract_amendments_value_cents_at_audit")
                        .and_then(Value::as_i64),
                    baseline_paid_cents: val
                        .get("contract_paid_value_cents_at_audit")
                        .and_then(Value::as_i64),
                });
            }
        }
        if let Some(arr) = val.get("consumed_attestations").and_then(Value::as_array) {
            for item in arr {
                if let (Some(id), Some(ts)) = (
                    item.get("id").and_then(Value::as_str),
                    item.get("created_at").and_then(Value::as_str),
                ) {
                    consumed.insert((String::from(id), String::from(ts)));
                }
            }
        }
    }

    if let Some((sql_id, sql_status, sql_ts)) = sql_latest
        && !ledger_audit_ids.contains(sql_id)
    {
        return AuditLedgerBaseline {
            finding_status: Some(String::from(sql_status)),
            created_at: Some(String::from(sql_ts)),
            baseline_amendments_cents: None,
            baseline_paid_cents: None,
            consumed_attestations: consumed,
        };
    }

    if let Some(ledger) = first_ledger {
        return AuditLedgerBaseline {
            finding_status: ledger.finding_status,
            created_at: sql_latest.map(|(_, _, t)| String::from(t)),
            baseline_amendments_cents: ledger.baseline_amendments_cents,
            baseline_paid_cents: ledger.baseline_paid_cents,
            consumed_attestations: consumed,
        };
    }

    AuditLedgerBaseline {
        finding_status: sql_latest.map(|(_, s, _)| String::from(s)),
        created_at: sql_latest.map(|(_, _, t)| String::from(t)),
        baseline_amendments_cents: None,
        baseline_paid_cents: None,
        consumed_attestations: consumed,
    }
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

pub(crate) struct RawContractRow {
    pub(crate) id: String,
    pub(crate) contract_number: String,
    pub(crate) contractor_id: String,
    pub(crate) contractor_name: String,
    pub(crate) contractor_cnpj: String,
    pub(crate) authority_unit_id: String,
    pub(crate) authority_name: String,
    pub(crate) territory_id: String,
    pub(crate) policy_domain_code: String,
    pub(crate) object_summary: String,
    pub(crate) initial_value_cents: i64,
    pub(crate) amendments_value_cents: i64,
    pub(crate) paid_value_cents: i64,
    pub(crate) start_date: String,
    pub(crate) end_date: Option<String>,
    pub(crate) status: String,
    pub(crate) source_name: String,
    pub(crate) source_url: Option<String>,
    pub(crate) updated_at: String,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn assemble_contract_audit_out(
    raw: RawContractRow,
    facilities: Vec<ContractFacilityRef>,
    total_signals: i64,
    corroborated_signals: i64,
    affected_facilities: i64,
    audits_total: i64,
    audits_irreg: i64,
    s3star_reopen_reasons: Vec<String>,
    silence_threshold_cents: i64,
    threshold_basis: &'static str,
    budget_basis: Option<String>,
    tail_quantiles: Option<ContractTailQuantilesOut>,
) -> ContractAuditOut {
    let facility_linkage_status = String::from(facility_linkage_status_code(&facilities));
    let disbursement_state = detect_paid_disbursement_state(raw.paid_value_cents, &raw.source_name);
    let res = evaluate_contract_audit_with_reopen(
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
        !s3star_reopen_reasons.is_empty(),
    );

    ContractAuditOut {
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
        facility_linkage_status,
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
        s3star_reopened: res.s3star_reopened,
        s3star_reopen_reasons,
        tail_quantiles,
    }
}

#[cfg(feature = "sqlite")]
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
        updated_at: r.get("updated_at")?,
    })
}

#[cfg(feature = "sqlite")]
fn resolve_territory_silence_threshold(
    conn: &Connection,
    territory_id: &str,
) -> StoreResult<(i64, &'static str, Option<String>)> {
    let mun_tid = resolve_municipality_territory_id(conn, territory_id)?;
    let query_loa = |tid: &str| -> StoreResult<Option<(i64, String)>> {
        conn.query_row(
            "SELECT COALESCE(SUM(authorized_cents), 0),
                    CASE
                        WHEN MIN(COALESCE(budget_basis, 'dca_committed')) = 'loa_authorized'
                         AND MAX(COALESCE(budget_basis, 'dca_committed')) = 'loa_authorized'
                        THEN 'loa_authorized'
                        WHEN MIN(COALESCE(budget_basis, 'dca_committed')) = 'dca_committed'
                         AND MAX(COALESCE(budget_basis, 'dca_committed')) = 'dca_committed'
                        THEN 'dca_committed'
                        ELSE 'mixed_basis'
                    END
             FROM budget_execution_loa
             WHERE territory_id = ?1
             GROUP BY fiscal_year
             HAVING SUM(authorized_cents) > 0
             ORDER BY MAX(COALESCE(is_provisional, 0)) ASC, fiscal_year DESC
             LIMIT 1",
            [tid],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(StoreError::from)
    };
    let loa_row = match query_loa(territory_id)? {
        Some(r) => Some(r),
        None if mun_tid != territory_id => query_loa(&mun_tid)?,
        None => None,
    };
    let (loa_authorized_cents, budget_basis) = match loa_row {
        Some((cents, basis)) => (Some(cents), Some(basis)),
        None => (None, None),
    };

    let pop_x10000: Option<i64> = if loa_authorized_cents.is_none() {
        let query_pop = |tid: &str| -> StoreResult<Option<i64>> {
            conn.query_row(
                "SELECT metric_value_x10000
                 FROM territory_indicators
                 WHERE territory_id = ?1 AND metric_key = 'populacao_total'
                 ORDER BY COALESCE(is_provisional, 0) ASC, reference_year DESC, updated_at DESC, id DESC
                 LIMIT 1",
                [tid],
                |r| r.get(0),
            )
            .optional()
            .map_err(StoreError::from)
        };
        match query_pop(territory_id)? {
            Some(v) => Some(v),
            None if mun_tid != territory_id => query_pop(&mun_tid)?,
            None => None,
        }
    } else {
        None
    };
    let population = pop_x10000
        .filter(|&v| v >= 10_000)
        .map(|v| v / 10_000);
    let (threshold, basis) = effective_high_value_silence_cents(loa_authorized_cents, population);
    Ok((threshold, basis, budget_basis))
}

#[cfg(feature = "sqlite")]
pub(super) fn resolve_municipality_territory_id(conn: &Connection, territory_id: &str) -> StoreResult<String> {
    let mut cur = String::from(territory_id);
    for _ in 0..5 {
        let row: Option<(String, Option<String>)> = conn
            .query_row(
                "SELECT level, parent_id FROM territories WHERE id = ?1",
                [&cur],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((level, parent_opt)) = row else {
            break;
        };
        if level == "municipality" {
            return Ok(cur);
        }
        let Some(parent) = parent_opt else {
            break;
        };
        cur = parent;
    }
    Ok(String::from(territory_id))
}

#[cfg(feature = "sqlite")]
pub(crate) fn load_contract_tail_quantiles_sqlite(
    conn: &Connection,
    territory_id: &str,
) -> StoreResult<Option<ContractTailQuantilesOut>> {
    let mun_tid = resolve_municipality_territory_id(conn, territory_id)?;
    let ph = vec!["?"; CONTRACT_TAIL_QUANTILE_KEYS.len()].join(",");
    let sql = format!(
        "SELECT metric_key, metric_value_x10000, reference_year,
                COALESCE(is_provisional, 0), reference_period, source_name
         FROM territory_indicators
         WHERE territory_id = ?
           AND metric_key IN ({ph})
         ORDER BY COALESCE(is_provisional, 0) ASC, reference_year DESC, updated_at DESC, id DESC"
    );
    let mut bind: Vec<String> = Vec::with_capacity(1 + CONTRACT_TAIL_QUANTILE_KEYS.len());
    bind.push(mun_tid.clone());
    for &k in CONTRACT_TAIL_QUANTILE_KEYS {
        bind.push(String::from(k));
    }
    let mut stmt = conn.prepare(&sql)?;
    let rows: Vec<TailQuantileIndicatorRow> = stmt
        .query_map(params_from_iter(bind.iter()), |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get::<_, i64>(3)? != 0,
                r.get(4)?,
                r.get(5)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    if rows.is_empty() {
        return Ok(None);
    }

    let count_sql = format!(
        "SELECT start_date
         FROM public_contracts
         WHERE territory_id IN ({TERRITORY_SUBTREE_SQL})
           AND (initial_value_cents + amendments_value_cents) > 0"
    );
    let mut cstmt = conn.prepare(&count_sql)?;
    let dates: Vec<String> = cstmt
        .query_map([&mun_tid], |r| r.get(0))?
        .collect::<Result<Vec<_>, _>>()?;
    let total_count = dates.len() as i64;
    let mut counts_by_year: BTreeMap<i64, i64> = BTreeMap::new();
    for sd in dates {
        if let Some(yr) = extract_contract_year(&sd) {
            *counts_by_year.entry(yr).or_insert(0) += 1;
        }
    }

    let by_year = build_contract_tail_quantiles_from_rows(
        &mun_tid,
        &rows,
        &counts_by_year,
        total_count,
    );
    Ok(select_primary_tail_quantiles(&by_year))
}

#[cfg(feature = "sqlite")]
fn evaluate_raw_contract_with_threshold(
    conn: &Connection,
    raw: RawContractRow,
    silence_threshold_cents: i64,
    threshold_basis: &'static str,
    budget_basis: Option<String>,
    tail_quantiles: Option<ContractTailQuantilesOut>,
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
    let mut signal_stats = (0_i64, 0_i64, 0_i64);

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
        signal_stats = conn.query_row(&sql, params_from_iter(bind.iter()), |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?;
    }

    let audit_stats: (i64, i64) = conn.query_row(
        "SELECT
            COUNT(*) AS total_audits,
            COALESCE(SUM(CASE WHEN finding_status IN ('irregularity_found', 'access_denied') THEN 1 ELSE 0 END), 0) AS irreg_cnt
         FROM field_audits_s3star
         WHERE contract_id = ?1",
        [&raw.id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;

    evaluate_raw_contract_with_preloaded(
        conn,
        raw,
        facilities,
        signal_stats,
        audit_stats,
        silence_threshold_cents,
        threshold_basis,
        budget_basis,
        tail_quantiles,
    )
}

#[cfg(feature = "sqlite")]
#[allow(clippy::too_many_arguments)]
fn evaluate_raw_contract_with_preloaded(
    conn: &Connection,
    raw: RawContractRow,
    facilities: Vec<ContractFacilityRef>,
    (total_signals, corroborated_signals, affected_facilities): (i64, i64, i64),
    (audits_total, audits_irreg): (i64, i64),
    silence_threshold_cents: i64,
    threshold_basis: &'static str,
    budget_basis: Option<String>,
    tail_quantiles: Option<ContractTailQuantilesOut>,
) -> StoreResult<ContractAuditOut> {

    let s3star_reopen_reasons = if audits_total > 0 && audits_irreg == 0 {
        let latest_audit: Option<(String, String, String)> = conn
            .query_row(
                "SELECT id, finding_status, created_at
                 FROM field_audits_s3star
                 WHERE contract_id = ?1
                 ORDER BY created_at DESC, id DESC
                 LIMIT 1",
                [&raw.id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if let Some((latest_id, latest_status, latest_ts)) = latest_audit {
            let mut lstmt = conn.prepare(
                "SELECT payload_json
                 FROM audit_ledger
                 WHERE event_type = 's3star_field_audit_recorded'
                   AND entity_id = ?1
                 ORDER BY seq DESC
                 LIMIT 20",
            )?;
            let payloads: Vec<String> = lstmt
                .query_map([&raw.id], |r| r.get(0))?
                .collect::<Result<Vec<_>, _>>()?;
            let ledger_state = extract_audit_baseline_and_consumed_from_ledger(
                &payloads,
                Some((&latest_id, &latest_status, &latest_ts)),
            );
            detect_s3star_reopen_reasons(
                audits_total,
                audits_irreg,
                ledger_state.finding_status.as_deref(),
                ledger_state.created_at.as_deref(),
                ledger_state.baseline_amendments_cents,
                ledger_state.baseline_paid_cents,
                raw.amendments_value_cents,
                raw.paid_value_cents,
                &raw.updated_at,
            )
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    Ok(assemble_contract_audit_out(
        raw,
        facilities,
        total_signals,
        corroborated_signals,
        affected_facilities,
        audits_total,
        audits_irreg,
        s3star_reopen_reasons,
        silence_threshold_cents,
        threshold_basis,
        budget_basis,
        tail_quantiles,
    ))
}

#[cfg(feature = "sqlite")]
fn evaluate_raw_contract(conn: &Connection, raw: RawContractRow) -> StoreResult<ContractAuditOut> {
    let (threshold, basis, budget_basis) = resolve_territory_silence_threshold(conn, &raw.territory_id)?;
    let tail_quantiles = load_contract_tail_quantiles_sqlite(conn, &raw.territory_id)?;
    evaluate_raw_contract_with_threshold(
        conn,
        raw,
        threshold,
        basis,
        budget_basis,
        tail_quantiles,
    )
}

#[cfg(feature = "sqlite")]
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

#[cfg(feature = "sqlite")]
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

    let mut facilities_by_contract: HashMap<String, Vec<ContractFacilityRef>> =
        HashMap::with_capacity(raw_rows.len());
    let mut signal_stats_by_contract: HashMap<String, (i64, i64, i64)> =
        HashMap::with_capacity(raw_rows.len());
    let mut audit_stats_by_contract: HashMap<String, (i64, i64)> =
        HashMap::with_capacity(raw_rows.len());

    if !raw_rows.is_empty() {
        let contract_ids: Vec<String> = raw_rows.iter().map(|r| r.id.clone()).collect();
        let c_ph = vec!["?"; CORROBORATED_TIERS.len()].join(",");
        let fac_sql = format!(
            "SELECT cf.contract_id, f.id, f.name, f.facility_type, f.territory_id
             FROM contract_facilities cf
             JOIN public_facilities f ON f.id = cf.facility_id
             WHERE cf.contract_id IN ({JSON_ARRAY_SUBQUERY_SQL})"
        );
        let sig_sql = format!(
            "SELECT cf.contract_id,
                    COUNT(*) AS total_cnt,
                    COALESCE(SUM(CASE WHEN s.trust_tier IN ({c_ph}) THEN 1 ELSE 0 END), 0) AS corr_cnt,
                    COUNT(DISTINCT CASE WHEN s.trust_tier IN ({c_ph}) THEN s.facility_id END) AS aff_fac_cnt
             FROM contract_facilities cf
             JOIN algedonic_signals s ON s.facility_id = cf.facility_id
             WHERE cf.contract_id IN ({JSON_ARRAY_SUBQUERY_SQL})
             GROUP BY cf.contract_id"
        );
        let aud_sql = format!(
            "SELECT contract_id,
                    COUNT(*) AS total_audits,
                    COALESCE(SUM(CASE WHEN finding_status IN ('irregularity_found', 'access_denied') THEN 1 ELSE 0 END), 0) AS irreg_cnt
             FROM field_audits_s3star
             WHERE contract_id IN ({JSON_ARRAY_SUBQUERY_SQL})
             GROUP BY contract_id"
        );
        let mut fac_stmt = conn.prepare(&fac_sql)?;
        let mut sig_stmt = conn.prepare(&sig_sql)?;
        let mut aud_stmt = conn.prepare(&aud_sql)?;

        for chunk in contract_ids.chunks(500) {
            let chunk_json = encode_sql_id_list(chunk)?;

            let mut fac_rows = fac_stmt.query([&chunk_json])?;
            while let Some(r) = fac_rows.next()? {
                let cid: String = r.get(0)?;
                facilities_by_contract
                    .entry(cid)
                    .or_default()
                    .push(ContractFacilityRef {
                        id: r.get(1)?,
                        name: r.get(2)?,
                        facility_type: r.get(3)?,
                        territory_id: r.get(4)?,
                    });
            }

            let mut sig_bind: Vec<String> = Vec::with_capacity(CORROBORATED_TIERS.len() * 2 + 1);
            for &t in CORROBORATED_TIERS {
                sig_bind.push(String::from(t));
            }
            for &t in CORROBORATED_TIERS {
                sig_bind.push(String::from(t));
            }
            sig_bind.push(chunk_json.clone());
            let mut sig_rows = sig_stmt.query(params_from_iter(sig_bind.iter()))?;
            while let Some(r) = sig_rows.next()? {
                signal_stats_by_contract
                    .insert(r.get(0)?, (r.get(1)?, r.get(2)?, r.get(3)?));
            }

            let mut aud_rows = aud_stmt.query([&chunk_json])?;
            while let Some(r) = aud_rows.next()? {
                audit_stats_by_contract.insert(r.get(0)?, (r.get(1)?, r.get(2)?));
            }
        }
    }

    let mut threshold_cache: BTreeMap<String, (i64, &'static str, Option<String>)> = BTreeMap::new();
    let mut quantiles_cache: BTreeMap<String, Option<ContractTailQuantilesOut>> = BTreeMap::new();
    let mut out = Vec::with_capacity(raw_rows.len());
    for raw in raw_rows {
        let (threshold, basis, budget_basis) = if let Some(cached) = threshold_cache.get(&raw.territory_id) {
            cached.clone()
        } else {
            let resolved = resolve_territory_silence_threshold(conn, &raw.territory_id)?;
            threshold_cache.insert(raw.territory_id.clone(), resolved.clone());
            resolved
        };
        let tail_quantiles = if let Some(cached_q) = quantiles_cache.get(&raw.territory_id) {
            cached_q.clone()
        } else {
            let resolved_q = load_contract_tail_quantiles_sqlite(conn, &raw.territory_id)?;
            quantiles_cache.insert(raw.territory_id.clone(), resolved_q.clone());
            resolved_q
        };
        let facilities = facilities_by_contract.remove(&raw.id).unwrap_or_default();
        let signal_stats = signal_stats_by_contract
            .get(&raw.id)
            .copied()
            .unwrap_or((0, 0, 0));
        let audit_stats = audit_stats_by_contract
            .get(&raw.id)
            .copied()
            .unwrap_or((0, 0));
        let ev = evaluate_raw_contract_with_preloaded(
            conn,
            raw,
            facilities,
            signal_stats,
            audit_stats,
            threshold,
            basis,
            budget_basis,
            tail_quantiles,
        )?;
        if !divergence_only || ev.capital_divergence_alert {
            out.push(ev);
        }
    }
    Ok(out)
}

#[cfg(feature = "sqlite")]
pub fn get_silent_high_value_audit_queue(
    conn: &Connection,
    min_value_cents: Option<i64>,
    limit: usize,
) -> StoreResult<Vec<ContractAuditOut>> {
    get_silent_high_value_audit_queue_scoped(conn, min_value_cents, None, limit)
}

#[cfg(feature = "sqlite")]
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
                if c.capital_divergence_alert
                    || c.total_signals != 0
                    || (c.field_audits_count != 0 && !c.s3star_reopened)
                {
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


mod s3star;
#[cfg(test)]
mod tests;

pub use s3star::{
    CitizenAuditWitness, EquivocationCertificateOut, FieldAuditQuorumOut,
    RecordFieldAuditInput, S3STAR_CITIZEN_QUORUM, s3star_action_scope,
    s3star_audit_message, s3star_subject_key,
};
#[cfg(feature = "sqlite")]
pub use s3star::{
    list_equivocation_certificates, record_s3star_field_audit, record_s3star_field_audit_or_quorum,
};
#[cfg(feature = "sqlite")]
pub(crate) use s3star::persist_equivocation_certificate;
#[cfg(feature = "postgres")]
pub(crate) use s3star::{
    collect_and_verify_s3star_witnesses, normalize_opt_str, reconcile_batch_s3star_witnesses,
    validate_s3star_input,
};

#[cfg(feature = "sqlite")]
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

#[cfg(feature = "sqlite")]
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

#[cfg(feature = "sqlite")]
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

/// Classifies partner documentary confidence in QSA (`DEC-028`):
/// - `full_doc`: unmasked CPF/CNPJ (`11` or `14` digits);
/// - `masked_doc`: RFB masked CPF (`***123456**`) or real `partner_doc_hash` distinct from a name hash;
/// - `name_only`: name only or empty/name-derived hash.
pub(crate) fn classify_partner_doc_confidence(
    partner_tax_id: Option<&str>,
    partner_doc_hash: &str,
    partner_name: &str,
) -> &'static str {
    if let Some(doc) = partner_tax_id.map(str::trim).filter(|s| !s.is_empty()) {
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

/// Builds deterministic QSA alerts sharing the exact same logic between SQLite and Postgres (`DEC-028`).
pub(crate) fn build_qsa_risk_alerts(
    qsa_rows: &[(String, String, String, String, Option<String>)],
    mandates: &[(String, String, String, Option<i64>, String)],
) -> Vec<QsaRiskAlertOut> {
    use capiba_core::cpf::normalize_pt_ascii;
    use std::collections::{BTreeMap, BTreeSet, HashMap};

    struct PartnerDocGroup {
        partner_name: String,
        partner_doc_hash: String,
        max_confidence: &'static str,
        contractor_ids: BTreeSet<String>,
    }

    // Key by (normalized name, partner_doc_hash) to never merge distinct partners by homonymy.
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
            // Stochological rule (`DEC-028`): `name_only` NEVER escalates to `high` severity.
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

    if !by_partner_doc.is_empty() {
        let mut by_norm_name: HashMap<&str, Vec<&PartnerDocGroup>> =
            HashMap::with_capacity(by_partner_doc.len());
        for ((norm_k, _), g) in &by_partner_doc {
            by_norm_name.entry(norm_k.as_str()).or_default().push(g);
        }

        for (mid, mname, mrole, melection_year, mterm_status) in mandates {
            let mnorm = normalize_pt_ascii(mname);
            if mnorm.split_whitespace().count() < 2 {
                continue;
            }
            if let Some(groups) = by_norm_name.get(mnorm.as_str()) {
                for &g in groups {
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
        }
    }

    alerts
}

/// Deterministic QSA alert engine (Receita Federal):
/// 1. `shared_partner_across_contractors`: same person/hash appearing in the QSA of 2+ public contractors.
/// 2. `potential_mandate_homonymy_review`: exact normalized name match between a QSA partner
///    and a mandate holder in `mandates` — flagged explicitly for documentary verification (homonymy).
#[cfg(feature = "sqlite")]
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

    if rows.is_empty() {
        return Ok(Vec::new());
    }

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

/// Epistemic edge taxonomy for `fiscal_flow_edges`.
/// Only [`FiscalEdgeKind::DeterministicKey`] carries summable, legally traceable `weight_cents`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FiscalEdgeKind {
    DeterministicKey,
    StructuralAffiliation,
    FungiblePool,
    OpaqueGap,
}

impl FiscalEdgeKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeterministicKey => "DeterministicKey",
            Self::StructuralAffiliation => "StructuralAffiliation",
            Self::FungiblePool => "FungiblePool",
            Self::OpaqueGap => "OpaqueGap",
        }
    }

    pub fn parse_str(raw: &str) -> StoreResult<Self> {
        match raw.trim() {
            "DeterministicKey" => Ok(Self::DeterministicKey),
            "StructuralAffiliation" => Ok(Self::StructuralAffiliation),
            "FungiblePool" => Ok(Self::FungiblePool),
            "OpaqueGap" => Ok(Self::OpaqueGap),
            other => Err(StoreError::BadRequest(format!(
                "edge_kind inválido para fiscal_flow_edges: {other}"
            ))),
        }
    }

    /// Returns `true` strictly for [`Self::DeterministicKey`]; fungible pools, QSA affiliations,
    /// and opaque gaps must never be summed into money totals.
    #[must_use]
    pub const fn can_sum_weight_cents(self) -> bool {
        matches!(self, Self::DeterministicKey)
    }

    /// Returns `true` strictly for [`Self::DeterministicKey`] when triggering capital-divergence alerts.
    #[must_use]
    pub const fn can_trigger_capital_divergence(self) -> bool {
        matches!(self, Self::DeterministicKey)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FiscalFlowEdgeInput {
    pub id: String,
    pub source_node_type: String,
    pub source_node_id: String,
    pub target_node_type: String,
    pub target_node_id: String,
    pub edge_kind: FiscalEdgeKind,
    pub weight_cents: i64,
    pub fiscal_year: i64,
    pub territory_id: Option<String>,
    pub policy_domain_code: Option<String>,
    pub contract_id: Option<String>,
    pub cnpj_root_8: Option<String>,
    pub source_name: String,
    pub evidence_ref: Option<String>,
    pub metadata_json: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FiscalFlowEdgeOut {
    pub id: String,
    pub source_node_type: String,
    pub source_node_id: String,
    pub target_node_type: String,
    pub target_node_id: String,
    pub edge_kind: FiscalEdgeKind,
    pub weight_cents: i64,
    pub summable_for_totals: bool,
    pub can_trigger_divergence: bool,
    pub fiscal_year: i64,
    pub territory_id: Option<String>,
    pub policy_domain_code: Option<String>,
    pub contract_id: Option<String>,
    pub cnpj_root_8: Option<String>,
    pub source_name: String,
    pub evidence_ref: Option<String>,
    pub metadata: Value,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FiscalFlowSummaryOut {
    pub territory_id: String,
    pub fiscal_year: Option<i64>,
    pub deterministic_weight_cents: i128,
    pub hub_weight_cents: i128,
    /// Pure integer `i128` ratio scaled by `1_000_000` (parts per million), computed strictly
    /// from [`FiscalEdgeKind::DeterministicKey`] edges (never summing `FungiblePool` or `OpaqueGap`).
    pub hub_capture_ratio_ppm: i64,
    pub deterministic_edges: usize,
    pub structural_affiliation_edges: usize,
    pub fungible_pool_edges: usize,
    pub opaque_gap_edges: usize,
    pub total_edges: usize,
    pub top_hub_node_key: Option<String>,
}

fn is_explicit_hub_edge(edge: &FiscalFlowEdgeOut) -> bool {
    if edge
        .metadata
        .get("is_hub")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return true;
    }
    matches!(
        edge.target_node_type.trim(),
        "consortium_hub" | "hub_municipality" | "regional_hub" | "intermediary_hub"
    )
}

/// Pure `i128` aggregation of `fiscal_flow_edges` computing `hub_capture_ratio_ppm` strictly over
/// [`FiscalEdgeKind::DeterministicKey`] edges without summing `FungiblePool`/`OpaqueGap`/`StructuralAffiliation`.
#[must_use]
pub fn summarize_fiscal_flow_edges_from_rows(
    territory_id: &str,
    fiscal_year: Option<i64>,
    edges: &[FiscalFlowEdgeOut],
) -> FiscalFlowSummaryOut {
    let mut deterministic_weight_cents: i128 = 0;
    let mut explicit_hub_weight_cents: i128 = 0;
    let mut deterministic_edges = 0usize;
    let mut structural_affiliation_edges = 0usize;
    let mut fungible_pool_edges = 0usize;
    let mut opaque_gap_edges = 0usize;
    let mut by_recipient: BTreeMap<String, i128> = BTreeMap::new();

    for edge in edges {
        match edge.edge_kind {
            FiscalEdgeKind::DeterministicKey => {
                deterministic_edges += 1;
                let w = i128::from(edge.weight_cents.max(0));
                deterministic_weight_cents += w;
                if is_explicit_hub_edge(edge) {
                    explicit_hub_weight_cents += w;
                }
                let hub_key = edge
                    .cnpj_root_8
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .unwrap_or_else(|| format!("{}:{}", edge.target_node_type, edge.target_node_id));
                *by_recipient.entry(hub_key).or_insert(0) += w;
            }
            FiscalEdgeKind::StructuralAffiliation => structural_affiliation_edges += 1,
            FiscalEdgeKind::FungiblePool => fungible_pool_edges += 1,
            FiscalEdgeKind::OpaqueGap => opaque_gap_edges += 1,
        }
    }

    let top_recipient = by_recipient
        .into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)));
    let top_hub_node_key = top_recipient.as_ref().map(|(k, _)| k.clone());
    let top_recipient_weight = top_recipient.map_or(0_i128, |(_, w)| w);
    let hub_weight_cents = if explicit_hub_weight_cents > 0 {
        explicit_hub_weight_cents
    } else {
        top_recipient_weight
    };

    let hub_capture_ratio_ppm = if deterministic_weight_cents > 0 {
        let ratio = (hub_weight_cents * 1_000_000_i128 + deterministic_weight_cents / 2)
            / deterministic_weight_cents;
        i64::try_from(ratio.clamp(0, 1_000_000)).unwrap_or(1_000_000)
    } else {
        0
    };

    FiscalFlowSummaryOut {
        territory_id: String::from(territory_id),
        fiscal_year,
        deterministic_weight_cents,
        hub_weight_cents,
        hub_capture_ratio_ppm,
        deterministic_edges,
        structural_affiliation_edges,
        fungible_pool_edges,
        opaque_gap_edges,
        total_edges: edges.len(),
        top_hub_node_key,
    }
}

pub(crate) fn normalize_fiscal_edge_input(
    input: &FiscalFlowEdgeInput,
) -> StoreResult<(i64, String, Option<String>)> {
    if input.id.trim().is_empty() {
        return Err(StoreError::BadRequest(String::from(
            "id da aresta fiscal não pode ser vazio.",
        )));
    }
    if input.weight_cents < 0 {
        return Err(StoreError::BadRequest(String::from(
            "weight_cents não pode ser negativo em fiscal_flow_edges.",
        )));
    }
    let meta_str = input
        .metadata_json
        .as_ref()
        .map(|v| v.to_string())
        .unwrap_or_else(|| String::from("{}"));
    let root8 = crate::algedonia_repo::extract_cnpj_root_8(None, input.cnpj_root_8.as_deref());
    Ok((input.weight_cents, meta_str, root8))
}

/// Persists or updates a `fiscal_flow_edges` edge in SQLite.
#[cfg(feature = "sqlite")]
pub fn upsert_fiscal_flow_edge(
    conn: &Connection,
    input: &FiscalFlowEdgeInput,
) -> StoreResult<FiscalFlowEdgeOut> {
    let (weight_cents, meta_str, root8) = normalize_fiscal_edge_input(input)?;
    let now = crate::ledger_repo::utc_now_iso();
    conn.execute(
        "INSERT INTO fiscal_flow_edges (
            id, source_node_type, source_node_id, target_node_type, target_node_id,
            edge_kind, weight_cents, fiscal_year, territory_id, policy_domain_code,
            contract_id, cnpj_root_8, source_name, evidence_ref, metadata_json, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
         ON CONFLICT(id) DO UPDATE SET
            source_node_type = excluded.source_node_type,
            source_node_id = excluded.source_node_id,
            target_node_type = excluded.target_node_type,
            target_node_id = excluded.target_node_id,
            edge_kind = excluded.edge_kind,
            weight_cents = excluded.weight_cents,
            fiscal_year = excluded.fiscal_year,
            territory_id = excluded.territory_id,
            policy_domain_code = excluded.policy_domain_code,
            contract_id = excluded.contract_id,
            cnpj_root_8 = excluded.cnpj_root_8,
            source_name = excluded.source_name,
            evidence_ref = excluded.evidence_ref,
            metadata_json = excluded.metadata_json",
        rusqlite::params![
            input.id.trim(),
            input.source_node_type.trim(),
            input.source_node_id.trim(),
            input.target_node_type.trim(),
            input.target_node_id.trim(),
            input.edge_kind.as_str(),
            weight_cents,
            input.fiscal_year,
            input.territory_id.as_deref(),
            input.policy_domain_code.as_deref(),
            input.contract_id.as_deref(),
            root8.as_deref(),
            input.source_name.trim(),
            input.evidence_ref.as_deref(),
            meta_str,
            now,
        ],
    )?;
    let meta: Value = input
        .metadata_json
        .clone()
        .unwrap_or_else(|| serde_json::json!({}));
    Ok(FiscalFlowEdgeOut {
        id: input.id.trim().to_owned(),
        source_node_type: input.source_node_type.trim().to_owned(),
        source_node_id: input.source_node_id.trim().to_owned(),
        target_node_type: input.target_node_type.trim().to_owned(),
        target_node_id: input.target_node_id.trim().to_owned(),
        edge_kind: input.edge_kind,
        weight_cents,
        summable_for_totals: input.edge_kind.can_sum_weight_cents(),
        can_trigger_divergence: input.edge_kind.can_trigger_capital_divergence(),
        fiscal_year: input.fiscal_year,
        territory_id: input.territory_id.clone(),
        policy_domain_code: input.policy_domain_code.clone(),
        contract_id: input.contract_id.clone(),
        cnpj_root_8: root8,
        source_name: input.source_name.trim().to_owned(),
        evidence_ref: input.evidence_ref.clone(),
        metadata: meta,
        created_at: now,
    })
}

/// Lists `fiscal_flow_edges` covering `territory_id` (via subtree or direct match), optionally filtered
/// by `fiscal_year` and `edge_kind`.
#[cfg(feature = "sqlite")]
pub fn list_fiscal_flow_edges(
    conn: &Connection,
    territory_id: &str,
    fiscal_year: Option<i64>,
    edge_kind: Option<FiscalEdgeKind>,
) -> StoreResult<Vec<FiscalFlowEdgeOut>> {
    let mut sql = format!(
        "SELECT id, source_node_type, source_node_id, target_node_type, target_node_id,
                edge_kind, weight_cents, fiscal_year, territory_id, policy_domain_code,
                contract_id, cnpj_root_8, source_name, evidence_ref, metadata_json, created_at
         FROM fiscal_flow_edges
         WHERE (territory_id = ? OR territory_id IN ({TERRITORY_SUBTREE_SQL}))"
    );
    let mut bind: Vec<rusqlite::types::Value> = vec![
        rusqlite::types::Value::Text(String::from(territory_id)),
        rusqlite::types::Value::Text(String::from(territory_id)),
    ];
    if let Some(fy) = fiscal_year {
        sql.push_str(" AND fiscal_year = ?");
        bind.push(rusqlite::types::Value::Integer(fy));
    }
    if let Some(kind) = edge_kind {
        sql.push_str(" AND edge_kind = ?");
        bind.push(rusqlite::types::Value::Text(String::from(kind.as_str())));
    }
    sql.push_str(" ORDER BY fiscal_year DESC, weight_cents DESC, id ASC");

    let mut stmt = conn.prepare(&sql)?;
    let raw_rows = stmt
        .query_map(params_from_iter(bind.iter()), |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, Option<String>>(8)?,
                r.get::<_, Option<String>>(9)?,
                r.get::<_, Option<String>>(10)?,
                r.get::<_, Option<String>>(11)?,
                r.get::<_, String>(12)?,
                r.get::<_, Option<String>>(13)?,
                r.get::<_, String>(14)?,
                r.get::<_, String>(15)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let mut out = Vec::with_capacity(raw_rows.len());
    for (
        id,
        source_node_type,
        source_node_id,
        target_node_type,
        target_node_id,
        kind_raw,
        weight_cents,
        fy,
        tid,
        dom,
        cid,
        root8,
        source_name,
        evidence_ref,
        meta_raw,
        created_at,
    ) in raw_rows
    {
        let kind = FiscalEdgeKind::parse_str(&kind_raw)?;
        let metadata = serde_json::from_str::<Value>(&meta_raw)
            .unwrap_or_else(|_| serde_json::json!({}));
        out.push(FiscalFlowEdgeOut {
            id,
            source_node_type,
            source_node_id,
            target_node_type,
            target_node_id,
            edge_kind: kind,
            weight_cents,
            summable_for_totals: kind.can_sum_weight_cents(),
            can_trigger_divergence: kind.can_trigger_capital_divergence(),
            fiscal_year: fy,
            territory_id: tid,
            policy_domain_code: dom,
            contract_id: cid,
            cnpj_root_8: root8,
            source_name,
            evidence_ref,
            metadata,
            created_at,
        });
    }
    Ok(out)
}

/// Computes the deterministic fiscal-flow summary and `hub_capture_ratio_ppm` for a territory.
#[cfg(feature = "sqlite")]
pub fn summarize_fiscal_flow_edges(
    conn: &Connection,
    territory_id: &str,
    fiscal_year: Option<i64>,
) -> StoreResult<FiscalFlowSummaryOut> {
    let edges = list_fiscal_flow_edges(conn, territory_id, fiscal_year, None)?;
    Ok(summarize_fiscal_flow_edges_from_rows(
        territory_id,
        fiscal_year,
        &edges,
    ))
}

