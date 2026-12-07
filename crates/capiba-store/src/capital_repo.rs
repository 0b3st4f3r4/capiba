//! Repositório de Rastreabilidade do Capital, Execução LOA e Auditoria Proativa Sistema 3*.

use std::collections::{BTreeMap, BTreeSet};

use capiba_core::capital::{
    ContractAuditInput, HIGH_VALUE_SILENCE_CENTS, ObservabilityStatus, PaidDisbursementState,
    effective_high_value_silence_cents, evaluate_contract_audit_with_reopen,
};
use capiba_core::civic_stoch::{
    EquivocationCertificate, ExilePhase, SignedWitness, WitnessOutcome, cross_witness_reconcile,
};
use capiba_core::privacy::sanitize_signal_text;
use capiba_core::reputation::SCALE;
use capiba_core::sha256::{sha256, sha256_hex};
use rusqlite::{Connection, OptionalExtension, Row, params, params_from_iter};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::error::{StoreError, StoreResult};
use crate::ledger_repo::{LedgerEntryOut, append_event, canonical_json, utc_now_iso};
use crate::pqc::verify_ed25519_strict_hex;
use crate::routing_repo::TERRITORY_SUBTREE_SQL;
use crate::territory_repo::{TerritoryIndicatorOut, ensure_verified_active_osc};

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
    updated_at: String,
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
        updated_at: r.get("updated_at")?,
    })
}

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

fn resolve_municipality_territory_id(conn: &Connection, territory_id: &str) -> StoreResult<String> {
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
    let facility_linkage_status = String::from(facility_linkage_status_code(&facilities));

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
    })
}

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
        let ev = evaluate_raw_contract_with_threshold(
            conn,
            raw,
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
    use capiba_core::capital::evaluate_contract_audit_with_disbursement;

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

    fn setup_capital_test_db() -> Connection {
        let mut conn = Connection::open_in_memory().expect("mem");
        crate::db::init_schema(&mut conn).expect("schema");
        conn.execute_batch(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
             VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                    ('br-pe', 'br', 'state', 'Pernambuco', '26', '2026-01-01T00:00:00Z'),
                    ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', '2026-01-01T00:00:00Z'),
                    ('br-pe-olinda-b1', 'br-pe-olinda', 'neighborhood', 'Rio Doce', NULL, '2026-01-01T00:00:00Z');
             INSERT INTO policy_domains (code, popular_label, loa_function_code, pilot_priority)
             VALUES ('saude', 'Saúde', '10', 1), ('educacao', 'Educação', '12', 1)
             ON CONFLICT DO NOTHING;
             INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, created_at)
             VALUES ('pref-olinda', 'Prefeitura de Olinda', 'executive', 'executive_head', 'municipal', '2026-01-01T00:00:00Z');
             INSERT INTO contractors (id, cnpj, legal_name, source_name, created_at)
             VALUES ('ctr-1', '10.404.184/0001-09', 'Construtora X LTDA', 'PNCP', '2026-01-01T00:00:00Z');
             INSERT INTO public_facilities (id, territory_id, facility_type, name, source_name, updated_at)
             VALUES ('fac-1', 'br-pe-olinda-b1', 'ubs', 'UBS Rio Doce', 'CNES', '2026-01-01T00:00:00Z');",
        )
        .expect("seed base");
        conn
    }

    #[test]
    fn cap44_3_resolve_silence_threshold_prefers_non_provisional_and_marks_mixed_basis() {
        let conn = setup_capital_test_db();
        // 2026 provisório (is_provisional=1) vs 2025 fechado (is_provisional=0) com mistura de bases
        conn.execute_batch(
            "INSERT INTO budget_execution_loa (
                territory_id, policy_domain_code, fiscal_year, loa_function_code,
                authorized_cents, paid_cents, source_name, is_provisional, budget_basis, updated_at
             ) VALUES
                ('br-pe-olinda', 'saude', 2026, '10', 10_000_000_000, 1_000_000_000, 'RREO-B1', 1, 'loa_authorized', '2026-03-01T00:00:00Z'),
                ('br-pe-olinda', 'saude', 2025, '10', 2_000_000_000, 1_500_000_000, 'RREO-2025', 0, 'loa_authorized', '2026-01-15T00:00:00Z'),
                ('br-pe-olinda', 'educacao', 2025, '12', 2_000_000_000, 1_500_000_000, 'DCA-2025', 0, 'dca_committed', '2026-01-15T00:00:00Z');",
        )
        .expect("seed loa");

        let (threshold, basis, budget_basis) =
            resolve_territory_silence_threshold(&conn, "br-pe-olinda").expect("threshold");
        // Deve eleger 2025 (não-provisório): soma = 4_000_000_000 -> 0,5% = 20_000_000, e marcar 'mixed_basis'
        assert_eq!(threshold, 20_000_000);
        assert_eq!(basis, "loa_0_5pct_clamped");
        assert_eq!(budget_basis.as_deref(), Some("mixed_basis"));
    }

    #[test]
    fn cap44_5_facility_linkage_and_cap46_2_quantiles_work_without_official_index() {
        let conn = setup_capital_test_db();
        conn.execute_batch(
            "INSERT INTO public_contracts (
                id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code,
                object_summary, initial_value_cents, amendments_value_cents, paid_value_cents,
                start_date, status, source_name, updated_at
             ) VALUES
                ('ct-linked', '01/2024', 'ctr-1', 'pref-olinda', 'br-pe-olinda-b1', 'saude', 'Reforma UBS', 60_000_000, 0, 0, '2024-02-01', 'active', 'PNCP', '2026-01-01T00:00:00Z'),
                ('ct-unlinked', '02/2024', 'ctr-1', 'pref-olinda', 'br-pe-olinda', 'saude', 'Aquisição genérica', 80_000_000, 0, 0, '2024-03-01', 'active', 'SICONFI', '2026-01-01T00:00:00Z');
             INSERT INTO contract_facilities (contract_id, facility_id) VALUES ('ct-linked', 'fac-1');
             INSERT INTO territory_indicators (
                territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, is_provisional, reference_period, updated_at
             ) VALUES
                ('br-pe-olinda', 'contracts_value_median_brl', 7_000_000_000, 'BRL', 2024, 'Capiba — Auditoria de Cauda Pesada de Contratos (PNCP/TCE)', 0, '2024', '2026-02-01T00:00:00Z'),
                ('br-pe-olinda', 'contracts_value_p90_brl', 12_000_000_000, 'BRL', 2024, 'Capiba — Auditoria de Cauda Pesada de Contratos (PNCP/TCE)', 0, '2024', '2026-02-01T00:00:00Z'),
                ('br-pe-olinda', 'contracts_max_share_pct', 571_428, 'pct', 2024, 'Capiba — Auditoria de Cauda Pesada de Contratos (PNCP/TCE)', 0, '2024', '2026-02-01T00:00:00Z');",
        )
        .expect("seed contracts & quantiles");

        let list = list_contracts_with_audit_scoped(&conn, None, None, None, Some("br-pe-olinda"), false)
            .expect("list");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, "ct-unlinked");
        assert_eq!(list[0].facility_linkage_status, "unlinked_no_match");
        assert_eq!(list[0].paid_disbursement_state, "measured");

        let linked_list =
            list_contracts_with_audit_scoped(&conn, None, None, None, Some("br-pe-olinda-b1"), false)
                .expect("linked");
        let linked = linked_list.iter().find(|c| c.id == "ct-linked").expect("ct-linked");
        assert_eq!(linked.facility_linkage_status, "linked");
        assert_eq!(linked.paid_disbursement_state, "unknown_source_omitted");
        let tq = linked.tail_quantiles.as_ref().expect("tail_quantiles from municipality");
        assert_eq!(tq.territory_id, "br-pe-olinda");
        assert_eq!(tq.reference_year, 2024);
        assert!(!tq.is_provisional);
        assert_eq!(tq.contracts_count, 2);
        assert_eq!(tq.contracts_value_median_brl, Some(700_000.0));
        assert_eq!(tq.contracts_value_p90_brl, Some(1_200_000.0));
        assert_eq!(tq.contracts_value_p99_brl, None);
        assert_eq!(tq.contracts_max_share_pct, Some(57.1428));
    }

    #[test]
    fn dec048_s3star_reopens_on_amendment_and_disbursement_and_guards_stale_attestations() {
        use ed25519_dalek::{Signer, SigningKey};

        let mut conn = setup_capital_test_db();
        conn.execute_batch(
            "INSERT INTO public_contracts (
                id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code,
                object_summary, initial_value_cents, amendments_value_cents, paid_value_cents,
                start_date, status, source_name, updated_at
             ) VALUES (
                'ct-reopen', '99/2025', 'ctr-1', 'pref-olinda', 'br-pe-olinda', 'saude',
                'Reforma completa da rede de UBS', 60_000_000, 0, 10_000_000,
                '2025-01-10', 'active', 'SICONFI', '2025-01-10T00:00:00Z'
             );",
        )
        .expect("seed contract");

        // Anti-SLAPP: rejeita URL .gov.br bruta como evidence_hash
        let anti_slapp_err = validate_s3star_input(&RecordFieldAuditInput {
            territory_id: String::from("br-pe-olinda"),
            finding_status: String::from("irregularity_found"),
            summary: String::from("Relato técnico válido sem dados pessoais."),
            contract_id: Some(String::from("ct-reopen")),
            evidence_hash: Some(String::from("https://portal.empresa.gov.br/processo.pdf")),
            ..Default::default()
        })
        .unwrap_err();
        assert!(format!("{anti_slapp_err}").contains("anti-SLAPP"));

        let sign_witness = |sk: &SigningKey, ev_hash: &str, summary: &str| -> (String, String) {
            let msg = s3star_audit_message(
                "br-pe-olinda",
                Some("ct-reopen"),
                None,
                "regular_verified",
                ev_hash,
                &sha256_hex(summary.as_bytes()),
            );
            (
                hex::encode(sk.verifying_key().to_bytes()),
                hex::encode(sk.sign(msg.as_bytes()).to_bytes()),
            )
        };

        // 1. Quórum cidadão (2 testemunhas) sela regular_verified -> sai da fila S3*
        let sum1 = "Obra inicial conferida regularmente no local.";
        let ev1 = sha256_hex(b"vistoria-1");
        let w1 = SigningKey::from_bytes(&[11u8; 32]);
        let w2 = SigningKey::from_bytes(&[12u8; 32]);
        let (pk1, sig1) = sign_witness(&w1, &ev1, sum1);
        let (pk2, sig2) = sign_witness(&w2, &ev1, sum1);

        let r1 = record_s3star_field_audit_or_quorum(
            &mut conn,
            &RecordFieldAuditInput {
                territory_id: String::from("br-pe-olinda"),
                finding_status: String::from("regular_verified"),
                summary: String::from(sum1),
                contract_id: Some(String::from("ct-reopen")),
                evidence_hash: Some(ev1.clone()),
                actor_pubkey_hex: Some(pk1),
                actor_signature_hex: Some(sig1),
                action_nullifier: Some(String::from("nullif-w1")),
                ..Default::default()
            },
        )
        .expect("w1");
        assert!(!r1.sealed);
        let r2 = record_s3star_field_audit_or_quorum(
            &mut conn,
            &RecordFieldAuditInput {
                territory_id: String::from("br-pe-olinda"),
                finding_status: String::from("regular_verified"),
                summary: String::from(sum1),
                contract_id: Some(String::from("ct-reopen")),
                evidence_hash: Some(ev1),
                actor_pubkey_hex: Some(pk2),
                actor_signature_hex: Some(sig2),
                action_nullifier: Some(String::from("nullif-w2")),
                ..Default::default()
            },
        )
        .expect("w2");
        assert!(r2.sealed);

        let q_after_seal =
            get_silent_high_value_audit_queue_scoped(&conn, None, Some("br-pe-olinda"), 10)
                .expect("queue");
        assert!(q_after_seal.is_empty());

        // 2. Novo aditivo contratual reabre S3* e devolve o contrato para a fila!
        conn.execute(
            "UPDATE public_contracts SET amendments_value_cents = 5_000_000 WHERE id = 'ct-reopen'",
            [],
        )
        .expect("add amendment");

        let q_reopened =
            get_silent_high_value_audit_queue_scoped(&conn, None, Some("br-pe-olinda"), 10)
                .expect("queue reopened");
        assert_eq!(q_reopened.len(), 1);
        assert!(q_reopened[0].s3star_reopened);
        assert_eq!(
            q_reopened[0].observability_status,
            "unverified_high_value_silence"
        );
        assert!(q_reopened[0].s3star_reopen_reasons[0].contains("aditivo"));

        // 3. Apenas 1 nova testemunha pós-reabertura NÃO pode auto-selar aproveitando w1/w2 antigos!
        let sum2 = "Nova vistoria pós-aditivo realizada em campo.";
        let ev2 = sha256_hex(b"vistoria-2");
        let w3 = SigningKey::from_bytes(&[13u8; 32]);
        let w4 = SigningKey::from_bytes(&[14u8; 32]);
        let (pk3, sig3) = sign_witness(&w3, &ev2, sum2);
        let (pk4, sig4) = sign_witness(&w4, &ev2, sum2);

        let r3 = record_s3star_field_audit_or_quorum(
            &mut conn,
            &RecordFieldAuditInput {
                territory_id: String::from("br-pe-olinda"),
                finding_status: String::from("regular_verified"),
                summary: String::from(sum2),
                contract_id: Some(String::from("ct-reopen")),
                evidence_hash: Some(ev2.clone()),
                actor_pubkey_hex: Some(pk3),
                actor_signature_hex: Some(sig3),
                action_nullifier: Some(String::from("nullif-w3")),
                ..Default::default()
            },
        )
        .expect("w3");
        assert!(!r3.sealed, "1 nova testemunha não pode reaproveitar quórum pré-reabertura");
        assert_eq!(r3.quorum_count, 1);

        // 4. 2ª nova testemunha sela novamente e fecha a reabertura
        let r4 = record_s3star_field_audit_or_quorum(
            &mut conn,
            &RecordFieldAuditInput {
                territory_id: String::from("br-pe-olinda"),
                finding_status: String::from("regular_verified"),
                summary: String::from(sum2),
                contract_id: Some(String::from("ct-reopen")),
                evidence_hash: Some(ev2),
                actor_pubkey_hex: Some(pk4),
                actor_signature_hex: Some(sig4),
                action_nullifier: Some(String::from("nullif-w4")),
                ..Default::default()
            },
        )
        .expect("w4");
        assert!(r4.sealed);

        let q_reclosed =
            get_silent_high_value_audit_queue_scoped(&conn, None, Some("br-pe-olinda"), 10)
                .expect("queue reclosed");
        assert!(q_reclosed.is_empty());

        // 5. Novo desembolso/pagamento posterior também reabre S3*
        conn.execute(
            "UPDATE public_contracts SET paid_value_cents = 35_000_000 WHERE id = 'ct-reopen'",
            [],
        )
        .expect("add disbursement");
        let q_disb =
            get_silent_high_value_audit_queue_scoped(&conn, None, Some("br-pe-olinda"), 10)
                .expect("queue disb");
        assert_eq!(q_disb.len(), 1);
        assert!(q_disb[0].s3star_reopened);
        assert!(q_disb[0].s3star_reopen_reasons[0].contains("desembolso"));
    }
}
