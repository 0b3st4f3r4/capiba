#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use capiba_core::capital::{
    HIGH_VALUE_SILENCE_CENTS, ObservabilityStatus, effective_high_value_silence_cents,
};
use capiba_core::civic_stoch::{
    EquivocationCertificate, ExilePhase, SignedWitness, WitnessOutcome, cross_witness_reconcile,
};
use capiba_core::reputation::SCALE;
use capiba_core::sha256::{sha256, sha256_hex};
use deadpool_postgres::GenericClient;
use serde_json::{Value, json};
use tokio_postgres::Row;
use tokio_postgres::error::SqlState;
use tokio_postgres::types::ToSql;
use uuid::Uuid;

use crate::capital_repo::{
    CONTRACT_TAIL_QUANTILE_KEYS, CORROBORATED_TIERS, ContractAuditOut, ContractFacilityRef,
    ContractTailQuantilesOut, EquivocationCertificateOut, FieldAuditQuorumOut, FiscalEdgeKind,
    FiscalFlowEdgeInput, FiscalFlowEdgeOut, FiscalFlowSummaryOut, LoaExecutionOut,
    OversightUnitRef, ParliamentaryAmendmentOut, QsaRiskAlertOut, RawContractRow,
    RecordFieldAuditInput, S3STAR_CITIZEN_QUORUM, SignalCapitalContext, TailQuantileIndicatorRow,
    assemble_contract_audit_out, build_contract_tail_quantiles_from_rows, build_qsa_risk_alerts,
    cents_to_brl, collect_and_verify_s3star_witnesses, detect_s3star_reopen_reasons,
    extract_audit_baseline_and_consumed_from_ledger, extract_contract_year,
    normalize_fiscal_edge_input, normalize_opt_str, ppm_to_pct, reconcile_batch_s3star_witnesses,
    s3star_subject_key, select_primary_tail_quantiles, summarize_fiscal_flow_edges_from_rows,
    validate_s3star_input,
};
use crate::error::{StoreError, StoreResult};
use crate::ledger_repo::{LedgerEntryOut, canonical_json, utc_now_iso};
use crate::notifications_repo::NewAlgedonicNotification;
use crate::ports::{BoxFuture, CapitalStorePort, TerritoryFiscalSummaryOut};

use super::ledger::pg_append_ledger_event;
use super::territory::{PG_TERRITORY_SUBTREE_SQL, pg_ensure_verified_active_osc};
use super::vault_notif_fed::pg_record_algedonic_notification;
use super::{PostgresCivicStore, pg_err};

fn parse_pg_raw_contract_row(r: &Row) -> RawContractRow {
    RawContractRow {
        id: r.get(0),
        contract_number: r.get(1),
        contractor_id: r.get(2),
        authority_unit_id: r.get(3),
        territory_id: r.get(4),
        policy_domain_code: r.get(5),
        object_summary: r.get(6),
        initial_value_cents: r.get(7),
        amendments_value_cents: r.get(8),
        paid_value_cents: r.get(9),
        start_date: r.get(10),
        end_date: r.get(11),
        status: r.get(12),
        source_name: r.get(13),
        source_url: r.get(14),
        contractor_name: r.get(15),
        contractor_cnpj: r.get(16),
        authority_name: r.get(17),
        updated_at: r.get(18),
    }
}

async fn pg_query_loa_threshold_row<C: GenericClient + Sync>(
    client: &C,
    tid: &str,
) -> StoreResult<Option<(i64, String)>> {
    let row = client
        .query_opt(
            "SELECT COALESCE(SUM(authorized_cents), 0)::BIGINT,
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
             WHERE territory_id = $1
             GROUP BY fiscal_year
             HAVING SUM(authorized_cents) > 0
             ORDER BY MAX(COALESCE(is_provisional, 0)) ASC, fiscal_year DESC
             LIMIT 1",
            &[&tid],
        )
        .await
        .map_err(|e| pg_err("silence_threshold_loa", e))?;
    Ok(row.map(|r| (r.get::<_, i64>(0), r.get::<_, String>(1))))
}

async fn pg_query_pop_x10000<C: GenericClient + Sync>(
    client: &C,
    tid: &str,
) -> StoreResult<Option<i64>> {
    let row = client
        .query_opt(
            "SELECT metric_value_x10000
             FROM territory_indicators
             WHERE territory_id = $1 AND metric_key = 'populacao_total'
             ORDER BY COALESCE(is_provisional, 0) ASC, reference_year DESC, updated_at DESC, id DESC
             LIMIT 1",
            &[&tid],
        )
        .await
        .map_err(|e| pg_err("silence_threshold_pop", e))?;
    Ok(row.map(|r| r.get(0)))
}

async fn pg_resolve_territory_silence_threshold<C: GenericClient + Sync>(
    client: &C,
    territory_id: &str,
) -> StoreResult<(i64, &'static str, Option<String>)> {
    let mun_tid = pg_resolve_municipality_territory_id(client, territory_id).await?;
    let loa_row = match pg_query_loa_threshold_row(client, territory_id).await? {
        Some(r) => Some(r),
        None if mun_tid != territory_id => pg_query_loa_threshold_row(client, &mun_tid).await?,
        None => None,
    };
    let (loa_authorized_cents, budget_basis) = match loa_row {
        Some((cents, basis)) => (Some(cents), Some(basis)),
        None => (None, None),
    };

    let pop_x10000: Option<i64> = if loa_authorized_cents.is_none() {
        match pg_query_pop_x10000(client, territory_id).await? {
            Some(v) => Some(v),
            None if mun_tid != territory_id => pg_query_pop_x10000(client, &mun_tid).await?,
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

async fn pg_resolve_municipality_territory_id<C: GenericClient + Sync>(
    client: &C,
    territory_id: &str,
) -> StoreResult<String> {
    let mut cur = String::from(territory_id);
    for _ in 0..5 {
        let row = client
            .query_opt(
                "SELECT level, parent_id FROM territories WHERE id = $1",
                &[&cur],
            )
            .await
            .map_err(|e| pg_err("resolve_mun_tid", e))?;
        let Some(r) = row else {
            break;
        };
        let level: String = r.get(0);
        let parent_opt: Option<String> = r.get(1);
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

pub(crate) async fn pg_load_contract_tail_quantiles<C: GenericClient + Sync>(
    client: &C,
    territory_id: &str,
) -> StoreResult<Option<ContractTailQuantilesOut>> {
    let mun_tid = pg_resolve_municipality_territory_id(client, territory_id).await?;
    let keys_owned: Vec<String> = CONTRACT_TAIL_QUANTILE_KEYS
        .iter()
        .map(|&s| String::from(s))
        .collect();
    let ind_rows = client
        .query(
            "SELECT metric_key, metric_value_x10000, reference_year::BIGINT,
                    COALESCE(is_provisional, 0)::BIGINT, reference_period, source_name
             FROM territory_indicators
             WHERE territory_id = $1
               AND metric_key = ANY($2)
             ORDER BY COALESCE(is_provisional, 0) ASC, reference_year DESC, updated_at DESC, id DESC",
            &[&mun_tid, &keys_owned],
        )
        .await
        .map_err(|e| pg_err("tail_quantiles_ind", e))?;
    if ind_rows.is_empty() {
        return Ok(None);
    }
    let rows: Vec<TailQuantileIndicatorRow> = ind_rows
        .into_iter()
        .map(|r| {
            (
                r.get(0),
                r.get(1),
                r.get(2),
                r.get::<_, i64>(3) != 0,
                r.get(4),
                r.get(5),
            )
        })
        .collect();

    let count_sql = format!(
        "SELECT start_date
         FROM public_contracts
         WHERE territory_id IN ({PG_TERRITORY_SUBTREE_SQL})
           AND (initial_value_cents + amendments_value_cents) > 0"
    );
    let date_rows = client
        .query(&count_sql, &[&mun_tid])
        .await
        .map_err(|e| pg_err("tail_quantiles_counts", e))?;
    let total_count = date_rows.len() as i64;
    let mut counts_by_year: BTreeMap<i64, i64> = BTreeMap::new();
    for r in date_rows {
        let sd: String = r.get(0);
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

async fn pg_evaluate_raw_contract<C: GenericClient + Sync>(
    client: &C,
    raw: RawContractRow,
    threshold_override: Option<(i64, &'static str, Option<String>)>,
    tail_quantiles_override: Option<Option<ContractTailQuantilesOut>>,
) -> StoreResult<ContractAuditOut> {
    let fac_rows = client
        .query(
            "SELECT f.id, f.name, f.facility_type, f.territory_id
             FROM contract_facilities cf
             JOIN public_facilities f ON f.id = cf.facility_id
             WHERE cf.contract_id = $1",
            &[&raw.id],
        )
        .await
        .map_err(|e| pg_err("eval_contract_fac", e))?;
    let facilities: Vec<ContractFacilityRef> = fac_rows
        .into_iter()
        .map(|r| ContractFacilityRef {
            id: r.get(0),
            name: r.get(1),
            facility_type: r.get(2),
            territory_id: r.get(3),
        })
        .collect();
    let mut total_signals = 0_i64;
    let mut corroborated_signals = 0_i64;
    let mut affected_facilities = 0_i64;

    if !facilities.is_empty() {
        let corr_tiers: Vec<String> = CORROBORATED_TIERS.iter().map(|&s| String::from(s)).collect();
        let stats = client
            .query_one(
                "SELECT
                    COUNT(*)::BIGINT AS total_cnt,
                    COALESCE(SUM(CASE WHEN trust_tier = ANY($1) THEN 1 ELSE 0 END), 0)::BIGINT AS corr_cnt,
                    COUNT(DISTINCT CASE WHEN trust_tier = ANY($1) THEN facility_id END)::BIGINT AS aff_fac_cnt
                 FROM algedonic_signals
                 WHERE facility_id IN (SELECT facility_id FROM contract_facilities WHERE contract_id = $2)",
                &[&corr_tiers, &raw.id],
            )
            .await
            .map_err(|e| pg_err("eval_contract_signals", e))?;
        total_signals = stats.get(0);
        corroborated_signals = stats.get(1);
        affected_facilities = stats.get(2);
    }

    let audit_stats = client
        .query_one(
            "SELECT
                COUNT(*)::BIGINT AS total_audits,
                COALESCE(SUM(CASE WHEN finding_status IN ('irregularity_found', 'access_denied') THEN 1 ELSE 0 END), 0)::BIGINT AS irreg_cnt
             FROM field_audits_s3star
             WHERE contract_id = $1",
            &[&raw.id],
        )
        .await
        .map_err(|e| pg_err("eval_contract_audits", e))?;
    let audits_total: i64 = audit_stats.get(0);
    let audits_irreg: i64 = audit_stats.get(1);

    let s3star_reopen_reasons = if audits_total > 0 && audits_irreg == 0 {
        let latest_audit = client
            .query_opt(
                "SELECT id, finding_status, created_at
                 FROM field_audits_s3star
                 WHERE contract_id = $1
                 ORDER BY created_at DESC, id DESC
                 LIMIT 1",
                &[&raw.id],
            )
            .await
            .map_err(|e| pg_err("eval_contract_latest_audit", e))?;
        if let Some(ar) = latest_audit {
            let latest_id: String = ar.get(0);
            let latest_status: String = ar.get(1);
            let latest_ts: String = ar.get(2);
            let ledger_rows = client
                .query(
                    "SELECT payload_json
                     FROM audit_ledger
                     WHERE event_type = 's3star_field_audit_recorded'
                       AND entity_id = $1
                     ORDER BY seq DESC
                     LIMIT 20",
                    &[&raw.id],
                )
                .await
                .map_err(|e| pg_err("eval_contract_audit_ledger", e))?;
            let payloads: Vec<String> = ledger_rows.into_iter().map(|r| r.get(0)).collect();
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

    let (silence_threshold_cents, threshold_basis, budget_basis) = match threshold_override {
        Some(triple) => triple,
        None => pg_resolve_territory_silence_threshold(client, &raw.territory_id).await?,
    };
    let tail_quantiles = match tail_quantiles_override {
        Some(cached) => cached,
        None => pg_load_contract_tail_quantiles(client, &raw.territory_id).await?,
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

pub(crate) async fn pg_list_contracts_with_audit_scoped<C: GenericClient + Sync>(
    client: &C,
    contractor_id: Option<&str>,
    authority_unit_id: Option<&str>,
    policy_domain_code: Option<&str>,
    territory_id: Option<&str>,
    divergence_only: bool,
) -> StoreResult<Vec<ContractAuditOut>> {
    let mut clauses: Vec<String> = Vec::new();
    let mut bind: Vec<String> = Vec::new();
    if let Some(cid) = contractor_id.filter(|s| !s.trim().is_empty()) {
        bind.push(cid.to_owned());
        clauses.push(format!("pc.contractor_id = ${}", bind.len()));
    }
    if let Some(aid) = authority_unit_id.filter(|s| !s.trim().is_empty()) {
        bind.push(aid.to_owned());
        clauses.push(format!("pc.authority_unit_id = ${}", bind.len()));
    }
    if let Some(dom) = policy_domain_code.filter(|s| !s.trim().is_empty()) {
        bind.push(dom.to_owned());
        clauses.push(format!("pc.policy_domain_code = ${}", bind.len()));
    }
    if let Some(tid) = territory_id.filter(|s| !s.trim().is_empty()) {
        bind.push(tid.to_owned());
        let p = bind.len();
        clauses.push(format!(
            "(pc.territory_id = ${p} OR pc.territory_id IN (SELECT parent_id FROM territories WHERE id = ${p}))"
        ));
    }

    let mut sql = String::from(
        "SELECT pc.id, pc.contract_number, pc.contractor_id, pc.authority_unit_id,
                pc.territory_id, pc.policy_domain_code, pc.object_summary,
                pc.initial_value_cents, pc.amendments_value_cents, pc.paid_value_cents,
                pc.start_date, pc.end_date, pc.status, pc.source_name, pc.source_url,
                c.legal_name AS contractor_name, c.cnpj AS contractor_cnpj, au.name AS authority_name,
                pc.updated_at
         FROM public_contracts pc
         JOIN contractors c ON c.id = pc.contractor_id
         JOIN authority_units au ON au.id = pc.authority_unit_id",
    );
    if !clauses.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&clauses.join(" AND "));
    }
    sql.push_str(" ORDER BY (pc.initial_value_cents + pc.amendments_value_cents) DESC, pc.id ASC");

    let params: Vec<&(dyn ToSql + Sync)> = bind.iter().map(|s| s as &(dyn ToSql + Sync)).collect();
    let rows = client
        .query(&sql, &params)
        .await
        .map_err(|e| pg_err("list_contracts", e))?;

    let mut threshold_cache: BTreeMap<String, (i64, &'static str, Option<String>)> = BTreeMap::new();
    let mut quantiles_cache: BTreeMap<String, Option<ContractTailQuantilesOut>> = BTreeMap::new();
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let raw = parse_pg_raw_contract_row(&r);
        let triple = if let Some(cached) = threshold_cache.get(&raw.territory_id) {
            cached.clone()
        } else {
            let resolved = pg_resolve_territory_silence_threshold(client, &raw.territory_id).await?;
            threshold_cache.insert(raw.territory_id.clone(), resolved.clone());
            resolved
        };
        let tq = if let Some(cached_q) = quantiles_cache.get(&raw.territory_id) {
            cached_q.clone()
        } else {
            let resolved_q = pg_load_contract_tail_quantiles(client, &raw.territory_id).await?;
            quantiles_cache.insert(raw.territory_id.clone(), resolved_q.clone());
            resolved_q
        };
        let ev = pg_evaluate_raw_contract(client, raw, Some(triple), Some(tq)).await?;
        if !divergence_only || ev.capital_divergence_alert {
            out.push(ev);
        }
    }
    Ok(out)
}

pub(crate) async fn pg_list_contracts_with_audit<C: GenericClient + Sync>(
    client: &C,
    contractor_id: Option<&str>,
    authority_unit_id: Option<&str>,
    policy_domain_code: Option<&str>,
    divergence_only: bool,
) -> StoreResult<Vec<ContractAuditOut>> {
    pg_list_contracts_with_audit_scoped(
        client,
        contractor_id,
        authority_unit_id,
        policy_domain_code,
        None,
        divergence_only,
    )
    .await
}

pub(crate) async fn pg_get_loa_execution<C: GenericClient + Sync>(
    client: &C,
    territory_id: Option<&str>,
    policy_domain_code: Option<&str>,
    fiscal_year: Option<i64>,
) -> StoreResult<Vec<LoaExecutionOut>> {
    let mut clauses: Vec<String> = Vec::new();
    let mut str_vals: Vec<String> = Vec::new();
    enum Slot {
        Str(usize),
        I32(i32),
    }
    let mut slots: Vec<Slot> = Vec::new();

    if let Some(tid) = territory_id.filter(|s| !s.trim().is_empty()) {
        str_vals.push(tid.to_owned());
        slots.push(Slot::Str(str_vals.len() - 1));
        clauses.push(format!("b.territory_id = ${}", slots.len()));
    }
    if let Some(dom) = policy_domain_code.filter(|s| !s.trim().is_empty()) {
        str_vals.push(dom.to_owned());
        slots.push(Slot::Str(str_vals.len() - 1));
        clauses.push(format!("b.policy_domain_code = ${}", slots.len()));
    }
    if let Some(fy) = fiscal_year {
        slots.push(Slot::I32(i32::try_from(fy).unwrap_or(i32::MAX)));
        clauses.push(format!("b.fiscal_year = ${}", slots.len()));
    }

    let mut sql = String::from(
        "SELECT b.id, b.territory_id, t.name AS territory_name, b.authority_unit_id,
                b.policy_domain_code, pd.popular_label AS domain_label,
                b.fiscal_year::BIGINT, b.loa_function_code,
                b.authorized_cents, b.committed_cents, b.liquidated_cents, b.paid_cents,
                b.source_name, b.source_url,
                COALESCE(b.budget_basis, 'dca_committed'),
                b.reference_period,
                COALESCE(b.is_provisional, 0)::BIGINT
         FROM budget_execution_loa b
         JOIN policy_domains pd ON pd.code = b.policy_domain_code
         JOIN territories t ON t.id = b.territory_id",
    );
    if !clauses.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&clauses.join(" AND "));
    }
    sql.push_str(" ORDER BY b.fiscal_year DESC, b.authorized_cents DESC");

    let mut params: Vec<&(dyn ToSql + Sync)> = Vec::with_capacity(slots.len());
    for slot in &slots {
        match slot {
            Slot::Str(i) => params.push(&str_vals[*i]),
            Slot::I32(v) => params.push(v),
        }
    }
    let rows = client
        .query(&sql, &params)
        .await
        .map_err(|e| pg_err("get_loa_execution", e))?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let auth_c: i64 = r.get(8);
            let paid_c: i64 = r.get(11);
            let exec_ppm = if auth_c > 0 {
                paid_c.saturating_mul(SCALE) / auth_c
            } else {
                0
            };
            LoaExecutionOut {
                id: r.get(0),
                territory_id: r.get(1),
                territory_name: r.get(2),
                authority_unit_id: r.get(3),
                policy_domain_code: r.get(4),
                domain_label: r.get(5),
                fiscal_year: r.get(6),
                loa_function_code: r.get(7),
                authorized_cents: auth_c,
                committed_cents: r.get(9),
                liquidated_cents: r.get(10),
                paid_cents: paid_c,
                authorized_brl: cents_to_brl(auth_c),
                paid_brl: cents_to_brl(paid_c),
                execution_ppm: exec_ppm,
                execution_pct: ppm_to_pct(exec_ppm),
                source_name: r.get(12),
                source_url: r.get(13),
                budget_basis: r.get(14),
                reference_period: r.get(15),
                is_provisional: r.get::<_, i64>(16) != 0,
            }
        })
        .collect())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn pg_persist_equivocation_certificate<C: GenericClient + Sync>(
    client: &C,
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

    client
        .execute(
            "INSERT INTO equivocation_certificates (
                id, entity_type, entity_id, territory_id, claim_a_ref, claim_b_ref,
                certificate_json, payload_sha256, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            &[
                &id,
                &entity_type,
                &entity_id,
                &territory_id,
                &claim_a_ref,
                &claim_b_ref,
                &cert_json,
                &payload_sha256,
                &now_str,
            ],
        )
        .await
        .map_err(|e| pg_err("persist_equivocation_cert", e))?;

    pg_append_ledger_event(
        client,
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
    )
    .await?;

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

pub(crate) async fn pg_get_signal_capital_context<C: GenericClient + Sync>(
    client: &C,
    signal_id: &str,
) -> StoreResult<SignalCapitalContext> {
    let sig = client
        .query_opt(
            "SELECT facility_id, policy_domain_code FROM algedonic_signals WHERE id = $1",
            &[&signal_id],
        )
        .await
        .map_err(|e| pg_err("signal_capital_ctx_sig", e))?;
    let Some(sr) = sig else {
        return Ok(SignalCapitalContext {
            linked_contracts: Vec::new(),
            loa_execution: Vec::new(),
            financial_oversight_triggered: false,
            financial_oversight_units: Vec::new(),
        });
    };
    let facility_id: Option<String> = sr.get(0);
    let policy_domain_code: String = sr.get(1);

    let mut linked_contracts = Vec::new();
    if let Some(fid) = facility_id {
            let rows = client
                .query(
                    "SELECT pc.id, pc.contract_number, pc.contractor_id, pc.authority_unit_id,
                            pc.territory_id, pc.policy_domain_code, pc.object_summary,
                            pc.initial_value_cents, pc.amendments_value_cents, pc.paid_value_cents,
                            pc.start_date, pc.end_date, pc.status, pc.source_name, pc.source_url,
                            c.legal_name AS contractor_name, c.cnpj AS contractor_cnpj, au.name AS authority_name,
                            pc.updated_at
                     FROM contract_facilities cf
                     JOIN public_contracts pc ON pc.id = cf.contract_id
                     JOIN contractors c ON c.id = pc.contractor_id
                     JOIN authority_units au ON au.id = pc.authority_unit_id
                     WHERE cf.facility_id = $1",
                    &[&fid],
                )
                .await
                .map_err(|e| pg_err("signal_capital_ctx_contracts", e))?;
            for r in rows {
                let raw = parse_pg_raw_contract_row(&r);
                linked_contracts.push(pg_evaluate_raw_contract(client, raw, None, None).await?);
            }
    }

    let mut loa_execution =
        pg_get_loa_execution(client, None, Some(&policy_domain_code), None).await?;
    loa_execution.truncate(3);

    let divergence_triggered = linked_contracts.iter().any(|c| c.capital_divergence_alert);
    let mut oversight_units = Vec::new();
    if divergence_triggered {
        let rows = client
            .query(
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
                &[],
            )
            .await
            .map_err(|e| pg_err("signal_capital_ctx_oversight", e))?;
        oversight_units = rows
            .into_iter()
            .map(|r| OversightUnitRef {
                id: r.get(0),
                name: r.get(1),
                branch: r.get(2),
                unit_kind: r.get(3),
                scope_level: r.get(4),
            })
            .collect();
    }

    Ok(SignalCapitalContext {
        linked_contracts,
        loa_execution,
        financial_oversight_triggered: divergence_triggered,
        financial_oversight_units: oversight_units,
    })
}

pub(crate) async fn pg_evaluate_qsa_risk_alerts<C: GenericClient + Sync>(
    client: &C,
    territory_id: Option<&str>,
) -> StoreResult<Vec<QsaRiskAlertOut>> {
    let rows = if let Some(tid) = territory_id {
        client
            .query(
                "SELECT DISTINCT q.contractor_id, c.legal_name, q.partner_name, q.partner_doc_hash, q.cpf_cnpj_socio
                 FROM contractor_partners_qsa q
                 JOIN contractors c ON c.id = q.contractor_id
                 JOIN public_contracts pc ON pc.contractor_id = c.id
                 WHERE pc.territory_id = $1",
                &[&tid],
            )
            .await
            .map_err(|e| pg_err("qsa_risk_terr", e))?
    } else {
        client
            .query(
                "SELECT DISTINCT q.contractor_id, c.legal_name, q.partner_name, q.partner_doc_hash, q.cpf_cnpj_socio
                 FROM contractor_partners_qsa q
                 JOIN contractors c ON c.id = q.contractor_id",
                &[],
            )
            .await
            .map_err(|e| pg_err("qsa_risk_all", e))?
    };

    let qsa_rows: Vec<(String, String, String, String, Option<String>)> = rows
        .into_iter()
        .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4)))
        .collect();
    if qsa_rows.is_empty() {
        return Ok(Vec::new());
    }

    let mandates_raw = client
        .query(
            "SELECT id, holder_name, role_title, election_year::BIGINT, term_status
             FROM mandates
             WHERE status = 'active'
                OR election_year IN (2022, 2024, 2026)
                OR term_status IN ('in_office', 'elected_transition_2027')",
            &[],
        )
        .await
        .map_err(|e| pg_err("qsa_risk_mandates", e))?;
    let mandates: Vec<(String, String, String, Option<i64>, String)> = mandates_raw
        .into_iter()
        .map(|mr| (mr.get(0), mr.get(1), mr.get(2), mr.get(3), mr.get(4)))
        .collect();

    Ok(build_qsa_risk_alerts(&qsa_rows, &mandates))
}

#[allow(clippy::too_many_arguments)]
async fn pg_seal_s3star_field_audit_tx<C: GenericClient + Sync>(
    client: &C,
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
    let quorum_i32 = i32::try_from(quorum_count).unwrap_or(1);
    let pep_i32 = i32::try_from(pep_witness_count).unwrap_or(0);

    client
        .execute(
            "INSERT INTO field_audits_s3star (
                id, contract_id, facility_id, territory_id, community_org_id,
                actor_pubkey_hex, actor_signature_hex, quorum_count, pep_witness_count,
                finding_status, summary, evidence_hash, created_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
            &[
                &audit_id,
                &contract_id,
                &facility_id,
                &territory_id,
                &org_id_opt,
                &stored_pk,
                &stored_sig,
                &quorum_i32,
                &pep_i32,
                &finding_status,
                &clean_summary,
                &evidence_hash,
                &now_str,
            ],
        )
        .await
        .map_err(|e| pg_err("seal_s3star_insert", e))?;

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
        && let Some(cr) = client
            .query_opt(
                "SELECT amendments_value_cents, paid_value_cents, updated_at
                 FROM public_contracts WHERE id = $1",
                &[&cid],
            )
            .await
            .map_err(|e| pg_err("seal_s3star_baseline", e))?
    {
        let amend_c: i64 = cr.get(0);
        let paid_c: i64 = cr.get(1);
        let ctr_updated_at: String = cr.get(2);
        payload["contract_amendments_value_cents_at_audit"] = json!(amend_c);
        payload["contract_paid_value_cents_at_audit"] = json!(paid_c);
        payload["contract_updated_at_at_audit"] = json!(ctr_updated_at);
    }
    if contract_id.is_some() || facility_id.is_some() {
        let subject_key = s3star_subject_key(contract_id, facility_id);
        let att_rows = client
            .query(
                "SELECT id, created_at
                 FROM s3star_witness_attestations
                 WHERE subject_key = $1 AND finding_status = $2",
                &[&subject_key, &finding_status],
            )
            .await
            .map_err(|e| pg_err("seal_s3star_consumed_atts", e))?;
        let consumed: Vec<Value> = att_rows
            .into_iter()
            .map(|r| {
                json!({
                    "id": r.get::<_, String>(0),
                    "created_at": r.get::<_, String>(1),
                })
            })
            .collect();
        if !consumed.is_empty() {
            payload["consumed_attestations"] = Value::Array(consumed);
        }
    }

    let entry = pg_append_ledger_event(
        client,
        "s3star_field_audit_recorded",
        entity_id,
        &payload,
        Some(now_str),
    )
    .await?;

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
    let _ = pg_record_algedonic_notification(
        client,
        &NewAlgedonicNotification {
            dedup_seed: &notif_seed,
            territory_id: Some(territory_id),
            category: notif_category,
            polarity: notif_polarity,
            severity: notif_sev,
            title: &notif_title,
            summary: clean_summary,
            source_code: Some("s3star_field_audit"),
            entity_type: Some(if contract_id.is_some() {
                "contract"
            } else {
                "facility"
            }),
            entity_id: Some(entity_id),
            payload_sha256: evidence_hash.or(Some(summary_sha)),
            metadata_json: "{}",
            created_at: now_str,
        },
    )
    .await;

    if finding_status == "irregularity_found" {
        if let Some(cid) = contract_id
            && let Some(cr) = client
                .query_opt(
                    "SELECT initial_value_cents, amendments_value_cents, paid_value_cents, authority_unit_id
                     FROM public_contracts WHERE id = $1",
                    &[&cid],
                )
                .await
                .map_err(|e| pg_err("seal_s3star_ctr", e))?
        {
            let init_c: i64 = cr.get(0);
            let amend_c: i64 = cr.get(1);
            let paid_c: i64 = cr.get(2);
            let auth_unit_id: String = cr.get(3);
            let total_c = init_c.saturating_add(amend_c);
            if total_c > 0 && paid_c.saturating_mul(100) >= total_c.saturating_mul(80) {
                let paid_ppm = paid_c.saturating_mul(SCALE) / total_c;
                let cert = EquivocationCertificate::from_claims(
                    sha256(auth_unit_id.as_bytes()),
                    sha256(cid.as_bytes()),
                    1,
                    (
                        0,
                        sha256(
                            format!("s3star_irregularity:{audit_id}:{summary_sha}").as_bytes(),
                        ),
                    ),
                    (
                        paid_ppm,
                        sha256(format!("contract_paid:{cid}:{paid_c}:{total_c}").as_bytes()),
                    ),
                )
                .map_err(|e| StoreError::Conflict(format!("Erro EquivocationCertificate: {e:?}")))?;
                pg_persist_equivocation_certificate(
                    client,
                    "contract",
                    cid,
                    territory_id,
                    &format!("s3star:{audit_id}"),
                    &format!("contract_paid:{cid}:{paid_ppm}ppm"),
                    "contract_paid_ge_80pct_vs_s3star_irregularity",
                    &cert,
                    now_str,
                )
                .await?;
            }
        }

        let resolved_claim = if let Some(fid) = facility_id {
            client
                .query_opt(
                    "SELECT s.id, ae.authority_unit_id, ae.id, s.trust_tier
                     FROM algedonic_signals s
                     JOIN authority_events ae ON ae.signal_id = s.id
                     WHERE s.facility_id = $1
                       AND (s.trust_tier = 'resolved_confirmed' OR (ae.event_kind = 'authority_response' AND ae.response_kind = 'substantive_response'))
                     ORDER BY ae.created_at DESC
                     LIMIT 1",
                    &[&fid],
                )
                .await
                .map_err(|e| pg_err("seal_s3star_claim_fac", e))?
        } else if let Some(cid) = contract_id {
            client
                .query_opt(
                    "SELECT s.id, ae.authority_unit_id, ae.id, s.trust_tier
                     FROM contract_facilities cf
                     JOIN algedonic_signals s ON s.facility_id = cf.facility_id
                     JOIN authority_events ae ON ae.signal_id = s.id
                     WHERE cf.contract_id = $1
                       AND (s.trust_tier = 'resolved_confirmed' OR (ae.event_kind = 'authority_response' AND ae.response_kind = 'substantive_response'))
                     ORDER BY ae.created_at DESC
                     LIMIT 1",
                    &[&cid],
                )
                .await
                .map_err(|e| pg_err("seal_s3star_claim_ctr", e))?
        } else {
            None
        };

        if let Some(rc) = resolved_claim {
            let sig_id: String = rc.get(0);
            let auth_unit_id: String = rc.get(1);
            let ev_id: String = rc.get(2);
            let tier: String = rc.get(3);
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
            pg_persist_equivocation_certificate(
                client,
                "signal",
                &sig_id,
                territory_id,
                &format!("s3star:{audit_id}"),
                &format!("authority_event:{ev_id}"),
                "authority_resolved_claim_vs_s3star_irregularity",
                &cert,
                now_str,
            )
            .await?;
        }
    }

    Ok((audit_id, entry))
}

impl CapitalStorePort for PostgresCivicStore {
    fn list_equivocation_certificates<'a>(
        &'a self,
        entity_type: Option<&'a str>,
        entity_id: Option<&'a str>,
        territory_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Vec<EquivocationCertificateOut>>> {
        Box::pin(async move {
            let client = self.client().await?;
            let mut clauses: Vec<String> = Vec::new();
            let mut bind: Vec<String> = Vec::new();
            if let Some(et) = entity_type.filter(|s| !s.trim().is_empty()) {
                bind.push(et.to_owned());
                clauses.push(format!("entity_type = ${}", bind.len()));
            }
            if let Some(eid) = entity_id.filter(|s| !s.trim().is_empty()) {
                bind.push(eid.to_owned());
                clauses.push(format!("entity_id = ${}", bind.len()));
            }
            if let Some(tid) = territory_id.filter(|s| !s.trim().is_empty()) {
                bind.push(tid.to_owned());
                clauses.push(format!("territory_id = ${}", bind.len()));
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
            let params: Vec<&(dyn ToSql + Sync)> =
                bind.iter().map(|s| s as &(dyn ToSql + Sync)).collect();
            let rows = client
                .query(&sql, &params)
                .await
                .map_err(|e| pg_err("list_equivocation_certs", e))?;
            Ok(rows
                .into_iter()
                .map(|r| EquivocationCertificateOut {
                    id: r.get(0),
                    entity_type: r.get(1),
                    entity_id: r.get(2),
                    territory_id: r.get(3),
                    claim_a_ref: r.get(4),
                    claim_b_ref: r.get(5),
                    certificate_json: r.get(6),
                    payload_sha256: r.get(7),
                    created_at: r.get(8),
                })
                .collect())
        })
    }

    fn list_contracts_with_audit_scoped<'a>(
        &'a self,
        contractor_id: Option<&'a str>,
        authority_unit_id: Option<&'a str>,
        policy_domain_code: Option<&'a str>,
        territory_id: Option<&'a str>,
        divergence_only: bool,
    ) -> BoxFuture<'a, StoreResult<Vec<ContractAuditOut>>> {
        Box::pin(async move {
            let client = self.client().await?;
            pg_list_contracts_with_audit_scoped(
                &client,
                contractor_id,
                authority_unit_id,
                policy_domain_code,
                territory_id,
                divergence_only,
            )
            .await
        })
    }

    fn get_silent_high_value_audit_queue_scoped<'a>(
        &'a self,
        min_value_cents: Option<i64>,
        territory_id: Option<&'a str>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<ContractAuditOut>>> {
        Box::pin(async move {
            let client = self.client().await?;
            let mut silent: Vec<ContractAuditOut> = pg_list_contracts_with_audit_scoped(
                &client,
                None,
                None,
                None,
                territory_id,
                false,
            )
            .await?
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
        })
    }

    fn get_loa_execution<'a>(
        &'a self,
        territory_id: Option<&'a str>,
        policy_domain_code: Option<&'a str>,
        fiscal_year: Option<i64>,
    ) -> BoxFuture<'a, StoreResult<Vec<LoaExecutionOut>>> {
        Box::pin(async move {
            let client = self.client().await?;
            pg_get_loa_execution(&client, territory_id, policy_domain_code, fiscal_year).await
        })
    }

    fn list_parliamentary_amendments<'a>(
        &'a self,
        territory_id: Option<&'a str>,
        policy_domain_code: Option<&'a str>,
        fiscal_year: Option<i64>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<ParliamentaryAmendmentOut>>> {
        Box::pin(async move {
            let client = self.client().await?;
            let mut clauses: Vec<String> = Vec::new();
            let mut str_vals: Vec<String> = Vec::new();
            enum Slot {
                Str(usize),
                I32(i32),
            }
            let mut slots: Vec<Slot> = Vec::new();

            if let Some(tid) = territory_id.filter(|s| !s.trim().is_empty()) {
                str_vals.push(tid.to_owned());
                slots.push(Slot::Str(str_vals.len() - 1));
                clauses.push(format!("pa.territory_id = ${}", slots.len()));
            }
            if let Some(dom) = policy_domain_code.filter(|s| !s.trim().is_empty()) {
                str_vals.push(dom.to_owned());
                slots.push(Slot::Str(str_vals.len() - 1));
                clauses.push(format!("pa.policy_domain_code = ${}", slots.len()));
            }
            if let Some(yr) = fiscal_year {
                slots.push(Slot::I32(i32::try_from(yr).unwrap_or(i32::MAX)));
                clauses.push(format!("pa.fiscal_year = ${}", slots.len()));
            }

            let mut sql = String::from(
                "SELECT pa.id, pa.mandate_id, m.holder_name, m.party_acronym,
                        pa.territory_id, t.name, pa.policy_domain_code, pd.popular_label,
                        pa.fiscal_year::BIGINT, pa.allocated_cents, pa.paid_cents, pa.purpose, pa.source_name
                 FROM parliamentary_amendments pa
                 JOIN mandates m ON m.id = pa.mandate_id
                 JOIN territories t ON t.id = pa.territory_id
                 JOIN policy_domains pd ON pd.code = pa.policy_domain_code",
            );
            if !clauses.is_empty() {
                sql.push_str(" WHERE ");
                sql.push_str(&clauses.join(" AND "));
            }
            let plim = slots.len() + 1;
            sql.push_str(&format!(
                " ORDER BY pa.fiscal_year DESC, pa.allocated_cents DESC LIMIT ${plim}"
            ));
            let lim_i64 = limit.clamp(1, 200) as i64;
            let mut params: Vec<&(dyn ToSql + Sync)> = Vec::with_capacity(slots.len() + 1);
            for slot in &slots {
                match slot {
                    Slot::Str(i) => params.push(&str_vals[*i]),
                    Slot::I32(v) => params.push(v),
                }
            }
            params.push(&lim_i64);

            let rows = client
                .query(&sql, &params)
                .await
                .map_err(|e| pg_err("list_parliamentary_amendments", e))?;
            Ok(rows
                .into_iter()
                .map(|r| {
                    let alloc: i64 = r.get(9);
                    let paid: i64 = r.get(10);
                    ParliamentaryAmendmentOut {
                        id: r.get(0),
                        mandate_id: r.get(1),
                        parliamentarian_name: r.get(2),
                        party_acronym: r.get(3),
                        territory_id: r.get(4),
                        territory_name: r.get(5),
                        policy_domain_code: r.get(6),
                        domain_label: r.get(7),
                        fiscal_year: r.get(8),
                        allocated_cents: alloc,
                        paid_cents: paid,
                        allocated_brl: cents_to_brl(alloc),
                        paid_brl: cents_to_brl(paid),
                        purpose: r.get(11),
                        source_name: r.get(12),
                    }
                })
                .collect())
        })
    }

    fn evaluate_qsa_risk_alerts<'a>(
        &'a self,
        territory_id: Option<&'a str>,
    ) -> BoxFuture<'a, StoreResult<Vec<QsaRiskAlertOut>>> {
        Box::pin(async move {
            let client = self.client().await?;
            pg_evaluate_qsa_risk_alerts(&client, territory_id).await
        })
    }

    fn record_s3star_field_audit_or_quorum<'a>(
        &'a self,
        input: &'a RecordFieldAuditInput,
    ) -> BoxFuture<'a, StoreResult<FieldAuditQuorumOut>> {
        Box::pin(async move {
            self.ensure_writable()?;
            let (contract_id, facility_id, clean_summary, summary_sha) =
                validate_s3star_input(input)?;
            let org_id_opt = normalize_opt_str(input.community_org_id.as_deref());
            let now_str = utc_now_iso();

            let mut client = self.client().await?;
            let tx = client
                .transaction()
                .await
                .map_err(|e| pg_err("record_s3star_tx", e))?;

            if let Some(org_id) = org_id_opt {
                pg_ensure_verified_active_osc(&tx, org_id).await?;
                let pep_cnt = i64::from(input.actor_pep_declared);
                let (audit_id, entry) = pg_seal_s3star_field_audit_tx(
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
                )
                .await?;
                tx.commit()
                    .await
                    .map_err(|e| pg_err("record_s3star_org_commit", e))?;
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
                let (audit_id, entry) = pg_seal_s3star_field_audit_tx(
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
                )
                .await?;
                tx.commit()
                    .await
                    .map_err(|e| pg_err("record_s3star_batch_commit", e))?;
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

            let subject_key = s3star_subject_key(contract_id, facility_id);
            let norm_nullifier = normalize_opt_str(input.action_nullifier.as_deref());
            for w in &collected {
                let existing_row = tx
                    .query_opt(
                        "SELECT action_nullifier FROM s3star_witness_attestations
                         WHERE subject_key = $1 AND finding_status = $2 AND actor_pubkey_hex = $3",
                        &[&subject_key, &input.finding_status, &w.actor_pubkey_hex],
                    )
                    .await
                    .map_err(|e| pg_err("record_s3star_att_check", e))?;
                if let Some(row) = existing_row {
                    let existing_nullifier: Option<String> = row.get(0);
                    if let Some(existing_n) = existing_nullifier
                        && norm_nullifier != Some(existing_n.as_str())
                    {
                        return Err(StoreError::Conflict(String::from(
                            "Conflito de nulificador anti-Sybil ao atualizar testemunho S3*.",
                        )));
                    }
                }
                let att_id = Uuid::new_v4().to_string();
                let pep_i32 = i32::from(input.actor_pep_declared);
                tx.execute(
                    "INSERT INTO s3star_witness_attestations (
                        id, subject_key, territory_id, contract_id, facility_id,
                        finding_status, actor_pubkey_hex, actor_signature_hex,
                        summary, evidence_hash, actor_pep_declared, action_nullifier, created_at
                     ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
                     ON CONFLICT(subject_key, finding_status, actor_pubkey_hex) DO UPDATE SET
                        actor_signature_hex = EXCLUDED.actor_signature_hex,
                        summary = EXCLUDED.summary,
                        evidence_hash = EXCLUDED.evidence_hash,
                        actor_pep_declared = EXCLUDED.actor_pep_declared,
                        action_nullifier = COALESCE(s3star_witness_attestations.action_nullifier, EXCLUDED.action_nullifier),
                        created_at = EXCLUDED.created_at",
                    &[
                        &att_id,
                        &subject_key,
                        &input.territory_id,
                        &contract_id,
                        &facility_id,
                        &input.finding_status,
                        &w.actor_pubkey_hex,
                        &w.actor_signature_hex,
                        &clean_summary,
                        &ev_hash,
                        &pep_i32,
                        &norm_nullifier,
                        &now_str,
                    ],
                )
                .await
                .map_err(|e| {
                    if e.as_db_error()
                        .is_some_and(|d| *d.code() == SqlState::UNIQUE_VIOLATION)
                    {
                        StoreError::Conflict(String::from(
                            "Este cidadão já registrou testemunho S3* neste alvo (anti-Sybil).",
                        ))
                    } else {
                        pg_err("record_s3star_att_insert", e)
                    }
                })?;
            }

            let consumed_attestations = if let Some(eid) = contract_id.or(facility_id) {
                let ledger_rows = tx
                    .query(
                        "SELECT payload_json
                         FROM audit_ledger
                         WHERE event_type = 's3star_field_audit_recorded'
                           AND entity_id = $1
                         ORDER BY seq DESC
                         LIMIT 50",
                        &[&eid],
                    )
                    .await
                    .map_err(|e| pg_err("record_s3star_consumed_load", e))?;
                let payloads: Vec<String> = ledger_rows.into_iter().map(|r| r.get(0)).collect();
                extract_audit_baseline_and_consumed_from_ledger(&payloads, None)
                    .consumed_attestations
            } else {
                BTreeSet::new()
            };

            let att_rows = tx
                .query(
                    "SELECT id, finding_status, actor_pubkey_hex, summary, evidence_hash, action_nullifier, actor_pep_declared, created_at
                     FROM s3star_witness_attestations
                     WHERE subject_key = $1
                     ORDER BY created_at ASC, id ASC",
                    &[&subject_key],
                )
                .await
                .map_err(|e| pg_err("record_s3star_att_load", e))?;

            type S3StarAttestRow = (String, String, String, String, String, Option<String>, bool, String);
            let rows: Vec<S3StarAttestRow> = att_rows
                .into_iter()
                .map(|r| -> S3StarAttestRow {
                    (
                        r.get(0),
                        r.get(1),
                        r.get(2),
                        r.get(3),
                        r.get(4),
                        r.get(5),
                        r.get::<_, i32>(6) != 0,
                        r.get(7),
                    )
                })
                .filter(|(id, _, _, _, _, _, _, created_at)| {
                    !consumed_attestations.contains(&(id.clone(), created_at.clone()))
                })
                .collect();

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
            let outcome = cross_witness_reconcile(&subject, 1, &refs).map_err(|e| {
                StoreError::Conflict(format!("Falha na reconciliação CRDT S3*: {e:?}"))
            })?;

            let mut equivocating_issuers: BTreeSet<[u8; 32]> = BTreeSet::new();
            if let WitnessOutcome::Conflicted { certificates, .. } = outcome {
                for cert in certificates {
                    equivocating_issuers.insert(cert.issuer);
                    let issuer_hex = hex::encode(cert.issuer);
                    pg_persist_equivocation_certificate(
                        &tx,
                        "s3star_subject",
                        &subject_key,
                        &input.territory_id,
                        &format!("witness:{issuer_hex}:claim_a"),
                        &format!("witness:{issuer_hex}:claim_b"),
                        "s3star_citizen_witness_equivocation",
                        &cert,
                        &now_str,
                    )
                    .await?;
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
                .filter(|(_, row_status, _, _, _, _, is_pep, _)| {
                    row_status == &input.finding_status && *is_pep
                })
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
                let (audit_id, entry) = pg_seal_s3star_field_audit_tx(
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
                )
                .await?;
                tx.commit()
                    .await
                    .map_err(|e| pg_err("record_s3star_quorum_commit", e))?;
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

            tx.commit()
                .await
                .map_err(|e| pg_err("record_s3star_pending_commit", e))?;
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
        })
    }

    fn get_territory_fiscal_summary<'a>(
        &'a self,
        territory_id: &'a str,
    ) -> BoxFuture<'a, StoreResult<TerritoryFiscalSummaryOut>> {
        Box::pin(async move {
            let client = self.client().await?;
            let (contracts_count, contracts_brl): (i64, f64) = match client
                .query_one(
                    "SELECT COUNT(*)::BIGINT,
                            (COALESCE(SUM(initial_value_cents + amendments_value_cents), 0)::DOUBLE PRECISION) / 100.0
                     FROM public_contracts WHERE territory_id = $1",
                    &[&territory_id],
                )
                .await
            {
                Ok(r) => (r.get(0), r.get(1)),
                Err(_) => (0, 0.0),
            };

            let (loa_auth_brl, loa_paid_brl): (f64, f64) = match client
                .query_one(
                    "SELECT (COALESCE(SUM(authorized_cents), 0)::DOUBLE PRECISION) / 100.0,
                            (COALESCE(SUM(paid_cents), 0)::DOUBLE PRECISION) / 100.0
                     FROM budget_execution_loa
                     WHERE territory_id = $1
                       AND fiscal_year = (SELECT MAX(fiscal_year) FROM budget_execution_loa WHERE territory_id = $1)",
                    &[&territory_id],
                )
                .await
            {
                Ok(r) => (r.get(0), r.get(1)),
                Err(_) => (0.0, 0.0),
            };

            Ok(TerritoryFiscalSummaryOut {
                contracts_count,
                contracts_brl,
                loa_auth_brl,
                loa_paid_brl,
            })
        })
    }

    fn upsert_fiscal_flow_edge<'a>(
        &'a self,
        input: &'a FiscalFlowEdgeInput,
    ) -> BoxFuture<'a, StoreResult<FiscalFlowEdgeOut>> {
        Box::pin(async move {
            self.ensure_writable()?;
            let client = self.client().await?;
            pg_upsert_fiscal_flow_edge(&client, input).await
        })
    }

    fn list_fiscal_flow_edges<'a>(
        &'a self,
        territory_id: &'a str,
        fiscal_year: Option<i64>,
        edge_kind: Option<FiscalEdgeKind>,
    ) -> BoxFuture<'a, StoreResult<Vec<FiscalFlowEdgeOut>>> {
        Box::pin(async move {
            let client = self.client().await?;
            pg_list_fiscal_flow_edges(&client, territory_id, fiscal_year, edge_kind).await
        })
    }

    fn summarize_fiscal_flow_edges<'a>(
        &'a self,
        territory_id: &'a str,
        fiscal_year: Option<i64>,
    ) -> BoxFuture<'a, StoreResult<FiscalFlowSummaryOut>> {
        Box::pin(async move {
            let client = self.client().await?;
            let edges = pg_list_fiscal_flow_edges(&client, territory_id, fiscal_year, None).await?;
            Ok(summarize_fiscal_flow_edges_from_rows(
                territory_id,
                fiscal_year,
                &edges,
            ))
        })
    }
}

async fn pg_upsert_fiscal_flow_edge<C: GenericClient + Sync>(
    client: &C,
    input: &FiscalFlowEdgeInput,
) -> StoreResult<FiscalFlowEdgeOut> {
    let (weight_cents, meta_str, root8) = normalize_fiscal_edge_input(input)?;
    let fy_i32 = i32::try_from(input.fiscal_year).map_err(|_| {
        StoreError::BadRequest(format!("fiscal_year fora de faixa: {}", input.fiscal_year))
    })?;
    let now = utc_now_iso();
    let eid = input.id.trim();
    let snt = input.source_node_type.trim();
    let sni = input.source_node_id.trim();
    let tnt = input.target_node_type.trim();
    let tni = input.target_node_id.trim();
    let ek = input.edge_kind.as_str();
    let src = input.source_name.trim();
    client
        .execute(
            "INSERT INTO fiscal_flow_edges (
                id, source_node_type, source_node_id, target_node_type, target_node_id,
                edge_kind, weight_cents, fiscal_year, territory_id, policy_domain_code,
                contract_id, cnpj_root_8, source_name, evidence_ref, metadata_json, created_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
             ON CONFLICT(id) DO UPDATE SET
                source_node_type = EXCLUDED.source_node_type,
                source_node_id = EXCLUDED.source_node_id,
                target_node_type = EXCLUDED.target_node_type,
                target_node_id = EXCLUDED.target_node_id,
                edge_kind = EXCLUDED.edge_kind,
                weight_cents = EXCLUDED.weight_cents,
                fiscal_year = EXCLUDED.fiscal_year,
                territory_id = EXCLUDED.territory_id,
                policy_domain_code = EXCLUDED.policy_domain_code,
                contract_id = EXCLUDED.contract_id,
                cnpj_root_8 = EXCLUDED.cnpj_root_8,
                source_name = EXCLUDED.source_name,
                evidence_ref = EXCLUDED.evidence_ref,
                metadata_json = EXCLUDED.metadata_json",
            &[
                &eid,
                &snt,
                &sni,
                &tnt,
                &tni,
                &ek,
                &weight_cents,
                &fy_i32,
                &input.territory_id,
                &input.policy_domain_code,
                &input.contract_id,
                &root8,
                &src,
                &input.evidence_ref,
                &meta_str,
                &now,
            ],
        )
        .await
        .map_err(|e| pg_err("upsert_fiscal_flow_edge", e))?;
    let metadata = input.metadata_json.clone().unwrap_or_else(|| json!({}));
    Ok(FiscalFlowEdgeOut {
        id: eid.to_owned(),
        source_node_type: snt.to_owned(),
        source_node_id: sni.to_owned(),
        target_node_type: tnt.to_owned(),
        target_node_id: tni.to_owned(),
        edge_kind: input.edge_kind,
        weight_cents,
        summable_for_totals: input.edge_kind.can_sum_weight_cents(),
        can_trigger_divergence: input.edge_kind.can_trigger_capital_divergence(),
        fiscal_year: input.fiscal_year,
        territory_id: input.territory_id.clone(),
        policy_domain_code: input.policy_domain_code.clone(),
        contract_id: input.contract_id.clone(),
        cnpj_root_8: root8,
        source_name: src.to_owned(),
        evidence_ref: input.evidence_ref.clone(),
        metadata,
        created_at: now,
    })
}

async fn pg_list_fiscal_flow_edges<C: GenericClient + Sync>(
    client: &C,
    territory_id: &str,
    fiscal_year: Option<i64>,
    edge_kind: Option<FiscalEdgeKind>,
) -> StoreResult<Vec<FiscalFlowEdgeOut>> {
    let mut sql = format!(
        "SELECT id, source_node_type, source_node_id, target_node_type, target_node_id,
                edge_kind, weight_cents, fiscal_year::BIGINT, territory_id, policy_domain_code,
                contract_id, cnpj_root_8, source_name, evidence_ref, metadata_json, created_at
         FROM fiscal_flow_edges
         WHERE (territory_id = $1 OR territory_id IN ({PG_TERRITORY_SUBTREE_SQL}))"
    );
    let tid_owned = String::from(territory_id);
    let mut owned_i32: Option<i32> = None;
    let mut owned_kind: Option<String> = None;
    let mut idx = 2;
    if let Some(fy) = fiscal_year {
        owned_i32 = Some(i32::try_from(fy).map_err(|_| {
            StoreError::BadRequest(format!("fiscal_year fora de faixa: {fy}"))
        })?);
        sql.push_str(&format!(" AND fiscal_year = ${idx}"));
        idx += 1;
    }
    if let Some(k) = edge_kind {
        owned_kind = Some(String::from(k.as_str()));
        sql.push_str(&format!(" AND edge_kind = ${idx}"));
    }
    sql.push_str(" ORDER BY fiscal_year DESC, weight_cents DESC, id ASC");

    let mut params: Vec<&(dyn ToSql + Sync)> = vec![&tid_owned];
    if let Some(ref fy_v) = owned_i32 {
        params.push(fy_v);
    }
    if let Some(ref k_v) = owned_kind {
        params.push(k_v);
    }

    let rows = client
        .query(&sql, &params)
        .await
        .map_err(|e| pg_err("list_fiscal_flow_edges", e))?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let kind_raw: String = r.get(5);
        let kind = FiscalEdgeKind::parse_str(&kind_raw)?;
        let meta_raw: String = r.get(14);
        let metadata = serde_json::from_str::<Value>(&meta_raw).unwrap_or_else(|_| json!({}));
        out.push(FiscalFlowEdgeOut {
            id: r.get(0),
            source_node_type: r.get(1),
            source_node_id: r.get(2),
            target_node_type: r.get(3),
            target_node_id: r.get(4),
            edge_kind: kind,
            weight_cents: r.get(6),
            summable_for_totals: kind.can_sum_weight_cents(),
            can_trigger_divergence: kind.can_trigger_capital_divergence(),
            fiscal_year: r.get(7),
            territory_id: r.get(8),
            policy_domain_code: r.get(9),
            contract_id: r.get(10),
            cnpj_root_8: r.get(11),
            source_name: r.get(12),
            evidence_ref: r.get(13),
            metadata,
            created_at: r.get(15),
        });
    }
    Ok(out)
}
