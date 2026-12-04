#![forbid(unsafe_code)]

//! Rotas de Rastreabilidade do Capital (contratos PNCP, LOA, emendas parlamentares, alertas QSA)
//! e Sistema 3* (fila de silêncio de alto valor e vistorias presenciais).

use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use capiba_store::capital_repo::{
    ContractAuditOut, LoaExecutionOut, ParliamentaryAmendmentOut, QsaRiskAlertOut,
    RecordFieldAuditInput, evaluate_qsa_risk_alerts, get_loa_execution,
    get_silent_high_value_audit_queue_scoped, list_contracts_with_audit_scoped,
    list_parliamentary_amendments, record_s3star_field_audit,
};

use crate::dto::{
    AmendmentsQuery, AuditQueueQuery, ContractsQuery, FieldAuditReq, LedgerEventApiOut, LoaQuery,
    QsaAlertsQuery,
};
use crate::error::ApiResult;
use crate::state::{AppState, run_db};

pub async fn capital_contracts_handler(
    State(state): State<AppState>,
    Query(q): Query<ContractsQuery>,
) -> ApiResult<Json<Vec<ContractAuditOut>>> {
    let items = run_db(&state, move |conn| {
        let mut results = list_contracts_with_audit_scoped(
            conn,
            q.contractor_id.as_deref(),
            q.authority_unit_id.as_deref(),
            q.policy_domain_code.as_deref(),
            q.territory_id.as_deref(),
            q.divergence_only,
        )?;
        if results.is_empty()
            && let Some(ref tid) = q.territory_id
        {
            let mun_ancestor: Option<String> = conn
                .query_row(
                    "WITH RECURSIVE anc(id, parent_id, level) AS (
                        SELECT id, parent_id, level FROM territories WHERE id = ?1
                        UNION ALL
                        SELECT t.id, t.parent_id, t.level
                        FROM territories t
                        JOIN anc a ON t.id = a.parent_id
                    )
                    SELECT id FROM anc WHERE level = 'municipality' LIMIT 1",
                    [tid],
                    |r| r.get(0),
                )
                .ok();
            if let Some(ref mid) = mun_ancestor
                && mid != tid
            {
                results = list_contracts_with_audit_scoped(
                    conn,
                    q.contractor_id.as_deref(),
                    q.authority_unit_id.as_deref(),
                    q.policy_domain_code.as_deref(),
                    Some(mid.as_str()),
                    q.divergence_only,
                )?;
            }
        }
        Ok(results)
    })
    .await?;
    Ok(Json(items))
}

pub async fn capital_loa_handler(
    State(state): State<AppState>,
    Query(q): Query<LoaQuery>,
) -> ApiResult<Json<Vec<LoaExecutionOut>>> {
    let items = run_db(&state, move |conn| {
        get_loa_execution(
            conn,
            q.territory_id.as_deref(),
            q.policy_domain_code.as_deref(),
            q.fiscal_year,
        )
    })
    .await?;
    Ok(Json(items))
}

pub async fn capital_amendments_handler(
    State(state): State<AppState>,
    Query(q): Query<AmendmentsQuery>,
) -> ApiResult<Json<Vec<ParliamentaryAmendmentOut>>> {
    let items = run_db(&state, move |conn| {
        list_parliamentary_amendments(
            conn,
            q.territory_id.as_deref(),
            q.policy_domain_code.as_deref(),
            q.fiscal_year,
            q.limit,
        )
    })
    .await?;
    Ok(Json(items))
}

pub async fn capital_qsa_alerts_handler(
    State(state): State<AppState>,
    Query(q): Query<QsaAlertsQuery>,
) -> ApiResult<Json<Vec<QsaRiskAlertOut>>> {
    let items = run_db(&state, move |conn| {
        evaluate_qsa_risk_alerts(conn, q.territory_id.as_deref())
    })
    .await?;
    Ok(Json(items))
}

pub async fn audit_silent_queue_handler(
    State(state): State<AppState>,
    Query(q): Query<AuditQueueQuery>,
) -> ApiResult<Json<Vec<ContractAuditOut>>> {
    let limit = q.limit.clamp(1, 50);
    let items = run_db(&state, move |conn| {
        get_silent_high_value_audit_queue_scoped(conn, None, q.territory_id.as_deref(), limit)
    })
    .await?;
    Ok(Json(items))
}

pub async fn create_field_audit_handler(
    State(state): State<AppState>,
    Json(body): Json<FieldAuditReq>,
) -> ApiResult<(StatusCode, Json<LedgerEventApiOut>)> {
    let entry = run_db(&state, move |conn| {
        let (_id, entry) = record_s3star_field_audit(
            conn,
            &RecordFieldAuditInput {
                community_org_id: body.community_org_id,
                territory_id: body.territory_id,
                finding_status: body.finding_status,
                summary: body.summary,
                contract_id: body.contract_id,
                facility_id: body.facility_id,
                evidence_hash: body.evidence_hash,
            },
        )?;
        Ok(entry)
    })
    .await?;
    Ok((StatusCode::CREATED, Json(entry.into())))
}
