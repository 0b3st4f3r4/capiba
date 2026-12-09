#![forbid(unsafe_code)]

//! Signal queries, verifiable PQC dossier generation, and official dispatch packs (Axis F / Fala.BR).

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::HeaderMap;
use capiba_core::algedonia::{
    DualQuorumInput, SignalTargetSubjectKind, evaluate_anti_sabotage_dual_quorum,
};
use capiba_store::algedonia_repo::{CorroborationCountsOut, SignalDetailOut, SignalSummaryOut};
use capiba_store::capital_repo::{FiscalEdgeKind, FiscalFlowEdgeOut};
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::pqc::{HybridPublicKeyInfo, HybridSignatureEnvelope};
use capiba_store::reputation_repo::{SimilarSignalOut, StructuralLoadOut};
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::TopMandateOut;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};

use crate::dto::{ListSignalsQuery, SimilarQuery};
use crate::error::ApiResult;
use crate::routes::privacy::{
    PUBLIC_SMALL_CELL_SUPPRESSION_MESSAGE, load_suppression_context,
    load_suppression_contexts_batch, redact_signal_detail, redact_signal_summary,
    redact_similar_signal, should_redact_signal,
};
use crate::security::{
    authorize_operator_or_citizen_async, header_str, verify_operator_headers_async,
};
use crate::state::AppState;

pub(crate) const SUMULA_227_SUPPRESSION_MESSAGE: &str =
    "Sinal contra contratada ou concessionária em sigilo preventivo até atingir quórum dual ou divergência S3* verificada (Súmula 227 STJ).";

struct Sumula227Candidate {
    id: String,
    target_subject_kind: String,
    trust_tier: String,
    created_at: String,
    contract_id: Option<String>,
    concession_id: Option<String>,
    contractor_id: Option<String>,
    facility_id: Option<String>,
}

fn check_sumula227_candidate_db(
    db: &CivicSqlDb,
    cand: &Sumula227Candidate,
    suppress_contractor_pre_quorum: bool,
) -> StoreResult<bool> {
    let tier = cand.trust_tier.trim();
    if tier.eq_ignore_ascii_case("retracted")
        && (suppress_contractor_pre_quorum
            || SignalTargetSubjectKind::parse(&cand.target_subject_kind)
                .is_some_and(|k| k.is_contract_or_concession()))
    {
        return Ok(true);
    }
    let Some(subject_kind) = SignalTargetSubjectKind::parse(&cand.target_subject_kind) else {
        return Ok(false);
    };

    let mut has_s3_div = false;
    if let Some(ref cid) = cand.contract_id {
        let cnt = db
            .query_opt(
                "SELECT COUNT(*) FROM field_audits_s3star
                 WHERE contract_id = ?1
                   AND finding_status IN ('irregularity_found', 'access_denied')",
                &[SqlParam::from(cid.as_str())],
            )?
            .and_then(|r| r.get_i64(0).ok())
            .unwrap_or(0);
        if cnt > 0 {
            has_s3_div = true;
        }
    }
    if !has_s3_div && let Some(ref fid) = cand.facility_id {
        let cnt = db
            .query_opt(
                "SELECT COUNT(*) FROM field_audits_s3star
                 WHERE facility_id = ?1
                   AND finding_status IN ('irregularity_found', 'access_denied')",
                &[SqlParam::from(fid.as_str())],
            )?
            .and_then(|r| r.get_i64(0).ok())
            .unwrap_or(0);
        if cnt > 0 {
            has_s3_div = true;
        }
    }
    if !has_s3_div && let Some(ref conc_id) = cand.concession_id {
        let cnt = db
            .query_opt(
                "SELECT COUNT(*) FROM field_audits_s3star fa
                 JOIN public_contracts pc ON pc.id = fa.contract_id
                 JOIN regulated_concessions rc ON rc.contractor_id = pc.contractor_id
                 WHERE rc.id = ?1
                   AND fa.finding_status IN ('irregularity_found', 'access_denied')",
                &[SqlParam::from(conc_id.as_str())],
            )?
            .and_then(|r| r.get_i64(0).ok())
            .unwrap_or(0);
        if cnt > 0 {
            has_s3_div = true;
        }
    }
    if !has_s3_div && let Some(ref ctid) = cand.contractor_id {
        let cnt = db
            .query_opt(
                "SELECT COUNT(*) FROM field_audits_s3star fa
                 JOIN public_contracts pc ON pc.id = fa.contract_id
                 WHERE pc.contractor_id = ?1
                   AND fa.finding_status IN ('irregularity_found', 'access_denied')",
                &[SqlParam::from(ctid.as_str())],
            )?
            .and_then(|r| r.get_i64(0).ok())
            .unwrap_or(0);
        if cnt > 0 {
            has_s3_div = true;
        }
    }

    if !subject_kind.is_contract_or_concession() {
        if suppress_contractor_pre_quorum
            && !has_s3_div
            && matches!(
                tier,
                "logged" | "flagged_anomaly" | "mediated_institutional"
            )
        {
            return Ok(true);
        }
        return Ok(false);
    }

    let now = Utc::now();
    let elapsed_secs = DateTime::parse_from_rfc3339(&cand.created_at)
        .map(|dt| (now - dt.with_timezone(&Utc)).num_seconds().max(0))
        .unwrap_or(0);

    let is_continuous_or_concession =
        subject_kind == SignalTargetSubjectKind::ConcessionOperator
            || cand.concession_id.is_some()
            || if let Some(ref cid) = cand.contract_id {
                let meta_opt = db
                    .query_opt(
                        "SELECT metadata_json FROM public_contracts WHERE id = ?1",
                        &[SqlParam::from(cid.as_str())],
                    )?
                    .and_then(|r| r.get_opt_string(0).ok().flatten());
                let fac_cnt = db
                    .query_opt(
                        "SELECT COUNT(*) FROM contract_facilities WHERE contract_id = ?1",
                        &[SqlParam::from(cid.as_str())],
                    )?
                    .and_then(|r| r.get_i64(0).ok())
                    .unwrap_or(0);
                fac_cnt >= 2
                    || meta_opt.as_deref().is_some_and(|m| {
                        m.contains("\"continuous\":true")
                            || m.contains("\"continuous\": true")
                            || m.contains("\"is_continuous\":true")
                    })
            } else {
                false
            };

    let (distinct_nullifiers, distinct_locations) = if let Some(ref conc_id) = cand.concession_id {
        let k = db
            .query_opt(
                "SELECT COUNT(DISTINCT actor_key) FROM (
                    SELECT COALESCE(author_corroborate_nullifier, reporter_pseudonym_hash) AS actor_key
                    FROM algedonic_signals WHERE concession_id = ?1 AND trust_tier != 'retracted'
                    UNION
                    SELECT COALESCE(sc.action_nullifier, sc.corroborator_ref_hash) AS actor_key
                    FROM signal_corroborations sc
                    JOIN algedonic_signals s ON s.id = sc.signal_id
                    WHERE s.concession_id = ?1 AND s.trust_tier != 'retracted'
                )",
                &[SqlParam::from(conc_id.as_str())],
            )?
            .and_then(|r| r.get_i64(0).ok())
            .unwrap_or(0);
        let locs = db
            .query_opt(
                "SELECT COUNT(DISTINCT CASE WHEN facility_id IS NOT NULL THEN 'f:' || facility_id ELSE 't:' || territory_id END)
                 FROM algedonic_signals WHERE concession_id = ?1 AND trust_tier != 'retracted'",
                &[SqlParam::from(conc_id.as_str())],
            )?
            .and_then(|r| r.get_i64(0).ok())
            .unwrap_or(0);
        (k, locs)
    } else if let Some(ref cid) = cand.contract_id {
        let k = db
            .query_opt(
                "SELECT COUNT(DISTINCT actor_key) FROM (
                    SELECT COALESCE(author_corroborate_nullifier, reporter_pseudonym_hash) AS actor_key
                    FROM algedonic_signals WHERE contract_id = ?1 AND trust_tier != 'retracted'
                    UNION
                    SELECT COALESCE(sc.action_nullifier, sc.corroborator_ref_hash) AS actor_key
                    FROM signal_corroborations sc
                    JOIN algedonic_signals s ON s.id = sc.signal_id
                    WHERE s.contract_id = ?1 AND s.trust_tier != 'retracted'
                )",
                &[SqlParam::from(cid.as_str())],
            )?
            .and_then(|r| r.get_i64(0).ok())
            .unwrap_or(0);
        let locs = db
            .query_opt(
                "SELECT COUNT(DISTINCT CASE WHEN facility_id IS NOT NULL THEN 'f:' || facility_id ELSE 't:' || territory_id END)
                 FROM algedonic_signals WHERE contract_id = ?1 AND trust_tier != 'retracted'",
                &[SqlParam::from(cid.as_str())],
            )?
            .and_then(|r| r.get_i64(0).ok())
            .unwrap_or(0);
        (k, locs)
    } else if let Some(ref ctid) = cand.contractor_id {
        let k = db
            .query_opt(
                "SELECT COUNT(DISTINCT actor_key) FROM (
                    SELECT COALESCE(author_corroborate_nullifier, reporter_pseudonym_hash) AS actor_key
                    FROM algedonic_signals WHERE contractor_id = ?1 AND trust_tier != 'retracted'
                    UNION
                    SELECT COALESCE(sc.action_nullifier, sc.corroborator_ref_hash) AS actor_key
                    FROM signal_corroborations sc
                    JOIN algedonic_signals s ON s.id = sc.signal_id
                    WHERE s.contractor_id = ?1 AND s.trust_tier != 'retracted'
                )",
                &[SqlParam::from(ctid.as_str())],
            )?
            .and_then(|r| r.get_i64(0).ok())
            .unwrap_or(0);
        let locs = db
            .query_opt(
                "SELECT COUNT(DISTINCT CASE WHEN facility_id IS NOT NULL THEN 'f:' || facility_id ELSE 't:' || territory_id END)
                 FROM algedonic_signals WHERE contractor_id = ?1 AND trust_tier != 'retracted'",
                &[SqlParam::from(ctid.as_str())],
            )?
            .and_then(|r| r.get_i64(0).ok())
            .unwrap_or(0);
        (k, locs)
    } else {
        let k = db
            .query_opt(
                "SELECT COUNT(DISTINCT actor_key) FROM (
                    SELECT COALESCE(author_corroborate_nullifier, reporter_pseudonym_hash) AS actor_key
                    FROM algedonic_signals WHERE id = ?1 AND trust_tier != 'retracted'
                    UNION
                    SELECT COALESCE(action_nullifier, corroborator_ref_hash) AS actor_key
                    FROM signal_corroborations WHERE signal_id = ?1
                )",
                &[SqlParam::from(cand.id.as_str())],
            )?
            .and_then(|r| r.get_i64(0).ok())
            .unwrap_or(0);
        (k, 1)
    };

    let decision = evaluate_anti_sabotage_dual_quorum(DualQuorumInput {
        subject_kind,
        is_continuous_or_concession,
        distinct_nullifiers,
        distinct_locations,
        elapsed_window_secs: elapsed_secs,
        has_verified_s3star_divergence: has_s3_div,
    });
    Ok(decision.is_suppressed_for(subject_kind, tier))
}

async fn find_sumula227_suppressed_ids(
    state: &AppState,
    candidates: Vec<Sumula227Candidate>,
) -> StoreResult<HashSet<String>> {
    let relevant: Vec<Sumula227Candidate> = candidates
        .into_iter()
        .filter(|c| {
            SignalTargetSubjectKind::parse(&c.target_subject_kind)
                .is_some_and(|k| k.is_contract_or_concession())
        })
        .collect();
    if relevant.is_empty() {
        return Ok(HashSet::new());
    }
    let db = state.civic_sql_db()?;
    tokio::task::spawn_blocking(move || {
        let mut suppressed = HashSet::new();
        for cand in &relevant {
            if check_sumula227_candidate_db(&db, cand, false)? {
                suppressed.insert(cand.id.clone());
            }
        }
        Ok(suppressed)
    })
    .await
    .map_err(|e| StoreError::BadRequest(format!("Erro ao validar Súmula 227 STJ: {e}")))?
}

pub(crate) async fn find_sumula227_suppressed_ids_by_ids(
    state: &AppState,
    signal_ids: &[String],
    suppress_contractor_pre_quorum: bool,
) -> StoreResult<HashSet<String>> {
    if signal_ids.is_empty() {
        return Ok(HashSet::new());
    }
    let db = state.civic_sql_db()?;
    let ids = signal_ids.to_vec();
    tokio::task::spawn_blocking(move || -> StoreResult<HashSet<String>> {
        let mut suppressed = HashSet::new();
        for sid in ids {
            if let Some(row) = db.query_opt(
                "SELECT target_subject_kind, trust_tier, created_at, contract_id, concession_id, contractor_id, facility_id
                 FROM algedonic_signals WHERE id = ?1",
                &[SqlParam::from(sid.as_str())],
            )? {
                let cand = Sumula227Candidate {
                    id: sid.clone(),
                    target_subject_kind: row.get_string(0)?,
                    trust_tier: row.get_string(1)?,
                    created_at: row.get_string(2)?,
                    contract_id: row.get_opt_string(3)?,
                    concession_id: row.get_opt_string(4)?,
                    contractor_id: row.get_opt_string(5)?,
                    facility_id: row.get_opt_string(6)?,
                };
                if check_sumula227_candidate_db(&db, &cand, suppress_contractor_pre_quorum)? {
                    suppressed.insert(sid);
                }
            }
        }
        Ok(suppressed)
    })
    .await
    .map_err(|e| StoreError::BadRequest(format!("Erro ao filtrar Súmula 227: {e}")))?
}

async fn is_signal_sumula227_suppressed(
    state: &AppState,
    sig: &SignalSummaryOut,
) -> StoreResult<bool> {
    let cand = Sumula227Candidate {
        id: sig.id.clone(),
        target_subject_kind: sig.target_subject_kind.clone(),
        trust_tier: sig.trust_tier.clone(),
        created_at: sig.created_at.clone(),
        contract_id: sig.contract_id.clone(),
        concession_id: sig.concession_id.clone(),
        contractor_id: sig.contractor_id.clone(),
        facility_id: sig.facility_id.clone(),
    };
    let suppressed = find_sumula227_suppressed_ids(state, vec![cand]).await?;
    Ok(suppressed.contains(&sig.id))
}

fn redact_sumula227_signal_detail(detail: &mut SignalDetailOut) {
    detail.signal.summary = String::from(SUMULA_227_SUPPRESSION_MESSAGE);
    detail.signal.contract_id = None;
    detail.signal.contractor_id = None;
    detail.signal.contractor_cnpj = None;
    detail.signal.cnpj_root_8 = None;
    detail.signal.concession_id = None;
    detail.signal.facility_id = None;
    detail.signal.reporter_pep_declared = false;
    detail.signal.citizen_corroborations = 0;
    detail.signal.org_corroborations = 0;
    detail.signal.pep_corroborations = 0;
    detail.signal.pep_attestations = 0;
    detail.targets.clear();
    detail.events.clear();
    detail.corroborations = CorroborationCountsOut {
        citizens: 0,
        community_orgs: 0,
        total: 0,
        pep_citizens: 0,
    };
    detail.contest_quorum_count = 0;
    detail.confirm_quorum_count = 0;
    detail.pep_contest_attestations = 0;
    detail.pep_confirm_attestations = 0;
}

pub async fn list_signals_handler(
    State(state): State<AppState>,
    Query(q): Query<ListSignalsQuery>,
) -> ApiResult<(HeaderMap, Json<Vec<SignalSummaryOut>>)> {
    let limit = q.limit.unwrap_or(100).clamp(1, 200);
    let offset = if let Some(ref raw_cursor) = q.cursor {
        let trimmed = raw_cursor.trim();
        if trimmed.is_empty() {
            q.offset.unwrap_or(0)
        } else {
            trimmed.parse::<usize>().map_err(|_| {
                StoreError::BadRequest(String::from(
                    "cursor inválido: informe um deslocamento inteiro >= 0.",
                ))
            })?
        }
    } else {
        q.offset.unwrap_or(0)
    };
    let (mut items, mut total_count) = state
        .oltp
        .list_signals_page(
            q.territory_id.as_deref(),
            q.policy_domain_code.as_deref(),
            q.trust_tier.as_deref(),
            q.min_stage,
            limit,
            offset,
        )
        .await?;

    let cands: Vec<Sumula227Candidate> = items
        .iter()
        .map(|s| Sumula227Candidate {
            id: s.id.clone(),
            target_subject_kind: s.target_subject_kind.clone(),
            trust_tier: s.trust_tier.clone(),
            created_at: s.created_at.clone(),
            contract_id: s.contract_id.clone(),
            concession_id: s.concession_id.clone(),
            contractor_id: s.contractor_id.clone(),
            facility_id: s.facility_id.clone(),
        })
        .collect();
    let sumula_suppressed = find_sumula227_suppressed_ids(&state, cands).await?;
    if !sumula_suppressed.is_empty() {
        let before = items.len();
        items.retain(|s| !sumula_suppressed.contains(&s.id));
        let removed = i64::try_from(before.saturating_sub(items.len())).unwrap_or(0);
        total_count = total_count.saturating_sub(removed);
    }

    let (supp_contexts, _) = load_suppression_contexts_batch(
        &state,
        items.iter().map(|s| s.territory_id.clone()),
        std::iter::empty(),
    )
    .await?;
    for sig in &mut items {
        if let Some(ctx) = supp_contexts.get(&sig.territory_id) {
            redact_signal_summary(sig, ctx, false);
        }
    }

    let mut headers = HeaderMap::new();
    let total_usize = usize::try_from(total_count.max(0)).unwrap_or(usize::MAX);
    if let Ok(v) = axum::http::HeaderValue::from_str(&total_count.to_string()) {
        headers.insert("x-capiba-total-count", v);
    }
    if let Ok(v) = axum::http::HeaderValue::from_str(&limit.to_string()) {
        headers.insert("x-capiba-limit", v);
    }
    if let Ok(v) = axum::http::HeaderValue::from_str(&offset.to_string()) {
        headers.insert("x-capiba-offset", v);
    }
    let next_off = offset.saturating_add(items.len());
    if next_off < total_usize
        && let Ok(v) = axum::http::HeaderValue::from_str(&next_off.to_string())
    {
        headers.insert("x-capiba-next-cursor", v);
    }

    Ok((headers, Json(items)))
}

pub async fn similar_signals_handler(
    State(state): State<AppState>,
    Query(q): Query<SimilarQuery>,
) -> ApiResult<Json<Vec<SimilarSignalOut>>> {
    let limit = q.limit.clamp(1, 20);
    let mut items = state
        .oltp
        .find_similar_open_signals(
            &q.territory_id,
            q.policy_domain_code.as_deref(),
            q.facility_id.as_deref(),
            limit,
        )
        .await?;
    if !items.is_empty() {
        let ids: Vec<String> = items.iter().map(|s| s.id.clone()).collect();
        let sumula_suppressed = find_sumula227_suppressed_ids_by_ids(&state, &ids, false).await?;
        if !sumula_suppressed.is_empty() {
            items.retain(|s| !sumula_suppressed.contains(&s.id));
        }
    }
    let (supp_contexts, embargoed_ids) = load_suppression_contexts_batch(
        &state,
        items.iter().map(|s| s.territory_id.clone()),
        items.iter().map(|s| s.id.clone()),
    )
    .await?;
    for sig in &mut items {
        if let Some(ctx) = supp_contexts.get(&sig.territory_id) {
            redact_similar_signal(sig, ctx, embargoed_ids.contains(&sig.id));
        }
    }
    Ok(Json(items))
}

pub async fn get_signal_detail_handler(
    State(state): State<AppState>,
    AxumPath(signal_id): AxumPath<String>,
) -> ApiResult<(HeaderMap, Json<SignalDetailOut>)> {
    let mut detail = state.oltp.get_signal_detail(&signal_id).await?;
    let ctx = load_suppression_context(&state, &detail.signal.territory_id).await?;
    let protected = redact_signal_detail(&mut detail, &ctx);
    let sumula_protected = is_signal_sumula227_suppressed(&state, &detail.signal).await?;
    if sumula_protected {
        redact_sumula227_signal_detail(&mut detail);
    }
    let mut headers = HeaderMap::new();
    headers.insert(
        "x-capiba-small-cell-protected",
        axum::http::HeaderValue::from_static(if protected { "1" } else { "0" }),
    );
    headers.insert(
        "x-capiba-sumula227-protected",
        axum::http::HeaderValue::from_static(if sumula_protected { "1" } else { "0" }),
    );
    Ok((headers, Json(detail)))
}

pub async fn issue_dossier_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(signal_id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let nonce = header_str(&headers, "x-capiba-nonce");
    let msg = format!(
        "capiba:dossier:v1|{}|{}",
        signal_id,
        nonce.as_deref().unwrap_or("")
    );
    let is_operator = verify_operator_headers_async(
        &state,
        &headers,
        nonce.as_deref(),
        None,
        "dossier",
        msg.as_bytes(),
    )
    .await?
    .is_some();
    if !is_operator {
        authorize_operator_or_citizen_async(
            &state,
            &headers,
            false,
            nonce.as_deref(),
            None,
            "dossier",
            msg.as_bytes(),
        )
        .await?;
    }
    let detail = state.oltp.get_signal_detail(&signal_id).await?;
    let supp_ctx = load_suppression_context(&state, &detail.signal.territory_id).await?;
    let small_cell_redacted = should_redact_signal(&supp_ctx, &detail.signal.embargo_status);
    let sumula_suppressed = is_signal_sumula227_suppressed(&state, &detail.signal).await?;
    let is_retracted = detail.signal.trust_tier.trim().eq_ignore_ascii_case("retracted");
    if (small_cell_redacted || sumula_suppressed || is_retracted) && !is_operator {
        let msg_text = if sumula_suppressed {
            SUMULA_227_SUPPRESSION_MESSAGE
        } else {
            PUBLIC_SMALL_CELL_SUPPRESSION_MESSAGE
        };
        return Err(StoreError::Auth {
            status: 403,
            message: String::from(msg_text),
        }
        .into());
    }
    let dossier = state
        .oltp
        .generate_verifiable_dossier(&signal_id, Some(Arc::clone(&state.keypair)))
        .await?;
    Ok(Json(dossier))
}

pub(super) fn format_ppm_pct(ppm: Option<i64>) -> String {
    match ppm {
        Some(v) => format!("{}.{}% ({v} ppm)", v / 10_000, (v.abs() % 10_000) / 1_000),
        None => String::from("N/D"),
    }
}

pub(super) fn format_anti_scapegoat_framing(load: &StructuralLoadOut) -> String {
    let v_struct_str = format_ppm_pct(load.v_struct_ppm);
    let v_op_str = format_ppm_pct(load.v_op_ppm);
    let diagnosis = match load.framing.as_str() {
        "structural_scarcity" => {
            "Escassez estrutural / subfinanciamento (`v_struct >= v_op`): a falha decorre de subdimensionamento orçamentário/rede (LOA, equipes e equipamentos), vedada a responsabilização simplista de servidores da ponta (cláusula anti-bode-expiatório)."
        }
        "operational_gap" => {
            "Déficit operacional/gerencial (`v_op > v_struct`): há dotação e capacidade estrutural mapeadas, porém baixa execução ou omissão administrativa na ponta gestora."
        }
        "balanced" => {
            "Carga equilibrada (`v_struct` e `v_op` abaixo do limiar crítico): a recorrência demanda apuração objetiva de SLA e resposta institucional."
        }
        _ => {
            "Carga estrutural em apuração (`framing = unknown`): dados completos de rede/LOA ainda em consolidação sem imputação arbitrária."
        }
    };
    format!(
        "- **Enquadramento Anti-Bode-Expiatório**: `{}` — {}  \n\
         - **Indicadores**: `v_struct` = {} | `v_op` = {} | Nível: {} (`{}`)  \n\
         - **Síntese Técnica**: {}",
        load.framing, diagnosis, v_struct_str, v_op_str, load.label, load.level, load.explanation
    )
}

pub(super) fn format_top_legislators_section(top: &[TopMandateOut]) -> String {
    if top.is_empty() {
        return String::from(
            "- **Dados TSE Pendentes**: Votações nominais do TSE ainda não foram ingeridas para este território (`top_legislators = []`; sem atribuição sintética — execute `sync-tse-dump` ou consulte o Portal de Dados Abertos do TSE).",
        );
    }
    top.iter()
        .enumerate()
        .map(|(idx, m)| {
            let party = m.party_acronym.as_deref().unwrap_or("S/PARTIDO");
            let share = format_ppm_pct(Some(m.vote_share_ppm));
            format!(
                "{}. **{}** ({}) — {} | Território: {} | Eleição {} | {} votos nominais ({}) | Fonte: {}",
                idx + 1,
                m.holder_name,
                party,
                m.role_title,
                m.territory_name,
                m.election_year,
                m.nominal_votes,
                share,
                m.source_name
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_legal_packs(
    detail: &SignalDetailOut,
    load: &StructuralLoadOut,
    top_legislators: &[TopMandateOut],
    target_names: &[String],
    judicial_names: &[String],
    ledger_seq: i64,
    ledger_hash: &str,
    digest_hex: &str,
    pk_info: &HybridPublicKeyInfo,
    sig_env: &HybridSignatureEnvelope,
) -> Value {
    let territory_label = detail
        .signal
        .territory_name
        .as_deref()
        .unwrap_or(&detail.signal.territory_id);
    let framing_block = format_anti_scapegoat_framing(load);
    let legislators_block = format_top_legislators_section(top_legislators);
    let targets_block = if target_names.is_empty() {
        String::from("- (Nenhum destinatário administrativo direto listado)")
    } else {
        target_names
            .iter()
            .map(|n| format!("- {n}"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let judicial_block = if judicial_names.is_empty() {
        String::from("- (Sem foro judicial de referência listado)")
    } else {
        judicial_names
            .iter()
            .map(|n| format!("- {n}"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let attestation_block = format!(
        "## Lastro Criptográfico e Corroboração Comunitária (Zero PII)\n\
         - **Protocolo / Sinal**: `{}` (`{}`)  \n\
         - **Corroborações**: {} total ({} cidadãos independentes, {} organizações comunitárias)  \n\
         - **Audit Ledger SHA-256**: seq `{}` | `entry_hash` = `{}`  \n\
         - **Resumo SHA-256 do Ofício**: `{}`  \n\
         - **Assinatura PQC Híbrida (`{}`)**: `fingerprint` = `{}`  \n\
         - **Envelope Combinado**: `{}`",
        detail.signal.protocol_code,
        detail.signal.id,
        detail.corroborations.total,
        detail.corroborations.citizens,
        detail.corroborations.community_orgs,
        ledger_seq,
        ledger_hash,
        digest_hex,
        pk_info.signature_scheme,
        pk_info.key_fingerprint_sha256,
        sig_env.combined_signature_hex,
    );

    let falabr_lai_markdown = format!(
        "# PEDIDO DE ACESSO À INFORMAÇÃO (LAI) & MANIFESTAÇÃO FALA.BR / CGU\n\n\
         **Canal Oficial**: https://falabr.cgu.gov.br/  \n\
         **Base Legal**: Art. 5º, XXXIII e Art. 37 da CF/88; Lei nº 12.527/2011 (LAI, arts. 10–11, prazo 20 dias).  \n\
         **Território**: {territory_label} (`{}`) | **Macrocampo LOA**: `{}` | **Gravidade**: {}/5\n\n\
         ## Objeto do Pedido (Zero PII)\n\
         {}\n\n\
         ## Quesitos Objetivos à Administração\n\
         1. Informar dotação autorizada, empenhada e paga na LOA vigente vinculada ao equipamento/política afetada.\n\
         2. Apresentar plano de recomposição ou cronograma de atendimento com responsável formal e prazo.\n\n\
         ## Diagnóstico Estrutural (`v_struct` vs `v_op`)\n\
         {framing_block}\n\n\
         ## Destinatários Competentes\n\
         {targets_block}\n\n\
         {attestation_block}\n",
        detail.signal.territory_id,
        detail.signal.policy_domain_code,
        detail.signal.severity,
        detail.signal.summary,
    );

    let mp_tce_defensoria_markdown = format!(
        "# REPRESENTAÇÃO AO MINISTÉRIO PÚBLICO, TRIBUNAL DE CONTAS E DEFENSORIA PÚBLICA\n\n\
         **Base Legal**: Arts. 70–71, 127, 129 e 134 da CF/88; Lei nº 7.347/1985 (ACP); Lei nº 8.069/1990 (ECA, quando aplicável).  \n\
         **Território**: {territory_label} (`{}`) | **Estágio**: {} | **Confiança**: `{}`\n\n\
         ## Fatos Sanitizados e Evidência Corroborada\n\
         {}\n\n\
         ## Enquadramento Estrutural vs Operacional (`v_struct` vs `v_op`)\n\
         {framing_block}\n\n\
         ## Órgãos Acionados & Foros de Referência\n\
         ### Destinatários Administrativos e de Controle\n\
         {targets_block}\n\n\
         ### Referências Judiciais / Garantidores\n\
         {judicial_block}\n\n\
         {attestation_block}\n",
        detail.signal.territory_id,
        detail.signal.current_escalation_stage,
        detail.signal.trust_tier,
        detail.signal.summary,
    );

    let acao_popular_minuta_markdown = format!(
        "# MINUTA DE AÇÃO POPULAR / LITÍGIO ESTRATÉGICO CÍVICO\n\n\
         **Fundamento Constitucional**: Art. 5º, LXXIII da CF/88 e Lei nº 4.717/1965 (Ação Popular) / Lei nº 7.347/1985.  \n\
         **Território**: {territory_label} (`{}`) | **Macrocampo LOA**: `{}`\n\n\
         ## 1. Dos Fatos e da Relevância Coletiva (Zero PII)\n\
         {}\n\n\
         ## 2. Da Prova de Lesividade / Omissão Estrutural (`v_struct` vs `v_op`)\n\
         {framing_block}\n\n\
         ## 3. Dos Requerimentos Preliminares\n\
         - Juntada integral da execução orçamentária (LOA) e contratos vinculados.\n\
         - Adoção de medidas estruturais corretivas sem punição indevida de agentes sem meios materiais.\n\n\
         {attestation_block}\n",
        detail.signal.territory_id,
        detail.signal.policy_domain_code,
        detail.signal.summary,
    );

    let top_legislators_notice_markdown = format!(
        "# NOTIFICAÇÃO CÍVICA AOS PARLAMENTARES MAIS VOTADOS NO TERRITÓRIO (TOP-3 TSE)\n\n\
         **Território**: {territory_label} (`{}`) | **Macrocampo LOA**: `{}` | **Gravidade**: {}/5\n\n\
         ## 1. Demanda Territorial Corroborada\n\
         {}\n\n\
         ## 2. Parlamentares Identificados no Território (Base TSE)\n\
         {legislators_block}\n\n\
         ## 3. Cobrança Orçamentária e Fiscalização (`v_struct` vs `v_op`)\n\
         {framing_block}\n\n\
         Solicita-se atuação legislativa (requerimento de informações, audiência pública e direcionamento de emendas/LOA) compatível com a natureza estrutural ou operacional diagnosticada.\n\n\
         {attestation_block}\n",
        detail.signal.territory_id,
        detail.signal.policy_domain_code,
        detail.signal.severity,
        detail.signal.summary,
    );

    json!({
        "falabr_lai_markdown": falabr_lai_markdown,
        "mp_tce_defensoria_markdown": mp_tce_defensoria_markdown,
        "acao_popular_minuta_markdown": acao_popular_minuta_markdown,
        "top_legislators_notice_markdown": top_legislators_notice_markdown,
    })
}

/// Generates a dispatch-ready official protocol pack (Axis F): grounded formal notice +
/// validated official channels (.gov.br/.mp.br/.leg.br/.tc.br) + post-quantum
/// `ed25519+ml-dsa-65` signature + 1-touch legal packs with anti-scapegoat framing
/// (`v_struct` vs `v_op`) and TSE Top-3 legislators.
pub async fn signal_dispatch_pack_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(signal_id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let ctx = state.oltp.get_signal_dispatch_context(&signal_id).await?;
    let supp_ctx = load_suppression_context(&state, &ctx.detail.signal.territory_id).await?;
    let small_cell_redacted = should_redact_signal(&supp_ctx, &ctx.detail.signal.embargo_status);
    let sumula_suppressed = is_signal_sumula227_suppressed(&state, &ctx.detail.signal).await?;
    if small_cell_redacted || sumula_suppressed {
        let nonce = header_str(&headers, "x-capiba-nonce");
        let msg = format!(
            "capiba:dispatch-pack:v1|{}|{}",
            signal_id,
            nonce.as_deref().unwrap_or("")
        );
        let is_operator = verify_operator_headers_async(
            &state,
            &headers,
            nonce.as_deref(),
            None,
            "dispatch-pack",
            msg.as_bytes(),
        )
        .await?
        .is_some();
        if !is_operator {
            let msg_text = if sumula_suppressed {
                SUMULA_227_SUPPRESSION_MESSAGE
            } else {
                PUBLIC_SMALL_CELL_SUPPRESSION_MESSAGE
            };
            return Err(StoreError::Auth {
                status: 403,
                message: String::from(msg_text),
            }
            .into());
        }
    }
    let detail = ctx.detail;
    let structural_load = ctx.structural_load;
    let top_legislators = ctx.top_legislators;

    let mut direct_targets = Vec::new();
    let mut judicial_refs = Vec::new();
    let mut diario_urls: BTreeSet<String> = BTreeSet::new();

    for t in &detail.targets {
        let channels = ctx
            .authority_channels
            .get(&t.authority_unit_id)
            .cloned()
            .unwrap_or_else(|| json!({}));
        if let Some(u) = channels.get("diario_oficial_url").and_then(Value::as_str) {
            let clean = u.trim();
            if !clean.is_empty() {
                diario_urls.insert(clean.to_owned());
            }
        }
        if let Some(arr) = channels
            .get("diario_oficial_urls_oficiais")
            .and_then(Value::as_array)
        {
            for item_url in arr {
                if let Some(u) = item_url.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    diario_urls.insert(u.to_owned());
                }
            }
        }
        let item = json!({
            "authority_unit_id": t.authority_unit_id,
            "authority_name": t.authority_name,
            "raci_role": t.raci_role,
            "activation_stage": t.activation_stage,
            "status": t.status,
            "official_channels": channels,
        });
        if t.status == "reference_only" {
            judicial_refs.push(item);
        } else {
            direct_targets.push(item);
        }
    }

    let mun_id_opt = state
        .oltp
        .resolve_municipality_info(&detail.signal.territory_id)
        .await?
        .map(|info| info.municipality_id);
    let mut scope_tids = vec![detail.signal.territory_id.clone()];
    if let Some(ref mid) = mun_id_opt
        && mid != &detail.signal.territory_id
    {
        scope_tids.push(mid.clone());
    }
    let mut deterministic_edges: Vec<FiscalFlowEdgeOut> = Vec::new();
    let mut seen_edge_ids: HashSet<String> = HashSet::new();
    for tid in &scope_tids {
        let edges = state
            .oltp
            .list_fiscal_flow_edges(tid, None, Some(FiscalEdgeKind::DeterministicKey))
            .await?;
        for edge in edges {
            // Defense-in-depth: strictly allow DeterministicKey (never OpaqueGap or FungiblePool).
            if edge.edge_kind == FiscalEdgeKind::DeterministicKey && seen_edge_ids.insert(edge.id.clone())
            {
                deterministic_edges.push(edge);
            }
        }
    }
    let deterministic_key_total_cents: i128 = deterministic_edges
        .iter()
        .map(|e| i128::from(e.weight_cents.max(0)))
        .sum();

    let db = state.civic_sql_db()?;
    let scope_tids_for_db = scope_tids.clone();
    let (s2id_disasters, diario_indicators, ctx_provenance) =
        tokio::task::spawn_blocking(move || -> StoreResult<(Vec<Value>, Vec<Value>, Vec<Value>)> {
            let mut s2id_out = Vec::new();
            let mut diario_out = Vec::new();
            let mut prov_out = Vec::new();
            let mut seen_ind = HashSet::new();
            let mut seen_prov = HashSet::new();

            for tid in &scope_tids_for_db {
                let s2id_rows = db.query_rows(
                    "SELECT metric_key, metric_value_x10000, unit, reference_year, source_name
                     FROM territory_indicators
                     WHERE territory_id = ?1 AND metric_key LIKE 's2id_%'
                     ORDER BY reference_year DESC, metric_key ASC LIMIT 20",
                    &[SqlParam::from(tid.as_str())],
                )?;
                for r in s2id_rows {
                    let mk = r.get_string(0)?;
                    let yr = r.get_i64(3)?;
                    if seen_ind.insert((tid.clone(), mk.clone(), yr)) {
                        s2id_out.push(json!({
                            "territory_id": tid,
                            "metric_key": mk,
                            "metric_value_x10000": r.get_i64(1)?,
                            "unit": r.get_string(2)?,
                            "reference_year": yr,
                            "source_name": r.get_string(4)?,
                            "non_causal": true,
                        }));
                    }
                }

                let qd_rows = db.query_rows(
                    "SELECT metric_key, metric_value_x10000, unit, reference_year, source_name
                     FROM territory_indicators
                     WHERE territory_id = ?1 AND metric_key LIKE 'querido_diario_%'
                     ORDER BY reference_year DESC, metric_key ASC LIMIT 10",
                    &[SqlParam::from(tid.as_str())],
                )?;
                for r in qd_rows {
                    let mk = r.get_string(0)?;
                    let yr = r.get_i64(3)?;
                    if seen_ind.insert((tid.clone(), mk.clone(), yr)) {
                        diario_out.push(json!({
                            "territory_id": tid,
                            "metric_key": mk,
                            "metric_value_x10000": r.get_i64(1)?,
                            "unit": r.get_string(2)?,
                            "reference_year": yr,
                            "source_name": r.get_string(4)?,
                            "non_causal": true,
                        }));
                    }
                }

                let prov_rows = db.query_rows(
                    "SELECT source_code, source_label, status, reference_year, detail
                     FROM territory_data_provenance
                     WHERE territory_id = ?1
                       AND source_code IN ('s2id_atlas_desastres', 'querido_diario_municipios', 'querido_diario_gazettes')
                     ORDER BY reference_year DESC, source_code ASC",
                    &[SqlParam::from(tid.as_str())],
                )?;
                for r in prov_rows {
                    let sc = r.get_string(0)?;
                    let yr = r.get_opt_i64(3)?;
                    if seen_prov.insert((tid.clone(), sc.clone(), yr)) {
                        prov_out.push(json!({
                            "territory_id": tid,
                            "source_code": sc,
                            "source_label": r.get_string(1)?,
                            "status": r.get_string(2)?,
                            "reference_year": yr,
                            "detail": r.get_string(4)?,
                            "non_causal": true,
                        }));
                    }
                }
            }
            Ok((s2id_out, diario_out, prov_out))
        })
        .await
        .map_err(|e| StoreError::BadRequest(format!("Erro ao carregar contexto territorial: {e}")))??;

    let contextual_evidence_pack = json!({
        "territory_id": detail.signal.territory_id,
        "municipality_id": mun_id_opt,
        "causal_attribution": false,
        "non_causal": true,
        "epistemic_classification": "non_causal_contextual_evidence",
        "epistemic_label": "Contexto territorial não-causal (S2iD/Diários) e apenas arestas DeterministicKey; jamais atribui fontes fungíveis ou transferências opacas.",
        "allowed_edge_kind": "DeterministicKey",
        "excluded_edge_kinds": ["OpaqueGap", "FungiblePool", "StructuralAffiliation"],
        "deterministic_key_edges_count": deterministic_edges.len(),
        "deterministic_key_total_cents": deterministic_key_total_cents,
        "deterministic_key_edges": deterministic_edges,
        "territorial_context": {
            "non_causal": true,
            "s2id_disasters": s2id_disasters,
            "diarios": {
                "indicators": diario_indicators,
                "official_urls": diario_urls.into_iter().collect::<Vec<_>>(),
            },
            "provenance": ctx_provenance,
        },
    });

    let target_names: Vec<String> = direct_targets
        .iter()
        .filter_map(|v| {
            v.get("authority_name")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect();
    let judicial_names: Vec<String> = judicial_refs
        .iter()
        .filter_map(|v| {
            v.get("authority_name")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect();
    let notice_markdown = format!(
        "# OFÍCIO CÍVICO ALGEDÔNICO — PROTOCOLO CAPIBA\n\n\
         **ID do Sinal**: `{}`  \n\
         **Território**: {} (`{}`)  \n\
         **Macrocampo LOA**: `{}` | **Natureza**: `{}` | **Gravidade**: {}/5  \n\
         **Estágio Atual**: {} | **Nível de Confiança**: `{}` ({} corroborações)  \n\
         **Fundamentação Legal**: Art. 37 e Art. 227 da CF/88; Lei nº 12.527/2011 (LAI); Lei nº 8.069/1990 (ECA).\n\n\
         ## Síntese Sanitizada (Zero PII)\n{}\n\n\
         ## Destinatários Competentes (Matriz 3D)\n{}\n\n\
         ## Canal Federal Subsidiário\n- Fala.BR / CGU: https://falabr.cgu.gov.br/\n",
        detail.signal.id,
        detail
            .signal
            .territory_name
            .as_deref()
            .unwrap_or(&detail.signal.territory_id),
        detail.signal.territory_id,
        detail.signal.policy_domain_code,
        detail.signal.demand_nature,
        detail.signal.severity,
        detail.signal.current_escalation_stage,
        detail.signal.trust_tier,
        detail.corroborations.total,
        detail.signal.summary,
        target_names
            .iter()
            .map(|n| format!("- {n}"))
            .collect::<Vec<_>>()
            .join("\n"),
    );

    let digest_hex = hex::encode(capiba_core::sha256::sha256(notice_markdown.as_bytes()));
    let sig_env = state.keypair.sign(digest_hex.as_bytes())?;
    let pk_info = state.keypair.public_key_info();
    let legal_packs = build_legal_packs(
        &detail,
        &structural_load,
        &top_legislators,
        &target_names,
        &judicial_names,
        ctx.ledger_seq,
        &ctx.ledger_hash,
        &digest_hex,
        &pk_info,
        &sig_env,
    );

    Ok(Json(json!({
        "signal_id": detail.signal.id,
        "territory_id": detail.signal.territory_id,
        "territory_name": detail.signal.territory_name,
        "falabr_url": "https://falabr.cgu.gov.br/",
        "direct_dispatch_targets": direct_targets,
        "reference_only_judicial_targets": judicial_refs,
        "oficio_markdown": notice_markdown,
        "payload_sha256": digest_hex,
        "signature_scheme": pk_info.signature_scheme,
        "public_key_fingerprint": pk_info.key_fingerprint_sha256,
        "signature_hex": sig_env.combined_signature_hex,
        "signature_envelope": sig_env,
        "structural_load": structural_load,
        "top_legislators": top_legislators,
        "legal_packs": legal_packs,
        "contextual_evidence_pack": contextual_evidence_pack,
        "generated_at": utc_now_iso(),
    })))
}
