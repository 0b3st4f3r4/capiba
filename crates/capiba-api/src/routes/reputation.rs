#![forbid(unsafe_code)]

//! 4D Anti-Shadow Reputation Engine and Official Outcomes & Transparency Index routes.

use std::collections::{BTreeMap, BTreeSet};

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::HeaderMap;
use capiba_core::capital::{
    RegulatoryInertiaInput, compute_regulatory_inertia_metrics_with_params,
};
use capiba_core::policy_params::CapitalPolicyParams;
use capiba_core::participatory::{
    FieldProtocolSafetyAudit, MacroRegionCode, ParticipatoryEvaluationReport,
    ParticipatorySessionRecord, ParticipatoryWave, StopTheLineReason,
    evaluate_participatory_validation,
};
use capiba_stoch::disclosure::{BindingAxisTag, Level1Cue, RegimeTag};
use capiba_stoch::math::CoddValue;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::reputation_repo::{
    ReputationProfileOut, ReputationRankingItemOut, compute_level1_cue_from_profile,
};
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::dto::RankingQuery;
use crate::error::ApiResult;
use crate::routes::privacy::{
    PUBLIC_SMALL_CELL_SUPPRESSION_MESSAGE, is_signal_embargoed, load_suppression_contexts_batch,
    truncate_created_at_to_month_window,
};
use crate::routes::signals::find_sumula227_suppressed_ids_by_ids;
use crate::routes::territories::compute_intersectional_equity_json_db;
use crate::security::{
    authorize_operator_or_citizen_async, has_operator_headers, header_str,
    verify_operator_headers_async,
};
use crate::state::AppState;

fn build_level1_disclosure(profile: &ReputationProfileOut) -> Value {
    let oi = profile.official_outcome_index.as_ref();
    let vital_alert = oi.is_some_and(|o| o.critical_vital_alert);
    let opacity_alert = oi.is_some_and(|o| o.opacity_alert);
    let blind_spot_warning = oi
        .and_then(|o| o.epistemic_blind_spot.as_ref())
        .is_some_and(|b| b.warning);

    let cue = compute_level1_cue_from_profile(&profile.reputation, oi);

    let (regime, regime_label) = match cue.regime {
        RegimeTag::AlgedonicHalt => (
            "algedonic_halt",
            "Parada Algedônica (Violação de Piso Vital / Canal)",
        ),
        RegimeTag::InwardAction => (
            "inward_action",
            match cue.binding_axis {
                BindingAxisTag::Vital => "Ação Interna de Recuperação (Piso Vital / Indicadores)",
                BindingAxisTag::Epistemic => {
                    "Ação Interna de Recuperação (Cobertura / Opacidade Epistêmica)"
                }
                BindingAxisTag::Governance => "Ação Interna de Recuperação (Governança / Execução)",
                BindingAxisTag::None => "Ação Interna de Recuperação (Gargalo Multieixo)",
            },
        ),
        RegimeTag::ReversibleFractionalProbe => {
            ("reversible_fractional_probe", "Sondagem Reversível (Em Alerta)")
        }
        RegimeTag::Quarantine => ("quarantine", "Quarentena Epistêmica (Dados Insuficientes)"),
        RegimeTag::BufferedAction => ("buffered_action", "Operação Amortecida (Regular)"),
        RegimeTag::NoAction => ("no_action", "Sem Ocorrências Registradas"),
    };

    let binding_axis = match cue.binding_axis {
        BindingAxisTag::Vital => "vital",
        BindingAxisTag::Governance => "governance",
        BindingAxisTag::Epistemic => "epistemic",
        BindingAxisTag::None => "none",
    };

    let codd_coverage_label = if profile.reputation.response_integrity_ppm.is_none()
        && profile.reputation.eligible_signals > 0
    {
        String::from(
            "Integridade de resposta A-mark (sem respostas oficiais ainda; nunca imputado 100%)",
        )
    } else if let Some(o) = oi {
        format!(
            "{} fonte(s) ingerida(s) · {} omissão(ões) verificada(s) · {} zero(s) medido(s) · {} inaplicável(is)",
            o.ingested_sources,
            o.entity_omissions_verified,
            o.measured_zero_sources,
            o.inapplicable_sources
        )
    } else if profile.reputation.verdict == "insufficient_data" {
        String::from("Quórum mínimo em formação (A-mark: dados insuficientes sem penalidade)")
    } else {
        String::from("Cobertura observável verificada (sem lacuna Codd crítica)")
    };

    json!({
        "regime": regime,
        "regime_label": regime_label,
        "binding_axis": binding_axis,
        "vital_alert": vital_alert,
        "opacity_alert": opacity_alert,
        "codd_coverage_label": codd_coverage_label,
        "structural_framing": profile.structural_load.framing,
        "blind_spot_warning": blind_spot_warning,
        "olc_calibrated": oi.map(|o| o.olc_calibrated),
        "binding_axis_inconclusive": oi.map(|o| o.binding_axis_inconclusive),
        "packed_byte": cue.pack(),
        "bits_per_cue": 8,
        // P2-DOC (DEC-160): certifies synchronous packet width (8 bits <= 10 bits/s at <= 1 cue/s),
        // not global HTTP request throughput.
        "within_10bps_ceiling": Level1Cue::within_throughput_ceiling(1),
    })
}

pub async fn reputation_rankings_handler(
    State(state): State<AppState>,
    Query(q): Query<RankingQuery>,
) -> ApiResult<Json<Vec<ReputationRankingItemOut>>> {
    let limit = q.limit.clamp(1, 100);
    let items = state
        .oltp
        .list_reputation_rankings(
            &q.entity_type,
            q.q.as_deref(),
            q.territory_id.as_deref(),
            limit,
            None,
            q.mandate_status.as_deref(),
        )
        .await?;
    Ok(Json(items))
}

#[derive(Deserialize, Default)]
pub struct RegulatoryInertiaQuery {
    pub authority_id: Option<String>,
    pub territory_id: Option<String>,
}

fn codd_status_and_ppm(v: CoddValue) -> (&'static str, Option<i64>) {
    match v {
        CoddValue::Known(p) => ("known", Some(p)),
        CoddValue::ApplicableUnknown => ("applicable_unknown", None),
        CoddValue::Inapplicable => ("inapplicable", None),
        CoddValue::NotAskable => ("not_askable", None),
    }
}

fn compute_regulatory_inertia_json_db(
    db: &CivicSqlDb,
    authority_id: Option<&str>,
    territory_id: Option<&str>,
    capital_params: &CapitalPolicyParams,
    policy_epoch: u64,
) -> StoreResult<Value> {
    let mut regulator_ids: BTreeSet<String> = BTreeSet::new();
    let mut covered_territories: BTreeSet<String> = BTreeSet::new();
    let mut is_regulatory_authority = false;

    if let Some(aid) = authority_id.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(row) = db.query_opt(
            "SELECT unit_kind FROM authority_units WHERE id = ?1",
            &[SqlParam::from(aid)],
        )? {
            let uk = row.get_string(0)?;
            is_regulatory_authority = uk == "regulatory_agency";
            regulator_ids.insert(aid.to_owned());
        } else {
            return Err(StoreError::NotFound(format!("Autoridade inexistente: {aid}")));
        }
        let terr_rows = db.query_rows(
            "SELECT territory_id FROM authority_territories WHERE authority_unit_id = ?1",
            &[SqlParam::from(aid)],
        )?;
        for r in terr_rows {
            covered_territories.insert(r.get_string(0)?);
        }
        let mc_rows = db.query_rows(
            "SELECT DISTINCT mc.territory_id
             FROM municipality_concessions mc
             JOIN regulated_concessions rc ON rc.id = mc.concession_id
             WHERE rc.regulator_authority_id = ?1",
            &[SqlParam::from(aid)],
        )?;
        for r in mc_rows {
            covered_territories.insert(r.get_string(0)?);
        }
    }

    if let Some(tid) = territory_id.map(str::trim).filter(|s| !s.is_empty()) {
        covered_territories.insert(tid.to_owned());
        let anc_rows = db.query_rows(
            "WITH RECURSIVE anc(id, parent_id, depth) AS (
                SELECT id, parent_id, 0 FROM territories WHERE id = ?1
                UNION ALL
                SELECT t.id, t.parent_id, a.depth + 1
                FROM territories t JOIN anc a ON t.id = a.parent_id
                WHERE a.depth < 16
             )
             SELECT id FROM anc",
            &[SqlParam::from(tid)],
        )?;
        let mut anc_ids: Vec<String> = Vec::new();
        for r in anc_rows {
            let id = r.get_string(0)?;
            anc_ids.push(id);
        }
        for aid_row in db.query_rows(
            "SELECT DISTINCT rc.regulator_authority_id
             FROM municipality_concessions mc
             JOIN regulated_concessions rc ON rc.id = mc.concession_id
             WHERE mc.territory_id = ?1",
            &[SqlParam::from(tid)],
        )? {
            regulator_ids.insert(aid_row.get_string(0)?);
            is_regulatory_authority = true;
        }
        for anc_id in &anc_ids {
            for r in db.query_rows(
                "SELECT DISTINCT u.id
                 FROM authority_units u
                 JOIN authority_territories at ON at.authority_unit_id = u.id
                 WHERE at.territory_id = ?1
                   AND u.unit_kind = 'regulatory_agency'
                   AND u.active = 1",
                &[SqlParam::from(anc_id.as_str())],
            )? {
                regulator_ids.insert(r.get_string(0)?);
                is_regulatory_authority = true;
            }
        }
    }

    let mut total_responses: i64 = 0;
    let mut protelatory_responses: i64 = 0;
    let mut contested_responses: i64 = 0;
    let mut max_response_sla_days: i64 = 0;
    let mut tariff_hike_under_stress_flag = false;
    let mut fines_imposed_cents: i64 = 0;
    let mut fines_collected_cents: i64 = 0;
    let now = Utc::now();

    for rid in &regulator_ids {
        let resp_rows = db.query_rows(
            "SELECT event_kind, evidence_hash, verified_by_authority
             FROM authority_events
             WHERE authority_unit_id = ?1
               AND event_kind IN ('authority_response', 'response_contested', 'response_contested_by_community')",
            &[SqlParam::from(rid.as_str())],
        )?;
        for r in resp_rows {
            let ek = r.get_string(0)?;
            let ev = r.get_opt_string(1)?;
            let verified = r.get_i64(2)? != 0;
            if ek == "authority_response" {
                total_responses += 1;
                let has_ev = ev.as_deref().is_some_and(|s| !s.trim().is_empty());
                if !has_ev || !verified {
                    protelatory_responses += 1;
                }
            } else if matches!(
                ek.as_str(),
                "response_contested" | "response_contested_by_community"
            ) {
                contested_responses += 1;
            }
        }

        let open_sigs = db.query_rows(
            "SELECT DISTINCT s.created_at
             FROM algedonic_signals s
             LEFT JOIN signal_authority_targets sat
               ON sat.signal_id = s.id AND sat.authority_unit_id = ?1
             WHERE s.trust_tier NOT IN ('resolved_confirmed', 'retracted')
               AND (s.primary_authority_unit_id = ?1 OR (sat.authority_unit_id = ?1 AND sat.status != 'reference_only'))",
            &[SqlParam::from(rid.as_str())],
        )?;
        for r in open_sigs {
            let created_at = r.get_string(0)?;
            if let Ok(dt) = DateTime::parse_from_rfc3339(&created_at) {
                let days = (now - dt.with_timezone(&Utc)).num_days().max(0);
                if days > max_response_sla_days {
                    max_response_sla_days = days;
                }
            }
        }

        let conc_rows = db.query_rows(
            "SELECT metadata_json FROM regulated_concessions WHERE regulator_authority_id = ?1",
            &[SqlParam::from(rid.as_str())],
        )?;
        for r in conc_rows {
            let meta_raw = r.get_string(0)?;
            if let Ok(meta) = serde_json::from_str::<Value>(&meta_raw) {
                if meta
                    .get("tariff_hike_under_stress")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                {
                    tariff_hike_under_stress_flag = true;
                }
                if let Some(imposed) = meta.get("fines_imposed_cents").and_then(Value::as_i64) {
                    fines_imposed_cents = fines_imposed_cents.saturating_add(imposed.max(0));
                }
                if let Some(collected) = meta.get("fines_collected_cents").and_then(Value::as_i64) {
                    fines_collected_cents = fines_collected_cents.saturating_add(collected.max(0));
                }
            }
        }
    }
    protelatory_responses = protelatory_responses.saturating_add(contested_responses);

    let mut total_s3_audits: i64 = 0;
    let mut regulator_s3_divergences: i64 = 0;
    let mut seen_audit_ids: BTreeSet<String> = BTreeSet::new();
    for tid in &covered_territories {
        let rows = db.query_rows(
            "SELECT id, finding_status FROM field_audits_s3star WHERE territory_id = ?1",
            &[SqlParam::from(tid.as_str())],
        )?;
        for r in rows {
            let aid = r.get_string(0)?;
            if seen_audit_ids.insert(aid) {
                total_s3_audits += 1;
                let st = r.get_string(1)?;
                if matches!(st.as_str(), "irregularity_found" | "access_denied") {
                    regulator_s3_divergences += 1;
                }
            }
        }
    }

    let metrics = compute_regulatory_inertia_metrics_with_params(
        RegulatoryInertiaInput {
            total_responses,
            protelatory_responses,
            total_s3_audits,
            regulator_s3_divergences,
            tariff_hike_under_stress_flag,
            fines_imposed_cents,
            fines_collected_cents,
            max_response_sla_days,
        },
        capital_params,
    );
    let parallel_gate = metrics.parallel_gate_triggered;
    let (prot_status, prot_ppm) = codd_status_and_ppm(metrics.protelatory_response_ppm);
    let (div_status, div_ppm) = codd_status_and_ppm(metrics.regulator_s3_divergence_ppm);
    let (fine_status, fine_ppm) = codd_status_and_ppm(metrics.fine_collection_ppm);

    Ok(json!({
        "authority_id": authority_id,
        "territory_id": territory_id,
        "is_regulatory_authority": is_regulatory_authority,
        "regulator_ids": regulator_ids.into_iter().collect::<Vec<_>>(),
        "total_responses": total_responses,
        "protelatory_responses": protelatory_responses,
        "protelatory_response_ppm": prot_ppm,
        "protelatory_response_status": prot_status,
        "total_s3_audits": total_s3_audits,
        "regulator_s3_divergences": metrics.regulator_s3_divergences,
        "regulator_s3_divergence_ppm": div_ppm,
        "regulator_s3_divergence_status": div_status,
        "tariff_hike_under_stress_flag": metrics.tariff_hike_under_stress_flag,
        "fines_imposed_cents": fines_imposed_cents,
        "fines_collected_cents": fines_collected_cents,
        "fine_collection_ppm": fine_ppm,
        "fine_collection_status": fine_status,
        "max_response_sla_days": metrics.max_response_sla_days,
        "parallel_gate_triggered": parallel_gate,
        "policy_epoch": policy_epoch,
        "parallel_gate_s1_to_s2_s3": {
            "triggered": parallel_gate,
            "min_s3_divergences_threshold": capital_params.regulator_parallel_gate_min_s3_divergences,
            "sla_days_threshold": capital_params.regulator_parallel_gate_sla_days,
            "bypass_targets": ["PROCON", "DPE/DPU", "MP", "TCE/TCU", "CADE"],
        },
    }))
}

/// `GET /api/reputation/regulatory-inertia?authority_id=...&territory_id=...`:
/// exposes regulatory capture/inertia metrics (`protelatory_response_ppm`, `regulator_s3_divergence_ppm`,
/// `tariff_hike_under_stress_flag`, `fine_collection_ppm`) and the parallel `S1 -> S2/S3` gate status.
pub async fn regulatory_inertia_handler(
    State(state): State<AppState>,
    Query(q): Query<RegulatoryInertiaQuery>,
) -> ApiResult<Json<Value>> {
    let auth_opt = q
        .authority_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let terr_opt = q
        .territory_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if auth_opt.is_none() && terr_opt.is_none() {
        return Err(StoreError::BadRequest(String::from(
            "Informe authority_id e/ou territory_id para avaliar inércia regulatória.",
        ))
        .into());
    }
    let db = state.civic_sql_db()?;
    let capital_params = state.policy_params.params.capital;
    let policy_epoch = state.policy_params.params.policy_epoch;
    let out = tokio::task::spawn_blocking(move || {
        compute_regulatory_inertia_json_db(
            &db,
            auth_opt.as_deref(),
            terr_opt.as_deref(),
            &capital_params,
            policy_epoch,
        )
    })
    .await
    .map_err(|e| StoreError::BadRequest(format!("Erro interno de tarefa: {e}")))??;
    Ok(Json(out))
}

pub async fn reputation_profile_handler(
    State(state): State<AppState>,
    AxumPath((entity_type, entity_id)): AxumPath<(String, String)>,
) -> ApiResult<Json<Value>> {
    let mut profile = state
        .oltp
        .get_reputation_profile(&entity_type, &entity_id, None)
        .await?;
    if !profile.recent_signals.is_empty() {
        let sig_ids: Vec<String> = profile
            .recent_signals
            .iter()
            .filter_map(|v| v.get("id").and_then(Value::as_str).map(str::to_owned))
            .collect();
        let suppressed_ids = find_sumula227_suppressed_ids_by_ids(
            &state,
            &sig_ids,
            entity_type == "contractor",
        )
        .await?;
        profile.recent_signals.retain(|v| {
            let sid_suppressed = v
                .get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| suppressed_ids.contains(id));
            let is_retracted = v
                .get("trust_tier")
                .and_then(Value::as_str)
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("retracted"));
            !sid_suppressed && !is_retracted
        });
        if !profile.recent_signals.is_empty() {
            let terr_ids: Vec<String> = profile
                .recent_signals
                .iter()
                .filter_map(|v| {
                    v.get("territory_id")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .collect();
            let rem_ids: Vec<String> = profile
                .recent_signals
                .iter()
                .filter_map(|v| v.get("id").and_then(Value::as_str).map(str::to_owned))
                .collect();
            let (supp_contexts, embargoed_ids) =
                load_suppression_contexts_batch(&state, terr_ids, rem_ids).await?;
            for item in &mut profile.recent_signals {
                let sid = item
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let tid = item
                    .get("territory_id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                let inline_emb = item
                    .get("embargo_status")
                    .and_then(Value::as_str)
                    .is_some_and(is_signal_embargoed);
                let ctx_opt = supp_contexts.get(&tid);
                let small_cell = ctx_opt.is_some_and(|c| c.small_cell_suppressed);
                if (inline_emb || embargoed_ids.contains(&sid) || small_cell)
                    && let Some(obj) = item.as_object_mut()
                {
                    obj.insert(
                        String::from("summary"),
                        Value::String(String::from(PUBLIC_SMALL_CELL_SUPPRESSION_MESSAGE)),
                    );
                    if let Some(created) = obj.get("created_at").and_then(Value::as_str) {
                        obj.insert(
                            String::from("created_at"),
                            Value::String(truncate_created_at_to_month_window(created)),
                        );
                    }
                    if ctx_opt.is_some_and(|c| c.is_sub_municipal()) {
                        let mun = ctx_opt
                            .and_then(|c| c.municipal_ancestor_id.clone())
                            .unwrap_or_else(|| String::from("protected"));
                        obj.insert(String::from("territory_id"), Value::String(mun));
                        obj.insert(String::from("territory_name"), Value::Null);
                    }
                }
            }
        }
    }
    let disclosure_level1 = build_level1_disclosure(&profile);
    let blind_spot = profile
        .official_outcome_index
        .as_ref()
        .and_then(|oi| oi.epistemic_blind_spot.clone());
    let equivocations = if entity_type == "territory" {
        state
            .oltp
            .list_equivocation_certificates(None, None, Some(&entity_id))
            .await?
    } else {
        state
            .oltp
            .list_equivocation_certificates(Some(&entity_type), Some(&entity_id), None)
            .await?
    };

    let (regulatory_inertia, intersectional_equity) = if matches!(
        entity_type.as_str(),
        "authority" | "territory"
    ) {
        let db = state.civic_sql_db()?;
        let et = entity_type.clone();
        let eid = entity_id.clone();
        let capital_params = state.policy_params.params.capital;
        let policy_epoch = state.policy_params.params.policy_epoch;
        tokio::task::spawn_blocking(move || -> StoreResult<(Option<Value>, Option<Value>)> {
            let inertia = if et == "authority" {
                Some(compute_regulatory_inertia_json_db(
                    &db,
                    Some(&eid),
                    None,
                    &capital_params,
                    policy_epoch,
                )?)
            } else {
                Some(compute_regulatory_inertia_json_db(
                    &db,
                    None,
                    Some(&eid),
                    &capital_params,
                    policy_epoch,
                )?)
            };
            let equity = if et == "territory" {
                Some(compute_intersectional_equity_json_db(&db, &eid, None)?)
            } else {
                None
            };
            Ok((inertia, equity))
        })
        .await
        .map_err(|e| StoreError::BadRequest(format!("Erro interno de tarefa: {e}")))??
    } else {
        (None, None)
    };

    let mut val = serde_json::to_value(&profile).map_err(capiba_store::error::StoreError::from)?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert(String::from("disclosure_level1"), disclosure_level1);
        obj.insert(
            String::from("epistemic_blind_spot"),
            serde_json::to_value(blind_spot).map_err(capiba_store::error::StoreError::from)?,
        );
        obj.insert(
            String::from("equivocation_certificates"),
            serde_json::to_value(equivocations).map_err(capiba_store::error::StoreError::from)?,
        );
        if let Some(inertia) = regulatory_inertia {
            obj.insert(String::from("regulatory_inertia"), inertia);
        }
        if let Some(equity) = intersectional_equity {
            obj.insert(String::from("intersectional_equity"), equity);
        }
    }
    Ok(Json(val))
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
pub struct FieldProtocolSafetyAuditDto {
    pub pwa_installed_in_coercion_area: bool,
    pub real_cpf_used: bool,
    pub local_storage_wiped: bool,
}

impl From<FieldProtocolSafetyAuditDto> for FieldProtocolSafetyAudit {
    fn from(dto: FieldProtocolSafetyAuditDto) -> Self {
        Self {
            pwa_installed_in_coercion_area: dto.pwa_installed_in_coercion_area,
            real_cpf_used: dto.real_cpf_used,
            local_storage_wiped: dto.local_storage_wiped,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ParticipatorySessionIn {
    pub session_id: String,
    #[serde(default)]
    pub wave: Option<String>,
    #[serde(default)]
    pub macro_region: Option<String>,
    pub uf: String,
    pub biome_key: String,
    #[serde(default)]
    pub has_associative_or_council_link: bool,
    #[serde(default)]
    pub low_education: bool,
    #[serde(default = "default_true")]
    pub plain_guide_active: bool,
    #[serde(default)]
    pub task1_completed: bool,
    #[serde(default)]
    pub task2_completed: bool,
    #[serde(default)]
    pub task3_completed: bool,
    #[serde(default)]
    pub task4_completed: bool,
    #[serde(default)]
    pub technical_jargon_leaks: u32,
    #[serde(default)]
    pub regional_voice_comprehension_ppm: i64,
    #[serde(default)]
    pub expression_confusion_count: u32,
    #[serde(default)]
    pub safety_audit: Option<FieldProtocolSafetyAuditDto>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ParticipatoryValidationEvaluateReq {
    pub wave: String,
    #[serde(default)]
    pub sessions: Vec<ParticipatorySessionIn>,
    #[serde(default)]
    pub safety_audit: Option<FieldProtocolSafetyAuditDto>,
    #[serde(default)]
    pub nonce: Option<String>,
    #[serde(default)]
    pub signature_hex: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum StopTheLineReasonDto {
    InsufficientOrUnrepresentativeSample {
        valid_sessions: usize,
        missing_macro_regions: Vec<&'static str>,
        unlinked_residents_ppm: i64,
        low_education_count: usize,
    },
    Task1BelowThreshold {
        actual_ppm: i64,
        required_ppm: i64,
    },
    Tasks2To4BelowThreshold {
        task_number: u8,
        actual_ppm: i64,
        required_ppm: i64,
    },
    TechnicalJargonLeakInPlainGuide {
        leak_count: u32,
    },
    EthicalSafetyViolation {
        rejected_sessions: usize,
        coercion_area_violations: usize,
        real_cpf_violations: usize,
        unwiped_storage_violations: usize,
    },
}

#[derive(Debug, Serialize)]
pub struct LocalizedVoiceFallbackDirectiveDto {
    pub uf: String,
    pub biome_key: String,
    pub sample_count: usize,
    pub comprehension_ppm: i64,
    pub expression_confusion_count: u32,
    pub fallback_to_neutral_plain_language: bool,
    pub reason_code: &'static str,
}

#[derive(Debug, Serialize)]
pub struct ParticipatoryEvaluationReportDto {
    pub wave: &'static str,
    pub total_sessions_submitted: usize,
    pub valid_sessions_count: usize,
    pub rejected_sessions_count: usize,
    pub macro_region_counts: [usize; 5],
    pub macro_region_counts_by_code: BTreeMap<&'static str, usize>,
    pub all_macro_regions_covered: bool,
    pub unlinked_residents_count: usize,
    pub unlinked_residents_ppm: i64,
    pub unlinked_quota_met: bool,
    pub low_education_count: usize,
    pub low_education_quota_met: bool,
    pub sample_valid: bool,
    pub task1_completion_ppm: i64,
    pub task2_completion_ppm: i64,
    pub task3_completion_ppm: i64,
    pub task4_completion_ppm: i64,
    pub tasks_2_to_4_min_completion_ppm: i64,
    pub plain_guide_jargon_leaks: u32,
    pub safety_audit_passed: bool,
    pub coercion_area_violations: usize,
    pub real_cpf_violations: usize,
    pub unwiped_storage_violations: usize,
    pub stop_the_line_triggered: bool,
    pub stop_the_line_reasons: Vec<StopTheLineReasonDto>,
    pub release_blocked: bool,
    pub release_approved: bool,
    pub localized_voice_fallbacks: Vec<LocalizedVoiceFallbackDirectiveDto>,
}

fn map_participatory_report_dto(
    rep: ParticipatoryEvaluationReport,
) -> ParticipatoryEvaluationReportDto {
    let mut macro_region_counts_by_code = BTreeMap::new();
    for region in MacroRegionCode::ALL {
        macro_region_counts_by_code.insert(region.as_str(), rep.count_for_region(region));
    }
    let stop_the_line_reasons = rep
        .stop_the_line_reasons
        .into_iter()
        .map(|r| match r {
            StopTheLineReason::InsufficientOrUnrepresentativeSample {
                valid_sessions,
                missing_macro_regions,
                unlinked_residents_ppm,
                low_education_count,
            } => StopTheLineReasonDto::InsufficientOrUnrepresentativeSample {
                valid_sessions,
                missing_macro_regions: missing_macro_regions
                    .into_iter()
                    .map(MacroRegionCode::as_str)
                    .collect(),
                unlinked_residents_ppm,
                low_education_count,
            },
            StopTheLineReason::Task1BelowThreshold {
                actual_ppm,
                required_ppm,
            } => StopTheLineReasonDto::Task1BelowThreshold {
                actual_ppm,
                required_ppm,
            },
            StopTheLineReason::Tasks2To4BelowThreshold {
                task_number,
                actual_ppm,
                required_ppm,
            } => StopTheLineReasonDto::Tasks2To4BelowThreshold {
                task_number,
                actual_ppm,
                required_ppm,
            },
            StopTheLineReason::TechnicalJargonLeakInPlainGuide { leak_count } => {
                StopTheLineReasonDto::TechnicalJargonLeakInPlainGuide { leak_count }
            }
            StopTheLineReason::EthicalSafetyViolation {
                rejected_sessions,
                coercion_area_violations,
                real_cpf_violations,
                unwiped_storage_violations,
            } => StopTheLineReasonDto::EthicalSafetyViolation {
                rejected_sessions,
                coercion_area_violations,
                real_cpf_violations,
                unwiped_storage_violations,
            },
        })
        .collect();
    let localized_voice_fallbacks = rep
        .localized_voice_fallbacks
        .into_iter()
        .map(|d| LocalizedVoiceFallbackDirectiveDto {
            uf: d.uf,
            biome_key: d.biome_key,
            sample_count: d.sample_count,
            comprehension_ppm: d.comprehension_ppm,
            expression_confusion_count: d.expression_confusion_count,
            fallback_to_neutral_plain_language: d.fallback_to_neutral_plain_language,
            reason_code: d.reason_code,
        })
        .collect();

    ParticipatoryEvaluationReportDto {
        wave: rep.wave.as_code(),
        total_sessions_submitted: rep.total_sessions_submitted,
        valid_sessions_count: rep.valid_sessions_count,
        rejected_sessions_count: rep.rejected_sessions_count,
        macro_region_counts: rep.macro_region_counts,
        macro_region_counts_by_code,
        all_macro_regions_covered: rep.all_macro_regions_covered,
        unlinked_residents_count: rep.unlinked_residents_count,
        unlinked_residents_ppm: rep.unlinked_residents_ppm,
        unlinked_quota_met: rep.unlinked_quota_met,
        low_education_count: rep.low_education_count,
        low_education_quota_met: rep.low_education_quota_met,
        sample_valid: rep.sample_valid,
        task1_completion_ppm: rep.task1_completion_ppm,
        task2_completion_ppm: rep.task2_completion_ppm,
        task3_completion_ppm: rep.task3_completion_ppm,
        task4_completion_ppm: rep.task4_completion_ppm,
        tasks_2_to_4_min_completion_ppm: rep.tasks_2_to_4_min_completion_ppm,
        plain_guide_jargon_leaks: rep.plain_guide_jargon_leaks,
        safety_audit_passed: rep.safety_audit_passed,
        coercion_area_violations: rep.coercion_area_violations,
        real_cpf_violations: rep.real_cpf_violations,
        unwiped_storage_violations: rep.unwiped_storage_violations,
        stop_the_line_triggered: rep.stop_the_line_triggered,
        stop_the_line_reasons,
        release_blocked: rep.release_blocked,
        release_approved: rep.release_approved,
        localized_voice_fallbacks,
    }
}

/// `POST /api/curation/participatory-validation/evaluate`:
/// evaluates participatory validation waves (§8.4) via `capiba_core::participatory`,
/// returning Stop-the-Line blockers, safety audit breaches, and localized voice fallback directives.
pub async fn evaluate_participatory_validation_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ParticipatoryValidationEvaluateReq>,
) -> ApiResult<Json<ParticipatoryEvaluationReportDto>> {
    let wave = ParticipatoryWave::parse(&req.wave).ok_or_else(|| {
        StoreError::BadRequest(format!(
            "wave inválida '{}'. Use 'wave1_pre_beta' ou 'wave2_continuous'.",
            req.wave
        ))
    })?;

    let nonce_opt = req
        .nonce
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| header_str(&headers, "x-capiba-nonce"));
    let op_msg = format!(
        "capiba:participatory-validation:v1|{}|{}|{}",
        wave.as_code(),
        req.sessions.len(),
        nonce_opt.as_deref().unwrap_or("")
    );
    if state.identity_store.is_some() {
        authorize_operator_or_citizen_async(
            &state,
            &headers,
            !state.operator_public_keys_hex.is_empty(),
            nonce_opt.as_deref(),
            req.signature_hex.as_deref(),
            "participatory-validation",
            op_msg.as_bytes(),
        )
        .await?;
    } else if !has_operator_headers(&headers)
        || verify_operator_headers_async(
            &state,
            &headers,
            nonce_opt.as_deref(),
            req.signature_hex.as_deref(),
            "participatory-validation",
            op_msg.as_bytes(),
        )
        .await?
        .is_none()
    {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from(
                "Autenticação de cidadão ou operador obrigatória para avaliar validação participativa.",
            ),
        }
        .into());
    }

    let default_safety = req
        .safety_audit
        .map(FieldProtocolSafetyAudit::from)
        .unwrap_or(FieldProtocolSafetyAudit {
            pwa_installed_in_coercion_area: false,
            real_cpf_used: false,
            local_storage_wiped: false,
        });

    let mut records = Vec::with_capacity(req.sessions.len());
    for s in req.sessions {
        let sess_wave = match s.wave.as_deref().map(str::trim).filter(|w| !w.is_empty()) {
            Some(raw_w) => ParticipatoryWave::parse(raw_w).ok_or_else(|| {
                StoreError::BadRequest(format!(
                    "wave inválida na sessão '{}': '{raw_w}'.",
                    s.session_id
                ))
            })?,
            None => wave,
        };
        let macro_region = match s
            .macro_region
            .as_deref()
            .map(str::trim)
            .filter(|m| !m.is_empty())
        {
            Some(raw_m) => MacroRegionCode::parse(raw_m).ok_or_else(|| {
                StoreError::BadRequest(format!(
                    "macro_region inválida na sessão '{}': '{raw_m}'.",
                    s.session_id
                ))
            })?,
            None => MacroRegionCode::from_uf(&s.uf).ok_or_else(|| {
                StoreError::BadRequest(format!(
                    "Não foi possível inferir macro_region da UF '{}' na sessão '{}'.",
                    s.uf, s.session_id
                ))
            })?,
        };
        let safety_audit = s
            .safety_audit
            .map(FieldProtocolSafetyAudit::from)
            .unwrap_or(default_safety);
        records.push(ParticipatorySessionRecord {
            session_id: s.session_id,
            wave: sess_wave,
            macro_region,
            uf: s.uf,
            biome_key: s.biome_key,
            has_associative_or_council_link: s.has_associative_or_council_link,
            low_education: s.low_education,
            plain_guide_active: s.plain_guide_active,
            task1_completed: s.task1_completed,
            task2_completed: s.task2_completed,
            task3_completed: s.task3_completed,
            task4_completed: s.task4_completed,
            technical_jargon_leaks: s.technical_jargon_leaks,
            regional_voice_comprehension_ppm: s.regional_voice_comprehension_ppm,
            expression_confusion_count: s.expression_confusion_count,
            safety_audit,
        });
    }

    let report = evaluate_participatory_validation(wave, &records);
    Ok(Json(map_participatory_report_dto(report)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use capiba_store::official_index::{OfficialOutcomeIndexOut, OfficialOutcomeIndicatorsOut};
    use capiba_store::reputation_repo::{ReputationMetricsOut, StructuralLoadOut};
    use std::collections::BTreeMap;

    fn sample_profile(verdict: &str, oi_binding: Option<&str>, critical_vital: bool) -> ReputationProfileOut {
        ReputationProfileOut {
            entity_type: String::from("territory"),
            entity_id: String::from("br-pe-recife"),
            name: String::from("Recife"),
            subtitle: String::from("municipality"),
            territory_id: Some(String::from("br-pe-recife")),
            reputation: ReputationMetricsOut {
                total_signals: 5,
                eligible_signals: 5,
                open_signals: 1,
                open_within_sla_signals: 1,
                confirmed_resolutions: 4,
                responses_total: 4,
                contested_responses: 0,
                overdue_or_escalated: 0,
                resolution_confirmed_ppm: Some(800_000),
                resolution_confirmed_upper_ppm: Some(800_000),
                resolution_confirmed_pct: Some(80.0),
                resolution_confirmed_upper_pct: Some(80.0),
                sla_compliance_ppm: Some(1_000_000),
                sla_compliance_pct: Some(100.0),
                response_integrity_ppm: Some(1_000_000),
                response_integrity_pct: Some(100.0),
                leontief_floor_ppm: Some(800_000),
                leontief_floor_pct: Some(80.0),
                binding_axis: Some(String::from("resolution_confirmed")),
                binding_axis_label: Some(String::from("Resolução Confirmada")),
                verdict: String::from(verdict),
                verdict_label: String::from("Regular"),
                min_quorum: 3,
                axis_verdicts: BTreeMap::new(),
                spread_ppm: Some(200_000),
                spread_pct: Some(20.0),
                degraded_non_binding_axes: Vec::new(),
                shadow_masking_risk: false,
                recent_delta_ppm: BTreeMap::new(),
                rapid_degradation_alert: false,
            },
            structural_load: StructuralLoadOut {
                level: String::from("normal"),
                label: String::from("Normal"),
                explanation: String::new(),
                framing: String::from("balanced"),
                v_struct_ppm: Some(100_000),
                v_op_ppm: Some(100_000),
                indicators: BTreeMap::new(),
            },
            official_outcome_index: oi_binding.map(|b| OfficialOutcomeIndexOut {
                base_outcome_ppm: Some(600_000),
                base_outcome_pct: Some(60.0),
                opacity_penalty_ppm: 0,
                opacity_penalty_pct: 0.0,
                final_score_ppm: Some(600_000),
                final_score_pct: Some(60.0),
                audited_metrics_count: 3,
                ingested_sources: 3,
                measured_zero_sources: 0,
                inapplicable_sources: 0,
                entity_omissions_verified: 0,
                pending_connectors: 0,
                unavailable_sources: 0,
                not_audited_sources_count: 0,
                opacity_alert: false,
                verdict_code: String::from(if critical_vital {
                    "critical_outcomes"
                } else {
                    "moderate_outcomes"
                }),
                verdict_label: String::from("Moderado"),
                binding_axis: Some(String::from(b)),
                binding_axis_inconclusive: false,
                olc_calibrated: false,
                tied_or_overlapping_axes: Vec::new(),
                independently_breached_axes: Vec::new(),
                threshold_penumbra_axes: Vec::new(),
                truncated_sources: Vec::new(),
                fiscal_solvency: None,
                s_vital_ppm: Some(if critical_vital { 350_000 } else { 800_000 }),
                s_epi_ppm: Some(600_000),
                s_gov_ppm: Some(850_000),
                s_vital_pct: Some(if critical_vital { 35.0 } else { 80.0 }),
                s_epi_pct: Some(60.0),
                s_gov_pct: Some(85.0),
                vital_shortfall_ppm: Some(if critical_vital { 150_000 } else { 0 }),
                epistemic_shortfall_ppm: Some(0),
                governance_shortfall_ppm: Some(0),
                critical_vital_alert: critical_vital,
                epistemic_blind_spot: None,
                territorial_equity: None,
                capacity_support_needed: false,
                zero_synthetic_policy: true,
                indicators: OfficialOutcomeIndicatorsOut::default(),
            }),
            related: serde_json::json!({}),
            recent_signals: Vec::new(),
        }
    }

    #[test]
    fn level1_disclosure_does_not_shadow_epistemic_and_roundtrips_packed_byte() {
        let prof = sample_profile("interior", Some("epistemic"), false);
        let d = build_level1_disclosure(&prof);
        assert_eq!(d["binding_axis"], "epistemic");
        assert_eq!(d["regime"], "reversible_fractional_probe");
        assert_eq!(d["olc_calibrated"], false);
        assert_eq!(d["binding_axis_inconclusive"], false);
        let packed = u8::try_from(d["packed_byte"].as_u64().unwrap()).unwrap();
        let unpacked = Level1Cue::unpack(packed).expect("valid Level1Cue byte");
        assert_eq!(unpacked.binding_axis, BindingAxisTag::Epistemic);
        assert_eq!(unpacked.regime, RegimeTag::ReversibleFractionalProbe);

        let vital_prof = sample_profile("interior", Some("vital"), true);
        let dv = build_level1_disclosure(&vital_prof);
        assert_eq!(dv["binding_axis"], "vital");
        assert_eq!(dv["regime"], "inward_action");
        let unpacked_v = Level1Cue::unpack(u8::try_from(dv["packed_byte"].as_u64().unwrap()).unwrap()).unwrap();
        assert!(!unpacked_v.algedonic);

        // P1-3B1: When governance is below vital (0 vs 450k), argmin selects Governance even with critical_vital_alert
        let mut mixed_prof = sample_profile("collapse", Some("vital"), true);
        if let Some(ref mut oi) = mixed_prof.official_outcome_index {
            oi.s_vital_ppm = Some(450_000);
            oi.s_gov_ppm = Some(0);
            oi.opacity_alert = true;
        }
        let dm = build_level1_disclosure(&mixed_prof);
        assert_eq!(dm["binding_axis"], "governance");
        assert_eq!(dm["regime"], "inward_action");
        let unpacked_m = Level1Cue::unpack(u8::try_from(dm["packed_byte"].as_u64().unwrap()).unwrap()).unwrap();
        assert!(!unpacked_m.algedonic);

        // DEC-040(a): retrospective collapse without vital violation -> InwardAction (not AlgedonicHalt)
        let collapse_prof = sample_profile("collapse", Some("governance"), false);
        let dc = build_level1_disclosure(&collapse_prof);
        assert_eq!(dc["binding_axis"], "governance");
        assert_eq!(dc["regime"], "inward_action");

        // Round 3 P2: `min_oi_pair` is None when official_outcome_index is absent even with alert in reputation
        let mut no_oi_prof = sample_profile("collapse", None, false);
        no_oi_prof.official_outcome_index = None;
        let dn = build_level1_disclosure(&no_oi_prof);
        assert_eq!(dn["binding_axis"], "governance");
        assert_eq!(dn["regime"], "inward_action");

        // DEC-144: empty profile without official index falls into Quarantine (not NoAction)
        let mut empty_prof = sample_profile("insufficient_data", None, false);
        empty_prof.reputation.total_signals = 0;
        empty_prof.reputation.eligible_signals = 0;
        empty_prof.reputation.open_signals = 0;
        empty_prof.reputation.open_within_sla_signals = 0;
        empty_prof.reputation.confirmed_resolutions = 0;
        empty_prof.reputation.responses_total = 0;
        empty_prof.reputation.resolution_confirmed_ppm = None;
        empty_prof.reputation.resolution_confirmed_upper_ppm = None;
        empty_prof.reputation.resolution_confirmed_pct = None;
        empty_prof.reputation.resolution_confirmed_upper_pct = None;
        empty_prof.reputation.sla_compliance_ppm = None;
        empty_prof.reputation.sla_compliance_pct = None;
        empty_prof.reputation.response_integrity_ppm = None;
        empty_prof.reputation.response_integrity_pct = None;
        empty_prof.reputation.leontief_floor_ppm = None;
        empty_prof.reputation.leontief_floor_pct = None;
        empty_prof.reputation.binding_axis = None;
        empty_prof.reputation.binding_axis_label = None;
        let de = build_level1_disclosure(&empty_prof);
        assert_eq!(de["regime"], "quarantine");
    }

    #[test]
    fn field_protocol_safety_audit_dto_fails_closed_when_fields_omitted() {
        assert!(
            serde_json::from_str::<FieldProtocolSafetyAuditDto>(r#"{}"#).is_err(),
            "empty safety_audit object must be rejected"
        );
        assert!(
            serde_json::from_str::<FieldProtocolSafetyAuditDto>(
                r#"{"pwa_installed_in_coercion_area": false, "real_cpf_used": false}"#
            )
            .is_err(),
            "omitting local_storage_wiped must not default to true"
        );
        let parsed = serde_json::from_str::<FieldProtocolSafetyAuditDto>(
            r#"{"pwa_installed_in_coercion_area": false, "real_cpf_used": false, "local_storage_wiped": true}"#,
        )
        .expect("explicit safety audit must parse");
        assert!(FieldProtocolSafetyAudit::from(parsed).is_compliant());
    }
}
