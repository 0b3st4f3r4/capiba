#![forbid(unsafe_code)]

//! Rotas do Motor de Reputação 4D Anti-Sombra e Índice de Resultado & Transparência Oficial.

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use capiba_stoch::disclosure::{BindingAxisTag, CoddStatusTag, Level1Cue, RegimeTag};
use capiba_store::capital_repo::list_equivocation_certificates;
use capiba_store::reputation_repo::{
    ReputationProfileOut, ReputationRankingItemOut, get_entity_reputation_profile,
    get_reputation_rankings_scoped,
};
use serde_json::{Value, json};

use crate::dto::RankingQuery;
use crate::error::ApiResult;
use crate::state::{AppState, run_db};

fn build_level1_disclosure(profile: &ReputationProfileOut) -> Value {
    let oi = profile.official_outcome_index.as_ref();
    let vital_alert = oi.is_some_and(|o| o.critical_vital_alert);
    let opacity_alert = oi.is_some_and(|o| o.opacity_alert);
    let blind_spot_warning = oi
        .and_then(|o| o.epistemic_blind_spot.as_ref())
        .is_some_and(|b| b.warning);

    let algedonic = vital_alert
        || profile.reputation.verdict == "collapse"
        || profile.reputation.rapid_degradation_alert;

    let codd_status = if (profile.reputation.verdict == "insufficient_data"
        && profile.reputation.total_signals == 0
        && oi.is_none_or(|o| o.audited_metrics_count == 0))
        || (profile.reputation.response_integrity_ppm.is_none()
            && profile.reputation.eligible_signals > 0)
    {
        CoddStatusTag::ApplicableUnknown
    } else if oi.is_some_and(|o| o.inapplicable_sources > 0 && o.ingested_sources == 0) {
        CoddStatusTag::Inapplicable
    } else {
        CoddStatusTag::Known
    };

    let binding_axis_tag =
        if vital_alert || oi.and_then(|o| o.binding_axis.as_deref()) == Some("vital") {
            BindingAxisTag::Vital
        } else if opacity_alert
            || oi.and_then(|o| o.binding_axis.as_deref()) == Some("governance")
            || profile.reputation.binding_axis.is_some()
        {
            BindingAxisTag::Governance
        } else if blind_spot_warning
            || oi.and_then(|o| o.binding_axis.as_deref()) == Some("epistemic")
        {
            BindingAxisTag::Epistemic
        } else {
            BindingAxisTag::None
        };

    let regime_tag = if vital_alert || profile.reputation.verdict == "collapse" {
        RegimeTag::AlgedonicHalt
    } else if opacity_alert || profile.reputation.rapid_degradation_alert {
        RegimeTag::InwardAction
    } else if profile.reputation.verdict == "boundary"
        || oi.is_some_and(|o| o.verdict_code == "moderate_outcomes")
    {
        RegimeTag::ReversibleFractionalProbe
    } else if profile.reputation.verdict == "insufficient_data" && blind_spot_warning {
        RegimeTag::Quarantine
    } else if profile.reputation.verdict == "interior"
        || oi.is_some_and(|o| o.verdict_code == "strong_outcomes")
    {
        RegimeTag::BufferedAction
    } else if profile.reputation.total_signals == 0 && oi.is_none() {
        RegimeTag::NoAction
    } else {
        RegimeTag::Quarantine
    };

    let cue = Level1Cue {
        regime: regime_tag,
        binding_axis: binding_axis_tag,
        algedonic,
        codd_status,
    };

    let (regime, regime_label) = match regime_tag {
        RegimeTag::AlgedonicHalt => ("algedonic_halt", "Parada Algedônica (Risco Vital/Colapso)"),
        RegimeTag::InwardAction => ("inward_action", "Ação Interna de Recuperação / Opacidade"),
        RegimeTag::ReversibleFractionalProbe => {
            ("reversible_fractional_probe", "Sondagem Reversível (Em Alerta)")
        }
        RegimeTag::Quarantine => ("quarantine", "Quarentena Epistêmica (Dados Insuficientes)"),
        RegimeTag::BufferedAction => ("buffered_action", "Operação Amortecida (Regular)"),
        RegimeTag::NoAction => ("no_action", "Sem Ocorrências Registradas"),
    };

    let binding_axis = match binding_axis_tag {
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
        "packed_byte": cue.pack(),
        "bits_per_cue": 8,
        "within_10bps_ceiling": Level1Cue::within_throughput_ceiling(1),
    })
}

pub async fn reputation_rankings_handler(
    State(state): State<AppState>,
    Query(q): Query<RankingQuery>,
) -> ApiResult<Json<Vec<ReputationRankingItemOut>>> {
    let limit = q.limit.clamp(1, 100);
    let items = run_db(&state, move |conn| {
        get_reputation_rankings_scoped(
            conn,
            &q.entity_type,
            q.q.as_deref(),
            q.territory_id.as_deref(),
            limit,
            None,
        )
    })
    .await?;
    Ok(Json(items))
}

pub async fn reputation_profile_handler(
    State(state): State<AppState>,
    AxumPath((entity_type, entity_id)): AxumPath<(String, String)>,
) -> ApiResult<Json<Value>> {
    let out = run_db(&state, move |conn| {
        let profile = get_entity_reputation_profile(conn, &entity_type, &entity_id, None)?;
        let disclosure_level1 = build_level1_disclosure(&profile);
        let blind_spot = profile
            .official_outcome_index
            .as_ref()
            .and_then(|oi| oi.epistemic_blind_spot.clone());
        let equivocations = if entity_type == "territory" {
            list_equivocation_certificates(conn, None, None, Some(&entity_id))?
        } else {
            list_equivocation_certificates(conn, Some(&entity_type), Some(&entity_id), None)?
        };
        let mut val = serde_json::to_value(&profile)?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert(String::from("disclosure_level1"), disclosure_level1);
            obj.insert(
                String::from("epistemic_blind_spot"),
                serde_json::to_value(blind_spot)?,
            );
            obj.insert(
                String::from("equivocation_certificates"),
                serde_json::to_value(equivocations)?,
            );
        }
        Ok(val)
    })
    .await?;
    Ok(Json(out))
}
