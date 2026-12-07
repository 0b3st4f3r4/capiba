//! Motor de Reputação Pública 4D Anti-Sombra (Piso de Leontief), Carga Estrutural e Ofício Formal.

use std::collections::{BTreeMap, HashMap, HashSet};

use capiba_core::reputation::{
    DEFAULT_MIN_QUORUM, INTERIOR_THRESHOLD_PPM, ReputationInput, ReputationMetrics,
    ReputationVerdict, SCALE, StructuralLoadInput, TemporalDeltas, compute_anti_shadow_reputation,
    compute_structural_load_metrics,
};
use capiba_stoch::disclosure::{BindingAxisTag, CoddStatusTag, Level1Cue, RegimeTag};
use rusqlite::{Connection, OptionalExtension, params, params_from_iter};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::capital_repo::list_contracts_with_audit;
use crate::error::{StoreError, StoreResult};
use crate::ledger_repo::utc_now_iso;
use crate::routing_repo::{
    JSON_ARRAY_SUBQUERY_SQL, TERRITORY_ANCESTRY_SQL, TERRITORY_SUBTREE_SQL, encode_sql_id_list,
    get_territory_ancestry,
};

pub use crate::comparison_repo::*;
pub use crate::official_index::*;

pub const ELIGIBLE_TIERS: &[&str] = &[
    "corroborated",
    "alert_ready",
    "dispatched",
    "response_under_review",
    "resolved_confirmed",
    "escalated",
];

pub const OPEN_TIERS: &[&str] = &[
    "logged",
    "corroborated",
    "alert_ready",
    "dispatched",
    "response_under_review",
    "escalated",
];

pub(crate) fn ppm_to_pct_opt(ppm: Option<i64>) -> Option<f64> {
    ppm.map(|v| ((v as f64) / 10_000.0 * 10.0).round() / 10.0)
}

pub(crate) fn format_brl_value(brl: f64) -> String {
    let neg = brl < 0.0;
    let abs = brl.abs();
    let cents = (abs * 100.0).round() as i64;
    let whole = cents / 100;
    let frac = cents % 100;
    let s = whole.to_string();
    let mut grouped = String::new();
    for (i, ch) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            grouped.push(',');
        }
        grouped.push(ch);
    }
    let whole_fmt: String = grouped.chars().rev().collect();
    if neg {
        format!("-{whole_fmt}.{frac:02}")
    } else {
        format!("{whole_fmt}.{frac:02}")
    }
}

pub fn external_channel_label(channel: &str) -> &str {
    match channel {
        "ouvidoria_156" => "Ouvidoria Municipal / 156",
        "conecta_recife_156" => "Conecta Recife / 156",
        "fala_br" => "Fala.BR (CGU)",
        "sei" => "SEI / Protocolo Eletrônico",
        "lai" => "Pedido LAI (Lei de Acesso à Informação)",
        "ouvidoria_mp" => "Ouvidoria do Ministério Público",
        "tce" => "Ouvidoria do Tribunal de Contas (TCE/TCU)",
        "portal_transparencia" => "Portal da Transparência",
        "outro" => "Outro protocolo oficial",
        other => other,
    }
}

pub fn raci_label_pt(role: &str) -> &str {
    match role {
        "primary_executor" => "Executor Primário",
        "articulator_requester" => "Articulador / Conselho Requisitante",
        "legislative_oversight" => "Fiscalização Legislativa (Comissão / Base TSE)",
        "legal_guarantor" => "Garantidor Jurídico (MP / Defensoria)",
        "audit_control" => "Controle Interno / Tribunal de Contas",
        "judicial_forum_ref" => {
            "Foro Judicial Competente (Somente referência — inércia judicial)"
        }
        other => other,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReputationMetricsOut {
    pub total_signals: i64,
    pub eligible_signals: i64,
    pub open_signals: i64,
    pub confirmed_resolutions: i64,
    pub responses_total: i64,
    pub contested_responses: i64,
    pub overdue_or_escalated: i64,
    #[serde(default)]
    pub open_within_sla_signals: i64,
    pub resolution_confirmed_ppm: Option<i64>,
    #[serde(default)]
    pub resolution_confirmed_upper_ppm: Option<i64>,
    pub sla_compliance_ppm: Option<i64>,
    pub response_integrity_ppm: Option<i64>,
    pub leontief_floor_ppm: Option<i64>,
    pub resolution_confirmed_pct: Option<f64>,
    #[serde(default)]
    pub resolution_confirmed_upper_pct: Option<f64>,
    pub sla_compliance_pct: Option<f64>,
    pub response_integrity_pct: Option<f64>,
    pub leontief_floor_pct: Option<f64>,
    pub binding_axis: Option<String>,
    pub binding_axis_label: Option<String>,
    pub verdict: String,
    pub verdict_label: String,
    pub min_quorum: i64,
    pub axis_verdicts: BTreeMap<String, String>,
    pub spread_ppm: Option<i64>,
    pub spread_pct: Option<f64>,
    pub degraded_non_binding_axes: Vec<String>,
    pub shadow_masking_risk: bool,
    pub recent_delta_ppm: BTreeMap<String, Option<i64>>,
    pub rapid_degradation_alert: bool,
}

impl From<ReputationMetrics> for ReputationMetricsOut {
    fn from(m: ReputationMetrics) -> Self {
        let mut axis_verdicts = BTreeMap::new();
        axis_verdicts.insert(
            String::from("resolution_confirmed"),
            String::from(m.resolution_verdict.as_code()),
        );
        axis_verdicts.insert(
            String::from("sla_compliance"),
            String::from(m.sla_verdict.as_code()),
        );
        axis_verdicts.insert(
            String::from("response_integrity"),
            String::from(m.integrity_verdict.as_code()),
        );

        let mut recent_delta_ppm = BTreeMap::new();
        recent_delta_ppm.insert(
            String::from("resolution_confirmed"),
            m.deltas.resolution_confirmed_ppm,
        );
        recent_delta_ppm.insert(String::from("sla_compliance"), m.deltas.sla_compliance_ppm);
        recent_delta_ppm.insert(
            String::from("response_integrity"),
            m.deltas.response_integrity_ppm,
        );

        Self {
            total_signals: m.total_signals,
            eligible_signals: m.eligible_signals,
            open_signals: m.open_signals,
            confirmed_resolutions: m.confirmed_resolutions,
            responses_total: m.responses_total,
            contested_responses: m.contested_responses,
            overdue_or_escalated: m.overdue_or_escalated,
            open_within_sla_signals: m.open_within_sla_signals,
            resolution_confirmed_ppm: m.resolution_confirmed_ppm,
            resolution_confirmed_upper_ppm: m.resolution_confirmed_upper_ppm,
            sla_compliance_ppm: m.sla_compliance_ppm,
            response_integrity_ppm: m.response_integrity_ppm,
            leontief_floor_ppm: m.leontief_floor_ppm,
            resolution_confirmed_pct: ppm_to_pct_opt(m.resolution_confirmed_ppm),
            resolution_confirmed_upper_pct: ppm_to_pct_opt(m.resolution_confirmed_upper_ppm),
            sla_compliance_pct: ppm_to_pct_opt(m.sla_compliance_ppm),
            response_integrity_pct: ppm_to_pct_opt(m.response_integrity_ppm),
            leontief_floor_pct: ppm_to_pct_opt(m.leontief_floor_ppm),
            binding_axis: m.binding_axis.map(|a| String::from(a.as_code())),
            binding_axis_label: m.binding_axis.map(|a| String::from(a.label_pt())),
            verdict: String::from(m.verdict.as_code()),
            verdict_label: String::from(m.verdict.label_pt()),
            min_quorum: m.min_quorum,
            axis_verdicts,
            spread_ppm: m.spread_ppm,
            spread_pct: ppm_to_pct_opt(m.spread_ppm),
            degraded_non_binding_axes: m
                .degraded_non_binding_axes
                .into_iter()
                .map(|a| String::from(a.as_code()))
                .collect(),
            shadow_masking_risk: m.shadow_masking_risk,
            recent_delta_ppm,
            rapid_degradation_alert: m.rapid_degradation_alert,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StructuralLoadOut {
    pub level: String,
    pub label: String,
    pub explanation: String,
    pub framing: String,
    pub v_struct_ppm: Option<i64>,
    pub v_op_ppm: Option<i64>,
    pub indicators: BTreeMap<String, f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReputationRankingItemOut {
    pub entity_type: String,
    pub entity_id: String,
    pub name: String,
    pub subtitle: String,
    pub territory_id: Option<String>,
    pub reputation: ReputationMetricsOut,
    pub structural_load: StructuralLoadOut,
    pub official_outcome_index: Option<OfficialOutcomeIndexOut>,
    #[serde(default)]
    pub disclosure_level1_packed_byte: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReputationProfileOut {
    pub entity_type: String,
    pub entity_id: String,
    pub name: String,
    pub subtitle: String,
    pub territory_id: Option<String>,
    pub reputation: ReputationMetricsOut,
    pub structural_load: StructuralLoadOut,
    pub official_outcome_index: Option<OfficialOutcomeIndexOut>,
    pub related: Value,
    pub recent_signals: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimilarSignalOut {
    pub id: String,
    pub protocol_code: String,
    pub territory_id: String,
    pub territory_name: Option<String>,
    pub facility_id: Option<String>,
    pub facility_name: Option<String>,
    pub policy_domain_code: String,
    pub demand_nature: String,
    pub severity: i64,
    pub summary: String,
    pub trust_tier: String,
    pub algedonic_score: f64,
    pub algedonic_score_x100: i64,
    pub current_escalation_stage: i64,
    pub external_protocol_channel: Option<String>,
    pub external_protocol_code: Option<String>,
    pub created_at: String,
    pub citizen_corroborations: i64,
    pub org_corroborations: i64,
    pub adherents_count: i64,
}

pub fn evaluate_structural_load(
    conn: &Connection,
    territory_id: Option<&str>,
) -> StoreResult<StructuralLoadOut> {
    let Some(tid) = territory_id.filter(|s| !s.trim().is_empty()) else {
        return Ok(StructuralLoadOut {
            level: String::from("unknown"),
            label: String::from("Carga não mapeada"),
            explanation: String::from(
                "Sem vínculo territorial específico para estimar sobrecarga ou subfinanciamento.",
            ),
            framing: String::from("unknown"),
            v_struct_ppm: None,
            v_op_ppm: None,
            indicators: BTreeMap::new(),
        });
    };

    let Ok(ancestry) = get_territory_ancestry(conn, tid) else {
        return Ok(StructuralLoadOut {
            level: String::from("unknown"),
            label: String::from("Carga não mapeada"),
            explanation: String::from("Território não encontrado na base de indicadores públicos."),
            framing: String::from("unknown"),
            v_struct_ppm: None,
            v_op_ppm: None,
            indicators: BTreeMap::new(),
        });
    };

    let mut metrics_x10000: BTreeMap<String, i64> = BTreeMap::new();
    let mut metrics: BTreeMap<String, f64> = BTreeMap::new();
    let mut mun_tid: Option<String> = None;
    for anc in &ancestry {
        if mun_tid.is_none() {
            let lvl: Option<String> = conn
                .query_row("SELECT level FROM territories WHERE id = ?1", [anc], |r| r.get(0))
                .optional()?;
            if lvl.as_deref() == Some("municipality") {
                mun_tid = Some(anc.clone());
            }
        }
        let mut stmt = conn.prepare(
            "SELECT metric_key, metric_value_x10000
             FROM territory_indicators
             WHERE territory_id = ?1
               AND metric_key IN (
                   'habitantes_por_ct',
                   'indice_cobertura_rede_protecao',
                   'populacao_0_17',
                   'populacao_total'
               )
             ORDER BY reference_year DESC",
        )?;
        let rows = stmt.query_map([anc], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })?;
        for row in rows {
            let (k, v_x10000) = row?;
            metrics_x10000.entry(k.clone()).or_insert(v_x10000);
            metrics.entry(k).or_insert((v_x10000 as f64) / 10_000.0);
        }
        if (metrics_x10000.contains_key("habitantes_por_ct")
            || metrics_x10000.contains_key("indice_cobertura_rede_protecao"))
            && mun_tid.is_some()
        {
            break;
        }
    }

    let ref_tid = mun_tid.as_deref().unwrap_or(tid);

    let latest_fy: Option<i64> = conn
        .query_row(
            "SELECT fiscal_year
             FROM budget_execution_loa
             WHERE territory_id = ?1
             GROUP BY fiscal_year
             ORDER BY
                CASE WHEN MAX(COALESCE(is_provisional, 0)) = 0
                      AND (COALESCE(SUM(paid_cents), 0) > 0 OR COALESCE(SUM(liquidated_cents), 0) > 0)
                     THEN 0 ELSE 1 END ASC,
                CASE WHEN COALESCE(SUM(paid_cents), 0) > 0 OR COALESCE(SUM(liquidated_cents), 0) > 0
                     THEN 0 ELSE 1 END ASC,
                fiscal_year DESC
             LIMIT 1",
            [ref_tid],
            |r| r.get(0),
        )
        .optional()?;
    let loa_totals: Option<(i64, i64)> = if let Some(fy) = latest_fy {
        let mut lstmt = conn.prepare(
            "SELECT COALESCE(authorized_cents, 0), COALESCE(paid_cents, 0), COALESCE(liquidated_cents, 0),
                    COALESCE(budget_basis, 'dca_committed'), COALESCE(is_provisional, 0)
             FROM budget_execution_loa WHERE territory_id = ?1 AND fiscal_year = ?2",
        )?;
        let rows = lstmt
            .query_map(params![ref_tid, fy], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)? != 0,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut tot_auth = 0_i64;
        let mut tot_paid = 0_i64;
        let mut any_prov = false;
        let mut any_loa = false;
        for (auth_c, paid_c, liq_c, basis, is_prov) in rows {
            let (eff_p, eff_b) = crate::official_index::effective_loa_row_execution(&basis, paid_c, liq_c);
            tot_auth = tot_auth.saturating_add(auth_c.max(0));
            tot_paid = tot_paid.saturating_add(eff_p.max(0));
            any_prov |= is_prov;
            any_loa |= eff_b != "dca_committed";
        }
        if any_prov || tot_auth <= 0 || (any_loa && tot_paid <= 0) {
            None
        } else {
            Some((tot_auth, tot_paid))
        }
    } else {
        None
    };

    let active_fac_filter = sqlite_active_facilities_filter(conn, None)?;
    let f_sql = format!(
        "SELECT COUNT(*) FROM public_facilities WHERE territory_id IN ({TERRITORY_SUBTREE_SQL}) AND {active_fac_filter}"
    );
    let raw_facilities_count: i64 = conn.query_row(&f_sql, [ref_tid], |r| r.get(0))?;
    let axis_b_ingested: i64 = conn.query_row(
        "SELECT COUNT(*) FROM territory_data_provenance
         WHERE territory_id = ?1 AND axis_code = 'B' AND status IN ('ingested', 'measured_zero')",
        [ref_tid],
        |r| r.get(0),
    )?;
    let axis_b_truncated: i64 = conn.query_row(
        "SELECT COUNT(*) FROM territory_data_provenance
         WHERE territory_id = ?1 AND axis_code = 'B' AND COALESCE(is_truncated, 0) = 1",
        [ref_tid],
        |r| r.get(0),
    )?;
    // Semântica Codd rigorosa (P0-7 + DEC-031(c)): contagem 0 sem Eixo B ingerido ou origem truncada é ApplicableUnknown (None).
    let facilities_count_opt = (axis_b_truncated == 0
        && (raw_facilities_count > 0 || axis_b_ingested > 0))
        .then_some(raw_facilities_count);

    Ok(assemble_structural_load(
        &metrics_x10000,
        metrics,
        facilities_count_opt,
        loa_totals,
    ))
}

pub(crate) fn assemble_structural_load(
    metrics_x10000: &BTreeMap<String, i64>,
    mut metrics: BTreeMap<String, f64>,
    facilities_count_opt: Option<i64>,
    loa_totals: Option<(i64, i64)>,
) -> StructuralLoadOut {
    let hab_por_ct_x100 = metrics_x10000
        .get("habitantes_por_ct")
        .copied()
        .map(|v| (v + 50) / 100);
    let cobertura_pct_x100 = metrics_x10000
        .get("indice_cobertura_rede_protecao")
        .copied()
        .map(|v| (v + 50) / 100);
    let population_total = metrics_x10000
        .get("populacao_total")
        .copied()
        .map(|v| (v + 5_000) / 10_000)
        .filter(|&p| p > 0);
    let (loa_authorized_cents, loa_paid_cents) = match loa_totals {
        Some((auth, paid)) if auth > 0 => (Some(auth), Some(paid)),
        _ => (None, None),
    };

    let core_load = compute_structural_load_metrics(&StructuralLoadInput {
        hab_por_ct_x100,
        cobertura_pct_x100,
        population_total,
        facilities_count: facilities_count_opt,
        loa_authorized_cents,
        loa_paid_cents,
    });

    if let Some(fc) = facilities_count_opt {
        metrics.insert(String::from("public_facilities_count"), fc as f64);
    }

    if core_load.level == "unknown" {
        return StructuralLoadOut {
            level: String::from("unknown"),
            label: String::from("Carga em apuração"),
            explanation: String::from(
                "Indicadores de Eixo B (equipamentos) e LOA ainda não carregados para este território (A-mark).",
            ),
            framing: String::from("unknown"),
            v_struct_ppm: None,
            v_op_ppm: None,
            indicators: metrics,
        };
    }
    if let Some(rate_x100) = core_load.facilities_per_100k_x100 {
        metrics.insert(
            String::from("public_facilities_per_100k"),
            (rate_x100 as f64) / 100.0,
        );
    }
    if let Some(exec_ppm) = core_load.loa_execution_ppm {
        metrics.insert(
            String::from("loa_execution_pct"),
            ((exec_ppm as f64) / 10_000.0 * 10.0).round() / 10.0,
        );
    }
    if let Some(auth_pc_cents) = core_load.loa_authorized_per_capita_cents {
        metrics.insert(
            String::from("loa_authorized_per_capita_brl"),
            (auth_pc_cents as f64) / 100.0,
        );
    }

    let is_pilot = hab_por_ct_x100.is_some() || cobertura_pct_x100.is_some();
    let (label, explanation) = match (is_pilot, core_load.level) {
        (true, "severe_underfunding") => (
            "Subfinanciamento / Sobrecarga Severa",
            "Território opera bem acima do parâmetro CONANDA (100 mil hab./CT) ou com baixa cobertura da rede pública — falhas aqui exigem cobrança de orçamento/LOA, não apenas responsabilização da ponta.",
        ),
        (true, "high_load") => (
            "Alta Carga Estrutural",
            "Demanda populacional acima do parâmetro de referência; monitore junto ao orçamento da pasta se há reforço de equipe e equipamentos.",
        ),
        (true, _) => (
            "Carga Dentro da Referência",
            "Cobertura estrutural dentro da referência territorial; atrasos recorrentes tendem a indicar falha de gestão ou omissão administrativa.",
        ),
        (false, "severe_underfunding") => (
            "Subfinanciamento / Baixa Densidade Estrutural",
            "Baixa razão de equipamentos públicos por 100 mil habitantes ou subfinanciamento per capita na LOA (v_struct dominante): exige reforço orçamentário e expansão de rede.",
        ),
        (false, "high_load") => (
            "Alta Carga Estrutural",
            "Densidade da rede física ou dotação per capita abaixo da referência nacional; acompanhe execução da LOA junto à demanda territorial.",
        ),
        (false, _) => (
            "Carga Dentro da Referência",
            "Capacidade instalada compatível com o porte populacional; eventuais atrasos indicam lacuna operacional/gestão (v_op).",
        ),
    };

    StructuralLoadOut {
        level: String::from(core_load.level),
        label: String::from(label),
        explanation: String::from(explanation),
        framing: String::from(core_load.framing),
        v_struct_ppm: core_load.v_struct_ppm,
        v_op_ppm: core_load.v_op_ppm,
        indicators: metrics,
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct MandateAttributionBreakdown {
    pub(crate) authority_unit_id: String,
    pub(crate) signal_ids: Vec<String>,
    pub(crate) in_term_signals: i64,
    pub(crate) pre_term_inherited_signals: i64,
    pub(crate) excluded_pre_term_closed_signals: i64,
    pub(crate) excluded_post_term_signals: i64,
    pub(crate) excluded_unparseable_signals: i64,
    pub(crate) term_start: String,
    pub(crate) term_end: Option<String>,
    pub(crate) effective_window_end: String,
    pub(crate) status: String,
}

pub(crate) fn parse_utc_instant(
    raw: &str,
    date_end_of_day: bool,
) -> Option<chrono::DateTime<chrono::Utc>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&chrono::Utc));
    }
    for fmt in ["%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"] {
        if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(trimmed, fmt) {
            return Some(chrono::DateTime::<chrono::Utc>::from_naive_utc_and_offset(
                naive,
                chrono::Utc,
            ));
        }
    }
    if let Ok(d) = chrono::NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        let naive = if date_end_of_day {
            d.and_hms_opt(23, 59, 59)?
        } else {
            d.and_hms_opt(0, 0, 0)?
        };
        return Some(chrono::DateTime::<chrono::Utc>::from_naive_utc_and_offset(
            naive,
            chrono::Utc,
        ));
    }
    None
}

/// Classifica sinais associados a um mandato dentro da janela temporal `[term_start, min(term_end, now)]`,
/// atribuindo passivos abertos herdados pré-posse sem imputar eventos já encerrados antes da posse (`DEC-023`).
pub(crate) fn classify_mandate_signals(
    authority_unit_id: &str,
    term_start: &str,
    term_end: Option<&str>,
    status: &str,
    now_str: &str,
    candidates: &[(String, String, String, String)],
) -> MandateAttributionBreakdown {
    let now_dt = parse_utc_instant(now_str, true).unwrap_or_else(chrono::Utc::now);
    let start_dt = parse_utc_instant(term_start, false);
    let term_end_clean = term_end.map(str::trim).filter(|s| !s.is_empty());
    let term_end_dt = term_end_clean.and_then(|s| parse_utc_instant(s, true));

    let effective_end_dt = match term_end_dt {
        Some(end_dt) if end_dt < now_dt => end_dt,
        _ => now_dt,
    };
    let effective_window_end = match (term_end_clean, term_end_dt) {
        (Some(te), Some(end_dt)) if end_dt < now_dt => String::from(te),
        _ => String::from(now_str),
    };

    let mut out = MandateAttributionBreakdown {
        authority_unit_id: String::from(authority_unit_id),
        signal_ids: Vec::new(),
        in_term_signals: 0,
        pre_term_inherited_signals: 0,
        excluded_pre_term_closed_signals: 0,
        excluded_post_term_signals: 0,
        excluded_unparseable_signals: 0,
        term_start: String::from(term_start),
        term_end: term_end_clean.map(String::from),
        effective_window_end,
        status: String::from(status),
    };

    for (sig_id, created_at, updated_at, trust_tier) in candidates {
        let Some(created_dt) = parse_utc_instant(created_at, false) else {
            out.excluded_unparseable_signals += 1;
            continue;
        };
        if created_dt > effective_end_dt {
            out.excluded_post_term_signals += 1;
            continue;
        }
        if let Some(s_dt) = start_dt
            && created_dt < s_dt
        {
            let closed_pre_term = trust_tier == "resolved_confirmed"
                && parse_utc_instant(updated_at, false).is_some_and(|u_dt| u_dt < s_dt);
            if closed_pre_term {
                out.excluded_pre_term_closed_signals += 1;
            } else {
                out.pre_term_inherited_signals += 1;
                out.signal_ids.push(sig_id.clone());
            }
            continue;
        }
        out.in_term_signals += 1;
        out.signal_ids.push(sig_id.clone());
    }
    out
}

pub(crate) fn validate_mandate_status_filter(
    mandate_status: Option<&str>,
) -> StoreResult<Option<&'static str>> {
    match mandate_status.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(Some("active")),
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "active" => Ok(Some("active")),
            "ended" => Ok(Some("ended")),
            "suspended" => Ok(Some("suspended")),
            "all" => Ok(None),
            _ => Err(StoreError::BadRequest(format!(
                "mandate_status inválido '{raw}': use 'active', 'ended', 'suspended' ou 'all'."
            ))),
        },
    }
}

pub(crate) fn resolve_mandate_signals_and_attribution(
    conn: &Connection,
    mandate_id: &str,
    now_str: &str,
) -> StoreResult<Option<MandateAttributionBreakdown>> {
    let meta: Option<(String, String, Option<String>, String)> = conn
        .query_row(
            "SELECT authority_unit_id, term_start, term_end, status FROM mandates WHERE id = ?1",
            [mandate_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((auth_id, term_start, term_end, status)) = meta else {
        return Ok(None);
    };
    let mut stmt = conn.prepare(
        "SELECT DISTINCT s.id, s.created_at, s.updated_at, s.trust_tier
         FROM algedonic_signals s
         LEFT JOIN signal_authority_targets sat ON sat.signal_id = s.id
         WHERE (sat.mandate_id = ?1 OR s.primary_authority_unit_id = ?2 OR (sat.authority_unit_id = ?2 AND sat.status != 'reference_only'))
           AND s.trust_tier != 'flagged_anomaly'
         ORDER BY s.created_at ASC, s.id ASC",
    )?;
    let candidates: Vec<(String, String, String, String)> = stmt
        .query_map(params![mandate_id, auth_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Some(classify_mandate_signals(
        &auth_id,
        &term_start,
        term_end.as_deref(),
        &status,
        now_str,
        &candidates,
    )))
}

pub(crate) fn signal_ids_for_entity(
    conn: &Connection,
    entity_type: &str,
    entity_id: &str,
) -> StoreResult<Vec<String>> {
    match entity_type {
        "facility" => {
            let mut stmt =
                conn.prepare("SELECT id FROM algedonic_signals WHERE facility_id = ?1")?;
            let ids = stmt
                .query_map([entity_id], |r| r.get(0))?
                .collect::<Result<Vec<String>, _>>()?;
            Ok(ids)
        }
        "authority" => {
            let mut stmt = conn.prepare(
                "SELECT DISTINCT s.id
                 FROM algedonic_signals s
                 LEFT JOIN signal_authority_targets sat ON sat.signal_id = s.id
                 WHERE s.primary_authority_unit_id = ?1
                    OR (sat.authority_unit_id = ?1 AND sat.status != 'reference_only')",
            )?;
            let ids = stmt
                .query_map([entity_id], |r| r.get(0))?
                .collect::<Result<Vec<String>, _>>()?;
            Ok(ids)
        }
        "territory" => {
            let sql = format!(
                "SELECT id FROM algedonic_signals WHERE territory_id IN ({TERRITORY_SUBTREE_SQL})"
            );
            let mut stmt = conn.prepare(&sql)?;
            let ids = stmt
                .query_map([entity_id], |r| r.get(0))?
                .collect::<Result<Vec<String>, _>>()?;
            Ok(ids)
        }
        "mandate" => {
            let now_str = utc_now_iso();
            let ids = resolve_mandate_signals_and_attribution(conn, entity_id, &now_str)?
                .map(|b| b.signal_ids)
                .unwrap_or_default();
            Ok(ids)
        }
        "contractor" => {
            let mut stmt = conn.prepare(
                "SELECT DISTINCT s.id
                 FROM public_contracts pc
                 JOIN contract_facilities cf ON cf.contract_id = pc.id
                 JOIN algedonic_signals s ON s.facility_id = cf.facility_id
                 WHERE pc.contractor_id = ?1",
            )?;
            let ids = stmt
                .query_map([entity_id], |r| r.get(0))?
                .collect::<Result<Vec<String>, _>>()?;
            Ok(ids)
        }
        _ => Err(StoreError::BadRequest(format!(
            "entity_type inválido: {entity_type}"
        ))),
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct MetricTimeWindow<'a> {
    pub(crate) start_iso: &'a str,
    pub(crate) end_iso: &'a str,
}

fn effective_inherited_sla_and_grace(
    created_at: &str,
    sla_due: Option<&str>,
    win_start_dt: Option<chrono::DateTime<chrono::Utc>>,
) -> (
    bool,
    Option<chrono::DateTime<chrono::Utc>>,
    Option<chrono::DateTime<chrono::Utc>>,
) {
    let sla_dt = sla_due.and_then(|s| parse_utc_instant(s, true));
    let created_dt = (!created_at.trim().is_empty())
        .then(|| parse_utc_instant(created_at, false))
        .flatten();
    if let (Some(ws), Some(c_dt)) = (win_start_dt, created_dt)
        && c_dt < ws
    {
        let grace_end = ws + chrono::Duration::days(INHERITED_SLA_GRACE_DAYS);
        let eff_sla = Some(match sla_dt {
            Some(s) => s.max(grace_end),
            None => grace_end,
        });
        return (true, eff_sla, Some(grace_end));
    }
    if let (Some(ws), Some(s)) = (win_start_dt, sla_dt)
        && s < ws
    {
        let grace_end = ws + chrono::Duration::days(INHERITED_SLA_GRACE_DAYS);
        return (true, Some(grace_end), Some(grace_end));
    }
    (false, sla_dt, None)
}

pub(crate) type ReputationSignalRow = (String, String, i64, Option<String>, String, String);

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn aggregate_reputation_inputs(
    signal_rows: &[(String, String, i64, Option<String>, String)],
    event_rows: &[(String, String, String, String)],
    now_str: &str,
    window: Option<MetricTimeWindow<'_>>,
    min_quorum: i64,
    deltas: TemporalDeltas,
) -> (ReputationInput, Vec<String>) {
    let with_created: Vec<ReputationSignalRow> = signal_rows
        .iter()
        .map(|(id, tier, stage, sla, upd)| {
            (
                id.clone(),
                tier.clone(),
                *stage,
                sla.clone(),
                upd.clone(),
                String::new(),
            )
        })
        .collect();
    aggregate_reputation_inputs_with_created(&with_created, event_rows, now_str, window, min_quorum, deltas)
}

pub(crate) fn aggregate_reputation_inputs_with_created(
    signal_rows: &[ReputationSignalRow],
    event_rows: &[(String, String, String, String)],
    now_str: &str,
    window: Option<MetricTimeWindow<'_>>,
    min_quorum: i64,
    deltas: TemporalDeltas,
) -> (ReputationInput, Vec<String>) {
    let win_start_dt = window.and_then(|w| parse_utc_instant(w.start_iso, false));
    let win_end_dt = window.and_then(|w| parse_utc_instant(w.end_iso, true));
    let eval_end_dt = win_end_dt.or_else(|| parse_utc_instant(now_str, true));

    let total = signal_rows.len() as i64;
    let mut eligible = 0_i64;
    let mut open_cnt = 0_i64;
    let mut confirmed = 0_i64;
    let mut overdue = 0_i64;
    let mut eligible_ids: Vec<String> = Vec::new();

    for (id, tier, stage, sla_due, updated_at, created_at) in signal_rows {
        let upd_dt_opt = if win_end_dt.is_some() || (win_start_dt.is_some() && tier != "resolved_confirmed") {
            parse_utc_instant(updated_at, false)
        } else {
            None
        };
        let resolved_in_window = if tier == "resolved_confirmed" {
            match win_end_dt {
                Some(end_dt) => upd_dt_opt.is_some_and(|u_dt| u_dt <= end_dt),
                None => true,
            }
        } else {
            false
        };
        let resolved_upd_unparseable =
            tier == "resolved_confirmed" && win_end_dt.is_some() && upd_dt_opt.is_none();
        let resolved_after_window =
            tier == "resolved_confirmed" && win_end_dt.is_some() && upd_dt_opt.is_some() && !resolved_in_window;
        if OPEN_TIERS.contains(&tier.as_str()) || resolved_after_window {
            open_cnt += 1;
        }
        if ELIGIBLE_TIERS.contains(&tier.as_str()) {
            eligible += 1;
            eligible_ids.push(id.clone());
            if resolved_in_window {
                confirmed += 1;
            } else if !resolved_upd_unparseable {
                let (is_inherited, eff_sla_dt, grace_end_dt) =
                    effective_inherited_sla_and_grace(created_at, sla_due.as_deref(), win_start_dt);
                let in_transition_grace = is_inherited
                    && match (grace_end_dt, eval_end_dt) {
                        (Some(ge), Some(ed)) => ed <= ge,
                        _ => false,
                    };
                let escalated_in_term = match (win_start_dt, upd_dt_opt) {
                    (Some(ws), Some(u_dt)) => u_dt >= ws,
                    _ => false,
                };
                let is_past_sla = match (eff_sla_dt, eval_end_dt) {
                    (Some(eff_sla), Some(end_dt)) => eff_sla < end_dt,
                    _ => false,
                };
                let legacy_escalated_count =
                    (tier == "escalated" || *stage > 1) && (!in_transition_grace || escalated_in_term);
                if legacy_escalated_count || is_past_sla {
                    overdue += 1;
                }
            }
        }
    }

    let mut responded_signals: HashSet<&str> = HashSet::new();
    let mut contested_signals: HashSet<&str> = HashSet::new();
    for (sig_id, ev_kind, resp_kind, ev_created_at) in event_rows {
        if window.is_some() {
            let Some(ev_dt) = parse_utc_instant(ev_created_at, false) else {
                continue;
            };
            if let Some(s_dt) = win_start_dt
                && ev_dt < s_dt
            {
                continue;
            }
            if let Some(e_dt) = win_end_dt
                && ev_dt > e_dt
            {
                continue;
            }
        }
        if ev_kind == "authority_response" && resp_kind == "substantive_response" {
            responded_signals.insert(sig_id.as_str());
        } else if ev_kind == "response_contested_by_community" {
            contested_signals.insert(sig_id.as_str());
        }
    }
    let responses_total = responded_signals.len() as i64;
    let contested_responses = contested_signals.len() as i64;

    (
        ReputationInput {
            total_signals: total,
            eligible_signals: eligible,
            open_signals: open_cnt,
            confirmed_resolutions: confirmed,
            responses_total,
            contested_responses,
            overdue_or_escalated: overdue,
            min_quorum,
            deltas,
        },
        eligible_ids,
    )
}

pub(crate) const TEMPORAL_DELTA_MIN_QUORUM: i64 = 3;
pub(crate) const INHERITED_SLA_GRACE_DAYS: i64 = 15;

/// Filtra apenas sinais cujo ciclo legal de SLA já amadureceu antes de `eval_end`
/// (eliminando viés de censura à direita em relatos recém-abertos ainda dentro do prazo)
/// e divide em duas metades com quórum mínimo >= 3 (`TEMPORAL_DELTA_MIN_QUORUM`).
pub(crate) fn partition_matured_delta_ids(
    rows: &[(String, Option<String>, String)],
    now_str: &str,
    window: Option<MetricTimeWindow<'_>>,
) -> Option<(Vec<String>, Vec<String>)> {
    let win_start_dt = window.and_then(|w| parse_utc_instant(w.start_iso, false));
    let win_end_dt = window.and_then(|w| parse_utc_instant(w.end_iso, true));
    let eval_end_dt = win_end_dt.or_else(|| parse_utc_instant(now_str, true));
    let mut matured: Vec<String> = Vec::with_capacity(rows.len());
    for (id, sla_due, created_at) in rows {
        let is_matured = match eval_end_dt {
            None => true,
            Some(end_dt) => {
                let (is_inherited, eff_sla_dt, _) =
                    effective_inherited_sla_and_grace(created_at, sla_due.as_deref(), win_start_dt);
                if let Some(sla_dt) = eff_sla_dt {
                    sla_dt < end_dt
                } else if !is_inherited && let Some(c_dt) = parse_utc_instant(created_at, false) {
                    c_dt + chrono::Duration::days(INHERITED_SLA_GRACE_DAYS) <= end_dt
                } else {
                    false
                }
            }
        };
        if is_matured {
            matured.push(id.clone());
        }
    }
    let min_per_half = TEMPORAL_DELTA_MIN_QUORUM as usize;
    if matured.len() < min_per_half * 2 {
        return None;
    }
    let mid = matured.len() / 2;
    Some((matured[..mid].to_vec(), matured[mid..].to_vec()))
}

fn compute_temporal_deltas(
    conn: &Connection,
    signal_ids: &[String],
    now_str: &str,
    authority_filter: Option<&str>,
    window: Option<MetricTimeWindow<'_>>,
) -> StoreResult<TemporalDeltas> {
    let min_total = (TEMPORAL_DELTA_MIN_QUORUM as usize) * 2;
    if signal_ids.len() < min_total {
        return Ok(TemporalDeltas::default());
    }
    let ep = vec!["?"; ELIGIBLE_TIERS.len()].join(",");
    let sql = format!(
        "SELECT id, sla_due_at, created_at FROM algedonic_signals
         WHERE id IN ({JSON_ARRAY_SUBQUERY_SQL}) AND trust_tier IN ({ep})
         ORDER BY created_at ASC, id ASC"
    );
    let mut bind: Vec<String> = Vec::with_capacity(1 + ELIGIBLE_TIERS.len());
    bind.push(encode_sql_id_list(signal_ids)?);
    bind.extend(ELIGIBLE_TIERS.iter().map(|&s| String::from(s)));

    let mut stmt = conn.prepare(&sql)?;
    let ordered_rows: Vec<(String, Option<String>, String)> = stmt
        .query_map(params_from_iter(bind.iter()), |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let Some((earlier_ids, recent_ids)) = partition_matured_delta_ids(&ordered_rows, now_str, window) else {
        return Ok(TemporalDeltas::default());
    };

    let earlier = compute_metrics_for_signals_windowed(
        conn,
        &earlier_ids,
        now_str,
        TEMPORAL_DELTA_MIN_QUORUM,
        false,
        authority_filter,
        window,
    )?;
    let recent = compute_metrics_for_signals_windowed(
        conn,
        &recent_ids,
        now_str,
        TEMPORAL_DELTA_MIN_QUORUM,
        false,
        authority_filter,
        window,
    )?;

    let diff = |r: Option<i64>, e: Option<i64>| match (r, e) {
        (Some(rv), Some(ev)) => Some(rv - ev),
        _ => None,
    };

    Ok(TemporalDeltas {
        resolution_confirmed_ppm: diff(
            recent.resolution_confirmed_ppm,
            earlier.resolution_confirmed_ppm,
        ),
        sla_compliance_ppm: diff(recent.sla_compliance_ppm, earlier.sla_compliance_ppm),
        response_integrity_ppm: diff(
            recent.response_integrity_ppm,
            earlier.response_integrity_ppm,
        ),
    })
}

pub(crate) fn compute_metrics_for_signals(
    conn: &Connection,
    signal_ids: &[String],
    now_str: &str,
    min_quorum: i64,
    include_temporal_delta: bool,
    authority_filter: Option<&str>,
) -> StoreResult<ReputationMetrics> {
    compute_metrics_for_signals_windowed(
        conn,
        signal_ids,
        now_str,
        min_quorum,
        include_temporal_delta,
        authority_filter,
        None,
    )
}

pub(crate) fn compute_metrics_for_signals_windowed(
    conn: &Connection,
    signal_ids: &[String],
    now_str: &str,
    min_quorum: i64,
    include_temporal_delta: bool,
    authority_filter: Option<&str>,
    window: Option<MetricTimeWindow<'_>>,
) -> StoreResult<ReputationMetrics> {
    if signal_ids.is_empty() {
        return Ok(compute_anti_shadow_reputation(ReputationInput {
            total_signals: 0,
            eligible_signals: 0,
            open_signals: 0,
            confirmed_resolutions: 0,
            responses_total: 0,
            contested_responses: 0,
            overdue_or_escalated: 0,
            min_quorum,
            deltas: TemporalDeltas::default(),
        }));
    }

    let sids_json = encode_sql_id_list(signal_ids)?;
    let sql = format!(
        "SELECT id, trust_tier, current_escalation_stage, sla_due_at, updated_at, created_at
         FROM algedonic_signals
         WHERE id IN ({JSON_ARRAY_SUBQUERY_SQL})"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows: Vec<(String, String, i64, Option<String>, String, String)> = stmt
        .query_map([&sids_json], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let (_, eligible_ids) = aggregate_reputation_inputs_with_created(
        &rows,
        &[],
        now_str,
        window,
        min_quorum,
        TemporalDeltas::default(),
    );

    let mut event_rows: Vec<(String, String, String, String)> = Vec::new();
    if !eligible_ids.is_empty() {
        let mut ev_sql = format!(
            "SELECT signal_id, event_kind, COALESCE(response_kind, ''), created_at
             FROM authority_events
             WHERE signal_id IN ({JSON_ARRAY_SUBQUERY_SQL})"
        );
        let mut ev_bind: Vec<String> = vec![encode_sql_id_list(&eligible_ids)?];
        if let Some(auth_id) = authority_filter.filter(|s| !s.trim().is_empty()) {
            ev_sql.push_str(" AND authority_unit_id = ?");
            ev_bind.push(String::from(auth_id));
        }
        let mut ev_stmt = conn.prepare(&ev_sql)?;
        event_rows = ev_stmt
            .query_map(params_from_iter(ev_bind.iter()), |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
    }

    let deltas = if include_temporal_delta {
        compute_temporal_deltas(conn, signal_ids, now_str, authority_filter, window)?
    } else {
        TemporalDeltas::default()
    };

    let (rep_input, _) = aggregate_reputation_inputs_with_created(
        &rows,
        &event_rows,
        now_str,
        window,
        min_quorum,
        deltas,
    );
    Ok(compute_anti_shadow_reputation(rep_input))
}

/// Constrói JSON determinístico de dispersão entre subunidades respeitando quórum mínimo e cobertura de Manski (`DEC-075`).
pub(crate) fn build_subunit_dispersion_json(
    subunits_total: usize,
    subunits_with_signals: usize,
    degraded: i64,
    floors: &mut [(i64, String, String)],
) -> Value {
    let observed_coverage_ppm = if subunits_total > 0 {
        i64::try_from(
            (i128::from(floors.len() as i64) * i128::from(SCALE))
                / i128::from(subunits_total as i64),
        )
        .unwrap_or(SCALE)
        .clamp(0, SCALE)
    } else {
        0
    };
    let unobserved_subunits_warning = floors.len() < subunits_total;

    if floors.is_empty() {
        return json!({
            "subunits_total": subunits_total,
            "subunits_with_signals": subunits_with_signals,
            "subunits_meeting_quorum": 0,
            "subunits_degraded": 0,
            "observed_coverage_ppm": observed_coverage_ppm,
            "unobserved_subunits_warning": unobserved_subunits_warning,
            "best_floor_pct": null,
            "worst_floor_pct": null,
            "dispersion_pct": null,
        });
    }

    floors.sort_by_key(|x| x.0);
    let (worst_ppm, ref worst_id, ref worst_name) = floors[0];
    let (best_ppm, ref best_id, ref best_name) = floors[floors.len() - 1];
    json!({
        "subunits_total": subunits_total,
        "subunits_with_signals": subunits_with_signals,
        "subunits_meeting_quorum": floors.len(),
        "subunits_degraded": degraded,
        "observed_coverage_ppm": observed_coverage_ppm,
        "unobserved_subunits_warning": unobserved_subunits_warning,
        "best_floor_pct": ppm_to_pct_opt(Some(best_ppm)),
        "best_subunit": { "id": best_id, "name": best_name },
        "worst_floor_pct": ppm_to_pct_opt(Some(worst_ppm)),
        "worst_subunit": { "id": worst_id, "name": worst_name },
        "dispersion_pct": ppm_to_pct_opt(Some(best_ppm - worst_ppm)),
    })
}

fn compute_subunit_dispersion(
    conn: &Connection,
    entity_type: &str,
    entity_id: &str,
    now_str: &str,
) -> StoreResult<Option<Value>> {
    let (sub_rows, sub_type): (Vec<(String, String)>, &str) = match entity_type {
        "authority" => {
            let mut stmt = conn.prepare(
                "SELECT id, name FROM public_facilities WHERE managing_authority_id = ?1",
            )?;
            let rows = stmt
                .query_map([entity_id], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            (rows, "facility")
        }
        "territory" => {
            let mut stmt =
                conn.prepare("SELECT id, name FROM territories WHERE parent_id = ?1")?;
            let rows = stmt
                .query_map([entity_id], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            (rows, "territory")
        }
        _ => return Ok(None),
    };

    let mut floors: Vec<(i64, String, String)> = Vec::new();
    let mut degraded = 0_i64;
    let mut subunits_with_signals = 0_usize;
    for (sid, sname) in &sub_rows {
        let sids = signal_ids_for_entity(conn, sub_type, sid)?;
        if sids.is_empty() {
            continue;
        }
        subunits_with_signals += 1;
        let m = compute_metrics_for_signals(conn, &sids, now_str, DEFAULT_MIN_QUORUM, false, None)?;
        if let Some(floor) = m.leontief_floor_ppm
            && m.verdict != ReputationVerdict::InsufficientData
        {
            floors.push((floor, sid.clone(), sname.clone()));
            if floor < INTERIOR_THRESHOLD_PPM {
                degraded += 1;
            }
        }
    }

    Ok(Some(build_subunit_dispersion_json(
        sub_rows.len(),
        subunits_with_signals,
        degraded,
        &mut floors,
    )))
}

fn cached_structural_load(
    conn: &Connection,
    cache: &mut HashMap<Option<String>, StructuralLoadOut>,
    territory_id: &Option<String>,
) -> StoreResult<StructuralLoadOut> {
    if let Some(hit) = cache.get(territory_id) {
        return Ok(hit.clone());
    }
    let val = evaluate_structural_load(conn, territory_id.as_deref())?;
    cache.insert(territory_id.clone(), val.clone());
    Ok(val)
}

fn cached_official_outcome(
    conn: &Connection,
    cache: &mut HashMap<Option<String>, Option<OfficialOutcomeIndexOut>>,
    territory_id: &Option<String>,
) -> StoreResult<Option<OfficialOutcomeIndexOut>> {
    if let Some(hit) = cache.get(territory_id) {
        return Ok(hit.clone());
    }
    let val = evaluate_official_outcome_index(conn, territory_id.as_deref())?;
    cache.insert(territory_id.clone(), val.clone());
    Ok(val)
}

/// Calcula o `Level1Cue` (1 byte = 8 bits, <= 10 bits/s) diretamente dos estados reais
/// de reputação, índice oficial e semântica Codd 4-estados, sem sombreamento de `Epistemic`.
#[must_use]
pub fn compute_level1_cue_from_profile(
    reputation: &ReputationMetricsOut,
    oi: Option<&OfficialOutcomeIndexOut>,
) -> Level1Cue {
    let vital_alert = oi.is_some_and(|o| o.critical_vital_alert);
    let opacity_alert = oi.is_some_and(|o| o.opacity_alert);
    let blind_spot_warning = oi
        .and_then(|o| o.epistemic_blind_spot.as_ref())
        .is_some_and(|b| b.warning);

    // DEC-040(a): Parada algedônica (`algedonic_halt`) reservada exclusivamente a violação
    // física/vital em tempo real ou canal crítico, nunca para indicadores censitários/reputação retrospectiva.
    let algedonic = false;

    let codd_status = if (reputation.verdict == "insufficient_data"
        && reputation.total_signals == 0
        && oi.is_none_or(|o| o.audited_metrics_count == 0))
        || (reputation.response_integrity_ppm.is_none() && reputation.eligible_signals > 0)
    {
        CoddStatusTag::ApplicableUnknown
    } else if oi.is_some_and(|o| o.inapplicable_sources > 0 && o.ingested_sources == 0) {
        CoddStatusTag::Inapplicable
    } else {
        CoddStatusTag::Known
    };

    // P1-3B1: Verdadeiro `argmin` sobre eixos numéricos presentes de `oi`:
    // colapsos oficiais (< 500k) decidem pelo menor eixo; apenas fronteiras (500k..750k) não
    // podem sombrear um colapso de governança (`reputation.verdict == "collapse"` / `opacity_alert`).
    let min_oi_pair = oi.and_then(|o| {
        [
            (BindingAxisTag::Vital, o.s_vital_ppm),
            (BindingAxisTag::Epistemic, o.s_epi_ppm),
            (BindingAxisTag::Governance, o.s_gov_ppm),
        ]
        .into_iter()
        .filter_map(|(tag, val)| val.map(|v| (tag, v)))
        .min_by_key(|&(_, v)| v)
    });
    let gov_collapse =
        (reputation.eligible_signals > 0 && reputation.verdict == "collapse") || opacity_alert;
    let oi_inconclusive = oi.is_some_and(|o| o.binding_axis_inconclusive);

    let binding_axis = if !oi_inconclusive
        && let Some((min_tag, min_val)) = min_oi_pair
        && min_val < 500_000
    {
        min_tag
    } else if gov_collapse {
        BindingAxisTag::Governance
    } else if vital_alert {
        BindingAxisTag::Vital
    } else if oi_inconclusive {
        BindingAxisTag::None
    } else if let Some((min_tag, min_val)) = min_oi_pair
        && min_val < 750_000
    {
        min_tag
    } else if oi.and_then(|o| o.binding_axis.as_deref()) == Some("vital") {
        BindingAxisTag::Vital
    } else if oi.and_then(|o| o.binding_axis.as_deref()) == Some("governance") {
        BindingAxisTag::Governance
    } else if blind_spot_warning
        || oi.and_then(|o| o.binding_axis.as_deref()) == Some("epistemic")
    {
        BindingAxisTag::Epistemic
    } else if reputation.binding_axis.is_some() {
        BindingAxisTag::Governance
    } else {
        BindingAxisTag::None
    };

    let is_incomplete = (reputation.total_signals == 0 && oi.is_none())
        || (reputation.verdict == "insufficient_data" && blind_spot_warning)
        || (reputation.verdict == "insufficient_data"
            && oi.is_none_or(|o| o.audited_metrics_count == 0));
    let gov_floor_breached =
        opacity_alert || reputation.verdict == "collapse" || reputation.rapid_degradation_alert;

    let regime_tag = if is_incomplete {
        RegimeTag::Quarantine
    } else if vital_alert || gov_floor_breached {
        RegimeTag::InwardAction
    } else if reputation.verdict == "boundary"
        || oi.is_some_and(|o| o.verdict_code == "moderate_outcomes")
        || codd_status == CoddStatusTag::ApplicableUnknown
    {
        RegimeTag::ReversibleFractionalProbe
    } else if reputation.verdict == "interior"
        || oi.is_some_and(|o| o.verdict_code == "strong_outcomes")
    {
        RegimeTag::BufferedAction
    } else {
        RegimeTag::ReversibleFractionalProbe
    };

    Level1Cue {
        regime: regime_tag,
        binding_axis,
        algedonic,
        codd_status,
    }
}

/// Atualiza o snapshot estocológico materializado de um território em `territory_stoch_snapshots`.
pub fn refresh_territory_stoch_snapshot(conn: &Connection, territory_id: &str) -> StoreResult<()> {
    let row: Option<(String, String)> = conn
        .query_row(
            "SELECT name, level FROM territories WHERE id = ?1",
            [territory_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((name, level)) = row else {
        return Ok(());
    };
    let uf_code = territory_id
        .strip_prefix("br-")
        .and_then(|s| s.split('-').next())
        .filter(|uf| uf.len() == 2 && uf.chars().all(|c| c.is_ascii_alphabetic()))
        .map(|uf| uf.to_ascii_uppercase());

    let now_str = utc_now_iso();
    let sids = signal_ids_for_entity(conn, "territory", territory_id)?;
    let rep: ReputationMetricsOut =
        compute_metrics_for_signals(conn, &sids, &now_str, DEFAULT_MIN_QUORUM, false, None)?
            .into();
    let load = evaluate_structural_load(conn, Some(territory_id))?;
    let oi = evaluate_official_outcome_index(conn, Some(territory_id))?;
    let cue = compute_level1_cue_from_profile(&rep, oi.as_ref());

    conn.execute(
        "INSERT INTO territory_stoch_snapshots (
            territory_id, territory_name, territory_level, uf_code, level1_packed_byte,
            reputation_verdict, leontief_floor_ppm, official_score_ppm,
            s_epi_ppm, s_vital_ppm, s_gov_ppm, v_struct_ppm, v_op_ppm,
            critical_vital_alert, opacity_alert, blind_spot_warning, computed_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
        ON CONFLICT(territory_id) DO UPDATE SET
            territory_name = excluded.territory_name,
            territory_level = excluded.territory_level,
            uf_code = excluded.uf_code,
            level1_packed_byte = excluded.level1_packed_byte,
            reputation_verdict = excluded.reputation_verdict,
            leontief_floor_ppm = excluded.leontief_floor_ppm,
            official_score_ppm = excluded.official_score_ppm,
            s_epi_ppm = excluded.s_epi_ppm,
            s_vital_ppm = excluded.s_vital_ppm,
            s_gov_ppm = excluded.s_gov_ppm,
            v_struct_ppm = excluded.v_struct_ppm,
            v_op_ppm = excluded.v_op_ppm,
            critical_vital_alert = excluded.critical_vital_alert,
            opacity_alert = excluded.opacity_alert,
            blind_spot_warning = excluded.blind_spot_warning,
            computed_at = excluded.computed_at",
        params![
            territory_id,
            name,
            level,
            uf_code,
            i64::from(cue.pack()),
            rep.verdict,
            rep.leontief_floor_ppm,
            oi.as_ref().and_then(|o| o.final_score_ppm),
            oi.as_ref().and_then(|o| o.s_epi_ppm),
            oi.as_ref().and_then(|o| o.s_vital_ppm),
            oi.as_ref().and_then(|o| o.s_gov_ppm),
            load.v_struct_ppm,
            load.v_op_ppm,
            i64::from(oi.as_ref().is_some_and(|o| o.critical_vital_alert)),
            i64::from(oi.as_ref().is_some_and(|o| o.opacity_alert)),
            i64::from(
                oi.as_ref()
                    .and_then(|o| o.epistemic_blind_spot.as_ref())
                    .is_some_and(|b| b.warning)
            ),
            now_str,
        ],
    )?;
    Ok(())
}

/// Materializa snapshots para todos os municípios (ou até `limit`) sem truncamento alfabético.
pub fn refresh_all_territory_stoch_snapshots(
    conn: &Connection,
    limit: Option<usize>,
) -> StoreResult<usize> {
    let mut sql = String::from(
        "SELECT id FROM territories WHERE level = 'municipality' ORDER BY id ASC",
    );
    if let Some(lim) = limit {
        sql.push_str(&format!(" LIMIT {}", lim.max(1)));
    }
    let mut stmt = conn.prepare(&sql)?;
    let ids: Vec<String> = stmt
        .query_map([], |r| r.get(0))?
        .collect::<Result<Vec<_>, _>>()?;
    let mut updated = 0usize;
    for id in &ids {
        refresh_territory_stoch_snapshot(conn, id)?;
        updated += 1;
    }
    Ok(updated)
}

/// Ordenação diagnóstica não-comparativa (DEC-003): prioriza alertas vitais, opacidade
/// verificada, ponto cego epistêmico, severidade de regime/quórum e ordem alfabética,
/// evitando qualquer placar competitivo por nota percentual.
pub(crate) fn diagnostic_priority_key(
    item: &ReputationRankingItemOut,
) -> (u8, u8, u8, u8, u8, u8, String, String) {
    let oi = item.official_outcome_index.as_ref();
    let critical_vital = u8::from(!oi.is_some_and(|o| o.critical_vital_alert));
    let opacity = u8::from(!oi.is_some_and(|o| o.opacity_alert));
    let blind_spot = u8::from(
        !oi.and_then(|o| o.epistemic_blind_spot.as_ref())
            .is_some_and(|b| b.warning),
    );
    let shadow_or_drop = u8::from(
        !(item.reputation.shadow_masking_risk || item.reputation.rapid_degradation_alert),
    );
    let regime_bucket = match item.reputation.verdict.as_str() {
        "collapse" => 0,
        "boundary" => 1,
        "insufficient_data" if item.reputation.total_signals > 0 => 2,
        "interior" => 3,
        _ => 4,
    };
    let codd_amark = u8::from(
        !(item.reputation.responses_total == 0 && item.reputation.eligible_signals > 0),
    );
    (
        critical_vital,
        opacity,
        blind_spot,
        shadow_or_drop,
        regime_bucket,
        codd_amark,
        item.name.to_lowercase(),
        item.entity_id.clone(),
    )
}

pub fn get_reputation_rankings(
    conn: &Connection,
    entity_type: &str,
    query: Option<&str>,
    limit: usize,
    min_quorum: Option<i64>,
) -> StoreResult<Vec<ReputationRankingItemOut>> {
    get_reputation_rankings_scoped(conn, entity_type, query, None, limit, min_quorum)
}

pub fn get_reputation_rankings_scoped(
    conn: &Connection,
    entity_type: &str,
    query: Option<&str>,
    territory_scope_id: Option<&str>,
    limit: usize,
    min_quorum: Option<i64>,
) -> StoreResult<Vec<ReputationRankingItemOut>> {
    get_reputation_rankings_with_status(
        conn,
        entity_type,
        query,
        territory_scope_id,
        limit,
        min_quorum,
        None,
    )
}

pub fn get_reputation_rankings_with_status(
    conn: &Connection,
    entity_type: &str,
    query: Option<&str>,
    territory_scope_id: Option<&str>,
    limit: usize,
    min_quorum: Option<i64>,
    mandate_status: Option<&str>,
) -> StoreResult<Vec<ReputationRankingItemOut>> {
    let resolved_mandate_status = validate_mandate_status_filter(mandate_status)?;
    if !matches!(
        entity_type,
        "authority" | "facility" | "territory" | "mandate" | "contractor"
    ) {
        return Err(StoreError::BadRequest(String::from(
            "entity_type deve ser 'authority', 'facility', 'territory', 'mandate' ou 'contractor'.",
        )));
    }

    let mq = min_quorum.unwrap_or(DEFAULT_MIN_QUORUM);
    let now_str = utc_now_iso();
    let q_like = query
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("%{}%", s.to_lowercase()));

    let scope_id_opt = territory_scope_id.map(str::trim).filter(|s| !s.is_empty());
    let allowed_scope: Option<HashSet<String>> = if let Some(scope_id) = scope_id_opt
        && matches!(entity_type, "authority" | "mandate" | "contractor")
    {
        let mut allowed: HashSet<String> = crate::routing_repo::get_territory_descendants(conn, scope_id)?
            .into_iter()
            .collect();
        if let Ok(anc) = get_territory_ancestry(conn, scope_id) {
            for a in anc {
                allowed.insert(a);
            }
        }
        Some(allowed)
    } else {
        None
    };

    let mut load_cache: HashMap<Option<String>, StructuralLoadOut> = HashMap::new();
    let mut outcome_cache: HashMap<Option<String>, Option<OfficialOutcomeIndexOut>> = HashMap::new();
    let mut items: Vec<ReputationRankingItemOut> = Vec::new();

    match entity_type {
        "authority" => {
            let mut sql = String::from(
                "SELECT u.id, u.name, u.branch, u.unit_kind, u.scope_level,
                        (SELECT at.territory_id
                         FROM authority_territories at
                         JOIN territories t ON t.id = at.territory_id
                         WHERE at.authority_unit_id = u.id
                         ORDER BY CASE t.level
                             WHEN 'municipality' THEN 0
                             WHEN 'rpa_or_district' THEN 1
                             WHEN 'neighborhood' THEN 2
                             WHEN 'state' THEN 3
                             ELSE 4
                         END
                         LIMIT 1) AS primary_territory_id
                 FROM authority_units u
                 WHERE u.active = 1 AND u.can_receive_direct_dispatch = 1",
            );
            let mut bind: Vec<String> = Vec::new();
            if let Some(scope_id) = scope_id_opt {
                sql.push_str(&format!(
                    " AND EXISTS (SELECT 1 FROM authority_territories at2 WHERE at2.authority_unit_id = u.id AND (at2.territory_id IN ({TERRITORY_SUBTREE_SQL}) OR at2.territory_id IN ({TERRITORY_ANCESTRY_SQL})))"
                ));
                bind.push(scope_id.to_owned());
                bind.push(scope_id.to_owned());
            }
            if let Some(ref ql) = q_like {
                sql.push_str(" AND LOWER(u.name) LIKE ?");
                bind.push(ql.clone());
            }
            sql.push_str(" ORDER BY u.name ASC");
            if scope_id_opt.is_none() {
                sql.push_str(" LIMIT 250");
            }

            let mut stmt = conn.prepare(&sql)?;
            let rows: Vec<(String, String, String, String, String, Option<String>)> = stmt
                .query_map(params_from_iter(bind.iter()), |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;

            for (id, name, branch, kind, scope, pterr) in rows {
                if let Some(ref allowed) = allowed_scope
                    && !pterr.as_deref().is_some_and(|tid| allowed.contains(tid))
                {
                    continue;
                }
                let sids = signal_ids_for_entity(conn, "authority", &id)?;
                let m = compute_metrics_for_signals(conn, &sids, &now_str, mq, true, Some(&id))?;
                let load = cached_structural_load(conn, &mut load_cache, &pterr)?;
                let outcome = cached_official_outcome(conn, &mut outcome_cache, &pterr)?;
                let rep: ReputationMetricsOut = m.into();
                let packed = compute_level1_cue_from_profile(&rep, outcome.as_ref()).pack();
                items.push(ReputationRankingItemOut {
                    entity_type: String::from("authority"),
                    entity_id: id,
                    name,
                    subtitle: format!("{branch} · {kind} · {scope}"),
                    territory_id: pterr,
                    reputation: rep,
                    structural_load: load,
                    official_outcome_index: outcome,
                    disclosure_level1_packed_byte: packed,
                });
            }
        }
        "facility" => {
            let mut sql = String::from(
                "SELECT f.id, f.name, f.facility_type, f.managing_sphere, f.territory_id,
                        t.name AS territory_name
                 FROM public_facilities f
                 LEFT JOIN territories t ON t.id = f.territory_id",
            );
            let mut clauses: Vec<String> = Vec::new();
            let mut bind: Vec<String> = Vec::new();
            if let Some(scope_id) = scope_id_opt {
                clauses.push(format!("f.territory_id IN ({TERRITORY_SUBTREE_SQL})"));
                bind.push(scope_id.to_owned());
            }
            if let Some(ref ql) = q_like {
                clauses.push(String::from(
                    "(LOWER(f.name) LIKE ? OR LOWER(COALESCE(t.name, '')) LIKE ?)",
                ));
                bind.push(ql.clone());
                bind.push(ql.clone());
            }
            if !clauses.is_empty() {
                sql.push_str(" WHERE ");
                sql.push_str(&clauses.join(" AND "));
            }
            sql.push_str(" ORDER BY f.name ASC");
            if scope_id_opt.is_none() {
                sql.push_str(" LIMIT 250");
            }

            let mut stmt = conn.prepare(&sql)?;
            let rows: Vec<(String, String, String, String, String, Option<String>)> = stmt
                .query_map(params_from_iter(bind.iter()), |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;

            for (id, name, ftype, sphere, tid, tname) in rows {
                let sids = signal_ids_for_entity(conn, "facility", &id)?;
                let m = compute_metrics_for_signals(conn, &sids, &now_str, mq, true, None)?;
                let tid_opt = Some(tid.clone());
                let load = cached_structural_load(conn, &mut load_cache, &tid_opt)?;
                let loc = tname.unwrap_or_else(|| tid.clone());
                let rep: ReputationMetricsOut = m.into();
                let packed = compute_level1_cue_from_profile(&rep, None).pack();
                items.push(ReputationRankingItemOut {
                    entity_type: String::from("facility"),
                    entity_id: id,
                    name,
                    subtitle: format!("{ftype} ({sphere}) · {loc}"),
                    territory_id: tid_opt,
                    reputation: rep,
                    structural_load: load,
                    official_outcome_index: None,
                    disclosure_level1_packed_byte: packed,
                });
            }
        }
        "territory" => {
            // Usa snapshots materializados quando presentes (sem truncamento na letra A).
            let mut snap_sql = String::from(
                "SELECT territory_id, territory_name, territory_level
                 FROM territory_stoch_snapshots
                 WHERE 1=1",
            );
            let mut snap_bind: Vec<String> = Vec::new();
            if let Some(scope_id) = scope_id_opt {
                snap_sql.push_str(&format!(" AND territory_id IN ({TERRITORY_SUBTREE_SQL})"));
                snap_bind.push(scope_id.to_owned());
            }
            if let Some(ref ql) = q_like {
                snap_sql.push_str(" AND LOWER(territory_name) LIKE ?");
                snap_bind.push(ql.clone());
            }
            snap_sql.push_str(
                " ORDER BY critical_vital_alert DESC, opacity_alert DESC, blind_spot_warning DESC,
                           CASE reputation_verdict
                               WHEN 'collapse' THEN 0
                               WHEN 'boundary' THEN 1
                               WHEN 'insufficient_data' THEN 2
                               ELSE 3
                           END ASC,
                           territory_name ASC
                  LIMIT ?",
            );
            let mut snap_stmt = conn.prepare(&snap_sql)?;
            let mut snap_params: Vec<rusqlite::types::Value> =
                snap_bind.iter().map(|s| rusqlite::types::Value::from(s.clone())).collect();
            snap_params.push(rusqlite::types::Value::from((limit.max(1) * 2) as i64));
            let snap_rows: Vec<(String, String, String)> = snap_stmt
                .query_map(params_from_iter(snap_params.iter()), |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?
                .collect::<Result<Vec<_>, _>>()?;

            let rows: Vec<(String, String, String)> = if !snap_rows.is_empty() {
                snap_rows
            } else {
                let mut sql = String::from(
                    "SELECT id, name, level
                     FROM territories
                     WHERE level IN ('municipality', 'rpa_or_district', 'neighborhood')",
                );
                let mut bind: Vec<String> = Vec::new();
                if let Some(scope_id) = scope_id_opt {
                    sql.push_str(&format!(" AND id IN ({TERRITORY_SUBTREE_SQL})"));
                    bind.push(scope_id.to_owned());
                } else {
                    sql.push_str(
                        " AND (level != 'municipality' OR EXISTS (SELECT 1 FROM authority_territories at WHERE at.territory_id = territories.id))",
                    );
                }
                if let Some(ref ql) = q_like {
                    sql.push_str(" AND LOWER(name) LIKE ?");
                    bind.push(ql.clone());
                }
                sql.push_str(
                    " ORDER BY CASE level WHEN 'municipality' THEN 0 WHEN 'rpa_or_district' THEN 1 ELSE 2 END,
                               (SELECT COUNT(*) FROM algedonic_signals s WHERE s.territory_id = territories.id) DESC,
                               name ASC LIMIT 250",
                );
                let mut stmt = conn.prepare(&sql)?;
                stmt.query_map(params_from_iter(bind.iter()), |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?
                .collect::<Result<Vec<_>, _>>()?
            };

            for (id, name, level) in rows {
                let sids = signal_ids_for_entity(conn, "territory", &id)?;
                let m = compute_metrics_for_signals(conn, &sids, &now_str, mq, true, None)?;
                let tid_opt = Some(id.clone());
                let load = cached_structural_load(conn, &mut load_cache, &tid_opt)?;
                let outcome = cached_official_outcome(conn, &mut outcome_cache, &tid_opt)?;
                let rep: ReputationMetricsOut = m.into();
                let packed = compute_level1_cue_from_profile(&rep, outcome.as_ref()).pack();
                items.push(ReputationRankingItemOut {
                    entity_type: String::from("territory"),
                    entity_id: id,
                    name,
                    subtitle: level,
                    territory_id: tid_opt,
                    reputation: rep,
                    structural_load: load,
                    official_outcome_index: outcome,
                    disclosure_level1_packed_byte: packed,
                });
            }
        }
        "mandate" => {
            let mut sql = String::from(
                "SELECT m.id, m.holder_name, m.role_title, m.party_acronym, m.status,
                        u.name AS office_name,
                        (SELECT v.territory_id FROM mandate_territory_votes v
                         WHERE v.mandate_id = m.id ORDER BY v.nominal_votes DESC LIMIT 1) AS top_territory_id
                 FROM mandates m
                 JOIN authority_units u ON u.id = m.authority_unit_id",
            );
            let mut clauses: Vec<&str> = Vec::new();
            let mut bind: Vec<String> = Vec::new();
            if let Some(st) = resolved_mandate_status {
                clauses.push("m.status = ?");
                bind.push(String::from(st));
            }
            if let Some(ref ql) = q_like {
                clauses.push("(LOWER(m.holder_name) LIKE ? OR LOWER(u.name) LIKE ?)");
                bind.push(ql.clone());
                bind.push(ql.clone());
            }
            if !clauses.is_empty() {
                sql.push_str(" WHERE ");
                sql.push_str(&clauses.join(" AND "));
            }
            sql.push_str(" ORDER BY m.holder_name ASC");
            if allowed_scope.is_none() {
                sql.push_str(" LIMIT 250");
            }

            struct MandateRow {
                id: String,
                holder: String,
                role_title: String,
                party: Option<String>,
                status: String,
                office: String,
                top_terr: Option<String>,
            }
            let mut stmt = conn.prepare(&sql)?;
            let rows: Vec<MandateRow> = stmt
                .query_map(params_from_iter(bind.iter()), |r| {
                    Ok(MandateRow {
                        id: r.get(0)?,
                        holder: r.get(1)?,
                        role_title: r.get(2)?,
                        party: r.get(3)?,
                        status: r.get(4)?,
                        office: r.get(5)?,
                        top_terr: r.get(6)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;

            for mrow in rows {
                if let Some(ref allowed) = allowed_scope
                    && !mrow.top_terr.as_deref().is_some_and(|tid| allowed.contains(tid))
                {
                    continue;
                }
                let attr = resolve_mandate_signals_and_attribution(conn, &mrow.id, &now_str)?;
                let m = if let Some(ref b) = attr {
                    let win = MetricTimeWindow {
                        start_iso: &b.term_start,
                        end_iso: &b.effective_window_end,
                    };
                    compute_metrics_for_signals_windowed(
                        conn,
                        &b.signal_ids,
                        &now_str,
                        mq,
                        true,
                        Some(&b.authority_unit_id),
                        Some(win),
                    )?
                } else {
                    compute_metrics_for_signals(conn, &[], &now_str, mq, true, None)?
                };
                let load = cached_structural_load(conn, &mut load_cache, &mrow.top_terr)?;
                let display_name = match mrow.party {
                    Some(p) if !p.is_empty() => format!("{} ({p})", mrow.holder),
                    _ => mrow.holder,
                };
                let status_badge = match mrow.status.as_str() {
                    "ended" => " · encerrado",
                    "suspended" => " · suspenso",
                    _ => "",
                };
                let rep: ReputationMetricsOut = m.into();
                let packed = compute_level1_cue_from_profile(&rep, None).pack();
                items.push(ReputationRankingItemOut {
                    entity_type: String::from("mandate"),
                    entity_id: mrow.id,
                    name: display_name,
                    subtitle: format!("{} · {}{status_badge}", mrow.role_title, mrow.office),
                    territory_id: mrow.top_terr,
                    reputation: rep,
                    structural_load: load,
                    official_outcome_index: None,
                    disclosure_level1_packed_byte: packed,
                });
            }
        }
        "contractor" => {
            let mut sql = String::from(
                "SELECT id, cnpj, legal_name, trade_name FROM contractors",
            );
            let mut bind: Vec<String> = Vec::new();
            if let Some(ref ql) = q_like {
                sql.push_str(
                    " WHERE LOWER(legal_name) LIKE ? OR LOWER(COALESCE(trade_name, '')) LIKE ? OR cnpj LIKE ?",
                );
                bind.push(ql.clone());
                bind.push(ql.clone());
                bind.push(ql.clone());
            }
            sql.push_str(" ORDER BY legal_name ASC");

            let mut stmt = conn.prepare(&sql)?;
            let rows: Vec<(String, String, String, Option<String>)> = stmt
                .query_map(params_from_iter(bind.iter()), |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })?
                .collect::<Result<Vec<_>, _>>()?;

            for (cid, cnpj, legal_name, trade_name) in rows {
                let contracts = list_contracts_with_audit(conn, Some(&cid), None, None, false)?;
                let matched_terr = if let Some(ref allowed) = allowed_scope {
                    let Some(m) = contracts.iter().find(|c| allowed.contains(&c.territory_id)) else {
                        continue;
                    };
                    Some(m.territory_id.clone())
                } else {
                    contracts.first().map(|c| c.territory_id.clone())
                };
                let first_terr = matched_terr;
                let sids = signal_ids_for_entity(conn, "contractor", &cid)?;
                let m = compute_metrics_for_signals(conn, &sids, &now_str, mq, true, None)?;
                let total_brl =
                    contracts.iter().map(|c| c.total_value_cents).sum::<i64>() as f64 / 100.0;
                let paid_cents_sum = contracts.iter().map(|c| c.paid_value_cents).sum::<i64>();
                let paid_brl = paid_cents_sum as f64 / 100.0;
                let pncp_paid_unknown = paid_cents_sum == 0
                    && !contracts.is_empty()
                    && contracts
                        .iter()
                        .all(|c| c.source_name.to_ascii_lowercase().contains("pncp"));
                let has_div = contracts.iter().any(|c| c.capital_divergence_alert);
                let load = cached_structural_load(conn, &mut load_cache, &first_terr)?;
                let paid_label = if pncp_paid_unknown {
                    String::from("desembolso não informado (PNCP)")
                } else {
                    format!("R$ {} pago", format_brl_value(paid_brl))
                };
                let mut sub = format!(
                    "CNPJ {cnpj} · {} contrato(s) · {paid_label} / R$ {}",
                    contracts.len(),
                    format_brl_value(total_brl)
                );
                if has_div {
                    sub.push_str(" · ALERTA DIVERGÊNCIA");
                }
                let rep: ReputationMetricsOut = m.into();
                let packed = compute_level1_cue_from_profile(&rep, None).pack();
                items.push(ReputationRankingItemOut {
                    entity_type: String::from("contractor"),
                    entity_id: cid,
                    name: trade_name.unwrap_or(legal_name),
                    subtitle: sub,
                    territory_id: first_terr,
                    reputation: rep,
                    structural_load: load,
                    official_outcome_index: None,
                    disclosure_level1_packed_byte: packed,
                });
            }
        }
        _ => unreachable!(),
    }

    items.sort_by_cached_key(diagnostic_priority_key);
    items.truncate(limit);
    Ok(items)
}

pub fn get_entity_reputation_profile(
    conn: &Connection,
    entity_type: &str,
    entity_id: &str,
    min_quorum: Option<i64>,
) -> StoreResult<ReputationProfileOut> {
    if !matches!(
        entity_type,
        "authority" | "facility" | "territory" | "mandate" | "contractor"
    ) {
        return Err(StoreError::BadRequest(String::from(
            "entity_type deve ser 'authority', 'facility', 'territory', 'mandate' ou 'contractor'.",
        )));
    }
    let mq = min_quorum.unwrap_or(DEFAULT_MIN_QUORUM);
    let now_str = utc_now_iso();

    let (name, subtitle, territory_id, mut related): (String, String, Option<String>, Value) =
        match entity_type {
            "facility" => {
                struct FacilityProfileRow {
                    fname: String,
                    ftype: String,
                    sphere: String,
                    tid: String,
                    tname: Option<String>,
                    maid: Option<String>,
                    maname: Option<String>,
                    addr: Option<String>,
                    src: String,
                }
                let row: Option<FacilityProfileRow> = conn
                    .query_row(
                        "SELECT f.name, f.facility_type, f.managing_sphere, f.territory_id,
                                t.name, f.managing_authority_id, au.name, f.address, f.source_name
                         FROM public_facilities f
                         LEFT JOIN territories t ON t.id = f.territory_id
                         LEFT JOIN authority_units au ON au.id = f.managing_authority_id
                         WHERE f.id = ?1",
                        [entity_id],
                        |r| {
                            Ok(FacilityProfileRow {
                                fname: r.get(0)?,
                                ftype: r.get(1)?,
                                sphere: r.get(2)?,
                                tid: r.get(3)?,
                                tname: r.get(4)?,
                                maid: r.get(5)?,
                                maname: r.get(6)?,
                                addr: r.get(7)?,
                                src: r.get(8)?,
                            })
                        },
                    )
                    .optional()?;
                let Some(f) = row else {
                    return Err(StoreError::NotFound(format!(
                        "Equipamento inexistente: {entity_id}"
                    )));
                };
                let loc = f.tname.clone().unwrap_or_else(|| f.tid.clone());
                let rel = json!({
                    "territory": { "id": f.tid, "name": f.tname },
                    "managing_authority": f.maid.map(|id| json!({ "id": id, "name": f.maname })),
                    "address": f.addr,
                    "source_name": f.src,
                });
                (f.fname, format!("{} ({}) · {loc}", f.ftype, f.sphere), Some(f.tid), rel)
            }
            "authority" => {
                let row: Option<(String, String, String, String, i64, i64)> = conn
                    .query_row(
                        "SELECT name, branch, unit_kind, scope_level, sla_days, can_receive_direct_dispatch
                         FROM authority_units WHERE id = ?1",
                        [entity_id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
                    )
                    .optional()?;
                let Some((aname, branch, kind, scope, sla_days, can_disp)) = row else {
                    return Err(StoreError::NotFound(format!(
                        "Autoridade inexistente: {entity_id}"
                    )));
                };
                let mut tstmt = conn.prepare(
                    "SELECT t.id, t.name, t.level
                     FROM authority_territories at
                     JOIN territories t ON t.id = at.territory_id
                     WHERE at.authority_unit_id = ?1
                     ORDER BY CASE t.level
                         WHEN 'municipality' THEN 0
                         WHEN 'rpa_or_district' THEN 1
                         WHEN 'neighborhood' THEN 2
                         WHEN 'state' THEN 3
                         ELSE 4
                     END",
                )?;
                let terrs: Vec<Value> = tstmt
                    .query_map([entity_id], |r| {
                        Ok(json!({
                            "id": r.get::<_, String>(0)?,
                            "name": r.get::<_, String>(1)?,
                            "level": r.get::<_, String>(2)?,
                        }))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                let tid = terrs
                    .first()
                    .and_then(|v| v.get("id"))
                    .and_then(Value::as_str)
                    .map(String::from);

                let mut fstmt = conn.prepare(
                    "SELECT id, name, facility_type FROM public_facilities
                     WHERE managing_authority_id = ?1 LIMIT 15",
                )?;
                let facs: Vec<Value> = fstmt
                    .query_map([entity_id], |r| {
                        Ok(json!({
                            "id": r.get::<_, String>(0)?,
                            "name": r.get::<_, String>(1)?,
                            "facility_type": r.get::<_, String>(2)?,
                        }))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                let rel = json!({
                    "territories": terrs,
                    "managed_facilities": facs,
                    "sla_days": sla_days,
                    "can_receive_direct_dispatch": can_disp != 0,
                });
                (aname, format!("{branch} · {kind} · {scope}"), tid, rel)
            }
            "territory" => {
                let row: Option<(String, String, Option<String>)> = conn
                    .query_row(
                        "SELECT name, level, ibge_code FROM territories WHERE id = ?1",
                        [entity_id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()?;
                let Some((tname, level, ibge)) = row else {
                    return Err(StoreError::NotFound(format!(
                        "Território inexistente: {entity_id}"
                    )));
                };
                let mut vstmt = conn.prepare(
                    "SELECT m.id, m.holder_name, m.role_title, m.party_acronym,
                            v.nominal_votes, v.vote_share_ppm, v.election_year
                     FROM mandate_territory_votes v
                     JOIN mandates m ON m.id = v.mandate_id
                     WHERE v.territory_id = ?1 AND m.status = 'active'
                     ORDER BY v.election_year DESC, v.nominal_votes DESC
                     LIMIT 5",
                )?;
                let votes: Vec<Value> = vstmt
                    .query_map([entity_id], |r| {
                        let share_ppm: i64 = r.get(5)?;
                        Ok(json!({
                            "mandate_id": r.get::<_, String>(0)?,
                            "holder_name": r.get::<_, String>(1)?,
                            "role_title": r.get::<_, String>(2)?,
                            "party_acronym": r.get::<_, Option<String>>(3)?,
                            "nominal_votes": r.get::<_, i64>(4)?,
                            "vote_share_ppm": share_ppm,
                            "vote_share": (share_ppm as f64) / 1_000_000.0,
                            "election_year": r.get::<_, i64>(6)?,
                        }))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                let rel = json!({
                    "ibge_code": ibge,
                    "top_tse_mandates": votes,
                });
                (tname, level, Some(String::from(entity_id)), rel)
            }
            "mandate" => {
                let row: Option<(String, String, Option<String>, String, String)> = conn
                    .query_row(
                        "SELECT m.holder_name, m.role_title, m.party_acronym,
                                m.authority_unit_id, u.name
                         FROM mandates m
                         JOIN authority_units u ON u.id = m.authority_unit_id
                         WHERE m.id = ?1",
                        [entity_id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                    )
                    .optional()?;
                let Some((holder, role, party, auid, office)) = row else {
                    return Err(StoreError::NotFound(format!(
                        "Mandato inexistente: {entity_id}"
                    )));
                };
                let display = match party {
                    Some(p) if !p.is_empty() => format!("{holder} ({p})"),
                    _ => holder,
                };
                let mut vstmt = conn.prepare(
                    "SELECT v.territory_id, t.name, v.election_year, v.nominal_votes, v.vote_share_ppm
                     FROM mandate_territory_votes v
                     JOIN territories t ON t.id = v.territory_id
                     WHERE v.mandate_id = ?1
                     ORDER BY v.nominal_votes DESC
                     LIMIT 6",
                )?;
                let votes: Vec<Value> = vstmt
                    .query_map([entity_id], |r| {
                        let share_ppm: i64 = r.get(4)?;
                        Ok(json!({
                            "territory_id": r.get::<_, String>(0)?,
                            "territory_name": r.get::<_, String>(1)?,
                            "election_year": r.get::<_, i64>(2)?,
                            "nominal_votes": r.get::<_, i64>(3)?,
                            "vote_share_ppm": share_ppm,
                            "vote_share": (share_ppm as f64) / 1_000_000.0,
                        }))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                let tid = votes
                    .first()
                    .and_then(|v| v.get("territory_id"))
                    .and_then(Value::as_str)
                    .map(String::from);
                let attr = resolve_mandate_signals_and_attribution(conn, entity_id, &now_str)?;
                let rel = json!({
                    "authority_unit_id": auid,
                    "office_name": office,
                    "tse_votes_by_territory": votes,
                    "mandate_status": attr.as_ref().map(|a| a.status.clone()),
                    "term_start": attr.as_ref().map(|a| a.term_start.clone()),
                    "term_end": attr.as_ref().and_then(|a| a.term_end.clone()),
                    "responsibility_window": attr.as_ref().map(|a| json!({
                        "start": a.term_start,
                        "end": a.effective_window_end,
                    })),
                    "attribution_breakdown": attr.as_ref().map(|a| json!({
                        "in_term_signals": a.in_term_signals,
                        "pre_term_inherited_signals": a.pre_term_inherited_signals,
                        "excluded_pre_term_closed_signals": a.excluded_pre_term_closed_signals,
                        "excluded_post_term_signals": a.excluded_post_term_signals,
                        "excluded_unparseable_signals": a.excluded_unparseable_signals,
                    })),
                });
                (display, format!("{role} · {office}"), tid, rel)
            }
            "contractor" => {
                let row: Option<(String, String, Option<String>, String, String)> = conn
                    .query_row(
                        "SELECT cnpj, legal_name, trade_name, entity_kind, source_name
                         FROM contractors WHERE id = ?1",
                        [entity_id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                    )
                    .optional()?;
                let Some((cnpj, legal, trade, kind, src)) = row else {
                    return Err(StoreError::NotFound(format!(
                        "Contratada inexistente: {entity_id}"
                    )));
                };
                let contracts =
                    list_contracts_with_audit(conn, Some(entity_id), None, None, false)?;
                let mut pstmt = conn.prepare(
                    "SELECT partner_name, role_description, reference_year, source_name
                     FROM contractor_partners_qsa WHERE contractor_id = ?1",
                )?;
                let partners: Vec<Value> = pstmt
                    .query_map([entity_id], |r| {
                        Ok(json!({
                            "partner_name": r.get::<_, String>(0)?,
                            "role_description": r.get::<_, Option<String>>(1)?,
                            "reference_year": r.get::<_, Option<i64>>(2)?,
                            "source_name": r.get::<_, String>(3)?,
                        }))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                let tid = contracts.first().map(|c| c.territory_id.clone());
                let has_div = contracts.iter().any(|c| c.capital_divergence_alert);
                let rel = json!({
                    "cnpj": cnpj,
                    "legal_name": legal,
                    "entity_kind": kind,
                    "contracts": contracts,
                    "capital_divergence_alert": has_div,
                    "qsa_partners": partners,
                    "source_name": src,
                });
                let sub = format!("CNPJ {cnpj} · {kind} · {legal}");
                (trade.unwrap_or(legal), sub, tid, rel)
            }
            _ => unreachable!(),
        };

    let mandate_attr = if entity_type == "mandate" {
        resolve_mandate_signals_and_attribution(conn, entity_id, &now_str)?
    } else {
        None
    };
    let sids = if let Some(ref attr) = mandate_attr {
        attr.signal_ids.clone()
    } else {
        signal_ids_for_entity(conn, entity_type, entity_id)?
    };
    let auth_filter = match entity_type {
        "authority" => Some(entity_id),
        "mandate" => mandate_attr.as_ref().map(|a| a.authority_unit_id.as_str()),
        _ => None,
    };
    let mandate_win = mandate_attr.as_ref().map(|a| MetricTimeWindow {
        start_iso: &a.term_start,
        end_iso: &a.effective_window_end,
    });
    let metrics = compute_metrics_for_signals_windowed(
        conn,
        &sids,
        &now_str,
        mq,
        true,
        auth_filter,
        mandate_win,
    )?;
    let load = evaluate_structural_load(conn, territory_id.as_deref())?;
    let official_outcome_index = if matches!(entity_type, "territory" | "authority") {
        evaluate_official_outcome_index(conn, territory_id.as_deref())?
    } else {
        None
    };

    if let Some(disp) = compute_subunit_dispersion(conn, entity_type, entity_id, &now_str)?
        && let Some(obj) = related.as_object_mut()
    {
        obj.insert(String::from("subunit_dispersion"), disp);
    }

    let mut recent_signals = Vec::new();
    if !sids.is_empty() {
        let sids_json = encode_sql_id_list(&sids)?;
        let sql = format!(
            "SELECT s.id, s.protocol_code, s.summary, s.trust_tier, s.severity,
                    s.algedonic_score_x100, s.current_escalation_stage, s.created_at,
                    s.external_protocol_channel, s.external_protocol_code,
                    t.name AS territory_name,
                    COALESCE((SELECT COUNT(*) FROM signal_corroborations sc WHERE sc.signal_id = s.id), 0) AS adherents
             FROM algedonic_signals s
             LEFT JOIN territories t ON t.id = s.territory_id
             WHERE s.id IN ({JSON_ARRAY_SUBQUERY_SQL})
             ORDER BY s.algedonic_score_x100 DESC, s.created_at DESC
             LIMIT 20"
        );
        let mut stmt = conn.prepare(&sql)?;
        recent_signals = stmt
            .query_map([&sids_json], |r| {
                let score_x100: i64 = r.get(5)?;
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "protocol_code": r.get::<_, String>(1)?,
                    "summary": r.get::<_, String>(2)?,
                    "trust_tier": r.get::<_, String>(3)?,
                    "severity": r.get::<_, i64>(4)?,
                    "algedonic_score": (score_x100 as f64) / 100.0,
                    "algedonic_score_x100": score_x100,
                    "current_escalation_stage": r.get::<_, i64>(6)?,
                    "created_at": r.get::<_, String>(7)?,
                    "external_protocol_channel": r.get::<_, Option<String>>(8)?,
                    "external_protocol_code": r.get::<_, Option<String>>(9)?,
                    "territory_name": r.get::<_, Option<String>>(10)?,
                    "adherents": r.get::<_, i64>(11)?,
                }))
            })?
            .collect::<Result<Vec<_>, _>>()?;
    }

    Ok(ReputationProfileOut {
        entity_type: String::from(entity_type),
        entity_id: String::from(entity_id),
        name,
        subtitle,
        territory_id,
        reputation: metrics.into(),
        structural_load: load,
        official_outcome_index,
        related,
        recent_signals,
    })
}

pub fn find_similar_open_signals(
    conn: &Connection,
    territory_id: &str,
    policy_domain_code: Option<&str>,
    facility_id: Option<&str>,
    limit: usize,
) -> StoreResult<Vec<SimilarSignalOut>> {
    let ancestry_top: Vec<String> = get_territory_ancestry(conn, territory_id)
        .unwrap_or_else(|_| vec![String::from(territory_id)])
        .into_iter()
        .take(2)
        .collect();
    let ancestry_json = encode_sql_id_list(&ancestry_top)?;

    let open_ph = vec!["?"; OPEN_TIERS.len()].join(",");

    let mut clauses = vec![format!("s.trust_tier IN ({open_ph})")];
    let mut bind: Vec<rusqlite::types::Value> = OPEN_TIERS
        .iter()
        .map(|&s| rusqlite::types::Value::Text(String::from(s)))
        .collect();

    if let Some(fid) = facility_id.filter(|s| !s.trim().is_empty()) {
        clauses.push(format!(
            "(s.facility_id = ? OR s.territory_id IN ({TERRITORY_SUBTREE_SQL}) OR s.territory_id IN ({JSON_ARRAY_SUBQUERY_SQL}))"
        ));
        bind.push(rusqlite::types::Value::Text(String::from(fid)));
        bind.push(rusqlite::types::Value::Text(String::from(territory_id)));
        bind.push(rusqlite::types::Value::Text(ancestry_json));
    } else {
        clauses.push(format!(
            "(s.territory_id IN ({TERRITORY_SUBTREE_SQL}) OR s.territory_id IN ({JSON_ARRAY_SUBQUERY_SQL}))"
        ));
        bind.push(rusqlite::types::Value::Text(String::from(territory_id)));
        bind.push(rusqlite::types::Value::Text(ancestry_json));
    }

    if let Some(dom) = policy_domain_code.filter(|s| !s.trim().is_empty()) {
        clauses.push(String::from("s.policy_domain_code = ?"));
        bind.push(rusqlite::types::Value::Text(String::from(dom)));
    }

    let order_fac = if let Some(fid) = facility_id.filter(|s| !s.trim().is_empty()) {
        bind.push(rusqlite::types::Value::Text(String::from(fid)));
        "CASE WHEN s.facility_id = ? THEN 0 ELSE 1 END, "
    } else {
        ""
    };
    bind.push(rusqlite::types::Value::Integer(limit as i64));

    let sql = format!(
        "SELECT
            s.id, s.protocol_code, s.territory_id, t.name,
            s.facility_id, f.name, s.policy_domain_code, s.demand_nature,
            s.severity, s.summary, s.trust_tier, s.algedonic_score_x100,
            s.current_escalation_stage, s.external_protocol_channel,
            s.external_protocol_code, s.created_at,
            COALESCE((SELECT COUNT(*) FROM signal_corroborations sc
                      WHERE sc.signal_id = s.id AND sc.corroborator_type = 'citizen'), 0),
            COALESCE((SELECT COUNT(*) FROM signal_corroborations sc
                      WHERE sc.signal_id = s.id AND sc.corroborator_type = 'community_org'), 0)
         FROM algedonic_signals s
         LEFT JOIN territories t ON t.id = s.territory_id
         LEFT JOIN public_facilities f ON f.id = s.facility_id
         WHERE {}
         ORDER BY {order_fac} s.algedonic_score_x100 DESC, s.created_at DESC
         LIMIT ?",
        clauses.join(" AND ")
    );

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params_from_iter(bind.iter()), |r| {
            let cit: i64 = r.get(16)?;
            let org: i64 = r.get(17)?;
            let score_x100: i64 = r.get(11)?;
            Ok(SimilarSignalOut {
                id: r.get(0)?,
                protocol_code: r.get(1)?,
                territory_id: r.get(2)?,
                territory_name: r.get(3)?,
                facility_id: r.get(4)?,
                facility_name: r.get(5)?,
                policy_domain_code: r.get(6)?,
                demand_nature: r.get(7)?,
                severity: r.get(8)?,
                summary: r.get(9)?,
                trust_tier: r.get(10)?,
                algedonic_score: (score_x100 as f64) / 100.0,
                algedonic_score_x100: score_x100,
                current_escalation_stage: r.get(12)?,
                external_protocol_channel: r.get(13)?,
                external_protocol_code: r.get(14)?,
                created_at: r.get(15)?,
                citizen_corroborations: cit,
                org_corroborations: org,
                adherents_count: 1 + cit + org,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

pub fn render_formal_letter_text(dossier: &Value) -> String {
    let protocol = dossier["protocol_code"].as_str().unwrap_or("CAP-PENDENTE");
    let stage = dossier["escalation_stage"].as_i64().unwrap_or(1);
    let generated_at = dossier["generated_at"].as_str().unwrap_or("");
    let signal = &dossier["signal"];
    let territory = &dossier["territory"];
    let domain = &dossier["policy_domain"];
    let corroborations = &dossier["corroborations"];
    let verification = &dossier["verification"];
    let ext = &dossier["external_protocol"];
    let recipients = dossier["active_recipients"].as_array();
    let jud_refs = dossier["judicial_forum_references"].as_array();
    let indicators = dossier["territory_indicators"].as_array();

    let cit = corroborations["citizens"].as_i64().unwrap_or(0);
    let orgs = corroborations["community_orgs"].as_i64().unwrap_or(0);
    let total_adherents = 1 + cit + orgs;

    let mut lines = vec![
        format!("OFÍCIO / REPRESENTAÇÃO COLETIVA VERIFICÁVEL — PROTOCOLO {protocol}"),
        format!("Data de emissão: {generated_at} | Estágio de escalonamento: {stage}/4"),
        "=".repeat(72),
        String::new(),
        String::from("1. DESTINATÁRIOS COMPETENTES (MATRIZ 3D / RACI CÍVICO)"),
    ];

    if let Some(recs) = recipients.filter(|r| !r.is_empty()) {
        for rec in recs {
            let role = rec["raci_role"].as_str().unwrap_or("");
            let role_label = raci_label_pt(role);
            let st = rec["activation_stage"].as_i64().unwrap_or(1);
            let aname = rec["authority_name"].as_str().unwrap_or("-");
            lines.push(format!("   - [Estágio {st}] {aname} ({role_label})"));
            if let Some(just) = rec["justification"].as_str().filter(|s| !s.is_empty()) {
                lines.push(format!("     Fundamento: {just}"));
            }
        }
    } else {
        lines.push(String::from("   - Destinatário primário vinculado ao território."));
    }

    if let Some(refs) = jud_refs.filter(|r| !r.is_empty()) {
        lines.push(String::new());
        lines.push(String::from(
            "   Foro Judicial de Referência (para eventual provocação via MP/Defensoria):",
        ));
        for r in refs {
            let aname = r["authority_name"].as_str().unwrap_or("-");
            lines.push(format!("   - {aname} (inércia judicial — referência de foro)"));
        }
    }

    let subfuncs = domain["loa_subfunction_codes"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|s| format!(" · Subfunções {s}"))
        .unwrap_or_default();

    lines.push(String::new());
    lines.push(String::from("2. OBJETO E ENQUADRAMENTO ORÇAMENTÁRIO (LOA)"));
    lines.push(format!(
        "   Território: {} ({})",
        territory["name"].as_str().unwrap_or("Brasil"),
        territory["id"].as_str().unwrap_or("")
    ));
    lines.push(format!(
        "   Macrocampo: {} (Função LOA {}{subfuncs})",
        domain["popular_label"].as_str().unwrap_or("-"),
        domain["loa_function_code"].as_str().unwrap_or("-")
    ));
    lines.push(format!(
        "   Natureza da demanda: {} | Esfera: {} | Gravidade: {}/5",
        signal["demand_nature"].as_str().unwrap_or("-"),
        signal["federative_sphere"].as_str().unwrap_or("-"),
        signal["severity"].as_i64().unwrap_or(0)
    ));
    lines.push(format!(
        "   Apoio comunitário: {total_adherents} registro(s) ({cit} adesões cidadãs + {orgs} organizações populares verificadas)"
    ));

    if let Some(code) = ext["code"].as_str().filter(|s| !s.is_empty()) {
        let ch = ext["channel"].as_str().unwrap_or("outro");
        lines.push(format!(
            "   Protocolo oficial prévio vinculado: {} — nº {code}",
            external_channel_label(ch)
        ));
    }

    lines.push(String::new());
    lines.push(String::from(
        "3. RELATO COLETIVO (SEM DADOS PESSOAIS / CONFORMIDADE ECA E LGPD)",
    ));
    lines.push(format!(
        "   \"{}\"",
        signal["summary"].as_str().unwrap_or("")
    ));
    lines.push(String::new());
    lines.push(String::from(
        "4. CONTEXTO TERRITORIAL PÚBLICO (IBGE / REDE DE PROTEÇÃO)",
    ));

    if let Some(inds) = indicators.filter(|v| !v.is_empty()) {
        for ind in inds.iter().take(6) {
            lines.push(format!(
                "   - {}: {} {} ({}, {})",
                ind["metric_key"].as_str().unwrap_or(""),
                ind["metric_value"],
                ind["unit"].as_str().unwrap_or(""),
                ind["source_name"].as_str().unwrap_or(""),
                ind["reference_year"]
            ));
        }
    } else {
        lines.push(String::from(
            "   - Consultar indicadores territoriais completos no painel público do Capiba.",
        ));
    }

    let cap_ctx = &dossier["capital_context"];
    let linked = cap_ctx["linked_contracts"].as_array();
    let triggered = cap_ctx["financial_oversight_triggered"]
        .as_bool()
        .unwrap_or(false);
    if linked.is_some_and(|v| !v.is_empty()) || triggered {
        lines.push(String::new());
        lines.push(String::from(
            "4B. RASTREABILIDADE FINANCEIRA & CONTROLE (CONTRATOS / CNPJ / LOA)",
        ));
        if let Some(cs) = linked {
            for c in cs {
                let paid_brl = c["paid_value_brl"].as_f64().unwrap_or(0.0);
                lines.push(format!(
                    "   - Contrato {} · {} (CNPJ {}): R$ {} pago ({}%) · Aditivo: {}% · {}",
                    c["contract_number"].as_str().unwrap_or("-"),
                    c["contractor_name"].as_str().unwrap_or("-"),
                    c["contractor_cnpj"].as_str().unwrap_or("-"),
                    format_brl_value(paid_brl),
                    c["paid_pct"],
                    c["amendment_pct"],
                    c["observability_label"].as_str().unwrap_or("")
                ));
                if let Some(reasons) = c["divergence_reasons"].as_array() {
                    for r in reasons {
                        if let Some(rs) = r.as_str() {
                            lines.push(format!("     [ALERTA DIVERGÊNCIA] {rs}"));
                        }
                    }
                }
            }
        }
        if triggered && let Some(units) = cap_ctx["financial_oversight_units"].as_array() {
            let names: Vec<&str> = units
                .iter()
                .filter_map(|u| u["name"].as_str())
                .collect();
            lines.push(format!(
                "   - Encaminhamento automático ao Controle Financeiro: {}",
                names.join(", ")
            ));
        }
    }

    lines.push(String::new());
    lines.push(String::from("5. PEDIDO DE PROVIDÊNCIAS E RASTREABILIDADE"));
    lines.push(format!(
        "   Solicita-se resposta objetiva com cronograma concreto de atendimento dentro do prazo de SLA ({}). O encerramento deste chamado no Capiba depende de confirmação comunitária em campo (proteção anti-maquiagem).",
        signal["sla_due_at"].as_str().unwrap_or("prazo legal")
    ));
    lines.push(String::new());
    lines.push(String::from(
        "6. PROVA DE INTEGRIDADE CRIPTOGRÁFICA (AUDIT LEDGER SHA-256 + ASSINATURA PQC)",
    ));
    lines.push(format!("   Protocolo Capiba: {protocol}"));
    lines.push(format!(
        "   Hash do Dossiê:   {}",
        verification["dossier_hash"]
            .as_str()
            .unwrap_or("(gerado após emissão)")
    ));
    lines.push(format!(
        "   Ledger Seq/Hash:  #{} · {}",
        verification["ledger_seq"],
        verification["ledger_entry_hash"].as_str().unwrap_or("-")
    ));
    if let Some(scheme) = verification["signature_scheme"].as_str() {
        lines.push(format!("   Assinatura PQC:   {scheme}"));
    }

    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_item(
        id: &str,
        name: &str,
        verdict: &str,
        floor_ppm: Option<i64>,
        total_signals: i64,
        eligible_signals: i64,
        responses_total: i64,
    ) -> ReputationRankingItemOut {
        ReputationRankingItemOut {
            entity_type: String::from("authority"),
            entity_id: String::from(id),
            name: String::from(name),
            subtitle: String::from("sub"),
            territory_id: Some(String::from("br-pe-recife")),
            reputation: ReputationMetricsOut {
                total_signals,
                eligible_signals,
                open_signals: 0,
                confirmed_resolutions: 0,
                responses_total,
                contested_responses: 0,
                overdue_or_escalated: 0,
                open_within_sla_signals: 0,
                resolution_confirmed_ppm: floor_ppm,
                resolution_confirmed_upper_ppm: None,
                sla_compliance_ppm: floor_ppm,
                response_integrity_ppm: if responses_total > 0 { floor_ppm } else { None },
                leontief_floor_ppm: floor_ppm,
                resolution_confirmed_pct: ppm_to_pct_opt(floor_ppm),
                resolution_confirmed_upper_pct: None,
                sla_compliance_pct: ppm_to_pct_opt(floor_ppm),
                response_integrity_pct: if responses_total > 0 {
                    ppm_to_pct_opt(floor_ppm)
                } else {
                    None
                },
                leontief_floor_pct: ppm_to_pct_opt(floor_ppm),
                binding_axis: None,
                binding_axis_label: None,
                verdict: String::from(verdict),
                verdict_label: String::from(verdict),
                min_quorum: 3,
                axis_verdicts: BTreeMap::new(),
                spread_ppm: None,
                spread_pct: None,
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
                v_struct_ppm: Some(200_000),
                v_op_ppm: Some(200_000),
                indicators: BTreeMap::new(),
            },
            official_outcome_index: None,
            disclosure_level1_packed_byte: 0,
        }
    }

    #[test]
    fn diagnostic_sort_does_not_rank_by_score_and_prioritizes_alerts_and_alphabetical() {
        let mut items = [
            // Same interior regime, Z has higher score (95%) than A (78%), must sort alphabetically (A before Z)
            dummy_item("auth-z", "Zelo Público", "interior", Some(950_000), 5, 5, 5),
            dummy_item("auth-a", "Assistência Social", "interior", Some(780_000), 5, 5, 5),
            // Dormant 0-signal entity goes after active quorum-forming and interior
            dummy_item("auth-0", "Abastecimento Zero", "insufficient_data", None, 0, 0, 0),
            // Quorum forming (total_signals > 0) precedes interior
            dummy_item("auth-q", "Quórum em Formação", "insufficient_data", None, 2, 2, 1),
            // Boundary A-mark precedes quorum forming
            dummy_item("auth-b", "Bairro Boundary", "boundary", Some(800_000), 4, 4, 0),
            // Collapse precedes boundary
            dummy_item("auth-c", "Colapso Local", "collapse", Some(200_000), 4, 4, 4),
        ];

        items.sort_by_cached_key(diagnostic_priority_key);
        let ids: Vec<&str> = items.iter().map(|i| i.entity_id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["auth-c", "auth-b", "auth-q", "auth-a", "auth-z", "auth-0"]
        );
    }

    #[test]
    fn recent_signals_within_sla_do_not_trigger_right_censored_rapid_degradation() {
        let rows = vec![
            (String::from("s1"), Some(String::from("2026-01-15T00:00:00Z")), String::from("2026-01-01T00:00:00Z")),
            (String::from("s2"), Some(String::from("2026-02-15T00:00:00Z")), String::from("2026-02-01T00:00:00Z")),
            (String::from("s3"), Some(String::from("2026-03-15T00:00:00Z")), String::from("2026-03-01T00:00:00Z")),
            (String::from("s4"), Some(String::from("2026-04-15T00:00:00Z")), String::from("2026-04-01T00:00:00Z")),
            (String::from("s5"), Some(String::from("2026-12-20T00:00:00Z")), String::from("2026-12-01T00:00:00Z")),
            (String::from("s6"), Some(String::from("2026-12-22T00:00:00Z")), String::from("2026-12-02T00:00:00Z")),
        ];
        // Apenas 4 sinais amadurecidos (< 6 necessários para quórum 3+3): censura à direita suprimida!
        assert!(partition_matured_delta_ids(&rows, "2026-12-06T00:00:00Z", None).is_none());

        // Em 2027-01-01 todos os 6 sinais amadureceram -> particiona 3 vs 3
        let (early, late) = partition_matured_delta_ids(&rows, "2027-01-01T00:00:00Z", None)
            .expect("all 6 matured");
        assert_eq!(early.len(), 3);
        assert_eq!(late.len(), 3);
    }

    #[test]
    fn inherited_pre_term_signal_receives_transition_grace_on_day_one() {
        let rows = vec![
            (
                String::from("sig-old-escalated"),
                String::from("escalated"),
                2_i64,
                Some(String::from("2024-06-01T00:00:00Z")),
                String::from("2024-06-02T00:00:00Z"),
                String::from("2024-05-01T00:00:00Z"),
            ),
            (
                String::from("sig-late-dec-open"),
                String::from("alert_ready"),
                1_i64,
                Some(String::from("2025-01-02T00:00:00Z")),
                String::from("2024-12-18T00:00:00Z"),
                String::from("2024-12-18T00:00:00Z"),
            ),
        ];
        let win_day5 = Some(MetricTimeWindow {
            start_iso: "2025-01-01",
            end_iso: "2025-01-05",
        });
        let (day5, _) = aggregate_reputation_inputs_with_created(
            &rows,
            &[],
            "2025-01-05T12:00:00Z",
            win_day5,
            1,
            TemporalDeltas::default(),
        );
        assert_eq!(day5.overdue_or_escalated, 0);

        let delta_rows = vec![
            (String::from("s1"), Some(String::from("2024-06-01T00:00:00Z")), String::from("2024-05-01T00:00:00Z")),
            (String::from("s2"), Some(String::from("2024-07-01T00:00:00Z")), String::from("2024-06-01T00:00:00Z")),
            (String::from("s3"), Some(String::from("2024-08-01T00:00:00Z")), String::from("2024-07-01T00:00:00Z")),
            (String::from("s4"), Some(String::from("2024-09-01T00:00:00Z")), String::from("2024-08-01T00:00:00Z")),
            (String::from("s5"), Some(String::from("2024-10-01T00:00:00Z")), String::from("2024-09-01T00:00:00Z")),
            (String::from("s6"), Some(String::from("2025-01-02T00:00:00Z")), String::from("2024-12-18T00:00:00Z")),
        ];
        assert!(partition_matured_delta_ids(&delta_rows, "2025-01-05T12:00:00Z", win_day5).is_none());

        let (after_grace, _) = aggregate_reputation_inputs_with_created(
            &rows,
            &[],
            "2025-02-01T12:00:00Z",
            Some(MetricTimeWindow {
                start_iso: "2025-01-01",
                end_iso: "2028-12-31",
            }),
            1,
            TemporalDeltas::default(),
        );
        assert_eq!(after_grace.overdue_or_escalated, 2);

        // CAP-48-2: múltiplas respostas substantivas no mesmo signal_id contam no máximo 1 vez,
        // sem inflar `responses_total` com contestação órfã em janela partida (preserva Codd `ApplicableUnknown`).
        let spam_events = vec![
            (
                String::from("sig-late-dec-open"),
                String::from("authority_response"),
                String::from("substantive_response"),
                String::from("2025-01-03T10:00:00Z"),
            ),
            (
                String::from("sig-late-dec-open"),
                String::from("authority_response"),
                String::from("substantive_response"),
                String::from("2025-01-03T11:00:00Z"),
            ),
            (
                String::from("sig-grace-old"),
                String::from("response_contested_by_community"),
                String::new(),
                String::from("2025-01-04T09:00:00Z"),
            ),
        ];
        let (dedup_rep, _) = aggregate_reputation_inputs_with_created(
            &rows,
            &spam_events,
            "2025-01-05T12:00:00Z",
            win_day5,
            1,
            TemporalDeltas::default(),
        );
        assert_eq!(dedup_rep.responses_total, 1);
        assert_eq!(dedup_rep.contested_responses, 1);

        // `build_subunit_dispersion_json` expõe quórum vs sinais e cobertura Manski (`DEC-075`)
        let mut floors = vec![
            (800_000, String::from("s1"), String::from("Sub 1")),
            (400_000, String::from("s2"), String::from("Sub 2")),
        ];
        let disp = build_subunit_dispersion_json(5, 3, 1, &mut floors);
        assert_eq!(disp["subunits_total"], 5);
        assert_eq!(disp["subunits_with_signals"], 3);
        assert_eq!(disp["subunits_meeting_quorum"], 2);
        assert_eq!(disp["observed_coverage_ppm"], 400_000);
        assert_eq!(disp["unobserved_subunits_warning"], true);
        assert_eq!(disp["dispersion_pct"], 40.0);
    }

    #[test]
    fn evaluate_structural_load_filters_inactive_inep_schools_matching_official_index() {
        let conn = crate::db::open_connection(std::path::Path::new(":memory:")).expect("mem");
        crate::db::init_schema(&conn).expect("schema");
        let now = "2026-12-01T00:00:00Z";
        conn.execute(
            "INSERT INTO territories (id, parent_id, level, name, created_at) VALUES ('t1', NULL, 'municipality', 'Recife', ?1)",
            [now],
        )
        .expect("territory");
        conn.execute(
            "INSERT INTO public_facilities (id, territory_id, facility_type, managing_sphere, name, source_name, metadata_json, updated_at) VALUES
             ('s1', 't1', 'school', 'municipal', 'Esc Ativa', 'INEP', '{\"operational_status\":\"ativa\"}', ?1),
             ('s2', 't1', 'daycare', 'municipal', 'Creche Legada', 'INEP', '{}', ?1),
             ('s3', 't1', 'school', 'municipal', 'Esc Paralisada', 'INEP', '{\"operational_status\":\"paralisada\"}', ?1),
             ('s4', 't1', 'daycare', 'municipal', 'Creche Extinta', 'INEP', '{\"operational_status\":\"extinta\"}', ?1),
             ('u1', 't1', 'ubs', 'municipal', 'UBS Central', 'CNES', '{\"operational_status\":\"extinta\"}', ?1)",
            [now],
        )
        .expect("facilities");
        conn.execute(
            "INSERT INTO territory_data_provenance (territory_id, axis_code, source_code, source_label, status, records_count, checked_at)
             VALUES ('t1', 'B', 'inep', 'INEP', 'ingested', 3, ?1)",
            [now],
        )
        .expect("prov");

        let out = evaluate_structural_load(&conn, Some("t1")).expect("structural load");
        assert_eq!(
            out.indicators.get("public_facilities_count").copied(),
            Some(3.0),
            "2 active schools + 1 ubs; excludes s3 & s4"
        );
    }

    #[test]
    fn dec135_dec141_dec144_level1_cue_upper_bound_and_empty_quarantine() {
        use crate::official_index::{OfficialOutcomeIndicatorsOut, OfficialOutcomeIndexOut};

        let metrics = compute_anti_shadow_reputation(ReputationInput {
            total_signals: 1,
            eligible_signals: 1,
            open_signals: 1,
            confirmed_resolutions: 0,
            responses_total: 0,
            contested_responses: 0,
            overdue_or_escalated: 0,
            min_quorum: 1,
            deltas: TemporalDeltas::default(),
        });
        let out_m = ReputationMetricsOut::from(metrics);
        assert_eq!(out_m.resolution_confirmed_ppm, Some(0));
        assert_eq!(out_m.resolution_confirmed_upper_ppm, Some(1_000_000));
        assert_eq!(out_m.resolution_confirmed_upper_pct, Some(100.0));

        // 0 signals and no official index -> Quarantine (never NoAction, DEC-144)
        let empty_metrics = ReputationMetricsOut::from(compute_anti_shadow_reputation(
            ReputationInput {
                total_signals: 0,
                eligible_signals: 0,
                open_signals: 0,
                confirmed_resolutions: 0,
                responses_total: 0,
                contested_responses: 0,
                overdue_or_escalated: 0,
                min_quorum: 1,
                deltas: TemporalDeltas::default(),
            },
        ));
        let empty_cue = compute_level1_cue_from_profile(&empty_metrics, None);
        assert_eq!(empty_cue.regime, RegimeTag::Quarantine);
        assert_eq!(empty_cue.binding_axis, BindingAxisTag::None);

        // Inconclusive tie without unilateral collapse -> BindingAxisTag::None (DEC-141)
        let mut inc_oi = OfficialOutcomeIndexOut {
            base_outcome_ppm: Some(450_000),
            base_outcome_pct: Some(45.0),
            opacity_penalty_ppm: 0,
            opacity_penalty_pct: 0.0,
            final_score_ppm: Some(450_000),
            final_score_pct: Some(45.0),
            audited_metrics_count: 3,
            ingested_sources: 3,
            measured_zero_sources: 0,
            inapplicable_sources: 0,
            entity_omissions_verified: 0,
            pending_connectors: 0,
            unavailable_sources: 0,
            not_audited_sources_count: 0,
            opacity_alert: false,
            verdict_code: String::from("critical_outcomes"),
            verdict_label: String::from("Crítico"),
            binding_axis: None,
            binding_axis_inconclusive: true,
            olc_calibrated: false,
            tied_or_overlapping_axes: vec![String::from("epistemic"), String::from("governance")],
            independently_breached_axes: Vec::new(),
            threshold_penumbra_axes: Vec::new(),
            truncated_sources: Vec::new(),
            fiscal_solvency: None,
            s_vital_ppm: Some(800_000),
            s_epi_ppm: Some(450_000),
            s_gov_ppm: Some(450_000),
            s_vital_pct: Some(80.0),
            s_epi_pct: Some(45.0),
            s_gov_pct: Some(45.0),
            vital_shortfall_ppm: Some(0),
            epistemic_shortfall_ppm: Some(50_000),
            governance_shortfall_ppm: Some(50_000),
            critical_vital_alert: false,
            epistemic_blind_spot: None,
            zero_synthetic_policy: true,
            indicators: OfficialOutcomeIndicatorsOut::default(),
        };
        let tie_cue = compute_level1_cue_from_profile(&empty_metrics, Some(&inc_oi));
        assert_eq!(tie_cue.binding_axis, BindingAxisTag::None);

        // With `binding_axis_inconclusive = false`, tie-break follows [Vital, Epistemic, Governance]
        inc_oi.binding_axis_inconclusive = false;
        let order_cue = compute_level1_cue_from_profile(&empty_metrics, Some(&inc_oi));
        assert_eq!(order_cue.binding_axis, BindingAxisTag::Epistemic);
    }
}
