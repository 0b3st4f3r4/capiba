//! 4D Anti-Shadow Public Reputation Engine (Leontief Floor), Structural Load, and Formal Dispatch Letter.

use std::collections::{BTreeMap, HashSet};
#[cfg(feature = "sqlite")]
use std::collections::HashMap;

use capiba_core::reputation::{
    ReputationInput, ReputationMetrics, SCALE, StructuralLoadInput, TemporalDeltas,
    compute_anti_shadow_reputation, compute_structural_load_metrics,
};
#[cfg(feature = "sqlite")]
use capiba_core::reputation::{
    DEFAULT_MIN_QUORUM, INTERIOR_THRESHOLD_PPM, ReputationVerdict,
};
use capiba_stoch::disclosure::{BindingAxisTag, CoddStatusTag, Level1Cue, RegimeTag};
#[cfg(feature = "sqlite")]
use rusqlite::{Connection, OptionalExtension, params, params_from_iter};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::{StoreError, StoreResult};
#[cfg(feature = "sqlite")]
use crate::ledger_repo::utc_now_iso;
#[cfg(feature = "sqlite")]
use crate::routing_repo::{
    JSON_ARRAY_SUBQUERY_SQL, TERRITORY_SUBTREE_SQL, encode_sql_id_list,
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
    "carcara_collected",
    "corroborated",
    "alert_ready",
    "dispatched",
    "response_under_review",
    "escalated",
];

pub(crate) fn ppm_to_pct_opt(ppm: Option<i64>) -> Option<f64> {
    ppm.map(|v| ((v as f64) / 10_000.0 * 10.0).round() / 10.0)
}

/// Computes pure-integer HHI (`0..=10_000`) over positive counts/votes (`i128` overflow-safe).
pub(crate) fn compute_hhi_10000_i64(values: &[i64]) -> Option<i64> {
    let mut sum: i128 = 0;
    let mut sum_sq: i128 = 0;
    for &v in values {
        if v > 0 {
            let vi = i128::from(v);
            sum = sum.checked_add(vi)?;
            sum_sq = sum_sq.checked_add(vi.checked_mul(vi)?)?;
        }
    }
    if sum <= 0 {
        return None;
    }
    let denom = sum.checked_mul(sum)?;
    let num = sum_sq.checked_mul(10_000)?;
    Some(i64::try_from((num + denom / 2) / denom).unwrap_or(10_000).clamp(0, 10_000))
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

#[cfg(feature = "sqlite")]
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
    // Strict Codd semantics (P0-7 + DEC-031(c)): count 0 without ingested Axis B or with truncated source is ApplicableUnknown (None).
    let facilities_count_opt = (axis_b_truncated == 0
        && (raw_facilities_count > 0 || axis_b_ingested > 0))
        .then_some(raw_facilities_count);

    let loa_floor_ipca_factor_ppm = if let Some(fy) = latest_fy {
        let query_ipca = |yr: i64| -> Option<i64> {
            conn.query_row(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br' AND metric_key = 'ipca_indice_numero' AND reference_year = ?1
                 ORDER BY is_provisional ASC, updated_at DESC, id DESC LIMIT 1",
                [yr],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
        };
        compute_ipca_factor_ppm(query_ipca(2020), query_ipca(fy))
    } else {
        None
    };

    Ok(assemble_structural_load(
        &metrics_x10000,
        metrics,
        facilities_count_opt,
        loa_totals,
        loa_floor_ipca_factor_ppm,
    ))
}

pub(crate) fn compute_ipca_factor_ppm(
    base_ipca_x10000: Option<i64>,
    target_ipca_x10000: Option<i64>,
) -> Option<i64> {
    match (base_ipca_x10000, target_ipca_x10000) {
        (Some(base), Some(target)) if base > 0 && target > 0 => i64::try_from(
            (i128::from(target) * i128::from(capiba_core::reputation::SCALE)) / i128::from(base),
        )
        .ok()
        .filter(|&v| v > 0),
        _ => None,
    }
}

pub(crate) fn assemble_structural_load(
    metrics_x10000: &BTreeMap<String, i64>,
    mut metrics: BTreeMap<String, f64>,
    facilities_count_opt: Option<i64>,
    loa_totals: Option<(i64, i64)>,
    loa_floor_ipca_factor_ppm: Option<i64>,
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
        loa_floor_ipca_factor_ppm,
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
    if let Some(real_pc_cents) = core_load.loa_real_per_capita_cents {
        metrics.insert(
            String::from("loa_authorized_real_per_capita_brl"),
            (real_pc_cents as f64) / 100.0,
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
    pub(crate) all_signal_created_at: Vec<String>,
}

/// Non-punitive 90-day pre-election window context (`EVO-A08`),
/// comparing first-round pre-election volume against prior 90-day baseline windows.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct PreElectionWindow90d {
    pub election_year: i64,
    pub election_date: String,
    pub window_start: String,
    pub signals_in_90d_window: i64,
    pub baseline_90d_median: i64,
    pub baseline_buckets_sampled: usize,
    pub pre_election_surge_alert: bool,
}

/// Evaluates whether non-flagged signals in `[election_date - 90d ..= election_date]`
/// exceed `max(3, 2 * baseline_90d_median)` relative to prior 90-day windows (`EVO-A08`).
pub(crate) fn evaluate_pre_election_window_90d(
    election_year: Option<i64>,
    signal_created_at: &[String],
) -> Option<PreElectionWindow90d> {
    use chrono::Datelike as _;

    let year = election_year.filter(|&y| (1988..=2100).contains(&y))?;
    let oct1 = chrono::NaiveDate::from_ymd_opt(i32::try_from(year).ok()?, 10, 1)?;
    let days_to_sunday = (7 - oct1.weekday().num_days_from_sunday()) % 7;
    let election_date = oct1 + chrono::Duration::days(i64::from(days_to_sunday));
    let window_start = election_date - chrono::Duration::days(90);

    let mut signals_in_90d_window: i64 = 0;
    let mut bucket_counts: BTreeMap<i64, i64> = BTreeMap::new();

    for raw in signal_created_at {
        let Some(dt) = parse_utc_instant(raw, false) else {
            continue;
        };
        let d = dt.date_naive();
        if d >= window_start && d <= election_date {
            signals_in_90d_window += 1;
        } else if d < window_start {
            let days_before = (window_start - d).num_days();
            if days_before >= 1 {
                let bucket_idx = (days_before - 1) / 90;
                *bucket_counts.entry(bucket_idx).or_insert(0) += 1;
            }
        }
    }

    let (baseline_90d_median, baseline_buckets_sampled) = if let Some(&max_idx) = bucket_counts.keys().max() {
        let span = max_idx.min(15);
        let mut series: Vec<i64> = (0..=span)
            .map(|idx| bucket_counts.get(&idx).copied().unwrap_or(0))
            .collect();
        series.sort_unstable();
        let n = series.len();
        let median = if n % 2 == 1 {
            series[n / 2]
        } else {
            (series[n / 2 - 1] + series[n / 2]) / 2
        };
        (median, n)
    } else {
        (0, 0)
    };

    let surge_threshold = baseline_90d_median.saturating_mul(2).max(3);
    let pre_election_surge_alert = signals_in_90d_window >= surge_threshold;

    Some(PreElectionWindow90d {
        election_year: year,
        election_date: election_date.format("%Y-%m-%d").to_string(),
        window_start: window_start.format("%Y-%m-%d").to_string(),
        signals_in_90d_window,
        baseline_90d_median,
        baseline_buckets_sampled,
        pre_election_surge_alert,
    })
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

/// Classifies signals associated with a mandate within the time window `[term_start, min(term_end, now)]`,
/// attributing open inherited pre-inauguration liabilities without imputing events already closed before taking office (`DEC-023`).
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
        all_signal_created_at: candidates.iter().map(|(_, ca, _, _)| ca.clone()).collect(),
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

#[cfg(feature = "sqlite")]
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
        "SELECT s.id, s.created_at, s.updated_at, s.trust_tier
         FROM algedonic_signals s
         WHERE s.id IN (
             SELECT sat.signal_id FROM signal_authority_targets sat WHERE sat.mandate_id = ?1
             UNION
             SELECT s2.id FROM algedonic_signals s2 WHERE s2.primary_authority_unit_id = ?2
             UNION
             SELECT sat2.signal_id FROM signal_authority_targets sat2
              WHERE sat2.authority_unit_id = ?2 AND sat2.status != 'reference_only'
         )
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

#[cfg(feature = "sqlite")]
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
                "SELECT id FROM algedonic_signals WHERE primary_authority_unit_id = ?1
                 UNION
                 SELECT signal_id FROM signal_authority_targets
                  WHERE authority_unit_id = ?1 AND status != 'reference_only'",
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
                 FROM algedonic_signals s
                 WHERE s.contractor_id = ?1
                    OR s.contract_id IN (SELECT id FROM public_contracts WHERE contractor_id = ?1)
                    OR s.concession_id IN (SELECT id FROM regulated_concessions WHERE contractor_id = ?1)
                    OR s.facility_id IN (
                        SELECT cf.facility_id
                        FROM contract_facilities cf
                        JOIN public_contracts pc ON pc.id = cf.contract_id
                        WHERE pc.contractor_id = ?1
                    )",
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

#[cfg_attr(not(all(test, feature = "sqlite")), allow(dead_code))]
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

/// Filters only signals whose legal SLA cycle has already matured before `eval_end`
/// (eliminating right-censoring bias in newly opened reports still within SLA)
/// and splits into two halves with minimum quorum >= 3 (`TEMPORAL_DELTA_MIN_QUORUM`).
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

pub(crate) fn compute_temporal_deltas_from_rows(
    rows: &[ReputationSignalRow],
    event_rows: &[(String, String, String, String)],
    now_str: &str,
    window: Option<MetricTimeWindow<'_>>,
) -> TemporalDeltas {
    let min_total = (TEMPORAL_DELTA_MIN_QUORUM as usize) * 2;
    if rows.len() < min_total {
        return TemporalDeltas::default();
    }
    let mut ordered_rows: Vec<(String, Option<String>, String)> = rows
        .iter()
        .filter(|(_, tier, _, _, _, _)| ELIGIBLE_TIERS.contains(&tier.as_str()))
        .map(|(id, _, _, sla_due, _, created_at)| (id.clone(), sla_due.clone(), created_at.clone()))
        .collect();
    ordered_rows.sort_by(|a, b| a.2.cmp(&b.2).then_with(|| a.0.cmp(&b.0)));

    let Some((earlier_ids, recent_ids)) =
        partition_matured_delta_ids(&ordered_rows, now_str, window)
    else {
        return TemporalDeltas::default();
    };

    let earlier_set: HashSet<&str> = earlier_ids.iter().map(String::as_str).collect();
    let recent_set: HashSet<&str> = recent_ids.iter().map(String::as_str).collect();

    let earlier_rows: Vec<ReputationSignalRow> = rows
        .iter()
        .filter(|(id, _, _, _, _, _)| earlier_set.contains(id.as_str()))
        .cloned()
        .collect();
    let recent_rows: Vec<ReputationSignalRow> = rows
        .iter()
        .filter(|(id, _, _, _, _, _)| recent_set.contains(id.as_str()))
        .cloned()
        .collect();

    let earlier_events: Vec<(String, String, String, String)> = event_rows
        .iter()
        .filter(|(sig_id, _, _, _)| earlier_set.contains(sig_id.as_str()))
        .cloned()
        .collect();
    let recent_events: Vec<(String, String, String, String)> = event_rows
        .iter()
        .filter(|(sig_id, _, _, _)| recent_set.contains(sig_id.as_str()))
        .cloned()
        .collect();

    let (earlier_in, _) = aggregate_reputation_inputs_with_created(
        &earlier_rows,
        &earlier_events,
        now_str,
        window,
        TEMPORAL_DELTA_MIN_QUORUM,
        TemporalDeltas::default(),
    );
    let earlier = compute_anti_shadow_reputation(earlier_in);

    let (recent_in, _) = aggregate_reputation_inputs_with_created(
        &recent_rows,
        &recent_events,
        now_str,
        window,
        TEMPORAL_DELTA_MIN_QUORUM,
        TemporalDeltas::default(),
    );
    let recent = compute_anti_shadow_reputation(recent_in);

    let diff = |r: Option<i64>, e: Option<i64>| match (r, e) {
        (Some(rv), Some(ev)) => Some(rv - ev),
        _ => None,
    };

    TemporalDeltas {
        resolution_confirmed_ppm: diff(
            recent.resolution_confirmed_ppm,
            earlier.resolution_confirmed_ppm,
        ),
        sla_compliance_ppm: diff(recent.sla_compliance_ppm, earlier.sla_compliance_ppm),
        response_integrity_ppm: diff(
            recent.response_integrity_ppm,
            earlier.response_integrity_ppm,
        ),
    }
}

#[cfg(feature = "sqlite")]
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

#[cfg(feature = "sqlite")]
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
        compute_temporal_deltas_from_rows(&rows, &event_rows, now_str, window)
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

/// Builds deterministic inter-subunit dispersion JSON respecting minimum quorum and Manski coverage (`DEC-075`).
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

#[cfg(feature = "sqlite")]
pub(super) fn compute_subunit_dispersion(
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

#[cfg(feature = "sqlite")]
pub(super) fn cached_structural_load(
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

#[cfg(feature = "sqlite")]
pub(super) fn cached_official_outcome(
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

/// Computes the `Level1Cue` (1 byte = 8 bits, <= 10 bits/s) directly from actual
/// reputation states, official index, and 4-state Codd semantics, without `Epistemic` masking.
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

    // DEC-040(a): Algedonic halt (`algedonic_halt`) reserved strictly for real-time physical/vital
    // violations or critical channels, never for census indicators or retrospective reputation.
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

    // P1-3B1: True `argmin` over present numeric axes of `oi`:
    // official collapses (< 500k) decide by lowest axis; mere boundary values (500k..750k) must not
    // shadow a governance collapse (`reputation.verdict == "collapse"` / `opacity_alert`).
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
    } else if reputation.total_signals > 0
        && (reputation.verdict == "interior"
            || oi.is_some_and(|o| o.verdict_code == "strong_outcomes"))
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

/// Refreshes the materialized stochological snapshot of a territory in `territory_stoch_snapshots`.
#[cfg(feature = "sqlite")]
pub fn refresh_territory_stoch_snapshot(conn: &Connection, territory_id: &str) -> StoreResult<()> {
    refresh_territory_stoch_snapshot_with_peers(conn, territory_id, None)
}

#[cfg(feature = "sqlite")]
fn refresh_territory_stoch_snapshot_with_peers(
    conn: &Connection,
    territory_id: &str,
    peer_map: Option<&UfMortalityPeersMap>,
) -> StoreResult<()> {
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
    let oi = evaluate_official_outcome_index_with_peers(conn, Some(territory_id), peer_map)?;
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

/// Materializes snapshots for a specific list of territory IDs inside a savepoint with preloaded UF priors.
#[cfg(feature = "sqlite")]
pub fn refresh_territory_stoch_snapshots_batch(
    conn: &Connection,
    ids: &[String],
) -> StoreResult<usize> {
    if ids.is_empty() {
        return Ok(0);
    }
    let peer_map = load_all_uf_mortality_peers_sqlite(conn)?;
    conn.execute_batch("SAVEPOINT capiba_refresh_snapshots_batch;")?;
    let res: StoreResult<usize> = (|| {
        let mut updated = 0usize;
        for id in ids {
            refresh_territory_stoch_snapshot_with_peers(conn, id, Some(&peer_map))?;
            updated += 1;
        }
        Ok(updated)
    })();
    match res {
        Ok(updated) => {
            conn.execute_batch("RELEASE SAVEPOINT capiba_refresh_snapshots_batch;")?;
            Ok(updated)
        }
        Err(e) => {
            let _ = conn.execute_batch(
                "ROLLBACK TO SAVEPOINT capiba_refresh_snapshots_batch;
                 RELEASE SAVEPOINT capiba_refresh_snapshots_batch;",
            );
            Err(e)
        }
    }
}

/// Materializes snapshots for all municipalities (or up to `limit`) without alphabetical truncation.
#[cfg(feature = "sqlite")]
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
    refresh_territory_stoch_snapshots_batch(conn, &ids)
}

/// Non-comparative diagnostic ordering (DEC-003): prioritizes vital alerts, verified opacity,
/// epistemic blind spots, regime/quorum severity, and alphabetical order, avoiding any percentage leaderboard.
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


#[cfg(test)]
mod unit_tests {
    use super::*;
    use crate::official_index::OfficialOutcomeIndicatorsOut;
    use capiba_core::reputation::{ReputationInput, TemporalDeltas, compute_anti_shadow_reputation};

    #[test]
    fn f5_zero_signals_never_emits_buffered_action_even_with_strong_official_outcomes() {
        let zero_sig_rep = ReputationMetricsOut::from(compute_anti_shadow_reputation(
            ReputationInput {
                total_signals: 0,
                eligible_signals: 0,
                open_signals: 0,
                confirmed_resolutions: 0,
                responses_total: 0,
                contested_responses: 0,
                overdue_or_escalated: 0,
                min_quorum: 3,
                deltas: TemporalDeltas::default(),
            },
        ));
        let strong_oi = OfficialOutcomeIndexOut {
            base_outcome_ppm: Some(900_000),
            base_outcome_pct: Some(90.0),
            opacity_penalty_ppm: 0,
            opacity_penalty_pct: 0.0,
            final_score_ppm: Some(900_000),
            final_score_pct: Some(90.0),
            audited_metrics_count: 5,
            ingested_sources: 5,
            measured_zero_sources: 0,
            inapplicable_sources: 0,
            entity_omissions_verified: 0,
            pending_connectors: 0,
            unavailable_sources: 0,
            not_audited_sources_count: 0,
            capacity_support_needed: false,
            opacity_alert: false,
            verdict_code: String::from("strong_outcomes"),
            verdict_label: String::from("Sólido"),
            binding_axis: None,
            binding_axis_inconclusive: false,
            olc_calibrated: true,
            tied_or_overlapping_axes: Vec::new(),
            independently_breached_axes: Vec::new(),
            threshold_penumbra_axes: Vec::new(),
            truncated_sources: Vec::new(),
            fiscal_solvency: None,
            s_vital_ppm: Some(900_000),
            s_epi_ppm: Some(900_000),
            s_gov_ppm: Some(900_000),
            s_vital_pct: Some(90.0),
            s_epi_pct: Some(90.0),
            s_gov_pct: Some(90.0),
            vital_shortfall_ppm: Some(0),
            epistemic_shortfall_ppm: Some(0),
            governance_shortfall_ppm: Some(0),
            critical_vital_alert: false,
            epistemic_blind_spot: None,
            territorial_equity: None,
            zero_synthetic_policy: true,
            indicators: OfficialOutcomeIndicatorsOut::default(),
        };

        let cue_zero = compute_level1_cue_from_profile(&zero_sig_rep, Some(&strong_oi));
        assert_ne!(
            cue_zero.regime,
            RegimeTag::BufferedAction,
            "total_signals == 0 must NEVER emit BufferedAction"
        );
        assert_eq!(cue_zero.regime, RegimeTag::ReversibleFractionalProbe);

        let positive_sig_rep = ReputationMetricsOut::from(compute_anti_shadow_reputation(
            ReputationInput {
                total_signals: 4,
                eligible_signals: 4,
                open_signals: 0,
                confirmed_resolutions: 4,
                responses_total: 4,
                contested_responses: 0,
                overdue_or_escalated: 0,
                min_quorum: 3,
                deltas: TemporalDeltas::default(),
            },
        ));
        let cue_pos = compute_level1_cue_from_profile(&positive_sig_rep, Some(&strong_oi));
        assert_eq!(cue_pos.regime, RegimeTag::BufferedAction);
    }
}

mod queries;
#[cfg(test)]
mod tests;

#[cfg(feature = "sqlite")]
pub use queries::{
    find_similar_open_signals, get_entity_reputation_profile, get_reputation_rankings,
    get_reputation_rankings_scoped, get_reputation_rankings_with_status,
};
pub use queries::render_formal_letter_text;
