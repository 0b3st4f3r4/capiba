//! Motor de Reputação Pública 4D Anti-Sombra (Piso de Leontief), Carga Estrutural e Ofício Formal.

use std::collections::{BTreeMap, HashMap, HashSet};

use capiba_core::reputation::{
    DEFAULT_MIN_QUORUM, INTERIOR_THRESHOLD_PPM, ReputationInput, ReputationMetrics, SCALE,
    TemporalDeltas, compute_anti_shadow_reputation,
};
use rusqlite::{Connection, OptionalExtension, params, params_from_iter};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::capital_repo::list_contracts_with_audit;
use crate::error::{StoreError, StoreResult};
use crate::ledger_repo::utc_now_iso;
use crate::routing_repo::{get_territory_ancestry, get_territory_descendants};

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

fn format_brl_value(brl: f64) -> String {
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
    pub resolution_confirmed_ppm: Option<i64>,
    pub sla_compliance_ppm: Option<i64>,
    pub response_integrity_ppm: Option<i64>,
    pub leontief_floor_ppm: Option<i64>,
    pub resolution_confirmed_pct: Option<f64>,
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
            resolution_confirmed_ppm: m.resolution_confirmed_ppm,
            sla_compliance_ppm: m.sla_compliance_ppm,
            response_integrity_ppm: m.response_integrity_ppm,
            leontief_floor_ppm: m.leontief_floor_ppm,
            resolution_confirmed_pct: ppm_to_pct_opt(m.resolution_confirmed_ppm),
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
            let val_x10000: i64 = r.get(1)?;
            Ok((r.get::<_, String>(0)?, (val_x10000 as f64) / 10_000.0))
        })?;
        for row in rows {
            let (k, v) = row?;
            metrics.entry(k).or_insert(v);
        }
        if (metrics.contains_key("habitantes_por_ct")
            || metrics.contains_key("indice_cobertura_rede_protecao"))
            && mun_tid.is_some()
        {
            break;
        }
    }

    let ref_tid = mun_tid.as_deref().unwrap_or(tid);
    let desc = get_territory_descendants(conn, ref_tid)?;
    let facilities_count: i64 = if desc.is_empty() {
        0
    } else {
        let ph = vec!["?"; desc.len()].join(",");
        let f_sql = format!("SELECT COUNT(*) FROM public_facilities WHERE territory_id IN ({ph})");
        conn.query_row(&f_sql, params_from_iter(desc.iter()), |r| r.get(0))?
    };

    let latest_fy: Option<i64> = conn
        .query_row(
            "SELECT MAX(fiscal_year) FROM budget_execution_loa WHERE territory_id = ?1",
            [ref_tid],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    let loa_totals: Option<(i64, i64)> = if let Some(fy) = latest_fy {
        Some(conn.query_row(
            "SELECT COALESCE(SUM(authorized_cents), 0), COALESCE(SUM(paid_cents), 0)
             FROM budget_execution_loa WHERE territory_id = ?1 AND fiscal_year = ?2",
            params![ref_tid, fy],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?)
    } else {
        None
    };

    let hab_por_ct = metrics.get("habitantes_por_ct").copied();
    let cobertura = metrics.get("indice_cobertura_rede_protecao").copied();

    if hab_por_ct.is_some() || cobertura.is_some() {
        let mut v_struct = 0_i64;
        if let Some(h) = hab_por_ct
            && h > 100_000.0
        {
            v_struct = v_struct.max((((h - 100_000.0) / 100_000.0) * 500_000.0).round() as i64);
        }
        if let Some(c) = cobertura
            && c < 100.0
        {
            v_struct = v_struct.max(((100.0 - c) * 10_000.0).round() as i64);
        }
        v_struct = v_struct.clamp(0, SCALE);
        let v_op = loa_totals
            .and_then(|(auth, paid)| {
                (auth > 0).then(|| (SCALE - paid.saturating_mul(SCALE) / auth).clamp(0, SCALE))
            })
            .unwrap_or(0);
        let framing = if v_struct >= 400_000 && v_struct >= v_op {
            "structural_scarcity"
        } else if v_op >= 400_000 {
            "operational_gap"
        } else {
            "balanced"
        };

        if hab_por_ct.is_some_and(|v| v > 180_000.0) || cobertura.is_some_and(|v| v < 40.0) {
            return Ok(StructuralLoadOut {
                level: String::from("severe_underfunding"),
                label: String::from("Subfinanciamento / Sobrecarga Severa"),
                explanation: String::from(
                    "Território opera bem acima do parâmetro CONANDA (100 mil hab./CT) ou com baixa cobertura da rede pública — falhas aqui exigem cobrança de orçamento/LOA, não apenas responsabilização da ponta.",
                ),
                framing: String::from(framing),
                v_struct_ppm: Some(v_struct),
                v_op_ppm: Some(v_op),
                indicators: metrics,
            });
        }

        if hab_por_ct.is_some_and(|v| v > 120_000.0) || cobertura.is_some_and(|v| v < 65.0) {
            return Ok(StructuralLoadOut {
                level: String::from("high_load"),
                label: String::from("Alta Carga Estrutural"),
                explanation: String::from(
                    "Demanda populacional acima do parâmetro de referência; monitore junto ao orçamento da pasta se há reforço de equipe e equipamentos.",
                ),
                framing: String::from(framing),
                v_struct_ppm: Some(v_struct),
                v_op_ppm: Some(v_op),
                indicators: metrics,
            });
        }

        return Ok(StructuralLoadOut {
            level: String::from("normal"),
            label: String::from("Carga Dentro da Referência"),
            explanation: String::from(
                "Cobertura estrutural dentro da referência territorial; atrasos recorrentes tendem a indicar falha de gestão ou omissão administrativa.",
            ),
            framing: String::from(framing),
            v_struct_ppm: Some(v_struct),
            v_op_ppm: Some(v_op),
            indicators: metrics,
        });
    }

    // Cálculo dinâmico nacional para os 5.571 municípios a partir de populacao_total,
    // public_facilities por 100 mil habitantes e budget_execution_loa.
    let pop_total = metrics.get("populacao_total").copied().filter(|&p| p > 0.0);
    if pop_total.is_none() && facilities_count == 0 && loa_totals.is_none() {
        return Ok(StructuralLoadOut {
            level: String::from("unknown"),
            label: String::from("Carga em apuração"),
            explanation: String::from(
                "Indicadores socioeconômicos de carga ainda não carregados para este território.",
            ),
            framing: String::from("unknown"),
            v_struct_ppm: None,
            v_op_ppm: None,
            indicators: BTreeMap::new(),
        });
    }

    metrics.insert(String::from("public_facilities_count"), facilities_count as f64);

    let fac_per_100k = pop_total.map(|pop| {
        let rate = ((facilities_count as f64) * 100_000.0 / pop * 100.0).round() / 100.0;
        metrics.insert(String::from("public_facilities_per_100k"), rate);
        rate
    });

    let mut v_struct = 0_i64;
    if let Some(rate) = fac_per_100k
        && rate < 25.0
    {
        v_struct = (((25.0 - rate) / 25.0) * (SCALE as f64)).round() as i64;
    }

    let mut v_op = 0_i64;
    if let Some((auth_c, paid_c)) = loa_totals
        && auth_c > 0
    {
        let exec_ppm = (paid_c.saturating_mul(SCALE) / auth_c).clamp(0, SCALE);
        let exec_pct = ((exec_ppm as f64) / 10_000.0 * 10.0).round() / 10.0;
        metrics.insert(String::from("loa_execution_pct"), exec_pct);
        v_op = (SCALE - exec_ppm).clamp(0, SCALE);
        if let Some(pop) = pop_total {
            let auth_pc = (auth_c as f64) / 100.0 / pop;
            metrics.insert(
                String::from("loa_authorized_per_capita_brl"),
                (auth_pc * 100.0).round() / 100.0,
            );
            if auth_pc < 500.0 {
                let budget_scarcity = (((500.0 - auth_pc) / 500.0) * (SCALE as f64)).round() as i64;
                v_struct = v_struct.max(budget_scarcity);
            }
        }
    }

    v_struct = v_struct.clamp(0, SCALE);
    let framing = if v_struct >= 400_000 && v_struct >= v_op {
        "structural_scarcity"
    } else if v_op >= 400_000 {
        "operational_gap"
    } else {
        "balanced"
    };

    if v_struct >= 700_000 {
        Ok(StructuralLoadOut {
            level: String::from("severe_underfunding"),
            label: String::from("Subfinanciamento / Baixa Densidade Estrutural"),
            explanation: String::from(
                "Baixa razão de equipamentos públicos por 100 mil habitantes ou subfinanciamento per capita na LOA (v_struct dominante): exige reforço orçamentário e expansão de rede.",
            ),
            framing: String::from(framing),
            v_struct_ppm: Some(v_struct),
            v_op_ppm: Some(v_op),
            indicators: metrics,
        })
    } else if v_struct >= 400_000 {
        Ok(StructuralLoadOut {
            level: String::from("high_load"),
            label: String::from("Alta Carga Estrutural"),
            explanation: String::from(
                "Densidade da rede física ou dotação per capita abaixo da referência nacional; acompanhe execução da LOA junto à demanda territorial.",
            ),
            framing: String::from(framing),
            v_struct_ppm: Some(v_struct),
            v_op_ppm: Some(v_op),
            indicators: metrics,
        })
    } else {
        Ok(StructuralLoadOut {
            level: String::from("normal"),
            label: String::from("Carga Dentro da Referência"),
            explanation: String::from(
                "Capacidade instalada compatível com o porte populacional; eventuais atrasos indicam lacuna operacional/gestão (v_op).",
            ),
            framing: String::from(framing),
            v_struct_ppm: Some(v_struct),
            v_op_ppm: Some(v_op),
            indicators: metrics,
        })
    }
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
            let desc = get_territory_descendants(conn, entity_id)?;
            if desc.is_empty() {
                return Ok(Vec::new());
            }
            let ph = vec!["?"; desc.len()].join(",");
            let sql = format!("SELECT id FROM algedonic_signals WHERE territory_id IN ({ph})");
            let mut stmt = conn.prepare(&sql)?;
            let ids = stmt
                .query_map(params_from_iter(desc.iter()), |r| r.get(0))?
                .collect::<Result<Vec<String>, _>>()?;
            Ok(ids)
        }
        "mandate" => {
            let auth_id: Option<String> = conn
                .query_row(
                    "SELECT authority_unit_id FROM mandates WHERE id = ?1",
                    [entity_id],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(auth_id) = auth_id else {
                return Ok(Vec::new());
            };
            let mut stmt = conn.prepare(
                "SELECT DISTINCT signal_id
                 FROM signal_authority_targets
                 WHERE mandate_id = ?1 OR authority_unit_id = ?2",
            )?;
            let ids = stmt
                .query_map(params![entity_id, auth_id], |r| r.get(0))?
                .collect::<Result<Vec<String>, _>>()?;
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

fn compute_temporal_deltas(
    conn: &Connection,
    signal_ids: &[String],
    now_str: &str,
    authority_filter: Option<&str>,
) -> StoreResult<TemporalDeltas> {
    if signal_ids.len() < 4 {
        return Ok(TemporalDeltas::default());
    }
    let ph = vec!["?"; signal_ids.len()].join(",");
    let ep = vec!["?"; ELIGIBLE_TIERS.len()].join(",");
    let sql = format!(
        "SELECT id FROM algedonic_signals
         WHERE id IN ({ph}) AND trust_tier IN ({ep})
         ORDER BY created_at ASC, id ASC"
    );
    let mut bind: Vec<String> = Vec::with_capacity(signal_ids.len() + ELIGIBLE_TIERS.len());
    bind.extend(signal_ids.iter().cloned());
    bind.extend(ELIGIBLE_TIERS.iter().map(|&s| String::from(s)));

    let mut stmt = conn.prepare(&sql)?;
    let ordered: Vec<String> = stmt
        .query_map(params_from_iter(bind.iter()), |r| r.get(0))?
        .collect::<Result<Vec<_>, _>>()?;
    if ordered.len() < 4 {
        return Ok(TemporalDeltas::default());
    }

    let mid = ordered.len() / 2;
    let earlier = compute_metrics_for_signals(
        conn,
        &ordered[..mid],
        now_str,
        1,
        false,
        authority_filter,
    )?;
    let recent = compute_metrics_for_signals(
        conn,
        &ordered[mid..],
        now_str,
        1,
        false,
        authority_filter,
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

    let ph = vec!["?"; signal_ids.len()].join(",");
    let sql = format!(
        "SELECT id, trust_tier, current_escalation_stage, sla_due_at
         FROM algedonic_signals
         WHERE id IN ({ph})"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows: Vec<(String, String, i64, Option<String>)> = stmt
        .query_map(params_from_iter(signal_ids.iter()), |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;

    let total = rows.len() as i64;
    let mut eligible = 0_i64;
    let mut open_cnt = 0_i64;
    let mut confirmed = 0_i64;
    let mut overdue = 0_i64;
    let mut eligible_ids: Vec<String> = Vec::new();

    for (id, tier, stage, sla_due) in rows {
        if OPEN_TIERS.contains(&tier.as_str()) {
            open_cnt += 1;
        }
        if ELIGIBLE_TIERS.contains(&tier.as_str()) {
            eligible += 1;
            eligible_ids.push(id);
            if tier == "resolved_confirmed" {
                confirmed += 1;
            } else {
                let is_past_sla = sla_due.as_deref().is_some_and(|s| s < now_str);
                if tier == "escalated" || stage > 1 || is_past_sla {
                    overdue += 1;
                }
            }
        }
    }

    let mut responses_total = 0_i64;
    let mut contested_responses = 0_i64;
    if !eligible_ids.is_empty() {
        let ep = vec!["?"; eligible_ids.len()].join(",");
        let mut ev_sql = format!(
            "SELECT
                COALESCE(SUM(CASE WHEN event_kind = 'authority_response' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN event_kind = 'response_contested_by_community' THEN 1 ELSE 0 END), 0)
             FROM authority_events
             WHERE signal_id IN ({ep})"
        );
        let mut ev_bind: Vec<String> = eligible_ids.clone();
        if let Some(auth_id) = authority_filter.filter(|s| !s.trim().is_empty()) {
            ev_sql.push_str(" AND authority_unit_id = ?");
            ev_bind.push(String::from(auth_id));
        }
        let (r_tot, c_tot): (i64, i64) =
            conn.query_row(&ev_sql, params_from_iter(ev_bind.iter()), |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
        responses_total = r_tot;
        contested_responses = c_tot;
    }

    let deltas = if include_temporal_delta {
        compute_temporal_deltas(conn, signal_ids, now_str, authority_filter)?
    } else {
        TemporalDeltas::default()
    };

    Ok(compute_anti_shadow_reputation(ReputationInput {
        total_signals: total,
        eligible_signals: eligible,
        open_signals: open_cnt,
        confirmed_resolutions: confirmed,
        responses_total,
        contested_responses,
        overdue_or_escalated: overdue,
        min_quorum,
        deltas,
    }))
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
    for (sid, sname) in &sub_rows {
        let sids = signal_ids_for_entity(conn, sub_type, sid)?;
        if sids.is_empty() {
            continue;
        }
        let m = compute_metrics_for_signals(conn, &sids, now_str, 1, false, None)?;
        if let Some(floor) = m.leontief_floor_ppm {
            floors.push((floor, sid.clone(), sname.clone()));
            if floor < INTERIOR_THRESHOLD_PPM {
                degraded += 1;
            }
        }
    }

    if floors.is_empty() {
        return Ok(Some(json!({
            "subunits_total": sub_rows.len(),
            "subunits_with_signals": 0,
            "subunits_degraded": 0,
            "best_floor_pct": null,
            "worst_floor_pct": null,
            "dispersion_pct": null,
        })));
    }

    floors.sort_by_key(|x| x.0);
    let (worst_ppm, ref worst_id, ref worst_name) = floors[0];
    let (best_ppm, ref best_id, ref best_name) = floors[floors.len() - 1];
    Ok(Some(json!({
        "subunits_total": sub_rows.len(),
        "subunits_with_signals": floors.len(),
        "subunits_degraded": degraded,
        "best_floor_pct": ppm_to_pct_opt(Some(best_ppm)),
        "best_subunit": { "id": best_id, "name": best_name },
        "worst_floor_pct": ppm_to_pct_opt(Some(worst_ppm)),
        "worst_subunit": { "id": worst_id, "name": worst_name },
        "dispersion_pct": ppm_to_pct_opt(Some(best_ppm - worst_ppm)),
    })))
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

    let mut descendants_vec: Vec<String> = Vec::new();
    let allowed_scope: Option<HashSet<String>> =
        if let Some(scope_id) = territory_scope_id.filter(|s| !s.trim().is_empty()) {
            descendants_vec = get_territory_descendants(conn, scope_id)?;
            let mut allowed: HashSet<String> = descendants_vec.iter().cloned().collect();
            if matches!(entity_type, "authority" | "mandate" | "contractor")
                && let Ok(anc) = get_territory_ancestry(conn, scope_id)
            {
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
            if let Some(ref allowed) = allowed_scope
                && !allowed.is_empty()
                && allowed.len() <= 800
            {
                let ph = vec!["?"; allowed.len()].join(",");
                sql.push_str(&format!(
                    " AND EXISTS (SELECT 1 FROM authority_territories at2 WHERE at2.authority_unit_id = u.id AND at2.territory_id IN ({ph}))"
                ));
                bind.extend(allowed.iter().cloned());
            }
            if let Some(ref ql) = q_like {
                sql.push_str(" AND LOWER(u.name) LIKE ?");
                bind.push(ql.clone());
            }
            sql.push_str(" ORDER BY u.name ASC");
            if allowed_scope.is_none() {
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
                items.push(ReputationRankingItemOut {
                    entity_type: String::from("authority"),
                    entity_id: id,
                    name,
                    subtitle: format!("{branch} · {kind} · {scope}"),
                    territory_id: pterr,
                    reputation: m.into(),
                    structural_load: load,
                    official_outcome_index: outcome,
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
            if allowed_scope.is_some() && !descendants_vec.is_empty() && descendants_vec.len() <= 800
            {
                let ph = vec!["?"; descendants_vec.len()].join(",");
                clauses.push(format!("f.territory_id IN ({ph})"));
                bind.extend(descendants_vec.iter().cloned());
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
            if allowed_scope.is_none() {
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
                if let Some(ref allowed) = allowed_scope
                    && !allowed.contains(&tid)
                {
                    continue;
                }
                let sids = signal_ids_for_entity(conn, "facility", &id)?;
                let m = compute_metrics_for_signals(conn, &sids, &now_str, mq, true, None)?;
                let tid_opt = Some(tid.clone());
                let load = cached_structural_load(conn, &mut load_cache, &tid_opt)?;
                let loc = tname.unwrap_or_else(|| tid.clone());
                items.push(ReputationRankingItemOut {
                    entity_type: String::from("facility"),
                    entity_id: id,
                    name,
                    subtitle: format!("{ftype} ({sphere}) · {loc}"),
                    territory_id: tid_opt,
                    reputation: m.into(),
                    structural_load: load,
                    official_outcome_index: None,
                });
            }
        }
        "territory" => {
            let mut sql = String::from(
                "SELECT id, name, level
                 FROM territories
                 WHERE level IN ('municipality', 'rpa_or_district', 'neighborhood')",
            );
            let mut bind: Vec<String> = Vec::new();
            if allowed_scope.is_some() {
                if !descendants_vec.is_empty() && descendants_vec.len() <= 800 {
                    let ph = vec!["?"; descendants_vec.len()].join(",");
                    sql.push_str(&format!(" AND id IN ({ph})"));
                    bind.extend(descendants_vec.iter().cloned());
                }
            } else {
                // Sem escopo municipal, evita varrer 5.571 municípios sem atividade
                sql.push_str(
                    " AND (level != 'municipality' OR EXISTS (SELECT 1 FROM authority_territories at WHERE at.territory_id = territories.id))",
                );
            }
            if let Some(ref ql) = q_like {
                sql.push_str(" AND LOWER(name) LIKE ?");
                bind.push(ql.clone());
            }
            sql.push_str(
                " ORDER BY CASE level WHEN 'municipality' THEN 0 WHEN 'rpa_or_district' THEN 1 ELSE 2 END, name ASC LIMIT 250",
            );

            let mut stmt = conn.prepare(&sql)?;
            let rows: Vec<(String, String, String)> = stmt
                .query_map(params_from_iter(bind.iter()), |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?
                .collect::<Result<Vec<_>, _>>()?;

            for (id, name, level) in rows {
                if let Some(ref allowed) = allowed_scope
                    && !allowed.contains(&id)
                {
                    continue;
                }
                let sids = signal_ids_for_entity(conn, "territory", &id)?;
                let m = compute_metrics_for_signals(conn, &sids, &now_str, mq, true, None)?;
                let tid_opt = Some(id.clone());
                let load = cached_structural_load(conn, &mut load_cache, &tid_opt)?;
                let outcome = cached_official_outcome(conn, &mut outcome_cache, &tid_opt)?;
                items.push(ReputationRankingItemOut {
                    entity_type: String::from("territory"),
                    entity_id: id,
                    name,
                    subtitle: level,
                    territory_id: tid_opt,
                    reputation: m.into(),
                    structural_load: load,
                    official_outcome_index: outcome,
                });
            }
        }
        "mandate" => {
            let mut sql = String::from(
                "SELECT m.id, m.holder_name, m.role_title, m.party_acronym,
                        u.name AS office_name,
                        (SELECT v.territory_id FROM mandate_territory_votes v
                         WHERE v.mandate_id = m.id ORDER BY v.nominal_votes DESC LIMIT 1) AS top_territory_id
                 FROM mandates m
                 JOIN authority_units u ON u.id = m.authority_unit_id
                 WHERE m.status = 'active'",
            );
            let mut bind: Vec<String> = Vec::new();
            if let Some(ref ql) = q_like {
                sql.push_str(" AND (LOWER(m.holder_name) LIKE ? OR LOWER(u.name) LIKE ?)");
                bind.push(ql.clone());
                bind.push(ql.clone());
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
                        office: r.get(4)?,
                        top_terr: r.get(5)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;

            for mrow in rows {
                if let Some(ref allowed) = allowed_scope
                    && !mrow.top_terr.as_deref().is_some_and(|tid| allowed.contains(tid))
                {
                    continue;
                }
                let sids = signal_ids_for_entity(conn, "mandate", &mrow.id)?;
                let m = compute_metrics_for_signals(conn, &sids, &now_str, mq, true, None)?;
                let load = cached_structural_load(conn, &mut load_cache, &mrow.top_terr)?;
                let display_name = match mrow.party {
                    Some(p) if !p.is_empty() => format!("{} ({p})", mrow.holder),
                    _ => mrow.holder,
                };
                items.push(ReputationRankingItemOut {
                    entity_type: String::from("mandate"),
                    entity_id: mrow.id,
                    name: display_name,
                    subtitle: format!("{} · {}", mrow.role_title, mrow.office),
                    territory_id: mrow.top_terr,
                    reputation: m.into(),
                    structural_load: load,
                    official_outcome_index: None,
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
                let first_terr = contracts.first().map(|c| c.territory_id.clone());
                if let Some(ref allowed) = allowed_scope
                    && !first_terr.as_deref().is_some_and(|tid| allowed.contains(tid))
                {
                    continue;
                }
                let sids = signal_ids_for_entity(conn, "contractor", &cid)?;
                let m = compute_metrics_for_signals(conn, &sids, &now_str, mq, true, None)?;
                let total_brl =
                    contracts.iter().map(|c| c.total_value_cents).sum::<i64>() as f64 / 100.0;
                let paid_brl =
                    contracts.iter().map(|c| c.paid_value_cents).sum::<i64>() as f64 / 100.0;
                let has_div = contracts.iter().any(|c| c.capital_divergence_alert);
                let load = cached_structural_load(conn, &mut load_cache, &first_terr)?;
                let mut sub = format!(
                    "CNPJ {cnpj} · {} contrato(s) · R$ {} pago / R$ {}",
                    contracts.len(),
                    format_brl_value(paid_brl),
                    format_brl_value(total_brl)
                );
                if has_div {
                    sub.push_str(" · ALERTA DIVERGÊNCIA");
                }
                items.push(ReputationRankingItemOut {
                    entity_type: String::from("contractor"),
                    entity_id: cid,
                    name: trade_name.unwrap_or(legal_name),
                    subtitle: sub,
                    territory_id: first_terr,
                    reputation: m.into(),
                    structural_load: load,
                    official_outcome_index: None,
                });
            }
        }
        _ => unreachable!(),
    }

    items.sort_by(|a, b| {
        let a_has = if a.reputation.total_signals > 0 { 0 } else { 1 };
        let b_has = if b.reputation.total_signals > 0 { 0 } else { 1 };
        let a_floor = a.reputation.leontief_floor_ppm.unwrap_or(SCALE + 1);
        let b_floor = b.reputation.leontief_floor_ppm.unwrap_or(SCALE + 1);
        a_has
            .cmp(&b_has)
            .then_with(|| b.reputation.eligible_signals.cmp(&a.reputation.eligible_signals))
            .then_with(|| a_floor.cmp(&b_floor))
            .then_with(|| a.name.cmp(&b.name))
    });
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
                let rel = json!({
                    "authority_unit_id": auid,
                    "office_name": office,
                    "tse_votes_by_territory": votes,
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

    let sids = signal_ids_for_entity(conn, entity_type, entity_id)?;
    let auth_filter = (entity_type == "authority").then_some(entity_id);
    let metrics = compute_metrics_for_signals(conn, &sids, &now_str, mq, true, auth_filter)?;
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
        let ph = vec!["?"; sids.len()].join(",");
        let sql = format!(
            "SELECT s.id, s.protocol_code, s.summary, s.trust_tier, s.severity,
                    s.algedonic_score_x100, s.current_escalation_stage, s.created_at,
                    s.external_protocol_channel, s.external_protocol_code,
                    t.name AS territory_name,
                    COALESCE((SELECT COUNT(*) FROM signal_corroborations sc WHERE sc.signal_id = s.id), 0) AS adherents
             FROM algedonic_signals s
             LEFT JOIN territories t ON t.id = s.territory_id
             WHERE s.id IN ({ph})
             ORDER BY s.algedonic_score_x100 DESC, s.created_at DESC
             LIMIT 20"
        );
        let mut stmt = conn.prepare(&sql)?;
        recent_signals = stmt
            .query_map(params_from_iter(sids.iter()), |r| {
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
    let desc = get_territory_descendants(conn, territory_id)?;
    let ancestry = get_territory_ancestry(conn, territory_id)
        .unwrap_or_else(|_| vec![String::from(territory_id)]);

    let mut seen = HashSet::new();
    let mut scope_ids = Vec::new();
    for id in desc.into_iter().chain(ancestry.into_iter().take(2)) {
        if seen.insert(id.clone()) {
            scope_ids.push(id);
        }
    }
    if scope_ids.is_empty() {
        scope_ids.push(String::from(territory_id));
    }

    let ph = vec!["?"; scope_ids.len()].join(",");
    let open_ph = vec!["?"; OPEN_TIERS.len()].join(",");

    let mut clauses = vec![format!("s.trust_tier IN ({open_ph})")];
    let mut bind: Vec<rusqlite::types::Value> = OPEN_TIERS
        .iter()
        .map(|&s| rusqlite::types::Value::Text(String::from(s)))
        .collect();

    if let Some(fid) = facility_id.filter(|s| !s.trim().is_empty()) {
        clauses.push(format!("(s.facility_id = ? OR s.territory_id IN ({ph}))"));
        bind.push(rusqlite::types::Value::Text(String::from(fid)));
        for s in &scope_ids {
            bind.push(rusqlite::types::Value::Text(s.clone()));
        }
    } else {
        clauses.push(format!("s.territory_id IN ({ph})"));
        for s in &scope_ids {
            bind.push(rusqlite::types::Value::Text(s.clone()));
        }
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
