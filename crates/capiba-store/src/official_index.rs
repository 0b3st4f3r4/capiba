//! Índice de Resultado & Transparência Oficial (indicadores IBGE/INEP/SIM, LOA e proveniência).

use std::collections::BTreeMap;

use capiba_core::reputation::{OfficialOutcomeInput, SCALE, compute_official_outcome_index};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::error::StoreResult;
use crate::reputation_repo::ppm_to_pct_opt;
use crate::routing_repo::get_territory_ancestry;

fn cents_to_brl(cents: i64) -> f64 {
    ((cents as f64) / 100.0 * 100.0).round() / 100.0
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OfficialOutcomeIndicatorsOut {
    pub ideb_anos_iniciais: Option<f64>,
    pub ideb_anos_finais: Option<f64>,
    pub taxa_mortalidade_infantil: Option<f64>,
    pub saneamento_adequado_pct: Option<f64>,
    pub taxa_alfabetizacao_pct: Option<f64>,
    pub renda_domiciliar_per_capita_brl: Option<f64>,
    pub pib_per_capita_brl: Option<f64>,
    pub loa_execution_ppm: Option<i64>,
    pub loa_execution_pct: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfficialOutcomeIndexOut {
    pub base_outcome_ppm: Option<i64>,
    pub base_outcome_pct: Option<f64>,
    pub opacity_penalty_ppm: i64,
    pub opacity_penalty_pct: f64,
    pub final_score_ppm: Option<i64>,
    pub final_score_pct: Option<f64>,
    pub audited_metrics_count: u32,
    pub ingested_sources: u32,
    pub entity_omissions_verified: u32,
    pub pending_connectors: u32,
    pub unavailable_sources: u32,
    pub not_audited_sources_count: u32,
    pub opacity_alert: bool,
    pub verdict_code: String,
    pub verdict_label: String,
    pub zero_synthetic_policy: bool,
    pub indicators: OfficialOutcomeIndicatorsOut,
}

pub(crate) struct OfficialOutcomeBundle {
    pub(crate) index: OfficialOutcomeIndexOut,
    pub(crate) loa_authorized_brl: Option<f64>,
    pub(crate) loa_paid_brl: Option<f64>,
}

#[derive(Default)]
struct ProvenanceCounts {
    ingested_sources: u32,
    entity_omissions_verified: u32,
    pending_connectors: u32,
    unavailable_sources: u32,
}

/// Descobre a cadeia de herança de indicadores limitada ao nível municipal e o território de
/// referência para execução LOA e proveniência de fontes oficiais.
fn resolve_territory_indicator_chain(
    conn: &Connection,
    territory_id: &str,
) -> StoreResult<(Vec<String>, String)> {
    let ancestry = get_territory_ancestry(conn, territory_id)
        .unwrap_or_else(|_| vec![String::from(territory_id)]);

    let mut indicator_chain: Vec<String> = Vec::new();
    let mut municipality_tid: Option<String> = None;
    for anc in &ancestry {
        let lvl: Option<String> = conn
            .query_row(
                "SELECT level FROM territories WHERE id = ?1",
                [anc],
                |r| r.get(0),
            )
            .optional()?;
        indicator_chain.push(anc.clone());
        if lvl.as_deref() == Some("municipality") {
            municipality_tid = Some(anc.clone());
            break;
        }
    }
    if indicator_chain.is_empty() {
        indicator_chain.push(String::from(territory_id));
    }
    let prov_and_loa_tid = municipality_tid.unwrap_or_else(|| String::from(territory_id));
    Ok((indicator_chain, prov_and_loa_tid))
}

fn load_territory_official_indicators(
    conn: &Connection,
    indicator_chain: &[String],
) -> StoreResult<BTreeMap<String, f64>> {
    let mut raw_indicators: BTreeMap<String, f64> = BTreeMap::new();
    let mut ind_stmt = conn.prepare(
        "SELECT metric_key, metric_value
         FROM territory_indicators
         WHERE territory_id = ?1
           AND metric_key IN (
               'ideb_anos_iniciais',
               'ideb_anos_finais',
               'taxa_mortalidade_infantil',
               'saneamento_adequado_pct',
               'taxa_alfabetizacao_pct',
               'renda_domiciliar_per_capita_brl',
               'pib_per_capita_brl'
           )
         ORDER BY reference_year DESC, updated_at DESC, id DESC",
    )?;
    for tid in indicator_chain {
        let rows = ind_stmt.query_map([tid], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, f64>(1)?))
        })?;
        for row in rows {
            let (k, v) = row?;
            raw_indicators.entry(k).or_insert(v);
        }
    }
    Ok(raw_indicators)
}

fn load_latest_loa_execution(
    conn: &Connection,
    territory_id: &str,
) -> StoreResult<(Option<f64>, Option<f64>, Option<i64>)> {
    let latest_fy: Option<i64> = conn
        .query_row(
            "SELECT MAX(fiscal_year) FROM budget_execution_loa WHERE territory_id = ?1",
            [territory_id],
            |r| r.get(0),
        )
        .optional()?
        .flatten();

    if let Some(fy) = latest_fy {
        let (auth_c, paid_c): (i64, i64) = conn.query_row(
            "SELECT COALESCE(SUM(authorized_cents), 0), COALESCE(SUM(paid_cents), 0)
             FROM budget_execution_loa
             WHERE territory_id = ?1 AND fiscal_year = ?2",
            params![territory_id, fy],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let exec_ppm = if auth_c > 0 {
            Some(paid_c.saturating_mul(SCALE) / auth_c)
        } else {
            None
        };
        Ok((
            Some(cents_to_brl(auth_c)),
            Some(cents_to_brl(paid_c)),
            exec_ppm,
        ))
    } else {
        Ok((None, None, None))
    }
}

fn load_territory_provenance_counts(
    conn: &Connection,
    territory_id: &str,
) -> StoreResult<ProvenanceCounts> {
    let mut counts = ProvenanceCounts::default();
    let mut pstmt = conn.prepare(
        "SELECT status, COUNT(*)
         FROM territory_data_provenance
         WHERE territory_id = ?1
         GROUP BY status",
    )?;
    let rows = pstmt.query_map([territory_id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
    })?;
    for row in rows {
        let (status, cnt) = row?;
        let c = u32::try_from(cnt.max(0)).unwrap_or(u32::MAX);
        match status.as_str() {
            "ingested" => counts.ingested_sources = c,
            "entity_omission_verified" => counts.entity_omissions_verified = c,
            "connector_pending" => counts.pending_connectors = c,
            "source_unavailable" => counts.unavailable_sources = c,
            _ => {}
        }
    }
    Ok(counts)
}

pub(crate) fn compute_official_outcome_bundle(
    conn: &Connection,
    territory_id: &str,
) -> StoreResult<OfficialOutcomeBundle> {
    let (indicator_chain, prov_and_loa_tid) =
        resolve_territory_indicator_chain(conn, territory_id)?;

    let raw_indicators = load_territory_official_indicators(conn, &indicator_chain)?;

    // Execução LOA do exercício mais recente disponível no município
    let (loa_authorized_brl, loa_paid_brl, loa_execution_ppm) =
        load_latest_loa_execution(conn, &prov_and_loa_tid)?;

    // Contadores de proveniência oficial (Política Zero Dado Sintético)
    let prov = load_territory_provenance_counts(conn, &prov_and_loa_tid)?;

    let ideb_ai = raw_indicators.get("ideb_anos_iniciais").copied();
    let ideb_af = raw_indicators.get("ideb_anos_finais").copied();
    let mort_inf = raw_indicators.get("taxa_mortalidade_infantil").copied();
    let san_pct = raw_indicators.get("saneamento_adequado_pct").copied();
    let lit_pct = raw_indicators.get("taxa_alfabetizacao_pct").copied();
    let renda_pc = raw_indicators
        .get("renda_domiciliar_per_capita_brl")
        .copied();
    let pib_pc = raw_indicators.get("pib_per_capita_brl").copied();

    let core_input = OfficialOutcomeInput {
        ideb_anos_iniciais_x10: ideb_ai.map(|v| (v * 10.0).round() as i64),
        ideb_anos_finais_x10: ideb_af.map(|v| (v * 10.0).round() as i64),
        infant_mortality_x100: mort_inf.map(|v| (v * 100.0).round() as i64),
        sanitation_pct_x10: san_pct.map(|v| (v * 10.0).round() as i64),
        literacy_pct_x10: lit_pct.map(|v| (v * 10.0).round() as i64),
        loa_execution_ppm,
        ingested_sources: prov.ingested_sources,
        entity_omissions_verified: prov.entity_omissions_verified,
        pending_connectors: prov.pending_connectors,
        unavailable_sources: prov.unavailable_sources,
    };

    let score = compute_official_outcome_index(&core_input);
    let index = OfficialOutcomeIndexOut {
        base_outcome_ppm: score.base_outcome_ppm,
        base_outcome_pct: ppm_to_pct_opt(score.base_outcome_ppm),
        opacity_penalty_ppm: score.opacity_penalty_ppm,
        opacity_penalty_pct: ppm_to_pct_opt(Some(score.opacity_penalty_ppm)).unwrap_or(0.0),
        final_score_ppm: score.final_score_ppm,
        final_score_pct: ppm_to_pct_opt(score.final_score_ppm),
        audited_metrics_count: score.audited_metrics_count,
        ingested_sources: prov.ingested_sources,
        entity_omissions_verified: prov.entity_omissions_verified,
        pending_connectors: prov.pending_connectors,
        unavailable_sources: prov.unavailable_sources,
        not_audited_sources_count: score.not_audited_sources_count,
        opacity_alert: score.opacity_alert,
        verdict_code: String::from(score.verdict_code),
        verdict_label: String::from(score.verdict_label_pt()),
        zero_synthetic_policy: true,
        indicators: OfficialOutcomeIndicatorsOut {
            ideb_anos_iniciais: ideb_ai,
            ideb_anos_finais: ideb_af,
            taxa_mortalidade_infantil: mort_inf,
            saneamento_adequado_pct: san_pct,
            taxa_alfabetizacao_pct: lit_pct,
            renda_domiciliar_per_capita_brl: renda_pc,
            pib_per_capita_brl: pib_pc,
            loa_execution_ppm,
            loa_execution_pct: ppm_to_pct_opt(loa_execution_ppm),
        },
    };

    Ok(OfficialOutcomeBundle {
        index,
        loa_authorized_brl,
        loa_paid_brl,
    })
}

pub fn evaluate_official_outcome_index(
    conn: &Connection,
    territory_id: Option<&str>,
) -> StoreResult<Option<OfficialOutcomeIndexOut>> {
    let Some(tid) = territory_id.filter(|s| !s.trim().is_empty()) else {
        return Ok(None);
    };
    let exists: Option<String> = conn
        .query_row("SELECT id FROM territories WHERE id = ?1", [tid], |r| {
            r.get(0)
        })
        .optional()?;
    if exists.is_none() {
        return Ok(None);
    }
    Ok(Some(compute_official_outcome_bundle(conn, tid)?.index))
}
