//! Índice de Resultado & Transparência Oficial (indicadores IBGE/INEP/SIM, LOA e proveniência).

use std::collections::BTreeMap;

use capiba_core::civic_stoch::{epistemic, evaluate_archive_blind_spot};
use capiba_core::reputation::{
    MODERATE_OUTCOMES_THRESHOLD_PPM, OfficialOutcomeInput, OfficialOutcomeScore, SCALE,
    compute_official_outcome_index,
};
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
    pub cnes_per_100k: Option<f64>,
    pub schools_per_10k_youth: Option<f64>,
    pub official_provenance_coverage_pct: Option<f64>,
    pub pncp_transparency_pct: Option<f64>,
    pub cultural_sports_per_100k: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpistemicBlindSpotOut {
    pub warning: bool,
    pub reason_code: String,
    pub label: String,
    pub detail: String,
    pub signals_count: i64,
    pub official_vulnerability_markers: u64,
    pub chao2_total_lower_bound: i64,
    pub unobserved_lower_bound: i64,
    pub meng_abs_bias_ppm: i64,
    pub debiased_level_ppm: Option<i64>,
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
    pub measured_zero_sources: u32,
    pub inapplicable_sources: u32,
    pub entity_omissions_verified: u32,
    pub pending_connectors: u32,
    pub unavailable_sources: u32,
    pub not_audited_sources_count: u32,
    pub opacity_alert: bool,
    pub verdict_code: String,
    pub verdict_label: String,
    pub binding_axis: Option<String>,
    pub s_vital_ppm: Option<i64>,
    pub s_epi_ppm: Option<i64>,
    pub s_gov_ppm: Option<i64>,
    pub s_vital_pct: Option<f64>,
    pub s_epi_pct: Option<f64>,
    pub s_gov_pct: Option<f64>,
    pub critical_vital_alert: bool,
    pub epistemic_blind_spot: Option<EpistemicBlindSpotOut>,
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
    measured_zero_sources: u32,
    inapplicable_sources: u32,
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
) -> StoreResult<BTreeMap<String, i64>> {
    let mut raw_indicators: BTreeMap<String, i64> = BTreeMap::new();
    let mut ind_stmt = conn.prepare(
        "SELECT metric_key, metric_value_x10000
         FROM territory_indicators
         WHERE territory_id = ?1
           AND metric_key IN (
               'ideb_anos_iniciais',
               'ideb_anos_finais',
               'taxa_mortalidade_infantil',
               'saneamento_adequado_pct',
               'taxa_alfabetizacao_pct',
               'renda_domiciliar_per_capita_brl',
               'pib_per_capita_brl',
               'populacao_total',
               'populacao_0_17'
           )
         ORDER BY reference_year DESC, updated_at DESC, id DESC",
    )?;
    for tid in indicator_chain {
        let rows = ind_stmt.query_map([tid], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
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
            "measured_zero" => counts.measured_zero_sources = c,
            "inapplicable" => counts.inapplicable_sources = c,
            "entity_omission_verified" => counts.entity_omissions_verified = c,
            "connector_pending" => counts.pending_connectors = c,
            "source_unavailable" => counts.unavailable_sources = c,
            _ => {}
        }
    }
    Ok(counts)
}

fn compute_epistemic_blind_spot(
    conn: &Connection,
    territory_id: &str,
    indicator_chain: &[String],
    score: &OfficialOutcomeScore,
    prov: &ProvenanceCounts,
) -> StoreResult<Option<EpistemicBlindSpotOut>> {
    let (signals_count, facilities_count): (i64, i64) = conn.query_row(
        "WITH RECURSIVE territory_subtree(id) AS (
            SELECT id FROM territories WHERE id = ?1
            UNION ALL
            SELECT t.id FROM territories t JOIN territory_subtree s ON t.parent_id = s.id
         )
         SELECT
            (SELECT COUNT(*) FROM algedonic_signals WHERE territory_id IN (SELECT id FROM territory_subtree)),
            (SELECT COUNT(*) FROM public_facilities WHERE territory_id IN (SELECT id FROM territory_subtree))",
        [territory_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;

    let mut pop_total_x10000: Option<i64> = None;
    for tid in indicator_chain {
        let p: Option<i64> = conn
            .query_row(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = ?1 AND metric_key = 'populacao_total'
                 ORDER BY reference_year DESC LIMIT 1",
                [tid],
                |r| r.get(0),
            )
            .optional()?;
        if p.is_some() {
            pop_total_x10000 = p;
            break;
        }
    }

    let mut vuln_markers: u64 = 0;
    if score.critical_vital_alert {
        vuln_markers += 2;
    }
    if score
        .s_epi_ppm
        .is_some_and(|v| v < MODERATE_OUTCOMES_THRESHOLD_PPM)
    {
        vuln_markers += 1;
    }
    if score
        .s_gov_ppm
        .is_some_and(|v| v < MODERATE_OUTCOMES_THRESHOLD_PPM)
    {
        vuln_markers += 1;
    }
    if prov.entity_omissions_verified > 0 {
        vuln_markers += u64::from(prov.entity_omissions_verified);
    }
    let axis_b_ingested: i64 = conn.query_row(
        "SELECT COUNT(*) FROM territory_data_provenance
         WHERE territory_id = ?1 AND axis_code = 'B' AND status IN ('ingested', 'measured_zero')",
        [territory_id],
        |r| r.get(0),
    )?;
    if let Some(pop_x10000) = pop_total_x10000
        && (facilities_count > 0 || axis_b_ingested > 0)
    {
        let pop = (pop_x10000 + 5_000) / 10_000;
        if pop >= 5_000 {
            let fac_per_100k_x100 = (facilities_count.saturating_mul(10_000_000)) / pop;
            if fac_per_100k_x100 < 1_000 {
                vuln_markers += 1;
            }
        }
    }

    if signals_count == 0 && vuln_markers > 0 {
        let observed_level_ppm = score.final_score_ppm.unwrap_or(500_000).clamp(0, SCALE);
        let response_fraction_ppm = (SCALE / (vuln_markers as i64 + 2)).clamp(50_000, 400_000);
        // Sinal positivo de rho (+600_000) aplica desconto conservador de Meng
        // (`corrected_level = observed - bias`), nunca inflando o território silencioso.
        let nr = epistemic::Nonresponse::new(600_000, 250_000, response_fraction_ppm).ok();
        let meng_abs_bias_ppm = nr
            .and_then(|n| epistemic::meng_bias(n).ok())
            .unwrap_or(150_000);
        let debiased_level_ppm = nr
            .and_then(|n| epistemic::corrected_level(observed_level_ppm, n).ok())
            .unwrap_or_else(|| observed_level_ppm.saturating_sub(meng_abs_bias_ppm))
            .clamp(0, SCALE);
        let blind = evaluate_archive_blind_spot(
            vuln_markers,
            0,
            0,
            1_500_000,
            600_000,
            250_000,
            observed_level_ppm,
        )
        .ok();
        let chao2_lb = blind
            .map(|b| b.chao2_total_lower_bound)
            .unwrap_or(vuln_markers as i64)
            .max(vuln_markers as i64);

        return Ok(Some(EpistemicBlindSpotOut {
            warning: true,
            reason_code: String::from("high_vulnerability_zero_signals_blind_spot"),
            label: String::from("Alerta de Ponto Cego Epistêmico (Meng / Chao2)"),
            detail: format!(
                "Território apresenta {vuln_markers} marcador(es) de alta vulnerabilidade/opacidade e 0 sinais cívicos: viés de não-resposta (Meng) e subnotificação estimada (Chao2 >= {chao2_lb}) indicam silêncio epistêmico, não ausência de falhas."
            ),
            signals_count,
            official_vulnerability_markers: vuln_markers,
            chao2_total_lower_bound: chao2_lb,
            unobserved_lower_bound: chao2_lb.saturating_sub(signals_count).max(1),
            meng_abs_bias_ppm,
            debiased_level_ppm: Some(debiased_level_ppm),
        }));
    }

    Ok(Some(EpistemicBlindSpotOut {
        warning: false,
        reason_code: String::from("none"),
        label: String::from("Sem alerta de silêncio epistêmico"),
        detail: String::from("Sem combinação crítica de alta vulnerabilidade oficial com zero sinais."),
        signals_count,
        official_vulnerability_markers: vuln_markers,
        chao2_total_lower_bound: signals_count.max(vuln_markers as i64),
        unobserved_lower_bound: 0,
        meng_abs_bias_ppm: 0,
        debiased_level_ppm: score.final_score_ppm,
    }))
}

fn load_territory_provenance_by_source(
    conn: &Connection,
    territory_id: &str,
) -> StoreResult<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    let mut stmt = conn.prepare(
        "SELECT source_code, status
         FROM territory_data_provenance
         WHERE territory_id = ?1",
    )?;
    let rows = stmt.query_map([territory_id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    for row in rows {
        let (code, status) = row?;
        map.insert(code, status);
    }
    Ok(map)
}

fn load_facility_counts_by_surface(
    conn: &Connection,
    territory_id: &str,
) -> StoreResult<(i64, i64, i64)> {
    conn.query_row(
        "WITH RECURSIVE territory_subtree(id) AS (
            SELECT id FROM territories WHERE id = ?1
            UNION ALL
            SELECT t.id FROM territories t JOIN territory_subtree s ON t.parent_id = s.id
         )
         SELECT
            COALESCE(SUM(CASE WHEN facility_type IN ('ubs', 'caps', 'hospital_or_upa') THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN facility_type IN ('school', 'daycare') THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN facility_type IN ('cultural_space', 'sports_space') THEN 1 ELSE 0 END), 0)
         FROM public_facilities
         WHERE territory_id IN (SELECT id FROM territory_subtree)",
        [territory_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .map_err(Into::into)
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

    // Contadores e detalhe por fonte de proveniência oficial (Política Zero Dado Sintético)
    let prov = load_territory_provenance_counts(conn, &prov_and_loa_tid)?;
    let prov_by_source = load_territory_provenance_by_source(conn, &prov_and_loa_tid)?;
    let (cnes_count, school_count, cultural_count) =
        load_facility_counts_by_surface(conn, territory_id)?;

    let ideb_ai_x10000 = raw_indicators.get("ideb_anos_iniciais").copied();
    let ideb_af_x10000 = raw_indicators.get("ideb_anos_finais").copied();
    let mort_inf_x10000 = raw_indicators.get("taxa_mortalidade_infantil").copied();
    let san_pct_x10000 = raw_indicators.get("saneamento_adequado_pct").copied();
    let lit_pct_x10000 = raw_indicators.get("taxa_alfabetizacao_pct").copied();
    let renda_pc_x10000 = raw_indicators
        .get("renda_domiciliar_per_capita_brl")
        .copied();
    let pib_pc_x10000 = raw_indicators.get("pib_per_capita_brl").copied();
    let pop_total = raw_indicators
        .get("populacao_total")
        .copied()
        .map(|v| (v + 5_000) / 10_000)
        .filter(|&p| p >= 100);
    let pop_youth = raw_indicators
        .get("populacao_0_17")
        .copied()
        .map(|v| (v + 5_000) / 10_000)
        .filter(|&p| p >= 100);

    let is_source_audited = |src: &str| -> bool {
        matches!(
            prov_by_source.get(src).map(String::as_str),
            Some("ingested" | "measured_zero")
        )
    };

    let cnes_per_100k_x100 = if let Some(pop) = pop_total
        && is_source_audited("cnes_datasus")
    {
        Some((i128::from(cnes_count.max(0)) * 10_000_000 / i128::from(pop)) as i64)
    } else {
        None
    };

    let schools_per_10k_youth_x100 = if let Some(youth) = pop_youth
        && is_source_audited("inep_censo_escolar")
    {
        Some((i128::from(school_count.max(0)) * 1_000_000 / i128::from(youth)) as i64)
    } else {
        None
    };

    let cultural_sports_per_100k_x100 = if let Some(pop) = pop_total
        && is_source_audited("mapas_culturais")
    {
        Some((i128::from(cultural_count.max(0)) * 10_000_000 / i128::from(pop)) as i64)
    } else {
        None
    };

    // Transparência PNCP: SCALE quando ingerido ou measured_zero; None se pendente/indisponível
    // ou entity_omission_verified (para evitar dupla penalidade além de `opacity_penalty_ppm`).
    let pncp_transparency_ppm = match prov_by_source.get("pncp_contracts").map(String::as_str) {
        Some("ingested" | "measured_zero") => Some(SCALE),
        _ => None,
    };

    let audited_ok = prov
        .ingested_sources
        .saturating_add(prov.measured_zero_sources)
        .saturating_add(prov.inapplicable_sources);
    let prov_denom = audited_ok.saturating_add(prov.entity_omissions_verified);
    let official_provenance_coverage_ppm = if prov_denom >= 3 {
        Some((i64::from(audited_ok).saturating_mul(SCALE)) / i64::from(prov_denom))
    } else {
        None
    };

    let div_round = |v: i64, d: i64| -> i64 { (v + v.signum() * (d / 2)) / d };

    let core_input = OfficialOutcomeInput {
        ideb_anos_iniciais_x10: ideb_ai_x10000.map(|v| div_round(v, 1_000)),
        ideb_anos_finais_x10: ideb_af_x10000.map(|v| div_round(v, 1_000)),
        infant_mortality_x100: mort_inf_x10000.map(|v| div_round(v, 100)),
        sanitation_pct_x10: san_pct_x10000.map(|v| div_round(v, 1_000)),
        literacy_pct_x10: lit_pct_x10000.map(|v| div_round(v, 1_000)),
        loa_execution_ppm,
        cnes_per_100k_x100,
        schools_per_10k_youth_x100,
        official_provenance_coverage_ppm,
        pncp_transparency_ppm,
        cultural_sports_per_100k_x100,
        ingested_sources: prov.ingested_sources,
        entity_omissions_verified: prov.entity_omissions_verified,
        pending_connectors: prov.pending_connectors,
        unavailable_sources: prov.unavailable_sources,
        measured_zero_sources: prov.measured_zero_sources,
        inapplicable_sources: prov.inapplicable_sources,
    };

    let score = compute_official_outcome_index(&core_input);
    let epistemic_blind_spot =
        compute_epistemic_blind_spot(conn, &prov_and_loa_tid, &indicator_chain, &score, &prov)?;
    let x10000_to_f64 = |opt: Option<i64>| opt.map(|v| (v as f64) / 10_000.0);
    let index = OfficialOutcomeIndexOut {
        base_outcome_ppm: score.base_outcome_ppm,
        base_outcome_pct: ppm_to_pct_opt(score.base_outcome_ppm),
        opacity_penalty_ppm: score.opacity_penalty_ppm,
        opacity_penalty_pct: ppm_to_pct_opt(Some(score.opacity_penalty_ppm)).unwrap_or(0.0),
        final_score_ppm: score.final_score_ppm,
        final_score_pct: ppm_to_pct_opt(score.final_score_ppm),
        audited_metrics_count: score.audited_metrics_count,
        ingested_sources: prov.ingested_sources,
        measured_zero_sources: prov.measured_zero_sources,
        inapplicable_sources: prov.inapplicable_sources,
        entity_omissions_verified: prov.entity_omissions_verified,
        pending_connectors: prov.pending_connectors,
        unavailable_sources: prov.unavailable_sources,
        not_audited_sources_count: score.not_audited_sources_count,
        opacity_alert: score.opacity_alert,
        verdict_code: String::from(score.verdict_code),
        verdict_label: String::from(score.verdict_label_pt()),
        binding_axis: score.binding_axis.map(String::from),
        s_vital_ppm: score.s_vital_ppm,
        s_epi_ppm: score.s_epi_ppm,
        s_gov_ppm: score.s_gov_ppm,
        s_vital_pct: ppm_to_pct_opt(score.s_vital_ppm),
        s_epi_pct: ppm_to_pct_opt(score.s_epi_ppm),
        s_gov_pct: ppm_to_pct_opt(score.s_gov_ppm),
        critical_vital_alert: score.critical_vital_alert,
        epistemic_blind_spot,
        zero_synthetic_policy: true,
        indicators: OfficialOutcomeIndicatorsOut {
            ideb_anos_iniciais: x10000_to_f64(ideb_ai_x10000),
            ideb_anos_finais: x10000_to_f64(ideb_af_x10000),
            taxa_mortalidade_infantil: x10000_to_f64(mort_inf_x10000),
            saneamento_adequado_pct: x10000_to_f64(san_pct_x10000),
            taxa_alfabetizacao_pct: x10000_to_f64(lit_pct_x10000),
            renda_domiciliar_per_capita_brl: x10000_to_f64(renda_pc_x10000),
            pib_per_capita_brl: x10000_to_f64(pib_pc_x10000),
            loa_execution_ppm,
            loa_execution_pct: ppm_to_pct_opt(loa_execution_ppm),
            cnes_per_100k: cnes_per_100k_x100.map(|v| (v as f64) / 100.0),
            schools_per_10k_youth: schools_per_10k_youth_x100.map(|v| (v as f64) / 100.0),
            official_provenance_coverage_pct: ppm_to_pct_opt(official_provenance_coverage_ppm),
            pncp_transparency_pct: ppm_to_pct_opt(pncp_transparency_ppm),
            cultural_sports_per_100k: cultural_sports_per_100k_x100.map(|v| (v as f64) / 100.0),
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
