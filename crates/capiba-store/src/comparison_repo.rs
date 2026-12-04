//! Inteligência comparativa nacional entre municípios e visão agregada das 27 UFs.

use std::collections::{HashMap, HashSet};

use capiba_core::reputation::DEFAULT_MIN_QUORUM;
use rusqlite::{Connection, OptionalExtension, params_from_iter};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::capital_repo::evaluate_qsa_risk_alerts;
use crate::error::{StoreError, StoreResult};
use crate::ledger_repo::utc_now_iso;
use crate::official_index::{
    EpistemicBlindSpotOut, OfficialOutcomeIndexOut, compute_official_outcome_bundle,
};
use crate::reputation_repo::{
    ReputationMetricsOut, compute_metrics_for_signals, signal_ids_for_entity,
};
use crate::routing_repo::get_territory_descendants;

fn round_2dp(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn parse_uf_from_meta(meta_raw: Option<&str>, fallback_id: Option<&str>) -> String {
    if let Some(raw) = meta_raw
        && let Ok(v) = serde_json::from_str::<Value>(raw)
        && let Some(uf) = v.get("uf").and_then(Value::as_str)
        && !uf.trim().is_empty()
    {
        return uf.trim().to_uppercase();
    }
    if let Some(fid) = fallback_id
        && let Some(rest) = fid.strip_prefix("br-")
    {
        let code = rest.split('-').next().unwrap_or(rest);
        if code.len() == 2 && code.chars().all(|c| c.is_ascii_alphabetic()) {
            return code.to_uppercase();
        }
    }
    String::from("BR")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MunicipalityComparisonItem {
    pub id: String,
    pub name: String,
    pub uf: String,
    pub ibge_code: Option<String>,
    pub civic_responsiveness_score: Option<f64>,
    pub civic_responsiveness_verdict: String,
    pub civic_responsiveness_verdict_label: String,
    pub signals_count: i64,
    pub official_outcome_index: OfficialOutcomeIndexOut,
    pub ideb_anos_iniciais: Option<f64>,
    pub ideb_anos_finais: Option<f64>,
    pub taxa_mortalidade_infantil: Option<f64>,
    pub saneamento_adequado_pct: Option<f64>,
    pub taxa_alfabetizacao_pct: Option<f64>,
    pub renda_domiciliar_per_capita_brl: Option<f64>,
    pub pib_per_capita_brl: Option<f64>,
    pub loa_authorized_brl: Option<f64>,
    pub loa_paid_brl: Option<f64>,
    pub pncp_contracts_count: i64,
    pub amendments_count: i64,
    pub qsa_alerts_count: i64,
    pub facilities_count: i64,
    pub ingested_sources: u32,
    pub measured_zero_sources: u32,
    pub inapplicable_sources: u32,
    pub entity_omissions_verified: u32,
    pub pending_connectors: u32,
    pub epistemic_blind_spot: Option<EpistemicBlindSpotOut>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateOverviewOut {
    pub state_id: String,
    pub uf: String,
    pub name: String,
    pub total_municipalities: i64,
    pub active_municipalities: i64,
    pub facilities_count: i64,
    pub avg_ideb_iniciais: Option<f64>,
    pub avg_renda_per_capita_brl: Option<f64>,
    pub ingested_sources: i64,
    pub entity_omissions_verified: i64,
}

/// Compara 1..N municípios lado a lado com ambos os índices transparentes, indicadores oficiais,
/// execução LOA, contratos PNCP, emendas, alertas QSA, equipamentos e proveniência.
pub fn compare_municipalities(
    conn: &Connection,
    territory_ids: &[String],
) -> StoreResult<Vec<MunicipalityComparisonItem>> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut unique_ids: Vec<String> = Vec::new();
    for raw in territory_ids {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && seen.insert(String::from(trimmed)) {
            unique_ids.push(String::from(trimmed));
        }
    }
    if unique_ids.is_empty() {
        return Ok(Vec::new());
    }

    let now_str = utc_now_iso();
    let mut out = Vec::with_capacity(unique_ids.len());

    struct MunRow {
        id: String,
        parent_id: Option<String>,
        name: String,
        ibge_code: Option<String>,
        meta_raw: Option<String>,
    }

    for tid in unique_ids {
        let row: Option<MunRow> = conn
            .query_row(
                "SELECT id, parent_id, name, ibge_code, metadata_json
                 FROM territories
                 WHERE id = ?1",
                [&tid],
                |r| {
                    Ok(MunRow {
                        id: r.get(0)?,
                        parent_id: r.get(1)?,
                        name: r.get(2)?,
                        ibge_code: r.get(3)?,
                        meta_raw: r.get(4)?,
                    })
                },
            )
            .optional()?;
        let Some(MunRow {
            id,
            parent_id,
            name,
            ibge_code,
            meta_raw,
        }) = row
        else {
            return Err(StoreError::NotFound(format!(
                "Município inexistente: {tid}"
            )));
        };

        let mut uf = parse_uf_from_meta(meta_raw.as_deref(), parent_id.as_deref());
        if uf == "BR"
            && let Some(ref pid) = parent_id
        {
            let pmeta: Option<String> = conn
                .query_row(
                    "SELECT metadata_json FROM territories WHERE id = ?1",
                    [pid],
                    |r| r.get(0),
                )
                .optional()?
                .flatten();
            uf = parse_uf_from_meta(pmeta.as_deref(), Some(pid.as_str()));
        }

        let sids = signal_ids_for_entity(conn, "territory", &id)?;
        let rep_metrics: ReputationMetricsOut =
            compute_metrics_for_signals(conn, &sids, &now_str, DEFAULT_MIN_QUORUM, true, None)?
                .into();

        let bundle = compute_official_outcome_bundle(conn, &id)?;
        let desc = get_territory_descendants(conn, &id)?;

        let (pncp_contracts_count, amendments_count, facilities_count) = if desc.is_empty() {
            (0_i64, 0_i64, 0_i64)
        } else {
            let ph = vec!["?"; desc.len()].join(",");
            let c_sql =
                format!("SELECT COUNT(*) FROM public_contracts WHERE territory_id IN ({ph})");
            let contracts: i64 =
                conn.query_row(&c_sql, params_from_iter(desc.iter()), |r| r.get(0))?;

            let a_sql = format!(
                "SELECT COUNT(*) FROM parliamentary_amendments WHERE territory_id IN ({ph})"
            );
            let amendments: i64 =
                conn.query_row(&a_sql, params_from_iter(desc.iter()), |r| r.get(0))?;

            let f_sql =
                format!("SELECT COUNT(*) FROM public_facilities WHERE territory_id IN ({ph})");
            let facilities: i64 =
                conn.query_row(&f_sql, params_from_iter(desc.iter()), |r| r.get(0))?;
            (contracts, amendments, facilities)
        };

        let qsa_alerts_count = evaluate_qsa_risk_alerts(conn, Some(&id))?.len() as i64;

        let ind = &bundle.index.indicators;
        out.push(MunicipalityComparisonItem {
            id,
            name,
            uf,
            ibge_code,
            civic_responsiveness_score: rep_metrics.leontief_floor_pct,
            civic_responsiveness_verdict: rep_metrics.verdict,
            civic_responsiveness_verdict_label: rep_metrics.verdict_label,
            signals_count: rep_metrics.total_signals,
            ideb_anos_iniciais: ind.ideb_anos_iniciais,
            ideb_anos_finais: ind.ideb_anos_finais,
            taxa_mortalidade_infantil: ind.taxa_mortalidade_infantil,
            saneamento_adequado_pct: ind.saneamento_adequado_pct,
            taxa_alfabetizacao_pct: ind.taxa_alfabetizacao_pct,
            renda_domiciliar_per_capita_brl: ind.renda_domiciliar_per_capita_brl,
            pib_per_capita_brl: ind.pib_per_capita_brl,
            loa_authorized_brl: bundle.loa_authorized_brl,
            loa_paid_brl: bundle.loa_paid_brl,
            pncp_contracts_count,
            amendments_count,
            qsa_alerts_count,
            facilities_count,
            ingested_sources: bundle.index.ingested_sources,
            measured_zero_sources: bundle.index.measured_zero_sources,
            inapplicable_sources: bundle.index.inapplicable_sources,
            entity_omissions_verified: bundle.index.entity_omissions_verified,
            pending_connectors: bundle.index.pending_connectors,
            epistemic_blind_spot: bundle.index.epistemic_blind_spot.clone(),
            official_outcome_index: bundle.index,
        });
    }

    Ok(out)
}

/// Visão agregada rápida (GROUP BY) das 27 UFs para o Mapa Interativo do Brasil.
pub fn get_states_overview(conn: &Connection) -> StoreResult<Vec<StateOverviewOut>> {
    // 1. Estados + contagem de municípios totais e ativos
    let mut state_stmt = conn.prepare(
        "SELECT s.id, s.name, s.metadata_json,
                COUNT(m.id) AS total_mun,
                COALESCE(SUM(CASE
                    WHEN m.id IS NOT NULL
                     AND EXISTS (SELECT 1 FROM authority_territories at WHERE at.territory_id = m.id)
                    THEN 1 ELSE 0
                END), 0) AS active_mun
         FROM territories s
         LEFT JOIN territories m ON m.parent_id = s.id AND m.level = 'municipality'
         WHERE s.level = 'state'
         GROUP BY s.id, s.name, s.metadata_json
         ORDER BY s.name ASC",
    )?;

    struct StateBaseRow {
        id: String,
        name: String,
        meta_raw: Option<String>,
        total_mun: i64,
        active_mun: i64,
    }
    let states: Vec<StateBaseRow> = state_stmt
        .query_map([], |r| {
            Ok(StateBaseRow {
                id: r.get(0)?,
                name: r.get(1)?,
                meta_raw: r.get(2)?,
                total_mun: r.get(3)?,
                active_mun: r.get(4)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;

    if states.is_empty() {
        return Ok(Vec::new());
    }

    // 2. Mapas auxiliares em memória para subir subregiões/bairros -> município -> UF
    let mut mun_to_state: HashMap<String, String> = HashMap::new();
    {
        let mut s = conn.prepare(
            "SELECT id, parent_id FROM territories WHERE level = 'municipality' AND parent_id IS NOT NULL",
        )?;
        for row in s
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .flatten()
        {
            mun_to_state.insert(row.0, row.1);
        }
    }

    let mut sub_to_mun: HashMap<String, String> = HashMap::new();
    {
        let mut s = conn.prepare(
            "SELECT id, parent_id FROM territories WHERE level = 'rpa_or_district' AND parent_id IS NOT NULL",
        )?;
        for row in s
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .flatten()
        {
            sub_to_mun.insert(row.0, row.1);
        }
    }

    // 3. Equipamentos públicos agregados por UF (cobrindo vínculos municipais e submunicipais)
    let mut fac_by_state: HashMap<String, i64> = HashMap::new();
    {
        let mut s = conn.prepare(
            "SELECT t.id, t.level, t.parent_id, COUNT(*)
             FROM public_facilities f
             JOIN territories t ON t.id = f.territory_id
             GROUP BY t.id, t.level, t.parent_id",
        )?;
        for row in s
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            })?
            .flatten()
        {
            let state_id = match row.1.as_str() {
                "state" => Some(row.0),
                "municipality" => mun_to_state.get(&row.0).cloned(),
                "rpa_or_district" => row
                    .2
                    .as_deref()
                    .and_then(|pid| mun_to_state.get(pid).cloned()),
                _ => row.2.as_deref().and_then(|pid| {
                    let mun = sub_to_mun.get(pid).map(String::as_str).unwrap_or(pid);
                    mun_to_state.get(mun).cloned()
                }),
            };
            if let Some(sid) = state_id {
                *fac_by_state.entry(sid).or_insert(0) += row.3;
            }
        }
    }

    // 4. Médias estaduais de IDEB Anos Iniciais e Renda per capita (último ano por município)
    let mut avg_ideb_by_state: HashMap<String, f64> = HashMap::new();
    let mut avg_renda_by_state: HashMap<String, f64> = HashMap::new();
    {
        let mut s = conn.prepare(
            "SELECT m.parent_id, latest.metric_key, AVG(latest.metric_value_x10000)
             FROM (
                 SELECT territory_id, metric_key, metric_value_x10000, MAX(reference_year)
                 FROM territory_indicators
                 WHERE metric_key IN ('ideb_anos_iniciais', 'renda_domiciliar_per_capita_brl')
                 GROUP BY territory_id, metric_key
             ) latest
             JOIN territories m ON m.id = latest.territory_id AND m.level = 'municipality'
             WHERE m.parent_id IS NOT NULL
             GROUP BY m.parent_id, latest.metric_key",
        )?;
        for row in s
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, f64>(2)? / 10_000.0,
                ))
            })?
            .flatten()
        {
            match row.1.as_str() {
                "ideb_anos_iniciais" => {
                    avg_ideb_by_state.insert(row.0, round_2dp(row.2));
                }
                "renda_domiciliar_per_capita_brl" => {
                    avg_renda_by_state.insert(row.0, round_2dp(row.2));
                }
                _ => {}
            }
        }
    }

    // 5. Proveniência oficial agregada por UF (estado + municípios da UF)
    let mut ingested_by_state: HashMap<String, i64> = HashMap::new();
    let mut omissions_by_state: HashMap<String, i64> = HashMap::new();
    {
        let mut s = conn.prepare(
            "SELECT t.id, t.level, t.parent_id, p.status, COUNT(*)
             FROM territory_data_provenance p
             JOIN territories t ON t.id = p.territory_id
             WHERE p.status IN ('ingested', 'entity_omission_verified')
             GROUP BY t.id, t.level, t.parent_id, p.status",
        )?;
        for row in s
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            })?
            .flatten()
        {
            let state_id = match row.1.as_str() {
                "state" => Some(row.0),
                "municipality" => row.2.or_else(|| mun_to_state.get(&row.0).cloned()),
                _ => None,
            };
            if let Some(sid) = state_id {
                match row.3.as_str() {
                    "ingested" => *ingested_by_state.entry(sid).or_insert(0) += row.4,
                    "entity_omission_verified" => {
                        *omissions_by_state.entry(sid).or_insert(0) += row.4;
                    }
                    _ => {}
                }
            }
        }
    }

    let mut out = Vec::with_capacity(states.len());
    for st in states {
        let uf = parse_uf_from_meta(st.meta_raw.as_deref(), Some(&st.id));
        let facilities_count = fac_by_state.get(&st.id).copied().unwrap_or(0);
        let avg_ideb_iniciais = avg_ideb_by_state.get(&st.id).copied();
        let avg_renda_per_capita_brl = avg_renda_by_state.get(&st.id).copied();
        let ingested_sources = ingested_by_state.get(&st.id).copied().unwrap_or(0);
        let entity_omissions_verified = omissions_by_state.get(&st.id).copied().unwrap_or(0);

        out.push(StateOverviewOut {
            state_id: st.id,
            uf,
            name: st.name,
            total_municipalities: st.total_mun,
            active_municipalities: st.active_mun,
            facilities_count,
            avg_ideb_iniciais,
            avg_renda_per_capita_brl,
            ingested_sources,
            entity_omissions_verified,
        });
    }

    Ok(out)
}
