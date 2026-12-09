#![forbid(unsafe_code)]

//! Conector Oficial InfoDengue / Fiocruz — Vigilância Epidemiológica Semanal (`parte5 §4.2 [P1]`, Eixo C).
//!
//! Consulta `https://info.dengue.mat.br/api/alertcity` para os municípios mais ativos/populosos
//! (com cache JSON por município em `data/raw/infodengue/` e atraso cortês de 150ms entre
//! requisições HTTP) e aplica integralmente as 3 travas anti-circularidade (`parte5 §4.2`):
//! 1. Separação estrita entre casos observados brutos (`infodengue_casos_observados`) e séries
//!    de nowcasting (`infodengue_casos_est`, `infodengue_casos_est_min`, `infodengue_casos_est_max`)
//!    mais alerta ordinal (`infodengue_nivel_alerta` `1..=4`, `ScaleKind::Ordinal`) — todos
//!    estritamente laterais fora de `s_gov_ppm`/`s_epi_ppm`/`s_vital_ppm`.
//! 2. Marcação das últimas 4 semanas epidemiológicas por município como `is_provisional = 1`
//!    (truncamento à direita SINAN) com `reference_period = "YYYY-Www"` exato, persistindo
//!    o snapshot mais recente por `reference_year = SE / 100` sem colisão no índice único.
//! 3. Proveniência estrita em `territory_data_provenance` (`source_code = "infodengue_fiocruz"`,
//!    `axis_code = "C"`): `source_unavailable` em erro HTTP/JSON ou array vazio `[]`, e
//!    `measured_zero` exclusivamente quando há linhas explícitas da API com `casos == 0`.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::checked_scale_metric_x10000;
use crate::common::hash::{sha256_file, sha256_hex};
use crate::common::http::{build_http_client, get_bytes_with_retry, source_cache_dir};

pub const INFODENGUE_API_BASE: &str = "https://info.dengue.mat.br/api/alertcity";
pub const INFODENGUE_SOURCE_NAME: &str = "InfoDengue / Fiocruz (PROCC/FGV)";
pub const INFODENGUE_SOURCE_CODE: &str = "infodengue_fiocruz";
pub const INFODENGUE_PROVISIONAL_WEEKS: usize = 4;
pub const INFODENGUE_POLITE_DELAY_MS: u64 = 150;

use crate::connectors::axis_c_common::INDICATOR_UPSERT_SQL;

#[derive(Debug, Clone, PartialEq)]
pub struct InfodengueWeeklyPoint {
    pub se: i64,
    pub reference_year: i64,
    pub epi_week: i64,
    pub reference_period: String,
    pub casos_observados: f64,
    pub casos_est: Option<f64>,
    pub casos_est_min: Option<f64>,
    pub casos_est_max: Option<f64>,
    /// Nível de alerta ordinal (`1..=4`, `ScaleKind::Ordinal`).
    pub nivel_alerta: Option<i64>,
    pub is_provisional: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct InfodengueTarget {
    pub territory_id: String,
    pub ibge7: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InfodengueSyncReport {
    pub status: String,
    pub years_window: (i64, i64),
    pub uf_filter: Option<String>,
    pub municipalities_targeted: usize,
    #[serde(default)]
    pub total_eligible_municipalities: usize,
    #[serde(default)]
    pub is_truncated: bool,
    pub municipalities_ingested: usize,
    pub municipalities_measured_zero: usize,
    pub municipalities_unavailable: usize,
    pub indicators_upserted: usize,
    pub detail: String,
}

pub fn infodengue_alertcity_url(ibge7: &str, y0: i64, y1: i64) -> String {
    format!(
        "{INFODENGUE_API_BASE}?geocode={ibge7}&disease=dengue&format=json&ew_start=1&ew_end=53&ey_start={y0}&ey_end={y1}"
    )
}

fn json_opt_f64(val: Option<&Value>) -> Option<f64> {
    let v = match val? {
        Value::Number(n) => n.as_f64()?,
        Value::String(s) => s.trim().replace(',', ".").parse::<f64>().ok()?,
        _ => return None,
    };
    (v.is_finite() && v >= 0.0).then_some(v)
}

fn json_opt_i64(val: Option<&Value>) -> Option<i64> {
    match val? {
        Value::Number(n) => n.as_i64().or_else(|| {
            n.as_f64()
                .filter(|f| f.is_finite() && (f.fract() == 0.0))
                .map(|f| f as i64)
        }),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

/// Faz parsing do JSON array retornado por `/api/alertcity`, ordena cronologicamente por `SE`
/// e marca exatamente as últimas 4 semanas epidemiológicas por município como `is_provisional = true`.
pub(crate) fn parse_infodengue_json(raw_bytes: &[u8]) -> Result<Vec<InfodengueWeeklyPoint>, String> {
    let parsed: Value = serde_json::from_slice(raw_bytes)
        .map_err(|e| format!("JSON InfoDengue inválido: {e}"))?;
    let items = parsed
        .as_array()
        .ok_or_else(|| String::from("Resposta InfoDengue não é um array JSON"))?;
    if items.is_empty() {
        return Ok(Vec::new());
    }

    let mut by_se: BTreeMap<i64, InfodengueWeeklyPoint> = BTreeMap::new();
    for item in items {
        let Some(se) = json_opt_i64(item.get("SE")) else {
            continue;
        };
        let year = se / 100;
        let week = se % 100;
        if !(2000..=2100).contains(&year) || !(1..=53).contains(&week) {
            continue;
        }
        let Some(casos_observados) = json_opt_f64(item.get("casos")) else {
            continue;
        };
        let casos_est_raw = json_opt_f64(item.get("casos_est"));
        let casos_est_min_raw = json_opt_f64(item.get("casos_est_min"));
        let casos_est_max_raw = json_opt_f64(item.get("casos_est_max"));
        // Onda 7A §2.1: coloca em quarentena intervalos invertidos (casos_est_min > casos_est_max).
        let interval_inverted = matches!(
            (casos_est_min_raw, casos_est_max_raw),
            (Some(lo), Some(hi)) if lo > hi
        );
        let (casos_est, casos_est_min, casos_est_max) = if interval_inverted {
            (None, None, None)
        } else {
            (casos_est_raw, casos_est_min_raw, casos_est_max_raw)
        };
        let nivel_alerta = json_opt_i64(item.get("nivel")).filter(|n| (1..=4).contains(n));

        by_se.insert(
            se,
            InfodengueWeeklyPoint {
                se,
                reference_year: year,
                epi_week: week,
                reference_period: format!("{year:04}-W{week:02}"),
                casos_observados,
                casos_est,
                casos_est_min,
                casos_est_max,
                nivel_alerta,
                is_provisional: false,
            },
        );
    }

    let mut points: Vec<InfodengueWeeklyPoint> = by_se.into_values().collect();
    let prov_start = points.len().saturating_sub(INFODENGUE_PROVISIONAL_WEEKS);
    for (idx, pt) in points.iter_mut().enumerate() {
        pt.is_provisional = idx >= prov_start;
    }
    Ok(points)
}

/// Seleciona os municípios mais ativos/populosos até `limit`, retornando também os omitidos
/// pelo teto e o total elegível antes do `--limit`.
pub(crate) fn select_infodengue_targets_with_omitted_db(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
    limit: usize,
) -> StoreResult<(Vec<InfodengueTarget>, Vec<InfodengueTarget>, usize)> {
    let uf_parent = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| format!("br-{}", u.to_lowercase()));

    let rows = if let Some(ref pid) = uf_parent {
        db.query_rows(
            "SELECT m.id,
                    m.ibge_code,
                    MIN(CASE WHEN at.territory_id IS NOT NULL THEN 0 ELSE 1 END) AS inactive_rank,
                    COALESCE(MAX(ti.metric_value_x10000), 0) AS pop_x10000
             FROM territories m
             LEFT JOIN authority_territories at ON at.territory_id = m.id
             LEFT JOIN territory_indicators ti
               ON ti.territory_id = m.id AND ti.metric_key = 'populacao_total'
             WHERE m.level = 'municipality'
               AND m.ibge_code IS NOT NULL
               AND length(m.ibge_code) = 7
               AND m.parent_id = ?1
             GROUP BY m.id, m.ibge_code
             ORDER BY inactive_rank ASC, pop_x10000 DESC, m.id ASC",
            &[SqlParam::from(pid)],
        )?
    } else {
        db.query_rows(
            "SELECT m.id,
                    m.ibge_code,
                    MIN(CASE WHEN at.territory_id IS NOT NULL THEN 0 ELSE 1 END) AS inactive_rank,
                    COALESCE(MAX(ti.metric_value_x10000), 0) AS pop_x10000
             FROM territories m
             LEFT JOIN authority_territories at ON at.territory_id = m.id
             LEFT JOIN territory_indicators ti
               ON ti.territory_id = m.id AND ti.metric_key = 'populacao_total'
             WHERE m.level = 'municipality'
               AND m.ibge_code IS NOT NULL
               AND length(m.ibge_code) = 7
             GROUP BY m.id, m.ibge_code
             ORDER BY inactive_rank ASC, pop_x10000 DESC, m.id ASC",
            &[],
        )?
    };

    let all_targets = rows
        .into_iter()
        .map(|r| {
            Ok(InfodengueTarget {
                territory_id: r.get_string(0)?,
                ibge7: r.get_string(1)?,
            })
        })
        .collect::<StoreResult<Vec<_>>>()?;
    let total_eligible = all_targets.len();
    let take_n = limit.min(total_eligible);
    let mut iter = all_targets.into_iter();
    let selected: Vec<InfodengueTarget> = iter.by_ref().take(take_n).collect();
    let omitted: Vec<InfodengueTarget> = iter.collect();
    Ok((selected, omitted, total_eligible))
}

/// Seleciona os municípios mais ativos/populosos até `limit`, opcionalmente filtrados por UF.
#[cfg_attr(not(all(test, feature = "sqlite")), allow(dead_code))]
pub(crate) fn select_infodengue_targets_db(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
    limit: usize,
) -> StoreResult<Vec<InfodengueTarget>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let (selected, _omitted, _total) =
        select_infodengue_targets_with_omitted_db(db, uf_filter, limit)?;
    Ok(selected)
}

enum CityOutcome {
    Parsed {
        points: Vec<InfodengueWeeklyPoint>,
        payload_sha256: String,
    },
    Unavailable {
        payload_sha256: Option<String>,
        reason: String,
    },
}

/// Persiste os snapshots anuais (`SE / 100`) e a proveniência estrita de um município em uma transação.
fn persist_city_outcome_db(
    db: &CivicSqlDb,
    target: &InfodengueTarget,
    source_url: &str,
    outcome: &CityOutcome,
) -> StoreResult<(&'static str, usize)> {
    let now = utc_now_iso();
    match outcome {
        CityOutcome::Unavailable {
            payload_sha256,
            reason,
        } => {
            let meta = ProvenanceMeta {
                source_total_records: Some(0),
                is_truncated: false,
                reference_period: None,
                is_provisional: false,
                budget_basis: None,
            };
            db.in_transaction(|tx| {
                upsert_data_provenance_with_meta_db(
                    tx,
                    &target.territory_id,
                    "C",
                    INFODENGUE_SOURCE_CODE,
                    INFODENGUE_SOURCE_NAME,
                    "source_unavailable",
                    None,
                    0,
                    Some(source_url),
                    payload_sha256.as_deref(),
                    reason,
                    &now,
                    &meta,
                )
            })?;
            Ok(("source_unavailable", 0))
        }
        CityOutcome::Parsed {
            points,
            payload_sha256,
        } => {
            if points.is_empty() {
                let meta = ProvenanceMeta {
                    source_total_records: Some(0),
                    is_truncated: false,
                    reference_period: None,
                    is_provisional: false,
                    budget_basis: None,
                };
                db.in_transaction(|tx| {
                    upsert_data_provenance_with_meta_db(
                        tx,
                        &target.territory_id,
                        "C",
                        INFODENGUE_SOURCE_CODE,
                        INFODENGUE_SOURCE_NAME,
                        "source_unavailable",
                        None,
                        0,
                        Some(source_url),
                        Some(payload_sha256),
                        "API InfoDengue retornou array vazio [] (sem série epidemiológica; nunca tratado como zero medido).",
                        &now,
                        &meta,
                    )
                })?;
                return Ok(("source_unavailable", 0));
            }

            // Snapshot mais recente por ano epidemiológico (`SE / 100`), + acumulado anual observado
            // (excluindo as 4 últimas semanas provisórias em anos fechados) e pico ordinal de alerta.
            let mut snapshots_by_year: BTreeMap<i64, &InfodengueWeeklyPoint> = BTreeMap::new();
            let mut annual_acc: BTreeMap<i64, (f64, i64, bool, bool, String)> = BTreeMap::new();
            let mut has_closed_weeks: BTreeMap<i64, bool> = BTreeMap::new();
            for pt in points {
                snapshots_by_year.insert(pt.reference_year, pt);
                if !pt.is_provisional {
                    has_closed_weeks.insert(pt.reference_year, true);
                }
            }
            for pt in points {
                let yr_has_closed = has_closed_weeks.get(&pt.reference_year).copied().unwrap_or(false);
                if yr_has_closed && pt.is_provisional {
                    continue;
                }
                let entry = annual_acc
                    .entry(pt.reference_year)
                    .or_insert((0.0, 0_i64, false, !yr_has_closed, String::new()));
                entry.0 += pt.casos_observados;
                if let Some(niv) = pt.nivel_alerta {
                    entry.1 = entry.1.max(niv);
                }
                entry.2 = true;
                entry.4 = pt.reference_period.clone();
            }

            let all_casos_zero = points.iter().all(|p| p.casos_observados == 0.0);
            let Some(latest) = points.last() else {
                return Ok(("source_unavailable", 0));
            };
            let mut upserted = 0_usize;

            db.in_transaction(|tx| {
                for (&yr, &(sum_obs, peak_niv, has_any, is_yr_prov, ref last_per)) in &annual_acc {
                    if !has_any {
                        continue;
                    }
                    let yr_prov_flag = i64::from(is_yr_prov);
                    if let Some(scaled) = checked_scale_metric_x10000(sum_obs) {
                        tx.execute(
                            INDICATOR_UPSERT_SQL,
                            &[
                                SqlParam::from(&target.territory_id),
                                SqlParam::from("infodengue_casos_observados_anual"),
                                SqlParam::Int(scaled),
                                SqlParam::from("casos"),
                                SqlParam::Int(yr),
                                SqlParam::from(INFODENGUE_SOURCE_NAME),
                                SqlParam::from(source_url),
                                SqlParam::Int(yr_prov_flag),
                                SqlParam::from(last_per),
                                SqlParam::from(&now),
                            ],
                        )?;
                        upserted += 1;
                    }
                    if peak_niv > 0
                        && let Some(scaled_p) = checked_scale_metric_x10000(peak_niv as f64)
                    {
                        tx.execute(
                            INDICATOR_UPSERT_SQL,
                            &[
                                SqlParam::from(&target.territory_id),
                                SqlParam::from("infodengue_nivel_alerta_pico_anual"),
                                SqlParam::Int(scaled_p),
                                SqlParam::from("nivel_ordinal_1_4"),
                                SqlParam::Int(yr),
                                SqlParam::from(INFODENGUE_SOURCE_NAME),
                                SqlParam::from(source_url),
                                SqlParam::Int(yr_prov_flag),
                                SqlParam::from(last_per),
                                SqlParam::from(&now),
                            ],
                        )?;
                        upserted += 1;
                    }
                }
                for pt in snapshots_by_year.values() {
                    let prov_flag = i64::from(pt.is_provisional);
                    let candidates: [(&str, Option<f64>, &str); 5] = [
                        (
                            "infodengue_casos_observados",
                            Some(pt.casos_observados),
                            "casos",
                        ),
                        ("infodengue_casos_est", pt.casos_est, "casos_nowcast"),
                        (
                            "infodengue_casos_est_min",
                            pt.casos_est_min,
                            "casos_nowcast",
                        ),
                        (
                            "infodengue_casos_est_max",
                            pt.casos_est_max,
                            "casos_nowcast",
                        ),
                        (
                            "infodengue_nivel_alerta",
                            pt.nivel_alerta.map(|n| n as f64),
                            "nivel_ordinal_1_4",
                        ),
                    ];
                    for (metric_key, val_opt, unit) in candidates {
                        let Some(scaled) = val_opt.and_then(checked_scale_metric_x10000) else {
                            continue;
                        };
                        tx.execute(
                            INDICATOR_UPSERT_SQL,
                            &[
                                SqlParam::from(&target.territory_id),
                                SqlParam::from(metric_key),
                                SqlParam::Int(scaled),
                                SqlParam::from(unit),
                                SqlParam::Int(pt.reference_year),
                                SqlParam::from(INFODENGUE_SOURCE_NAME),
                                SqlParam::from(source_url),
                                SqlParam::Int(prov_flag),
                                SqlParam::from(&pt.reference_period),
                                SqlParam::from(&now),
                            ],
                        )?;
                        upserted += 1;
                    }
                }

                let (status, rec_count, detail) = if all_casos_zero {
                    (
                        "measured_zero",
                        0_i64,
                        format!(
                            "InfoDengue/Fiocruz ({} semanas até {}, is_provisional={}): zero casos observados explícitos em toda a janela (measured_zero).",
                            points.len(),
                            latest.reference_period,
                            i64::from(latest.is_provisional)
                        ),
                    )
                } else {
                    (
                        "ingested",
                        upserted as i64,
                        format!(
                            "InfoDengue/Fiocruz ({} semanas até {}, is_provisional={}): {upserted} indicadores laterais (casos observados separados de nowcast e nível ordinal 1..=4).",
                            points.len(),
                            latest.reference_period,
                            i64::from(latest.is_provisional)
                        ),
                    )
                };

                let meta = ProvenanceMeta {
                    source_total_records: Some(points.len() as i64),
                    is_truncated: false,
                    reference_period: Some(&latest.reference_period),
                    is_provisional: latest.is_provisional,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    &target.territory_id,
                    "C",
                    INFODENGUE_SOURCE_CODE,
                    INFODENGUE_SOURCE_NAME,
                    status,
                    Some(latest.reference_year),
                    rec_count,
                    Some(source_url),
                    Some(payload_sha256),
                    &detail,
                    &now,
                    &meta,
                )?;
                Ok(())
            })?;

            Ok((
                if all_casos_zero {
                    "measured_zero"
                } else {
                    "ingested"
                },
                upserted,
            ))
        }
    }
}

/// Sincroniza InfoDengue / Fiocruz usando `raw_dir/infodengue/` como cache por município.
pub(crate) async fn sync_infodengue_with_cache_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    uf_filter: Option<&str>,
    limit: usize,
    years_window: (i64, i64),
    online: bool,
) -> StoreResult<InfodengueSyncReport> {
    db.init_schema()?;
    let y0 = years_window.0.min(years_window.1);
    let y1 = years_window.0.max(years_window.1);
    let (targets, omitted, total_eligible) =
        select_infodengue_targets_with_omitted_db(db, uf_filter, limit)?;
    let hit_limit_truncation = total_eligible > targets.len();

    if targets.is_empty() {
        return Ok(InfodengueSyncReport {
            status: String::from("source_unavailable"),
            years_window: (y0, y1),
            uf_filter: uf_filter.map(|s| s.trim().to_uppercase()),
            municipalities_targeted: 0,
            total_eligible_municipalities: total_eligible,
            is_truncated: hit_limit_truncation,
            municipalities_ingested: 0,
            municipalities_measured_zero: 0,
            municipalities_unavailable: 0,
            indicators_upserted: 0,
            detail: String::from("Nenhum município elegível encontrado para sincronização InfoDengue."),
        });
    }

    let cache_dir = source_cache_dir(raw_dir, "infodengue");
    if online {
        std::fs::create_dir_all(&cache_dir).map_err(|e| {
            StoreError::BadRequest(format!(
                "Falha ao criar diretório de cache InfoDengue {}: {e}",
                cache_dir.display()
            ))
        })?;
    }
    let client = if online {
        Some(
            build_http_client(30)
                .map_err(|e| StoreError::BadRequest(format!("Erro cliente HTTP InfoDengue: {e}")))?,
        )
    } else {
        None
    };

    let mut ingested = 0_usize;
    let mut measured_zero = 0_usize;
    let mut unavailable = 0_usize;
    let mut indicators_upserted = 0_usize;
    let mut made_http_call = false;

    for target in &targets {
        let url = infodengue_alertcity_url(&target.ibge7, y0, y1);
        let cache_path = cache_dir.join(format!("infodengue_{}_{}_{}.json", target.ibge7, y0, y1));
        let has_cache = cache_path.exists()
            && std::fs::metadata(&cache_path)
                .map(|m| m.len() > 0)
                .unwrap_or(false);

        let outcome = if has_cache {
            match std::fs::read(&cache_path) {
                Ok(bytes) => {
                    let sha = sha256_file(&cache_path).unwrap_or_else(|_| sha256_hex(&bytes));
                    match parse_infodengue_json(&bytes) {
                        Ok(points) => CityOutcome::Parsed {
                            points,
                            payload_sha256: sha,
                        },
                        Err(reason) => CityOutcome::Unavailable {
                            payload_sha256: Some(sha),
                            reason,
                        },
                    }
                }
                Err(e) => CityOutcome::Unavailable {
                    payload_sha256: None,
                    reason: format!("Erro ao ler cache {}: {e}", cache_path.display()),
                },
            }
        } else if let Some(ref http_client) = client {
            if made_http_call {
                tokio::time::sleep(Duration::from_millis(INFODENGUE_POLITE_DELAY_MS)).await;
            }
            made_http_call = true;
            match get_bytes_with_retry(http_client, &url, &[("Accept", "application/json")], 2).await
            {
                Ok((status, bytes)) if (200..300).contains(&status) => {
                    let sha = sha256_hex(&bytes);
                    match parse_infodengue_json(&bytes) {
                        Ok(points) => {
                            let part_path = cache_path.with_extension("part");
                            if std::fs::write(&part_path, &bytes).is_ok() {
                                let _ = std::fs::rename(&part_path, &cache_path);
                            }
                            CityOutcome::Parsed {
                                points,
                                payload_sha256: sha,
                            }
                        }
                        Err(reason) => CityOutcome::Unavailable {
                            payload_sha256: Some(sha),
                            reason,
                        },
                    }
                }
                Ok((status, bytes)) => CityOutcome::Unavailable {
                    payload_sha256: (!bytes.is_empty()).then(|| sha256_hex(&bytes)),
                    reason: format!("HTTP {status} ao consultar InfoDengue ({url})"),
                },
                Err(err) => CityOutcome::Unavailable {
                    payload_sha256: None,
                    reason: format!("Erro de rede ao consultar InfoDengue ({url}): {err}"),
                },
            }
        } else {
            CityOutcome::Unavailable {
                payload_sha256: None,
                reason: format!(
                    "Modo offline sem cache local {}.",
                    cache_path.display()
                ),
            }
        };

        let (city_status, city_ind) = persist_city_outcome_db(db, target, &url, &outcome)?;
        indicators_upserted += city_ind;
        match city_status {
            "ingested" => ingested += 1,
            "measured_zero" => measured_zero += 1,
            _ => unavailable += 1,
        }
    }

    if hit_limit_truncation {
        let now = utc_now_iso();
        let ref_period = format!("{y0}..={y1}");
        let meta = ProvenanceMeta {
            source_total_records: Some(total_eligible as i64),
            is_truncated: true,
            reference_period: Some(&ref_period),
            is_provisional: false,
            budget_basis: None,
        };
        let scope_tid = uf_filter
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|u| format!("br-{}", u.to_lowercase()))
            .unwrap_or_else(|| String::from("br"));
        let has_scope_tid = db
            .query_opt(
                "SELECT 1 FROM territories WHERE id = ?1",
                &[SqlParam::from(&scope_tid)],
            )?
            .is_some();
        let omitted_detail = format!(
            "InfoDengue/Fiocruz omitido por teto --limit={limit} ({} de {total_eligible} municípios elegíveis consultados).",
            targets.len()
        );
        db.in_transaction(|tx| {
            for om in &omitted {
                let om_url = infodengue_alertcity_url(&om.ibge7, y0, y1);
                upsert_data_provenance_with_meta_db(
                    tx,
                    &om.territory_id,
                    "C",
                    INFODENGUE_SOURCE_CODE,
                    INFODENGUE_SOURCE_NAME,
                    "source_unavailable",
                    Some(y1),
                    0,
                    Some(&om_url),
                    None,
                    &omitted_detail,
                    &now,
                    &meta,
                )?;
            }
            if has_scope_tid {
                let scope_status = if ingested > 0 {
                    "ingested"
                } else if measured_zero > 0 {
                    "measured_zero"
                } else {
                    "source_unavailable"
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    &scope_tid,
                    "C",
                    INFODENGUE_SOURCE_CODE,
                    INFODENGUE_SOURCE_NAME,
                    scope_status,
                    Some(y1),
                    (ingested + measured_zero) as i64,
                    Some(INFODENGUE_API_BASE),
                    None,
                    &omitted_detail,
                    &now,
                    &meta,
                )?;
            }
            Ok(())
        })?;
    }

    let overall_status = if ingested > 0 {
        "ingested"
    } else if measured_zero > 0 {
        "measured_zero"
    } else {
        "source_unavailable"
    };

    Ok(InfodengueSyncReport {
        status: String::from(overall_status),
        years_window: (y0, y1),
        uf_filter: uf_filter.map(|s| s.trim().to_uppercase()),
        municipalities_targeted: targets.len(),
        total_eligible_municipalities: total_eligible,
        is_truncated: hit_limit_truncation,
        municipalities_ingested: ingested,
        municipalities_measured_zero: measured_zero,
        municipalities_unavailable: unavailable,
        indicators_upserted,
        detail: format!(
            "InfoDengue/Fiocruz ({y0}..={y1}, {}/{total_eligible} municípios, truncated={hit_limit_truncation}): {ingested} ingested, {measured_zero} measured_zero, {unavailable} source_unavailable ({indicators_upserted} indicadores).",
            targets.len()
        ),
    })
}

/// Sincroniza a série epidemiológica semanal do InfoDengue / Fiocruz para os municípios mais
/// ativos/populosos até `limit`, gravando cache JSON em `data/raw/infodengue/`.
pub async fn sync_infodengue_db(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
    limit: usize,
    years_window: (i64, i64),
    online: bool,
) -> StoreResult<InfodengueSyncReport> {
    sync_infodengue_with_cache_db(
        db,
        Path::new("data/raw"),
        uf_filter,
        limit,
        years_window,
        online,
    )
    .await
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;

    fn setup_test_db(tag: &str) -> (std::path::PathBuf, std::path::PathBuf, CivicSqlDb) {
        let tmp = std::env::temp_dir().join(format!("capiba-infodengue-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let raw_dir = tmp.join("raw");
        std::fs::create_dir_all(raw_dir.join("infodengue")).expect("mkdir cache");
        let db_path = tmp.join("test.db");
        let stat_path = tmp.join("static");
        crate::run_offline_fixture(&db_path, &stat_path).expect("seed fixture");
        let db = CivicSqlDb::open_sqlite(&db_path).expect("open db");
        (tmp, raw_dir, db)
    }

    #[test]
    fn guard1_and_guard2_separate_observed_from_nowcast_and_mark_last_4_weeks_provisional() {
        // Amostra no formato real da API InfoDengue (incluindo semana 2025 fechada + 6 semanas 2026)
        let payload = r#"[
            {"SE": 202647, "casos": 0, "casos_est": 58.0, "casos_est_min": 21, "casos_est_max": 152, "nivel": 2},
            {"SE": 202646, "casos": 12, "casos_est": 44.5, "casos_est_min": 18, "casos_est_max": 95, "nivel": 2},
            {"SE": 202645, "casos": 25, "casos_est": 30.0, "casos_est_min": 25, "casos_est_max": 42, "nivel": 1},
            {"SE": 202644, "casos": 31, "casos_est": 33.0, "casos_est_min": 31, "casos_est_max": 39, "nivel": 1},
            {"SE": 202643, "casos": 40, "casos_est": 40.0, "casos_est_min": 40, "casos_est_max": 40, "nivel": 1},
            {"SE": 202601, "casos": 80, "casos_est": 80.0, "casos_est_min": 80, "casos_est_max": 80, "nivel": 3},
            {"SE": 202552, "casos": 162, "casos_est": 162.0, "casos_est_min": 162, "casos_est_max": 162, "nivel": 4}
        ]"#;

        let pts = parse_infodengue_json(payload.as_bytes()).expect("parse payload");
        assert_eq!(pts.len(), 7);
        // Ordenação cronológica crescente por SE
        assert_eq!(pts[0].se, 202552);
        assert_eq!(pts[0].reference_period, "2025-W52");
        assert!(!pts[0].is_provisional);
        assert_eq!(pts[1].se, 202601);
        assert_eq!(pts[1].reference_period, "2026-W01");
        assert!(!pts[1].is_provisional);
        assert_eq!(pts[2].se, 202643);
        assert!(!pts[2].is_provisional);

        // Últimas 4 semanas (202644..=202647) devem ser provisórias
        for p in &pts[3..] {
            assert!(p.is_provisional, "SE {} must be provisional", p.se);
        }
        assert_eq!(pts[6].se, 202647);
        assert_eq!(pts[6].reference_period, "2026-W47");
        assert_eq!(pts[6].casos_observados, 0.0);
        assert_eq!(pts[6].casos_est, Some(58.0));
        assert_eq!(pts[6].casos_est_min, Some(21.0));
        assert_eq!(pts[6].casos_est_max, Some(152.0));
        assert_eq!(pts[6].nivel_alerta, Some(2));
    }

    #[tokio::test]
    async fn persists_separate_observed_nowcast_ordinal_and_closed_vs_provisional_years() {
        let (tmp, raw_dir, db) = setup_test_db("persist");
        let payload = r#"[
            {"SE": 202647, "casos": 0, "casos_est": 58.0, "casos_est_min": 21, "casos_est_max": 152, "nivel": 2},
            {"SE": 202646, "casos": 10, "casos_est": 20.0, "casos_est_min": 12, "casos_est_max": 35, "nivel": 2},
            {"SE": 202645, "casos": 14, "casos_est": 18.0, "casos_est_min": 14, "casos_est_max": 25, "nivel": 1},
            {"SE": 202644, "casos": 19, "casos_est": 21.0, "casos_est_min": 19, "casos_est_max": 24, "nivel": 1},
            {"SE": 202552, "casos": 162, "casos_est": 162.0, "casos_est_min": 162, "casos_est_max": 162, "nivel": 3}
        ]"#;
        std::fs::write(
            raw_dir.join("infodengue/infodengue_2611606_2025_2026.json"),
            payload,
        )
        .unwrap();

        let rep = sync_infodengue_with_cache_db(&db, &raw_dir, Some("PE"), 5, (2025, 2026), false)
            .await
            .expect("sync");
        assert_eq!(rep.status, "ingested");
        assert_eq!(rep.municipalities_ingested, 1);
        assert_eq!(rep.indicators_upserted, 14); // 7 métricas × 2 anos (2025 e 2026)

        // Ano fechado 2025: is_provisional = 0, reference_period = 2025-W52
        let r25 = db
            .query_opt(
                "SELECT metric_value_x10000, is_provisional, reference_period
                 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife'
                   AND metric_key = 'infodengue_casos_observados'
                   AND reference_year = 2025",
                &[],
            )
            .unwrap()
            .expect("2025 row");
        assert_eq!(r25.get_i64(0).unwrap(), 1_620_000);
        assert_eq!(r25.get_i64(1).unwrap(), 0);
        assert_eq!(r25.get_opt_string(2).unwrap().as_deref(), Some("2025-W52"));

        // Ano corrente 2026: is_provisional = 1, casos observados (0) separados de casos_est (58.0) e nivel ordinal (2)
        let obs26 = db
            .query_opt(
                "SELECT metric_value_x10000, is_provisional, reference_period
                 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife'
                   AND metric_key = 'infodengue_casos_observados'
                   AND reference_year = 2026",
                &[],
            )
            .unwrap()
            .expect("2026 obs");
        assert_eq!(obs26.get_i64(0).unwrap(), 0);
        assert_eq!(obs26.get_i64(1).unwrap(), 1);
        assert_eq!(obs26.get_opt_string(2).unwrap().as_deref(), Some("2026-W47"));

        let est26 = db
            .query_opt(
                "SELECT metric_value_x10000, unit
                 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife'
                   AND metric_key = 'infodengue_casos_est'
                   AND reference_year = 2026",
                &[],
            )
            .unwrap()
            .expect("2026 est");
        assert_eq!(est26.get_i64(0).unwrap(), 580_000);
        assert_eq!(est26.get_string(1).unwrap(), "casos_nowcast");

        let nivel26 = db
            .query_opt(
                "SELECT metric_value_x10000, unit
                 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife'
                   AND metric_key = 'infodengue_nivel_alerta'
                   AND reference_year = 2026",
                &[],
            )
            .unwrap()
            .expect("2026 nivel");
        assert_eq!(nivel26.get_i64(0).unwrap(), 20_000);
        assert_eq!(nivel26.get_string(1).unwrap(), "nivel_ordinal_1_4");

        let prov = db
            .query_opt(
                "SELECT axis_code, status, reference_period, is_provisional, source_total_records
                 FROM territory_data_provenance
                 WHERE territory_id = 'br-pe-recife' AND source_code = 'infodengue_fiocruz'",
                &[],
            )
            .unwrap()
            .expect("prov");
        assert_eq!(prov.get_string(0).unwrap(), "C");
        assert_eq!(prov.get_string(1).unwrap(), "ingested");
        assert_eq!(prov.get_opt_string(2).unwrap().as_deref(), Some("2026-W47"));
        assert_eq!(prov.get_i64(3).unwrap(), 1);
        assert_eq!(prov.get_opt_i64(4).unwrap(), Some(5));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn guard3_distinguishes_empty_array_unavailable_from_explicit_measured_zero() {
        let (tmp, raw_dir, db) = setup_test_db("guard3");

        // Caso 1: Array vazio [] -> source_unavailable (NUNCA measured_zero)
        let cache_file = raw_dir.join("infodengue/infodengue_2611606_2026_2026.json");
        std::fs::write(&cache_file, "[]").unwrap();

        let rep_empty =
            sync_infodengue_with_cache_db(&db, &raw_dir, Some("PE"), 1, (2026, 2026), false)
                .await
                .expect("sync empty");
        assert_eq!(rep_empty.status, "source_unavailable");
        assert_eq!(rep_empty.municipalities_unavailable, 1);
        assert_eq!(rep_empty.municipalities_measured_zero, 0);
        assert_eq!(rep_empty.indicators_upserted, 0);

        let prov_empty = db
            .query_opt(
                "SELECT status, records_count FROM territory_data_provenance
                 WHERE territory_id = 'br-pe-recife' AND source_code = 'infodengue_fiocruz'",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(prov_empty.get_string(0).unwrap(), "source_unavailable");
        assert_eq!(prov_empty.get_i64(1).unwrap(), 0);

        // Caso 2: Linhas explícitas da API com casos == 0 -> measured_zero
        let zero_rows = r#"[
            {"SE": 202647, "casos": 0, "casos_est": 0.0, "casos_est_min": 0, "casos_est_max": 0, "nivel": 1},
            {"SE": 202646, "casos": 0, "casos_est": 0.0, "casos_est_min": 0, "casos_est_max": 0, "nivel": 1}
        ]"#;
        std::fs::write(&cache_file, zero_rows).unwrap();

        let rep_zero =
            sync_infodengue_with_cache_db(&db, &raw_dir, Some("PE"), 1, (2026, 2026), false)
                .await
                .expect("sync zero");
        assert_eq!(rep_zero.status, "measured_zero");
        assert_eq!(rep_zero.municipalities_measured_zero, 1);
        assert_eq!(rep_zero.municipalities_unavailable, 0);
        assert_eq!(rep_zero.indicators_upserted, 7);

        let prov_zero = db
            .query_opt(
                "SELECT status, records_count, source_total_records FROM territory_data_provenance
                 WHERE territory_id = 'br-pe-recife' AND source_code = 'infodengue_fiocruz'",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(prov_zero.get_string(0).unwrap(), "measured_zero");
        assert_eq!(prov_zero.get_i64(1).unwrap(), 0);
        assert_eq!(prov_zero.get_opt_i64(2).unwrap(), Some(2));

        // Caso 3: Sem cache em modo offline -> source_unavailable
        let _ = std::fs::remove_file(&cache_file);
        let rep_offline =
            sync_infodengue_with_cache_db(&db, &raw_dir, Some("PE"), 1, (2026, 2026), false)
                .await
                .expect("sync offline");
        assert_eq!(rep_offline.status, "source_unavailable");
        assert_eq!(rep_offline.municipalities_unavailable, 1);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn selects_active_and_most_populous_municipalities_first_up_to_limit() {
        let (tmp, _raw_dir, db) = setup_test_db("targets");
        let now = utc_now_iso();
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES
                    ('br-pe-caruaru', 'br-pe', 'municipality', 'Caruaru', '2604106', ?1),
                    ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', ?1)
                 ON CONFLICT DO NOTHING",
                &[SqlParam::from(&now)],
            )?;
            tx.execute(
                "INSERT INTO territory_indicators (
                    territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at
                 ) VALUES
                    ('br-pe-caruaru', 'populacao_total', 3780000000, 'hab', 2022, 'IBGE', ?1),
                    ('br-pe-olinda', 'populacao_total', 3490000000, 'hab', 2022, 'IBGE', ?1)
                 ON CONFLICT DO NOTHING",
                &[SqlParam::from(&now)],
            )?;
            Ok(())
        })
        .unwrap();

        let targets = select_infodengue_targets_db(&db, Some("PE"), 2).unwrap();
        assert_eq!(targets.len(), 2);
        // Recife tem authority_territories no fixture (inactive_rank=0); depois vem Caruaru (378k > 349k)
        assert_eq!(targets[0].ibge7, "2611606");
        assert_eq!(targets[1].ibge7, "2604106");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn preserves_annual_sum_peak_alert_and_quarantines_inverted_interval() {
        let raw = r#"[
            {"SE": 202501, "casos": 100, "casos_est": 120, "casos_est_min": 140, "casos_est_max": 90, "nivel": 4},
            {"SE": 202502, "casos": 50,  "casos_est": 55,  "casos_est_min": 45,  "casos_est_max": 65, "nivel": 2},
            {"SE": 202549, "casos": 1,   "casos_est": 2,   "casos_est_min": 1,   "casos_est_max": 4,  "nivel": 1},
            {"SE": 202550, "casos": 1,   "casos_est": 2,   "casos_est_min": 1,   "casos_est_max": 4,  "nivel": 1},
            {"SE": 202551, "casos": 1,   "casos_est": 2,   "casos_est_min": 1,   "casos_est_max": 4,  "nivel": 1},
            {"SE": 202552, "casos": 1,   "casos_est": 2,   "casos_est_min": 1,   "casos_est_max": 4,  "nivel": 1}
        ]"#;
        let pts = parse_infodengue_json(raw.as_bytes()).expect("parse");
        assert!(pts[0].casos_est.is_none());
        assert!(pts[0].casos_est_min.is_none());
        assert_eq!(pts[1].casos_est, Some(55.0));

        let (tmp, raw_dir, db) = setup_test_db("annual-peak");
        let inf_dir = raw_dir.join("infodengue");
        let _ = std::fs::create_dir_all(&inf_dir);
        let cache = inf_dir.join("infodengue_2611606_2025_2025.json");
        std::fs::write(&cache, raw).unwrap();
        let rep = sync_infodengue_with_cache_db(&db, &raw_dir, Some("PE"), 1, (2025, 2025), false)
            .await
            .expect("sync");
        assert_eq!(rep.municipalities_ingested, 1);

        let get_val = |k: &str| -> i64 {
            db.query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id='br-pe-recife' AND metric_key=?1 AND reference_year=2025",
                &[SqlParam::from(k)],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap()
        };
        // Somente semanas fechadas (202501+202502 = 150) entram no anual consolidado; pico = 4.
        assert_eq!(get_val("infodengue_casos_observados_anual"), 1_500_000);
        assert_eq!(get_val("infodengue_nivel_alerta_pico_anual"), 40_000);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn marks_truncated_when_eligible_municipalities_exceed_limit() {
        let (tmp, raw_dir, db) = setup_test_db("limit-trunc");
        let now = utc_now_iso();
        let inf_dir = raw_dir.join("infodengue");
        std::fs::create_dir_all(&inf_dir).unwrap();
        let sample = r#"[{"SE": 202601, "casos": 3, "casos_est": 4.0, "casos_est_min": 2, "casos_est_max": 6, "nivel": 1}]"#;
        std::fs::write(inf_dir.join("infodengue_2611606_2026_2026.json"), sample).unwrap();

        db.in_transaction(|tx| {
            for i in 1..=61_usize {
                let id = format!("br-pe-mun{i:03}");
                let ibge = format!("2600{:03}", i);
                let name = format!("Municipio {i}");
                tx.execute(
                    "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                     VALUES (?1, 'br-pe', 'municipality', ?2, ?3, ?4)
                     ON CONFLICT DO NOTHING",
                    &[
                        SqlParam::from(&id),
                        SqlParam::from(&name),
                        SqlParam::from(&ibge),
                        SqlParam::from(&now),
                    ],
                )?;
            }
            Ok(())
        })
        .unwrap();

        let rep = sync_infodengue_with_cache_db(&db, &raw_dir, Some("PE"), 60, (2026, 2026), false)
            .await
            .expect("sync 60");
        assert!(rep.is_truncated);
        assert_eq!(rep.municipalities_targeted, 60);
        assert_eq!(rep.total_eligible_municipalities, 62);

        let scope_prov = db
            .query_opt(
                "SELECT is_truncated, source_total_records FROM territory_data_provenance
                 WHERE territory_id = 'br-pe' AND source_code = 'infodengue_fiocruz'",
                &[],
            )
            .unwrap()
            .expect("scope provenance");
        assert_eq!(scope_prov.get_i64(0).unwrap(), 1);
        assert_eq!(scope_prov.get_opt_i64(1).unwrap(), Some(62));

        let rep_full =
            sync_infodengue_with_cache_db(&db, &raw_dir, Some("PE"), 100, (2026, 2026), false)
                .await
                .expect("sync 100");
        assert!(!rep_full.is_truncated);
        assert_eq!(rep_full.municipalities_targeted, 62);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
