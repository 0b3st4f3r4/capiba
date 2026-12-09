//! Conectores Oficiais de Indicadores de Resultado (IBGE Pesquisas IDEB/SIM/PIB
//! e Tabelas 10295/5938 — Eixo C / Índice de Resultado e Transparência).

use std::collections::HashMap;
#[cfg(feature = "sqlite")]
use std::path::Path;

#[cfg(feature = "sqlite")]
use capiba_store::db::Connection;
use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam};
#[cfg(feature = "sqlite")]
use capiba_store::sql_db::SqliteConnRef;
use capiba_store::territory_repo::{
    ProvenanceMeta, upsert_data_provenance_db, upsert_data_provenance_with_meta_db,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::hash::sha256_hex;
use crate::common::http::{build_http_client, get_bytes_with_retry};
use crate::common::provenance::OfficialFetchOutcome;


const IBGE_IDEB_2023_BASE: &str =
    "https://servicodados.ibge.gov.br/api/v1/pesquisas/40/periodos/2023/indicadores/78187|78192/resultados";
const IBGE_IDEB_HIST_BASE: &str =
    "https://servicodados.ibge.gov.br/api/v1/pesquisas/40/periodos/2017|2019|2021|2023/indicadores/78187|78192/resultados";
const IBGE_SIM_2022_BASE: &str =
    "https://servicodados.ibge.gov.br/api/v1/pesquisas/39/periodos/2022/indicadores/30279|78159|78160/resultados";
const IBGE_SIM_HIST_BASE: &str =
    "https://servicodados.ibge.gov.br/api/v1/pesquisas/39/periodos/2019|2020|2021|2022/indicadores/30279|78159|78160/resultados";
const IBGE_PIB_2021_BASE: &str =
    "https://servicodados.ibge.gov.br/api/v1/pesquisas/38/periodos/2021/indicadores/47001/resultados";
const IBGE_RENDA_2022_ALL_URL: &str =
    "https://servicodados.ibge.gov.br/api/v3/agregados/10295/periodos/2022/variaveis/13431?localidades=N6[all]";
const IBGE_PIB_5938_ALL_URL: &str =
    "https://servicodados.ibge.gov.br/api/v3/agregados/5938/periodos/2021/variaveis/37?localidades=N6[all]";


#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CityOutcomeMetrics {
    pub ideb_anos_iniciais: Option<f64>,
    pub ideb_anos_finais: Option<f64>,
    pub taxa_mortalidade_infantil: Option<f64>,
    #[serde(default)]
    pub sinasc_nascidos_vivos: Option<f64>,
    #[serde(default)]
    pub sim_obitos_infantis: Option<f64>,
    pub pib_per_capita_brl: Option<f64>,
}

impl CityOutcomeMetrics {
    pub fn populated_count(&self) -> usize {
        [
            self.ideb_anos_iniciais.is_some(),
            self.ideb_anos_finais.is_some(),
            self.taxa_mortalidade_infantil.is_some(),
            self.sinasc_nascidos_vivos.is_some(),
            self.sim_obitos_infantis.is_some(),
            self.pib_per_capita_brl.is_some(),
        ]
        .into_iter()
        .filter(|&b| b)
        .count()
    }
}

const IDEB_SOURCE_NAME: &str = "INEP / IBGE Pesquisas — IDEB Rede Pública (Oficial)";
const SIM_INFANTIL_SOURCE_NAME: &str =
    "DataSUS SIM / IBGE Pesquisas — Mortalidade Infantil (Oficial)";

fn parse_json_finite_f64(v: &Value) -> Option<f64> {
    let parsed = match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                t.replace(',', ".").parse::<f64>().ok()
            }
        }
        _ => None,
    };
    parsed.filter(|x| x.is_finite())
}

fn parse_ibge_pesquisa_multi_period(
    raw: &[u8],
    periods: &[i64],
) -> HashMap<(i64, String, i64), f64> {
    let mut out = HashMap::new();
    let Ok(Value::Array(arr)) = serde_json::from_slice::<Value>(raw) else {
        return out;
    };
    for ind in arr {
        let Some(ind_id) = ind.get("id").and_then(Value::as_i64) else {
            continue;
        };
        let Some(res_arr) = ind.get("res").and_then(Value::as_array) else {
            continue;
        };
        for item in res_arr {
            let Some(loc) = item.get("localidade").and_then(Value::as_str) else {
                continue;
            };
            for &yr in periods {
                let ptr = format!("/res/{yr}");
                if let Some(v) = item.pointer(&ptr).and_then(parse_json_finite_f64) {
                    out.insert((ind_id, loc.to_owned(), yr), v);
                }
            }
        }
    }
    out
}

/// Parsers for DataSUS SIM / SINASC (`pesquisas/39`):
/// preserves IBGE `"-"` as known zero (`0.0`) for infant deaths (`78160`) — and infant
/// mortality rate (`30279`) when deaths are `0.0` — strictly when live births (`78159 > 0`)
/// are present for the same `(localidade, ano)`. Suppressed cells (`"..."`, `".."`, `"X"`)
/// remain absent.
fn parse_sim_pesquisa_multi_period(
    raw: &[u8],
    periods: &[i64],
) -> HashMap<(i64, String, i64), f64> {
    let mut out = parse_ibge_pesquisa_multi_period(raw, periods);
    let Ok(Value::Array(arr)) = serde_json::from_slice::<Value>(raw) else {
        return out;
    };
    let mut dash_cells: std::collections::HashSet<(i64, String, i64)> =
        std::collections::HashSet::new();
    let mut birth_keys: Vec<(String, i64)> = Vec::new();
    for ind in arr {
        let Some(ind_id) = ind.get("id").and_then(Value::as_i64) else {
            continue;
        };
        let Some(res_arr) = ind.get("res").and_then(Value::as_array) else {
            continue;
        };
        for item in res_arr {
            let Some(loc) = item.get("localidade").and_then(Value::as_str) else {
                continue;
            };
            for &yr in periods {
                if ind_id == 78159
                    && out.get(&(78159, loc.to_owned(), yr)).is_some_and(|&nv| nv > 0.0)
                {
                    birth_keys.push((loc.to_owned(), yr));
                }
                let ptr = format!("/res/{yr}");
                if item
                    .pointer(&ptr)
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.trim() == "-")
                {
                    dash_cells.insert((ind_id, loc.to_owned(), yr));
                }
            }
        }
    }
    for (loc, yr) in birth_keys {
        if !out.contains_key(&(78160, loc.clone(), yr))
            && dash_cells.contains(&(78160, loc.clone(), yr))
        {
            out.insert((78160, loc.clone(), yr), 0.0);
        }
        if !out.contains_key(&(30279, loc.clone(), yr))
            && dash_cells.contains(&(30279, loc.clone(), yr))
            && out.get(&(78160, loc.clone(), yr)) == Some(&0.0)
        {
            out.insert((30279, loc, yr), 0.0);
        }
    }
    out
}

fn parse_ibge_pesquisa_map(raw: &[u8], period: &str) -> HashMap<(i64, String), f64> {
    let Ok(yr) = period.parse::<i64>() else {
        return HashMap::new();
    };
    parse_ibge_pesquisa_multi_period(raw, &[yr])
        .into_iter()
        .map(|((ind_id, loc, _), v)| ((ind_id, loc), v))
        .collect()
}

/// Busca em paralelo os 4 indicadores reais de resultado (IDEB Anos Iniciais/Finais 2023,
/// Taxa de Mortalidade Infantil 2022 e PIB per capita 2021) para um município específico.
pub async fn fetch_city_outcomes(
    ibge_code: &str,
    online: bool,
) -> OfficialFetchOutcome<CityOutcomeMetrics> {
    let ibge6 = if ibge_code.len() >= 6 {
        &ibge_code[..6]
    } else {
        ibge_code
    };
    let summary_url = format!("{IBGE_IDEB_2023_BASE}/{ibge6}");
    if !online || ibge6.len() != 6 {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: summary_url,
            detail: String::from("Modo offline ou código IBGE inválido."),
        };
    }
    let Ok(client) = build_http_client(15) else {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: summary_url,
            detail: String::from("Falha ao inicializar cliente HTTP IBGE Pesquisas."),
        };
    };

    let u_ideb = format!("{IBGE_IDEB_2023_BASE}/{ibge6}");
    let u_sim = format!("{IBGE_SIM_2022_BASE}/{ibge6}");
    let u_pib = format!("{IBGE_PIB_2021_BASE}/{ibge6}");

    let fetch = |u: String| {
        let c = client.clone();
        async move {
            let (status, bytes) = get_bytes_with_retry(&c, &u, &[], 2).await.ok()?;
            if (200..300).contains(&status) {
                Some(bytes)
            } else {
                None
            }
        }
    };

    let (b_ideb, b_sim, b_pib) = tokio::join!(fetch(u_ideb), fetch(u_sim), fetch(u_pib));
    classify_city_outcomes_payloads(
        b_ideb.as_deref(),
        b_sim.as_deref(),
        b_pib.as_deref(),
        ibge6,
        &summary_url,
    )
}

fn payload_has_unavailable_cells(raw: &[u8], ibge6: &str, periods: &[i64]) -> bool {
    let Ok(Value::Array(arr)) = serde_json::from_slice::<Value>(raw) else {
        return false;
    };
    for ind in arr {
        let Some(res_arr) = ind.get("res").and_then(Value::as_array) else {
            continue;
        };
        for item in res_arr {
            if item.get("localidade").and_then(Value::as_str) != Some(ibge6) {
                continue;
            }
            for &yr in periods {
                let ptr = format!("/res/{yr}");
                if let Some(s) = item.pointer(&ptr).and_then(Value::as_str) {
                    let t = s.trim();
                    if matches!(t, "..." | ".." | "X" | "x") {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn derive_outcomes_reference_year(
    m: &CityOutcomeMetrics,
    has_ideb: bool,
    has_sim: bool,
    has_pib: bool,
) -> Option<i64> {
    if m.ideb_anos_iniciais.is_some() || m.ideb_anos_finais.is_some() {
        Some(2023)
    } else if m.taxa_mortalidade_infantil.is_some()
        || m.sinasc_nascidos_vivos.is_some()
        || m.sim_obitos_infantis.is_some()
    {
        Some(2022)
    } else if m.pib_per_capita_brl.is_some() {
        Some(2021)
    } else if has_ideb {
        Some(2023)
    } else if has_sim {
        Some(2022)
    } else if has_pib {
        Some(2021)
    } else {
        None
    }
}

pub(crate) fn classify_city_outcomes_payloads(
    b_ideb: Option<&[u8]>,
    b_sim: Option<&[u8]>,
    b_pib: Option<&[u8]>,
    ibge6: &str,
    summary_url: &str,
) -> OfficialFetchOutcome<CityOutcomeMetrics> {
    if b_ideb.is_none() && b_sim.is_none() && b_pib.is_none() {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: summary_url.to_owned(),
            detail: String::from("API IBGE Pesquisas (IDEB/SIM/PIB) temporariamente indisponível."),
        };
    }

    let mut combined = Vec::new();
    let mut metrics = CityOutcomeMetrics::default();

    if let Some(b) = b_ideb {
        combined.extend_from_slice(b);
        let m = parse_ibge_pesquisa_map(b, "2023");
        metrics.ideb_anos_iniciais = m.get(&(78187, ibge6.to_owned())).copied();
        metrics.ideb_anos_finais = m.get(&(78192, ibge6.to_owned())).copied();
    }
    if let Some(b) = b_sim {
        combined.extend_from_slice(b);
        let m = parse_sim_pesquisa_multi_period(b, &[2022]);
        metrics.taxa_mortalidade_infantil = m.get(&(30279, ibge6.to_owned(), 2022)).copied();
        metrics.sinasc_nascidos_vivos = m.get(&(78159, ibge6.to_owned(), 2022)).copied();
        metrics.sim_obitos_infantis = m.get(&(78160, ibge6.to_owned(), 2022)).copied();
    }
    if let Some(b) = b_pib {
        combined.extend_from_slice(b);
        let m = parse_ibge_pesquisa_map(b, "2021");
        metrics.pib_per_capita_brl = m.get(&(47001, ibge6.to_owned())).copied();
    }

    let hash = sha256_hex(&combined);
    let cnt = metrics.populated_count();
    let ref_year = derive_outcomes_reference_year(
        &metrics,
        b_ideb.is_some(),
        b_sim.is_some(),
        b_pib.is_some(),
    );

    if cnt == 0 {
        let partial_http_failure = b_ideb.is_none() || b_sim.is_none() || b_pib.is_none();
        let has_unavailable_marker = b_ideb
            .is_some_and(|b| payload_has_unavailable_cells(b, ibge6, &[2023]))
            || b_sim.is_some_and(|b| payload_has_unavailable_cells(b, ibge6, &[2022]))
            || b_pib.is_some_and(|b| payload_has_unavailable_cells(b, ibge6, &[2021]));
        let detail = if partial_http_failure || has_unavailable_marker {
            String::from(
                "Codd A-mark: falha HTTP parcial ou células '...'/'X' em IBGE Pesquisas (IDEB/SIM/PIB); não é zero medido.",
            )
        } else {
            String::from(
                "Codd A-mark: resposta HTTP 200 vazia ou sem valores numéricos confirmados em IBGE Pesquisas (IDEB/SIM/PIB); tratado como source_unavailable.",
            )
        };
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: summary_url.to_owned(),
            detail,
        };
    }

    OfficialFetchOutcome::Ingested {
        items: metrics,
        reference_year: ref_year,
        source_url: summary_url.to_owned(),
        payload_sha256: hash,
        detail: format!(
            "{cnt} indicadores reais de resultado ingeridos (IDEB 2023 INEP / Mortalidade Infantil 2022 SIM / PIB per capita 2021 IBGE)."
        ),
    }
}

#[cfg(feature = "sqlite")]
pub fn persist_city_outcomes(
    tx: &Connection,
    mun_tid: &str,
    m: &CityOutcomeMetrics,
    now: &str,
) -> StoreResult<usize> {
    persist_city_outcomes_db(&SqliteConnRef(tx), mun_tid, m, now)
}

pub fn persist_city_outcomes_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    m: &CityOutcomeMetrics,
    now: &str,
) -> StoreResult<usize> {
    let sql = "INSERT INTO territory_indicators (
            territory_id, metric_key, metric_value_x10000, unit, reference_year,
            source_name, source_url, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
            metric_value_x10000 = excluded.metric_value_x10000,
            updated_at = excluded.updated_at";
    let mut cnt = 0_usize;
    if let Some(v) = m.ideb_anos_iniciais
        && let Some(scaled) = crate::common::checked_scale_metric_x10000(v)
    {
        tx.execute(
            sql,
            &[
                SqlParam::from(mun_tid),
                SqlParam::from("ideb_anos_iniciais"),
                SqlParam::from(scaled),
                SqlParam::from("nota_0_10"),
                SqlParam::from(2023_i64),
                SqlParam::from(IDEB_SOURCE_NAME),
                SqlParam::from(IBGE_IDEB_2023_BASE),
                SqlParam::from(now),
            ],
        )?;
        cnt += 1;
    }
    if let Some(v) = m.ideb_anos_finais
        && let Some(scaled) = crate::common::checked_scale_metric_x10000(v)
    {
        tx.execute(
            sql,
            &[
                SqlParam::from(mun_tid),
                SqlParam::from("ideb_anos_finais"),
                SqlParam::from(scaled),
                SqlParam::from("nota_0_10"),
                SqlParam::from(2023_i64),
                SqlParam::from(IDEB_SOURCE_NAME),
                SqlParam::from(IBGE_IDEB_2023_BASE),
                SqlParam::from(now),
            ],
        )?;
        cnt += 1;
    }
    if let Some(v) = m.taxa_mortalidade_infantil
        && let Some(scaled) = crate::common::checked_scale_metric_x10000(v)
    {
        tx.execute(
            sql,
            &[
                SqlParam::from(mun_tid),
                SqlParam::from("taxa_mortalidade_infantil"),
                SqlParam::from(scaled),
                SqlParam::from("obitos_por_1000_nv"),
                SqlParam::from(2022_i64),
                SqlParam::from(SIM_INFANTIL_SOURCE_NAME),
                SqlParam::from(IBGE_SIM_2022_BASE),
                SqlParam::from(now),
            ],
        )?;
        cnt += 1;
    }
    if let Some(v) = m.sinasc_nascidos_vivos
        && let Some(scaled) = crate::common::checked_scale_metric_x10000(v)
    {
        tx.execute(
            sql,
            &[
                SqlParam::from(mun_tid),
                SqlParam::from("sinasc_nascidos_vivos"),
                SqlParam::from(scaled),
                SqlParam::from("nascidos_vivos"),
                SqlParam::from(2022_i64),
                SqlParam::from("DataSUS SINASC / IBGE Pesquisas — Nascidos Vivos (Oficial)"),
                SqlParam::from(IBGE_SIM_2022_BASE),
                SqlParam::from(now),
            ],
        )?;
        cnt += 1;
    }
    if let Some(v) = m.sim_obitos_infantis
        && let Some(scaled) = crate::common::checked_scale_metric_x10000(v)
    {
        tx.execute(
            sql,
            &[
                SqlParam::from(mun_tid),
                SqlParam::from("sim_obitos_infantis"),
                SqlParam::from(scaled),
                SqlParam::from("obitos"),
                SqlParam::from(2022_i64),
                SqlParam::from(SIM_INFANTIL_SOURCE_NAME),
                SqlParam::from(IBGE_SIM_2022_BASE),
                SqlParam::from(now),
            ],
        )?;
        cnt += 1;
    }
    if let Some(v) = m.pib_per_capita_brl
        && let Some(scaled) = crate::common::checked_scale_metric_x10000(v)
    {
        tx.execute(
            sql,
            &[
                SqlParam::from(mun_tid),
                SqlParam::from("pib_per_capita_brl"),
                SqlParam::from(scaled),
                SqlParam::from("BRL"),
                SqlParam::from(2021_i64),
                SqlParam::from("IBGE Contas Municipais — PIB per capita 2021 (Oficial)"),
                SqlParam::from(IBGE_PIB_2021_BASE),
                SqlParam::from(now),
            ],
        )?;
        cnt += 1;
    }
    Ok(cnt)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutcomesBatchReport {
    pub municipalities_checked: usize,
    pub municipalities_with_outcomes: usize,
    pub indicators_inserted: usize,
    #[serde(default)]
    pub renda_inserted: usize,
}

fn parse_ibge_agregado_n6_map(raw: &[u8], year: &str) -> HashMap<String, f64> {
    let mut out = HashMap::new();
    let Ok(val) = serde_json::from_slice::<Value>(raw) else {
        return out;
    };
    let Some(series) = val.pointer("/0/resultados/0/series").and_then(Value::as_array) else {
        return out;
    };
    for item in series {
        let Some(ibge7) = item.pointer("/localidade/id").and_then(Value::as_str) else {
            continue;
        };
        if let Some(v) = item
            .pointer(&format!("/serie/{year}"))
            .and_then(parse_json_finite_f64)
        {
            out.insert(ibge7.to_owned(), v);
        }
    }
    out
}

/// Ingere IDEB 2023, Mortalidade Infantil 2022, PIB per capita 2021 (em chunks de 80 municípios com
/// circuit breaker contra indisponibilidade da API Pesquisas v1), PIB Municipal 2021 (IBGE Tabela 5938)
/// e Rendimento Domiciliar per capita Censo 2022 (IBGE Tabela 10295) para cidades ativas ou todos os
/// 5.570 municípios quando `only_active = false`.
#[cfg(feature = "sqlite")]
pub async fn sync_outcomes_batch(
    db_path: &Path,
    online: bool,
    only_active: bool,
) -> StoreResult<OutcomesBatchReport> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    sync_outcomes_batch_db(&db, online, only_active).await
}

/// Versão dual-SQL de [`sync_outcomes_batch`] operando sobre [`CivicSqlDb`].
pub async fn sync_outcomes_batch_db(
    db: &CivicSqlDb,
    online: bool,
    only_active: bool,
) -> StoreResult<OutcomesBatchReport> {
    if !online {
        return Ok(OutcomesBatchReport {
            municipalities_checked: 0,
            municipalities_with_outcomes: 0,
            indicators_inserted: 0,
            renda_inserted: 0,
        });
    }
    let targets: Vec<(String, String)> = {
        db.init_schema()?;
        let sql = if only_active {
            "SELECT DISTINCT m.id, m.ibge_code
             FROM authority_territories at
             JOIN territories m ON m.id = at.territory_id
             WHERE m.level = 'municipality' AND m.ibge_code IS NOT NULL AND length(m.ibge_code) = 7"
        } else {
            "SELECT id, ibge_code FROM territories
             WHERE level = 'municipality' AND ibge_code IS NOT NULL AND length(ibge_code) = 7"
        };
        db.query_rows(sql, &[])?
            .into_iter()
            .map(|r| Ok((r.get_string(0)?, r.get_string(1)?)))
            .collect::<StoreResult<Vec<_>>>()?
    };

    let Ok(client_v3) = build_http_client(45) else {
        return Ok(OutcomesBatchReport {
            municipalities_checked: 0,
            municipalities_with_outcomes: 0,
            indicators_inserted: 0,
            renda_inserted: 0,
        });
    };
    let Ok(client_v1) = build_http_client(20) else {
        return Ok(OutcomesBatchReport {
            municipalities_checked: 0,
            municipalities_with_outcomes: 0,
            indicators_inserted: 0,
            renda_inserted: 0,
        });
    };

    // 1. Coleta única via IBGE Agregados v3: Renda Censo 2022 (10295) + PIB Municipal 2021 (5938)
    let mut renda_inserted = 0_usize;
    let mut indicators_inserted = 0_usize;
    let mut with_outcomes = 0_usize;

    let (renda_bytes_opt, pib_bytes_opt) = tokio::join!(
        async {
            let (status, bytes) = get_bytes_with_retry(&client_v3, IBGE_RENDA_2022_ALL_URL, &[], 2)
                .await
                .ok()?;
            (200..300).contains(&status).then_some(bytes)
        },
        async {
            let (status, bytes) = get_bytes_with_retry(&client_v3, IBGE_PIB_5938_ALL_URL, &[], 2)
                .await
                .ok()?;
            (200..300).contains(&status).then_some(bytes)
        }
    );

    if renda_bytes_opt.is_some() || pib_bytes_opt.is_some() {
        let now = utc_now_iso();

        db.in_transaction(|tx| {
            if let Some(ref raw_renda) = renda_bytes_opt {
                let renda_hash = sha256_hex(raw_renda);
                let renda_map = parse_ibge_agregado_n6_map(raw_renda, "2022");
                if !renda_map.is_empty() {
                    for (tid, ibge7) in &targets {
                        if let Some(&v) = renda_map.get(ibge7)
                            && let Some(scaled) = crate::common::checked_scale_metric_x10000(v)
                        {
                            tx.execute(
                                "INSERT INTO territory_indicators (
                                    territory_id, metric_key, metric_value_x10000, unit, reference_year,
                                    source_name, source_url, updated_at
                                 ) VALUES (?1, 'renda_domiciliar_per_capita_brl', ?2, 'BRL', 2022,
                                           'IBGE Censo Demográfico 2022 — Rendimento Domiciliar per capita (Tabela 10295)',
                                           ?3, ?4)
                                 ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
                                    metric_value_x10000 = excluded.metric_value_x10000,
                                    updated_at = excluded.updated_at",
                                &[
                                    SqlParam::from(tid),
                                    SqlParam::from(scaled),
                                    SqlParam::from(IBGE_RENDA_2022_ALL_URL),
                                    SqlParam::from(&now),
                                ],
                            )?;
                            renda_inserted += 1;
                            upsert_data_provenance_db(
                                tx,
                                tid,
                                "C",
                                "ibge_censo2022_renda_setores",
                                "IBGE Censo 2022 — Rendimento Domiciliar per capita (Tabela 10295)",
                                "ingested",
                                Some(2022),
                                1,
                                Some(IBGE_RENDA_2022_ALL_URL),
                                Some(&renda_hash),
                                &format!("Rendimento domiciliar per capita oficial Censo 2022: R$ {v:.2}/mês."),
                                &now,
                            )?;
                        }
                    }
                }
            }

            if let Some(ref raw_pib) = pib_bytes_opt {
                let pib_hash = sha256_hex(raw_pib);
                let pib_map = parse_ibge_agregado_n6_map(raw_pib, "2021");
                if !pib_map.is_empty() {
                    let pib_sql = "INSERT INTO territory_indicators (
                            territory_id, metric_key, metric_value_x10000, unit, reference_year,
                            source_name, source_url, updated_at
                         ) VALUES (?1, ?2, ?3, ?4, 2021,
                                   'IBGE Contas Municipais — PIB 2021 (Tabela 5938)',
                                   ?5, ?6)
                         ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
                            metric_value_x10000 = excluded.metric_value_x10000,
                            updated_at = excluded.updated_at";
                    for (tid, ibge7) in &targets {
                        if let Some(&pib_mil) = pib_map.get(ibge7)
                            && let Some(scaled) = crate::common::checked_scale_metric_x10000(pib_mil)
                        {
                            tx.execute(
                                pib_sql,
                                &[
                                    SqlParam::from(tid),
                                    SqlParam::from("pib_municipal_mil_brl"),
                                    SqlParam::from(scaled),
                                    SqlParam::from("mil_BRL"),
                                    SqlParam::from(IBGE_PIB_5938_ALL_URL),
                                    SqlParam::from(&now),
                                ],
                            )?;
                            indicators_inserted += 1;
                            upsert_data_provenance_db(
                                tx,
                                tid,
                                "C",
                                "ibge_pib_municipal_5938",
                                "IBGE Contas Municipais — PIB Municipal 2021 (Tabela 5938)",
                                "ingested",
                                Some(2021),
                                1,
                                Some(IBGE_PIB_5938_ALL_URL),
                                Some(&pib_hash),
                                &format!("PIB municipal oficial 2021: R$ {pib_mil:.0} mil."),
                                &now,
                            )?;
                        }
                    }
                }
            }
            Ok(())
        })?;
    }

    // 2. IBGE Pesquisas v1 (IDEB 2023 + Mortalidade Infantil SIM 2022 + PIB per capita 2021)
    // com circuit breaker: se 3 lotes consecutivos falharem, grava source_unavailable (is_truncated=true)
    // para os lotes falhos e restantes abandonados.
    let mut total_checked = 0_usize;
    let total_chunks = targets.len().div_ceil(80);
    let mut consecutive_v1_failures = 0_usize;
    let mut pending_failed_chunks: Vec<&[(String, String)]> = Vec::new();
    let chunks_vec: Vec<&[(String, String)]> = targets.chunks(80).collect();

    for (chunk_idx, &chunk) in chunks_vec.iter().enumerate() {
        total_checked += chunk.len();
        let pipe: String = chunk
            .iter()
            .map(|(_, code)| &code[..6])
            .collect::<Vec<_>>()
            .join("|");
        let u_ideb = format!("{IBGE_IDEB_HIST_BASE}/{pipe}");
        let u_sim = format!("{IBGE_SIM_HIST_BASE}/{pipe}");
        let u_pib = format!("{IBGE_PIB_2021_BASE}/{pipe}");

        let fetch = |u: String| {
            let c = client_v1.clone();
            async move {
                let (status, bytes) = get_bytes_with_retry(&c, &u, &[], 2).await.ok()?;
                (200..300).contains(&status).then_some(bytes)
            }
        };

        let (b_ideb, b_sim, b_pib) = tokio::join!(fetch(u_ideb), fetch(u_sim), fetch(u_pib));
        if b_ideb.is_none() && b_sim.is_none() && b_pib.is_none() {
            consecutive_v1_failures += 1;
            pending_failed_chunks.push(chunk);
            if consecutive_v1_failures >= 3 {
                let now = utc_now_iso();
                let mut abandoned: Vec<&str> = Vec::new();
                for failed_chunk in pending_failed_chunks.drain(..) {
                    abandoned.extend(failed_chunk.iter().map(|(tid, _)| tid.as_str()));
                }
                for rem_chunk in chunks_vec.iter().skip(chunk_idx + 1) {
                    abandoned.extend(rem_chunk.iter().map(|(tid, _)| tid.as_str()));
                }
                db.in_transaction(|tx| {
                    record_outcomes_unavailable_tids_db(
                        tx,
                        &abandoned,
                        true,
                        "Circuit breaker IBGE Pesquisas v1 acionado após 3 falhas consecutivas (lotes abandonados com is_truncated=true).",
                        &now,
                    )
                })?;
                break;
            }
            continue;
        }
        if !pending_failed_chunks.is_empty() {
            let now = utc_now_iso();
            let recovered_failed: Vec<&str> = pending_failed_chunks
                .drain(..)
                .flat_map(|c| c.iter().map(|(tid, _)| tid.as_str()))
                .collect();
            db.in_transaction(|tx| {
                record_outcomes_unavailable_tids_db(
                    tx,
                    &recovered_failed,
                    false,
                    "Falha HTTP em lote da API IBGE Pesquisas v1 (source_unavailable).",
                    &now,
                )
            })?;
        }
        consecutive_v1_failures = 0;

        let mut combined = Vec::new();
        let m_ideb_hist = b_ideb
            .as_ref()
            .map(|b| {
                combined.extend_from_slice(b);
                parse_ibge_pesquisa_multi_period(b, &[2017, 2019, 2021, 2023])
            })
            .unwrap_or_default();
        let m_sim_hist = b_sim
            .as_ref()
            .map(|b| {
                combined.extend_from_slice(b);
                parse_sim_pesquisa_multi_period(b, &[2019, 2020, 2021, 2022])
            })
            .unwrap_or_default();
        let m_pib = b_pib
            .as_ref()
            .map(|b| {
                combined.extend_from_slice(b);
                parse_ibge_pesquisa_map(b, "2021")
            })
            .unwrap_or_default();
        let chunk_hash = sha256_hex(&combined);

        let now = utc_now_iso();
        let hist_ind_sql = "INSERT INTO territory_indicators (
                territory_id, metric_key, metric_value_x10000, unit, reference_year,
                source_name, source_url, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
                metric_value_x10000 = excluded.metric_value_x10000,
                updated_at = excluded.updated_at";
        db.in_transaction(|tx| {
            for (tid, ibge7) in chunk {
                let ibge6 = &ibge7[..6];
                let m = CityOutcomeMetrics {
                    ideb_anos_iniciais: m_ideb_hist.get(&(78187, ibge6.to_owned(), 2023)).copied(),
                    ideb_anos_finais: m_ideb_hist.get(&(78192, ibge6.to_owned(), 2023)).copied(),
                    taxa_mortalidade_infantil: m_sim_hist.get(&(30279, ibge6.to_owned(), 2022)).copied(),
                    sinasc_nascidos_vivos: m_sim_hist.get(&(78159, ibge6.to_owned(), 2022)).copied(),
                    sim_obitos_infantis: m_sim_hist.get(&(78160, ibge6.to_owned(), 2022)).copied(),
                    pib_per_capita_brl: m_pib.get(&(47001, ibge6.to_owned())).copied(),
                };
                let mut max_ingested_yr: Option<i64> = derive_outcomes_reference_year(&m, false, false, false);
                let mut n = persist_city_outcomes_db(tx, tid, &m, &now)?;
                for yr in [2017_i64, 2019, 2021] {
                    for (ind_id, key) in [(78187_i64, "ideb_anos_iniciais"), (78192, "ideb_anos_finais")] {
                        if let Some(&v) = m_ideb_hist.get(&(ind_id, ibge6.to_owned(), yr))
                            && let Some(scaled) = crate::common::checked_scale_metric_x10000(v)
                        {
                            tx.execute(
                                hist_ind_sql,
                                &[
                                    SqlParam::from(tid),
                                    SqlParam::from(key),
                                    SqlParam::Int(scaled),
                                    SqlParam::from("nota_0_10"),
                                    SqlParam::Int(yr),
                                    SqlParam::from(IDEB_SOURCE_NAME),
                                    SqlParam::from(IBGE_IDEB_HIST_BASE),
                                    SqlParam::from(&now),
                                ],
                            )?;
                            n += 1;
                            max_ingested_yr = Some(max_ingested_yr.map_or(yr, |prev| prev.max(yr)));
                        }
                    }
                }
                for yr in [2019_i64, 2020, 2021] {
                    for (ind_id, key, unit, src) in [
                        (
                            30279_i64,
                            "taxa_mortalidade_infantil",
                            "obitos_por_1000_nv",
                            SIM_INFANTIL_SOURCE_NAME,
                        ),
                        (
                            78159_i64,
                            "sinasc_nascidos_vivos",
                            "nascidos_vivos",
                            "DataSUS SINASC / IBGE Pesquisas — Nascidos Vivos (Oficial)",
                        ),
                        (
                            78160_i64,
                            "sim_obitos_infantis",
                            "obitos",
                            SIM_INFANTIL_SOURCE_NAME,
                        ),
                    ] {
                        if let Some(&v) = m_sim_hist.get(&(ind_id, ibge6.to_owned(), yr))
                            && let Some(scaled) = crate::common::checked_scale_metric_x10000(v)
                        {
                            tx.execute(
                                hist_ind_sql,
                                &[
                                    SqlParam::from(tid),
                                    SqlParam::from(key),
                                    SqlParam::Int(scaled),
                                    SqlParam::from(unit),
                                    SqlParam::Int(yr),
                                    SqlParam::from(src),
                                    SqlParam::from(IBGE_SIM_HIST_BASE),
                                    SqlParam::from(&now),
                                ],
                            )?;
                            n += 1;
                            max_ingested_yr = Some(max_ingested_yr.map_or(yr, |prev| prev.max(yr)));
                        }
                    }
                }
                let vintage_tag = &chunk_hash[..chunk_hash.len().min(12)];
                if n > 0 {
                    with_outcomes += 1;
                    indicators_inserted += n;
                    upsert_data_provenance_db(
                        tx,
                        tid,
                        "C",
                        "inep_ideb_snis_sim",
                        "Resultados Reais — IDEB (2017–2023), SINASC/SIM (2019–2022) e PIB per capita",
                        "ingested",
                        max_ingested_yr,
                        n as i64,
                        Some(IBGE_IDEB_HIST_BASE),
                        Some(&chunk_hash),
                        &format!("{n} indicadores reais (IBGE/INEP/SINASC/SIM); vintage_sha256={vintage_tag}; ingested_at={now}."),
                        &now,
                    )?;
                } else {
                    let partial_http_failure = b_ideb.is_none() || b_sim.is_none() || b_pib.is_none();
                    let has_unavail_marker = b_ideb
                        .as_deref()
                        .is_some_and(|b| payload_has_unavailable_cells(b, ibge6, &[2017, 2019, 2021, 2023]))
                        || b_sim
                            .as_deref()
                            .is_some_and(|b| payload_has_unavailable_cells(b, ibge6, &[2019, 2020, 2021, 2022]))
                        || b_pib
                            .as_deref()
                            .is_some_and(|b| payload_has_unavailable_cells(b, ibge6, &[2021]));
                    let detail = if partial_http_failure || has_unavail_marker {
                        "Codd A-mark: falha HTTP parcial ou células '...'/'X' em IBGE Pesquisas v1 (não classificado como zero medido)."
                    } else {
                        "Codd A-mark: consulta IBGE Pesquisas v1 (IDEB/SIM/PIB) retornou HTTP 200 sem valores numéricos confirmados (tratado como source_unavailable)."
                    };
                    upsert_data_provenance_with_meta_db(
                        tx,
                        tid,
                        "C",
                        "inep_ideb_snis_sim",
                        "Resultados Reais — IDEB (INEP), Mortalidade Infantil (SIM) e PIB per capita (IBGE)",
                        "source_unavailable",
                        None,
                        0,
                        Some(IBGE_IDEB_HIST_BASE),
                        Some(&chunk_hash),
                        detail,
                        &now,
                        &ProvenanceMeta::default(),
                    )?;
                }
            }
            Ok(())
        })?;

        if total_chunks > 1 && chunk_idx + 1 < total_chunks {
            tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        }
    }

    if !pending_failed_chunks.is_empty() {
        let now = utc_now_iso();
        let tail_failed: Vec<&str> = pending_failed_chunks
            .drain(..)
            .flat_map(|c| c.iter().map(|(tid, _)| tid.as_str()))
            .collect();
        db.in_transaction(|tx| {
            record_outcomes_unavailable_tids_db(
                tx,
                &tail_failed,
                false,
                "Falha HTTP em lote da API IBGE Pesquisas v1 (source_unavailable).",
                &now,
            )
        })?;
    }

    Ok(OutcomesBatchReport {
        municipalities_checked: total_checked,
        municipalities_with_outcomes: with_outcomes,
        indicators_inserted,
        renda_inserted,
    })
}

fn record_outcomes_unavailable_tids_db(
    tx: &impl SqlExec,
    tids: &[&str],
    is_truncated: bool,
    detail: &str,
    now: &str,
) -> StoreResult<()> {
    let meta = ProvenanceMeta {
        source_total_records: None,
        is_truncated,
        reference_period: None,
        is_provisional: false,
        budget_basis: None,
    };
    for &tid in tids {
        upsert_data_provenance_with_meta_db(
            tx,
            tid,
            "C",
            "inep_ideb_snis_sim",
            "Resultados Reais — IDEB (INEP), Mortalidade Infantil (SIM) e PIB per capita (IBGE)",
            "source_unavailable",
            None,
            0,
            Some(IBGE_IDEB_HIST_BASE),
            None,
            detail,
            now,
            &meta,
        )?;
    }
    Ok(())
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;

    #[test]
    fn empty_outcomes_http_200_returns_source_unavailable() {
        let out = classify_city_outcomes_payloads(
            Some(b"[]"),
            Some(b"[]"),
            Some(b"[]"),
            "261160",
            "https://servicodados.ibge.gov.br/api/v1/pesquisas/test",
        );
        assert!(matches!(out, OfficialFetchOutcome::SourceUnavailable { .. }));

        let dash_payload = br#"[{"id": 78187, "res": [{"localidade": "261160", "res": {"2023": "-"}}]}]"#;
        let out_dash = classify_city_outcomes_payloads(
            Some(dash_payload),
            Some(b"[]"),
            Some(b"[]"),
            "261160",
            "https://servicodados.ibge.gov.br/api/v1/pesquisas/test",
        );
        assert!(matches!(out_dash, OfficialFetchOutcome::SourceUnavailable { .. }));
    }

    #[test]
    fn outcomes_accepts_json_numbers_rejects_non_finite_unifies_sources_and_circuit_breaker() {
        let num_payload = br#"[
            {"id": 78187, "res": [{"localidade": "261160", "res": {"2023": 5.4, "2021": "NaN"}}]},
            {"id": 78192, "res": [{"localidade": "261160", "res": {"2023": "inf", "2021": 4.9}}]}
        ]"#;
        let parsed = parse_ibge_pesquisa_multi_period(num_payload, &[2021, 2023]);
        assert_eq!(parsed.get(&(78187, String::from("261160"), 2023)), Some(&5.4));
        assert_eq!(parsed.get(&(78187, String::from("261160"), 2021)), None);
        assert_eq!(parsed.get(&(78192, String::from("261160"), 2023)), None);
        assert_eq!(parsed.get(&(78192, String::from("261160"), 2021)), Some(&4.9));

        let ag_payload = br#"[{"resultados":[{"series":[
            {"localidade":{"id":"2611606"},"serie":{"2022": 2150.25}},
            {"localidade":{"id":"2609600"},"serie":{"2022": "Infinity"}}
        ]}]}]"#;
        let ag_map = parse_ibge_agregado_n6_map(ag_payload, "2022");
        assert_eq!(ag_map.get("2611606"), Some(&2150.25));
        assert_eq!(ag_map.get("2609600"), None);

        // Verifica source_name unificado entre latest e histórico + circuit breaker gravando source_unavailable + is_truncated=1
        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br-pe-recife', NULL, 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            let m = CityOutcomeMetrics {
                ideb_anos_iniciais: Some(5.4),
                ideb_anos_finais: Some(5.1),
                taxa_mortalidade_infantil: Some(11.2),
                sinasc_nascidos_vivos: None,
                sim_obitos_infantis: None,
                pib_per_capita_brl: Some(36000.0),
            };
            persist_city_outcomes_db(tx, "br-pe-recife", &m, "2026-12-06T00:00:00Z")?;
            record_outcomes_unavailable_tids_db(
                tx,
                &["br-pe-recife"],
                true,
                "Circuit breaker test",
                "2026-12-06T00:00:00Z",
            )?;
            Ok(())
        })
        .expect("persist");

        let ideb_src = db
            .query_opt(
                "SELECT source_name FROM territory_indicators WHERE territory_id = 'br-pe-recife' AND metric_key = 'ideb_anos_iniciais'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_string(0)
            .unwrap();
        assert_eq!(ideb_src, IDEB_SOURCE_NAME);

        let sim_src = db
            .query_opt(
                "SELECT source_name FROM territory_indicators WHERE territory_id = 'br-pe-recife' AND metric_key = 'taxa_mortalidade_infantil'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_string(0)
            .unwrap();
        assert_eq!(sim_src, SIM_INFANTIL_SOURCE_NAME);

        let prov = db
            .query_opt(
                "SELECT status, is_truncated FROM territory_data_provenance WHERE territory_id = 'br-pe-recife' AND source_code = 'inep_ideb_snis_sim'",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(prov.get_string(0).unwrap(), "source_unavailable");
        assert_eq!(prov.get_i64(1).unwrap(), 1);
    }

    #[test]
    fn parses_ideb_and_sim_multi_year_series() {
        let raw = br#"[
            {
                "id": 78187,
                "res": [{
                    "localidade": "261160",
                    "res": {"2017": "4.8", "2019": "5.1", "2021": "5.3", "2023": "5.6"}
                }]
            },
            {
                "id": 78192,
                "res": [{
                    "localidade": "261160",
                    "res": {"2017": "4.2", "2019": "-", "2021": "4.7", "2023": "4.9"}
                }]
            }
        ]"#;
        let parsed = parse_ibge_pesquisa_multi_period(raw, &[2017, 2019, 2021, 2023]);
        assert_eq!(parsed.get(&(78187, String::from("261160"), 2017)), Some(&4.8));
        assert_eq!(parsed.get(&(78187, String::from("261160"), 2023)), Some(&5.6));
        assert_eq!(parsed.get(&(78192, String::from("261160"), 2019)), None);
        assert_eq!(parsed.get(&(78192, String::from("261160"), 2021)), Some(&4.7));

        let sim_raw = br#"[
            {"id": 30279, "res": [{"localidade": "261160", "res": {"2022": "11.5"}}]},
            {"id": 78159, "res": [{"localidade": "261160", "res": {"2022": "18250"}}]},
            {"id": 78160, "res": [{"localidade": "261160", "res": {"2022": "210"}}]}
        ]"#;
        let sim_out = classify_city_outcomes_payloads(None, Some(sim_raw), None, "261160", IBGE_SIM_2022_BASE);
        let OfficialFetchOutcome::Ingested { items, reference_year, .. } = sim_out else {
            panic!("esperado Ingested para SINASC/SIM");
        };
        assert_eq!(reference_year, Some(2022));
        assert_eq!(items.taxa_mortalidade_infantil, Some(11.5));
        assert_eq!(items.sinasc_nascidos_vivos, Some(18250.0));
        assert_eq!(items.sim_obitos_infantis, Some(210.0));
    }

    #[test]
    fn partial_http_failure_with_unavailable_cells_returns_source_unavailable() {
        let suppressed = br#"[
            {"id": 78187, "res": [{"localidade": "261160", "res": {"2023": "..."}}]},
            {"id": 78192, "res": [{"localidade": "261160", "res": {"2023": "X"}}]}
        ]"#;
        let out_partial = classify_city_outcomes_payloads(
            Some(suppressed),
            None,
            None,
            "261160",
            IBGE_IDEB_2023_BASE,
        );
        assert!(matches!(out_partial, OfficialFetchOutcome::SourceUnavailable { .. }));

        let out_suppressed_all = classify_city_outcomes_payloads(
            Some(suppressed),
            Some(b"[]"),
            Some(b"[]"),
            "261160",
            IBGE_IDEB_2023_BASE,
        );
        assert!(matches!(out_suppressed_all, OfficialFetchOutcome::SourceUnavailable { .. }));

        let pib_only = br#"[{"id": 47001, "res": [{"localidade": "261160", "res": {"2021": "35420.50"}}]}]"#;
        let out_pib = classify_city_outcomes_payloads(
            None,
            None,
            Some(pib_only),
            "261160",
            IBGE_PIB_2021_BASE,
        );
        match out_pib {
            OfficialFetchOutcome::Ingested { reference_year, items, .. } => {
                assert_eq!(reference_year, Some(2021));
                assert_eq!(items.pib_per_capita_brl, Some(35420.50));
            }
            other => panic!("esperado Ingested PIB 2021, obtido {other:?}"),
        }
    }

    #[test]
    fn treats_sim_hyphen_as_known_zero_when_live_births_exist_keeping_ideb_hyphen_none() {
        let sim_zero_raw = br#"[
            {"id": 30279, "res": [{"localidade": "261160", "res": {"2022": "-"}}]},
            {"id": 78159, "res": [{"localidade": "261160", "res": {"2022": "120"}}]},
            {"id": 78160, "res": [{"localidade": "261160", "res": {"2022": "-"}}]}
        ]"#;
        let out = classify_city_outcomes_payloads(None, Some(sim_zero_raw), None, "261160", IBGE_SIM_2022_BASE);
        let OfficialFetchOutcome::Ingested { items, .. } = out else {
            panic!("esperado Ingested para SIM com '-' + nascidos vivos > 0");
        };
        assert_eq!(items.sinasc_nascidos_vivos, Some(120.0));
        assert_eq!(items.sim_obitos_infantis, Some(0.0));
        assert_eq!(items.taxa_mortalidade_infantil, Some(0.0));

        // IDEB '-' e SIM '...' permanecem None (ausente / sigilo)
        let sim_suppressed = br#"[
            {"id": 30279, "res": [{"localidade": "261160", "res": {"2022": "..."}}]},
            {"id": 78159, "res": [{"localidade": "261160", "res": {"2022": "120"}}]},
            {"id": 78160, "res": [{"localidade": "261160", "res": {"2022": "..."}}]}
        ]"#;
        let parsed_supp = parse_sim_pesquisa_multi_period(sim_suppressed, &[2022]);
        assert_eq!(parsed_supp.get(&(78160, String::from("261160"), 2022)), None);
        assert_eq!(parsed_supp.get(&(30279, String::from("261160"), 2022)), None);
    }
}

