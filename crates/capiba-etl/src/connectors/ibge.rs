//! Conectores Oficiais do IBGE (Localidades, Divisões Distritais/Subdistritais,
//! Censo Demográfico 2022, 17.576 Bairros Oficiais ZIP e Snapshot Recife + CKAN).

use std::collections::{HashMap, HashSet};
use std::io::{Cursor, Read};
use std::path::Path;

use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::regional_repo::{
    DEFAULT_MACROREGION_MESH_ID, RegionalMembershipSeed, RegionalMeshSeed,
    recompute_regional_rollups_from_leaves_db, seed_macroregions_and_mesh_db,
    upsert_regional_mesh_db,
};
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam};
use capiba_store::territory_repo::upsert_data_provenance_db;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::csv::{decode_latin1_or_utf8 as decode_latin1, parse_csv_line_semicolon};
use crate::common::hash::sha256_hex;
use crate::common::http::{build_http_client, get_bytes_with_retry};
use crate::common::provenance::OfficialFetchOutcome;

pub const IBGE_DIVISIONS_FILE: &str = "ibge_divisions.json";
pub const IBGE_REGIONS_2017_FILE: &str = "ibge_regions_2017.json";
pub const DEFAULT_REGIONAL_ROLLUP_METRIC: &str = "saneamento_adequado_pct";
pub const IBGE_9514_ALL_URL: &str = "https://servicodados.ibge.gov.br/api/v3/agregados/9514/periodos/2022/variaveis/93?localidades=N6[all]&classificacao=2[6794]|287[93070,93084,93085,6572,6573,6574,6557,6558,6559,6560]|286[113635]";
pub const IBGE_9514_SENIOR_URL: &str = "https://servicodados.ibge.gov.br/api/v3/agregados/9514/periodos/2022/variaveis/93?localidades=N6[all]&classificacao=2[6794]|287[100362,93096,93097,93098,49108,49109,60040,60041,6653]|286[113635]";
const IBGE_BAIRROS_ZIP_URL: &str = "https://ftp.ibge.gov.br/Censos/Censo_Demografico_2022/Agregados_por_Setores_Censitarios/Agregados_por_Bairro_csv/Agregados_por_bairros_basico_BR_20260520.zip";

type Ibge9514BatchCache = Option<(HashMap<String, Censo2022Ages>, String)>;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MunDivisions {
    pub subdistricts: Vec<(String, String)>, // (ibge_code, name)
    pub districts: Vec<(String, String)>,    // (ibge_code, name)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IbgeDivisionsIndex {
    pub by_mun: HashMap<String, MunDivisions>,
}

impl IbgeDivisionsIndex {
    pub fn load(static_dir: &Path) -> Option<Self> {
        let p = static_dir.join(IBGE_DIVISIONS_FILE);
        let raw = std::fs::read_to_string(p).ok()?;
        serde_json::from_str(&raw).ok()
    }

    pub fn save(&self, static_dir: &Path) -> StoreResult<()> {
        let p = static_dir.join(IBGE_DIVISIONS_FILE);
        let text = serde_json::to_string(self)
            .map_err(|e| StoreError::BadRequest(format!("Erro JSON divisões IBGE: {e}")))?;
        std::fs::write(&p, text)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao salvar {}: {e}", p.display())))
    }
}

/// Baixa todos os 10.751 distritos e 646 subdistritos oficiais do IBGE em 2 chamadas únicas.
pub async fn fetch_all_ibge_divisions(online: bool) -> IbgeDivisionsIndex {
    let mut index = IbgeDivisionsIndex::default();
    if !online {
        return index;
    }
    let Ok(client) = build_http_client(30) else {
        return index;
    };

    if let Ok(resp) = client
        .get("https://servicodados.ibge.gov.br/api/v1/localidades/subdistritos")
        .send()
        .await
        && resp.status().is_success()
        && let Ok(Value::Array(items)) = resp.json::<Value>().await
    {
        for it in items {
            let sid = match it.get("id") {
                Some(Value::Number(n)) => n.to_string(),
                Some(Value::String(s)) => s.clone(),
                _ => continue,
            };
            let Some(name) = it.get("nome").and_then(Value::as_str) else {
                continue;
            };
            let mun_id = match it.pointer("/distrito/municipio/id") {
                Some(Value::Number(n)) => n.to_string(),
                Some(Value::String(s)) => s.clone(),
                _ => continue,
            };
            index
                .by_mun
                .entry(mun_id)
                .or_default()
                .subdistricts
                .push((sid, name.to_owned()));
        }
    }

    if let Ok(resp) = client
        .get("https://servicodados.ibge.gov.br/api/v1/localidades/distritos")
        .send()
        .await
        && resp.status().is_success()
        && let Ok(Value::Array(items)) = resp.json::<Value>().await
    {
        for it in items {
            let did = match it.get("id") {
                Some(Value::Number(n)) => n.to_string(),
                Some(Value::String(s)) => s.clone(),
                _ => continue,
            };
            let Some(name) = it.get("nome").and_then(Value::as_str) else {
                continue;
            };
            let mun_id = match it.pointer("/municipio/id") {
                Some(Value::Number(n)) => n.to_string(),
                Some(Value::String(s)) => s.clone(),
                _ => continue,
            };
            index
                .by_mun
                .entry(mun_id)
                .or_default()
                .districts
                .push((did, name.to_owned()));
        }
    }

    index
}

/// Busca distritos/subdistritos oficiais de um único município (cache local primeiro, API IBGE se online).
pub async fn load_or_fetch_city_divisions(
    static_dir: &Path,
    ibge_code: &str,
    online: bool,
) -> MunDivisions {
    if let Some(idx) = IbgeDivisionsIndex::load(static_dir)
        && let Some(d) = idx.by_mun.get(ibge_code)
    {
        return d.clone();
    }
    let mut div = MunDivisions::default();
    if !online || ibge_code.len() != 7 {
        return div;
    }
    let Ok(client) = build_http_client(8) else {
        return div;
    };

    for (kind, url) in [
        (
            "sub",
            format!(
                "https://servicodados.ibge.gov.br/api/v1/localidades/municipios/{ibge_code}/subdistritos"
            ),
        ),
        (
            "dist",
            format!(
                "https://servicodados.ibge.gov.br/api/v1/localidades/municipios/{ibge_code}/distritos"
            ),
        ),
    ] {
        if let Ok(resp) = client.get(&url).send().await
            && resp.status().is_success()
            && let Ok(Value::Array(items)) = resp.json::<Value>().await
        {
            for it in items {
                let id = match it.get("id") {
                    Some(Value::Number(n)) => n.to_string(),
                    Some(Value::String(s)) => s.clone(),
                    _ => continue,
                };
                if let Some(name) = it.get("nome").and_then(Value::as_str) {
                    if kind == "sub" {
                        div.subdistricts.push((id, name.to_owned()));
                    } else {
                        div.districts.push((id, name.to_owned()));
                    }
                }
            }
        }
    }
    div
}

#[derive(Debug, Clone, Default)]
pub struct Censo2022Ages {
    pub pop_0_17: f64,
    pub pop_0_3: f64,
    pub pop_0_14: f64,
    pub pop_65_mais: f64,
    pub pop_total: f64,
    pub has_65_mais_obs: bool,
}

fn accumulate_9514_age_category(ages: &mut Censo2022Ages, cid: &str, val_num: f64) -> bool {
    match cid {
        "93070" | "93084" | "93085" => {
            ages.pop_0_17 += val_num;
            ages.pop_0_14 += val_num;
            true
        }
        "6572" | "6573" | "6574" => {
            ages.pop_0_17 += val_num;
            true
        }
        "6557" | "6558" | "6559" | "6560" => {
            ages.pop_0_3 += val_num;
            true
        }
        "100362" => {
            ages.pop_total = val_num;
            true
        }
        "93096" | "93097" | "93098" | "49108" | "49109" | "60040" | "60041" | "6653" => {
            ages.pop_65_mais += val_num;
            ages.has_65_mais_obs = true;
            true
        }
        _ => false,
    }
}

fn extract_9514_age_cat_id(r: &Value) -> Option<&str> {
    let cls = r.get("classificacoes").and_then(Value::as_array)?;
    cls.iter().find_map(|c| {
        if c.get("id").and_then(Value::as_str) == Some("287") {
            c.get("categoria")
                .and_then(Value::as_object)
                .and_then(|m| m.keys().next().map(String::as_str))
        } else {
            None
        }
    })
}

fn parse_ibge_9514_cell(v: Option<&Value>) -> (Option<f64>, bool) {
    match v {
        Some(Value::Number(n)) => (n.as_f64().filter(|x| x.is_finite()), false),
        Some(Value::String(s)) => {
            let t = s.trim();
            if matches!(t, "..." | ".." | "X" | "x") {
                (None, true)
            } else {
                (
                    t.replace(',', ".")
                        .parse::<f64>()
                        .ok()
                        .filter(|x| x.is_finite()),
                    false,
                )
            }
        }
        _ => (None, false),
    }
}

pub(crate) fn merge_ibge_censo2022_ages_batch_payload(
    out: &mut HashMap<String, Censo2022Ages>,
    raw_bytes: &[u8],
) -> Result<String, String> {
    let hash = sha256_hex(raw_bytes);
    let val = serde_json::from_slice::<Value>(raw_bytes)
        .map_err(|e| format!("JSON inválido na resposta em lote IBGE 9514: {e}"))?;
    let Some(resultados) = val.pointer("/0/resultados").and_then(Value::as_array) else {
        return Ok(hash);
    };

    for r in resultados {
        let Some(cid) = extract_9514_age_cat_id(r) else {
            continue;
        };
        let Some(series) = r.get("series").and_then(Value::as_array) else {
            continue;
        };
        for s in series {
            let Some(ibge7) = s.pointer("/localidade/id").and_then(Value::as_str) else {
                continue;
            };
            if ibge7.len() != 7 {
                continue;
            }
            let (val_opt, _) = parse_ibge_9514_cell(s.pointer("/serie/2022"));
            if let Some(val_num) = val_opt
                && val_num >= 0.0
            {
                let entry = out.entry(ibge7.to_owned()).or_default();
                let _ = accumulate_9514_age_category(entry, cid, val_num);
            }
        }
    }
    Ok(hash)
}

/// Faz o parsing do lote nacional `N6[all]` do IBGE 9514 para todos os 5.570 municípios em 1 única resposta.
pub fn parse_ibge_censo2022_ages_batch_payload(
    raw_bytes: &[u8],
) -> Result<(HashMap<String, Censo2022Ages>, String), String> {
    let mut out: HashMap<String, Censo2022Ages> = HashMap::new();
    let hash = merge_ibge_censo2022_ages_batch_payload(&mut out, raw_bytes)?;
    Ok((out, hash))
}

pub(crate) fn classify_ibge_9514_batch_lookup(
    batch_map: &HashMap<String, Censo2022Ages>,
    batch_hash: &str,
    ibge_code: &str,
) -> Option<OfficialFetchOutcome<Censo2022Ages>> {
    let ages = batch_map.get(ibge_code)?;
    if ages.pop_0_17 > 0.0 {
        Some(OfficialFetchOutcome::Ingested {
            items: ages.clone(),
            reference_year: Some(2022),
            source_url: IBGE_9514_ALL_URL.to_owned(),
            payload_sha256: batch_hash.to_owned(),
            detail: format!(
                "IBGE Censo 2022 (tabela 9514 lote N6[all]): 0–17 = {}, 0–3 = {}.",
                ages.pop_0_17 as i64, ages.pop_0_3 as i64
            ),
        })
    } else {
        None
    }
}

async fn get_or_fetch_ibge_9514_all(
    cache: &mut Ibge9514BatchCache,
) -> Option<(HashMap<String, Censo2022Ages>, String)> {
    if let Some(ref cached) = *cache {
        return Some(cached.clone());
    }
    let client = build_http_client(35).ok()?;
    let (status, bytes) = get_bytes_with_retry(&client, IBGE_9514_ALL_URL, &[], 2)
        .await
        .ok()?;
    if !(200..300).contains(&status) {
        return None;
    }
    let mut parsed = parse_ibge_censo2022_ages_batch_payload(&bytes).ok()?;
    if parsed.0.is_empty() {
        return None;
    }
    // 2ª chamada nacional N6[all]: população total (100362) + faixas 65+ (65-69 .. 100+) para
    // `populacao_65_mais` e `razao_dependencia_demografica_pct` respeitando o teto de células do SIDRA.
    if let Ok((st2, bytes2)) = get_bytes_with_retry(&client, IBGE_9514_SENIOR_URL, &[], 2).await
        && (200..300).contains(&st2)
        && let Ok(hash2) = merge_ibge_censo2022_ages_batch_payload(&mut parsed.0, &bytes2)
    {
        parsed.1 = sha256_hex(format!("{}:{hash2}", parsed.1).as_bytes());
    }
    *cache = Some(parsed.clone());
    Some(parsed)
}

/// Consulta faixas etárias reais do Censo 2022 (`agregados/9514`) usando um cache opcional por lote.
pub async fn fetch_ibge_censo2022_ages_with_cache(
    ibge_code: &str,
    online: bool,
    cache: &mut Ibge9514BatchCache,
) -> OfficialFetchOutcome<Censo2022Ages> {
    let url = format!(
        "https://servicodados.ibge.gov.br/api/v3/agregados/9514/periodos/2022/variaveis/93?localidades=N6[{ibge_code}]&classificacao=2[6794]|287[93070,93084,93085,6572,6573,6574,6557,6558,6559,6560]|286[113635]"
    );
    if !online || ibge_code.len() != 7 {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: url,
            detail: String::from("Modo offline ou código IBGE inválido."),
        };
    }
    if let Some((batch_map, batch_hash)) = get_or_fetch_ibge_9514_all(cache).await
        && let Some(outcome) = classify_ibge_9514_batch_lookup(&batch_map, &batch_hash, ibge_code)
    {
        return outcome;
    }

    let Ok(client) = build_http_client(15) else {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: url,
            detail: String::from("Falha ao inicializar cliente HTTP."),
        };
    };
    let Ok((status, raw_bytes)) = get_bytes_with_retry(&client, &url, &[], 2).await else {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: url,
            detail: String::from("Timeout ou erro de rede na API IBGE Censo 2022 (9514)."),
        };
    };
    if !(200..300).contains(&status) {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: url,
            detail: format!("IBGE 9514 respondeu HTTP {status}."),
        };
    }
    parse_ibge_censo2022_ages_payload(&raw_bytes, &url)
}

/// Consulta faixas etárias reais do Censo 2022 (`agregados/9514`):
/// - `populacao_0_17` = 0..4 (`93070`) + 5..9 (`93084`) + 10..14 (`93085`) + 15 (`6572`) + 16 (`6573`) + 17 (`6574`)
/// - `populacao_0_3`  = <1 (`6557`) + 1 (`6558`) + 2 (`6559`) + 3 (`6560`)
///
/// Usa primeiro o lote nacional em cache (`N6[all]`) para evitar 300+ requisições individuais.
pub async fn fetch_ibge_censo2022_ages(
    ibge_code: &str,
    online: bool,
) -> OfficialFetchOutcome<Censo2022Ages> {
    let mut cache = None;
    fetch_ibge_censo2022_ages_with_cache(ibge_code, online, &mut cache).await
}

pub(crate) fn parse_ibge_censo2022_ages_payload(
    raw_bytes: &[u8],
    url: &str,
) -> OfficialFetchOutcome<Censo2022Ages> {
    let hash = sha256_hex(raw_bytes);
    let Ok(val) = serde_json::from_slice::<Value>(raw_bytes) else {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: url.to_owned(),
            detail: String::from("JSON inválido na resposta IBGE 9514."),
        };
    };
    let Some(resultados) = val.pointer("/0/resultados").and_then(Value::as_array) else {
        return OfficialFetchOutcome::MeasuredZero {
            reference_year: Some(2022),
            source_url: url.to_owned(),
            payload_sha256: hash,
            detail: String::from("IBGE 9514 retornou HTTP 200 sem registros etários publicados para este município (zero medido)."),
        };
    };

    let mut ages = Censo2022Ages::default();
    let mut matched = 0_usize;
    let mut has_suppressed = false;

    for r in resultados {
        let Some(cid) = extract_9514_age_cat_id(r) else {
            continue;
        };
        let (val_opt, suppressed) = parse_ibge_9514_cell(r.pointer("/series/0/serie/2022"));
        has_suppressed |= suppressed;
        let val_num = val_opt.unwrap_or(0.0);

        if accumulate_9514_age_category(&mut ages, cid, val_num) {
            matched += 1;
        }
    }

    if has_suppressed && ages.pop_0_17 <= 0.0 {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: url.to_owned(),
            detail: String::from(
                "Codd A-mark: células suprimidas ('...'/'X') em IBGE 9514 para faixas etárias 0–17 (não é zero medido).",
            ),
        };
    }

    if matched == 0 || ages.pop_0_17 <= 0.0 {
        return OfficialFetchOutcome::MeasuredZero {
            reference_year: Some(2022),
            source_url: url.to_owned(),
            payload_sha256: hash,
            detail: String::from("Consulta IBGE Censo 2022 (9514) retornou HTTP 200 com 0 registros para faixas etárias 0–17 (zero medido)."),
        };
    }

    let detail = format!(
        "IBGE Censo 2022 (tabela 9514): 0–17 = {}, 0–3 = {}.",
        ages.pop_0_17 as i64, ages.pop_0_3 as i64
    );
    OfficialFetchOutcome::Ingested {
        items: ages,
        reference_year: Some(2022),
        source_url: url.to_owned(),
        payload_sha256: hash,
        detail,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IbgeAgesBatchReport {
    pub source_url: String,
    pub payload_sha256: Option<String>,
    pub municipalities_checked: usize,
    pub municipalities_ingested: usize,
    pub municipalities_measured_zero: usize,
    pub indicators_upserted: usize,
}

pub fn persist_ibge_9514_ages_map_db(
    tx: &impl SqlExec,
    targets: &[(String, String)],
    ages_map: &HashMap<String, Censo2022Ages>,
    payload_hash: &str,
    source_url: &str,
    now: &str,
) -> StoreResult<(usize, usize, usize)> {
    let upsert_ind_sql = "INSERT INTO territory_indicators (
            territory_id, metric_key, metric_value_x10000, unit, reference_year,
            source_name, source_url, updated_at
         ) VALUES (?1, ?2, ?3, ?4, 2022, 'IBGE Censo Demográfico 2022 (Tabela 9514 Oficial)', ?5, ?6)
         ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
            metric_value_x10000 = EXCLUDED.metric_value_x10000,
            unit = EXCLUDED.unit,
            updated_at = EXCLUDED.updated_at";
    let mut ingested = 0_usize;
    let mut measured_zero = 0_usize;
    let mut indicators = 0_usize;

    for (tid, ibge7) in targets {
        if let Some(ages) = ages_map.get(ibge7)
            && ages.pop_0_17 > 0.0
        {
            tx.execute(
                upsert_ind_sql,
                &[
                    SqlParam::from(tid),
                    SqlParam::from("populacao_0_17"),
                    SqlParam::Int(crate::common::scale_metric_x10000(ages.pop_0_17)),
                    SqlParam::from("hab"),
                    SqlParam::from(source_url),
                    SqlParam::from(now),
                ],
            )?;
            tx.execute(
                upsert_ind_sql,
                &[
                    SqlParam::from(tid),
                    SqlParam::from("populacao_0_3"),
                    SqlParam::Int(crate::common::scale_metric_x10000(ages.pop_0_3)),
                    SqlParam::from("hab"),
                    SqlParam::from(source_url),
                    SqlParam::from(now),
                ],
            )?;
            let mut mun_ind_cnt = 2_i64;
            if ages.has_65_mais_obs {
                tx.execute(
                    upsert_ind_sql,
                    &[
                        SqlParam::from(tid),
                        SqlParam::from("populacao_65_mais"),
                        SqlParam::Int(crate::common::scale_metric_x10000(ages.pop_65_mais)),
                        SqlParam::from("hab"),
                        SqlParam::from(source_url),
                        SqlParam::from(now),
                    ],
                )?;
                mun_ind_cnt += 1;
                let pop_15_64 = ages.pop_total - ages.pop_0_14 - ages.pop_65_mais;
                if ages.pop_total > 0.0 && ages.pop_0_14 > 0.0 && pop_15_64 > 0.0 {
                    let dep_ratio_pct = ((ages.pop_0_14 + ages.pop_65_mais) / pop_15_64) * 100.0;
                    if let Some(scaled_dep) = crate::common::checked_scale_metric_x10000(dep_ratio_pct) {
                        tx.execute(
                            upsert_ind_sql,
                            &[
                                SqlParam::from(tid),
                                SqlParam::from("razao_dependencia_demografica_pct"),
                                SqlParam::Int(scaled_dep),
                                SqlParam::from("%"),
                                SqlParam::from(source_url),
                                SqlParam::from(now),
                            ],
                        )?;
                        mun_ind_cnt += 1;
                    }
                }
            }
            indicators += mun_ind_cnt as usize;
            ingested += 1;
            upsert_data_provenance_db(
                tx,
                tid,
                "C",
                "ibge_censo2022_detalhado",
                "IBGE Censo 2022 (População 0–17, 0–3, 65+ e Dependência — Tabela 9514)",
                "ingested",
                Some(2022),
                mun_ind_cnt,
                Some(source_url),
                Some(payload_hash),
                &format!(
                    "IBGE Censo 2022 (tabela 9514 lote N6[all]): 0–17 = {}, 0–3 = {}, 65+ = {}.",
                    ages.pop_0_17 as i64, ages.pop_0_3 as i64, ages.pop_65_mais as i64
                ),
                now,
            )?;
        } else {
            measured_zero += 1;
            upsert_data_provenance_db(
                tx,
                tid,
                "C",
                "ibge_censo2022_detalhado",
                "IBGE Censo 2022 (População 0–17 e 0–3 anos exatas — Tabela 9514)",
                "measured_zero",
                Some(2022),
                0,
                Some(source_url),
                Some(payload_hash),
                "IBGE Censo 2022 (9514 lote N6[all]): HTTP 200 com 0 registros para faixas 0–17.",
                now,
            )?;
        }
    }
    Ok((ingested, measured_zero, indicators))
}

/// Sincroniza em 1 chamada nacional (`N6[all]`) `populacao_0_17` e `populacao_0_3` (Tabela 9514)
/// para os municípios ativos (ou todos os 5.570 quando `only_active = false`).
pub async fn sync_ibge_censo2022_ages_batch_db(
    db: &CivicSqlDb,
    online: bool,
    only_active: bool,
) -> StoreResult<IbgeAgesBatchReport> {
    db.init_schema()?;
    let sql = if only_active {
        "SELECT DISTINCT m.id, m.ibge_code
         FROM authority_territories at
         JOIN territories m ON m.id = at.territory_id
         WHERE m.level = 'municipality' AND m.ibge_code IS NOT NULL AND length(m.ibge_code) = 7
         ORDER BY m.id ASC"
    } else {
        "SELECT id, ibge_code FROM territories
         WHERE level = 'municipality' AND ibge_code IS NOT NULL AND length(ibge_code) = 7
         ORDER BY id ASC"
    };
    let targets: Vec<(String, String)> = db
        .query_rows(sql, &[])?
        .into_iter()
        .map(|r| Ok((r.get_string(0)?, r.get_string(1)?)))
        .collect::<StoreResult<Vec<_>>>()?;

    if !online || targets.is_empty() {
        return Ok(IbgeAgesBatchReport {
            source_url: IBGE_9514_ALL_URL.to_owned(),
            payload_sha256: None,
            municipalities_checked: targets.len(),
            municipalities_ingested: 0,
            municipalities_measured_zero: 0,
            indicators_upserted: 0,
        });
    }

    let mut batch_cache = None;
    let Some((ages_map, payload_hash)) = get_or_fetch_ibge_9514_all(&mut batch_cache).await else {
        return Err(StoreError::BadRequest(String::from(
            "Falha ao obter lote nacional IBGE Tabela 9514 (N6[all]).",
        )));
    };
    let now = utc_now_iso();
    let (ingested, measured_zero, indicators) = db.in_transaction(|tx| {
        persist_ibge_9514_ages_map_db(
            tx,
            &targets,
            &ages_map,
            &payload_hash,
            IBGE_9514_ALL_URL,
            &now,
        )
    })?;

    Ok(IbgeAgesBatchReport {
        source_url: IBGE_9514_ALL_URL.to_owned(),
        payload_sha256: Some(payload_hash),
        municipalities_checked: targets.len(),
        municipalities_ingested: ingested,
        municipalities_measured_zero: measured_zero,
        indicators_upserted: indicators,
    })
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IbgeBairrosReport {
    pub bairros_inserted: usize,
    pub municipalities_covered: usize,
    pub payload_sha256: Option<String>,
}

#[cfg(feature = "sqlite")]
pub async fn ingest_ibge_official_bairros(
    db_path: &Path,
    online: bool,
) -> StoreResult<IbgeBairrosReport> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    ingest_ibge_official_bairros_db(&db, online).await
}

pub async fn ingest_ibge_official_bairros_db(
    db: &CivicSqlDb,
    online: bool,
) -> StoreResult<IbgeBairrosReport> {
    if !online {
        return Ok(IbgeBairrosReport {
            bairros_inserted: 0,
            municipalities_covered: 0,
            payload_sha256: None,
        });
    }
    let client = build_http_client(30)
        .map_err(|e| StoreError::BadRequest(format!("Erro HTTP IBGE Bairros: {e}")))?;
    let resp = match client.get(IBGE_BAIRROS_ZIP_URL).send().await {
        Ok(r) if r.status().is_success() => r,
        _ => {
            return Ok(IbgeBairrosReport {
                bairros_inserted: 0,
                municipalities_covered: 0,
                payload_sha256: None,
            });
        }
    };
    let zip_bytes = resp
        .bytes()
        .await
        .map_err(|e| StoreError::BadRequest(format!("Erro ao ler ZIP IBGE Bairros: {e}")))?;
    let payload_hash = sha256_hex(&zip_bytes);

    let mut archive =
        crate::common::zip::open_zip_archive(Cursor::new(zip_bytes.as_ref()), "IBGE Bairros")?;
    if archive.is_empty() {
        return Ok(IbgeBairrosReport {
            bairros_inserted: 0,
            municipalities_covered: 0,
            payload_sha256: Some(payload_hash),
        });
    }
    let mut csv_bytes = Vec::new();
    archive
        .by_index(0)
        .map_err(|e| StoreError::BadRequest(format!("Erro entrada ZIP IBGE: {e}")))?
        .read_to_end(&mut csv_bytes)
        .map_err(|e| StoreError::BadRequest(format!("Erro leitura CSV IBGE: {e}")))?;
    let csv_text = decode_latin1(&csv_bytes);

    db.init_schema()?;

    // Mapeia ibge_code (7 dígitos) -> (territory_id, centroid_lat, centroid_lon)
    let mut mun_by_ibge: HashMap<String, (String, Option<f64>, Option<f64>)> = HashMap::new();
    for r in db.query_rows(
        "SELECT ibge_code, id, centroid_lat, centroid_lon
         FROM territories WHERE level = 'municipality' AND ibge_code IS NOT NULL",
        &[],
    )? {
        if let (Ok(code), Ok(id), Ok(lat), Ok(lon)) = (
            r.get_string(0),
            r.get_string(1),
            r.get_opt_f64(2),
            r.get_opt_f64(3),
        ) {
            mun_by_ibge.insert(code, (id, lat, lon));
        }
    }

    let now = utc_now_iso();
    let (bairros_inserted, municipalities_covered) = db.in_transaction(|tx| {
        let mut bairros_inserted = 0_usize;
        let mut covered_muns: HashSet<String> = HashSet::new();

        let mut lines = csv_text.lines();
        let header_line = lines.next().unwrap_or("");
        let headers: HashMap<String, usize> = parse_csv_line_semicolon(header_line)
            .into_iter()
            .enumerate()
            .map(|(i, h)| (h.trim().trim_start_matches('\u{feff}').to_owned(), i))
            .collect();

        let idx = |k: &str| headers.get(k).copied();
        let (Some(i_cd_b), Some(i_nm_b), Some(i_cd_m), Some(i_v1), Some(i_v7)) = (
            idx("CD_BAIRRO"),
            idx("NM_BAIRRO"),
            idx("CD_MUN"),
            idx("v0001"),
            idx("v0007"),
        ) else {
            return Err(StoreError::BadRequest(String::from(
                "Colunas esperadas ausentes no CSV IBGE Agregados por Bairro.",
            )));
        };
        let i_area = idx("AREA_KM2");
        let i_nm_dist = idx("NM_DIST");

        for line in lines {
            if line.trim().is_empty() {
                continue;
            }
            let cols = parse_csv_line_semicolon(line);
            let cd_mun = cols.get(i_cd_m).map(String::as_str).unwrap_or("").trim();
            let cd_bairro = cols.get(i_cd_b).map(String::as_str).unwrap_or("").trim();
            let nm_bairro = cols.get(i_nm_b).map(String::as_str).unwrap_or("").trim();
            if cd_mun.len() != 7 || cd_bairro.is_empty() || nm_bairro.is_empty() {
                continue;
            }
            let Some((mun_tid, mlat, mlon)) = mun_by_ibge.get(cd_mun) else {
                continue;
            };

            let tid = format!("{mun_tid}-ibgeb-{cd_bairro}");
            let area_km2 = i_area
                .and_then(|i| cols.get(i))
                .and_then(|s| s.trim().replace(',', ".").parse::<f64>().ok());
            let dist_name = i_nm_dist
                .and_then(|i| cols.get(i))
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());

            tx.execute(
                "INSERT INTO territories (
                    id, parent_id, level, name, ibge_code, geometry_ref,
                    centroid_lat, centroid_lon, metadata_json, created_at
                 ) VALUES (?1, ?2, 'neighborhood', ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    ibge_code = excluded.ibge_code,
                    metadata_json = excluded.metadata_json",
                &[
                    SqlParam::from(&tid),
                    SqlParam::from(mun_tid),
                    SqlParam::from(nm_bairro),
                    SqlParam::from(cd_bairro),
                    SqlParam::from(format!("ibge:censo2022:bairro:{cd_bairro}")),
                    SqlParam::from(*mlat),
                    SqlParam::from(*mlon),
                    SqlParam::from(
                        json!({
                            "cd_bairro": cd_bairro,
                            "distrito": dist_name,
                            "area_km2": area_km2,
                            "source": "IBGE Censo 2022 — Agregados por Bairro"
                        })
                        .to_string(),
                    ),
                    SqlParam::from(&now),
                ],
            )?;
            bairros_inserted += 1;
            covered_muns.insert(mun_tid.clone());

            if let Some(pop) = cols.get(i_v1).and_then(|s| s.trim().parse::<f64>().ok())
                && pop >= 0.0
                && let Some(scaled_pop) = crate::common::checked_scale_metric_x10000(pop)
            {
                tx.execute(
                    "INSERT INTO territory_indicators (
                        territory_id, metric_key, metric_value_x10000, unit, reference_year,
                        source_name, source_url, updated_at
                     ) VALUES (?1, ?2, ?3, ?4, 2022, 'IBGE Censo 2022 — Agregados por Bairro (Oficial)', ?5, ?6)
                     ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
                        metric_value_x10000 = excluded.metric_value_x10000,
                        updated_at = excluded.updated_at",
                    &[
                        SqlParam::from(&tid),
                        SqlParam::from("populacao_total"),
                        SqlParam::from(scaled_pop),
                        SqlParam::from("hab"),
                        SqlParam::from(IBGE_BAIRROS_ZIP_URL),
                        SqlParam::from(&now),
                    ],
                )?;
            }
            if let Some(dom) = cols.get(i_v7).and_then(|s| s.trim().parse::<f64>().ok())
                && dom >= 0.0
                && let Some(scaled_dom) = crate::common::checked_scale_metric_x10000(dom)
            {
                tx.execute(
                    "INSERT INTO territory_indicators (
                        territory_id, metric_key, metric_value_x10000, unit, reference_year,
                        source_name, source_url, updated_at
                     ) VALUES (?1, ?2, ?3, ?4, 2022, 'IBGE Censo 2022 — Agregados por Bairro (Oficial)', ?5, ?6)
                     ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
                        metric_value_x10000 = excluded.metric_value_x10000,
                        updated_at = excluded.updated_at",
                    &[
                        SqlParam::from(&tid),
                        SqlParam::from("domicilios_ocupados"),
                        SqlParam::from(scaled_dom),
                        SqlParam::from("domicilios"),
                        SqlParam::from(IBGE_BAIRROS_ZIP_URL),
                        SqlParam::from(&now),
                    ],
                )?;
            }
        }

        // Registra proveniência Eixo E (`ibge_malhas_bairros_setores`) nos municípios cobertos pelo Censo 2022 Bairros
        for mun_tid in &covered_muns {
            let nb_cnt: i64 = tx
                .query_opt(
                    "SELECT COUNT(*) FROM territories WHERE parent_id = ?1 AND level = 'neighborhood'",
                    &[SqlParam::from(mun_tid)],
                )?
                .map(|r| r.get_i64(0))
                .transpose()?
                .unwrap_or(0);
            upsert_data_provenance_db(
                tx,
                mun_tid,
                "E",
                "ibge_malhas_bairros_setores",
                "IBGE Censo 2022 — Bairros Oficiais (População e Domicílios por Bairro)",
                "ingested",
                Some(2022),
                nb_cnt,
                Some(IBGE_BAIRROS_ZIP_URL),
                Some(&payload_hash),
                &format!(
                    "{nb_cnt} bairros oficiais do Censo 2022 com população e domicílios reais."
                ),
                &now,
            )?;
        }

        Ok((bairros_inserted, covered_muns.len()))
    })?;

    Ok(IbgeBairrosReport {
        bairros_inserted,
        municipalities_covered,
        payload_sha256: Some(payload_hash),
    })
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;

    #[test]
    fn empty_ibge_9514_http_200_returns_measured_zero() {
        let out = parse_ibge_censo2022_ages_payload(
            br#"[{"resultados":[]}]"#,
            "https://servicodados.ibge.gov.br/api/v3/agregados/9514/test",
        );
        assert!(matches!(out, OfficialFetchOutcome::MeasuredZero { .. }));
    }

    #[test]
    fn parses_ibge_9514_batch_n6_all_payload() {
        let fixture = br#"[{
            "id": "93",
            "resultados": [
                {
                    "classificacoes": [{"id": "287", "categoria": {"93070": "0 a 4 anos"}}],
                    "series": [
                        {"localidade": {"id": "2611606"}, "serie": {"2022": "80000"}},
                        {"localidade": {"id": "3550308"}, "serie": {"2022": "600000"}}
                    ]
                },
                {
                    "classificacoes": [{"id": "287", "categoria": {"6557": "Menos de 1 ano"}}],
                    "series": [
                        {"localidade": {"id": "2611606"}, "serie": {"2022": "15000"}}
                    ]
                },
                {
                    "classificacoes": [{"id": "287", "categoria": {"6572": "15 anos"}}],
                    "series": [
                        {"localidade": {"id": "2611606"}, "serie": {"2022": "20000"}}
                    ]
                }
            ]
        }]"#;
        let (map, hash) = parse_ibge_censo2022_ages_batch_payload(fixture).expect("batch parse");
        assert_eq!(hash.len(), 64);
        assert_eq!(map.get("2611606").unwrap().pop_0_17, 100_000.0);
        assert_eq!(map.get("2611606").unwrap().pop_0_3, 15_000.0);
        assert_eq!(map.get("3550308").unwrap().pop_0_17, 600_000.0);
        assert_eq!(map.get("3550308").unwrap().pop_0_3, 0.0);
    }

    #[test]
    fn batch_9514_suppressed_or_missing_never_emits_measured_zero_and_falls_through() {
        let fixture = br#"[{
            "id": "93",
            "resultados": [{
                "classificacoes": [{"id": "287", "categoria": {"93070": "0 a 4 anos"}}],
                "series": [
                    {"localidade": {"id": "2611606"}, "serie": {"2022": "..."}},
                    {"localidade": {"id": "2609600"}, "serie": {"2022": "X"}}
                ]
            }]
        }]"#;
        let (map, hash) = parse_ibge_censo2022_ages_batch_payload(fixture).expect("batch");
        // Células "..."/"X" ou ausentes retornam None para cair no fallback HTTP individual (jamais MeasuredZero!)
        assert!(classify_ibge_9514_batch_lookup(&map, &hash, "2611606").is_none());
        assert!(classify_ibge_9514_batch_lookup(&map, &hash, "2609600").is_none());
        assert!(classify_ibge_9514_batch_lookup(&map, &hash, "3509502").is_none());

        let indiv_suppressed = br#"[{
            "id": "93",
            "resultados": [{
                "classificacoes": [{"id": "287", "categoria": {"93070": "0 a 4 anos"}}],
                "series": [{"localidade": {"id": "2611606"}, "serie": {"2022": "..."}}]
            }]
        }]"#;
        let out = parse_ibge_censo2022_ages_payload(
            indiv_suppressed,
            "https://servicodados.ibge.gov.br/api/v3/agregados/9514/test",
        );
        assert!(matches!(out, OfficialFetchOutcome::SourceUnavailable { .. }));
    }

    #[test]
    fn merges_senior_9514_batch_and_persists_65_mais_and_dependency_ratio_with_guard() {
        let primary = br#"[{
            "id": "93",
            "resultados": [
                {"classificacoes": [{"id": "287", "categoria": {"93070": "0 a 4"}}], "series": [{"localidade": {"id": "2611606"}, "serie": {"2022": "1000"}}, {"localidade": {"id": "2609600"}, "serie": {"2022": "600"}}]},
                {"classificacoes": [{"id": "287", "categoria": {"93084": "5 a 9"}}], "series": [{"localidade": {"id": "2611606"}, "serie": {"2022": "1000"}}]},
                {"classificacoes": [{"id": "287", "categoria": {"6572": "15 anos"}}], "series": [{"localidade": {"id": "2611606"}, "serie": {"2022": "200"}}]}
            ]
        }]"#;
        let senior = br#"[{
            "id": "93",
            "resultados": [
                {"classificacoes": [{"id": "287", "categoria": {"100362": "Total"}}], "series": [{"localidade": {"id": "2611606"}, "serie": {"2022": "10000"}}, {"localidade": {"id": "2609600"}, "serie": {"2022": "500"}}]},
                {"classificacoes": [{"id": "287", "categoria": {"93096": "65 a 69"}}], "series": [{"localidade": {"id": "2611606"}, "serie": {"2022": "800"}}, {"localidade": {"id": "2609600"}, "serie": {"2022": "100"}}]},
                {"classificacoes": [{"id": "287", "categoria": {"6653": "100+"}}], "series": [{"localidade": {"id": "2611606"}, "serie": {"2022": "200"}}]}
            ]
        }]"#;
        let (mut map, hash) = parse_ibge_censo2022_ages_batch_payload(primary).expect("primary");
        merge_ibge_censo2022_ages_batch_payload(&mut map, senior).expect("senior");

        let db = CivicSqlDb::open_sqlite(std::path::Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                        ('br-pe', 'br', 'state', 'PE', '26', '2026-01-01T00:00:00Z'),
                        ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z'),
                        ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            let targets = vec![
                (String::from("br-pe-recife"), String::from("2611606")),
                (String::from("br-pe-olinda"), String::from("2609600")),
            ];
            let (ing, z, inds) = persist_ibge_9514_ages_map_db(
                tx,
                &targets,
                &map,
                &hash,
                IBGE_9514_ALL_URL,
                "2026-12-07T00:00:00Z",
            )?;
            assert_eq!(ing, 2);
            assert_eq!(z, 0);
            // Recife: 0_17, 0_3, 65_mais, razao_dependencia (4); Olinda: pop_15_64 = 500 - 600 - 100 <= 0 -> guard omits razao (3)
            assert_eq!(inds, 7);
            Ok(())
        })
        .expect("tx");

        let p65: i64 = db
            .query_opt("SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id='br-pe-recife' AND metric_key='populacao_65_mais'", &[])
            .unwrap().unwrap().get_i64(0).unwrap();
        assert_eq!(p65, 10_000_000);
        // Recife: (2000 + 1000) / (10000 - 2000 - 1000) * 100 = 3000 / 7000 * 100 = 42.8571%
        let dep: i64 = db
            .query_opt("SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id='br-pe-recife' AND metric_key='razao_dependencia_demografica_pct'", &[])
            .unwrap().unwrap().get_i64(0).unwrap();
        assert_eq!(dep, 428_571);
        let olinda_dep = db
            .query_opt("SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id='br-pe-olinda' AND metric_key='razao_dependencia_demografica_pct'", &[])
            .unwrap();
        assert!(olinda_dep.is_none());
    }

    #[test]
    fn syncs_offline_macro_5_and_optional_ibge_2017_meshes() {
        let db = CivicSqlDb::open_sqlite(std::path::Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('ter_br', NULL, 'country', 'Brasil', '0', '2026-01-01T00:00:00Z'),
                        ('ter_uf_pe', 'ter_br', 'state', 'PE', '26', '2026-01-01T00:00:00Z'),
                        ('br-pe-recife', 'ter_uf_pe', 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z'),
                        ('br-pe-olinda', 'ter_uf_pe', 'municipality', 'Olinda', '2609600', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            // Seed a legacy polluted Plan B node to ensure re-sync heals parent_id back to NULL.
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at)
                 VALUES ('ter_rgi_int_2601', 'ter_uf_pe', 'intermediate_region', 'Recife (Legacy)', '2601', '{}', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at)
                 VALUES ('br-pe-recife', 'populacao_total', 15000000000, 'hab', 2022, 'ibge', '2026-01-01T00:00:00Z'),
                        ('br-pe-olinda', 'populacao_total', 3800000000, 'hab', 2022, 'ibge', '2026-01-01T00:00:00Z'),
                        ('br-pe-recife', 'saneamento_adequado_pct', 700000, '%', 2022, 'ibge_censo', '2026-01-01T00:00:00Z'),
                        ('br-pe-olinda', 'saneamento_adequado_pct', 500000, '%', 2022, 'ibge_censo', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let rgi = vec![
            IbgeRegionalDivisionEntry {
                municipality_ibge: String::from("2611606"),
                immediate_ibge: String::from("260001"),
                immediate_name: String::from("Recife (Imediata)"),
                intermediate_ibge: String::from("2601"),
                intermediate_name: String::from("Recife (Intermediária)"),
            },
            IbgeRegionalDivisionEntry {
                municipality_ibge: String::from("2609600"),
                immediate_ibge: String::from("260001"),
                immediate_name: String::from("Recife (Imediata)"),
                intermediate_ibge: String::from("2601"),
                intermediate_name: String::from("Recife (Intermediária)"),
            },
        ];
        // valid_year = 0 automatically resolves MAX(reference_year) = 2022 for saneamento_adequado_pct
        let rep = sync_ibge_regional_meshes_db(&db, Some(&rgi), 0).expect("sync meshes");
        assert!(rep.macro_edges >= 4);
        assert_eq!(rep.ibge_2017_edges, 3);
        assert!(rep.rollups_computed >= 2);

        // Plan A x Plan B isolation: intermediate_region & immediate_region MUST have parent_id IS NULL in territories
        let int_parent = db
            .query_opt(
                "SELECT parent_id, name FROM territories WHERE id = 'ter_rgi_int_2601' AND level = 'intermediate_region'",
                &[],
            )
            .expect("query int")
            .expect("int row");
        assert_eq!(int_parent.get_opt_string(0).expect("opt"), None);
        assert_eq!(
            int_parent.get_string(1).expect("name"),
            "Recife (Intermediária)"
        );

        let ime_parent = db
            .query_opt(
                "SELECT parent_id FROM territories WHERE id = 'ter_rgi_ime_260001' AND level = 'immediate_region'",
                &[],
            )
            .expect("query ime")
            .expect("ime row");
        assert_eq!(ime_parent.get_opt_string(0).expect("opt"), None);

        // Analytical hierarchy lives strictly in territory_memberships & territory_closure under mesh_id = 'ibge_2017'
        let mem_count = db
            .query_opt(
                "SELECT COUNT(*) FROM territory_memberships WHERE mesh_id = 'ibge_2017'",
                &[],
            )
            .expect("mem count")
            .expect("row")
            .get_i64(0)
            .expect("i64");
        assert_eq!(mem_count, 3);

        let closure_depth_2 = db
            .query_opt(
                "SELECT depth FROM territory_closure
                 WHERE mesh_id = 'ibge_2017'
                   AND ancestor_id = 'ter_rgi_int_2601'
                   AND descendant_id = 'br-pe-recife'",
                &[],
            )
            .expect("closure")
            .expect("closure row")
            .get_i64(0)
            .expect("depth");
        assert_eq!(closure_depth_2, 2);

        // Default metric is saneamento_adequado_pct with resolved year 2022 (never cobertura_esgotamento)
        let san_rollups = db
            .query_opt(
                "SELECT COUNT(*) FROM territory_rollup_snapshots
                 WHERE metric_code = 'saneamento_adequado_pct' AND valid_year = 2022",
                &[],
            )
            .expect("san rollups")
            .expect("row")
            .get_i64(0)
            .expect("i64");
        assert!(san_rollups >= 2);

        let legacy_rollups = db
            .query_opt(
                "SELECT COUNT(*) FROM territory_rollup_snapshots
                 WHERE metric_code = 'cobertura_esgotamento'",
                &[],
            )
            .expect("legacy rollups")
            .expect("row")
            .get_i64(0)
            .expect("i64");
        assert_eq!(legacy_rollups, 0);
    }

    #[test]
    fn loads_ibge_regions_2017_snapshot_normalized_and_raw_api_formats() {
        let tmp = std::env::temp_dir().join(format!(
            "capiba_ibge_regions_2017_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir tmp");

        // Missing file -> None
        assert!(load_ibge_regions_2017_snapshot(&tmp).is_none());

        // 1) Raw IBGE_ALL_MUNICIPALITIES_URL JSON format
        let raw_api_fixture = r#"[
            {
                "id": 2611606,
                "nome": "Recife",
                "regiao-imediata": {
                    "id": 260001,
                    "nome": "Recife",
                    "regiao-intermediaria": {
                        "id": 2601,
                        "nome": "Recife"
                    }
                }
            },
            {
                "id": "5101837",
                "nome": "Boa Esperança do Norte",
                "regiao-imediata": {
                    "id": "510008",
                    "nome": "Sorriso",
                    "regiao-intermediaria": {
                        "id": "5103",
                        "nome": "Sinop"
                    }
                }
            }
        ]"#;
        std::fs::write(tmp.join(IBGE_REGIONS_2017_FILE), raw_api_fixture).expect("write raw");
        let parsed_raw = load_ibge_regions_2017_snapshot(&tmp).expect("load raw");
        assert_eq!(parsed_raw.len(), 2);
        assert_eq!(parsed_raw[0].municipality_ibge, "2611606");
        assert_eq!(parsed_raw[0].immediate_ibge, "260001");
        assert_eq!(parsed_raw[0].intermediate_ibge, "2601");
        assert_eq!(parsed_raw[1].municipality_ibge, "5101837");
        assert_eq!(parsed_raw[1].immediate_name, "Sorriso");
        assert_eq!(parsed_raw[1].intermediate_name, "Sinop");

        // 2) Normalized snapshot JSON roundtrip
        save_ibge_regions_2017_snapshot(&tmp, &parsed_raw).expect("save normalized");
        let parsed_norm = load_ibge_regions_2017_snapshot(&tmp).expect("load normalized");
        assert_eq!(parsed_norm, parsed_raw);

        // 3) Offline sync via static_dir
        let db = CivicSqlDb::open_sqlite(std::path::Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', '0', '2026-01-01T00:00:00Z'),
                        ('br-pe', 'br', 'state', 'PE', '26', '2026-01-01T00:00:00Z'),
                        ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");
        let rep = sync_ibge_regional_meshes_from_static_dir_db(&db, &tmp, 0)
            .expect("sync from static_dir");
        assert_eq!(rep.ibge_2017_edges, 2);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn loads_committed_official_ibge_regions_2017_snapshot() {
        let static_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../data/static");
        let entries = load_ibge_regions_2017_snapshot(&static_dir)
            .expect("committed data/static/ibge_regions_2017.json must load");
        assert_eq!(entries.len(), 5_571);
        let immediate_ids: HashSet<&str> = entries
            .iter()
            .map(|e| e.immediate_ibge.as_str())
            .collect();
        let intermediate_ids: HashSet<&str> = entries
            .iter()
            .map(|e| e.intermediate_ibge.as_str())
            .collect();
        assert_eq!(immediate_ids.len(), 510);
        assert_eq!(intermediate_ids.len(), 133);

        let recife = entries
            .iter()
            .find(|e| e.municipality_ibge == "2611606")
            .expect("Recife present");
        assert_eq!(recife.immediate_ibge, "260001");
        assert_eq!(recife.intermediate_ibge, "2601");

        let boa_esperanca = entries
            .iter()
            .find(|e| e.municipality_ibge == "5101837")
            .expect("Boa Esperança do Norte present");
        assert_eq!(boa_esperanca.immediate_ibge, "510008");
        assert_eq!(boa_esperanca.intermediate_ibge, "5103");
    }

    #[test]
    fn resolves_default_rollup_year_from_territory_indicators() {
        let db = CivicSqlDb::open_sqlite(std::path::Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");

        // Empty DB falls back to 2022
        assert_eq!(
            resolve_default_rollup_year_db(&db, DEFAULT_REGIONAL_ROLLUP_METRIC, 0).expect("empty"),
            2022
        );
        // Explicit positive year is honored
        assert_eq!(
            resolve_default_rollup_year_db(&db, DEFAULT_REGIONAL_ROLLUP_METRIC, 2025)
                .expect("explicit"),
            2025
        );

        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', '0', '2026-01-01T00:00:00Z'),
                        ('br-pe', 'br', 'state', 'PE', '26', '2026-01-01T00:00:00Z'),
                        ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at)
                 VALUES ('br-pe-recife', 'saneamento_adequado_pct', 680000, '%', 2022, 'ibge', '2026-01-01T00:00:00Z'),
                        ('br-pe-recife', 'populacao_total', 14889200000, 'hab', 2024, 'ibge', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        assert_eq!(
            resolve_default_rollup_year_db(&db, DEFAULT_REGIONAL_ROLLUP_METRIC, 0)
                .expect("metric max"),
            2022
        );
        assert_eq!(
            resolve_default_rollup_year_db(&db, "metrica_sem_linhas", -1).expect("fallback max"),
            2024
        );
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IbgeRegionalDivisionEntry {
    pub municipality_ibge: String,
    pub immediate_ibge: String,
    pub immediate_name: String,
    pub intermediate_ibge: String,
    pub intermediate_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionalMeshSyncReport {
    pub macro_edges: usize,
    pub ibge_2017_edges: usize,
    pub rollups_computed: usize,
}

fn json_id_to_string(v: Option<&Value>) -> Option<String> {
    match v {
        Some(Value::Number(n)) => Some(n.to_string()),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        }
        _ => None,
    }
}

/// Extracts `(municipality -> immediate_region -> intermediate_region)` mappings
/// from the raw JSON payload returned by `IBGE_ALL_MUNICIPALITIES_URL`.
pub fn parse_ibge_all_municipalities_regions_payload(
    raw_bytes: &[u8],
) -> Option<Vec<IbgeRegionalDivisionEntry>> {
    let Value::Array(items) = serde_json::from_slice::<Value>(raw_bytes).ok()? else {
        return None;
    };
    let mut out = Vec::with_capacity(items.len());
    for item in &items {
        let Some(municipality_ibge) = json_id_to_string(item.get("id")) else {
            continue;
        };
        let Some(immediate_ibge) = json_id_to_string(item.pointer("/regiao-imediata/id")) else {
            continue;
        };
        let Some(immediate_name) = item
            .pointer("/regiao-imediata/nome")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(intermediate_ibge) =
            json_id_to_string(item.pointer("/regiao-imediata/regiao-intermediaria/id"))
        else {
            continue;
        };
        let Some(intermediate_name) = item
            .pointer("/regiao-imediata/regiao-intermediaria/nome")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        out.push(IbgeRegionalDivisionEntry {
            municipality_ibge,
            immediate_ibge,
            immediate_name: immediate_name.to_owned(),
            intermediate_ibge,
            intermediate_name: intermediate_name.to_owned(),
        });
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Parses either the normalized `ibge_regions_2017.json` snapshot array
/// (`Vec<IbgeRegionalDivisionEntry>`) or the raw JSON returned by
/// `IBGE_ALL_MUNICIPALITIES_URL` (`/api/v1/localidades/municipios`).
pub fn parse_ibge_regions_2017_json(raw: &str) -> Option<Vec<IbgeRegionalDivisionEntry>> {
    if let Ok(entries) = serde_json::from_str::<Vec<IbgeRegionalDivisionEntry>>(raw) {
        let normalized: Vec<IbgeRegionalDivisionEntry> = entries
            .into_iter()
            .filter_map(|e| {
                let municipality_ibge = e.municipality_ibge.trim().to_owned();
                let immediate_ibge = e.immediate_ibge.trim().to_owned();
                let immediate_name = e.immediate_name.trim().to_owned();
                let intermediate_ibge = e.intermediate_ibge.trim().to_owned();
                let intermediate_name = e.intermediate_name.trim().to_owned();
                if municipality_ibge.is_empty()
                    || immediate_ibge.is_empty()
                    || immediate_name.is_empty()
                    || intermediate_ibge.is_empty()
                    || intermediate_name.is_empty()
                {
                    None
                } else {
                    Some(IbgeRegionalDivisionEntry {
                        municipality_ibge,
                        immediate_ibge,
                        immediate_name,
                        intermediate_ibge,
                        intermediate_name,
                    })
                }
            })
            .collect();
        if !normalized.is_empty() {
            return Some(normalized);
        }
    }

    parse_ibge_all_municipalities_regions_payload(raw.as_bytes())
}

/// Loads the offline IBGE 2017 regional divisions snapshot (`ibge_regions_2017.json`)
/// from `static_dir`. Supports both the compact normalized snapshot array and
/// raw JSON from `IBGE_ALL_MUNICIPALITIES_URL`.
pub fn load_ibge_regions_2017_snapshot(
    static_dir: &Path,
) -> Option<Vec<IbgeRegionalDivisionEntry>> {
    let path = static_dir.join(IBGE_REGIONS_2017_FILE);
    let raw = std::fs::read_to_string(path).ok()?;
    parse_ibge_regions_2017_json(&raw)
}

/// Saves the normalized IBGE 2017 regional divisions snapshot to
/// `<static_dir>/ibge_regions_2017.json`.
pub fn save_ibge_regions_2017_snapshot(
    static_dir: &Path,
    entries: &[IbgeRegionalDivisionEntry],
) -> StoreResult<()> {
    let path = static_dir.join(IBGE_REGIONS_2017_FILE);
    let text = serde_json::to_string(entries)
        .map_err(|e| StoreError::BadRequest(format!("Erro JSON regiões IBGE 2017: {e}")))?;
    std::fs::write(&path, text)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao salvar {}: {e}", path.display())))
}

/// Resolves the reference year to use for regional rollup recomputation:
/// returns `requested_year` when `> 0`, otherwise selects `MAX(reference_year)`
/// available in `territory_indicators` for `metric_key` (falling back to the latest
/// indicator year in the database or `2022`).
pub fn resolve_default_rollup_year_db(
    db: &CivicSqlDb,
    metric_key: &str,
    requested_year: i64,
) -> StoreResult<i64> {
    if requested_year > 0 {
        return Ok(requested_year);
    }
    let metric_max = db
        .query_opt(
            "SELECT MAX(reference_year) FROM territory_indicators WHERE metric_key = ?1",
            &[SqlParam::from(metric_key)],
        )?
        .map(|r| r.get_opt_i64(0))
        .transpose()?
        .flatten()
        .filter(|&y| y > 0);
    if let Some(y) = metric_max {
        return Ok(y);
    }
    let any_max = db
        .query_opt("SELECT MAX(reference_year) FROM territory_indicators", &[])?
        .map(|r| r.get_opt_i64(0))
        .transpose()?
        .flatten()
        .filter(|&y| y > 0);
    Ok(any_max.unwrap_or(2022))
}

/// Seeds offline `ibge_macro_5` macroregions and loads `ibge_regions_2017.json`
/// from `static_dir` (when present) to populate `ibge_2017` without network access.
pub fn sync_ibge_regional_meshes_from_static_dir_db(
    db: &CivicSqlDb,
    static_dir: &Path,
    valid_year: i64,
) -> StoreResult<RegionalMeshSyncReport> {
    let entries = load_ibge_regions_2017_snapshot(static_dir);
    sync_ibge_regional_meshes_db(db, Some(entries.as_deref().unwrap_or(&[])), valid_year)
}

/// Seeds offline `ibge_macro_5` macroregions and optionally syncs IBGE 2017
/// intermediate/immediate regional divisions, recomputing provisional leaf-direct rollups.
///
/// When `regional_entries` is `None`, attempts to load `data/static/ibge_regions_2017.json`
/// offline if present. Pass `Some(&[])` to explicitly skip `ibge_2017`.
/// Pass `valid_year <= 0` to automatically resolve `MAX(reference_year)` available in
/// `territory_indicators` for `DEFAULT_REGIONAL_ROLLUP_METRIC` (`saneamento_adequado_pct`).
pub fn sync_ibge_regional_meshes_db(
    db: &CivicSqlDb,
    regional_entries: Option<&[IbgeRegionalDivisionEntry]>,
    valid_year: i64,
) -> StoreResult<RegionalMeshSyncReport> {
    let macro_edges = seed_macroregions_and_mesh_db(db, None, Some("2020-01-01"))?;
    let mut ibge_2017_edges = 0_usize;

    let offline_snapshot = if regional_entries.is_none() {
        load_ibge_regions_2017_snapshot(Path::new("data/static"))
    } else {
        None
    };
    let effective_entries = regional_entries.or(offline_snapshot.as_deref());

    if let Some(entries) = effective_entries.filter(|s| !s.is_empty()) {
        let now = utc_now_iso();
        let mun_rows = db.query_rows(
            "SELECT id, ibge_code FROM territories WHERE level = 'municipality' AND ibge_code IS NOT NULL",
            &[],
        )?;
        let mut by_ibge: HashMap<String, String> = HashMap::new();
        for r in mun_rows {
            let id: String = r.get(0)?;
            let code: String = r.get(1)?;
            by_ibge.insert(code.trim().to_owned(), id);
        }

        let mut int_nodes: HashMap<String, String> = HashMap::new();
        let mut ime_nodes: HashMap<String, String> = HashMap::new();
        let mut memberships: Vec<RegionalMembershipSeed> = Vec::new();
        let mut seen_pairs: HashSet<(String, String)> = HashSet::new();

        for e in entries {
            let Some(mun_id) = by_ibge.get(e.municipality_ibge.trim()) else {
                continue;
            };
            let int_code = e.intermediate_ibge.trim();
            let ime_code = e.immediate_ibge.trim();
            if int_code.is_empty() || ime_code.is_empty() {
                continue;
            }
            let int_id = format!("ter_rgi_int_{int_code}");
            let ime_id = format!("ter_rgi_ime_{ime_code}");
            int_nodes
                .entry(int_id.clone())
                .or_insert_with(|| e.intermediate_name.trim().to_owned());
            ime_nodes
                .entry(ime_id.clone())
                .or_insert_with(|| e.immediate_name.trim().to_owned());

            if seen_pairs.insert((int_id.clone(), ime_id.clone())) {
                memberships.push(RegionalMembershipSeed {
                    parent_territory_id: int_id,
                    child_territory_id: ime_id.clone(),
                    valid_from: String::from("2017-01-01"),
                    valid_to: None,
                    source_sha256: String::new(),
                });
            }
            if seen_pairs.insert((ime_id.clone(), mun_id.clone())) {
                memberships.push(RegionalMembershipSeed {
                    parent_territory_id: ime_id,
                    child_territory_id: mun_id.clone(),
                    valid_from: String::from("2017-01-01"),
                    valid_to: None,
                    source_sha256: String::new(),
                });
            }
        }

        if !memberships.is_empty() {
            // Plan A x Plan B isolation: intermediate_region and immediate_region nodes
            // MUST always be inserted with parent_id = NULL in `territories`. Their
            // analytical hierarchy lives exclusively in `territory_memberships` /
            // `territory_closure`.
            db.in_transaction(|tx| {
                for (id, name) in &int_nodes {
                    tx.execute(
                        "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at)
                         VALUES (?1, NULL, 'intermediate_region', ?2, ?3, '{}', ?4)
                         ON CONFLICT (id) DO UPDATE SET parent_id = NULL, name = excluded.name",
                        &[
                            SqlParam::from(id.as_str()),
                            SqlParam::from(name.as_str()),
                            SqlParam::from(id.strip_prefix("ter_rgi_int_").unwrap_or("")),
                            SqlParam::from(now.as_str()),
                        ],
                    )?;
                }
                for (id, name) in &ime_nodes {
                    tx.execute(
                        "INSERT INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at)
                         VALUES (?1, NULL, 'immediate_region', ?2, ?3, '{}', ?4)
                         ON CONFLICT (id) DO UPDATE SET parent_id = NULL, name = excluded.name",
                        &[
                            SqlParam::from(id.as_str()),
                            SqlParam::from(name.as_str()),
                            SqlParam::from(id.strip_prefix("ter_rgi_ime_").unwrap_or("")),
                            SqlParam::from(now.as_str()),
                        ],
                    )?;
                }
                Ok(())
            })?;

            ibge_2017_edges = upsert_regional_mesh_db(
                db,
                &RegionalMeshSeed {
                    mesh_id: String::from("ibge_2017"),
                    mesh_kind: String::from("intermediate_immediate"),
                    vintage_year: 2017,
                    valid_from: String::from("2017-01-01"),
                    valid_to: None,
                    is_exact_partition: true,
                    source_name: String::from("ibge_dt_rgi_2017"),
                },
                &memberships,
            )?;
        }
    }

    let rollup_year =
        resolve_default_rollup_year_db(db, DEFAULT_REGIONAL_ROLLUP_METRIC, valid_year)?;
    let mut rollups_computed = recompute_regional_rollups_from_leaves_db(
        db,
        DEFAULT_MACROREGION_MESH_ID,
        rollup_year,
        DEFAULT_REGIONAL_ROLLUP_METRIC,
        true,
        None,
        Some(0),
    )?
    .len();
    if ibge_2017_edges > 0 {
        rollups_computed += recompute_regional_rollups_from_leaves_db(
            db,
            "ibge_2017",
            rollup_year,
            DEFAULT_REGIONAL_ROLLUP_METRIC,
            true,
            None,
            Some(0),
        )?
        .len();
    }

    Ok(RegionalMeshSyncReport {
        macro_edges,
        ibge_2017_edges,
        rollups_computed,
    })
}

