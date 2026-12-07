//! Conector Oficial IBGE Registro Civil / SIDRA — Saúde Vital Multi-Ano com Denominadores Naturais (Eixo C).
//!
//! Fontes oficiais (100% read-only, zero dado sintético):
//! - `agregados/2609` (Nascidos Vivos registrados no ano, `variaveis/217`, 1 ano por chamada `N6[all]`)
//! - `agregados/2684` (Óbitos registrados no ano, `variaveis/223`, particionado por UF `N6[N3[{uf}]]`):
//!   - `classificacoes=260[5922]` -> Menores de 1 ano (`registro_civil_obitos_menores_1ano`)
//!   - `classificacoes=1836[99818]` -> Natureza não natural / causas externas (`registro_civil_obitos_causas_externas`)
//! - Denominador natural bruto (`registro_civil_nascidos_vivos`) + taxa derivada (`registro_civil_mortalidade_infantil_1k`),
//!   marcando `is_provisional = 1` para o ano de 2024 (safra preliminar IBGE).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use chrono::{Datelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::hash::{hash_multiple_files, sha256_hex};
use crate::common::http::{build_http_client, get_bytes_with_retry, source_cache_dir};
use crate::common::checked_scale_metric_x10000;
use crate::national::orchestrator::{BRAZIL_STATES, find_state_by_uf};

pub const SIDRA_2609_BASE: &str = "https://servicodados.ibge.gov.br/api/v3/agregados/2609/periodos";
pub const SIDRA_2684_BASE: &str = "https://servicodados.ibge.gov.br/api/v3/agregados/2684/periodos";
pub const DEFAULT_REGISTRO_CIVIL_YEARS: &[i64] = &[2019, 2020, 2021, 2022, 2023, 2024];
/// Denominador mínimo de nascidos vivos anuais para emitir taxa pontual estável (`TMI / 1k NV`, DEC-062).
pub const MIN_BIRTHS_FOR_STABLE_TMI: f64 = 100.0;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistroCivilBatchReport {
    pub status: String,
    pub years_requested: Vec<i64>,
    pub uf_filter: Option<String>,
    pub municipalities_updated: usize,
    pub indicators_upserted: usize,
    pub payload_sha256: Option<String>,
    pub detail: String,
}

/// Converte valor SIDRA preservando zero estrutural (`"-"`) em contagens absolutas.
///
/// No SIDRA/IBGE, `"-"` representa zero absoluto (nenhum evento registrado),
/// enquanto `".."`, `"..."` e `"X"` indicam dado inexistente, não aplicável ou sigiloso (`None`).
fn parse_sidra_count_value(raw: &Value) -> Option<f64> {
    match raw {
        Value::Number(n) => n.as_f64().filter(|v| v.is_finite() && *v >= 0.0),
        Value::String(s) => {
            let t = s.trim();
            if t == "-" {
                return Some(0.0);
            }
            if t.is_empty() || matches!(t, ".." | "..." | "X" | "x") {
                return None;
            }
            t.replace(',', ".")
                .parse::<f64>()
                .ok()
                .filter(|v| v.is_finite() && *v >= 0.0)
        }
        _ => None,
    }
}

/// Faz parsing de resposta SIDRA v3 (`agregados/{id}/periodos/.../variaveis/...`) retornando
/// mapa `(ibge7, year) -> value`.
pub(crate) fn parse_sidra_series_by_mun_year(
    raw_bytes: &[u8],
) -> Result<HashMap<(String, i64), f64>, String> {
    let val: Value =
        serde_json::from_slice(raw_bytes).map_err(|e| format!("JSON SIDRA inválido: {e}"))?;
    let Some(arr) = val.as_array() else {
        return Ok(HashMap::new());
    };
    let mut out = HashMap::new();
    for var_obj in arr {
        let Some(resultados) = var_obj.get("resultados").and_then(Value::as_array) else {
            continue;
        };
        for res in resultados {
            let Some(series) = res.get("series").and_then(Value::as_array) else {
                continue;
            };
            for s in series {
                let Some(ibge) = s
                    .pointer("/localidade/id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|id| id.len() == 7 && id.bytes().all(|b| b.is_ascii_digit()))
                else {
                    continue;
                };
                let Some(serie_obj) = s.get("serie").and_then(Value::as_object) else {
                    continue;
                };
                for (yr_str, val_json) in serie_obj {
                    let Ok(yr) = yr_str.trim().parse::<i64>() else {
                        continue;
                    };
                    if let Some(v) = parse_sidra_count_value(val_json) {
                        out.insert((ibge.to_owned(), yr), v);
                    }
                }
            }
        }
    }
    Ok(out)
}

async fn fetch_or_cache_sidra_json(
    client: Option<&reqwest::Client>,
    cache_path: &Path,
    url: &str,
    online: bool,
) -> Option<Vec<u8>> {
    if cache_path.is_file()
        && let Ok(bytes) = std::fs::read(cache_path)
        && !bytes.is_empty()
        && serde_json::from_slice::<Value>(&bytes).is_ok()
    {
        return Some(bytes);
    }
    if !online {
        return None;
    }
    let c = client?;
    let (status, bytes) = get_bytes_with_retry(c, url, &[], 2).await.ok()?;
    if !(200..300).contains(&status) || bytes.is_empty() {
        return None;
    }
    if serde_json::from_slice::<Value>(&bytes).is_err() {
        return None;
    }
    if let Some(parent) = cache_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let tmp_path = cache_path.with_extension("json.part");
    if std::fs::write(&tmp_path, &bytes).is_ok() {
        let _ = std::fs::rename(&tmp_path, cache_path);
    }
    Some(bytes)
}

/// Sincroniza estatísticas vitais multi-ano do Registro Civil IBGE (`agregados/2609` e `2684`),
/// gravando numeradores e denominadores brutos + taxa de mortalidade infantil derivada em `territory_indicators`.
pub async fn sync_registro_civil_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    online: bool,
    uf_filter: Option<&str>,
    years: &[i64],
) -> StoreResult<RegistroCivilBatchReport> {
    db.init_schema()?;
    let target_years: Vec<i64> = if years.is_empty() {
        DEFAULT_REGISTRO_CIVIL_YEARS.to_vec()
    } else {
        years.to_vec()
    };
    let normalized_uf = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase);

    let cache_dir = source_cache_dir(raw_dir, "registro_civil");
    let client = if online { build_http_client(45).ok() } else { None };
    let mut cache_files: Vec<PathBuf> = Vec::new();

    // 1. Nascidos vivos (`agregados/2609`, 1 ano por chamada para evitar timeout em N6[all];
    //    quando `uf_filter` estiver definido, restringe a `N6[N3[{uf}]]`).
    let mut nascidos: HashMap<(String, i64), f64> = HashMap::new();
    let loc_2609 = match normalized_uf.as_deref().and_then(find_state_by_uf) {
        Some(st) => format!("N6[N3[{}]]", st.ibge_code),
        None => String::from("N6[all]"),
    };
    let uf_tag = normalized_uf.as_deref().unwrap_or("BR");

    for &yr in &target_years {
        let url = format!("{SIDRA_2609_BASE}/{yr}/variaveis/217?localidades={loc_2609}");
        let cp = cache_dir.join(format!("sidra_2609_{yr}_{uf_tag}.json"));
        if let Some(bytes) = fetch_or_cache_sidra_json(client.as_ref(), &cp, &url, online).await {
            cache_files.push(cp);
            if let Ok(parsed) = parse_sidra_series_by_mun_year(&bytes) {
                nascidos.extend(parsed);
            }
        }
    }

    // 2. Óbitos (<1 ano e causas externas `agregados/2684`), particionados por UF `N6[N3[{uf}]]` e 1 ano por chamada
    let mut obitos_inf: HashMap<(String, i64), f64> = HashMap::new();
    let mut obitos_ext: HashMap<(String, i64), f64> = HashMap::new();
    let states: Vec<_> = match normalized_uf.as_deref() {
        Some(uf) => BRAZIL_STATES.iter().filter(|s| s.uf == uf).collect(),
        None => BRAZIL_STATES.iter().collect(),
    };
    let years_joined = target_years
        .iter()
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join("-");

    for st in states {
        let specs = [
            ("inf", "260[5922]", &mut obitos_inf),
            ("ext", "1836[99818]", &mut obitos_ext),
        ];
        for (kind, classif, target_map) in specs {
            // Se houver cache consolidado local (ex.: fixture de teste), usa-o diretamente.
            let cp_multi = cache_dir.join(format!("sidra_2684_{kind}_{}_{years_joined}.json", st.uf));
            if cp_multi.is_file()
                && let Some(bytes) = fetch_or_cache_sidra_json(None, &cp_multi, "", false).await
            {
                cache_files.push(cp_multi);
                if let Ok(parsed) = parse_sidra_series_by_mun_year(&bytes) {
                    target_map.extend(parsed);
                }
                continue;
            }
            for &yr in &target_years {
                let cp_yr = cache_dir.join(format!("sidra_2684_{kind}_{yr}_{}.json", st.uf));
                let url_yr = format!(
                    "{SIDRA_2684_BASE}/{yr}/variaveis/223?localidades=N6[N3[{}]]&classificacoes={classif}",
                    st.ibge_code
                );
                if let Some(bytes) =
                    fetch_or_cache_sidra_json(client.as_ref(), &cp_yr, &url_yr, online).await
                {
                    cache_files.push(cp_yr);
                    if let Ok(parsed) = parse_sidra_series_by_mun_year(&bytes) {
                        target_map.extend(parsed);
                    }
                }
            }
        }
    }

    if nascidos.is_empty() && obitos_inf.is_empty() && obitos_ext.is_empty() {
        return Ok(RegistroCivilBatchReport {
            status: String::from("source_unavailable"),
            years_requested: target_years,
            uf_filter: normalized_uf,
            municipalities_updated: 0,
            indicators_upserted: 0,
            payload_sha256: None,
            detail: String::from(
                "IBGE SIDRA 2609/2684 indisponível ou sem cache local em modo offline.",
            ),
        });
    }

    let payload_sha256 = if cache_files.is_empty() {
        sha256_hex(b"REGISTRO_CIVIL_EMPTY")
    } else {
        hash_multiple_files(&cache_files)?
    };

    let uf_parent = normalized_uf.as_deref().map(|u| format!("br-{}", u.to_lowercase()));
    let mun_rows = if let Some(ref pid) = uf_parent {
        db.query_rows(
            "SELECT id, ibge_code FROM territories
             WHERE level = 'municipality' AND ibge_code IS NOT NULL AND parent_id = ?1",
            &[SqlParam::from(pid)],
        )?
    } else {
        db.query_rows(
            "SELECT id, ibge_code FROM territories
             WHERE level = 'municipality' AND ibge_code IS NOT NULL",
            &[],
        )?
    };
    let mun_by_ibge: HashMap<String, String> = mun_rows
        .into_iter()
        .filter_map(|r| Some((r.get_string(1).ok()?, r.get_string(0).ok()?)))
        .collect();

    let (municipalities_updated, indicators_upserted) = persist_registro_civil_db(
        db,
        &mun_by_ibge,
        &nascidos,
        &obitos_inf,
        &obitos_ext,
        &payload_sha256,
    )?;

    Ok(RegistroCivilBatchReport {
        status: String::from("ingested"),
        years_requested: target_years,
        uf_filter: normalized_uf,
        municipalities_updated,
        indicators_upserted,
        payload_sha256: Some(payload_sha256),
        detail: format!(
            "Registro Civil IBGE (2609/2684): {indicators_upserted} indicadores em {municipalities_updated} municípios."
        ),
    })
}

pub(crate) fn persist_registro_civil_db(
    db: &CivicSqlDb,
    mun_by_ibge: &HashMap<String, String>,
    nascidos: &HashMap<(String, i64), f64>,
    obitos_inf: &HashMap<(String, i64), f64>,
    obitos_ext: &HashMap<(String, i64), f64>,
    payload_sha256: &str,
) -> StoreResult<(usize, usize)> {
    let mut all_keys: BTreeSet<(String, i64)> = BTreeSet::new();
    all_keys.extend(nascidos.keys().cloned());
    all_keys.extend(obitos_inf.keys().cloned());
    all_keys.extend(obitos_ext.keys().cloned());

    let now = utc_now_iso();
    let src_name = "IBGE Registro Civil / SIDRA (2609 & 2684)";
    let src_url = "https://servicodados.ibge.gov.br/api/v3/agregados/2609";
    let ind_sql = "INSERT INTO territory_indicators (
            territory_id, metric_key, metric_value_x10000, unit, reference_year,
            source_name, source_url, is_provisional, reference_period, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
            metric_value_x10000 = EXCLUDED.metric_value_x10000,
            source_url = EXCLUDED.source_url,
            is_provisional = EXCLUDED.is_provisional,
            reference_period = EXCLUDED.reference_period,
            updated_at = EXCLUDED.updated_at";

    let mut touched: HashMap<String, (usize, i64, bool, Vec<i64>)> = HashMap::new();
    let mut indicators_upserted = 0_usize;
    let max_yr_observed = all_keys.iter().map(|(_, yr)| *yr).max().unwrap_or(0);
    let current_year = i64::from(Utc::now().year());
    let target_tids: HashSet<&str> = mun_by_ibge.values().map(String::as_str).collect();

    db.in_transaction(|tx| {
        for (ibge7, yr) in &all_keys {
            let Some(tid) = mun_by_ibge.get(ibge7) else {
                continue;
            };
            let is_prov = *yr >= max_yr_observed && max_yr_observed >= current_year - 2;
            let ref_period = yr.to_string();
            let mut local_cnt = 0_usize;
            let mut low_stability = false;

            let nv = nascidos.get(&(ibge7.clone(), *yr)).copied();
            let oi = obitos_inf.get(&(ibge7.clone(), *yr)).copied();
            let oe = obitos_ext.get(&(ibge7.clone(), *yr)).copied();

            let mut pairs: Vec<(&str, f64, &str)> = Vec::with_capacity(4);
            if let Some(v) = nv {
                pairs.push(("registro_civil_nascidos_vivos", v, "nascimentos"));
            }
            if let Some(v) = oi {
                pairs.push(("registro_civil_obitos_menores_1ano", v, "obitos"));
            }
            if let Some(v) = oe {
                pairs.push(("registro_civil_obitos_causas_externas", v, "obitos"));
            }
            if let (Some(deaths), Some(births)) = (oi, nv) {
                if births >= MIN_BIRTHS_FOR_STABLE_TMI {
                    pairs.push((
                        "registro_civil_mortalidade_infantil_1k",
                        (deaths / births) * 1000.0,
                        "por_mil_nascidos_vivos",
                    ));
                } else if births > 0.0 {
                    low_stability = true;
                }
            }

            for (key, val, unit) in pairs {
                let Some(scaled) = checked_scale_metric_x10000(val) else {
                    continue;
                };
                tx.execute(
                    ind_sql,
                    &[
                        SqlParam::from(tid),
                        SqlParam::from(key),
                        SqlParam::Int(scaled),
                        SqlParam::from(unit),
                        SqlParam::Int(*yr),
                        SqlParam::from(src_name),
                        SqlParam::from(src_url),
                        SqlParam::Int(if is_prov { 1 } else { 0 }),
                        SqlParam::from(&ref_period),
                        SqlParam::from(&now),
                    ],
                )?;
                indicators_upserted += 1;
                local_cnt += 1;
            }

            if local_cnt > 0 {
                let entry = touched
                    .entry(tid.clone())
                    .or_insert_with(|| (0, *yr, is_prov, Vec::new()));
                entry.0 += local_cnt;
                if *yr >= entry.1 {
                    entry.1 = *yr;
                    entry.2 = is_prov;
                }
                if low_stability {
                    entry.3.push(*yr);
                }
            }
        }

        for (tid, (cnt, max_yr, is_prov, low_stab_yrs)) in &touched {
            let ref_p = max_yr.to_string();
            let meta = ProvenanceMeta {
                source_total_records: Some(*cnt as i64),
                is_truncated: false,
                reference_period: Some(&ref_p),
                is_provisional: *is_prov,
                budget_basis: None,
            };
            let detail = if low_stab_yrs.is_empty() {
                format!(
                    "{cnt} indicadores vitais (nascidos vivos, óbitos <1 ano, causas externas e TMI/1k) ingeridos."
                )
            } else {
                format!(
                    "{cnt} indicadores vitais ingeridos; low_stability_denominator (nascidos_vivos < 100 em {:?}: TMI/1k omitida preservando numerador/denominador brutos).",
                    low_stab_yrs
                )
            };
            upsert_data_provenance_with_meta_db(
                tx,
                tid,
                "C",
                "ibge_registro_civil_vital",
                src_name,
                "ingested",
                Some(*max_yr),
                *cnt as i64,
                Some(src_url),
                Some(payload_sha256),
                &detail,
                &now,
                &meta,
            )?;
        }

        // Cruzamento captura-recaptura vital (Registro Civil × SINASC, DEC-082):
        // verifica cobertura do Registro Civil frente a `sinasc_nascidos_vivos > 0` para o mesmo `(territory_id, reference_year)`.
        let cov_rows = tx.query_rows(
            "SELECT rc.territory_id,
                    rc.reference_year,
                    rc.metric_value_x10000,
                    MAX(sinasc.metric_value_x10000),
                    rc.is_provisional
             FROM territory_indicators rc
             JOIN territory_indicators sinasc
               ON sinasc.territory_id = rc.territory_id
              AND sinasc.reference_year = rc.reference_year
             WHERE rc.metric_key = 'registro_civil_nascidos_vivos'
               AND rc.source_name = ?1
               AND rc.metric_value_x10000 >= 0
               AND sinasc.metric_key = 'sinasc_nascidos_vivos'
               AND sinasc.metric_value_x10000 > 0
             GROUP BY rc.territory_id, rc.reference_year, rc.metric_value_x10000, rc.is_provisional",
            &[SqlParam::from(src_name)],
        )?;
        for r in cov_rows {
            let tid = r.get_string(0)?;
            if !target_tids.contains(tid.as_str()) {
                continue;
            }
            let yr = r.get_i64(1)?;
            let rc_x10000 = r.get_i64(2)?;
            let sinasc_x10000 = r.get_i64(3)?;
            let rc_is_prov = r.get_i64(4)?;
            if sinasc_x10000 <= 0 {
                continue;
            }
            let cobertura_pct = (rc_x10000 as f64 / sinasc_x10000 as f64) * 100.0;
            if let Some(scaled) = checked_scale_metric_x10000(cobertura_pct) {
                let ref_period = yr.to_string();
                tx.execute(
                    ind_sql,
                    &[
                        SqlParam::from(&tid),
                        SqlParam::from("registro_civil_cobertura_nascidos_pct"),
                        SqlParam::Int(scaled),
                        SqlParam::from("%"),
                        SqlParam::Int(yr),
                        SqlParam::from(src_name),
                        SqlParam::from(src_url),
                        SqlParam::Int(rc_is_prov),
                        SqlParam::from(&ref_period),
                        SqlParam::from(&now),
                    ],
                )?;
                indicators_upserted += 1;
            }
        }
        Ok(())
    })?;

    Ok((touched.len(), indicators_upserted))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn registro_civil_parses_sidra_2609_2684_and_computes_rate_and_provisional() {
        let tmp = std::env::temp_dir().join(format!("capiba-regcivil-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let raw_dir = tmp.join("raw");
        let cache_dir = raw_dir.join("registro_civil");
        std::fs::create_dir_all(&cache_dir).expect("mkdir cache");
        let db_path = tmp.join("test.db");
        let stat_path = tmp.join("static");
        crate::run_offline_fixture(&db_path, &stat_path).expect("seed fixture");

        // Cache SIDRA 2609 para 2023 e 2024 (PE)
        let j2609_23 = r#"[{"id":"217","resultados":[{"series":[{"localidade":{"id":"2611606"},"serie":{"2023":"16000"}}]}]}]"#;
        let j2609_24 = r#"[{"id":"217","resultados":[{"series":[{"localidade":{"id":"2611606"},"serie":{"2024":"16125"}}]}]}]"#;
        std::fs::write(cache_dir.join("sidra_2609_2023_PE.json"), j2609_23).unwrap();
        std::fs::write(cache_dir.join("sidra_2609_2024_PE.json"), j2609_24).unwrap();

        // Cache SIDRA 2684 para 2023-2024 (PE)
        let j2684_inf = r#"[{"id":"223","resultados":[{"series":[{"localidade":{"id":"2611606"},"serie":{"2023":"160","2024":"161"}}]}]}]"#;
        let j2684_ext = r#"[{"id":"223","resultados":[{"series":[{"localidade":{"id":"2611606"},"serie":{"2023":"950","2024":"910"}}]}]}]"#;
        std::fs::write(cache_dir.join("sidra_2684_inf_PE_2023-2024.json"), j2684_inf).unwrap();
        std::fs::write(cache_dir.join("sidra_2684_ext_PE_2023-2024.json"), j2684_ext).unwrap();

        let db = CivicSqlDb::open_sqlite(&db_path).expect("open db");
        let rep = sync_registro_civil_db(&db, &raw_dir, false, Some("PE"), &[2023, 2024])
            .await
            .expect("sync registro civil");

        assert_eq!(rep.status, "ingested");
        assert_eq!(rep.municipalities_updated, 1);
        assert_eq!(rep.indicators_upserted, 8); // 4 metrics * 2 years

        let r23 = db
            .query_opt(
                "SELECT metric_value_x10000, is_provisional FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 'registro_civil_mortalidade_infantil_1k' AND reference_year = 2023",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(r23.get_i64(0).unwrap(), 100_000); // (160/16000)*1000 = 10.0 * 10000
        assert_eq!(r23.get_i64(1).unwrap(), 0);

        let r24 = db
            .query_opt(
                "SELECT metric_value_x10000, is_provisional FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 'registro_civil_nascidos_vivos' AND reference_year = 2024",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(r24.get_i64(0).unwrap(), 161_250_000);
        assert_eq!(r24.get_i64(1).unwrap(), 1);

        let prov = db
            .query_opt(
                "SELECT status, is_provisional FROM territory_data_provenance
                 WHERE territory_id = 'br-pe-recife' AND source_code = 'ibge_registro_civil_vital'",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(prov.get_string(0).unwrap(), "ingested");
        assert_eq!(prov.get_i64(1).unwrap(), 1);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn registro_civil_guards_small_denominator_and_dynamic_provisional() {
        let tmp = std::env::temp_dir().join(format!("capiba-regcivil-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let raw_dir = tmp.join("raw");
        let cache_dir = raw_dir.join("registro_civil");
        std::fs::create_dir_all(&cache_dir).expect("mkdir cache");
        let db_path = tmp.join("test.db");
        let stat_path = tmp.join("static");
        crate::run_offline_fixture(&db_path, &stat_path).expect("seed fixture");

        // Ano fechado antigo (2020) e pequeno denominador (45 nascidos < 100)
        let j2609_20 = r#"[{"id":"217","resultados":[{"series":[{"localidade":{"id":"2611606"},"serie":{"2020":"45"}}]}]}]"#;
        std::fs::write(cache_dir.join("sidra_2609_2020_PE.json"), j2609_20).unwrap();
        let j2684_inf = r#"[{"id":"223","resultados":[{"series":[{"localidade":{"id":"2611606"},"serie":{"2020":"1"}}]}]}]"#;
        std::fs::write(cache_dir.join("sidra_2684_inf_PE_2020.json"), j2684_inf).unwrap();

        let db = CivicSqlDb::open_sqlite(&db_path).expect("open db");
        let rep = sync_registro_civil_db(&db, &raw_dir, false, Some("PE"), &[2020])
            .await
            .expect("sync");
        assert_eq!(rep.indicators_upserted, 2); // nascidos_vivos + obitos_menores_1ano (sem TMI/1k)

        let tmi = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 'registro_civil_mortalidade_infantil_1k' AND reference_year = 2020",
                &[],
            )
            .unwrap();
        assert!(tmi.is_none());

        let nv = db
            .query_opt(
                "SELECT metric_value_x10000, is_provisional FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 'registro_civil_nascidos_vivos' AND reference_year = 2020",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(nv.get_i64(0).unwrap(), 450_000);
        assert_eq!(nv.get_i64(1).unwrap(), 0); // 2020 < Utc::now().year() - 2

        let prov = db
            .query_opt(
                "SELECT is_provisional, detail FROM territory_data_provenance
                 WHERE territory_id = 'br-pe-recife' AND source_code = 'ibge_registro_civil_vital'",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(prov.get_i64(0).unwrap(), 0);
        assert!(prov.get_string(1).unwrap().contains("low_stability_denominator"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn registro_civil_computes_coverage_vs_sinasc_nascidos_vivos() {
        let tmp = std::env::temp_dir().join(format!("capiba-regcivil-cov-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let raw_dir = tmp.join("raw");
        let cache_dir = raw_dir.join("registro_civil");
        std::fs::create_dir_all(&cache_dir).expect("mkdir cache");
        let db_path = tmp.join("test.db");
        let stat_path = tmp.join("static");
        crate::run_offline_fixture(&db_path, &stat_path).expect("seed fixture");

        let db = CivicSqlDb::open_sqlite(&db_path).expect("open db");
        // Seed sinasc_nascidos_vivos > 0 em 2023 (20000) e == 0 em 2022 (guarda > 0)
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territory_indicators (
                    territory_id, metric_key, metric_value_x10000, unit, reference_year,
                    source_name, source_url, updated_at
                 ) VALUES
                    ('br-pe-recife', 'sinasc_nascidos_vivos', 200000000, 'nascidos_vivos', 2023, 'DataSUS SINASC', 'https://datasus.gov.br', '2026-01-01T00:00:00Z'),
                    ('br-pe-recife', 'sinasc_nascidos_vivos', 0, 'nascidos_vivos', 2022, 'DataSUS SINASC', 'https://datasus.gov.br', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed sinasc");

        let j2609_22 = r#"[{"id":"217","resultados":[{"series":[{"localidade":{"id":"2611606"},"serie":{"2022":"15000"}}]}]}]"#;
        let j2609_23 = r#"[{"id":"217","resultados":[{"series":[{"localidade":{"id":"2611606"},"serie":{"2023":"16000"}}]}]}]"#;
        std::fs::write(cache_dir.join("sidra_2609_2022_PE.json"), j2609_22).unwrap();
        std::fs::write(cache_dir.join("sidra_2609_2023_PE.json"), j2609_23).unwrap();

        let rep = sync_registro_civil_db(&db, &raw_dir, false, Some("PE"), &[2022, 2023])
            .await
            .expect("sync");
        assert_eq!(rep.status, "ingested");
        // 2 anos * registro_civil_nascidos_vivos + 1 cobertura (2023)
        assert_eq!(rep.indicators_upserted, 3);

        let cov_23 = db
            .query_opt(
                "SELECT metric_value_x10000, unit FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 'registro_civil_cobertura_nascidos_pct' AND reference_year = 2023",
                &[],
            )
            .unwrap()
            .expect("cov 2023");
        // (16000 / 20000) * 100 = 80.0% -> 800_000
        assert_eq!(cov_23.get_i64(0).unwrap(), 800_000);
        assert_eq!(cov_23.get_string(1).unwrap(), "%");

        let cov_22 = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 'registro_civil_cobertura_nascidos_pct' AND reference_year = 2022",
                &[],
            )
            .unwrap();
        assert!(cov_22.is_none());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn registro_civil_skips_non_finite_values_with_checked_scale() {
        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                        ('br-pe', 'br', 'state', 'Pernambuco', '26', '2026-01-01T00:00:00Z'),
                        ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let mut mun_by_ibge = HashMap::new();
        mun_by_ibge.insert(String::from("2611606"), String::from("br-pe-recife"));
        let mut nascidos = HashMap::new();
        nascidos.insert((String::from("2611606"), 2023), f64::NAN);
        nascidos.insert((String::from("2611606"), 2022), 1500.0);
        let (_, upserted) = persist_registro_civil_db(
            &db,
            &mun_by_ibge,
            &nascidos,
            &HashMap::new(),
            &HashMap::new(),
            "sha-checked",
        )
        .expect("persist");
        assert_eq!(upserted, 1);
    }

    #[test]
    fn parse_sidra_count_maps_dash_to_zero_and_keeps_missing_markers_none() {
        assert_eq!(parse_sidra_count_value(&Value::String("-".into())), Some(0.0));
        assert_eq!(parse_sidra_count_value(&Value::String("..".into())), None);
        assert_eq!(parse_sidra_count_value(&Value::String("...".into())), None);
        assert_eq!(parse_sidra_count_value(&Value::String("X".into())), None);
        assert_eq!(parse_sidra_count_value(&Value::String("12".into())), Some(12.0));
    }
}
