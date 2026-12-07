#![forbid(unsafe_code)]

//! IBGE SIDRA connectors for collective housing, agricultural crop loss, and 2017 agrochemicals (Zero-PII):
//! 1. Table `9856` (Census 2022) — Collective and improvised households/residents
//! 2. Table `5457` (PAM 2023-2025) — Planted vs harvested area and physical crop loss
//! 3. Table `6852` (Agro Census 2017) — Pesticide usage and technical orientation (resumable 50-mun chunks)

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::checked_scale_metric_x10000;
use crate::common::csv::digits_only;
use crate::common::hash::{hash_multiple_files, sha256_file};
use crate::common::http::{build_http_client, get_bytes_with_retry, source_cache_dir};

pub const SIDRA_9856_URL: &str = "https://servicodados.ibge.gov.br/api/v3/agregados/9856/periodos/2022/variaveis/162|10114?localidades=N6[all]&classificacao=3[59993,488,178]|2661[32776]";
pub const SIDRA_5457_URL: &str = "https://servicodados.ibge.gov.br/api/v3/agregados/5457/periodos/2023|2024|2025/variaveis/8331|216?localidades=N6[all]&classificacao=782[0]";
pub const SIDRA_6852_URL: &str = "https://servicodados.ibge.gov.br/api/v3/agregados/6852/periodos/2017/variaveis/183?localidades=N6[all]&classificacao=829[46302]|12521[46556,111611]|12567[41151,113111]|837[46544]|12603[45927]|220[110085]";
const SIDRA_6852_BATCH_SIZE: usize = 50;

const SRC_COLETIVOS_CODE: &str = "ibge_censo2022_domicilios_coletivos";
const SRC_COLETIVOS_NAME: &str =
    "IBGE Censo Demográfico 2022 — Domicílios Coletivos e Improvisados (SIDRA 9856)";
const SRC_PAM_CODE: &str = "ibge_pam_perda_agricola";
const SRC_PAM_NAME: &str =
    "IBGE Produção Agrícola Municipal — PAM Área Plantada × Colhida (SIDRA 5457)";
const SRC_AGRO_CODE: &str = "ibge_censo_agro2017_agrotoxicos";
const SRC_AGRO_NAME: &str =
    "IBGE Censo Agropecuário 2017 — Uso de Agrotóxicos e Orientação Técnica (SIDRA 6852)";

const INDICATOR_UPSERT_SQL: &str = "INSERT INTO territory_indicators (
        territory_id, metric_key, metric_value_x10000, unit, reference_year,
        source_name, source_url, is_provisional, reference_period, updated_at
     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
     ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
        metric_value_x10000 = EXCLUDED.metric_value_x10000,
        unit = EXCLUDED.unit,
        source_url = EXCLUDED.source_url,
        is_provisional = EXCLUDED.is_provisional,
        reference_period = EXCLUDED.reference_period,
        updated_at = EXCLUDED.updated_at";

#[derive(Debug, Clone, Copy, PartialEq)]
enum SidraCell {
    Value(f64),
    Inapplicable,
    Missing,
}

fn parse_sidra_count_cell(raw: Option<&Value>) -> SidraCell {
    match raw {
        Some(Value::Number(n)) => n
            .as_f64()
            .filter(|v| v.is_finite() && *v >= 0.0)
            .map_or(SidraCell::Missing, SidraCell::Value),
        Some(Value::String(s)) => {
            let t = s.trim();
            if t == "-" {
                SidraCell::Value(0.0)
            } else if t == ".." || t == "..." {
                SidraCell::Inapplicable
            } else if t.is_empty() || t.eq_ignore_ascii_case("x") {
                SidraCell::Missing
            } else {
                t.replace(',', ".")
                    .parse::<f64>()
                    .ok()
                    .filter(|v| v.is_finite() && *v >= 0.0)
                    .map_or(SidraCell::Missing, SidraCell::Value)
            }
        }
        _ => SidraCell::Missing,
    }
}

fn class_cat_id<'a>(res: &'a Value, class_id: &str) -> Option<&'a str> {
    let cls = res.get("classificacoes").and_then(Value::as_array)?;
    cls.iter().find_map(|c| {
        if c.get("id").and_then(Value::as_str) == Some(class_id) {
            c.get("categoria")
                .and_then(Value::as_object)
                .and_then(|m| m.keys().next().map(String::as_str))
        } else {
            None
        }
    })
}

#[derive(Debug, Default, Clone)]
pub(crate) struct SidraColetivosAgg {
    pub domicilios_coletivos: Option<f64>,
    pub moradores_coletivos: Option<f64>,
    pub domicilios_improvisados: Option<f64>,
    pub moradores_improvisados: Option<f64>,
}

pub(crate) fn parse_sidra_9856_payload(
    raw_bytes: &[u8],
) -> Result<BTreeMap<String, SidraColetivosAgg>, String> {
    let arr = serde_json::from_slice::<Value>(raw_bytes)
        .map_err(|e| format!("JSON inválido SIDRA 9856: {e}"))?;
    let Some(vars) = arr.as_array() else {
        return Ok(BTreeMap::new());
    };
    let mut out: BTreeMap<String, SidraColetivosAgg> = BTreeMap::new();
    for var_obj in vars {
        let var_id = var_obj.get("id").and_then(Value::as_str).unwrap_or("");
        let Some(resultados) = var_obj.get("resultados").and_then(Value::as_array) else {
            continue;
        };
        for r in resultados {
            let Some(especie) = class_cat_id(r, "3") else {
                continue;
            };
            if !matches!(especie, "178" | "488") {
                continue;
            }
            let Some(series) = r.get("series").and_then(Value::as_array) else {
                continue;
            };
            for s in series {
                let Some(ibge7) = s
                    .pointer("/localidade/id")
                    .and_then(Value::as_str)
                    .map(digits_only)
                    .filter(|d| d.len() == 7)
                else {
                    continue;
                };
                if let SidraCell::Value(val) = parse_sidra_count_cell(s.pointer("/serie/2022")) {
                    let e = out.entry(ibge7).or_default();
                    match (var_id, especie) {
                        ("162", "178") => e.domicilios_coletivos = Some(val),
                        ("10114", "178") => e.moradores_coletivos = Some(val),
                        ("162", "488") => e.domicilios_improvisados = Some(val),
                        ("10114", "488") => e.moradores_improvisados = Some(val),
                        _ => {}
                    }
                }
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Default, Clone)]
pub(crate) struct SidraPamYearAgg {
    pub area_plantada_ha: Option<f64>,
    pub area_colhida_ha: Option<f64>,
    pub saw_inapplicable: bool,
}

pub(crate) fn parse_sidra_5457_payload(
    raw_bytes: &[u8],
) -> Result<BTreeMap<(String, i64), SidraPamYearAgg>, String> {
    let arr = serde_json::from_slice::<Value>(raw_bytes)
        .map_err(|e| format!("JSON inválido SIDRA 5457: {e}"))?;
    let Some(vars) = arr.as_array() else {
        return Ok(BTreeMap::new());
    };
    let mut out: BTreeMap<(String, i64), SidraPamYearAgg> = BTreeMap::new();
    for var_obj in vars {
        let var_id = var_obj.get("id").and_then(Value::as_str).unwrap_or("");
        let Some(resultados) = var_obj.get("resultados").and_then(Value::as_array) else {
            continue;
        };
        for r in resultados {
            if class_cat_id(r, "782") != Some("0") {
                continue;
            }
            let Some(series) = r.get("series").and_then(Value::as_array) else {
                continue;
            };
            for s in series {
                let Some(ibge7) = s
                    .pointer("/localidade/id")
                    .and_then(Value::as_str)
                    .map(digits_only)
                    .filter(|d| d.len() == 7)
                else {
                    continue;
                };
                let Some(serie_obj) = s.get("serie").and_then(Value::as_object) else {
                    continue;
                };
                for (yr_str, cell_val) in serie_obj {
                    let Ok(yr) = yr_str.trim().parse::<i64>() else {
                        continue;
                    };
                    let e = out.entry((ibge7.clone(), yr)).or_default();
                    match parse_sidra_count_cell(Some(cell_val)) {
                        SidraCell::Value(v) => match var_id {
                            "8331" => e.area_plantada_ha = Some(v),
                            "216" => e.area_colhida_ha = Some(v),
                            _ => {}
                        },
                        SidraCell::Inapplicable => e.saw_inapplicable = true,
                        SidraCell::Missing => {}
                    }
                }
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Default, Clone)]
pub(crate) struct SidraAgro2017Agg {
    pub estab_total: Option<f64>,
    pub estab_agrotoxicos: Option<f64>,
    pub estab_orientacao: Option<f64>,
    pub estab_agrotoxicos_orientacao: Option<f64>,
    pub saw_inapplicable: bool,
}

pub(crate) fn parse_sidra_6852_payload(
    raw_bytes: &[u8],
) -> Result<BTreeMap<String, SidraAgro2017Agg>, String> {
    let arr = serde_json::from_slice::<Value>(raw_bytes)
        .map_err(|e| format!("JSON inválido SIDRA 6852: {e}"))?;
    let Some(resultados) = arr.pointer("/0/resultados").and_then(Value::as_array) else {
        return Ok(BTreeMap::new());
    };
    let mut out: BTreeMap<String, SidraAgro2017Agg> = BTreeMap::new();
    for r in resultados {
        let Some(cat_agro) = class_cat_id(r, "12521") else {
            continue;
        };
        let Some(cat_ori) = class_cat_id(r, "12567") else {
            continue;
        };
        let Some(series) = r.get("series").and_then(Value::as_array) else {
            continue;
        };
        for s in series {
            let Some(ibge7) = s
                .pointer("/localidade/id")
                .and_then(Value::as_str)
                .map(digits_only)
                .filter(|d| d.len() == 7)
            else {
                continue;
            };
            let e = out.entry(ibge7).or_default();
            match parse_sidra_count_cell(s.pointer("/serie/2017")) {
                SidraCell::Value(v) => match (cat_agro, cat_ori) {
                    ("46556", "41151") => e.estab_total = Some(v),
                    ("111611", "41151") => e.estab_agrotoxicos = Some(v),
                    ("46556", "113111") => e.estab_orientacao = Some(v),
                    ("111611", "113111") => e.estab_agrotoxicos_orientacao = Some(v),
                    _ => {}
                },
                SidraCell::Inapplicable => {
                    if cat_agro == "46556" && cat_ori == "41151" {
                        e.saw_inapplicable = true;
                    }
                }
                SidraCell::Missing => {}
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct SidraTableReport {
    pub source_code: String,
    pub status: String,
    pub payload_sha256: Option<String>,
    pub municipalities_ingested: usize,
    pub municipalities_measured_zero: usize,
    pub municipalities_inapplicable: usize,
    pub indicators_upserted: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IbgeSidra7bSyncReport {
    pub status: String,
    pub tables: Vec<SidraTableReport>,
    pub total_indicators_upserted: usize,
}

fn load_mun_map(db: &CivicSqlDb, uf_filter: Option<&str>) -> StoreResult<HashMap<String, String>> {
    let norm_uf = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| format!("br-{}", u.to_ascii_lowercase()));
    let rows = if let Some(ref pid) = norm_uf {
        db.query_rows(
            "SELECT id, ibge_code FROM territories WHERE level = 'municipality' AND parent_id = ?1 AND ibge_code IS NOT NULL",
            &[SqlParam::from(pid)],
        )?
    } else {
        db.query_rows(
            "SELECT id, ibge_code FROM territories WHERE level = 'municipality' AND ibge_code IS NOT NULL",
            &[],
        )?
    };
    Ok(rows
        .into_iter()
        .filter_map(|r| {
            let tid = r.get_string(0).ok()?;
            let ibge = digits_only(&r.get_string(1).ok()?);
            (ibge.len() == 7).then_some((ibge, tid))
        })
        .collect())
}

/// Atomically writes `bytes` to `dest_path` via a sibling `.part` temporary file and rename.
fn write_bytes_atomic(dest_path: &Path, bytes: &[u8]) -> StoreResult<()> {
    let tmp_name = format!(
        "{}.part.{}",
        dest_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("cache"),
        std::process::id()
    );
    let tmp_path = dest_path.with_file_name(tmp_name);
    std::fs::write(&tmp_path, bytes)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao gravar {}: {e}", tmp_path.display())))?;
    std::fs::rename(&tmp_path, dest_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        StoreError::BadRequest(format!("Erro ao salvar {}: {e}", dest_path.display()))
    })
}

async fn resolve_json_cached(
    cache_path: &Path,
    url: &str,
    online: bool,
) -> StoreResult<Option<(Vec<u8>, String)>> {
    if cache_path.is_file() && cache_path.metadata().is_ok_and(|m| m.len() > 0) {
        let bytes = std::fs::read(cache_path)
            .map_err(|e| StoreError::BadRequest(format!("Erro cache {}: {e}", cache_path.display())))?;
        let sha = sha256_file(cache_path).unwrap_or_default();
        return Ok(Some((bytes, sha)));
    }
    if !online {
        return Ok(None);
    }
    let client = build_http_client(90)
        .map_err(|e| StoreError::BadRequest(format!("Erro cliente HTTP SIDRA 7B: {e}")))?;
    let Ok((status, bytes)) = get_bytes_with_retry(&client, url, &[], 2).await else {
        return Ok(None);
    };
    if !(200..300).contains(&status) || bytes.is_empty() {
        return Ok(None);
    }
    write_bytes_atomic(cache_path, &bytes)?;
    let sha = sha256_file(cache_path).unwrap_or_default();
    Ok(Some((bytes, sha)))
}

pub(crate) fn persist_sidra_9856_db(
    db: &CivicSqlDb,
    mun_by_ibge: &HashMap<String, String>,
    data: &BTreeMap<String, SidraColetivosAgg>,
    sha: &str,
    source_url: &str,
) -> StoreResult<SidraTableReport> {
    let now = utc_now_iso();
    let mut ingested = 0_usize;
    let mut zero = 0_usize;
    let mut indicators = 0_usize;

    db.in_transaction(|tx| {
        for (ibge, tid) in mun_by_ibge {
            let Some(st) = data.get(ibge) else {
                continue;
            };
            let pairs = [
                ("censo2022_domicilios_coletivos_count", st.domicilios_coletivos, "domicilios"),
                ("censo2022_moradores_domicilios_coletivos", st.moradores_coletivos, "pessoas"),
                ("censo2022_domicilios_improvisados_count", st.domicilios_improvisados, "domicilios"),
                ("censo2022_moradores_domicilios_improvisados", st.moradores_improvisados, "pessoas"),
            ];
            let mut local_cnt = 0_i64;
            let mut sum_val = 0.0_f64;
            for (k, val_opt, unit) in pairs {
                if let Some(val) = val_opt
                    && let Some(scaled) = checked_scale_metric_x10000(val)
                {
                    sum_val += val;
                    tx.execute(
                        INDICATOR_UPSERT_SQL,
                        &[
                            SqlParam::from(tid),
                            SqlParam::from(k),
                            SqlParam::Int(scaled),
                            SqlParam::from(unit),
                            SqlParam::Int(2022),
                            SqlParam::from(SRC_COLETIVOS_NAME),
                            SqlParam::from(source_url),
                            SqlParam::Int(0),
                            SqlParam::from("2022"),
                            SqlParam::from(&now),
                        ],
                    )?;
                    local_cnt += 1;
                    indicators += 1;
                }
            }
            if local_cnt > 0 {
                let status_str = if sum_val > 0.0 {
                    ingested += 1;
                    "ingested"
                } else {
                    zero += 1;
                    "measured_zero"
                };
                let meta = ProvenanceMeta {
                    source_total_records: Some(local_cnt),
                    is_truncated: false,
                    reference_period: Some("2022"),
                    is_provisional: false,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    SRC_COLETIVOS_CODE,
                    SRC_COLETIVOS_NAME,
                    status_str,
                    Some(2022),
                    local_cnt,
                    Some(source_url),
                    Some(sha),
                    "Censo 2022 Domicilios Coletivos/Improvisados (SIDRA 9856) ingerido fora de s_vital_ppm.",
                    &now,
                    &meta,
                )?;
            }
        }
        Ok(())
    })?;

    Ok(SidraTableReport {
        source_code: String::from(SRC_COLETIVOS_CODE),
        status: String::from("ingested"),
        payload_sha256: Some(sha.to_owned()),
        municipalities_ingested: ingested,
        municipalities_measured_zero: zero,
        municipalities_inapplicable: 0,
        indicators_upserted: indicators,
    })
}

pub(crate) fn persist_sidra_5457_db(
    db: &CivicSqlDb,
    mun_by_ibge: &HashMap<String, String>,
    data: &BTreeMap<(String, i64), SidraPamYearAgg>,
    sha: &str,
    source_url: &str,
) -> StoreResult<SidraTableReport> {
    let now = utc_now_iso();
    let max_yr = data.keys().map(|(_, y)| *y).max().unwrap_or(2025);
    let mut by_ibge: HashMap<&str, Vec<(i64, &SidraPamYearAgg)>> = HashMap::new();
    for ((ibge, yr), st) in data {
        by_ibge.entry(ibge.as_str()).or_default().push((*yr, st));
    }

    let mut ingested = 0_usize;
    let mut zero = 0_usize;
    let mut inapp = 0_usize;
    let mut indicators = 0_usize;

    db.in_transaction(|tx| {
        for (ibge, tid) in mun_by_ibge {
            let Some(series) = by_ibge.get(ibge.as_str()) else {
                continue;
            };
            let mut local_cnt = 0_i64;
            let mut latest_yr = 0_i64;
            let mut has_pos = false;
            let mut saw_inapp = false;
            let mut has_prov = false;

            for (yr, st) in series {
                saw_inapp |= st.saw_inapplicable;
                if st.area_plantada_ha.is_none() && st.area_colhida_ha.is_none() {
                    continue;
                }
                latest_yr = latest_yr.max(*yr);
                let is_prov = *yr >= max_yr;
                has_prov |= is_prov;
                let yr_str = yr.to_string();

                let mut metrics: Vec<(&str, f64, &str)> = Vec::new();
                if let Some(p) = st.area_plantada_ha {
                    if p > 0.0 {
                        has_pos = true;
                    }
                    metrics.push(("pam_area_plantada_ha", p, "ha"));
                }
                if let Some(c) = st.area_colhida_ha {
                    if c > 0.0 {
                        has_pos = true;
                    }
                    metrics.push(("pam_area_colhida_ha", c, "ha"));
                }
                if let (Some(p), Some(c)) = (st.area_plantada_ha, st.area_colhida_ha)
                    && p > 0.0
                {
                    let loss_pct = ((p - c).max(0.0) / p) * 100.0;
                    metrics.push(("pam_perda_fisica_agricola_pct", loss_pct, "%"));
                }
                for (k, val, unit) in metrics {
                    if let Some(scaled) = checked_scale_metric_x10000(val) {
                        tx.execute(
                            INDICATOR_UPSERT_SQL,
                            &[
                                SqlParam::from(tid),
                                SqlParam::from(k),
                                SqlParam::Int(scaled),
                                SqlParam::from(unit),
                                SqlParam::Int(*yr),
                                SqlParam::from(SRC_PAM_NAME),
                                SqlParam::from(source_url),
                                SqlParam::Int(i64::from(is_prov)),
                                SqlParam::from(&yr_str),
                                SqlParam::from(&now),
                            ],
                        )?;
                        local_cnt += 1;
                        indicators += 1;
                    }
                }
            }

            if local_cnt > 0 {
                let status_str = if has_pos {
                    ingested += 1;
                    "ingested"
                } else {
                    zero += 1;
                    "measured_zero"
                };
                let per = latest_yr.to_string();
                let meta = ProvenanceMeta {
                    source_total_records: Some(local_cnt),
                    is_truncated: false,
                    reference_period: Some(&per),
                    is_provisional: has_prov,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "E",
                    SRC_PAM_CODE,
                    SRC_PAM_NAME,
                    status_str,
                    Some(latest_yr),
                    local_cnt,
                    Some(source_url),
                    Some(sha),
                    &format!("IBGE PAM (SIDRA 5457) até {latest_yr} (safra preliminar marcada provisória)."),
                    &now,
                    &meta,
                )?;
            } else if saw_inapp {
                inapp += 1;
                let meta = ProvenanceMeta {
                    source_total_records: Some(0),
                    is_truncated: false,
                    reference_period: None,
                    is_provisional: false,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "E",
                    SRC_PAM_CODE,
                    SRC_PAM_NAME,
                    "inapplicable",
                    None,
                    0,
                    Some(source_url),
                    Some(sha),
                    "IBGE PAM (SIDRA 5457): sem lavouras registradas (inapplicable).",
                    &now,
                    &meta,
                )?;
            }
        }
        Ok(())
    })?;

    Ok(SidraTableReport {
        source_code: String::from(SRC_PAM_CODE),
        status: String::from("ingested"),
        payload_sha256: Some(sha.to_owned()),
        municipalities_ingested: ingested,
        municipalities_measured_zero: zero,
        municipalities_inapplicable: inapp,
        indicators_upserted: indicators,
    })
}

pub(crate) fn sidra_6852_chunk_url(ibge_codes: &[&str]) -> String {
    format!(
        "https://servicodados.ibge.gov.br/api/v3/agregados/6852/periodos/2017/variaveis/183?localidades=N6[{}]&classificacao=829[46302]|12521[46556,111611]|12567[41151,113111]|837[46544]|12603[45927]|220[110085]",
        ibge_codes.join(",")
    )
}

pub(crate) fn merge_sidra_6852_into(
    acc: &mut BTreeMap<String, SidraAgro2017Agg>,
    chunk: BTreeMap<String, SidraAgro2017Agg>,
) {
    for (ibge, item) in chunk {
        let entry = acc.entry(ibge).or_default();
        entry.estab_total = entry.estab_total.or(item.estab_total);
        entry.estab_agrotoxicos = entry.estab_agrotoxicos.or(item.estab_agrotoxicos);
        entry.estab_orientacao = entry.estab_orientacao.or(item.estab_orientacao);
        entry.estab_agrotoxicos_orientacao = entry
            .estab_agrotoxicos_orientacao
            .or(item.estab_agrotoxicos_orientacao);
        entry.saw_inapplicable |= item.saw_inapplicable;
    }
}

pub(crate) fn persist_sidra_6852_db(
    db: &CivicSqlDb,
    mun_by_ibge: &HashMap<String, String>,
    data: &BTreeMap<String, SidraAgro2017Agg>,
    sha: &str,
    source_url: &str,
    is_truncated: bool,
) -> StoreResult<SidraTableReport> {
    let now = utc_now_iso();
    let mut ingested = 0_usize;
    let mut zero = 0_usize;
    let mut inapp = 0_usize;
    let mut indicators = 0_usize;

    db.in_transaction(|tx| {
        for (ibge, tid) in mun_by_ibge {
            let Some(st) = data.get(ibge) else {
                continue;
            };
            let mut metrics: Vec<(&str, f64, &str)> = Vec::new();
            if let Some(tot) = st.estab_total {
                metrics.push(("censo_agro2017_estabelecimentos_total", tot, "estabelecimentos"));
                if let Some(agr) = st.estab_agrotoxicos {
                    metrics.push(("censo_agro2017_estabelecimentos_agrotoxicos", agr, "estabelecimentos"));
                    if tot > 0.0 {
                        metrics.push(("censo_agro2017_uso_agrotoxicos_pct", (agr / tot) * 100.0, "%"));
                    }
                }
                if let Some(ori) = st.estab_orientacao {
                    metrics.push(("censo_agro2017_estabelecimentos_orientacao_tecnica", ori, "estabelecimentos"));
                    if tot > 0.0 {
                        metrics.push(("censo_agro2017_orientacao_tecnica_pct", (ori / tot) * 100.0, "%"));
                    }
                }
                if let Some(ao) = st.estab_agrotoxicos_orientacao {
                    metrics.push(("censo_agro2017_agrotoxicos_com_orientacao", ao, "estabelecimentos"));
                }
            }

            let mut local_cnt = 0_i64;
            for (k, val, unit) in metrics {
                if let Some(scaled) = checked_scale_metric_x10000(val) {
                    tx.execute(
                        INDICATOR_UPSERT_SQL,
                        &[
                            SqlParam::from(tid),
                            SqlParam::from(k),
                            SqlParam::Int(scaled),
                            SqlParam::from(unit),
                            SqlParam::Int(2017),
                            SqlParam::from(SRC_AGRO_NAME),
                            SqlParam::from(source_url),
                            SqlParam::Int(0),
                            SqlParam::from("2017"),
                            SqlParam::from(&now),
                        ],
                    )?;
                    local_cnt += 1;
                    indicators += 1;
                }
            }

            if local_cnt > 0 {
                let status_str = if st.estab_total.is_some_and(|t| t > 0.0) {
                    ingested += 1;
                    "ingested"
                } else {
                    zero += 1;
                    "measured_zero"
                };
                let meta = ProvenanceMeta {
                    source_total_records: Some(local_cnt),
                    is_truncated,
                    reference_period: Some("2017"),
                    is_provisional: false,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "E",
                    SRC_AGRO_CODE,
                    SRC_AGRO_NAME,
                    status_str,
                    Some(2017),
                    local_cnt,
                    Some(source_url),
                    Some(sha),
                    "Censo Agro 2017 (SIDRA 6852): atributo estrutural estático 2017 (sem comparação temporal com 2006).",
                    &now,
                    &meta,
                )?;
            } else if st.saw_inapplicable {
                inapp += 1;
                let meta = ProvenanceMeta {
                    source_total_records: Some(0),
                    is_truncated,
                    reference_period: Some("2017"),
                    is_provisional: false,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "E",
                    SRC_AGRO_CODE,
                    SRC_AGRO_NAME,
                    "inapplicable",
                    Some(2017),
                    0,
                    Some(source_url),
                    Some(sha),
                    "Censo Agro 2017 (SIDRA 6852): sem estabelecimentos agropecuários (inapplicable).",
                    &now,
                    &meta,
                )?;
            }
        }
        Ok(())
    })?;

    Ok(SidraTableReport {
        source_code: String::from(SRC_AGRO_CODE),
        status: if is_truncated {
            String::from("partial")
        } else {
            String::from("ingested")
        },
        payload_sha256: Some(sha.to_owned()),
        municipalities_ingested: ingested,
        municipalities_measured_zero: zero,
        municipalities_inapplicable: inapp,
        indicators_upserted: indicators,
    })
}

pub async fn sync_ibge_sidra_7b_db(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<IbgeSidra7bSyncReport> {
    sync_ibge_sidra_7b_with_raw_dir_db(db, Path::new("data/raw"), uf_filter, online).await
}

pub(crate) async fn sync_ibge_sidra_7b_with_raw_dir_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<IbgeSidra7bSyncReport> {
    db.init_schema()?;
    let mun_by_ibge = load_mun_map(db, uf_filter)?;
    let cache_dir = source_cache_dir(raw_dir, "ibge_sidra_7b");
    std::fs::create_dir_all(&cache_dir)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao criar cache SIDRA 7B: {e}")))?;

    let mut tables = Vec::new();
    let mut total_ind = 0_usize;

    if let Some((bytes, sha)) = resolve_json_cached(
        &cache_dir.join("sidra_9856_domicilios_coletivos_2022.json"),
        SIDRA_9856_URL,
        online,
    )
    .await?
    {
        let parsed = parse_sidra_9856_payload(&bytes).map_err(StoreError::BadRequest)?;
        let rep = persist_sidra_9856_db(db, &mun_by_ibge, &parsed, &sha, SIDRA_9856_URL)?;
        total_ind += rep.indicators_upserted;
        tables.push(rep);
    }

    if let Some((bytes, sha)) = resolve_json_cached(
        &cache_dir.join("sidra_5457_pam_2023_2025.json"),
        SIDRA_5457_URL,
        online,
    )
    .await?
    {
        let parsed = parse_sidra_5457_payload(&bytes).map_err(StoreError::BadRequest)?;
        let rep = persist_sidra_5457_db(db, &mun_by_ibge, &parsed, &sha, SIDRA_5457_URL)?;
        total_ind += rep.indicators_upserted;
        tables.push(rep);
    }

    let mono_6852 = cache_dir.join("sidra_6852_censo_agro_2017.json");
    if mono_6852.is_file() && mono_6852.metadata().is_ok_and(|m| m.len() > 0) {
        let bytes = std::fs::read(&mono_6852).map_err(|e| {
            StoreError::BadRequest(format!("Erro cache {}: {e}", mono_6852.display()))
        })?;
        let sha = sha256_file(&mono_6852)?;
        let parsed = parse_sidra_6852_payload(&bytes).map_err(StoreError::BadRequest)?;
        let rep = persist_sidra_6852_db(db, &mun_by_ibge, &parsed, &sha, SIDRA_6852_URL, false)?;
        total_ind += rep.indicators_upserted;
        tables.push(rep);
    } else {
        let mut sorted_ibge: Vec<&str> = mun_by_ibge.keys().map(String::as_str).collect();
        sorted_ibge.sort_unstable();
        let chunks_dir = cache_dir.join("sidra_6852_chunks");
        std::fs::create_dir_all(&chunks_dir).map_err(|e| {
            StoreError::BadRequest(format!("Erro ao criar {}: {e}", chunks_dir.display()))
        })?;
        let client = build_http_client(60)
            .map_err(|e| StoreError::BadRequest(format!("Erro cliente HTTP SIDRA 6852: {e}")))?;

        let mut merged_6852: BTreeMap<String, SidraAgro2017Agg> = BTreeMap::new();
        let mut chunk_paths: Vec<PathBuf> = Vec::new();
        let mut failed_batches = 0_usize;

        for (idx, chunk_codes) in sorted_ibge.chunks(SIDRA_6852_BATCH_SIZE).enumerate() {
            let chunk_path = chunks_dir.join(format!("batch_{idx:03}.json"));
            let cached_parsed = if chunk_path.is_file()
                && chunk_path.metadata().is_ok_and(|m| m.len() > 0)
            {
                std::fs::read(&chunk_path)
                    .ok()
                    .filter(|b| {
                        serde_json::from_slice::<Value>(b)
                            .is_ok_and(|v| v.is_array())
                    })
                    .and_then(|b| parse_sidra_6852_payload(&b).ok())
            } else {
                None
            };

            if let Some(parsed) = cached_parsed {
                merge_sidra_6852_into(&mut merged_6852, parsed);
                chunk_paths.push(chunk_path);
                continue;
            }
            if !online {
                failed_batches += 1;
                continue;
            }

            let url = sidra_6852_chunk_url(chunk_codes);
            match get_bytes_with_retry(&client, &url, &[], 3).await {
                Ok((status, bytes))
                    if (200..300).contains(&status)
                        && serde_json::from_slice::<Value>(&bytes).is_ok_and(|v| v.is_array()) =>
                {
                    if let Ok(parsed) = parse_sidra_6852_payload(&bytes) {
                        write_bytes_atomic(&chunk_path, &bytes)?;
                        merge_sidra_6852_into(&mut merged_6852, parsed);
                        chunk_paths.push(chunk_path);
                    } else {
                        failed_batches += 1;
                    }
                }
                _ => {
                    failed_batches += 1;
                }
            }
        }

        if !chunk_paths.is_empty() {
            let sha = hash_multiple_files(&chunk_paths)?;
            let rep = persist_sidra_6852_db(
                db,
                &mun_by_ibge,
                &merged_6852,
                &sha,
                SIDRA_6852_URL,
                failed_batches > 0,
            )?;
            total_ind += rep.indicators_upserted;
            tables.push(rep);
        }
    }

    Ok(IbgeSidra7bSyncReport {
        status: if tables.is_empty() {
            String::from("source_unavailable")
        } else {
            String::from("ingested")
        },
        tables,
        total_indicators_upserted: total_ind,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use capiba_store::db::{init_schema, open_connection};

    fn seed_recife_olinda() -> CivicSqlDb {
        let conn = open_connection(Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("schema");
        let now = utc_now_iso();
        conn.execute_batch(&format!(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, '{now}'),
             ('br-pe', 'br', 'state', 'PE', '26', '{now}'),
             ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '{now}'),
             ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', '{now}');"
        ))
        .unwrap();
        CivicSqlDb::from_sqlite_connection(conn)
    }

    #[test]
    fn parses_sidra_9856_5457_6852_and_preserves_codd_semantics() {
        let db = seed_recife_olinda();
        let mun_by_ibge = load_mun_map(&db, Some("PE")).expect("muns");

        let p9856 = br#"[
            {"id":"162","resultados":[
                {"classificacoes":[{"id":"3","categoria":{"178":"Coletivo"}},{"id":"2661","categoria":{"32776":"Total"}}],
                 "series":[{"localidade":{"id":"2611606"},"serie":{"2022":"120"}},{"localidade":{"id":"2609600"},"serie":{"2022":"-"}}]},
                {"classificacoes":[{"id":"3","categoria":{"488":"Improvisado"}},{"id":"2661","categoria":{"32776":"Total"}}],
                 "series":[{"localidade":{"id":"2611606"},"serie":{"2022":"50"}}]}
            ]},
            {"id":"10114","resultados":[
                {"classificacoes":[{"id":"3","categoria":{"178":"Coletivo"}},{"id":"2661","categoria":{"32776":"Total"}}],
                 "series":[{"localidade":{"id":"2611606"},"serie":{"2022":"4200"}},{"localidade":{"id":"2609600"},"serie":{"2022":"-"}}]}
            ]}
        ]"#;
        let d9856 = parse_sidra_9856_payload(p9856).expect("9856");
        let rep_c = persist_sidra_9856_db(&db, &mun_by_ibge, &d9856, "sha1", SIDRA_9856_URL).unwrap();
        assert_eq!(rep_c.municipalities_ingested, 1);
        assert_eq!(rep_c.municipalities_measured_zero, 1);

        let p5457 = br#"[
            {"id":"8331","resultados":[{"classificacoes":[{"id":"782","categoria":{"0":"Total"}}],
                "series":[
                    {"localidade":{"id":"2611606"},"serie":{"2024":"1000","2025":"2000"}},
                    {"localidade":{"id":"2609600"},"serie":{"2024":"...","2025":"..."}}
                ]}]},
            {"id":"216","resultados":[{"classificacoes":[{"id":"782","categoria":{"0":"Total"}}],
                "series":[
                    {"localidade":{"id":"2611606"},"serie":{"2024":"900","2025":"1500"}},
                    {"localidade":{"id":"2609600"},"serie":{"2024":"...","2025":"..."}}
                ]}]}
        ]"#;
        let d5457 = parse_sidra_5457_payload(p5457).expect("5457");
        let rep_p = persist_sidra_5457_db(&db, &mun_by_ibge, &d5457, "sha2", SIDRA_5457_URL).unwrap();
        assert_eq!(rep_p.municipalities_ingested, 1);
        assert_eq!(rep_p.municipalities_inapplicable, 1);
        let loss_2025: i64 = db
            .query_opt("SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id='br-pe-recife' AND metric_key='pam_perda_fisica_agricola_pct' AND reference_year=2025", &[])
            .unwrap().unwrap().get_i64(0).unwrap();
        assert_eq!(loss_2025, 250_000); // 25.0%

        let p6852 = br#"[{"id":"183","resultados":[
            {"classificacoes":[{"id":"12521","categoria":{"46556":"Total"}},{"id":"12567","categoria":{"41151":"Total"}}],
             "series":[{"localidade":{"id":"2611606"},"serie":{"2017":"200"}},{"localidade":{"id":"2609600"},"serie":{"2017":"..."}}]},
            {"classificacoes":[{"id":"12521","categoria":{"111611":"Utilizou"}},{"id":"12567","categoria":{"41151":"Total"}}],
             "series":[{"localidade":{"id":"2611606"},"serie":{"2017":"50"}}]},
            {"classificacoes":[{"id":"12521","categoria":{"46556":"Total"}},{"id":"12567","categoria":{"113111":"Recebe"}}],
             "series":[{"localidade":{"id":"2611606"},"serie":{"2017":"40"}}]}
        ]}]"#;
        let d6852 = parse_sidra_6852_payload(p6852).expect("6852");
        let rep_a =
            persist_sidra_6852_db(&db, &mun_by_ibge, &d6852, "sha3", SIDRA_6852_URL, false)
                .unwrap();
        assert_eq!(rep_a.municipalities_ingested, 1);
        assert_eq!(rep_a.municipalities_inapplicable, 1);
        let agro_pct: i64 = db
            .query_opt("SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id='br-pe-recife' AND metric_key='censo_agro2017_uso_agrotoxicos_pct' AND reference_year=2017", &[])
            .unwrap().unwrap().get_i64(0).unwrap();
        assert_eq!(agro_pct, 250_000); // 50/200 = 25%
    }

    #[test]
    fn builds_chunk_url_and_merges_6852_chunks_cleanly() {
        let url = sidra_6852_chunk_url(&["2611606", "2609600"]);
        assert!(url.contains("localidades=N6[2611606,2609600]"));

        let c1 = br#"[{"id":"183","resultados":[
            {"classificacoes":[{"id":"12521","categoria":{"46556":"Total"}},{"id":"12567","categoria":{"41151":"Total"}}],
             "series":[{"localidade":{"id":"2611606"},"serie":{"2017":"100"}}]}
        ]}]"#;
        let c2 = br#"[{"id":"183","resultados":[
            {"classificacoes":[{"id":"12521","categoria":{"111611":"Utilizou"}},{"id":"12567","categoria":{"41151":"Total"}}],
             "series":[{"localidade":{"id":"2611606"},"serie":{"2017":"30"}}]},
            {"classificacoes":[{"id":"12521","categoria":{"46556":"Total"}},{"id":"12567","categoria":{"41151":"Total"}}],
             "series":[{"localidade":{"id":"2609600"},"serie":{"2017":"..."}}]}
        ]}]"#;

        let mut acc = BTreeMap::new();
        merge_sidra_6852_into(&mut acc, parse_sidra_6852_payload(c1).unwrap());
        merge_sidra_6852_into(&mut acc, parse_sidra_6852_payload(c2).unwrap());

        assert_eq!(acc["2611606"].estab_total, Some(100.0));
        assert_eq!(acc["2611606"].estab_agrotoxicos, Some(30.0));
        assert!(acc["2609600"].saw_inapplicable);
    }

    #[test]
    fn writes_cache_files_atomically_without_leaving_part_files() {
        let dir = std::env::temp_dir().join(format!(
            "capiba_sidra_atomic_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("batch_000.json");
        write_bytes_atomic(&target, b"[{\"id\":\"183\"}]").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"[{\"id\":\"183\"}]");
        let entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec![String::from("batch_000.json")]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
