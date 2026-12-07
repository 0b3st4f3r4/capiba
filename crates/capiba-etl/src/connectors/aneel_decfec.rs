#![forbid(unsafe_code)]

//! Conector Oficial ANEEL — Indicadores Coletivos de Continuidade (`DEC` e `FEC`, Onda 5B-2 / 6B-2).
//!
//! Baixa e faz streaming com baixo consumo de memória dos dados abertos da ANEEL:
//! - `indqual-municipio.csv`: relação `IdeConjUnidConsumidoras` × `CodMunicipio` (`ibge7`);
//! - `indicadores-continuidade-coletivos-limite.csv`: limites regulatórios anuais `DEC`/`FEC`;
//! - `indicadores-continuidade-coletivos-2020-2029.zip`: valores realizados mensais `DEC`/`FEC`.
//!
//! Filtros estritos: aceita apenas `SigIndicador` exato `"DEC"` ou `"FEC"` (descartando variantes
//! como `"DECIPC"`, `"DECXNC"`, `"FECINE"`), soma meses `1..=12` com máscara de completude para
//! `is_provisional` e trata decimais brasileiros sem zero à esquerda (`",27"` -> `0.27`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use chrono::{Datelike, Utc};
use serde::Serialize;

use crate::common::checked_scale_metric_x10000;
use crate::common::csv::{decode_cp1252_line, detect_csv_delimiter, normalize_header_key, parse_delimited_line};
use crate::common::hash::{sha256_file, sha256_hex};
use crate::common::http::{build_http_client, source_cache_dir, stream_download_to_cache};

pub const ANEEL_INDQUAL_MUNICIPIO_URL: &str = "https://dadosabertos.aneel.gov.br/dataset/db9c9f60-b3b5-4504-9dfe-2637922d53ce/resource/3f841488-80a8-42f2-a6ca-e0c593b228de/download/indqual-municipio.csv";
pub const ANEEL_LIMITE_URL: &str = "https://dadosabertos.aneel.gov.br/dataset/d5f0712e-62f6-4736-8dff-9991f10758a7/resource/fd69e1dd-fd66-4269-b60c-cc0b7eb221b4/download/indicadores-continuidade-coletivos-limite.csv";
pub const ANEEL_DECFEC_2020_2029_ZIP_URL: &str = "https://dadosabertos.aneel.gov.br/dataset/d5f0712e-62f6-4736-8dff-9991f10758a7/resource/4493985c-baea-429c-9df5-3030422c71d7/download/indicadores-continuidade-coletivos-2020-2029.zip";

pub const ANEEL_SOURCE_CODE: &str = "aneel_continuidade_decfec";
pub const ANEEL_SOURCE_NAME: &str = "ANEEL — Indicadores Coletivos de Continuidade (DEC/FEC Oficial)";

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

#[derive(Debug, Clone, Serialize)]
pub struct AneelDecFecSyncReport {
    pub status: String,
    pub source_url: String,
    pub payload_sha256: String,
    pub years_requested: Vec<i64>,
    pub conjuntos_mapped: usize,
    pub rows_streamed: usize,
    pub municipalities_ingested: usize,
    pub municipalities_unavailable: usize,
    pub indicators_upserted: usize,
    pub detail: String,
}

#[derive(Debug, Clone, Default)]
struct ConjYearObs {
    dec_sum: f64,
    dec_months_mask: u16,
    fec_sum: f64,
    fec_months_mask: u16,
}

#[derive(Debug, Clone, Default)]
struct ConjYearLimit {
    dec_limit_sum: f64,
    dec_limit_cnt: usize,
    fec_limit_sum: f64,
    fec_limit_cnt: usize,
}

/// Faz parsing seguro de decimais PT-BR da ANEEL, incluindo strings sem zero à esquerda
/// (`",27"` -> `0.27`, `",00"` -> `0.0`) e separador de milhar (`"1.234,56"`).
pub(crate) fn parse_aneel_decimal(raw: &str) -> Option<f64> {
    let trimmed = raw.trim().trim_matches('"').trim();
    if trimmed.is_empty()
        || trimmed == "-"
        || trimmed == "--"
        || trimmed.eq_ignore_ascii_case("n.d.")
        || trimmed.eq_ignore_ascii_case("na")
        || trimmed.eq_ignore_ascii_case("nan")
    {
        return None;
    }
    let normalized = if trimmed.contains(',') {
        let no_thousands = trimmed.replace('.', "");
        let dot_form = no_thousands.replace(',', ".");
        if let Some(rest) = dot_form.strip_prefix('.') {
            format!("0.{rest}")
        } else {
            dot_form
        }
    } else if let Some(rest) = trimmed.strip_prefix('.') {
        format!("0.{rest}")
    } else {
        trimmed.to_owned()
    };
    let val = normalized.parse::<f64>().ok()?;
    (val.is_finite() && (0.0..=100_000.0).contains(&val)).then_some(val)
}

fn load_conj_to_ibges<R: BufRead>(reader: R) -> StoreResult<HashMap<String, Vec<String>>> {
    let mut lines = reader.split(b'\n');
    let Some(hdr_res) = lines.next() else {
        return Ok(HashMap::new());
    };
    let hdr_bytes = hdr_res.map_err(|e| StoreError::BadRequest(format!("Erro cabeçalho indqual: {e}")))?;
    let hdr_line = decode_cp1252_line(&hdr_bytes);
    let delim = detect_csv_delimiter(&hdr_line);
    let headers: Vec<String> = parse_delimited_line(&hdr_line, delim)
        .into_iter()
        .map(|h| normalize_header_key(&h))
        .collect();
    let i_conj = headers
        .iter()
        .position(|h| h == "ideconjunidconsumidoras" || h == "ideconjundconsumidoras")
        .ok_or_else(|| StoreError::BadRequest(String::from("Coluna IdeConjUnidConsumidoras ausente em indqual-municipio.csv")))?;
    let i_mun = headers
        .iter()
        .position(|h| h == "codmunicipio" || h == "cod_municipio")
        .ok_or_else(|| StoreError::BadRequest(String::from("Coluna CodMunicipio ausente em indqual-municipio.csv")))?;

    let mut pairs: HashMap<String, BTreeSet<String>> = HashMap::new();
    for line_res in lines {
        let Ok(raw) = line_res else {
            continue;
        };
        if raw.is_empty() {
            continue;
        }
        let line = decode_cp1252_line(&raw);
        let cols = parse_delimited_line(&line, delim);
        let conj = cols.get(i_conj).map(|s| s.trim().trim_matches('"')).unwrap_or("");
        let ibge_raw = cols.get(i_mun).map(|s| s.trim().trim_matches('"')).unwrap_or("");
        let ibge_digits: String = ibge_raw.chars().filter(char::is_ascii_digit).collect();
        if conj.is_empty() || ibge_digits.len() != 7 {
            continue;
        }
        pairs.entry(conj.to_owned()).or_default().insert(ibge_digits);
    }

    Ok(pairs
        .into_iter()
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect())
}

fn load_conj_limits<R: BufRead>(
    reader: R,
    target_years: &BTreeSet<i64>,
) -> StoreResult<HashMap<(String, i64), ConjYearLimit>> {
    let mut lines = reader.split(b'\n');
    let Some(hdr_res) = lines.next() else {
        return Ok(HashMap::new());
    };
    let hdr_bytes = hdr_res.map_err(|e| StoreError::BadRequest(format!("Erro cabeçalho limite: {e}")))?;
    let hdr_line = decode_cp1252_line(&hdr_bytes);
    let delim = detect_csv_delimiter(&hdr_line);
    let headers: Vec<String> = parse_delimited_line(&hdr_line, delim)
        .into_iter()
        .map(|h| normalize_header_key(&h))
        .collect();
    let i_conj = headers
        .iter()
        .position(|h| h == "ideconjundconsumidoras" || h == "ideconjunidconsumidoras")
        .ok_or_else(|| StoreError::BadRequest(String::from("Coluna IdeConjUndConsumidoras ausente em limite.csv")))?;
    let i_ind = headers
        .iter()
        .position(|h| h == "sigindicador")
        .ok_or_else(|| StoreError::BadRequest(String::from("Coluna SigIndicador ausente em limite.csv")))?;
    let i_yr = headers
        .iter()
        .position(|h| h == "anolimitequalidade")
        .ok_or_else(|| StoreError::BadRequest(String::from("Coluna AnoLimiteQualidade ausente em limite.csv")))?;
    let i_val = headers
        .iter()
        .position(|h| h == "vlrlimite")
        .ok_or_else(|| StoreError::BadRequest(String::from("Coluna VlrLimite ausente em limite.csv")))?;

    // Deduplica linhas idênticas/múltiplas do arquivo mantendo conjunto único por (conj, ind, ano) se idênticas.
    let mut out: HashMap<(String, i64), ConjYearLimit> = HashMap::new();
    for line_res in lines {
        let Ok(raw) = line_res else {
            continue;
        };
        if raw.is_empty() {
            continue;
        }
        let line = decode_cp1252_line(&raw);
        let cols = parse_delimited_line(&line, delim);
        let ind = cols.get(i_ind).map(|s| s.trim().trim_matches('"')).unwrap_or("");
        if ind != "DEC" && ind != "FEC" {
            continue;
        }
        let Ok(year) = cols
            .get(i_yr)
            .map(|s| s.trim().trim_matches('"'))
            .unwrap_or("")
            .parse::<i64>()
        else {
            continue;
        };
        if !target_years.contains(&year) {
            continue;
        }
        let conj = cols.get(i_conj).map(|s| s.trim().trim_matches('"')).unwrap_or("");
        if conj.is_empty() {
            continue;
        }
        let Some(val) = cols.get(i_val).and_then(|s| parse_aneel_decimal(s)) else {
            continue;
        };
        let e = out.entry((conj.to_owned(), year)).or_default();
        if ind == "DEC" {
            e.dec_limit_sum += val;
            e.dec_limit_cnt += 1;
        } else {
            e.fec_limit_sum += val;
            e.fec_limit_cnt += 1;
        }
    }
    Ok(out)
}

type ConjYearObsMap = HashMap<(String, i64), ConjYearObs>;

fn stream_decfec_csv<R: BufRead>(
    reader: R,
    valid_conjs: &HashMap<String, Vec<String>>,
    target_years: &BTreeSet<i64>,
) -> StoreResult<(ConjYearObsMap, usize)> {
    let mut lines = reader.split(b'\n');
    let Some(hdr_res) = lines.next() else {
        return Ok((HashMap::new(), 0));
    };
    let hdr_bytes = hdr_res.map_err(|e| StoreError::BadRequest(format!("Erro cabeçalho DEC/FEC: {e}")))?;
    let hdr_line = decode_cp1252_line(&hdr_bytes);
    let delim = detect_csv_delimiter(&hdr_line);
    let headers: Vec<String> = parse_delimited_line(&hdr_line, delim)
        .into_iter()
        .map(|h| normalize_header_key(&h))
        .collect();
    let i_conj = headers
        .iter()
        .position(|h| h == "ideconjundconsumidoras" || h == "ideconjunidconsumidoras")
        .ok_or_else(|| StoreError::BadRequest(String::from("Coluna IdeConjUndConsumidoras ausente no CSV DEC/FEC")))?;
    let i_ind = headers
        .iter()
        .position(|h| h == "sigindicador")
        .ok_or_else(|| StoreError::BadRequest(String::from("Coluna SigIndicador ausente no CSV DEC/FEC")))?;
    let i_yr = headers
        .iter()
        .position(|h| h == "anoindice")
        .ok_or_else(|| StoreError::BadRequest(String::from("Coluna AnoIndice ausente no CSV DEC/FEC")))?;
    let i_mes = headers
        .iter()
        .position(|h| h == "numperiodoindice")
        .ok_or_else(|| StoreError::BadRequest(String::from("Coluna NumPeriodoIndice ausente no CSV DEC/FEC")))?;
    let i_val = headers
        .iter()
        .position(|h| h == "vlrindiceenviado")
        .ok_or_else(|| StoreError::BadRequest(String::from("Coluna VlrIndiceEnviado ausente no CSV DEC/FEC")))?;

    let mut obs: HashMap<(String, i64), ConjYearObs> = HashMap::new();
    let mut rows_streamed = 0_usize;

    for line_res in lines {
        let Ok(raw) = line_res else {
            continue;
        };
        if raw.is_empty() {
            continue;
        }
        rows_streamed += 1;
        let line = decode_cp1252_line(&raw);
        let cols = parse_delimited_line(&line, delim);
        let ind = cols.get(i_ind).map(|s| s.trim().trim_matches('"')).unwrap_or("");
        if ind != "DEC" && ind != "FEC" {
            continue;
        }
        let Ok(year) = cols
            .get(i_yr)
            .map(|s| s.trim().trim_matches('"'))
            .unwrap_or("")
            .parse::<i64>()
        else {
            continue;
        };
        if !target_years.contains(&year) {
            continue;
        }
        let Ok(month) = cols
            .get(i_mes)
            .map(|s| s.trim().trim_matches('"'))
            .unwrap_or("")
            .parse::<u32>()
        else {
            continue;
        };
        if !(1..=12).contains(&month) {
            continue;
        }
        let conj = cols.get(i_conj).map(|s| s.trim().trim_matches('"')).unwrap_or("");
        if !valid_conjs.contains_key(conj) {
            continue;
        }
        let Some(val) = cols.get(i_val).and_then(|s| parse_aneel_decimal(s)) else {
            continue;
        };
        let e = obs.entry((conj.to_owned(), year)).or_default();
        let bit = 1_u16 << (month - 1);
        if ind == "DEC" {
            e.dec_sum += val;
            e.dec_months_mask |= bit;
        } else {
            e.fec_sum += val;
            e.fec_months_mask |= bit;
        }
    }

    Ok((obs, rows_streamed))
}

#[derive(Debug, Default)]
struct MunYearAgg {
    dec_sum: f64,
    dec_cnt: usize,
    fec_sum: f64,
    fec_cnt: usize,
    dec_lim_sum: f64,
    dec_lim_cnt: usize,
    fec_lim_sum: f64,
    fec_lim_cnt: usize,
    has_dec_violation: bool,
    has_dec_cmp: bool,
    min_months: u32,
    max_months: u32,
    conjuntos_count: usize,
}

fn aggregate_mun_year(
    conj_to_ibges: &HashMap<String, Vec<String>>,
    obs: &HashMap<(String, i64), ConjYearObs>,
    limits: &HashMap<(String, i64), ConjYearLimit>,
    ibge_to_tid: &HashMap<String, String>,
) -> BTreeMap<(String, i64), MunYearAgg> {
    let mut out: BTreeMap<(String, i64), MunYearAgg> = BTreeMap::new();
    for ((conj, year), rec) in obs {
        if rec.dec_months_mask == 0 && rec.fec_months_mask == 0 {
            continue;
        }
        let Some(ibges) = conj_to_ibges.get(conj) else {
            continue;
        };
        let lim = limits.get(&(conj.clone(), *year));
        let dec_lim_opt = lim
            .filter(|l| l.dec_limit_cnt > 0)
            .map(|l| l.dec_limit_sum / (l.dec_limit_cnt as f64));
        let fec_lim_opt = lim
            .filter(|l| l.fec_limit_cnt > 0)
            .map(|l| l.fec_limit_sum / (l.fec_limit_cnt as f64));
        let m_dec = rec.dec_months_mask.count_ones();
        let m_fec = rec.fec_months_mask.count_ones();
        let conj_min_m = match (m_dec > 0, m_fec > 0) {
            (true, true) => m_dec.min(m_fec),
            (true, false) => m_dec,
            (false, true) => m_fec,
            (false, false) => 0,
        };
        let conj_max_m = m_dec.max(m_fec);

        for ibge in ibges {
            let Some(tid) = ibge_to_tid.get(ibge) else {
                continue;
            };
            let agg = out.entry((tid.clone(), *year)).or_insert_with(|| MunYearAgg {
                min_months: u32::MAX,
                ..Default::default()
            });
            agg.conjuntos_count += 1;
            agg.min_months = agg.min_months.min(conj_min_m);
            agg.max_months = agg.max_months.max(conj_max_m);
            if rec.dec_months_mask != 0 {
                agg.dec_sum += rec.dec_sum;
                agg.dec_cnt += 1;
                if let Some(dl) = dec_lim_opt {
                    agg.has_dec_cmp = true;
                    if rec.dec_sum > dl {
                        agg.has_dec_violation = true;
                    }
                }
            }
            if rec.fec_months_mask != 0 {
                agg.fec_sum += rec.fec_sum;
                agg.fec_cnt += 1;
            }
            if let Some(dl) = dec_lim_opt {
                agg.dec_lim_sum += dl;
                agg.dec_lim_cnt += 1;
            }
            if let Some(fl) = fec_lim_opt {
                agg.fec_lim_sum += fl;
                agg.fec_lim_cnt += 1;
            }
        }
    }
    out
}

pub(crate) fn persist_aneel_decfec_from_files_db(
    db: &CivicSqlDb,
    indqual_path: &Path,
    limite_path: Option<&Path>,
    decfec_zip_path: &Path,
    uf_filter: Option<&str>,
    years: &[i64],
    payload_sha256: &str,
) -> StoreResult<AneelDecFecSyncReport> {
    let target_years: BTreeSet<i64> = years.iter().copied().collect();
    let current_year = i64::from(Utc::now().year());

    let norm_uf = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let terr_rows = db.query_rows(
        "SELECT id, ibge_code, COALESCE(parent_id, '')
         FROM territories
         WHERE level = 'municipality' AND ibge_code IS NOT NULL",
        &[],
    )?;
    let mut ibge_to_tid = HashMap::with_capacity(terr_rows.len());
    let mut scoped_tids = Vec::new();
    for r in terr_rows {
        let tid = r.get_string(0)?;
        let ibge = r.get_string(1)?;
        let parent_id = r.get_string(2)?;
        if let Some(ref req) = norm_uf
            && parent_id.strip_prefix("br-") != Some(req.as_str())
        {
            continue;
        }
        scoped_tids.push(tid.clone());
        ibge_to_tid.insert(ibge, tid);
    }
    scoped_tids.sort();
    scoped_tids.dedup();

    let ind_f = File::open(indqual_path).map_err(|e| {
        StoreError::BadRequest(format!("Falha ao abrir {}: {e}", indqual_path.display()))
    })?;
    let conj_to_ibges = load_conj_to_ibges(BufReader::new(ind_f))?;

    let limits = if let Some(lp) = limite_path.filter(|p| p.exists()) {
        let lf = File::open(lp)
            .map_err(|e| StoreError::BadRequest(format!("Falha ao abrir {}: {e}", lp.display())))?;
        load_conj_limits(BufReader::new(lf), &target_years)?
    } else {
        HashMap::new()
    };

    let zf = File::open(decfec_zip_path).map_err(|e| {
        StoreError::BadRequest(format!("Falha ao abrir {}: {e}", decfec_zip_path.display()))
    })?;
    let mut archive = zip::ZipArchive::new(zf)
        .map_err(|e| StoreError::BadRequest(format!("ZIP ANEEL inválido: {e}")))?;
    let csv_name = (0..archive.len())
        .filter_map(|i| {
            archive
                .by_index(i)
                .ok()
                .and_then(|f| f.name().ok().map(|n| n.into_owned()))
        })
        .find(|n| n.to_ascii_lowercase().ends_with(".csv"))
        .ok_or_else(|| StoreError::BadRequest(String::from("Nenhum CSV dentro do ZIP ANEEL.")))?;
    let csv_entry = archive
        .by_name(&csv_name)
        .map_err(|e| StoreError::BadRequest(format!("Falha ao abrir {csv_name} no ZIP: {e}")))?;
    let (obs, rows_streamed) =
        stream_decfec_csv(BufReader::with_capacity(64 * 1024, csv_entry), &conj_to_ibges, &target_years)?;

    let mun_year = aggregate_mun_year(&conj_to_ibges, &obs, &limits, &ibge_to_tid);
    let mut by_tid: BTreeMap<String, Vec<(i64, MunYearAgg)>> = BTreeMap::new();
    for ((tid, year), agg) in mun_year {
        by_tid.entry(tid).or_default().push((year, agg));
    }

    let now = utc_now_iso();
    let mut muns_ingested = 0_usize;
    let mut muns_unavailable = 0_usize;
    let mut indicators_upserted = 0_usize;

    db.in_transaction(|tx| {
        for tid in &scoped_tids {
            if let Some(entries) = by_tid.get(tid) {
                muns_ingested += 1;
                let mut latest_yr = 0_i64;
                let mut latest_period = String::new();
                let mut latest_prov = false;
                let mut total_recs = 0_i64;

                for (yr, agg) in entries {
                    let is_prov = agg.min_months < 12 || *yr >= current_year;
                    let period = format!("{yr}-M{:02}", agg.max_months.clamp(1, 12));
                    if *yr >= latest_yr {
                        latest_yr = *yr;
                        latest_period = period.clone();
                        latest_prov = is_prov;
                    }
                    total_recs += agg.conjuntos_count as i64;

                    let metrics: [(&str, Option<f64>, &str); 6] = [
                        (
                            "aneel_dec_horas",
                            (agg.dec_cnt > 0).then(|| agg.dec_sum / (agg.dec_cnt as f64)),
                            "horas",
                        ),
                        (
                            "aneel_fec_interrupcoes",
                            (agg.fec_cnt > 0).then(|| agg.fec_sum / (agg.fec_cnt as f64)),
                            "interrupcoes",
                        ),
                        (
                            "aneel_dec_limite_horas",
                            (agg.dec_lim_cnt > 0)
                                .then(|| agg.dec_lim_sum / (agg.dec_lim_cnt as f64)),
                            "horas",
                        ),
                        (
                            "aneel_fec_limite_interrupcoes",
                            (agg.fec_lim_cnt > 0)
                                .then(|| agg.fec_lim_sum / (agg.fec_lim_cnt as f64)),
                            "interrupcoes",
                        ),
                        (
                            "aneel_dec_violacao_flag",
                            agg.has_dec_cmp
                                .then_some(if agg.has_dec_violation { 1.0 } else { 0.0 }),
                            "flag_0_1",
                        ),
                        (
                            "aneel_conjuntos_count",
                            Some(agg.conjuntos_count as f64),
                            "conjuntos",
                        ),
                    ];
                    for (key, val_opt, unit) in metrics {
                        if let Some(v) = val_opt
                            && let Some(scaled) = checked_scale_metric_x10000(v)
                        {
                            tx.execute(
                                INDICATOR_UPSERT_SQL,
                                &[
                                    SqlParam::from(tid),
                                    SqlParam::from(key),
                                    SqlParam::Int(scaled),
                                    SqlParam::from(unit),
                                    SqlParam::Int(*yr),
                                    SqlParam::from(ANEEL_SOURCE_NAME),
                                    SqlParam::from(ANEEL_DECFEC_2020_2029_ZIP_URL),
                                    SqlParam::Int(i64::from(is_prov)),
                                    SqlParam::from(&period),
                                    SqlParam::from(&now),
                                ],
                            )?;
                            indicators_upserted += 1;
                        }
                    }
                }

                let meta = ProvenanceMeta {
                    source_total_records: Some(total_recs),
                    is_truncated: false,
                    reference_period: (!latest_period.is_empty()).then_some(latest_period.as_str()),
                    is_provisional: latest_prov,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    ANEEL_SOURCE_CODE,
                    ANEEL_SOURCE_NAME,
                    "ingested",
                    Some(latest_yr),
                    total_recs,
                    Some(payload_sha256),
                    Some(ANEEL_DECFEC_2020_2029_ZIP_URL),
                    "ANEEL DEC/FEC oficial agregado por conjuntos elétricos do município.",
                    &now,
                    &meta,
                )?;
            } else {
                muns_unavailable += 1;
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    ANEEL_SOURCE_CODE,
                    ANEEL_SOURCE_NAME,
                    "source_unavailable",
                    None,
                    0,
                    Some(payload_sha256),
                    Some(ANEEL_DECFEC_2020_2029_ZIP_URL),
                    "Município sem conjunto elétrico mapeado/observado no corte DEC/FEC ANEEL (Codd A-mark, nunca 0 falso).",
                    &now,
                    &ProvenanceMeta::default(),
                )?;
            }
        }
        Ok(())
    })?;

    Ok(AneelDecFecSyncReport {
        status: String::from("ingested"),
        source_url: String::from(ANEEL_DECFEC_2020_2029_ZIP_URL),
        payload_sha256: payload_sha256.to_owned(),
        years_requested: years.to_vec(),
        conjuntos_mapped: conj_to_ibges.len(),
        rows_streamed,
        municipalities_ingested: muns_ingested,
        municipalities_unavailable: muns_unavailable,
        indicators_upserted,
        detail: format!(
            "ANEEL DEC/FEC {:?}: {} linhas streamadas, {} municípios ingeridos, {} sem conjunto mapeado ({} indicadores).",
            years, rows_streamed, muns_ingested, muns_unavailable, indicators_upserted
        ),
    })
}

pub async fn sync_aneel_decfec_db(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
    years: &[i64],
    online: bool,
) -> StoreResult<AneelDecFecSyncReport> {
    let eff_years: Vec<i64> = if years.is_empty() {
        vec![2023, 2024, 2025]
    } else {
        years.to_vec()
    };
    let cache_dir = source_cache_dir(Path::new("data/raw"), "aneel");
    let indqual_path = cache_dir.join("indqual-municipio.csv");
    let limite_path = cache_dir.join("indicadores-continuidade-coletivos-limite.csv");
    let zip_path = cache_dir.join("indicadores-continuidade-coletivos-2020-2029.zip");

    if online {
        let client = build_http_client(180)
            .map_err(|e| StoreError::BadRequest(format!("Erro cliente HTTP ANEEL: {e}")))?;
        if !indqual_path.exists() {
            stream_download_to_cache(&client, &[ANEEL_INDQUAL_MUNICIPIO_URL], &indqual_path)
                .await
                .map_err(StoreError::BadRequest)?;
        }
        if !limite_path.exists() {
            stream_download_to_cache(&client, &[ANEEL_LIMITE_URL], &limite_path)
                .await
                .map_err(StoreError::BadRequest)?;
        }
        if !zip_path.exists() {
            stream_download_to_cache(&client, &[ANEEL_DECFEC_2020_2029_ZIP_URL], &zip_path)
                .await
                .map_err(StoreError::BadRequest)?;
        }
    } else if !indqual_path.exists() || !zip_path.exists() {
        return Ok(AneelDecFecSyncReport {
            status: String::from("source_unavailable"),
            source_url: String::from(ANEEL_DECFEC_2020_2029_ZIP_URL),
            payload_sha256: String::new(),
            years_requested: eff_years,
            conjuntos_mapped: 0,
            rows_streamed: 0,
            municipalities_ingested: 0,
            municipalities_unavailable: 0,
            indicators_upserted: 0,
            detail: String::from("Cache local da ANEEL DEC/FEC ausente no modo offline."),
        });
    }

    let zip_sha = sha256_file(&zip_path)
        .unwrap_or_else(|_| sha256_hex(ANEEL_DECFEC_2020_2029_ZIP_URL.as_bytes()));
    persist_aneel_decfec_from_files_db(
        db,
        &indqual_path,
        Some(&limite_path),
        &zip_path,
        uf_filter,
        &eff_years,
        &zip_sha,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    #[test]
    fn parses_leading_comma_decimals_and_ignores_variants() {
        assert_eq!(parse_aneel_decimal(",27"), Some(0.27));
        assert_eq!(parse_aneel_decimal(",00"), Some(0.0));
        assert_eq!(parse_aneel_decimal("1.234,50"), Some(1234.5));
        assert_eq!(parse_aneel_decimal("-1,0"), None);
        assert_eq!(parse_aneel_decimal("--"), None);

        let indqual = "\"DatGeracaoConjuntoDados\";\"IdeConjUnidConsumidoras\";\"CodMunicipio\";\"NomMunicipio\";\"SigUF\"\n\
            \"2026-12-05\";\"6009\";\"2611606\";\"Recife\";\"PE\"\n";
        let conj_map = load_conj_to_ibges(BufReader::new(indqual.as_bytes())).expect("indqual");
        assert_eq!(conj_map.get("6009").map(Vec::as_slice), Some(&["2611606".to_string()][..]));

        let csv_body = "\"DatGeracaoConjuntoDados\";\"IdeConjUndConsumidoras\";\"DscConjUndConsumidoras\";\"SigAgente\";\"NumCNPJ\";\"SigIndicador\";\"AnoIndice\";\"NumPeriodoIndice\";\"VlrIndiceEnviado\"\n\
            \"2026-12-05\";\"6009\";\"CENTRO\";\"CELPE\";\"10835932000108\";\"DEC\";\"2024\";\"1\";\",50\"\n\
            \"2026-12-05\";\"6009\";\"CENTRO\";\"CELPE\";\"10835932000108\";\"DEC\";\"2024\";\"2\";\"1,25\"\n\
            \"2026-12-05\";\"6009\";\"CENTRO\";\"CELPE\";\"10835932000108\";\"DECIPC\";\"2024\";\"2\";\"99,00\"\n\
            \"2026-12-05\";\"6009\";\"CENTRO\";\"CELPE\";\"10835932000108\";\"FEC\";\"2024\";\"1\";\",20\"\n";
        let yrs = BTreeSet::from([2024_i64]);
        let (obs, streamed) = stream_decfec_csv(BufReader::new(csv_body.as_bytes()), &conj_map, &yrs)
            .expect("stream");
        assert_eq!(streamed, 4);
        let rec = obs.get(&(String::from("6009"), 2024)).expect("rec");
        assert!((rec.dec_sum - 1.75).abs() < 1e-9);
        assert!((rec.fec_sum - 0.20).abs() < 1e-9);
        assert_eq!(rec.dec_months_mask.count_ones(), 2);
    }

    #[test]
    fn persists_aneel_decfec_with_violation_flag_and_provisional_status() {
        let dir = std::env::temp_dir().join(format!("capiba-aneel-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");

        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                        ('br-pe', 'br', 'state', 'Pernambuco', '26', '2026-01-01T00:00:00Z'),
                        ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z'),
                        ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let ind_p = dir.join("indqual.csv");
        std::fs::write(
            &ind_p,
            "\"DatGeracaoConjuntoDados\";\"IdeConjUnidConsumidoras\";\"CodMunicipio\";\"NomMunicipio\";\"SigUF\"\n\"2026-12-05\";\"6009\";\"2611606\";\"Recife\";\"PE\"\n",
        )
        .unwrap();
        let lim_p = dir.join("limite.csv");
        std::fs::write(
            &lim_p,
            "\"DatGeracaoConjuntoDados\";\"SigAgente\";\"NumCNPJ\";\"IdeConjUndConsumidoras\";\"DscConjUndConsumidoras\";\"SigIndicador\";\"AnoLimiteQualidade\";\"VlrLimite\"\n\"2026-12-05\";\"CELPE\";\"10835932000108\";\"6009\";\"CENTRO\";\"DEC\";\"2024\";\"10,00\"\n\"2026-12-05\";\"CELPE\";\"10835932000108\";\"6009\";\"CENTRO\";\"FEC\";\"2024\";\"8,00\"\n",
        )
        .unwrap();

        let zip_p = dir.join("decfec.zip");
        {
            let f = File::create(&zip_p).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file("decfec.csv", SimpleFileOptions::default()).unwrap();
            let mut body = String::from("\"DatGeracaoConjuntoDados\";\"IdeConjUndConsumidoras\";\"DscConjUndConsumidoras\";\"SigAgente\";\"NumCNPJ\";\"SigIndicador\";\"AnoIndice\";\"NumPeriodoIndice\";\"VlrIndiceEnviado\"\n");
            for m in 1..=12 {
                body.push_str(&format!("\"2026-12-05\";\"6009\";\"CENTRO\";\"CELPE\";\"10835932000108\";\"DEC\";\"2024\";\"{m}\";\"1,00\"\n"));
                body.push_str(&format!("\"2026-12-05\";\"6009\";\"CENTRO\";\"CELPE\";\"10835932000108\";\"FEC\";\"2024\";\"{m}\";\",50\"\n"));
            }
            zw.write_all(body.as_bytes()).unwrap();
            zw.finish().unwrap();
        }

        let rep = persist_aneel_decfec_from_files_db(
            &db,
            &ind_p,
            Some(&lim_p),
            &zip_p,
            Some("PE"),
            &[2024],
            "deadbeef",
        )
        .expect("persist");
        assert_eq!(rep.municipalities_ingested, 1);
        assert_eq!(rep.municipalities_unavailable, 1);

        let dec = db
            .query_opt(
                "SELECT metric_value_x10000, is_provisional FROM territory_indicators WHERE territory_id='br-pe-recife' AND metric_key='aneel_dec_horas' AND reference_year=2024",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(dec.get_i64(0).unwrap(), 120_000);
        assert_eq!(dec.get_i64(1).unwrap(), 0);

        let viol = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id='br-pe-recife' AND metric_key='aneel_dec_violacao_flag' AND reference_year=2024",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(viol, 10_000);

        let olinda_st = db
            .query_opt(
                "SELECT status FROM territory_data_provenance WHERE territory_id='br-pe-olinda' AND source_code='aneel_continuidade_decfec'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_string(0)
            .unwrap();
        assert_eq!(olinda_st, "source_unavailable");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
