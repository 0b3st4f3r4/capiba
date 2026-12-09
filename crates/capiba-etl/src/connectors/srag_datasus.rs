#![forbid(unsafe_code)]

//! Conector Oficial OpenDataSUS / SIVEP-Gripe — SRAG Bitemporal (`2024` & `2025`,
//! Onda 5B-2 / 6B-2, Zero-PII).
//!
//! Streama diretamente os CSVs oficiais do bucket S3 `ckan.saude.gov.br` para disco e
//! processa linha a linha em < 25 MB de RAM:
//! - **Atribuição estrita por município de residência (`CO_MUN_RES`, 6 dígitos IBGE)**,
//!   **nunca** `CO_MUN_NOT` (evita distorção hospitalar de polos regionais);
//! - **Bitemporalidade explícita**: registra atraso médio `(DT_NOTIFIC - DT_SIN_PRI)`
//!   e carimbo de corte (`2024-cut-2025-06-26` vs `2025-cut-2025-12-01` provisório);
//! - **Guarda de denominador pequeno**: `srag_taxa_letalidade_pct` só é emitida com `casos >= 5`;
//! - **Zero-PII**: nenhuma coluna nominal ou data de nascimento é armazenada.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use chrono::NaiveDate;
use serde::Serialize;

use crate::common::csv::{decode_cp1252_line, parse_csv_line_semicolon};
use crate::common::hash::{sha256_file, sha256_hex};
use crate::common::http::{build_http_client, source_cache_dir, stream_download_to_cache};
use crate::common::privacy::{MIN_K_ANONYMITY_CELL, apply_k_anonymity_count, apply_k_anonymity_rate_pct};
use crate::common::{checked_scale_metric_x10000, normalize_iso_date};

pub const SRAG_2024_URL: &str =
    "https://s3.sa-east-1.amazonaws.com/ckan.saude.gov.br/SRAG/2024/INFLUD24-26-06-2025.csv";
pub const SRAG_2025_URL: &str =
    "https://s3.sa-east-1.amazonaws.com/ckan.saude.gov.br/SRAG/2025/INFLUD25-01-12-2025.csv";

pub const SRAG_SOURCE_CODE: &str = "opendatasus_srag";
pub const SRAG_SOURCE_NAME: &str =
    "OpenDataSUS / SIVEP-Gripe — SRAG Bitemporal por Residência (Zero-PII)";

use crate::connectors::axis_c_common::INDICATOR_UPSERT_SQL;

#[derive(Debug, Clone, Default)]
pub(crate) struct SragMunAgg {
    pub casos: i64,
    pub uti: i64,
    pub obitos: i64,
    pub covid_casos: i64,
    pub delay_days_sum: i64,
    pub delay_samples: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SragYearStats {
    pub year: i64,
    pub source_url: String,
    pub reference_period: String,
    pub is_provisional: bool,
    pub rows_read: usize,
    pub valid_res_rows: usize,
    pub unmatched_res_rows: usize,
    pub payload_sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SragSyncReport {
    pub status: String,
    pub years_requested: Vec<i64>,
    pub yearly_stats: Vec<SragYearStats>,
    pub municipalities_ingested: usize,
    pub municipalities_measured_zero: usize,
    pub municipalities_unavailable: usize,
    pub indicators_upserted: usize,
    pub detail: String,
}

fn srag_source_spec(year: i64) -> Option<(&'static str, &'static str, &'static str, bool)> {
    match year {
        2024 => Some((
            SRAG_2024_URL,
            "INFLUD24-26-06-2025.csv",
            "2024-cut-2025-06-26",
            false,
        )),
        2025 => Some((
            SRAG_2025_URL,
            "INFLUD25-01-12-2025.csv",
            "2025-cut-2025-12-01",
            true,
        )),
        _ => None,
    }
}

fn clean_six_digits(raw: &str) -> Option<String> {
    let digits: String = raw.trim().trim_matches('"').chars().filter(char::is_ascii_digit).collect();
    if digits.len() >= 6 {
        Some(digits[..6].to_owned())
    } else {
        None
    }
}

fn compute_delay_days(dt_notific: &str, dt_sin_pri: &str) -> Option<i64> {
    let n_iso = normalize_iso_date(dt_notific.trim().trim_matches('"'))?;
    let s_iso = normalize_iso_date(dt_sin_pri.trim().trim_matches('"'))?;
    let d_not = NaiveDate::parse_from_str(&n_iso, "%Y-%m-%d").ok()?;
    let d_sin = NaiveDate::parse_from_str(&s_iso, "%Y-%m-%d").ok()?;
    let diff = (d_not - d_sin).num_days();
    (0..=365).contains(&diff).then_some(diff)
}

pub(crate) fn stream_srag_csv_reader<R: BufRead>(
    reader: R,
    ibge6_to_tid: &HashMap<String, String>,
    scoped_tids_set: Option<&std::collections::HashSet<String>>,
) -> StoreResult<(BTreeMap<String, SragMunAgg>, usize, usize, usize)> {
    let mut lines = reader.split(b'\n');
    let Some(hdr_res) = lines.next() else {
        return Ok((BTreeMap::new(), 0, 0, 0));
    };
    let hdr_bytes = hdr_res.map_err(|e| StoreError::BadRequest(format!("Erro cabeçalho SRAG: {e}")))?;
    let hdr_line = decode_cp1252_line(&hdr_bytes);
    let headers: Vec<String> = parse_csv_line_semicolon(&hdr_line)
        .into_iter()
        .map(|h| h.trim().trim_matches('"').to_ascii_uppercase())
        .collect();

    let i_mun_res = headers
        .iter()
        .position(|h| h == "CO_MUN_RES")
        .ok_or_else(|| StoreError::BadRequest(String::from("Coluna CO_MUN_RES ausente no CSV SRAG.")))?;
    let i_dt_not = headers.iter().position(|h| h == "DT_NOTIFIC");
    let i_dt_sin = headers.iter().position(|h| h == "DT_SIN_PRI");
    let i_uti = headers.iter().position(|h| h == "UTI");
    let i_evo = headers.iter().position(|h| h == "EVOLUCAO");
    let i_classi = headers.iter().position(|h| h == "CLASSI_FIN");

    let mut by_tid: BTreeMap<String, SragMunAgg> = BTreeMap::new();
    let mut rows_read = 0_usize;
    let mut valid_res_rows = 0_usize;
    let mut unmatched_res_rows = 0_usize;

    for raw_res in lines {
        let Ok(raw) = raw_res else {
            continue;
        };
        if raw.is_empty() {
            continue;
        }
        let line = decode_cp1252_line(&raw);
        if line.trim().is_empty() {
            continue;
        }
        rows_read += 1;
        let cols = parse_csv_line_semicolon(&line);
        let Some(ibge6) = cols.get(i_mun_res).and_then(|s| clean_six_digits(s)) else {
            continue;
        };
        valid_res_rows += 1;
        let Some(tid) = ibge6_to_tid.get(&ibge6) else {
            // Apenas conta como unmatched se não for um filtro de UF explícito.
            if scoped_tids_set.is_none() {
                unmatched_res_rows += 1;
            }
            continue;
        };
        if let Some(set) = scoped_tids_set
            && !set.contains(tid)
        {
            continue;
        }

        let agg = by_tid.entry(tid.clone()).or_default();
        agg.casos += 1;
        if i_uti
            .and_then(|i| cols.get(i))
            .map(|s| s.trim().trim_matches('"'))
            == Some("1")
        {
            agg.uti += 1;
        }
        if i_evo
            .and_then(|i| cols.get(i))
            .map(|s| s.trim().trim_matches('"'))
            == Some("2")
        {
            agg.obitos += 1;
        }
        if i_classi
            .and_then(|i| cols.get(i))
            .map(|s| s.trim().trim_matches('"'))
            == Some("5")
        {
            agg.covid_casos += 1;
        }
        if let (Some(in_), Some(is_)) = (i_dt_not, i_dt_sin)
            && let (Some(dn), Some(ds)) = (cols.get(in_), cols.get(is_))
            && let Some(delay) = compute_delay_days(dn, ds)
        {
            agg.delay_days_sum += delay;
            agg.delay_samples += 1;
        }
    }

    Ok((by_tid, rows_read, valid_res_rows, unmatched_res_rows))
}

#[derive(Debug, Clone)]
pub(crate) struct SragYearParsed {
    pub stats: SragYearStats,
    pub by_tid: BTreeMap<String, SragMunAgg>,
}

pub(crate) fn persist_srag_years_db(
    db: &CivicSqlDb,
    years_data: &[SragYearParsed],
    scoped_tids: &[String],
    years_requested: &[i64],
) -> StoreResult<SragSyncReport> {
    let now = utc_now_iso();
    let mut muns_ingested_set = std::collections::BTreeSet::new();
    let mut muns_zero = 0_usize;
    let mut muns_unavail = 0_usize;
    let mut indicators_upserted = 0_usize;

    let latest_data = years_data.iter().max_by_key(|y| y.stats.year);
    let allow_measured_zero = years_data.iter().any(|y| {
        y.stats.valid_res_rows > 0 && y.stats.unmatched_res_rows * 20 <= y.stats.valid_res_rows
    });

    db.in_transaction(|tx| {
        for tid in scoped_tids {
            let mut any_obs = false;
            let mut latest_obs_yr = 0_i64;
            let mut latest_obs_period = String::new();
            let mut latest_obs_prov = false;
            let mut latest_obs_url = SRAG_2024_URL;
            let mut latest_obs_sha = String::new();
            let mut total_casos = 0_i64;

            for yp in years_data {
                if let Some(agg) = yp.by_tid.get(tid) {
                    any_obs = true;
                    if yp.stats.year >= latest_obs_yr {
                        latest_obs_yr = yp.stats.year;
                        latest_obs_period = yp.stats.reference_period.clone();
                        latest_obs_prov = yp.stats.is_provisional;
                        latest_obs_url = match yp.stats.year {
                            2025 => SRAG_2025_URL,
                            _ => SRAG_2024_URL,
                        };
                        latest_obs_sha = yp.stats.payload_sha256.clone();
                    }
                    total_casos += agg.casos;

                    let obitos_k = apply_k_anonymity_count(agg.obitos);
                    let letalidade_opt = if obitos_k.is_some() {
                        apply_k_anonymity_rate_pct(agg.obitos, agg.casos)
                    } else {
                        None
                    };
                    let delay_opt = (agg.casos >= MIN_K_ANONYMITY_CELL
                        && agg.delay_samples >= MIN_K_ANONYMITY_CELL)
                        .then(|| (agg.delay_days_sum as f64) / (agg.delay_samples as f64));
                    let prov_flag = i64::from(yp.stats.is_provisional);
                    let src_url = match yp.stats.year {
                        2025 => SRAG_2025_URL,
                        _ => SRAG_2024_URL,
                    };

                    let pairs: [(&str, Option<f64>, &str); 6] = [
                        (
                            "srag_casos_total",
                            apply_k_anonymity_count(agg.casos).map(|v| v as f64),
                            "casos",
                        ),
                        (
                            "srag_uti_total",
                            apply_k_anonymity_count(agg.uti).map(|v| v as f64),
                            "casos",
                        ),
                        (
                            "srag_obitos_total",
                            obitos_k.map(|v| v as f64),
                            "obitos",
                        ),
                        (
                            "srag_covid_casos_total",
                            apply_k_anonymity_count(agg.covid_casos).map(|v| v as f64),
                            "casos",
                        ),
                        ("srag_taxa_letalidade_pct", letalidade_opt, "%"),
                        ("srag_atraso_notificacao_medio_dias", delay_opt, "dias"),
                    ];
                    for (key, val_opt, unit) in pairs {
                        if let Some(val) = val_opt
                            && let Some(scaled) = checked_scale_metric_x10000(val)
                        {
                            tx.execute(
                                INDICATOR_UPSERT_SQL,
                                &[
                                    SqlParam::from(tid),
                                    SqlParam::from(key),
                                    SqlParam::Int(scaled),
                                    SqlParam::from(unit),
                                    SqlParam::Int(yp.stats.year),
                                    SqlParam::from(SRAG_SOURCE_NAME),
                                    SqlParam::from(src_url),
                                    SqlParam::Int(prov_flag),
                                    SqlParam::from(&yp.stats.reference_period),
                                    SqlParam::from(&now),
                                ],
                            )?;
                            indicators_upserted += 1;
                        }
                    }
                }
            }

            if any_obs {
                muns_ingested_set.insert(tid.clone());
                let meta = ProvenanceMeta {
                    source_total_records: Some(total_casos),
                    is_truncated: false,
                    reference_period: Some(&latest_obs_period),
                    is_provisional: latest_obs_prov,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    SRAG_SOURCE_CODE,
                    SRAG_SOURCE_NAME,
                    "ingested",
                    Some(latest_obs_yr),
                    total_casos,
                    Some(latest_obs_url),
                    Some(&latest_obs_sha),
                    "SRAG SIVEP-Gripe agregado por residência (CO_MUN_RES, Zero-PII, guarda acoplada n>=5 em letalidade e atraso).",
                    &now,
                    &meta,
                )?;
            } else if allow_measured_zero {
                muns_zero += 1;
                if let Some(ly) = latest_data {
                    tx.execute(
                        INDICATOR_UPSERT_SQL,
                        &[
                            SqlParam::from(tid),
                            SqlParam::from("srag_casos_total"),
                            SqlParam::Int(0),
                            SqlParam::from("casos"),
                            SqlParam::Int(ly.stats.year),
                            SqlParam::from(SRAG_SOURCE_NAME),
                            SqlParam::from(&ly.stats.source_url),
                            SqlParam::Int(i64::from(ly.stats.is_provisional)),
                            SqlParam::from(&ly.stats.reference_period),
                            SqlParam::from(&now),
                        ],
                    )?;
                    indicators_upserted += 1;
                    let meta = ProvenanceMeta {
                        source_total_records: Some(ly.stats.valid_res_rows as i64),
                        is_truncated: false,
                        reference_period: Some(&ly.stats.reference_period),
                        is_provisional: ly.stats.is_provisional,
                        budget_basis: None,
                    };
                    upsert_data_provenance_with_meta_db(
                        tx,
                        tid,
                        "C",
                        SRAG_SOURCE_CODE,
                        SRAG_SOURCE_NAME,
                        "measured_zero",
                        Some(ly.stats.year),
                        0,
                        Some(&ly.stats.source_url),
                        Some(&ly.stats.payload_sha256),
                        "Zero notificações de SRAG por residência no corte SIVEP-Gripe completo.",
                        &now,
                        &meta,
                    )?;
                }
            } else {
                muns_unavail += 1;
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    SRAG_SOURCE_CODE,
                    SRAG_SOURCE_NAME,
                    "source_unavailable",
                    None,
                    0,
                    Some(SRAG_2024_URL),
                    None,
                    "Corte SRAG indisponível ou não-pareamento > 5% (bloqueio de zero medido falso).",
                    &now,
                    &ProvenanceMeta::default(),
                )?;
            }
        }
        Ok(())
    })?;

    let stats: Vec<SragYearStats> = years_data.iter().map(|y| y.stats.clone()).collect();
    let muns_ingested = muns_ingested_set.len();
    Ok(SragSyncReport {
        status: String::from(if muns_ingested > 0 { "ingested" } else { "source_unavailable" }),
        years_requested: years_requested.to_vec(),
        yearly_stats: stats,
        municipalities_ingested: muns_ingested,
        municipalities_measured_zero: muns_zero,
        municipalities_unavailable: muns_unavail,
        indicators_upserted,
        detail: format!(
            "OpenDataSUS SRAG {:?}: {} municípios ingeridos, {} zero medido, {} indisponíveis, {} indicadores.",
            years_requested, muns_ingested, muns_zero, muns_unavail, indicators_upserted
        ),
    })
}

pub async fn sync_srag_datasus_db(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
    years: &[i64],
    online: bool,
) -> StoreResult<SragSyncReport> {
    let eff_years: Vec<i64> = if years.is_empty() {
        vec![2024, 2025]
    } else {
        years.to_vec()
    };
    let cache_dir = source_cache_dir(Path::new("data/raw"), "srag");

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
    let mut ibge6_to_tid = HashMap::with_capacity(terr_rows.len());
    let mut scoped_tids = Vec::new();
    let mut scoped_set = std::collections::HashSet::new();
    for r in terr_rows {
        let tid = r.get_string(0)?;
        let ibge = r.get_string(1)?;
        let parent_id = r.get_string(2)?;
        if ibge.len() >= 6 {
            let ibge6 = ibge[..6].to_owned();
            if let Some(ref req) = norm_uf {
                if parent_id.strip_prefix("br-") == Some(req.as_str()) {
                    scoped_tids.push(tid.clone());
                    scoped_set.insert(tid.clone());
                    ibge6_to_tid.insert(ibge6, tid);
                }
            } else {
                scoped_tids.push(tid.clone());
                ibge6_to_tid.insert(ibge6, tid);
            }
        }
    }
    scoped_tids.sort();
    scoped_tids.dedup();
    let filter_set_opt = norm_uf.as_ref().map(|_| &scoped_set);

    let client = if online {
        Some(
            build_http_client(300)
                .map_err(|e| StoreError::BadRequest(format!("Erro cliente HTTP SRAG: {e}")))?,
        )
    } else {
        None
    };

    let mut parsed_years = Vec::new();
    for &year in &eff_years {
        let Some((url, fname, ref_period, is_prov)) = srag_source_spec(year) else {
            continue;
        };
        let dest = cache_dir.join(fname);
        if let Some(ref cli) = client
            && !dest.exists()
        {
            stream_download_to_cache(cli, &[url], &dest)
                .await
                .map_err(StoreError::BadRequest)?;
        }
        if !dest.exists() {
            continue;
        }
        let sha = sha256_file(&dest).unwrap_or_else(|_| sha256_hex(url.as_bytes()));
        let f = File::open(&dest).map_err(|e| {
            StoreError::BadRequest(format!("Falha ao abrir {}: {e}", dest.display()))
        })?;
        let (by_tid, rows_read, valid_res_rows, unmatched_res_rows) = stream_srag_csv_reader(
            BufReader::with_capacity(64 * 1024, f),
            &ibge6_to_tid,
            filter_set_opt,
        )?;
        parsed_years.push(SragYearParsed {
            stats: SragYearStats {
                year,
                source_url: url.to_owned(),
                reference_period: ref_period.to_owned(),
                is_provisional: is_prov,
                rows_read,
                valid_res_rows,
                unmatched_res_rows,
                payload_sha256: sha,
            },
            by_tid,
        });
    }

    if parsed_years.is_empty() {
        return Ok(SragSyncReport {
            status: String::from("source_unavailable"),
            years_requested: eff_years,
            yearly_stats: Vec::new(),
            municipalities_ingested: 0,
            municipalities_measured_zero: 0,
            municipalities_unavailable: scoped_tids.len(),
            indicators_upserted: 0,
            detail: String::from("Nenhum CSV SRAG baixado ou encontrado em cache."),
        });
    }

    persist_srag_years_db(db, &parsed_years, &scoped_tids, &eff_years)
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;

    #[test]
    fn uses_residence_not_notification_enforces_quorum_and_delays() {
        let mut map = HashMap::new();
        map.insert(String::from("261160"), String::from("br-pe-recife"));
        map.insert(String::from("260960"), String::from("br-pe-olinda"));
        map.insert(String::from("260410"), String::from("br-pe-caruaru"));

        // 5 casos em Recife (1 óbito, 2 UTI, 1 COVID, 5 amostras de atraso -> letalidade suprimida por acoplamento k<5!),
        // 2 casos em Olinda (abaixo de k<5 em casos, letalidade e atraso),
        // 6 casos / 5 óbitos em Caruaru (ambos >= 5 -> letalidade emitida),
        // atribuídos por CO_MUN_RES mesmo quando CO_MUN_NOT é outro município.
        let csv_2025 = "\"NU_NOTIFIC\";\"DT_NOTIFIC\";\"DT_SIN_PRI\";\"CO_MUN_NOT\";\"CO_MUN_RES\";\"UTI\";\"EVOLUCAO\";\"CLASSI_FIN\"\n\
            1;\"2025-02-10\";\"2025-02-05\";\"355030\";\"261160\";\"1\";\"2\";\"5\"\n\
            2;\"2025-02-11\";\"2025-02-09\";\"355030\";\"261160\";\"1\";\"1\";\"4\"\n\
            3;\"2025-02-12\";\"2025-02-10\";\"355030\";\"261160\";\"2\";\"1\";\"4\"\n\
            4;\"2025-02-13\";\"2025-02-10\";\"355030\";\"261160\";\"2\";\"1\";\"4\"\n\
            5;\"2025-02-14\";\"2025-02-12\";\"355030\";\"261160\";\"2\";\"1\";\"4\"\n\
            6;\"2025-02-10\";\"2025-02-20\";\"261160\";\"260960\";\"1\";\"2\";\"5\"\n\
            7;\"2025-02-15\";\"2025-02-13\";\"261160\";\"260960\";\"2\";\"1\";\"4\"\n\
            8;\"2025-02-10\";\"2025-02-06\";\"261160\";\"260410\";\"1\";\"2\";\"5\"\n\
            9;\"2025-02-11\";\"2025-02-07\";\"261160\";\"260410\";\"1\";\"2\";\"4\"\n\
            10;\"2025-02-12\";\"2025-02-08\";\"261160\";\"260410\";\"1\";\"2\";\"4\"\n\
            11;\"2025-02-13\";\"2025-02-09\";\"261160\";\"260410\";\"1\";\"2\";\"4\"\n\
            12;\"2025-02-14\";\"2025-02-10\";\"261160\";\"260410\";\"1\";\"2\";\"4\"\n\
            13;\"2025-02-15\";\"2025-02-11\";\"261160\";\"260410\";\"2\";\"1\";\"4\"\n";

        let (by_tid, read, valid, unmatched) =
            stream_srag_csv_reader(BufReader::new(csv_2025.as_bytes()), &map, None).expect("srag");
        assert_eq!((read, valid, unmatched), (13, 13, 0));

        let rec = by_tid.get("br-pe-recife").expect("recife");
        assert_eq!((rec.casos, rec.uti, rec.obitos, rec.covid_casos), (5, 2, 1, 1));
        assert_eq!((rec.delay_days_sum, rec.delay_samples), (14, 5));

        let oli = by_tid.get("br-pe-olinda").expect("olinda");
        assert_eq!(oli.casos, 2);
        assert_eq!(oli.delay_samples, 1);

        let car = by_tid.get("br-pe-caruaru").expect("caruaru");
        assert_eq!((car.casos, car.obitos, car.delay_samples), (6, 5, 6));

        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                        ('br-pe', 'br', 'state', 'Pernambuco', '26', '2026-01-01T00:00:00Z'),
                        ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z'),
                        ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', '2026-01-01T00:00:00Z'),
                        ('br-pe-caruaru', 'br-pe', 'municipality', 'Caruaru', '2604106', '2026-01-01T00:00:00Z'),
                        ('br-pe-jaboatao', 'br-pe', 'municipality', 'Jaboatão', '2607901', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let parsed = vec![SragYearParsed {
            stats: SragYearStats {
                year: 2025,
                source_url: SRAG_2025_URL.to_owned(),
                reference_period: String::from("2025-cut-2025-12-01"),
                is_provisional: true,
                rows_read: read,
                valid_res_rows: valid,
                unmatched_res_rows: unmatched,
                payload_sha256: String::from("deadbeef0123456789"),
            },
            by_tid,
        }];
        let rep = persist_srag_years_db(
            &db,
            &parsed,
            &[
                String::from("br-pe-recife"),
                String::from("br-pe-olinda"),
                String::from("br-pe-caruaru"),
                String::from("br-pe-jaboatao"),
            ],
            &[2025],
        )
        .expect("persist");
        assert_eq!(rep.municipalities_ingested, 3);
        assert_eq!(rep.municipalities_measured_zero, 1);

        // Recife tem obitos=1 (<5): óbitos E taxa de letalidade devem ser suprimidos para impedir regra de três!
        let rec_obitos = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id='br-pe-recife' AND metric_key='srag_obitos_total'",
                &[],
            )
            .unwrap();
        assert!(rec_obitos.is_none());
        let rec_let = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id='br-pe-recife' AND metric_key='srag_taxa_letalidade_pct'",
                &[],
            )
            .unwrap();
        assert!(rec_let.is_none());
        // Recife tem delay_samples=5 (>=5) e casos=5 (>=5): atraso médio é emitido (14/5 = 2.8 dias = 28_000).
        let rec_delay = db
            .query_opt(
                "SELECT metric_value_x10000, is_provisional FROM territory_indicators WHERE territory_id='br-pe-recife' AND metric_key='srag_atraso_notificacao_medio_dias'",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(rec_delay.get_i64(0).unwrap(), 28_000);
        assert_eq!(rec_delay.get_i64(1).unwrap(), 1);

        // Caruaru tem casos=6 (>=5) e obitos=5 (>=5): óbitos (50_000) e letalidade (5/6*100 = 83.3333% = 833_333) são emitidos.
        let car_let = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id='br-pe-caruaru' AND metric_key='srag_taxa_letalidade_pct'",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(car_let.get_i64(0).unwrap(), 833_333);

        // Olinda tem casos=2 (<5) e delay_samples=1 (<5): casos, letalidade e atraso NÃO podem ser emitidos!
        let oli_casos = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id='br-pe-olinda' AND metric_key='srag_casos_total'",
                &[],
            )
            .unwrap();
        assert!(oli_casos.is_none());
        let oli_let = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id='br-pe-olinda' AND metric_key='srag_taxa_letalidade_pct'",
                &[],
            )
            .unwrap();
        assert!(oli_let.is_none());
        let oli_delay = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id='br-pe-olinda' AND metric_key='srag_atraso_notificacao_medio_dias'",
                &[],
            )
            .unwrap();
        assert!(oli_delay.is_none());

        // Proveniência: source_url e payload_sha256 NÃO podem estar invertidos em ingested nem em measured_zero.
        let rec_prov = db
            .query_opt(
                "SELECT source_url, payload_sha256 FROM territory_data_provenance WHERE territory_id='br-pe-recife' AND source_code='opendatasus_srag'",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(rec_prov.get_opt_string(0).unwrap().as_deref(), Some(SRAG_2025_URL));
        assert_eq!(rec_prov.get_opt_string(1).unwrap().as_deref(), Some("deadbeef0123456789"));

        let jab_prov = db
            .query_opt(
                "SELECT source_url, payload_sha256 FROM territory_data_provenance WHERE territory_id='br-pe-jaboatao' AND source_code='opendatasus_srag'",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(jab_prov.get_opt_string(0).unwrap().as_deref(), Some(SRAG_2025_URL));
        assert_eq!(jab_prov.get_opt_string(1).unwrap().as_deref(), Some("deadbeef0123456789"));
    }

    #[test]
    fn persist_srag_source_unavailable_keeps_url_and_sha_order_and_zero_obitos_emits_zero_rate() {
        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br-pe-petrolina', NULL, 'municipality', 'Petrolina', '2611101', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        // 1. source_unavailable deve gravar source_url = SRAG_2024_URL e payload_sha256 = NULL
        let rep_unavail = persist_srag_years_db(
            &db,
            &[],
            &[String::from("br-pe-petrolina")],
            &[2024],
        )
        .expect("unavail");
        assert_eq!(rep_unavail.municipalities_unavailable, 1);
        let prov_unavail = db
            .query_opt(
                "SELECT status, source_url, payload_sha256 FROM territory_data_provenance WHERE territory_id='br-pe-petrolina' AND source_code='opendatasus_srag'",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(prov_unavail.get_string(0).unwrap(), "source_unavailable");
        assert_eq!(prov_unavail.get_opt_string(1).unwrap().as_deref(), Some(SRAG_2024_URL));
        assert_eq!(prov_unavail.get_opt_string(2).unwrap(), None);

        // 2. casos=5 e obitos=0 (MeasuredZero explícito) deve emitir srag_obitos_total=0 e srag_taxa_letalidade_pct=0
        let mut by_tid = BTreeMap::new();
        by_tid.insert(
            String::from("br-pe-petrolina"),
            SragMunAgg {
                casos: 5,
                uti: 0,
                obitos: 0,
                covid_casos: 0,
                delay_days_sum: 10,
                delay_samples: 5,
            },
        );
        let parsed = vec![SragYearParsed {
            stats: SragYearStats {
                year: 2024,
                source_url: SRAG_2024_URL.to_owned(),
                reference_period: String::from("2024-cut-2025-06-26"),
                is_provisional: false,
                rows_read: 5,
                valid_res_rows: 5,
                unmatched_res_rows: 0,
                payload_sha256: String::from("sha2024ok"),
            },
            by_tid,
        }];
        persist_srag_years_db(&db, &parsed, &[String::from("br-pe-petrolina")], &[2024])
            .expect("persist zero obitos");
        let pet_let = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id='br-pe-petrolina' AND metric_key='srag_taxa_letalidade_pct'",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(pet_let.get_i64(0).unwrap(), 0);
    }
}
