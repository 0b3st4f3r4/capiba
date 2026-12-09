//! Conectores Oficiais IPEA Data OData v4 (`ADH_IDHM`, `ADH_GINI`, `AVIOL12_THOMIC`)
//! e INPE BDQueimadas Mensal (Focos de Calor / Superfície Vital — Eixo C).

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{
    ProvenanceMeta, upsert_data_provenance_db, upsert_data_provenance_with_meta_db,
};
use chrono::{Datelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::csv::{
    decode_latin1_or_utf8, detect_csv_delimiter, digits_only, normalize_header_key,
    parse_delimited_line,
};
use crate::common::hash::{sha256_file, sha256_hex};
use crate::common::http::{
    build_http_client, get_bytes_with_retry, source_cache_dir, stream_download_to_cache,
};

pub const IPEA_IDHM_URL: &str =
    "https://www.ipeadata.gov.br/api/odata4/ValoresSerie(SERCODIGO='ADH_IDHM')";
pub const IPEA_GINI_URL: &str =
    "https://www.ipeadata.gov.br/api/odata4/ValoresSerie(SERCODIGO='ADH_GINI')";
pub const IPEA_HOMIC_URL: &str =
    "https://www.ipeadata.gov.br/api/odata4/ValoresSerie(SERCODIGO='AVIOL12_THOMIC')";
pub const INPE_QUEIMADAS_MENSAL_BASE: &str =
    "https://dataserver-coids.inpe.br/queimadas/queimadas/focos/csv/mensal/Brasil";

#[derive(Debug, Clone)]
pub struct IpeaLatestPoint {
    pub ibge7: String,
    pub year: i64,
    pub value: f64,
}

#[derive(Debug, Clone, Default)]
pub struct InpeMunAgg {
    pub focos_count: usize,
    pub multisat_focos_count: usize,
    pub max_dias_sem_chuva: f64,
    pub has_valid_max_dias: bool,
    pub sum_risco_fogo: f64,
    pub valid_risco_count: usize,
    pub total_frp: f64,
    pub has_valid_frp: bool,
    pub multisat_max_dias_sem_chuva: f64,
    pub multisat_has_valid_max_dias: bool,
    pub multisat_sum_risco_fogo: f64,
    pub multisat_valid_risco_count: usize,
    pub multisat_total_frp: f64,
    pub multisat_has_valid_frp: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpeaInpeSyncReport {
    pub ipea_municipalities_touched: usize,
    pub ipea_indicators_upserted: usize,
    pub ipea_payload_sha256: Option<String>,
    pub inpe_year_month: Option<String>,
    pub inpe_rows_read: usize,
    pub inpe_municipalities_touched: usize,
    pub inpe_indicators_upserted: usize,
    pub inpe_payload_sha256: Option<String>,
}

/// Extrai todos os anos disponíveis por município (`NIVNOME == "Municípios"` e `TERCODIGO` 7 dígitos).
pub(crate) fn parse_ipea_odata_all_years(raw_bytes: &[u8]) -> Vec<IpeaLatestPoint> {
    let Ok(val) = serde_json::from_slice::<Value>(raw_bytes) else {
        return Vec::new();
    };
    let Some(items) = val.get("value").and_then(Value::as_array) else {
        return Vec::new();
    };

    let mut by_key: HashMap<(String, i64), IpeaLatestPoint> = HashMap::new();
    for it in items {
        let niv = it.get("NIVNOME").and_then(Value::as_str).unwrap_or("");
        if !niv.to_lowercase().contains("munic") {
            continue;
        }
        let ter = digits_only(it.get("TERCODIGO").and_then(Value::as_str).unwrap_or(""));
        if ter.len() != 7 {
            continue;
        }
        let Some(year) = it
            .get("VALDATA")
            .and_then(Value::as_str)
            .and_then(|s| s.get(0..4))
            .and_then(|y| y.parse::<i64>().ok())
        else {
            continue;
        };
        let Some(v) = it
            .get("VALVALOR")
            .and_then(Value::as_f64)
            .filter(|x| x.is_finite() && *x >= 0.0)
        else {
            continue;
        };

        by_key.insert(
            (ter.clone(), year),
            IpeaLatestPoint {
                ibge7: ter,
                year,
                value: v,
            },
        );
    }
    let mut out: Vec<IpeaLatestPoint> = by_key.into_values().collect();
    out.sort_by(|a, b| a.ibge7.cmp(&b.ibge7).then_with(|| a.year.cmp(&b.year)));
    out
}

/// Extrai o último ano disponível por município (compatibilidade).
#[cfg(all(test, feature = "sqlite"))]
pub(crate) fn parse_ipea_odata_latest(raw_bytes: &[u8]) -> HashMap<String, IpeaLatestPoint> {
    let mut latest: HashMap<String, IpeaLatestPoint> = HashMap::new();
    for pt in parse_ipea_odata_all_years(raw_bytes) {
        let replace = latest.get(&pt.ibge7).is_none_or(|cur| pt.year >= cur.year);
        if replace {
            latest.insert(pt.ibge7.clone(), pt);
        }
    }
    latest
}

pub(crate) fn parse_inpe_queimadas_csv(raw_bytes: &[u8]) -> (usize, HashMap<String, InpeMunAgg>) {
    let text = decode_latin1_or_utf8(raw_bytes);
    let mut lines = text.lines();
    let Some(header) = lines.next() else {
        return (0, HashMap::new());
    };
    let delim = detect_csv_delimiter(header);
    let headers: HashMap<String, usize> = parse_delimited_line(header, delim)
        .into_iter()
        .enumerate()
        .map(|(i, h)| (normalize_header_key(&h), i))
        .collect();
    let find_col = |names: &[&str]| names.iter().find_map(|&n| headers.get(n).copied());

    let i_mun = find_col(&["municipio_id", "id_municipio", "codigo_ibge"]);
    let i_sat = find_col(&["satelite", "satellite"]);
    let i_dias = find_col(&["numero_dias_sem_chuva", "dias_sem_chuva"]);
    let i_risco = find_col(&["risco_fogo"]);
    let i_frp = find_col(&["frp"]);

    let mut rows_read = 0_usize;
    let mut agg: HashMap<String, InpeMunAgg> = HashMap::new();

    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let cols = parse_delimited_line(line, delim);
        let get = |idx: Option<usize>| idx.and_then(|i| cols.get(i)).map(|s| s.trim());
        let ibge7 = digits_only(get(i_mun).unwrap_or(""));
        if ibge7.len() != 7 {
            continue;
        }
        rows_read += 1;
        let entry = agg.entry(ibge7).or_default();
        entry.multisat_focos_count += 1;

        let dias_opt = get(i_dias)
            .and_then(|s| s.replace(',', ".").parse::<f64>().ok())
            .filter(|d| d.is_finite() && *d >= 0.0);
        if let Some(d) = dias_opt
            && (!entry.multisat_has_valid_max_dias || d > entry.multisat_max_dias_sem_chuva)
        {
            entry.multisat_max_dias_sem_chuva = d;
            entry.multisat_has_valid_max_dias = true;
        }
        // Sentinela INPE `-999` fica fora de 0.0..=1.0 -> ignorada (nunca vira 0.0)
        let risco_opt = get(i_risco)
            .and_then(|s| s.replace(',', ".").parse::<f64>().ok())
            .filter(|r| r.is_finite() && (0.0..=1.0).contains(r));
        if let Some(r) = risco_opt {
            entry.multisat_sum_risco_fogo += r;
            entry.multisat_valid_risco_count += 1;
        }
        let frp_opt = get(i_frp)
            .and_then(|s| s.replace(',', ".").parse::<f64>().ok())
            .filter(|f| f.is_finite() && *f >= 0.0);
        if let Some(f) = frp_opt {
            entry.multisat_total_frp += f;
            entry.multisat_has_valid_frp = true;
        }

        // DEC-062: série primária comparável filtra satélite de referência AQUA_M-T quando coluna `satelite` existe
        let is_aqua = match i_sat {
            Some(idx) => get(Some(idx))
                .is_some_and(|s| s.eq_ignore_ascii_case("AQUA_M-T")),
            None => true,
        };
        if !is_aqua {
            continue;
        }

        entry.focos_count += 1;

        if let Some(d) = dias_opt
            && (!entry.has_valid_max_dias || d > entry.max_dias_sem_chuva)
        {
            entry.max_dias_sem_chuva = d;
            entry.has_valid_max_dias = true;
        }
        if let Some(r) = risco_opt {
            entry.sum_risco_fogo += r;
            entry.valid_risco_count += 1;
        }
        if let Some(f) = frp_opt {
            entry.total_frp += f;
            entry.has_valid_frp = true;
        }
    }

    (rows_read, agg)
}

pub struct IpeaSeriesSpec<'a> {
    pub metric_key: &'static str,
    pub unit: &'static str,
    pub source_name: &'static str,
    pub source_url: &'a str,
    pub points: &'a [IpeaLatestPoint],
}

pub fn persist_ipea_series_db(
    db: &CivicSqlDb,
    series: &[IpeaSeriesSpec<'_>],
    payload_sha256: &str,
) -> StoreResult<(usize, usize)> {
    let mun_by_ibge: HashMap<String, String> = db
        .query_rows(
            "SELECT ibge_code, id FROM territories WHERE level = 'municipality' AND ibge_code IS NOT NULL",
            &[],
        )?
        .into_iter()
        .map(|r| Ok((r.get_string(0)?, r.get_string(1)?)))
        .collect::<StoreResult<HashMap<_, _>>>()?;

    let now = utc_now_iso();
    let mut touched: BTreeSet<String> = BTreeSet::new();
    let mut counts_by_tid: HashMap<String, (i64, i64)> = HashMap::new();
    let mut upserted = 0_usize;

    let ind_sql = "INSERT INTO territory_indicators (
            territory_id, metric_key, metric_value_x10000, unit, reference_year,
            source_name, source_url, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
            metric_value_x10000 = excluded.metric_value_x10000,
            updated_at = excluded.updated_at";

    db.in_transaction(|tx| {
        for spec in series {
            for pt in spec.points {
                let Some(tid) = mun_by_ibge.get(&pt.ibge7) else {
                    continue;
                };
                let Some(scaled) = crate::common::checked_scale_metric_x10000(pt.value) else {
                    continue;
                };
                tx.execute(
                    ind_sql,
                    &[
                        SqlParam::from(tid),
                        SqlParam::from(spec.metric_key),
                        SqlParam::Int(scaled),
                        SqlParam::from(spec.unit),
                        SqlParam::Int(pt.year),
                        SqlParam::from(spec.source_name),
                        SqlParam::from(spec.source_url),
                        SqlParam::from(&now),
                    ],
                )?;
                upserted += 1;
                touched.insert(tid.clone());
                let entry = counts_by_tid.entry(tid.clone()).or_insert((0, pt.year));
                entry.0 += 1;
                entry.1 = entry.1.max(pt.year);
            }
        }

        for (tid, (cnt, max_yr)) in &counts_by_tid {
            upsert_data_provenance_db(
                tx,
                tid,
                "C",
                "ipeadata_indicadores",
                "IPEA Data — IDHM, Índice de Gini e Taxa de Homicídios",
                "ingested",
                Some(*max_yr),
                *cnt,
                Some(IPEA_HOMIC_URL),
                Some(payload_sha256),
                &format!("{cnt} indicadores sociais/violência IPEA Data ingeridos (ref. até {max_yr})."),
                &now,
            )?;
        }

        Ok(())
    })?;

    Ok((touched.len(), upserted))
}

fn infer_period_from_inpe_source_url(ref_year: i64, source_url: &str) -> String {
    if let Some(pos) = source_url.rfind("focos_mensal_br_") {
        let rest = &source_url[pos + "focos_mensal_br_".len()..];
        let digits: String = rest.chars().take(6).collect();
        if digits.len() == 6
            && digits.bytes().all(|b| b.is_ascii_digit())
            && let (Ok(y), Ok(m)) = (digits[..4].parse::<i64>(), digits[4..6].parse::<u32>())
            && (1..=12).contains(&m)
        {
            return format!("{y}-{m:02}");
        }
    }
    ref_year.to_string()
}

pub fn persist_inpe_queimadas_db(
    db: &CivicSqlDb,
    agg: &HashMap<String, InpeMunAgg>,
    ref_year: i64,
    payload_sha256: &str,
    source_url: &str,
) -> StoreResult<(usize, usize)> {
    let ref_period = infer_period_from_inpe_source_url(ref_year, source_url);
    persist_inpe_queimadas_with_period_db(
        db,
        agg,
        ref_year,
        &ref_period,
        false,
        payload_sha256,
        source_url,
    )
}

pub fn persist_inpe_queimadas_with_period_db(
    db: &CivicSqlDb,
    agg: &HashMap<String, InpeMunAgg>,
    ref_year: i64,
    ref_period: &str,
    is_full_year: bool,
    payload_sha256: &str,
    source_url: &str,
) -> StoreResult<(usize, usize)> {
    let mun_by_ibge: HashMap<String, String> = db
        .query_rows(
            "SELECT ibge_code, id FROM territories WHERE level = 'municipality' AND ibge_code IS NOT NULL",
            &[],
        )?
        .into_iter()
        .map(|r| Ok((r.get_string(0)?, r.get_string(1)?)))
        .collect::<StoreResult<HashMap<_, _>>>()?;

    let now = utc_now_iso();
    let is_prov_flag = i64::from(!is_full_year);
    let mut touched = 0_usize;
    let mut upserted = 0_usize;

    let ind_sql = "INSERT INTO territory_indicators (
            territory_id, metric_key, metric_value_x10000, unit, reference_year,
            source_name, source_url, is_provisional, reference_period, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, 'INPE — BDQueimadas / Programa Queimadas (Oficial)', ?6, ?7, ?8, ?9)
         ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
            metric_value_x10000 = excluded.metric_value_x10000,
            is_provisional = excluded.is_provisional,
            reference_period = excluded.reference_period,
            updated_at = excluded.updated_at";

    let peak_sql = "INSERT INTO territory_indicators (
            territory_id, metric_key, metric_value_x10000, unit, reference_year,
            source_name, source_url, is_provisional, reference_period, updated_at
         ) VALUES (?1, 'focos_queimadas_pico_mensal', ?2, 'focos', ?3, 'INPE — BDQueimadas / Programa Queimadas (Oficial)', ?4, ?5, ?6, ?7)
         ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
            metric_value_x10000 = MAX(territory_indicators.metric_value_x10000, excluded.metric_value_x10000),
            is_provisional = excluded.is_provisional,
            updated_at = excluded.updated_at,
            reference_period = CASE
                WHEN excluded.metric_value_x10000 >= territory_indicators.metric_value_x10000
                THEN excluded.reference_period
                ELSE territory_indicators.reference_period
            END";

    let risco_pico_sql = "INSERT INTO territory_indicators (
            territory_id, metric_key, metric_value_x10000, unit, reference_year,
            source_name, source_url, is_provisional, reference_period, updated_at
         ) VALUES (?1, ?2, ?3, 'indice_0_1', ?4, 'INPE — BDQueimadas / Programa Queimadas (Oficial)', ?5, ?6, ?7, ?8)
         ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
            metric_value_x10000 = MAX(territory_indicators.metric_value_x10000, excluded.metric_value_x10000),
            is_provisional = excluded.is_provisional,
            updated_at = excluded.updated_at,
            reference_period = CASE
                WHEN excluded.metric_value_x10000 >= territory_indicators.metric_value_x10000
                THEN excluded.reference_period
                ELSE territory_indicators.reference_period
            END";

    if agg.is_empty() {
        db.in_transaction(|tx| {
            for tid in mun_by_ibge.values() {
                touched += 1;
                let prov_meta = ProvenanceMeta {
                    source_total_records: None,
                    is_truncated: true,
                    reference_period: Some(ref_period),
                    is_provisional: true,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    "inpe_bdqueimadas",
                    "INPE — Programa Queimadas / Focos Mensais (Superfície Vital)",
                    "source_unavailable",
                    Some(ref_year),
                    0,
                    Some(source_url),
                    (!payload_sha256.is_empty()).then_some(payload_sha256),
                    "Arquivo/endpoint INPE BDQueimadas indisponível ou sem registros válidos na base nacional (data_provenance=missing_sensor_outage; zero falso recusado e mês seco preservado).",
                    &now,
                    &prov_meta,
                )?;
            }
            Ok(())
        })?;
        return Ok((touched, 0));
    }

    db.in_transaction(|tx| {
        for (ibge7, tid) in &mun_by_ibge {
            touched += 1;
            let m_opt = agg.get(ibge7);
            let focos_aqua = m_opt.map_or(0, |m| m.focos_count);
            let focos_multisat = m_opt.map_or(0, |m| m.multisat_focos_count);

            let mut metrics: Vec<(&str, f64, &str)> = vec![
                ("focos_queimadas_mes", focos_aqua as f64, "focos"),
                ("focos_queimadas_multisat_mes", focos_multisat as f64, "focos"),
            ];
            let mut risco_pico_aqua: Option<f64> = None;
            let mut risco_pico_ms: Option<f64> = None;

            if let Some(m) = m_opt {
                if m.focos_count > 0 {
                    if m.has_valid_max_dias {
                        metrics.push((
                            "queimadas_max_dias_sem_chuva",
                            m.max_dias_sem_chuva,
                            "dias",
                        ));
                    }
                    if m.valid_risco_count > 0 {
                        let avg_risco = m.sum_risco_fogo / (m.valid_risco_count as f64);
                        metrics.push(("queimadas_risco_fogo_medio", avg_risco, "indice_0_1"));
                        if avg_risco.is_finite() && (0.0..=1.0).contains(&avg_risco) {
                            risco_pico_aqua = Some(avg_risco);
                        }
                    }
                    if m.has_valid_frp {
                        metrics.push(("queimadas_frp_total_mw", m.total_frp, "MW"));
                    }
                }
                if m.multisat_focos_count > 0 {
                    if m.multisat_has_valid_max_dias {
                        metrics.push((
                            "queimadas_multisat_max_dias_sem_chuva",
                            m.multisat_max_dias_sem_chuva,
                            "dias",
                        ));
                    }
                    if m.multisat_valid_risco_count > 0 {
                        let avg_risco_ms =
                            m.multisat_sum_risco_fogo / (m.multisat_valid_risco_count as f64);
                        metrics.push((
                            "queimadas_risco_fogo_multisat_medio",
                            avg_risco_ms,
                            "indice_0_1",
                        ));
                        if avg_risco_ms.is_finite() && (0.0..=1.0).contains(&avg_risco_ms) {
                            risco_pico_ms = Some(avg_risco_ms);
                        }
                    }
                    if m.multisat_has_valid_frp {
                        metrics.push((
                            "queimadas_frp_multisat_total_mw",
                            m.multisat_total_frp,
                            "MW",
                        ));
                    }
                }
            }

            for (key, val, unit) in metrics {
                let Some(scaled) = crate::common::checked_scale_metric_x10000(val) else {
                    continue;
                };
                tx.execute(
                    ind_sql,
                    &[
                        SqlParam::from(tid),
                        SqlParam::from(key),
                        SqlParam::Int(scaled),
                        SqlParam::from(unit),
                        SqlParam::Int(ref_year),
                        SqlParam::from(source_url),
                        SqlParam::Int(is_prov_flag),
                        SqlParam::from(ref_period),
                        SqlParam::from(&now),
                    ],
                )?;
                upserted += 1;
            }

            for (pico_key, pico_val_opt) in [
                ("queimadas_risco_fogo_pico_anual", risco_pico_aqua),
                ("queimadas_risco_fogo_multisat_pico_anual", risco_pico_ms),
            ] {
                if let Some(pico_val) = pico_val_opt
                    && let Some(pico_scaled) = crate::common::checked_scale_metric_x10000(pico_val)
                {
                    tx.execute(
                        risco_pico_sql,
                        &[
                            SqlParam::from(tid),
                            SqlParam::from(pico_key),
                            SqlParam::Int(pico_scaled),
                            SqlParam::Int(ref_year),
                            SqlParam::from(source_url),
                            SqlParam::Int(is_prov_flag),
                            SqlParam::from(ref_period),
                            SqlParam::from(&now),
                        ],
                    )?;
                    upserted += 1;
                }
            }

            // Preserva o pico sazonal anual no exercício sem sobrescrita destrutiva por meses chuvosos.
            if let Some(peak_scaled) = crate::common::checked_scale_metric_x10000(focos_aqua as f64) {
                tx.execute(
                    peak_sql,
                    &[
                        SqlParam::from(tid),
                        SqlParam::Int(peak_scaled),
                        SqlParam::Int(ref_year),
                        SqlParam::from(source_url),
                        SqlParam::Int(is_prov_flag),
                        SqlParam::from(ref_period),
                        SqlParam::from(&now),
                    ],
                )?;
                upserted += 1;
            }

            let prov_meta = ProvenanceMeta {
                source_total_records: Some(if focos_aqua > 0 { focos_aqua as i64 } else { 0 }),
                is_truncated: false,
                reference_period: Some(ref_period),
                is_provisional: !is_full_year,
                budget_basis: None,
            };

            if let Some(m) = m_opt
                && m.focos_count > 0
            {
                let risco_desc = if m.valid_risco_count > 0 {
                    format!(
                        "risco médio {:.2}",
                        m.sum_risco_fogo / (m.valid_risco_count as f64)
                    )
                } else {
                    String::from("risco n/d (-999 omitido)")
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    "inpe_bdqueimadas",
                    "INPE — Programa Queimadas / Focos Mensais (Superfície Vital)",
                    "ingested",
                    Some(ref_year),
                    m.focos_count as i64,
                    Some(source_url),
                    Some(payload_sha256),
                    &format!(
                        "{} focos AQUA_M-T detectados no mês ({} multi-satélite, {risco_desc}, FRP {:.1} MW; data_provenance=observed).",
                        m.focos_count, m.multisat_focos_count, m.total_frp
                    ),
                    &now,
                    &prov_meta,
                )?;
            } else {
                let (prov_status, detail) = if agg.is_empty() {
                    (
                        "source_unavailable",
                        String::from(
                            "Arquivo mensal INPE BDQueimadas sem registros válidos na base nacional (data_provenance=missing_sensor_outage).",
                        ),
                    )
                } else if focos_multisat > 0 {
                    (
                        "measured_zero",
                        format!(
                            "0 focos AQUA_M-T detectados no mês ({focos_multisat} focos multi-satélite ativos preservados em faixa própria; data_provenance=missing_sensor_outage para passagem AQUA_M-T).",
                        ),
                    )
                } else {
                    (
                        "measured_zero",
                        String::from(
                            "0 focos de calor INPE detectados no mês na base nacional (data_provenance=observed; zero medido).",
                        ),
                    )
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    "inpe_bdqueimadas",
                    "INPE — Programa Queimadas / Focos Mensais (Superfície Vital)",
                    prov_status,
                    Some(ref_year),
                    0,
                    Some(source_url),
                    Some(payload_sha256),
                    &detail,
                    &now,
                    &prov_meta,
                )?;
            }
        }
        Ok(())
    })?;

    Ok((touched, upserted))
}

fn candidate_inpe_year_months() -> Vec<(i64, u32, String)> {
    let now = Utc::now().date_naive();
    let mut y = now.year();
    let mut m = now.month() as i32;
    let mut out = Vec::new();
    for _ in 0..3 {
        out.push((i64::from(y), m as u32, format!("{y}{m:02}")));
        m -= 1;
        if m == 0 {
            m = 12;
            y -= 1;
        }
    }
    out
}

/// Sincroniza IPEA Data (`ADH_IDHM`, `ADH_GINI`, `AVIOL12_THOMIC`) e INPE BDQueimadas mensal.
pub async fn sync_ipea_inpe_db(
    db: &CivicSqlDb,
    raw_cache_dir: &Path,
    online: bool,
    run_ipea: bool,
    run_inpe: bool,
) -> StoreResult<IpeaInpeSyncReport> {
    db.init_schema()?;
    let mut rep = IpeaInpeSyncReport {
        ipea_municipalities_touched: 0,
        ipea_indicators_upserted: 0,
        ipea_payload_sha256: None,
        inpe_year_month: None,
        inpe_rows_read: 0,
        inpe_municipalities_touched: 0,
        inpe_indicators_upserted: 0,
        inpe_payload_sha256: None,
    };

    if run_ipea {
        let ipea_dir = source_cache_dir(raw_cache_dir, "ipea");
        std::fs::create_dir_all(&ipea_dir)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao criar cache IPEA: {e}")))?;

        let client = if online {
            Some(
                build_http_client(120)
                    .map_err(|e| StoreError::BadRequest(format!("Erro HTTP IPEA: {e}")))?,
            )
        } else {
            None
        };

        let load_or_fetch = async |fname: &str, url: &str| -> Option<Vec<u8>> {
            let p = ipea_dir.join(fname);
            if p.is_file() && p.metadata().map(|m| m.len() > 50).unwrap_or(false) {
                return std::fs::read(&p).ok();
            }
            let cli = client.as_ref()?;
            let (status, bytes) = get_bytes_with_retry(cli, url, &[], 1).await.ok()?;
            if (200..300).contains(&status) && !bytes.is_empty() {
                let _ = std::fs::write(&p, &bytes);
                Some(bytes)
            } else {
                None
            }
        };

        let b_idhm = load_or_fetch("adh_idhm.json", IPEA_IDHM_URL).await;
        let b_gini = load_or_fetch("adh_gini.json", IPEA_GINI_URL).await;
        let b_homic = load_or_fetch("aviol12_thomic.json", IPEA_HOMIC_URL).await;

        let mut combined = Vec::new();
        let m_idhm = b_idhm
            .as_ref()
            .map(|b| {
                combined.extend_from_slice(b);
                parse_ipea_odata_all_years(b)
            })
            .unwrap_or_default();
        let m_gini = b_gini
            .as_ref()
            .map(|b| {
                combined.extend_from_slice(b);
                parse_ipea_odata_all_years(b)
            })
            .unwrap_or_default();
        let m_homic = b_homic
            .as_ref()
            .map(|b| {
                combined.extend_from_slice(b);
                parse_ipea_odata_all_years(b)
            })
            .unwrap_or_default();

        if !combined.is_empty() {
            let hash = sha256_hex(&combined);
            let series_specs = [
                IpeaSeriesSpec {
                    metric_key: "idhm",
                    unit: "indice_0_1",
                    source_name: "IPEA Data / Atlas Brasil — IDHM",
                    source_url: IPEA_IDHM_URL,
                    points: &m_idhm,
                },
                IpeaSeriesSpec {
                    metric_key: "indice_gini",
                    unit: "indice_0_1",
                    source_name: "IPEA Data / Atlas Brasil — Índice de Gini",
                    source_url: IPEA_GINI_URL,
                    points: &m_gini,
                },
                IpeaSeriesSpec {
                    metric_key: "taxa_homicidios_100k",
                    unit: "por_100k_hab",
                    source_name: "IPEA Data — Taxa de Homicídios (AVIOL12_THOMIC)",
                    source_url: IPEA_HOMIC_URL,
                    points: &m_homic,
                },
            ];
            let (t, u) = persist_ipea_series_db(db, &series_specs, &hash)?;
            rep.ipea_municipalities_touched = t;
            rep.ipea_indicators_upserted = u;
            rep.ipea_payload_sha256 = Some(hash);
        }
    }

    if run_inpe {
        let inpe_dir = source_cache_dir(raw_cache_dir, "inpe");
        std::fs::create_dir_all(&inpe_dir)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao criar cache INPE: {e}")))?;

        let mut chosen: Option<(i64, u32, String, PathBuf, String)> = None;
        let mut had_http_attempt = false;
        for (yr, month, ym) in candidate_inpe_year_months() {
            let p = inpe_dir.join(format!("focos_mensal_br_{ym}.csv"));
            let url = format!("{INPE_QUEIMADAS_MENSAL_BASE}/focos_mensal_br_{ym}.csv");
            if p.is_file()
                && p.metadata().map(|m| m.len() > 100).unwrap_or(false)
                && let Ok(bytes) = std::fs::read(&p)
            {
                let head = std::str::from_utf8(&bytes[..bytes.len().min(256)])
                    .unwrap_or("")
                    .trim_start()
                    .to_ascii_lowercase();
                if !head.starts_with("<!doctype") && !head.starts_with("<html") {
                    let (rows_check, agg_check) = parse_inpe_queimadas_csv(&bytes);
                    if rows_check > 0 && !agg_check.is_empty() {
                        chosen = Some((yr, month, ym, p, url));
                        break;
                    }
                }
            }
            if online {
                had_http_attempt = true;
                let client = build_http_client(120)
                    .map_err(|e| StoreError::BadRequest(format!("Erro HTTP INPE: {e}")))?;
                if let Ok((u, _)) = stream_download_to_cache(&client, &[url.as_str()], &p).await
                    && let Ok(bytes) = std::fs::read(&p)
                {
                    let head = std::str::from_utf8(&bytes[..bytes.len().min(256)])
                        .unwrap_or("")
                        .trim_start()
                        .to_ascii_lowercase();
                    let (rows_check, agg_check) = parse_inpe_queimadas_csv(&bytes);
                    if !head.starts_with("<!doctype")
                        && !head.starts_with("<html")
                        && rows_check > 0
                        && !agg_check.is_empty()
                    {
                        chosen = Some((yr, month, ym, p, u));
                        break;
                    }
                    let _ = std::fs::remove_file(&p);
                }
            }
        }

        if let Some((yr, month, ym, csv_path, used_url)) = chosen {
            let hash = sha256_file(&csv_path)?;
            let bytes = std::fs::read(&csv_path)
                .map_err(|e| StoreError::BadRequest(format!("Erro leitura CSV INPE: {e}")))?;
            let (rows_read, agg) = parse_inpe_queimadas_csv(&bytes);
            let ref_period = format!("{yr}-{month:02}");
            let (touched, upserted) = persist_inpe_queimadas_with_period_db(
                db,
                &agg,
                yr,
                &ref_period,
                false,
                &hash,
                &used_url,
            )?;
            rep.inpe_year_month = Some(ym);
            rep.inpe_rows_read = rows_read;
            rep.inpe_municipalities_touched = touched;
            rep.inpe_indicators_upserted = upserted;
            rep.inpe_payload_sha256 = Some(hash);
        } else if had_http_attempt {
            let now_dt = Utc::now().date_naive();
            let yr = i64::from(now_dt.year());
            let ref_period = format!("{yr}-{:02}", now_dt.month());
            let empty_agg = HashMap::new();
            let (touched, upserted) = persist_inpe_queimadas_with_period_db(
                db,
                &empty_agg,
                yr,
                &ref_period,
                false,
                "",
                INPE_QUEIMADAS_MENSAL_BASE,
            )?;
            rep.inpe_municipalities_touched = touched;
            rep.inpe_indicators_upserted = upserted;
        }
    }

    Ok(rep)
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;

    #[test]
    fn parses_ipea_and_inpe_fixtures_and_persists_indicators() {
        let ipea_json = r#"{
            "value": [
                {"TERCODIGO": "2611606", "NIVNOME": "Municípios", "VALDATA": "2000-01-01T00:00:00-02:00", "VALVALOR": 0.690},
                {"TERCODIGO": "2611606", "NIVNOME": "Municípios", "VALDATA": "2010-01-01T00:00:00-02:00", "VALVALOR": 0.772},
                {"TERCODIGO": "26", "NIVNOME": "Estados", "VALDATA": "2010-01-01", "VALVALOR": 0.673}
            ]
        }"#
        .as_bytes();
        let ipea_all = parse_ipea_odata_all_years(ipea_json);
        assert_eq!(ipea_all.len(), 2);
        assert_eq!(ipea_all[0].year, 2000);
        assert_eq!(ipea_all[1].year, 2010);
        let ipea_map = parse_ipea_odata_latest(ipea_json);
        assert_eq!(ipea_map.len(), 1);
        assert_eq!(ipea_map.get("2611606").unwrap().year, 2010);

        let inpe_csv = "\
lat,lon,data_pas,municipio_id,bioma,numero_dias_sem_chuva,risco_fogo,frp
-8.05,-34.90,2026-11-10,2611606,Mata Atlantica,12,0.85,14.5
-8.06,-34.91,2026-11-11,2611606,Mata Atlantica,15,0.95,25.5
";
        let (rows_read, inpe_agg) = parse_inpe_queimadas_csv(inpe_csv.as_bytes());
        assert_eq!(rows_read, 2);
        let rec = inpe_agg.get("2611606").unwrap();
        assert_eq!(rec.focos_count, 2);
        assert_eq!(rec.max_dias_sem_chuva, 15.0);
        assert_eq!(rec.total_frp, 40.0);

        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br-pe-recife', NULL, 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let (it, iu) = persist_ipea_series_db(
            &db,
            &[IpeaSeriesSpec {
                metric_key: "idhm",
                unit: "indice_0_1",
                source_name: "IPEA IDHM",
                source_url: IPEA_IDHM_URL,
                points: &ipea_all,
            }],
            &sha256_hex(ipea_json),
        )
        .expect("persist ipea");
        assert_eq!((it, iu), (1, 2));

        let (qt, qu) = persist_inpe_queimadas_db(
            &db,
            &inpe_agg,
            2026,
            &sha256_hex(inpe_csv.as_bytes()),
            INPE_QUEIMADAS_MENSAL_BASE,
        )
        .expect("persist inpe");
        assert_eq!((qt, qu), (1, 11));
    }

    #[test]
    fn inpe_filters_aqua_mt_emits_measured_zero_and_omits_risco_sentinel() {
        let csv = "\
lat,lon,data_pas,satelite,municipio_id,bioma,numero_dias_sem_chuva,risco_fogo,frp
-8.05,-34.90,2026-11-10,AQUA_M-T,2611606,Mata Atlantica,12,-999,14.5
-8.06,-34.91,2026-11-11,NOAA-20,2611606,Mata Atlantica,15,0.95,99.0
-8.07,-34.92,2026-11-12,TERRA_M-T,2611606,Mata Atlantica,10,0.80,10.0
";
        let (rows_read, agg) = parse_inpe_queimadas_csv(csv.as_bytes());
        assert_eq!(rows_read, 3);
        let rec = agg.get("2611606").expect("recife");
        assert_eq!(rec.focos_count, 1);
        assert_eq!(rec.multisat_focos_count, 3);
        assert_eq!(rec.valid_risco_count, 0);
        assert!((rec.total_frp - 14.5).abs() < 1e-6);

        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
                 ('br-pe-recife', NULL, 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z'),
                 ('br-pe-olinda', NULL, 'municipality', 'Olinda', '2609600', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let (qt, _qu) = persist_inpe_queimadas_db(
            &db,
            &agg,
            2026,
            &sha256_hex(csv.as_bytes()),
            INPE_QUEIMADAS_MENSAL_BASE,
        )
        .expect("persist");
        assert_eq!(qt, 2);

        // Recife: AQUA_M-T = 1, multisat = 3, FRP = 14.5, risco_fogo omitted (-999 sentinel)
        let risco = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 'queimadas_risco_fogo_medio'",
                &[],
            )
            .unwrap();
        assert!(risco.is_none());
        let multisat = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 'focos_queimadas_multisat_mes'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(multisat, 30_000);

        // Olinda: 0 detections -> focos_queimadas_mes = 0 and provenance measured_zero
        let olinda_focos = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-olinda' AND metric_key = 'focos_queimadas_mes'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(olinda_focos, 0);
        let olinda_prov = db
            .query_opt(
                "SELECT status, records_count FROM territory_data_provenance
                 WHERE territory_id = 'br-pe-olinda' AND source_code = 'inpe_bdqueimadas'",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(olinda_prov.get_string(0).unwrap(), "measured_zero");
        assert_eq!(olinda_prov.get_i64(1).unwrap(), 0);
    }

    #[test]
    fn inpe_preserves_dry_season_peak_and_marks_isolated_months_provisional() {
        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br-pe-recife', NULL, 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        // 1) Estação seca (2025-08): 3 focos AQUA_M-T
        let dry_csv = "\
lat,lon,data_pas,satelite,municipio_id,bioma,numero_dias_sem_chuva,risco_fogo,frp
-8.05,-34.90,2025-08-10,AQUA_M-T,2611606,Mata Atlantica,20,0.90,30.0
-8.06,-34.91,2025-08-11,AQUA_M-T,2611606,Mata Atlantica,21,0.92,35.0
-8.07,-34.92,2025-08-12,AQUA_M-T,2611606,Mata Atlantica,22,0.95,40.0
";
        let (_, dry_agg) = parse_inpe_queimadas_csv(dry_csv.as_bytes());
        persist_inpe_queimadas_with_period_db(
            &db,
            &dry_agg,
            2025,
            "2025-08",
            false,
            &sha256_hex(dry_csv.as_bytes()),
            INPE_QUEIMADAS_MENSAL_BASE,
        )
        .expect("dry persist");

        // 2) Estação chuvosa posterior (2025-12): apenas 1 foco AQUA_M-T
        let wet_csv = "\
lat,lon,data_pas,satelite,municipio_id,bioma,numero_dias_sem_chuva,risco_fogo,frp
-8.05,-34.90,2025-12-10,AQUA_M-T,2611606,Mata Atlantica,1,0.10,5.0
";
        let (_, wet_agg) = parse_inpe_queimadas_csv(wet_csv.as_bytes());
        persist_inpe_queimadas_with_period_db(
            &db,
            &wet_agg,
            2025,
            "2025-12",
            false,
            &sha256_hex(wet_csv.as_bytes()),
            INPE_QUEIMADAS_MENSAL_BASE,
        )
        .expect("wet persist");

        // Pico anual deve permanecer em 3 focos (2025-08), com is_provisional = 1!
        let (peak_val, peak_prov, peak_period, peak_unit): (i64, i64, Option<String>, String) = db
            .query_opt(
                "SELECT metric_value_x10000, is_provisional, reference_period, unit
                 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 'focos_queimadas_pico_mensal' AND reference_year = 2025",
                &[],
            )
            .unwrap()
            .map(|r| {
                (
                    r.get_i64(0).unwrap(),
                    r.get_i64(1).unwrap(),
                    r.get_opt_string(2).unwrap(),
                    r.get_string(3).unwrap(),
                )
            })
            .expect("peak row");
        assert_eq!(peak_val, 30_000);
        assert_eq!(peak_prov, 1);
        assert_eq!(peak_period.as_deref(), Some("2025-08"));
        assert_eq!(peak_unit, "focos");

        // Métrica mensal reflete o último mês ingerido (2025-12) e is_provisional = 1 (nunca selada como definitiva!)
        let (mes_val, mes_prov, mes_period): (i64, i64, Option<String>) = db
            .query_opt(
                "SELECT metric_value_x10000, is_provisional, reference_period
                 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 'focos_queimadas_mes' AND reference_year = 2025",
                &[],
            )
            .unwrap()
            .map(|r| (r.get_i64(0).unwrap(), r.get_i64(1).unwrap(), r.get_opt_string(2).unwrap()))
            .expect("mes row");
        assert_eq!(mes_val, 10_000);
        assert_eq!(mes_prov, 1);
        assert_eq!(mes_period.as_deref(), Some("2025-12"));

        let (prov_flag, prov_period): (i64, Option<String>) = db
            .query_opt(
                "SELECT is_provisional, reference_period FROM territory_data_provenance
                 WHERE territory_id = 'br-pe-recife' AND source_code = 'inpe_bdqueimadas'",
                &[],
            )
            .unwrap()
            .map(|r| (r.get_i64(0).unwrap(), r.get_opt_string(1).unwrap()))
            .expect("prov row");
        assert_eq!(prov_flag, 1);
        assert_eq!(prov_period.as_deref(), Some("2025-12"));
    }

    #[test]
    fn inpe_omits_invalid_max_dias_preserves_multisat_covariates_and_tags_data_provenance() {
        // Recife: apenas AQUA_M-T com numero_dias_sem_chuva = -999 -> não emite queimadas_max_dias_sem_chuva = 0.0
        // Olinda: 0 AQUA_M-T, mas 2 focos NOAA-20 -> preserva covariáveis multi-satélite e marca missing_sensor_outage
        // Caruaru: 0 focos na base nacional ativa -> marca data_provenance=observed
        let csv = "\
lat,lon,data_pas,satelite,municipio_id,bioma,numero_dias_sem_chuva,risco_fogo,frp
-8.05,-34.90,2026-11-10,AQUA_M-T,2611606,Mata Atlantica,-999,0.50,12.0
-8.01,-34.85,2026-11-10,NOAA-20,2609600,Mata Atlantica,18,0.80,20.0
-8.02,-34.86,2026-11-11,NOAA-20,2609600,Mata Atlantica,22,0.90,30.0
";
        let (_, agg) = parse_inpe_queimadas_csv(csv.as_bytes());
        let rec = agg.get("2611606").unwrap();
        assert!(!rec.has_valid_max_dias);
        let oli = agg.get("2609600").unwrap();
        assert_eq!(oli.focos_count, 0);
        assert_eq!(oli.multisat_focos_count, 2);
        assert!(oli.multisat_has_valid_max_dias);
        assert!((oli.multisat_max_dias_sem_chuva - 22.0).abs() < 1e-6);

        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
                 ('br-pe-recife', NULL, 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z'),
                 ('br-pe-olinda', NULL, 'municipality', 'Olinda', '2609600', '2026-01-01T00:00:00Z'),
                 ('br-pe-caruaru', NULL, 'municipality', 'Caruaru', '2604106', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        persist_inpe_queimadas_db(&db, &agg, 2026, &sha256_hex(csv.as_bytes()), INPE_QUEIMADAS_MENSAL_BASE)
            .expect("persist");

        // Recife não pode fabricar queimadas_max_dias_sem_chuva = 0 quando sentinela é -999
        let rec_max_dias = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 'queimadas_max_dias_sem_chuva'",
                &[],
            )
            .unwrap();
        assert!(rec_max_dias.is_none());

        // Olinda mantém focos_queimadas_mes = 0 (AQUA_M-T comparável) e preserva covariáveis multisat
        let get_oli = |k: &str| -> i64 {
            db.query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-olinda' AND metric_key = ?1",
                &[SqlParam::from(k)],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap()
        };
        assert_eq!(get_oli("focos_queimadas_mes"), 0);
        assert_eq!(get_oli("focos_queimadas_multisat_mes"), 20_000);
        assert_eq!(get_oli("queimadas_multisat_max_dias_sem_chuva"), 220_000);
        assert_eq!(get_oli("queimadas_risco_fogo_multisat_medio"), 8_500); // 0.85 * 10000
        assert_eq!(get_oli("queimadas_frp_multisat_total_mw"), 500_000); // 50.0 * 10000

        let oli_detail: String = db
            .query_opt(
                "SELECT detail FROM territory_data_provenance
                 WHERE territory_id = 'br-pe-olinda' AND source_code = 'inpe_bdqueimadas'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_string(0)
            .unwrap();
        assert!(oli_detail.contains("data_provenance=missing_sensor_outage"));

        let car_detail: String = db
            .query_opt(
                "SELECT detail FROM territory_data_provenance
                 WHERE territory_id = 'br-pe-caruaru' AND source_code = 'inpe_bdqueimadas'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_string(0)
            .unwrap();
        assert!(car_detail.contains("data_provenance=observed"));
    }

    #[test]
    fn inpe_risco_pico_anual_monotonic_survives_rainy_month_and_bounds_check() {
        let dry = InpeMunAgg {
            focos_count: 10,
            multisat_focos_count: 12,
            sum_risco_fogo: 9.2,
            valid_risco_count: 10, // 0.92
            multisat_sum_risco_fogo: 11.4,
            multisat_valid_risco_count: 12, // 0.95
            ..Default::default()
        };
        let mut dry_map = HashMap::new();
        dry_map.insert(String::from("2611606"), dry);

        let rainy = InpeMunAgg {
            focos_count: 1,
            multisat_focos_count: 1,
            sum_risco_fogo: 0.15,
            valid_risco_count: 1,
            multisat_sum_risco_fogo: 1.5, // > 1.0 inválido deve ser rejeitado no pico!
            multisat_valid_risco_count: 1,
            ..Default::default()
        };
        let mut rainy_map = HashMap::new();
        rainy_map.insert(String::from("2611606"), rainy);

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
        .unwrap();

        persist_inpe_queimadas_with_period_db(&db, &dry_map, 2025, "2025-09", false, "sha1", "https://inpe.br").unwrap();
        persist_inpe_queimadas_with_period_db(&db, &rainy_map, 2025, "2025-12", true, "sha2", "https://inpe.br").unwrap();

        let get_k = |k: &str| -> i64 {
            db.query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id='br-pe-recife' AND metric_key=?1 AND reference_year=2025",
                &[SqlParam::from(k)],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap()
        };
        assert_eq!(get_k("queimadas_risco_fogo_medio"), 1_500);
        assert_eq!(get_k("queimadas_risco_fogo_pico_anual"), 9_200);
        assert_eq!(get_k("queimadas_risco_fogo_multisat_pico_anual"), 9_500);
    }

    #[test]
    fn inpe_empty_agg_under_outage_does_not_write_zero_or_overwrite_dry_month() {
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
        .unwrap();

        let mut dry_map = HashMap::new();
        dry_map.insert(
            String::from("2611606"),
            InpeMunAgg {
                focos_count: 14,
                multisat_focos_count: 20,
                sum_risco_fogo: 12.6,
                valid_risco_count: 14,
                ..Default::default()
            },
        );
        persist_inpe_queimadas_with_period_db(&db, &dry_map, 2025, "2025-09", false, "sha-dry", "https://inpe.br")
            .unwrap();

        // Queda total / HTTP error -> agg vazio: nunca gravar focos=0 nem apagar mês seco
        let empty_agg: HashMap<String, InpeMunAgg> = HashMap::new();
        let (touched, ind) = persist_inpe_queimadas_with_period_db(
            &db,
            &empty_agg,
            2025,
            "2025-10",
            true,
            "sha-outage",
            "https://inpe.br",
        )
        .unwrap();
        assert_eq!((touched, ind), (1, 0));

        let focos_rec: (i64, String) = db
            .query_opt(
                "SELECT metric_value_x10000, reference_period FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 'focos_queimadas_mes' AND reference_year = 2025",
                &[],
            )
            .unwrap()
            .map(|r| (r.get_i64(0).unwrap(), r.get_string(1).unwrap()))
            .expect("dry month preserved");
        assert_eq!(focos_rec.0, 140_000);
        assert_eq!(focos_rec.1, "2025-09");

        let prov_status: String = db
            .query_opt(
                "SELECT status FROM territory_data_provenance
                 WHERE territory_id = 'br-pe-recife' AND source_code = 'inpe_bdqueimadas'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_string(0)
            .unwrap();
        assert_eq!(prov_status, "source_unavailable");
    }
}
