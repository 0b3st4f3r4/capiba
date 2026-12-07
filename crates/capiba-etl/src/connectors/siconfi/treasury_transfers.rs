//! Tesouro Transparente CKAN constitutional transfers (`tabmun.csv`, FUNDEB, FPM,
//! and monthly constitutional transfer CSVs).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::csv::{
    decode_latin1_or_utf8, detect_csv_delimiter, digits_only, normalize_header_key,
    parse_delimited_line,
};
use crate::common::hash::hash_multiple_files;
use crate::common::http::{
    build_http_client, get_bytes_with_retry, source_cache_dir, stream_download_to_cache,
};

use super::persist::upsert_indicator_with_meta_db;
use super::{DEFAULT_RREO_YEARS, current_utc_year, parse_pt_brl_float};

pub const TESOURO_CKAN_PACKAGE_SHOW: &str =
    "https://www.tesourotransparente.gov.br/ckan/api/3/action/package_show";
pub const TABMUN_FALLBACK_URL: &str =
    "https://www.tesourotransparente.gov.br/ckan/dataset/abb968cb-3710-4f85-89cf-875c91b9c7f6/resource/eebb3bc6-9eea-4496-8bcf-304f33155282/download/tabmun.csv";
pub const FUNDEB_FALLBACK_URL: &str =
    "https://www.tesourotransparente.gov.br/ckan/dataset/3b5a779d-78f5-4602-a6b7-23ece6d60f27/resource/18d5b0ae-8037-461e-8685-3f0d7752a287/download/fundeb-por-municipio.csv";
pub const FPM_FALLBACK_URL: &str =
    "https://www.tesourotransparente.gov.br/ckan/dataset/3b5a779d-78f5-4602-a6b7-23ece6d60f27/resource/d69ff32a-6681-4114-81f0-233bb6b17f58/download/fpm-por-municipio.csv";
pub const TRANSF_MENSAL_FALLBACK_URL: &str =
    "https://www.tesourotransparente.gov.br/ckan/dataset/af4e7c47-2132-4d9a-bd7c-34e28a210b03/resource/63b5f470-135f-4431-9158-ca8b7a43f61b/download/transferenciamensalmunicipios202610.csv.csv";

#[derive(Debug, Clone, Default)]
pub struct TabmunLookup {
    pub siafi_to_ibge7: HashMap<String, String>,
    pub uf_name_to_ibge7: HashMap<(String, String), String>,
}

impl TabmunLookup {
    pub fn resolve_by_siafi_or_name(
        &self,
        siafi_raw: &str,
        uf_raw: &str,
        mun_raw: &str,
    ) -> Option<&String> {
        let siafi_digits = digits_only(siafi_raw);
        if !siafi_digits.is_empty() {
            let padded = format!("{siafi_digits:0>4}");
            if let Some(ibge) = self.siafi_to_ibge7.get(&padded) {
                return Some(ibge);
            }
        }
        let uf_up = uf_raw.trim().to_ascii_uppercase();
        let mun_norm = normalize_pt_ascii(mun_raw);
        self.uf_name_to_ibge7.get(&(uf_up, mun_norm))
    }
}

/// Parses `tabmun.csv` (headerless: `SIAFI;CNPJ;MUNICIPIO;UF;IBGE7`).
pub(crate) fn parse_tabmun_csv(raw_bytes: &[u8]) -> TabmunLookup {
    let text = decode_latin1_or_utf8(raw_bytes);
    let mut lookup = TabmunLookup::default();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let delim = detect_csv_delimiter(line);
        let cols = parse_delimited_line(line, delim);
        if cols.len() < 5 {
            continue;
        }
        let siafi = digits_only(&cols[0]);
        let name = cols[2].trim();
        let uf = cols[3].trim().to_ascii_uppercase();
        let ibge7 = digits_only(&cols[4]);
        if siafi.is_empty() || ibge7.len() != 7 || uf.len() != 2 {
            continue;
        }
        let padded = format!("{siafi:0>4}");
        lookup.siafi_to_ibge7.insert(padded, ibge7.clone());
        lookup
            .uf_name_to_ibge7
            .insert((uf, normalize_pt_ascii(name)), ibge7);
    }
    lookup
}

#[derive(Debug, Clone)]
pub struct AnnualTransferPoint {
    pub ibge7: String,
    pub year: i64,
    pub total_brl: f64,
    pub reference_period: String,
    pub is_provisional: bool,
}

/// Parses matrix monthly CSV series from Tesouro CKAN (`fundeb-por-municipio.csv`,
/// `fpm-por-municipio.csv`) with SIAFI->IBGE7 join via `tabmun.csv`, aggregating by year.
pub(crate) fn parse_tesouro_annual_matrix_csv(
    raw_bytes: &[u8],
    tabmun: &TabmunLookup,
    target_years: &[i64],
    current_year: i64,
) -> Vec<AnnualTransferPoint> {
    let text = decode_latin1_or_utf8(raw_bytes);
    let mut lines = text.lines();
    let Some(header) = lines.next() else {
        return Vec::new();
    };
    let delim = detect_csv_delimiter(header);
    let hdr_cols = parse_delimited_line(header, delim);
    let headers: HashMap<String, usize> = hdr_cols
        .iter()
        .enumerate()
        .map(|(i, h)| (normalize_header_key(h), i))
        .collect();

    let Some(i_cod) = headers.get("cod_mun").copied() else {
        return Vec::new();
    };
    let i_mun = headers.get("municipio").copied();
    let i_uf = headers.get("uf").copied();
    let i_mes = headers.get("mes").copied();

    let year_filter: HashSet<i64> = target_years.iter().copied().collect();
    let mut year_cols: Vec<(i64, usize)> = Vec::new();
    for (idx, h) in hdr_cols.iter().enumerate() {
        if let Ok(yr) = h.trim().parse::<i64>()
            && (2007..=2035).contains(&yr)
            && (year_filter.is_empty() || year_filter.contains(&yr))
        {
            year_cols.push((yr, idx));
        }
    }
    if year_cols.is_empty() {
        return Vec::new();
    }

    // (ibge7, year) -> (sum_brl, max_month, months_seen)
    let mut acc: HashMap<(String, i64), (f64, i64, BTreeSet<i64>)> = HashMap::new();
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let cols = parse_delimited_line(line, delim);
        let cod = cols.get(i_cod).map(String::as_str).unwrap_or("");
        let mun = i_mun
            .and_then(|i| cols.get(i))
            .map(String::as_str)
            .unwrap_or("");
        let uf = i_uf
            .and_then(|i| cols.get(i))
            .map(String::as_str)
            .unwrap_or("");
        let Some(ibge7) = tabmun.resolve_by_siafi_or_name(cod, uf, mun) else {
            continue;
        };
        let mes = i_mes
            .and_then(|i| cols.get(i))
            .and_then(|s| s.trim().parse::<i64>().ok())
            .unwrap_or(12)
            .clamp(1, 12);

        for &(yr, col_idx) in &year_cols {
            let Some(val) = cols.get(col_idx).and_then(|s| parse_pt_brl_float(s)) else {
                continue;
            };
            if val <= 0.0 {
                continue;
            }
            let entry = acc
                .entry((ibge7.clone(), yr))
                .or_insert_with(|| (0.0, 0, BTreeSet::new()));
            entry.0 += val;
            entry.1 = entry.1.max(mes);
            entry.2.insert(mes);
        }
    }

    let mut out: Vec<AnnualTransferPoint> = acc
        .into_iter()
        .map(
            |((ibge7, year), (total_brl, max_month, months))| AnnualTransferPoint {
                ibge7,
                year,
                total_brl,
                reference_period: format!("{year}-M{max_month:02}"),
                is_provisional: months.len() < 12 && (year >= current_year || max_month < 12),
            },
        )
        .collect();
    out.sort_by(|a, b| a.ibge7.cmp(&b.ibge7).then_with(|| a.year.cmp(&b.year)));
    out
}

#[derive(Debug, Clone)]
pub struct MonthlyTransferPoint {
    pub ibge7: String,
    pub year: i64,
    pub month: i64,
    pub total_brl: f64,
    pub fpm_brl: f64,
    pub fundeb_brl: f64,
}

/// Parses `transferenciamensalmunicipiosYYYYMM.csv` (`Município;UF;ANO;Mês;1º..3º Decêndio;...;Transferência`),
/// resolving IBGE7 via `tabmun.csv`.
pub(crate) fn parse_tesouro_transferencia_mensal_csv(
    raw_bytes: &[u8],
    tabmun: &TabmunLookup,
) -> Vec<MonthlyTransferPoint> {
    let text = decode_latin1_or_utf8(raw_bytes);
    let mut lines = text.lines();
    let Some(header) = lines.next() else {
        return Vec::new();
    };
    let delim = detect_csv_delimiter(header);
    let headers: HashMap<String, usize> = parse_delimited_line(header, delim)
        .into_iter()
        .enumerate()
        .map(|(i, h)| (normalize_header_key(&h), i))
        .collect();

    let Some(i_mun) = headers.get("municipio").copied() else {
        return Vec::new();
    };
    let Some(i_uf) = headers.get("uf").copied() else {
        return Vec::new();
    };
    let Some(i_ano) = headers.get("ano").copied() else {
        return Vec::new();
    };
    let Some(i_mes) = headers.get("mes").copied() else {
        return Vec::new();
    };
    let i_d1 = headers
        .get("1o_decendio")
        .or_else(|| headers.get("1_decendio"))
        .copied();
    let i_d2 = headers
        .get("2o_decendio")
        .or_else(|| headers.get("2_decendio"))
        .copied();
    let i_d3 = headers
        .get("3o_decendio")
        .or_else(|| headers.get("3_decendio"))
        .copied();
    let i_transf = headers.get("transferencia").copied();

    // (ibge7, ano, mes) -> (total, fpm, fundeb)
    let mut acc: HashMap<(String, i64, i64), (f64, f64, f64)> = HashMap::new();
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let cols = parse_delimited_line(line, delim);
        let mun = cols.get(i_mun).map(String::as_str).unwrap_or("");
        let uf = cols.get(i_uf).map(String::as_str).unwrap_or("");
        let Some(ibge7) = tabmun.resolve_by_siafi_or_name("", uf, mun) else {
            continue;
        };
        let Some(ano) = cols.get(i_ano).and_then(|s| s.trim().parse::<i64>().ok()) else {
            continue;
        };
        let Some(mes) = cols.get(i_mes).and_then(|s| s.trim().parse::<i64>().ok()) else {
            continue;
        };
        let sum_dec = [i_d1, i_d2, i_d3]
            .into_iter()
            .flatten()
            .filter_map(|idx| cols.get(idx).and_then(|s| parse_pt_brl_float(s)))
            .sum::<f64>();
        if sum_dec <= 0.0 {
            continue;
        }
        let t_kind = i_transf
            .and_then(|i| cols.get(i))
            .map(|s| s.trim().to_ascii_uppercase())
            .unwrap_or_default();
        let entry = acc.entry((ibge7.clone(), ano, mes)).or_insert((0.0, 0.0, 0.0));
        entry.0 += sum_dec;
        if t_kind == "FPM" {
            entry.1 += sum_dec;
        } else if t_kind == "FUNDEB" {
            entry.2 += sum_dec;
        }
    }

    let mut out: Vec<MonthlyTransferPoint> = acc
        .into_iter()
        .map(
            |((ibge7, year, month), (total_brl, fpm_brl, fundeb_brl))| MonthlyTransferPoint {
                ibge7,
                year,
                month,
                total_brl,
                fpm_brl,
                fundeb_brl,
            },
        )
        .collect();
    out.sort_by(|a, b| {
        a.ibge7
            .cmp(&b.ibge7)
            .then_with(|| a.year.cmp(&b.year))
            .then_with(|| a.month.cmp(&b.month))
    });
    out
}

pub(crate) fn select_ckan_resource_url(bytes: &[u8], url_substring: &str) -> Option<String> {
    let val = serde_json::from_slice::<Value>(bytes).ok()?;
    let resources = val.pointer("/result/resources")?.as_array()?;
    let needle = url_substring.to_ascii_lowercase();
    let mut best: Option<(String, String)> = None; // (yyyymm_or_last_mod, url)
    for res in resources {
        let Some(u) = res.get("url").and_then(Value::as_str) else {
            continue;
        };
        if !u.to_ascii_lowercase().contains(&needle) {
            continue;
        }
        let stamp = res
            .get("last_modified")
            .or_else(|| res.get("created"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if best
            .as_ref()
            .is_none_or(|(b_st, b_u)| (stamp.as_str(), u) > (b_st.as_str(), b_u.as_str()))
        {
            best = Some((stamp, u.to_owned()));
        }
    }
    best.map(|(_, u)| u)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TesouroTransfersReport {
    pub status: String,
    pub territories_updated: usize,
    pub indicators_upserted: usize,
    pub payload_sha256: Option<String>,
    pub detail: String,
}

async fn resolve_cached_or_download_ckan(
    client: Option<&reqwest::Client>,
    cache_path: &Path,
    ckan_package_id: &str,
    url_needle: &str,
    fallback_url: &str,
    online: bool,
) -> Result<(String, Vec<u8>), String> {
    if cache_path.is_file()
        && let Ok(bytes) = std::fs::read(cache_path)
        && !bytes.is_empty()
    {
        return Ok((fallback_url.to_owned(), bytes));
    }
    if !online {
        return Err(format!(
            "Cache local ausente em {} (modo offline).",
            cache_path.display()
        ));
    }
    let Some(c) = client else {
        return Err(String::from("Cliente HTTP indisponível."));
    };
    let pkg_url = format!("{TESOURO_CKAN_PACKAGE_SHOW}?id={ckan_package_id}");
    let discovered = match get_bytes_with_retry(c, &pkg_url, &[], 1).await {
        Ok((st, b)) if (200..300).contains(&st) => select_ckan_resource_url(&b, url_needle),
        _ => None,
    };
    let mut urls: Vec<&str> = Vec::new();
    if let Some(ref d) = discovered {
        urls.push(d.as_str());
    }
    if discovered.as_deref() != Some(fallback_url) {
        urls.push(fallback_url);
    }
    let (used_url, _sha) = stream_download_to_cache(c, &urls, cache_path).await?;
    let bytes = std::fs::read(cache_path)
        .map_err(|e| format!("Falha ao ler cache {}: {e}", cache_path.display()))?;
    Ok((used_url, bytes))
}

/// Synchronizes official Tesouro Transparente CKAN transfers (`fundeb-por-municipio.csv`,
/// `fpm-por-municipio.csv`, and `transferenciamensalmunicipios...csv`) via `tabmun.csv` (SIAFI->IBGE7).
pub async fn sync_tesouro_transferencias_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    online: bool,
    uf_filter: Option<&str>,
    years: &[i64],
) -> StoreResult<TesouroTransfersReport> {
    db.init_schema()?;
    let cache_dir = source_cache_dir(raw_dir, "siconfi");
    let client = build_http_client(45).ok();
    let target_years: Vec<i64> = if years.is_empty() {
        DEFAULT_RREO_YEARS.to_vec()
    } else {
        years.to_vec()
    };

    let tabmun_res = resolve_cached_or_download_ckan(
        client.as_ref(),
        &cache_dir.join("tabmun.csv"),
        "lista-de-municipios-do-siafi",
        "tabmun.csv",
        TABMUN_FALLBACK_URL,
        online,
    )
    .await;
    let Ok((tabmun_url, tabmun_bytes)) = tabmun_res else {
        return Ok(TesouroTransfersReport {
            status: String::from("source_unavailable"),
            territories_updated: 0,
            indicators_upserted: 0,
            payload_sha256: None,
            detail: String::from("tabmun.csv do Tesouro CKAN indisponível."),
        });
    };
    let tabmun = parse_tabmun_csv(&tabmun_bytes);

    let fundeb_res = resolve_cached_or_download_ckan(
        client.as_ref(),
        &cache_dir.join("fundeb-por-municipio.csv"),
        "transferencias-obrigatorias-da-uniao-por-municipio",
        "fundeb-por-municipio.csv",
        FUNDEB_FALLBACK_URL,
        online,
    )
    .await;
    let fpm_res = resolve_cached_or_download_ckan(
        client.as_ref(),
        &cache_dir.join("fpm-por-municipio.csv"),
        "transferencias-obrigatorias-da-uniao-por-municipio",
        "fpm-por-municipio.csv",
        FPM_FALLBACK_URL,
        online,
    )
    .await;
    let mensal_res = resolve_cached_or_download_ckan(
        client.as_ref(),
        &cache_dir.join("transferenciamensalmunicipios_latest.csv"),
        "transferencias-constitucionais-para-municipios",
        "transferenciamensalmunicipios2026",
        TRANSF_MENSAL_FALLBACK_URL,
        online,
    )
    .await;

    let current_year = current_utc_year();
    let mut file_paths = vec![cache_dir.join("tabmun.csv")];
    let mut fundeb_pts = Vec::new();
    let mut fundeb_url = FUNDEB_FALLBACK_URL.to_owned();
    if let Ok((u, bytes)) = fundeb_res {
        fundeb_url = u;
        file_paths.push(cache_dir.join("fundeb-por-municipio.csv"));
        fundeb_pts = parse_tesouro_annual_matrix_csv(&bytes, &tabmun, &target_years, current_year);
    }
    let mut fpm_pts = Vec::new();
    let mut fpm_url = FPM_FALLBACK_URL.to_owned();
    if let Ok((u, bytes)) = fpm_res {
        fpm_url = u;
        file_paths.push(cache_dir.join("fpm-por-municipio.csv"));
        fpm_pts = parse_tesouro_annual_matrix_csv(&bytes, &tabmun, &target_years, current_year);
    }
    let mut mensal_pts = Vec::new();
    let mut mensal_url = TRANSF_MENSAL_FALLBACK_URL.to_owned();
    if let Ok((u, bytes)) = mensal_res {
        mensal_url = u;
        file_paths.push(cache_dir.join("transferenciamensalmunicipios_latest.csv"));
        mensal_pts = parse_tesouro_transferencia_mensal_csv(&bytes, &tabmun);
    }

    if fundeb_pts.is_empty() && fpm_pts.is_empty() && mensal_pts.is_empty() {
        return Ok(TesouroTransfersReport {
            status: String::from("source_unavailable"),
            territories_updated: 0,
            indicators_upserted: 0,
            payload_sha256: None,
            detail: format!(
                "CSVs de transferências do Tesouro CKAN indisponíveis (tabmun={tabmun_url})."
            ),
        });
    }

    let combined_sha = hash_multiple_files(&file_paths)?;
    let uf_parent = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| format!("br-{}", u.to_lowercase()));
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

    let now = utc_now_iso();
    let mut touched: HashMap<String, (usize, Option<i64>, Option<String>, bool)> = HashMap::new();
    let mut indicators_upserted = 0_usize;

    db.in_transaction(|tx| {
        let mut record_touch = |tid: &str, yr: i64, period: &str, prov: bool| {
            let e = touched.entry(tid.to_owned()).or_insert((0, None, None, false));
            e.0 += 1;
            if e.1.is_none_or(|cur| yr >= cur) {
                e.1 = Some(yr);
                e.2 = Some(period.to_owned());
                e.3 = prov;
            }
        };

        for (pts, metric_key, src_name, src_url) in [
            (
                &fundeb_pts,
                "tesouro_fundeb_transferido_brl",
                "Tesouro Transparente CKAN — Transferências Obrigatórias (FUNDEB)",
                &fundeb_url,
            ),
            (
                &fpm_pts,
                "tesouro_fpm_transferido_brl",
                "Tesouro Transparente CKAN — Transferências Obrigatórias (FPM)",
                &fpm_url,
            ),
        ] {
            for pt in pts {
                let Some(tid) = mun_by_ibge.get(&pt.ibge7) else {
                    continue;
                };
                upsert_indicator_with_meta_db(
                    tx,
                    tid,
                    metric_key,
                    pt.total_brl,
                    "BRL",
                    pt.year,
                    src_name,
                    src_url,
                    pt.is_provisional,
                    &pt.reference_period,
                    &now,
                )?;
                indicators_upserted += 1;
                record_touch(tid, pt.year, &pt.reference_period, pt.is_provisional);
            }
        }

        for pt in &mensal_pts {
            let Some(tid) = mun_by_ibge.get(&pt.ibge7) else {
                continue;
            };
            let ref_p = format!("{}-M{:02}", pt.year, pt.month);
            let mensal_src = "Tesouro Transparente CKAN — Transferências Constitucionais Mensais";
            upsert_indicator_with_meta_db(
                tx,
                tid,
                "tesouro_transferencias_constitucionais_mes_brl",
                pt.total_brl,
                "BRL",
                pt.year,
                mensal_src,
                &mensal_url,
                true,
                &ref_p,
                &now,
            )?;
            indicators_upserted += 1;
            if pt.fpm_brl > 0.0 {
                upsert_indicator_with_meta_db(
                    tx,
                    tid,
                    "tesouro_fpm_mes_brl",
                    pt.fpm_brl,
                    "BRL",
                    pt.year,
                    mensal_src,
                    &mensal_url,
                    true,
                    &ref_p,
                    &now,
                )?;
                indicators_upserted += 1;
            }
            if pt.fundeb_brl > 0.0 {
                upsert_indicator_with_meta_db(
                    tx,
                    tid,
                    "tesouro_fundeb_mes_brl",
                    pt.fundeb_brl,
                    "BRL",
                    pt.year,
                    mensal_src,
                    &mensal_url,
                    true,
                    &ref_p,
                    &now,
                )?;
                indicators_upserted += 1;
            }
            record_touch(tid, pt.year, &ref_p, true);
        }

        for (tid, (cnt, max_yr, ref_p, is_prov)) in &touched {
            let meta = ProvenanceMeta {
                source_total_records: Some(*cnt as i64),
                is_truncated: false,
                reference_period: ref_p.as_deref(),
                is_provisional: *is_prov,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                tid,
                "A",
                "tesouro_transferencias",
                "Tesouro Transparente CKAN — Transferências Constitucionais / FUNDEB",
                "ingested",
                *max_yr,
                *cnt as i64,
                Some(&fundeb_url),
                Some(&combined_sha),
                &format!(
                    "{cnt} indicadores de transferências federais (FUNDEB/FPM/mensal via tabmun.csv) ingeridos."
                ),
                &now,
                &meta,
            )?;
        }
        Ok(())
    })?;

    Ok(TesouroTransfersReport {
        status: String::from("ingested"),
        territories_updated: touched.len(),
        indicators_upserted,
        payload_sha256: Some(combined_sha),
        detail: format!(
            "FUNDEB ({} pontos), FPM ({} pontos) e Mensal ({} pontos) ingeridos em {} municípios.",
            fundeb_pts.len(),
            fpm_pts.len(),
            mensal_pts.len(),
            touched.len()
        ),
    })
}
