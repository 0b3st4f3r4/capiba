//! Conector P3 — ANATEL Conectividade Municipal (Eixo C, Streaming ZIP, Baixo Uso de RAM).
//!
//! Fontes oficiais:
//! - `acessos_banda_larga_fixa.zip` -> `anatel_banda_larga_fixa_acessos`, `anatel_banda_larga_por_100hab`
//! - `acessos_telefonia_movel.zip` (quando `!fixa_only`) -> `anatel_telefonia_movel_acessos`,
//!   `anatel_acessos_4g_5g`, `anatel_movel_por_100hab`
//!
//! Lê somente o CSV do ano/semestre mais recente dentro de cada ZIP (preferindo `*_Colunas.csv`
//! para mínimo footprint em disco/CPU) via `BufReader` streaming, agregando por código IBGE 7 dígitos.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use chrono::Datelike;
use serde::{Deserialize, Serialize};

use crate::common::csv::{
    decode_cp1252_line, detect_csv_delimiter, digits_only, is_valid_zip_file,
    normalize_header_key, parse_delimited_line,
};
use crate::common::hash::{hash_multiple_files, sha256_hex};
use crate::common::http::{build_http_client, source_cache_dir, stream_download_to_cache};
use crate::common::checked_scale_metric_x10000;

pub const ANATEL_BANDA_LARGA_URL: &str =
    "https://www.anatel.gov.br/dadosabertos/paineis_de_dados/acessos/acessos_banda_larga_fixa.zip";
pub const ANATEL_MOVEL_URL: &str =
    "https://www.anatel.gov.br/dadosabertos/paineis_de_dados/acessos/acessos_telefonia_movel.zip";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnatelSyncReport {
    pub status: String,
    pub fixa_only: bool,
    pub reference_year: Option<i64>,
    pub reference_period: Option<String>,
    pub municipalities_updated: usize,
    pub indicators_upserted: usize,
    pub fixa_entry: Option<String>,
    pub movel_entry: Option<String>,
    pub payload_sha256: Option<String>,
    pub detail: String,
}

#[derive(Debug, Default, Clone)]
pub struct AnatelFixaStats {
    pub year: i64,
    pub period: String,
    pub accesses_by_ibge: HashMap<String, i64>,
    pub period_by_ibge: HashMap<String, (i64, String)>,
}

#[derive(Debug, Default, Clone)]
pub struct AnatelMovelStats {
    pub year: i64,
    pub period: String,
    pub total_by_ibge: HashMap<String, i64>,
    pub lte_5g_by_ibge: HashMap<String, i64>,
    pub period_by_ibge: HashMap<String, (i64, String)>,
}

fn max_allowed_anatel_year() -> u32 {
    (chrono::Utc::now().year() + 1).max(2026) as u32
}

fn extract_year_sem_rank(name: &str) -> (u32, u32) {
    let max_yr = max_allowed_anatel_year();
    let bytes = name.as_bytes();
    let mut best_yr = 0_u32;
    for w in bytes.windows(4) {
        if w.iter().all(u8::is_ascii_digit)
            && let Ok(s) = std::str::from_utf8(w)
            && let Ok(yr) = s.parse::<u32>()
            && (1990..=max_yr).contains(&yr)
            && yr > best_yr
        {
            best_yr = yr;
        }
    }
    let sem = if name.contains("_2S") {
        2
    } else if name.contains("_1S") {
        1
    } else {
        0
    };
    (best_yr, sem)
}

/// Seleciona a entrada CSV do ano/semestre mais recente dentro do ZIP ANATEL,
/// preferindo arquivos `*_Colunas.csv` e evitando arquivos auxiliares (`Densidade*`, `*_Total.csv`).
pub(crate) fn select_latest_anatel_zip_entry(
    archive: &mut zip::ZipArchive<File>,
    prefix_needle: &str,
) -> Option<String> {
    let mut candidates: Vec<(u32, u32, u8, String)> = Vec::new();
    let needle_low = prefix_needle.to_ascii_lowercase();
    for i in 0..archive.len() {
        let Ok(file) = archive.by_index(i) else {
            continue;
        };
        let Ok(name) = file.name().map(|n| n.into_owned()) else {
            continue;
        };
        let low = name.to_ascii_lowercase();
        if !low.ends_with(".csv")
            || !low.contains(&needle_low)
            || low.contains("densidade")
            || low.ends_with("_total.csv")
        {
            continue;
        }
        let (yr, sem) = extract_year_sem_rank(&name);
        if yr == 0 {
            continue;
        }
        let is_colunas = u8::from(low.contains("_colunas.csv"));
        candidates.push((yr, sem, is_colunas, name));
    }
    candidates.sort_by(|a, b| (b.0, b.1, b.2, &b.3).cmp(&(a.0, a.1, a.2, &a.3)));
    candidates.into_iter().next().map(|(_, _, _, n)| n)
}

fn find_latest_ym_column(hdr_cols: &[String]) -> Option<(usize, i64, String)> {
    let max_yr = i64::from(max_allowed_anatel_year());
    let mut best: Option<(String, usize, i64)> = None;
    for (idx, raw) in hdr_cols.iter().enumerate() {
        let t = raw.trim().trim_start_matches('\u{feff}');
        let parts: Vec<&str> = t.split('-').collect();
        if parts.len() == 2
            && parts[0].len() == 4
            && parts[1].len() == 2
            && let (Ok(yr), Ok(m)) = (parts[0].parse::<i64>(), parts[1].parse::<i64>())
            && (1990..=max_yr).contains(&yr)
            && (1..=12).contains(&m)
        {
            let key = format!("{yr:04}-{m:02}");
            if best.as_ref().is_none_or(|(b, _, _)| key > *b) {
                best = Some((key, idx, yr));
            }
        }
    }
    best.map(|(k, idx, yr)| (idx, yr, k))
}

/// Faz leitura streaming de CSV ANATEL Banda Larga Fixa (`*_Colunas.csv` ou formato longo `Acessos`).
pub(crate) fn stream_parse_anatel_fixa<R: BufRead>(reader: &mut R) -> StoreResult<AnatelFixaStats> {
    let mut buf = Vec::with_capacity(4096);
    if reader
        .read_until(b'\n', &mut buf)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao ler cabeçalho ANATEL fixa: {e}")))?
        == 0
    {
        return Ok(AnatelFixaStats::default());
    }
    let header_line = decode_cp1252_line(&buf);
    let delim = detect_csv_delimiter(&header_line);
    let hdr_cols = parse_delimited_line(&header_line, delim);
    let headers: HashMap<String, usize> = hdr_cols
        .iter()
        .enumerate()
        .map(|(i, h)| (normalize_header_key(h), i))
        .collect();

    let i_ibge = headers
        .get("codigo_ibge_municipio")
        .or_else(|| headers.get("codigo_ibge"))
        .copied()
        .ok_or_else(|| StoreError::BadRequest(String::from("Coluna Código IBGE Município ausente em ANATEL fixa.")))?;

    let ym_col = find_latest_ym_column(&hdr_cols);
    let i_ano = headers.get("ano").copied();
    let i_mes = headers.get("mes").copied();
    let i_acessos = headers.get("acessos").copied();

    let mut stats = AnatelFixaStats::default();
    if let Some((col_idx, yr, period)) = ym_col {
        stats.year = yr;
        stats.period = period;
        loop {
            buf.clear();
            let n = reader
                .read_until(b'\n', &mut buf)
                .map_err(|e| StoreError::BadRequest(format!("Erro ao ler linha ANATEL fixa: {e}")))?;
            if n == 0 {
                break;
            }
            let line = decode_cp1252_line(&buf);
            if line.trim().is_empty() {
                continue;
            }
            let cols = parse_delimited_line(&line, delim);
            let ibge = digits_only(cols.get(i_ibge).map(String::as_str).unwrap_or(""));
            if ibge.len() != 7 {
                continue;
            }
            let val: i64 = cols
                .get(col_idx)
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(0);
            if val > 0 {
                *stats.accesses_by_ibge.entry(ibge).or_insert(0) += val;
            }
        }
        return Ok(stats);
    }

    // Fallback formato longo (`Ano;Mês;...;Acessos`), mantendo apenas o último `(Ano, Mês)`
    let Some(i_acessos) = i_acessos else {
        return Ok(stats);
    };
    let mut best_ym = (0_i64, 0_i64);
    let mut by_ym_ibge: BTreeMap<(i64, i64), HashMap<String, i64>> = BTreeMap::new();
    loop {
        buf.clear();
        let n = reader
            .read_until(b'\n', &mut buf)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao ler linha ANATEL fixa: {e}")))?;
        if n == 0 {
            break;
        }
        let line = decode_cp1252_line(&buf);
        if line.trim().is_empty() {
            continue;
        }
        let cols = parse_delimited_line(&line, delim);
        let ibge = digits_only(cols.get(i_ibge).map(String::as_str).unwrap_or(""));
        if ibge.len() != 7 {
            continue;
        }
        let max_yr = i64::from(max_allowed_anatel_year());
        let Some(yr) = i_ano
            .and_then(|i| cols.get(i))
            .and_then(|s| s.trim().parse::<i64>().ok())
            .filter(|y| (1990..=max_yr).contains(y))
        else {
            continue;
        };
        let mes = i_mes
            .and_then(|i| cols.get(i))
            .and_then(|s| s.trim().parse::<i64>().ok())
            .unwrap_or(1);
        let val: i64 = cols
            .get(i_acessos)
            .and_then(|s| s.trim().parse::<i64>().ok())
            .unwrap_or(0);
        if val <= 0 {
            continue;
        }
        if (yr, mes) > best_ym {
            best_ym = (yr, mes);
        }
        *by_ym_ibge
            .entry((yr, mes))
            .or_default()
            .entry(ibge)
            .or_insert(0) += val;
    }
    if best_ym.0 > 0 {
        stats.year = best_ym.0;
        stats.period = format!("{:04}-{:02}", best_ym.0, best_ym.1);
        for ((yr, mes), mun_map) in by_ym_ibge {
            let per = format!("{yr:04}-{mes:02}");
            for (ibge, val) in mun_map {
                if val > 0 {
                    stats.accesses_by_ibge.insert(ibge.clone(), val);
                    stats.period_by_ibge.insert(ibge, (yr, per.clone()));
                }
            }
        }
    }
    Ok(stats)
}

/// Faz leitura streaming de CSV ANATEL Telefonia Móvel (`*_Colunas.csv` ou formato longo),
/// agregando acessos totais e `4G`/`5G` por município IBGE 7 dígitos.
pub(crate) fn stream_parse_anatel_movel<R: BufRead>(reader: &mut R) -> StoreResult<AnatelMovelStats> {
    let mut buf = Vec::with_capacity(4096);
    if reader
        .read_until(b'\n', &mut buf)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao ler cabeçalho ANATEL móvel: {e}")))?
        == 0
    {
        return Ok(AnatelMovelStats::default());
    }
    let header_line = decode_cp1252_line(&buf);
    let delim = detect_csv_delimiter(&header_line);
    let hdr_cols = parse_delimited_line(&header_line, delim);
    let headers: HashMap<String, usize> = hdr_cols
        .iter()
        .enumerate()
        .map(|(i, h)| (normalize_header_key(h), i))
        .collect();

    let i_ibge = headers
        .get("codigo_ibge_municipio")
        .or_else(|| headers.get("codigo_ibge"))
        .copied()
        .ok_or_else(|| StoreError::BadRequest(String::from("Coluna Código IBGE Município ausente em ANATEL móvel.")))?;
    let i_gen = headers.get("tecnologia_geracao").copied();

    let ym_col = find_latest_ym_column(&hdr_cols);
    let i_ano = headers.get("ano").copied();
    let i_mes = headers.get("mes").copied();
    let i_acessos = headers.get("acessos").copied();

    let mut stats = AnatelMovelStats::default();
    if let Some((col_idx, yr, period)) = ym_col {
        stats.year = yr;
        stats.period = period;
        loop {
            buf.clear();
            let n = reader
                .read_until(b'\n', &mut buf)
                .map_err(|e| StoreError::BadRequest(format!("Erro ao ler linha ANATEL móvel: {e}")))?;
            if n == 0 {
                break;
            }
            let line = decode_cp1252_line(&buf);
            if line.trim().is_empty() {
                continue;
            }
            let cols = parse_delimited_line(&line, delim);
            let ibge = digits_only(cols.get(i_ibge).map(String::as_str).unwrap_or(""));
            if ibge.len() != 7 {
                continue;
            }
            let val: i64 = cols
                .get(col_idx)
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(0);
            if val <= 0 {
                continue;
            }
            *stats.total_by_ibge.entry(ibge.clone()).or_insert(0) += val;
            let is_4g_5g = i_gen
                .and_then(|i| cols.get(i))
                .is_some_and(|g| matches!(g.trim().to_ascii_uppercase().as_str(), "4G" | "5G"));
            if is_4g_5g {
                *stats.lte_5g_by_ibge.entry(ibge).or_insert(0) += val;
            }
        }
        return Ok(stats);
    }

    let Some(i_acessos) = i_acessos else {
        return Ok(stats);
    };
    let mut best_ym = (0_i64, 0_i64);
    let mut tot_by_ym: BTreeMap<(i64, i64), HashMap<String, i64>> = BTreeMap::new();
    let mut g45_by_ym: BTreeMap<(i64, i64), HashMap<String, i64>> = BTreeMap::new();
    loop {
        buf.clear();
        let n = reader
            .read_until(b'\n', &mut buf)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao ler linha ANATEL móvel: {e}")))?;
        if n == 0 {
            break;
        }
        let line = decode_cp1252_line(&buf);
        if line.trim().is_empty() {
            continue;
        }
        let cols = parse_delimited_line(&line, delim);
        let ibge = digits_only(cols.get(i_ibge).map(String::as_str).unwrap_or(""));
        if ibge.len() != 7 {
            continue;
        }
        let max_yr = i64::from(max_allowed_anatel_year());
        let Some(yr) = i_ano
            .and_then(|i| cols.get(i))
            .and_then(|s| s.trim().parse::<i64>().ok())
            .filter(|y| (1990..=max_yr).contains(y))
        else {
            continue;
        };
        let mes = i_mes
            .and_then(|i| cols.get(i))
            .and_then(|s| s.trim().parse::<i64>().ok())
            .unwrap_or(1);
        let val: i64 = cols
            .get(i_acessos)
            .and_then(|s| s.trim().parse::<i64>().ok())
            .unwrap_or(0);
        if val <= 0 {
            continue;
        }
        if (yr, mes) > best_ym {
            best_ym = (yr, mes);
        }
        *tot_by_ym
            .entry((yr, mes))
            .or_default()
            .entry(ibge.clone())
            .or_insert(0) += val;
        let is_4g_5g = i_gen
            .and_then(|i| cols.get(i))
            .is_some_and(|g| matches!(g.trim().to_ascii_uppercase().as_str(), "4G" | "5G"));
        if is_4g_5g {
            *g45_by_ym
                .entry((yr, mes))
                .or_default()
                .entry(ibge)
                .or_insert(0) += val;
        }
    }
    if best_ym.0 > 0 {
        stats.year = best_ym.0;
        stats.period = format!("{:04}-{:02}", best_ym.0, best_ym.1);
        for ((yr, mes), tot_map) in tot_by_ym {
            let per = format!("{yr:04}-{mes:02}");
            let g45_month = g45_by_ym.get(&(yr, mes));
            for (ibge, tot) in tot_map {
                if tot > 0 {
                    stats.total_by_ibge.insert(ibge.clone(), tot);
                    stats.period_by_ibge.insert(ibge.clone(), (yr, per.clone()));
                    if let Some(&g45) = g45_month.and_then(|m| m.get(&ibge)) {
                        stats.lte_5g_by_ibge.insert(ibge, g45);
                    } else {
                        stats.lte_5g_by_ibge.remove(&ibge);
                    }
                }
            }
        }
    }
    Ok(stats)
}

/// Sincroniza indicadores de conectividade municipal ANATEL (`acessos_banda_larga_fixa.zip` e,
/// quando `!fixa_only`, `acessos_telefonia_movel.zip`) normalizados por `populacao_total`.
pub async fn sync_anatel_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    online: bool,
    fixa_only: bool,
) -> StoreResult<AnatelSyncReport> {
    db.init_schema()?;
    let cache_dir = source_cache_dir(raw_dir, "anatel");
    let fixa_zip = cache_dir.join("acessos_banda_larga_fixa.zip");
    let movel_zip = cache_dir.join("acessos_telefonia_movel.zip");

    let client = if online { build_http_client(300).ok() } else { None };
    let mut used_paths = Vec::new();

    if !is_valid_zip_file(&fixa_zip)
        && online
        && let Some(ref c) = client
    {
        let _ = stream_download_to_cache(c, &[ANATEL_BANDA_LARGA_URL], &fixa_zip).await;
    }
    if !fixa_only
        && !is_valid_zip_file(&movel_zip)
        && online
        && let Some(ref c) = client
    {
        let _ = stream_download_to_cache(c, &[ANATEL_MOVEL_URL], &movel_zip).await;
    }

    let mut fixa_entry = None;
    let mut fixa_stats = AnatelFixaStats::default();
    if is_valid_zip_file(&fixa_zip) {
        used_paths.push(fixa_zip.clone());
        let f = File::open(&fixa_zip)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao abrir {}: {e}", fixa_zip.display())))?;
        let mut archive = zip::ZipArchive::new(f)
            .map_err(|e| StoreError::BadRequest(format!("ZIP ANATEL inválido: {e}")))?;
        if let Some(entry_name) = select_latest_anatel_zip_entry(&mut archive, "acessos_banda_larga_fixa") {
            let entry = archive
                .by_name(&entry_name)
                .map_err(|e| StoreError::BadRequest(format!("Erro entrada {entry_name}: {e}")))?;
            let mut reader = BufReader::with_capacity(128 * 1024, entry);
            fixa_stats = stream_parse_anatel_fixa(&mut reader)?;
            fixa_entry = Some(entry_name);
        }
    }

    let mut movel_entry = None;
    let mut movel_stats = AnatelMovelStats::default();
    if !fixa_only && is_valid_zip_file(&movel_zip) {
        used_paths.push(movel_zip.clone());
        let f = File::open(&movel_zip)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao abrir {}: {e}", movel_zip.display())))?;
        let mut archive = zip::ZipArchive::new(f)
            .map_err(|e| StoreError::BadRequest(format!("ZIP ANATEL móvel inválido: {e}")))?;
        if let Some(entry_name) = select_latest_anatel_zip_entry(&mut archive, "acessos_telefonia_movel") {
            let entry = archive
                .by_name(&entry_name)
                .map_err(|e| StoreError::BadRequest(format!("Erro entrada {entry_name}: {e}")))?;
            let mut reader = BufReader::with_capacity(128 * 1024, entry);
            movel_stats = stream_parse_anatel_movel(&mut reader)?;
            movel_entry = Some(entry_name);
        }
    }

    if fixa_stats.accesses_by_ibge.is_empty() && movel_stats.total_by_ibge.is_empty() {
        return Ok(AnatelSyncReport {
            status: String::from("source_unavailable"),
            fixa_only,
            reference_year: None,
            reference_period: None,
            municipalities_updated: 0,
            indicators_upserted: 0,
            fixa_entry,
            movel_entry,
            payload_sha256: None,
            detail: String::from(
                "Arquivos ANATEL não encontrados em cache local ou indisponíveis online.",
            ),
        });
    }

    let payload_sha256 = if used_paths.is_empty() {
        sha256_hex(b"ANATEL_EMPTY")
    } else {
        hash_multiple_files(&used_paths)?
    };

    let mun_rows = db.query_rows(
        "SELECT id, ibge_code FROM territories WHERE level = 'municipality' AND ibge_code IS NOT NULL",
        &[],
    )?;
    let mun_by_ibge: HashMap<String, String> = mun_rows
        .into_iter()
        .filter_map(|r| Some((r.get_string(1).ok()?, r.get_string(0).ok()?)))
        .collect();

    let pop_rows = db.query_rows(
        "SELECT territory_id, metric_value_x10000
         FROM territory_indicators
         WHERE metric_key = 'populacao_total'
         ORDER BY reference_year DESC, updated_at DESC, id DESC",
        &[],
    )?;
    let mut pop_by_tid: HashMap<String, f64> = HashMap::new();
    for r in pop_rows {
        if let (Ok(tid), Ok(val_x10000)) = (r.get_string(0), r.get_i64(1))
            && val_x10000 > 0
        {
            pop_by_tid
                .entry(tid)
                .or_insert_with(|| (val_x10000 as f64) / 10_000.0);
        }
    }

    let detected_year = fixa_stats.year.max(movel_stats.year);
    let ref_year = if detected_year > 0 {
        detected_year
    } else {
        i64::from(chrono::Utc::now().year())
    };
    let ref_period_fixa = if !fixa_stats.period.is_empty() {
        fixa_stats.period.as_str()
    } else {
        movel_stats.period.as_str()
    };
    let ref_period_movel = if !movel_stats.period.is_empty() {
        movel_stats.period.as_str()
    } else {
        fixa_stats.period.as_str()
    };
    let ref_period = ref_period_fixa.to_owned();
    let is_prov_fixa = !ref_period_fixa.ends_with("-12");
    let is_prov_movel = !ref_period_movel.ends_with("-12");
    let is_prov_any = is_prov_fixa || is_prov_movel;
    let now = utc_now_iso();
    let src_name = "ANATEL Dados Abertos — Acessos Banda Larga & Móvel";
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

    let mut muns_updated = 0_usize;
    let mut indicators_upserted = 0_usize;

    db.in_transaction(|tx| {
        for (ibge, tid) in &mun_by_ibge {
            let pop_opt = pop_by_tid.get(tid).copied().filter(|&p| p > 0.0);
            let mut local_cnt = 0_usize;

            let mut fixa_per_100: Option<f64> = None;
            let mut movel_per_100: Option<f64> = None;
            let mut sombra_yr = ref_year;
            let mut sombra_per = ref_period.clone();
            let mut is_prov_mun_fixa: Option<bool> = None;
            let mut is_prov_mun_movel: Option<bool> = None;

            if let Some(&fixa) = fixa_stats.accesses_by_ibge.get(ibge) {
                let (yr, per, mun_is_prov) =
                    if let Some((myr, mper)) = fixa_stats.period_by_ibge.get(ibge) {
                        (*myr, mper.clone(), !mper.ends_with("-12"))
                    } else {
                        let yr = if fixa_stats.year > 0 { fixa_stats.year } else { ref_year };
                        let per = if fixa_stats.period.is_empty() {
                            ref_period.clone()
                        } else {
                            fixa_stats.period.clone()
                        };
                        (yr, per, is_prov_fixa)
                    };
                is_prov_mun_fixa = Some(mun_is_prov);
                sombra_yr = yr;
                sombra_per = per.clone();
                if let Some(scaled) = checked_scale_metric_x10000(fixa as f64) {
                    tx.execute(
                        ind_sql,
                        &[
                            SqlParam::from(tid),
                            SqlParam::from("anatel_banda_larga_fixa_acessos"),
                            SqlParam::Int(scaled),
                            SqlParam::from("acessos"),
                            SqlParam::Int(yr),
                            SqlParam::from(src_name),
                            SqlParam::from(ANATEL_BANDA_LARGA_URL),
                            SqlParam::Int(if mun_is_prov { 1 } else { 0 }),
                            SqlParam::from(&per),
                            SqlParam::from(&now),
                        ],
                    )?;
                    local_cnt += 1;
                }

                if let Some(pop) = pop_opt {
                    let per_100 = (fixa as f64 / pop) * 100.0;
                    if let Some(scaled) = checked_scale_metric_x10000(per_100) {
                        fixa_per_100 = Some(per_100);
                        tx.execute(
                            ind_sql,
                            &[
                                SqlParam::from(tid),
                                SqlParam::from("anatel_banda_larga_por_100hab"),
                                SqlParam::Int(scaled),
                                SqlParam::from("acessos_por_100hab"),
                                SqlParam::Int(yr),
                                SqlParam::from(src_name),
                                SqlParam::from(ANATEL_BANDA_LARGA_URL),
                                SqlParam::Int(if mun_is_prov { 1 } else { 0 }),
                                SqlParam::from(&per),
                                SqlParam::from(&now),
                            ],
                        )?;
                        local_cnt += 1;
                    }
                }
            }

            if let Some(&movel) = movel_stats.total_by_ibge.get(ibge) {
                let (yr, per, mun_is_prov) =
                    if let Some((myr, mper)) = movel_stats.period_by_ibge.get(ibge) {
                        (*myr, mper.clone(), !mper.ends_with("-12"))
                    } else {
                        let yr = if movel_stats.year > 0 { movel_stats.year } else { ref_year };
                        let per = if movel_stats.period.is_empty() {
                            ref_period.clone()
                        } else {
                            movel_stats.period.clone()
                        };
                        (yr, per, is_prov_movel)
                    };
                is_prov_mun_movel = Some(mun_is_prov);
                sombra_yr = yr;
                sombra_per = per.clone();
                if let Some(scaled) = checked_scale_metric_x10000(movel as f64) {
                    tx.execute(
                        ind_sql,
                        &[
                            SqlParam::from(tid),
                            SqlParam::from("anatel_telefonia_movel_acessos"),
                            SqlParam::Int(scaled),
                            SqlParam::from("acessos"),
                            SqlParam::Int(yr),
                            SqlParam::from(src_name),
                            SqlParam::from(ANATEL_MOVEL_URL),
                            SqlParam::Int(if mun_is_prov { 1 } else { 0 }),
                            SqlParam::from(&per),
                            SqlParam::from(&now),
                        ],
                    )?;
                    local_cnt += 1;
                }

                if let Some(&g45) = movel_stats.lte_5g_by_ibge.get(ibge)
                    && let Some(scaled) = checked_scale_metric_x10000(g45 as f64)
                {
                    tx.execute(
                        ind_sql,
                        &[
                            SqlParam::from(tid),
                            SqlParam::from("anatel_acessos_4g_5g"),
                            SqlParam::Int(scaled),
                            SqlParam::from("acessos"),
                            SqlParam::Int(yr),
                            SqlParam::from(src_name),
                            SqlParam::from(ANATEL_MOVEL_URL),
                            SqlParam::Int(if mun_is_prov { 1 } else { 0 }),
                            SqlParam::from(&per),
                            SqlParam::from(&now),
                        ],
                    )?;
                    local_cnt += 1;
                }

                if let Some(pop) = pop_opt {
                    let per_100 = (movel as f64 / pop) * 100.0;
                    if let Some(scaled) = checked_scale_metric_x10000(per_100) {
                        movel_per_100 = Some(per_100);
                        tx.execute(
                            ind_sql,
                            &[
                                SqlParam::from(tid),
                                SqlParam::from("anatel_movel_por_100hab"),
                                SqlParam::Int(scaled),
                                SqlParam::from("acessos_por_100hab"),
                                SqlParam::Int(yr),
                                SqlParam::from(src_name),
                                SqlParam::from(ANATEL_MOVEL_URL),
                                SqlParam::Int(if mun_is_prov { 1 } else { 0 }),
                                SqlParam::from(&per),
                                SqlParam::from(&now),
                            ],
                        )?;
                        local_cnt += 1;
                    }
                }
            }

            if let (Some(bl_100), Some(mv_100)) = (fixa_per_100, movel_per_100) {
                let sombra_flag = if bl_100 < 10.0 && mv_100 < 70.0 { 1.0 } else { 0.0 };
                let sombra_is_prov =
                    is_prov_mun_fixa.unwrap_or(is_prov_fixa) || is_prov_mun_movel.unwrap_or(is_prov_movel);
                if let Some(scaled) = checked_scale_metric_x10000(sombra_flag) {
                    tx.execute(
                        ind_sql,
                        &[
                            SqlParam::from(tid),
                            SqlParam::from("anatel_sombra_digital_flag"),
                            SqlParam::Int(scaled),
                            SqlParam::from("flag_0_1"),
                            SqlParam::Int(sombra_yr),
                            SqlParam::from(src_name),
                            SqlParam::from(ANATEL_BANDA_LARGA_URL),
                            SqlParam::Int(if sombra_is_prov { 1 } else { 0 }),
                            SqlParam::from(&sombra_per),
                            SqlParam::from(&now),
                        ],
                    )?;
                    local_cnt += 1;
                }
            }

            if local_cnt > 0 {
                indicators_upserted += local_cnt;
                muns_updated += 1;
                let meta = ProvenanceMeta {
                    source_total_records: Some(local_cnt as i64),
                    is_truncated: false,
                    reference_period: Some(&ref_period),
                    is_provisional: is_prov_any,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    "anatel_conectividade",
                    src_name,
                    "ingested",
                    Some(ref_year),
                    local_cnt as i64,
                    Some(ANATEL_BANDA_LARGA_URL),
                    Some(&payload_sha256),
                    &format!(
                        "ANATEL ({ref_period}): {local_cnt} métricas de conectividade (banda larga/móvel por 100 hab)."
                    ),
                    &now,
                    &meta,
                )?;
            }
        }
        Ok(())
    })?;

    Ok(AnatelSyncReport {
        status: String::from("ingested"),
        fixa_only,
        reference_year: Some(ref_year),
        reference_period: Some(ref_period),
        municipalities_updated: muns_updated,
        indicators_upserted,
        fixa_entry,
        movel_entry,
        payload_sha256: Some(payload_sha256),
        detail: format!(
            "ANATEL Conectividade: {indicators_upserted} indicadores gravados em {muns_updated} municípios."
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    #[tokio::test]
    async fn anatel_streaming_zip_parses_colunas_and_normalizes_by_population() {
        let tmp = std::env::temp_dir().join(format!("capiba-anatel-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let raw_dir = tmp.join("raw");
        let anatel_dir = raw_dir.join("anatel");
        std::fs::create_dir_all(&anatel_dir).unwrap();
        let db_path = tmp.join("test.db");
        let stat_path = tmp.join("static");
        crate::run_offline_fixture(&db_path, &stat_path).unwrap();

        let db = CivicSqlDb::open_sqlite(&db_path).unwrap();
        let now = utc_now_iso();
        // Garante população de Recife (1.500.000 hab) para testar /100 hab
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territory_indicators (
                    territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at
                 ) VALUES ('br-pe-recife', 'populacao_total', 15000000000, 'pessoas', 2022, 'IBGE', ?1)
                 ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
                    metric_value_x10000 = EXCLUDED.metric_value_x10000",
                &[SqlParam::from(&now)],
            )?;
            Ok(())
        })
        .unwrap();

        let write_zip = |path: &Path, entries: &[(&str, &[u8])]| {
            let f = File::create(path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
            for &(name, data) in entries {
                zw.start_file(name, opts).unwrap();
                zw.write_all(data).unwrap();
            }
            zw.finish().unwrap();
        };

        let fixa_csv = "\u{feff}CNPJ;Município;UF;Código IBGE Município;2026-09;2026-10\n\
                        111;Recife;PE;2611606;290000;300000\n\
                        222;Recife;PE;2611606;140000;150000\n";
        write_zip(
            &anatel_dir.join("acessos_banda_larga_fixa.zip"),
            &[
                ("Acessos_Banda_Larga_Fixa_2025_Colunas.csv", b"old"),
                ("Acessos_Banda_Larga_Fixa_2026_Colunas.csv", fixa_csv.as_bytes()),
            ],
        );

        let movel_csv = "\u{feff}CNPJ;Município;UF;Tecnologia Geração;Código IBGE Município;2026-09;2026-10\n\
                         111;Recife;PE;5G;2611606;500000;600000\n\
                         111;Recife;PE;4G;2611606;300000;300000\n\
                         111;Recife;PE;3G;2611606;100000;100000\n";
        write_zip(
            &anatel_dir.join("acessos_telefonia_movel.zip"),
            &[("Acessos_Telefonia_Movel_2026_2S_Colunas.csv", movel_csv.as_bytes())],
        );

        let rep = sync_anatel_db(&db, &raw_dir, false, false)
            .await
            .expect("sync anatel");
        assert_eq!(rep.status, "ingested");
        assert_eq!(rep.fixa_entry.as_deref(), Some("Acessos_Banda_Larga_Fixa_2026_Colunas.csv"));
        assert_eq!(rep.movel_entry.as_deref(), Some("Acessos_Telefonia_Movel_2026_2S_Colunas.csv"));
        assert_eq!(rep.reference_period.as_deref(), Some("2026-10"));

        let get_metric = |k: &str| -> i64 {
            db.query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = ?1 AND reference_year = 2026",
                &[SqlParam::from(k)],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap()
        };
        assert_eq!(get_metric("anatel_banda_larga_fixa_acessos"), 4_500_000_000); // 450k * 10k
        // 450k / 1.5M * 100 = 30.0 per 100 hab -> 300_000
        assert_eq!(get_metric("anatel_banda_larga_por_100hab"), 300_000);
        assert_eq!(get_metric("anatel_telefonia_movel_acessos"), 10_000_000_000); // 1M * 10k
        assert_eq!(get_metric("anatel_acessos_4g_5g"), 9_000_000_000); // 900k * 10k
        // Recife tem 30.0 banda larga / 100hab e 66.6 movel / 100hab -> não é sombra digital (flag=0)
        assert_eq!(get_metric("anatel_sombra_digital_flag"), 0);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn sombra_digital_flag_marks_low_connectivity_and_omits_incomplete() {
        use std::io::Write;
        let tmp = std::env::temp_dir().join(format!("capiba-anatel-sombra-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let cache = tmp.join("anatel");
        std::fs::create_dir_all(&cache).expect("mkdir");

        let make_zip = |path: &std::path::Path, entry: &str, content: &str| {
            let f = std::fs::File::create(path).expect("zip");
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file(entry, zip::write::SimpleFileOptions::default()).unwrap();
            zw.write_all(content.as_bytes()).unwrap();
            zw.finish().unwrap();
        };
        make_zip(
            &cache.join("acessos_banda_larga_fixa.zip"),
            "Acessos_Banda_Larga_Fixa_2026_Colunas.csv",
            "Ano;Código IBGE Município;2026-10\n2026;2600054;50\n2026;2611606;50\n",
        );
        // 2600054 tem movel (500 / 10000 * 100 = 5.0 < 70) e fixa (50 / 10000 * 100 = 0.5 < 10) -> flag=1
        // 2611606 não tem dado móvel -> omite anatel_sombra_digital_flag
        make_zip(
            &cache.join("acessos_telefonia_movel.zip"),
            "Acessos_Telefonia_Movel_2026_2S_Colunas.csv",
            "Ano;Código IBGE Município;Tecnologia Geração;2026-10\n2026;2600054;5G;500\n",
        );

        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                        ('br-pe', 'br', 'state', 'Pernambuco', '26', '2026-01-01T00:00:00Z'),
                        ('br-pe-abreuelima', 'br-pe', 'municipality', 'Abreu e Lima', '2600054', '2026-01-01T00:00:00Z'),
                        ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at)
                 VALUES ('br-pe-abreuelima', 'populacao_total', 100000000, 'hab', 2022, 'IBGE', '2026-01-01T00:00:00Z'),
                        ('br-pe-recife', 'populacao_total', 100000000, 'hab', 2022, 'IBGE', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(sync_anatel_db(&db, &tmp, false, false)).expect("sync");

        let sombra = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id = 'br-pe-abreuelima' AND metric_key = 'anatel_sombra_digital_flag'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(sombra, 10_000);

        let omitted = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id = 'br-pe-recife' AND metric_key = 'anatel_sombra_digital_flag'",
                &[],
            )
            .unwrap();
        assert!(omitted.is_none());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn anatel_preserves_2025_and_accepts_dynamic_next_year_without_forcing_2026() {
        use std::io::Write;
        let tmp = std::env::temp_dir().join(format!("capiba-anatel-yr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let cache = tmp.join("anatel");
        std::fs::create_dir_all(&cache).expect("mkdir");

        let make_zip = |path: &std::path::Path, entry: &str, content: &str| {
            let f = std::fs::File::create(path).expect("zip");
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file(entry, zip::write::SimpleFileOptions::default()).unwrap();
            zw.write_all(content.as_bytes()).unwrap();
            zw.finish().unwrap();
        };
        make_zip(
            &cache.join("acessos_banda_larga_fixa.zip"),
            "Acessos_Banda_Larga_Fixa_2025_Colunas.csv",
            "Ano;Código IBGE Município;2025-12\n2025;2611606;1000\n",
        );
        make_zip(
            &cache.join("acessos_telefonia_movel.zip"),
            "Acessos_Telefonia_Movel_2025_2S_Colunas.csv",
            "Ano;Código IBGE Município;Tecnologia Geração;2025-12\n2025;2611606;5G;2000\n",
        );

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

        let rt = tokio::runtime::Runtime::new().unwrap();
        let rep = rt.block_on(sync_anatel_db(&db, &tmp, false, false)).expect("sync");
        assert_eq!(rep.reference_year, Some(2025));

        let next_yr = max_allowed_anatel_year();
        let next_hdr = format!("{next_yr}-03");
        let parsed_col = find_latest_ym_column(&[String::from("Código IBGE Município"), next_hdr.clone()]);
        assert_eq!(parsed_col.map(|(_, y, _)| y), Some(i64::from(next_yr)));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn anatel_computes_is_provisional_independently_for_fixa_and_movel() {
        use std::io::Write;
        let tmp = std::env::temp_dir().join(format!("capiba-anatel-prov-indep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let cache = tmp.join("anatel");
        std::fs::create_dir_all(&cache).expect("mkdir");

        let make_zip = |path: &std::path::Path, entry: &str, content: &str| {
            let f = std::fs::File::create(path).expect("zip");
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file(entry, zip::write::SimpleFileOptions::default()).unwrap();
            zw.write_all(content.as_bytes()).unwrap();
            zw.finish().unwrap();
        };
        // Fixa fechada (2025-12) vs Móvel provisória (2026-06)
        make_zip(
            &cache.join("acessos_banda_larga_fixa.zip"),
            "Acessos_Banda_Larga_Fixa_2025_Colunas.csv",
            "Ano;Código IBGE Município;2025-12\n2025;2611606;1000\n",
        );
        make_zip(
            &cache.join("acessos_telefonia_movel.zip"),
            "Acessos_Telefonia_Movel_2026_2S_Colunas.csv",
            "Ano;Código IBGE Município;Tecnologia Geração;2026-06\n2026;2611606;5G;2000\n",
        );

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
            tx.execute(
                "INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at)
                 VALUES ('br-pe-recife', 'populacao_total', 100000000, 'hab', 2022, 'IBGE', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(sync_anatel_db(&db, &tmp, false, false)).expect("sync");

        let get_prov = |k: &str| -> i64 {
            db.query_opt(
                "SELECT is_provisional FROM territory_indicators WHERE territory_id = 'br-pe-recife' AND metric_key = ?1",
                &[SqlParam::from(k)],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap()
        };
        assert_eq!(get_prov("anatel_banda_larga_fixa_acessos"), 0);
        assert_eq!(get_prov("anatel_banda_larga_por_100hab"), 0);
        assert_eq!(get_prov("anatel_telefonia_movel_acessos"), 1);
        assert_eq!(get_prov("anatel_acessos_4g_5g"), 1);
        assert_eq!(get_prov("anatel_movel_por_100hab"), 1);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn long_format_retains_latest_month_per_municipality_without_dropping_laggards() {
        let fixa_csv = concat!(
            "Ano;Mês;Código IBGE Município;Acessos\n",
            "2025;11;2611606;1000\n",
            "2025;11;2609600;500\n",
            "2025;12;2611606;1200\n",
        );
        let movel_csv = concat!(
            "Ano;Mês;Código IBGE Município;Tecnologia Geração;Acessos\n",
            "2025;11;2609600;5G;800\n",
            "2025;12;2611606;4G;1500\n",
            "2025;12;2611606;3G;100\n",
        );
        let mut r_fixa = std::io::BufReader::new(fixa_csv.as_bytes());
        let f_stats = stream_parse_anatel_fixa(&mut r_fixa).expect("fixa");
        assert_eq!(f_stats.period, "2025-12");
        assert_eq!(f_stats.accesses_by_ibge.get("2611606"), Some(&1200));
        assert_eq!(f_stats.accesses_by_ibge.get("2609600"), Some(&500));
        assert_eq!(
            f_stats.period_by_ibge.get("2609600"),
            Some(&(2025, String::from("2025-11")))
        );

        let mut r_movel = std::io::BufReader::new(movel_csv.as_bytes());
        let m_stats = stream_parse_anatel_movel(&mut r_movel).expect("movel");
        assert_eq!(m_stats.total_by_ibge.get("2611606"), Some(&1600));
        assert_eq!(m_stats.lte_5g_by_ibge.get("2611606"), Some(&1500));
        assert_eq!(m_stats.total_by_ibge.get("2609600"), Some(&800));
        assert_eq!(
            m_stats.period_by_ibge.get("2609600"),
            Some(&(2025, String::from("2025-11")))
        );
    }
}
