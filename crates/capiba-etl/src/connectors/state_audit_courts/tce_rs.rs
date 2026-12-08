//! TCE-RS LicitaCon streaming ZIP municipal contracts connector (Axis A capture-recapture, Zero-PII).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use chrono::{Datelike, Utc};

use crate::common::csv::{
    decode_cp1252_line, detect_csv_delimiter, digits_only, is_valid_zip_file,
    normalize_header_key, parse_delimited_line,
};
use crate::common::hash::{hash_multiple_files, sha256_hex};
use crate::common::http::{build_http_client, source_cache_dir, stream_download_to_cache};
use crate::common::zip::{is_macosx_metadata_entry, open_zip_file};
use crate::common::{
    checked_cents_to_x10000, checked_scale_metric_x10000, normalize_iso_date,
    parse_decimal_to_cents,
};

use super::{INDICATOR_UPSERT_SQL, TceCapturaBatchReport};

pub const TCE_RS_CONTRATO_YEAR_BASE: &str =
    "https://dados.tce.rs.gov.br/dados/licitacon/contrato/ano";

const TCE_RS_DEFAULT_YEARS: &[i64] = &[2024, 2025, 2026];

pub(crate) fn extract_rs_municipality_key_from_orgao(nm_orgao: &str) -> String {
    let mut norm = normalize_pt_ascii(nm_orgao);
    for suffix in [" - rs", "/rs", " rs"] {
        if let Some(stripped) = norm.strip_suffix(suffix) {
            norm = stripped.trim().to_owned();
        }
    }
    for prefix in [
        "prefeitura municipal de ",
        "prefeitura municipal do ",
        "prefeitura municipal da ",
        "prefeitura municipal dos ",
        "prefeitura municipal das ",
        "prefeitura de ",
        "prefeitura do ",
        "prefeitura da ",
        "camara municipal de vereadores de ",
        "camara municipal de ",
        "camara municipal do ",
        "camara municipal da ",
        "camara de vereadores de ",
        "camara de vereadores do ",
        "camara de vereadores da ",
        "municipio de ",
        "municipio do ",
        "municipio da ",
        "pm de ",
        "pm do ",
        "pm da ",
        "pm dos ",
        "pm das ",
        "cm de ",
        "cm do ",
        "cm da ",
        "cm dos ",
        "cm das ",
        "pm ",
        "cm ",
    ] {
        if let Some(rest) = norm.strip_prefix(prefix) {
            return rest.trim().to_owned();
        }
    }
    norm.trim().to_owned()
}

pub(crate) fn normalize_rs_abbrev(norm: &str) -> String {
    let collapsed = norm.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut padded = format!(" {collapsed} ");
    for (abbr, full) in [
        (" cx sul ", " caxias do sul "),
        (" cxsul ", " caxias do sul "),
        (" n hamburgo ", " novo hamburgo "),
        (" nhamburgo ", " novo hamburgo "),
        (" p alegre ", " porto alegre "),
        (" palegre ", " porto alegre "),
        (" s livramento ", " santana do livramento "),
        (" slivramento ", " santana do livramento "),
        (" sta maria ", " santa maria "),
        (" stamaria ", " santa maria "),
        (" sta cruz ", " santa cruz do sul "),
        (" stacruz ", " santa cruz do sul "),
        (" s leopoldo ", " sao leopoldo "),
        (" sleopoldo ", " sao leopoldo "),
        (" p fundo ", " passo fundo "),
        (" pfundo ", " passo fundo "),
        (" r grande ", " rio grande "),
        (" rgrande ", " rio grande "),
    ] {
        if padded.contains(abbr) {
            padded = padded.replace(abbr, full);
        }
    }
    padded.trim().to_owned()
}

pub(crate) fn is_state_or_consortium_rs_orgao(nm_orgao: &str) -> bool {
    let norm = normalize_pt_ascii(nm_orgao);
    [
        "cons interm",
        "consorcio",
        "estado do rio grande",
        "secretaria da saude do rs",
        "secretaria de obras publicas",
        "banrisul",
        "brigada militar",
        "policia civil",
        "assembleia legislativa",
        "tribunal de",
        "ministerio publico",
        "defensoria publica",
        "corsan",
        "detran",
        "ipergs",
        "procergs",
        "condesus",
        "consisa",
        "cirenor",
        "comaja",
        "consim",
    ]
    .iter()
    .any(|kw| norm.contains(kw))
        || norm.starts_with("ses ")
        || norm.starts_with("bm ")
        || norm.starts_with("pc ")
        || norm.starts_with("sop ")
        || norm.starts_with("ci ")
        || norm.starts_with("cis ")
        || norm.starts_with("cisa ")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RsOrgaoResolution<'a> {
    Municipality(&'a str),
    StateOrConsortium,
    Unmapped,
}

pub(crate) fn resolve_rs_municipality_tid<'a>(
    nm_orgao: &str,
    rs_tid_by_norm: &'a HashMap<String, String>,
    rs_names_sorted_desc: &[String],
) -> RsOrgaoResolution<'a> {
    let direct_key = extract_rs_municipality_key_from_orgao(nm_orgao);
    if let Some(tid) = rs_tid_by_norm.get(&direct_key) {
        return RsOrgaoResolution::Municipality(tid.as_str());
    }
    if is_state_or_consortium_rs_orgao(nm_orgao) {
        return RsOrgaoResolution::StateOrConsortium;
    }
    let norm = normalize_rs_abbrev(&normalize_pt_ascii(nm_orgao));
    if let Some(tid) = rs_tid_by_norm.get(&norm) {
        return RsOrgaoResolution::Municipality(tid.as_str());
    }
    for sep in [" de ", " do ", " da "] {
        if let Some(tail) = norm.rsplit(sep).next() {
            let trimmed = tail.trim();
            if let Some(tid) = rs_tid_by_norm.get(trimmed) {
                return RsOrgaoResolution::Municipality(tid.as_str());
            }
        }
    }
    let has_mun_entity_hint = [
        "dmae", "dae", "samae", "fasc", "fas", "codeca", "ipasem", "ipam", "iprem", "fsss",
        "fhste", "fspsce", "funvers", "fund", "fundacao", "fundo", "autarquia", "prev", "rpps",
        "hospital", "municipal", "mun ", "pref", "camara", "agua", "esgoto", "saneamento",
    ]
    .iter()
    .any(|kw| norm.contains(kw));
    if has_mun_entity_hint {
        for city_norm in rs_names_sorted_desc {
            if city_norm.len() < 4 {
                continue;
            }
            if (norm == *city_norm || norm.ends_with(&format!(" {city_norm}")))
                && let Some(tid) = rs_tid_by_norm.get(city_norm)
            {
                return RsOrgaoResolution::Municipality(tid.as_str());
            }
        }
    }
    RsOrgaoResolution::Unmapped
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct TceRsMunAggregate {
    pub count: usize,
    pub total_cents: i128,
    pub valid_iso_dates: usize,
}

pub(crate) type TceRsMunYearAggMap = BTreeMap<(String, i64), TceRsMunAggregate>;

#[derive(Debug, Clone, Default)]
pub(crate) struct TceRsStreamSummary {
    pub aggs: TceRsMunYearAggMap,
    pub total_read: usize,
    pub mapped_rows: usize,
    pub state_or_consortium_rows: usize,
    pub unmapped_non_state_rows: usize,
}

pub(crate) fn parse_tce_rs_contract_dates(
    start_raw: Option<&str>,
    end_raw: Option<&str>,
) -> (Option<String>, Option<String>) {
    (
        start_raw.and_then(normalize_iso_date),
        end_raw.and_then(normalize_iso_date),
    )
}

#[cfg(all(test, feature = "sqlite"))]
pub(crate) fn stream_tce_rs_contrato_zip(
    zip_path: &Path,
    rs_tid_by_norm: &HashMap<String, String>,
    fallback_year: i64,
) -> StoreResult<(TceRsMunYearAggMap, usize)> {
    let summary = stream_tce_rs_contrato_zip_summary(
        zip_path,
        rs_tid_by_norm,
        &HashMap::new(),
        fallback_year,
    )?;
    Ok((summary.aggs, summary.total_read))
}

pub(crate) fn stream_tce_rs_contrato_zip_summary(
    zip_path: &Path,
    rs_tid_by_norm: &HashMap<String, String>,
    rs_tid_by_ibge7: &HashMap<String, String>,
    fallback_year: i64,
) -> StoreResult<TceRsStreamSummary> {
    let mut archive = open_zip_file(zip_path, "TCE-RS")?;

    let mut rs_names_sorted_desc: Vec<String> = rs_tid_by_norm.keys().cloned().collect();
    rs_names_sorted_desc.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));

    let mut summary = TceRsStreamSummary::default();
    let mut buf = Vec::with_capacity(2048);

    for idx in 0..archive.len() {
        let entry = archive
            .by_index(idx)
            .map_err(|e| StoreError::BadRequest(format!("Erro entrada ZIP TCE-RS: {e}")))?;
        if entry.is_dir() {
            continue;
        }
        let fname = entry
            .name()
            .map_err(|e| StoreError::BadRequest(format!("Nome de entrada ZIP TCE-RS inválido: {e}")))?
            .into_owned();
        if is_macosx_metadata_entry(&fname) {
            continue;
        }
        // Process only `contrato.csv` (avoids reading `pessoas.csv` or `responsavel_con.csv` containing CPFs)
        if !fname.to_ascii_lowercase().ends_with("contrato.csv") {
            continue;
        }
        let mut reader = BufReader::with_capacity(131_072, entry);
        buf.clear();
        let hdr_len = reader
            .read_until(b'\n', &mut buf)
            .map_err(|e| StoreError::BadRequest(format!("Erro leitura header TCE-RS: {e}")))?;
        if hdr_len == 0 {
            continue;
        }
        let header_line = decode_cp1252_line(&buf);
        let delim = detect_csv_delimiter(&header_line);
        let headers: HashMap<String, usize> = parse_delimited_line(&header_line, delim)
            .into_iter()
            .enumerate()
            .map(|(i, h)| (normalize_header_key(&h), i))
            .collect();
        let i_orgao = headers.get("nm_orgao").copied();
        let i_cd_ibge = headers
            .get("cd_municipio_ibge")
            .or_else(|| headers.get("codigo_ibge"))
            .copied();
        let i_nm_mun = headers
            .get("nm_municipio")
            .or_else(|| headers.get("municipio"))
            .copied();
        let i_ano = headers.get("ano_contrato").copied();
        let i_valor = headers.get("vl_contrato").copied();
        let i_dt_ini = headers.get("dt_inicio_vigencia").copied();
        let i_dt_fim = headers.get("dt_final_vigencia").copied();
        if i_orgao.is_none() && i_cd_ibge.is_none() && i_nm_mun.is_none() {
            continue;
        }

        loop {
            buf.clear();
            let n = reader
                .read_until(b'\n', &mut buf)
                .map_err(|e| StoreError::BadRequest(format!("Erro leitura TCE-RS: {e}")))?;
            if n == 0 {
                break;
            }
            let line = decode_cp1252_line(&buf);
            if line.trim().is_empty() {
                continue;
            }
            let cols = parse_delimited_line(&line, delim);
            summary.total_read += 1;

            let tid_from_ibge = i_cd_ibge
                .and_then(|i| cols.get(i))
                .map(|s| digits_only(s))
                .filter(|d| d.len() == 7)
                .and_then(|d| rs_tid_by_ibge7.get(&d).map(String::as_str));

            let tid_from_mun_col = tid_from_ibge.or_else(|| {
                i_nm_mun
                    .and_then(|i| cols.get(i))
                    .map(|s| normalize_pt_ascii(s))
                    .and_then(|k| rs_tid_by_norm.get(&k).map(String::as_str))
            });

            let resolved = if let Some(tid) = tid_from_mun_col {
                RsOrgaoResolution::Municipality(tid)
            } else {
                let nm_orgao = i_orgao.and_then(|i| cols.get(i)).map(String::as_str).unwrap_or("");
                resolve_rs_municipality_tid(nm_orgao, rs_tid_by_norm, &rs_names_sorted_desc)
            };

            let tid = match resolved {
                RsOrgaoResolution::Municipality(t) => {
                    summary.mapped_rows += 1;
                    t
                }
                RsOrgaoResolution::StateOrConsortium => {
                    summary.state_or_consortium_rows += 1;
                    continue;
                }
                RsOrgaoResolution::Unmapped => {
                    summary.unmapped_non_state_rows += 1;
                    continue;
                }
            };

            let year = i_ano
                .and_then(|i| cols.get(i))
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(fallback_year);
            let val_cents = i_valor
                .and_then(|i| cols.get(i))
                .and_then(|s| parse_decimal_to_cents(s))
                .unwrap_or(0)
                .max(0);
            let (dt_ini, dt_fim) = parse_tce_rs_contract_dates(
                i_dt_ini.and_then(|i| cols.get(i)).map(String::as_str),
                i_dt_fim.and_then(|i| cols.get(i)).map(String::as_str),
            );
            let agg = summary.aggs.entry((tid.to_owned(), year)).or_default();
            agg.count += 1;
            agg.total_cents = agg.total_cents.saturating_add(val_cents);
            if dt_ini.is_some() || dt_fim.is_some() {
                agg.valid_iso_dates += 1;
            }
        }
    }

    Ok(summary)
}

#[cfg(all(test, feature = "sqlite"))]
pub(crate) fn persist_tce_rs_aggregates_db(
    db: &CivicSqlDb,
    combined_aggs: &TceRsMunYearAggMap,
    payload_sha: &str,
    zip_count: usize,
    current_year: i64,
    src_url: &str,
) -> StoreResult<(usize, usize)> {
    let summary = TceRsStreamSummary {
        aggs: combined_aggs.clone(),
        total_read: combined_aggs.values().map(|a| a.count).sum(),
        mapped_rows: combined_aggs.values().map(|a| a.count).sum(),
        state_or_consortium_rows: 0,
        unmapped_non_state_rows: 0,
    };
    persist_tce_rs_summary_db(db, &summary, payload_sha, zip_count, current_year, src_url)
}

pub(crate) fn persist_tce_rs_summary_db(
    db: &CivicSqlDb,
    summary: &TceRsStreamSummary,
    payload_sha: &str,
    zip_count: usize,
    current_year: i64,
    src_url: &str,
) -> StoreResult<(usize, usize)> {
    let now = utc_now_iso();
    let src_name = "TCE-RS LicitaCon — Contratos Municipais (Captura-Recaptura)";
    let mut touched_muns: HashSet<String> = HashSet::new();
    let mut mun_years: HashMap<String, BTreeMap<i64, (usize, i128)>> = HashMap::new();
    let mut indicators_upserted = 0_usize;
    let partial_gap = summary.unmapped_non_state_rows > 0
        && summary.unmapped_non_state_rows * 100 >= summary.mapped_rows.max(1) * 5;
    let has_br_rs = db
        .query_opt("SELECT 1 FROM territories WHERE id = 'br-rs'", &[])?
        .is_some();

    db.in_transaction(|tx| {
        for ((tid, yr), agg) in &summary.aggs {
            let yr_str = yr.to_string();
            let is_prov = if *yr >= current_year { 1 } else { 0 };
            if let Some(cnt_scaled) = checked_scale_metric_x10000(agg.count as f64) {
                tx.execute(
                    INDICATOR_UPSERT_SQL,
                    &[
                        SqlParam::from(tid),
                        SqlParam::from("tce_rs_contratos_qtd"),
                        SqlParam::Int(cnt_scaled),
                        SqlParam::from("contratos"),
                        SqlParam::Int(*yr),
                        SqlParam::from(src_name),
                        SqlParam::from(src_url),
                        SqlParam::Int(is_prov),
                        SqlParam::from(&yr_str),
                        SqlParam::from(&now),
                    ],
                )?;
                indicators_upserted += 1;
            }
            if let Some(brl_scaled) = checked_cents_to_x10000(agg.total_cents) {
                tx.execute(
                    INDICATOR_UPSERT_SQL,
                    &[
                        SqlParam::from(tid),
                        SqlParam::from("tce_rs_contratos_valor_brl"),
                        SqlParam::Int(brl_scaled),
                        SqlParam::from("BRL"),
                        SqlParam::Int(*yr),
                        SqlParam::from(src_name),
                        SqlParam::from(src_url),
                        SqlParam::Int(is_prov),
                        SqlParam::from(&yr_str),
                        SqlParam::from(&now),
                    ],
                )?;
                indicators_upserted += 1;
            }
            touched_muns.insert(tid.clone());
            let yr_entry = mun_years.entry(tid.clone()).or_default().entry(*yr).or_insert((0, 0));
            yr_entry.0 += agg.count;
            yr_entry.1 = yr_entry.1.saturating_add(agg.total_cents);
        }

        let mut global_min_yr = i64::MAX;
        let mut global_max_yr = 0_i64;
        for (tid, by_yr) in &mun_years {
            let min_yr = *by_yr.keys().next().unwrap_or(&current_year);
            let max_yr = *by_yr.keys().next_back().unwrap_or(&current_year);
            global_min_yr = global_min_yr.min(min_yr);
            global_max_yr = global_max_yr.max(max_yr);
            let tot_cnt: usize = by_yr.values().map(|(c, _)| *c).sum();
            let period_str = if min_yr == max_yr {
                format!("{max_yr}")
            } else {
                format!("{min_yr}..{max_yr}")
            };
            let breakdown: Vec<String> = by_yr
                .iter()
                .map(|(y, (c, cents))| format!("{y}={c} (R$ {}.{:02})", cents / 100, (cents % 100).abs()))
                .collect();
            let meta = ProvenanceMeta {
                source_total_records: Some(tot_cnt as i64),
                is_truncated: partial_gap,
                reference_period: Some(&period_str),
                is_provisional: max_yr >= current_year,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                tid,
                "A",
                "tce_rs_contratos",
                src_name,
                if tot_cnt > 0 { "ingested" } else { "measured_zero" },
                Some(max_yr),
                tot_cnt as i64,
                Some(src_url),
                Some(payload_sha),
                &format!(
                    "TCE-RS LicitaCon ({period_str}, {zip_count} ZIPs; lote mapeados={} estaduais/consorcios={} nao_mapeados={}): {}",
                    summary.mapped_rows,
                    summary.state_or_consortium_rows,
                    summary.unmapped_non_state_rows,
                    breakdown.join(", ")
                ),
                &now,
                &meta,
            )?;
        }

        if has_br_rs && summary.total_read > 0 {
            let st_min = if global_min_yr == i64::MAX { current_year } else { global_min_yr };
            let st_max = if global_max_yr == 0 { current_year } else { global_max_yr };
            let st_period = if st_min == st_max {
                format!("{st_max}")
            } else {
                format!("{st_min}..{st_max}")
            };
            let st_meta = ProvenanceMeta {
                source_total_records: Some(summary.total_read as i64),
                is_truncated: partial_gap,
                reference_period: Some(&st_period),
                is_provisional: st_max >= current_year,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                "br-rs",
                "A",
                "tce_rs_contratos",
                src_name,
                "ingested",
                Some(st_max),
                summary.mapped_rows as i64,
                Some(src_url),
                Some(payload_sha),
                &format!(
                    "TCE-RS estadual ({st_period}): mapeados={}, estaduais/consorcios={}, nao_mapeados={} de {} contratos.",
                    summary.mapped_rows,
                    summary.state_or_consortium_rows,
                    summary.unmapped_non_state_rows,
                    summary.total_read
                ),
                &now,
                &st_meta,
            )?;
        }
        Ok(())
    })?;

    Ok((touched_muns.len(), indicators_upserted))
}

/// Synchronizes municipal contracts from TCE-RS (LicitaCon `contrato/ano/{2024,2025,2026}.csv.zip`),
/// prioritizing local cache under `data/raw/tce_rs/`.
pub async fn sync_tce_rs_db(
    db: &CivicSqlDb,
    raw_cache_dir: &Path,
    online: bool,
    years: &[i64],
) -> StoreResult<TceCapturaBatchReport> {
    db.init_schema()?;
    let target_years: Vec<i64> = if years.is_empty() {
        TCE_RS_DEFAULT_YEARS.to_vec()
    } else {
        years.to_vec()
    };

    let rs_rows = db.query_rows(
        "SELECT id, name, COALESCE(ibge_code, '') FROM territories WHERE level = 'municipality' AND parent_id = 'br-rs'",
        &[],
    )?;
    let mut rs_tid_by_norm: HashMap<String, String> = HashMap::new();
    let mut rs_tid_by_ibge7: HashMap<String, String> = HashMap::new();
    for r in rs_rows {
        let tid = r.get_string(0)?;
        let name = r.get_string(1)?;
        let ibge = r.get_string(2)?;
        rs_tid_by_norm.insert(normalize_pt_ascii(&name), tid.clone());
        let d = digits_only(&ibge);
        if d.len() == 7 {
            rs_tid_by_ibge7.insert(d, tid);
        }
    }

    if rs_tid_by_norm.is_empty() {
        return Ok(TceCapturaBatchReport {
            tribunal: String::from("TCE-RS"),
            year: *target_years.last().unwrap_or(&2026),
            status: String::from("source_unavailable"),
            municipalities_checked: 0,
            municipalities_ingested: 0,
            indicators_upserted: 0,
            total_records_read: 0,
            detail: String::from("Sem municípios do RS cadastrados em territories."),
        });
    }

    let cache_dir = source_cache_dir(raw_cache_dir, "tce_rs");
    std::fs::create_dir_all(&cache_dir)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao criar cache TCE-RS: {e}")))?;
    let client = if online {
        build_http_client(300).ok()
    } else {
        None
    };

    let mut combined_summary = TceRsStreamSummary::default();
    let mut zip_paths: Vec<PathBuf> = Vec::new();

    for &yr in &target_years {
        let dest = cache_dir.join(format!("{yr}.csv.zip"));
        let url = format!("{TCE_RS_CONTRATO_YEAR_BASE}/{yr}.csv.zip");
        if !is_valid_zip_file(&dest) {
            let Some(ref cli) = client else {
                continue;
            };
            if stream_download_to_cache(cli, &[url.as_str()], &dest)
                .await
                .is_err()
                || !is_valid_zip_file(&dest)
            {
                let _ = std::fs::remove_file(&dest);
                continue;
            }
        }
        zip_paths.push(dest.clone());
        if let Ok(yr_sum) = stream_tce_rs_contrato_zip_summary(
            &dest,
            &rs_tid_by_norm,
            &rs_tid_by_ibge7,
            yr,
        ) {
            combined_summary.total_read += yr_sum.total_read;
            combined_summary.mapped_rows += yr_sum.mapped_rows;
            combined_summary.state_or_consortium_rows += yr_sum.state_or_consortium_rows;
            combined_summary.unmapped_non_state_rows += yr_sum.unmapped_non_state_rows;
            for ((tid, rec_yr), agg) in yr_sum.aggs {
                let e = combined_summary.aggs.entry((tid, rec_yr)).or_default();
                e.count += agg.count;
                e.total_cents = e.total_cents.saturating_add(agg.total_cents);
                e.valid_iso_dates += agg.valid_iso_dates;
            }
        }
    }

    if zip_paths.is_empty() {
        return Ok(TceCapturaBatchReport {
            tribunal: String::from("TCE-RS"),
            year: *target_years.last().unwrap_or(&2026),
            status: String::from("source_unavailable"),
            municipalities_checked: rs_tid_by_norm.len(),
            municipalities_ingested: 0,
            indicators_upserted: 0,
            total_records_read: 0,
            detail: String::from("ZIPs LicitaCon TCE-RS ausentes no cache local e download indisponível."),
        });
    }

    let payload_sha = hash_multiple_files(&zip_paths)
        .unwrap_or_else(|_| sha256_hex(b"tce_rs_licitacon"));
    let current_year = i64::from(Utc::now().year());
    let src_url = format!("{TCE_RS_CONTRATO_YEAR_BASE}/2024.csv.zip");
    let (muns_ingested, indicators_upserted) = persist_tce_rs_summary_db(
        db,
        &combined_summary,
        &payload_sha,
        zip_paths.len(),
        current_year,
        &src_url,
    )?;

    Ok(TceCapturaBatchReport {
        tribunal: String::from("TCE-RS"),
        year: *target_years.last().unwrap_or(&2026),
        status: String::from("ingested"),
        municipalities_checked: rs_tid_by_norm.len(),
        municipalities_ingested: muns_ingested,
        indicators_upserted,
        total_records_read: combined_summary.total_read,
        detail: format!(
            "TCE-RS LicitaCon: {muns_ingested} municípios RS ingeridos (mapeados={}, estaduais/consorcios={}, nao_mapeados={} de {} contratos em {} ZIPs).",
            combined_summary.mapped_rows,
            combined_summary.state_or_consortium_rows,
            combined_summary.unmapped_non_state_rows,
            combined_summary.total_read,
            zip_paths.len()
        ),
    })
}
