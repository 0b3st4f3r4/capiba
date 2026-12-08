//! CGU Fala.BR e-Ouv (Ombudsman) streaming CSV ingestion and municipal aggregation.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use chrono::{Datelike, Utc};
use serde::{Deserialize, Serialize};

use crate::common::checked_scale_metric_x10000;
use crate::common::csv::{
    decode_cp1252_line, detect_csv_delimiter, is_valid_zip_file, normalize_header_key,
    parse_br_float, parse_delimited_line,
};
use crate::common::hash::sha256_file;
use crate::common::http::{build_http_client, source_cache_dir, stream_download_to_cache};
use crate::common::provenance::{OfficialFetchOutcome, record_outcome_provenance_with_meta_db};

use super::{
    FALABR_OUVIDORIA_ZIP_URL, INDICATOR_UPSERT_SQL, extract_year_from_date_or_name,
    extract_year_from_filename, load_adherent_tids_for_falabr, load_mun_lookup_by_name_uf_scoped,
};

#[derive(Debug, Default, Clone)]
pub(crate) struct FalabrMunYearAgg {
    pub total: usize,
    pub resolved: usize,
    pub archived_without_response: usize,
    pub delayed: usize,
    pub sum_resolution_days: f64,
    pub count_resolution_days: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FalabrOuvidoriasReport {
    pub status: String,
    pub source_url: String,
    pub cache_path: Option<String>,
    pub payload_sha256: Option<String>,
    pub csv_files_read: usize,
    pub rows_read: usize,
    pub municipal_rows_matched: usize,
    pub municipalities_updated: usize,
    pub indicators_upserted: usize,
    pub years_covered: Vec<i64>,
    #[serde(default)]
    pub unattributed_municipal_rows: usize,
    pub detail: String,
}

fn is_falabr_resolved_status(raw_status: &str, valid_dias_resolucao: Option<f64>) -> bool {
    let norm = normalize_pt_ascii(raw_status);
    if norm.contains("concluid") || norm.contains("atendid") {
        return true;
    }
    if norm.contains("arquivad") {
        return valid_dias_resolucao.is_some();
    }
    false
}

/// Streams a Fala.BR e-Ouv CSV in memory, filtering `esfera == Municipal`, discarding all
/// nominal/demographic/subject fields, and aggregating by `((mun_norm, uf), year)`.
#[cfg_attr(not(all(test, feature = "sqlite")), allow(dead_code))]
pub(crate) fn stream_parse_falabr_csv<R: BufRead>(
    reader: &mut R,
    fallback_year: Option<i64>,
    uf_filter: Option<&str>,
    years_filter: &[i64],
    agg: &mut BTreeMap<((String, String), i64), FalabrMunYearAgg>,
) -> StoreResult<(usize, usize)> {
    stream_parse_falabr_csv_with_adherence(
        reader,
        fallback_year,
        uf_filter,
        years_filter,
        agg,
        None,
    )
}

#[cfg_attr(not(all(test, feature = "sqlite")), allow(dead_code))]
pub(crate) fn stream_parse_falabr_csv_with_adherence<R: BufRead>(
    reader: &mut R,
    fallback_year: Option<i64>,
    uf_filter: Option<&str>,
    years_filter: &[i64],
    agg: &mut BTreeMap<((String, String), i64), FalabrMunYearAgg>,
    adherent_muns: Option<&mut BTreeSet<(String, String)>>,
) -> StoreResult<(usize, usize)> {
    stream_parse_falabr_csv_with_adherence_and_unattributed(
        reader,
        fallback_year,
        uf_filter,
        years_filter,
        agg,
        adherent_muns,
        None,
    )
}

pub(crate) fn stream_parse_falabr_csv_with_adherence_and_unattributed<R: BufRead>(
    reader: &mut R,
    fallback_year: Option<i64>,
    uf_filter: Option<&str>,
    years_filter: &[i64],
    agg: &mut BTreeMap<((String, String), i64), FalabrMunYearAgg>,
    mut adherent_muns: Option<&mut BTreeSet<(String, String)>>,
    mut unattributed_municipal_rows: Option<&mut usize>,
) -> StoreResult<(usize, usize)> {
    let mut buf = Vec::with_capacity(4096);
    if reader
        .read_until(b'\n', &mut buf)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao ler cabeçalho Fala.BR: {e}")))?
        == 0
    {
        return Ok((0, 0));
    }

    let header_line = decode_cp1252_line(&buf);
    let delim = detect_csv_delimiter(&header_line);
    let headers: HashMap<String, usize> = parse_delimited_line(&header_line, delim)
        .into_iter()
        .enumerate()
        .map(|(i, h)| (normalize_header_key(&h), i))
        .collect();

    let find_col = |candidates: &[&str]| -> Option<usize> {
        candidates.iter().find_map(|c| headers.get(*c).copied())
    };

    let i_esfera = find_col(&["esfera"]);
    let i_data_reg = find_col(&["data_registro", "data_de_registro"]);
    let i_mun_org = find_col(&["municipio_do_orgao", "municipio_orgao"]);
    let i_uf_org = find_col(&["uf_do_orgao", "uf_orgao"]);
    let i_dias_res = find_col(&["dias_para_resolucao", "tempo_resolucao"]);
    let i_dias_atraso = find_col(&["dias_de_atraso"]);
    let i_situacao = find_col(&["situacao"]);

    let Some(i_esfera) = i_esfera else {
        return Ok((0, 0));
    };

    let mut rows_read = 0_usize;
    let mut municipal_rows = 0_usize;

    loop {
        buf.clear();
        let n = reader
            .read_until(b'\n', &mut buf)
            .map_err(|e| StoreError::BadRequest(format!("Erro ao ler linha Fala.BR: {e}")))?;
        if n == 0 {
            break;
        }
        let line = decode_cp1252_line(&buf);
        if line.trim().is_empty() {
            continue;
        }
        rows_read += 1;

        let cols = parse_delimited_line(&line, delim);
        let get = |idx: Option<usize>| idx.and_then(|i| cols.get(i)).map(|s| s.trim());

        let esfera = get(Some(i_esfera)).unwrap_or("");
        if !esfera.eq_ignore_ascii_case("municipal") {
            continue;
        }

        // Require valid recipient municipal agency municipality/UF (Zero-PII and no fallback to
        // citizen's `municipio_manifestacao`, avoiding false adherence).
        let (mun_raw, uf_raw) = match (get(i_mun_org), get(i_uf_org)) {
            (Some(m), Some(u))
                if !m.is_empty()
                    && !m.eq_ignore_ascii_case("nao informado")
                    && !m.eq_ignore_ascii_case("não informado")
                    && u.len() == 2
                    && !u.eq_ignore_ascii_case("NI") =>
            {
                (m, u)
            }
            _ => {
                if let Some(ref mut cnt) = unattributed_municipal_rows {
                    **cnt += 1;
                }
                continue;
            }
        };

        let uf_upper = uf_raw.to_ascii_uppercase();
        if let Some(uf_req) = uf_filter
            && uf_upper != uf_req
        {
            continue;
        }
        let mun_norm = normalize_pt_ascii(mun_raw);
        if mun_norm.is_empty() {
            continue;
        }
        if let Some(ref mut adh) = adherent_muns {
            adh.insert((mun_norm.clone(), uf_upper.clone()));
        }

        let Some(year) = extract_year_from_date_or_name(
            get(i_data_reg).unwrap_or(""),
            fallback_year,
        ) else {
            continue;
        };
        if !years_filter.is_empty() && !years_filter.contains(&year) {
            continue;
        }

        municipal_rows += 1;
        let entry = agg.entry(((mun_norm, uf_upper), year)).or_default();
        entry.total += 1;

        let valid_dias_res = get(i_dias_res).and_then(parse_br_float).filter(|d| *d >= 0.0);
        if let Some(sit) = get(i_situacao) {
            if is_falabr_resolved_status(sit, valid_dias_res) {
                entry.resolved += 1;
            } else if normalize_pt_ascii(sit).contains("arquivad") {
                entry.archived_without_response += 1;
            }
        }
        if let Some(d) = valid_dias_res {
            entry.sum_resolution_days += d;
            entry.count_resolution_days += 1;
        }
        if let Some(delay) = get(i_dias_atraso).and_then(parse_br_float)
            && delay > 0.0
        {
            entry.delayed += 1;
        }
    }

    Ok((rows_read, municipal_rows))
}

#[cfg_attr(not(all(test, feature = "sqlite")), allow(dead_code))]
pub(crate) fn persist_falabr_aggregations_db(
    db: &CivicSqlDb,
    agg: &BTreeMap<((String, String), i64), FalabrMunYearAgg>,
    payload_sha256: &str,
    source_url: &str,
) -> StoreResult<(usize, usize, Vec<i64>)> {
    persist_falabr_aggregations_with_scope_db(
        db,
        agg,
        &BTreeSet::new(),
        None,
        &[],
        !agg.is_empty(),
        payload_sha256,
        source_url,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn persist_falabr_aggregations_with_scope_db(
    db: &CivicSqlDb,
    agg: &BTreeMap<((String, String), i64), FalabrMunYearAgg>,
    adherent_muns: &BTreeSet<(String, String)>,
    uf_filter: Option<&str>,
    years_filter: &[i64],
    has_source_data: bool,
    payload_sha256: &str,
    source_url: &str,
) -> StoreResult<(usize, usize, Vec<i64>)> {
    let mun_by_name_uf = load_mun_lookup_by_name_uf_scoped(db, uf_filter)?;
    let current_yr = i64::from(Utc::now().year());
    let max_year = agg
        .keys()
        .map(|(_, yr)| *yr)
        .max()
        .or_else(|| years_filter.iter().copied().max())
        .unwrap_or(current_yr);
    let now = utc_now_iso();
    let src_name = "CGU / Fala.BR e-Ouv (Dados Abertos)";

    let db_adherent_tids = load_adherent_tids_for_falabr(db, "falabr_cgu_ouvidorias")?;

    let mut matched_by_tid: BTreeMap<String, Vec<(i64, &FalabrMunYearAgg)>> = BTreeMap::new();
    let mut years_set = BTreeSet::new();
    let mut adherent_tids = db_adherent_tids;

    for (mun_norm, uf) in adherent_muns {
        if let Some(tid) = mun_by_name_uf.get(&(mun_norm.clone(), uf.clone())) {
            adherent_tids.insert(tid.clone());
        }
    }

    for (((mun_norm, uf), yr), stats) in agg {
        if let Some(tid) = mun_by_name_uf.get(&(mun_norm.clone(), uf.clone())) {
            adherent_tids.insert(tid.clone());
            matched_by_tid
                .entry(tid.clone())
                .or_default()
                .push((*yr, stats));
            years_set.insert(*yr);
        }
    }

    let mut indicators_upserted = 0_usize;
    let mut muns_updated = 0_usize;

    db.in_transaction(|tx| {
        for (tid, series) in &matched_by_tid {
            muns_updated += 1;
            let mut total_all_years = 0_i64;
            let mut latest_yr = 0_i64;
            let mut has_provisional = false;

            for (yr, stats) in series {
                latest_yr = latest_yr.max(*yr);
                total_all_years = total_all_years.saturating_add(stats.total as i64);
                let is_prov = *yr >= max_year && max_year >= current_yr;
                has_provisional |= is_prov;
                let ref_period = yr.to_string();

                let open_or_censored = stats.total.saturating_sub(stats.resolved);
                let (resolution_rate_pct, censorship_rate_pct) = if stats.total > 0 {
                    (
                        (stats.resolved as f64 / stats.total as f64) * 100.0,
                        (open_or_censored as f64 / stats.total as f64) * 100.0,
                    )
                } else {
                    (0.0, 0.0)
                };

                let mut metrics = vec![
                    ("falabr_manifestacoes_total", stats.total as f64, "manifestacoes"),
                    ("falabr_manifestacoes_concluidas", stats.resolved as f64, "manifestacoes"),
                    ("falabr_manifestacoes_abertas", open_or_censored as f64, "manifestacoes"),
                    ("falabr_taxa_resolucao_pct", resolution_rate_pct, "%"),
                    ("falabr_taxa_censura_pct", censorship_rate_pct, "%"),
                    ("falabr_manifestacoes_atrasadas", stats.delayed as f64, "manifestacoes"),
                ];
                if stats.count_resolution_days > 0 {
                    let avg_days = stats.sum_resolution_days / (stats.count_resolution_days as f64);
                    metrics.push(("falabr_tempo_medio_resposta_dias", avg_days, "dias"));
                }

                for (key, val, unit) in metrics {
                    let Some(scaled) = checked_scale_metric_x10000(val) else {
                        continue;
                    };
                    tx.execute(
                        INDICATOR_UPSERT_SQL,
                        &[
                            SqlParam::from(tid),
                            SqlParam::from(key),
                            SqlParam::Int(scaled),
                            SqlParam::from(unit),
                            SqlParam::Int(*yr),
                            SqlParam::from(src_name),
                            SqlParam::from(source_url),
                            SqlParam::Int(i64::from(is_prov)),
                            SqlParam::from(&ref_period),
                            SqlParam::from(&now),
                        ],
                    )?;
                    indicators_upserted += 1;
                }
            }

            let prov_period = latest_yr.to_string();
            let meta = ProvenanceMeta {
                source_total_records: Some(total_all_years),
                is_truncated: false,
                reference_period: Some(&prov_period),
                is_provisional: has_provisional,
                budget_basis: None,
            };
            let outcome: OfficialFetchOutcome<i64> = OfficialFetchOutcome::Ingested {
                items: total_all_years,
                reference_year: Some(latest_yr),
                source_url: source_url.to_owned(),
                payload_sha256: payload_sha256.to_owned(),
                detail: format!(
                    "{total_all_years} manifestações municipais agregadas em {} ano(s) (Zero-PII).",
                    series.len()
                ),
            };
            record_outcome_provenance_with_meta_db(
                tx,
                tid,
                "F",
                "falabr_cgu_ouvidorias",
                "CGU / Fala.BR e-Ouv — Manifestações Municipais Agregadas (Zero-PII)",
                &outcome,
                |&cnt| cnt,
                &now,
                &meta,
            )?;
        }

        if has_source_data {
            let mut absent_tids: Vec<String> = mun_by_name_uf
                .values()
                .filter(|tid| !matched_by_tid.contains_key(*tid))
                .cloned()
                .collect();
            absent_tids.sort();
            absent_tids.dedup();
            let prov_period = max_year.to_string();
            let absent_meta = ProvenanceMeta {
                source_total_records: Some(0),
                is_truncated: false,
                reference_period: Some(&prov_period),
                is_provisional: false,
                budget_basis: None,
            };
            for tid in absent_tids {
                let outcome: OfficialFetchOutcome<i64> = if adherent_tids.contains(&tid) {
                    OfficialFetchOutcome::MeasuredZero {
                        reference_year: Some(max_year),
                        source_url: source_url.to_owned(),
                        payload_sha256: payload_sha256.to_owned(),
                        detail: format!(
                            "Município aderente ao Fala.BR e-Ouv com 0 manifestações no recorte {prov_period} (zero medido)."
                        ),
                    }
                } else {
                    OfficialFetchOutcome::Inapplicable {
                        reference_year: Some(max_year),
                        source_url: source_url.to_owned(),
                        payload_sha256: payload_sha256.to_owned(),
                        detail: String::from(
                            "Município sem adesão ou órgão municipal registrado no dump nacional Fala.BR e-Ouv (ouvidoria própria / não aderente — inaplicável).",
                        ),
                    }
                };
                record_outcome_provenance_with_meta_db(
                    tx,
                    &tid,
                    "F",
                    "falabr_cgu_ouvidorias",
                    "CGU / Fala.BR e-Ouv — Manifestações Municipais Agregadas (Zero-PII)",
                    &outcome,
                    |&cnt| cnt,
                    &now,
                    &absent_meta,
                )?;
            }
        }
        Ok(())
    })?;

    Ok((muns_updated, indicators_upserted, years_set.into_iter().collect()))
}

/// Synchronizes annual municipal aggregates from CGU Fala.BR e-Ouv (Zero-PII).
/// Prioritizes local cache `data/raw/falabr/manifestacoes-ouvidoria.zip`.
pub async fn sync_falabr_ouvidorias_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    online: bool,
    uf_filter: Option<&str>,
    years_filter: &[i64],
) -> StoreResult<FalabrOuvidoriasReport> {
    db.init_schema()?;
    let norm_uf = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase);
    let cache_dir = source_cache_dir(raw_dir, "falabr");
    let zip_path = cache_dir.join("manifestacoes-ouvidoria.zip");

    let payload_sha256 = if is_valid_zip_file(&zip_path) {
        sha256_file(&zip_path)
            .map_err(|e| StoreError::BadRequest(format!("Erro SHA-256 Fala.BR: {e}")))?
    } else if online {
        let client = build_http_client(120)
            .map_err(|e| StoreError::BadRequest(format!("Erro cliente HTTP Fala.BR: {e}")))?;
        match stream_download_to_cache(&client, &[FALABR_OUVIDORIA_ZIP_URL], &zip_path).await {
            Ok((_url, sha)) => sha,
            Err(err) => {
                return Ok(FalabrOuvidoriasReport {
                    status: String::from("source_unavailable"),
                    source_url: String::from(FALABR_OUVIDORIA_ZIP_URL),
                    cache_path: None,
                    payload_sha256: None,
                    csv_files_read: 0,
                    rows_read: 0,
                    municipal_rows_matched: 0,
                    municipalities_updated: 0,
                    indicators_upserted: 0,
                    years_covered: Vec::new(),
                    unattributed_municipal_rows: 0,
                    detail: format!("Falha ao baixar Fala.BR e-Ouv: {err}"),
                });
            }
        }
    } else {
        return Ok(FalabrOuvidoriasReport {
            status: String::from("source_unavailable"),
            source_url: String::from(FALABR_OUVIDORIA_ZIP_URL),
            cache_path: None,
            payload_sha256: None,
            csv_files_read: 0,
            rows_read: 0,
            municipal_rows_matched: 0,
            municipalities_updated: 0,
            indicators_upserted: 0,
            years_covered: Vec::new(),
            unattributed_municipal_rows: 0,
            detail: format!(
                "Cache Fala.BR ausente em {} e modo offline ativo.",
                zip_path.display()
            ),
        });
    };

    let file = File::open(&zip_path)
        .map_err(|e| StoreError::BadRequest(format!("Falha ao abrir {}: {e}", zip_path.display())))?;
    let mut archive = crate::common::zip::open_zip_archive(file, "Fala.BR")?;

    let mut csv_files_read = 0_usize;
    let mut total_rows = 0_usize;
    let mut total_mun_rows = 0_usize;
    let mut total_unattributed_municipal_rows = 0_usize;
    let mut agg: BTreeMap<((String, String), i64), FalabrMunYearAgg> = BTreeMap::new();
    let mut adherent_muns: BTreeSet<(String, String)> = BTreeSet::new();

    for idx in 0..archive.len() {
        let entry = archive
            .by_index(idx)
            .map_err(|e| StoreError::BadRequest(format!("Erro entrada ZIP Fala.BR: {e}")))?;
        let name = entry
            .name()
            .map_err(|e| StoreError::BadRequest(format!("Nome de entrada ZIP Fala.BR inválido: {e}")))?
            .into_owned();
        if !name.to_ascii_lowercase().ends_with(".csv") {
            continue;
        }
        let fallback_yr = extract_year_from_filename(&name);
        let mut reader = BufReader::with_capacity(64 * 1024, entry);
        let (rows, mun_rows) = stream_parse_falabr_csv_with_adherence_and_unattributed(
            &mut reader,
            fallback_yr,
            norm_uf.as_deref(),
            years_filter,
            &mut agg,
            Some(&mut adherent_muns),
            Some(&mut total_unattributed_municipal_rows),
        )?;
        csv_files_read += 1;
        total_rows += rows;
        total_mun_rows += mun_rows;
    }

    let (muns_updated, indicators_upserted, years_covered) =
        persist_falabr_aggregations_with_scope_db(
            db,
            &agg,
            &adherent_muns,
            norm_uf.as_deref(),
            years_filter,
            csv_files_read > 0 && total_rows > 0,
            &payload_sha256,
            FALABR_OUVIDORIA_ZIP_URL,
        )?;

    // Record explicit national audit with `unattributed_municipal_rows` in provenance.
    if total_rows > 0 {
        let now = utc_now_iso();
        let ref_yr = years_covered.iter().copied().max().unwrap_or_else(|| i64::from(Utc::now().year()));
        let yr_str = ref_yr.to_string();
        let meta = ProvenanceMeta {
            source_total_records: Some(total_rows as i64),
            is_truncated: false,
            reference_period: Some(&yr_str),
            is_provisional: ref_yr >= i64::from(Utc::now().year()),
            budget_basis: None,
        };
        let _ = db.in_transaction(|tx| {
            upsert_data_provenance_with_meta_db(
                tx,
                "br",
                "F",
                "falabr_cgu_ouvidorias",
                "CGU / Fala.BR e-Ouv — Manifestações Municipais Agregadas (Zero-PII)",
                "ingested",
                Some(ref_yr),
                total_mun_rows as i64,
                Some(FALABR_OUVIDORIA_ZIP_URL),
                Some(&payload_sha256),
                &format!(
                    "Streaming Zero-PII: municipal_rows={total_mun_rows}, unattributed_municipal_rows={total_unattributed_municipal_rows}, muns_updated={muns_updated}."
                ),
                &now,
                &meta,
            )
        });
    }

    Ok(FalabrOuvidoriasReport {
        status: String::from("ingested"),
        source_url: String::from(FALABR_OUVIDORIA_ZIP_URL),
        cache_path: Some(zip_path.display().to_string()),
        payload_sha256: Some(payload_sha256),
        csv_files_read,
        rows_read: total_rows,
        municipal_rows_matched: total_mun_rows,
        municipalities_updated: muns_updated,
        indicators_upserted,
        years_covered,
        unattributed_municipal_rows: total_unattributed_municipal_rows,
        detail: format!(
            "Fala.BR e-Ouv processado em streaming Zero-PII: {total_mun_rows} registros municipais em {muns_updated} municípios (unattributed_municipal_rows={total_unattributed_municipal_rows})."
        ),
    })
}
