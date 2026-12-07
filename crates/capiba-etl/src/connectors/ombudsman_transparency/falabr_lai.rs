//! CGU Fala.BR e-SIC (LAI) streaming CSV ingestion and municipal/federal aggregation.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::ProvenanceMeta;
use chrono::{Datelike, NaiveDate, Utc};
use serde::{Deserialize, Serialize};

use crate::common::checked_scale_metric_x10000;
use crate::common::csv::{is_valid_zip_file, normalize_header_key, parse_br_float};
use crate::common::hash::{sha256_file, sha256_hex};
use crate::common::http::{build_http_client, source_cache_dir, stream_download_to_cache};
use crate::common::provenance::{OfficialFetchOutcome, record_outcome_provenance_with_meta_db};

use super::csv_stream::StreamingCsvRecordReader;
use super::{
    DEFAULT_FALABR_LAI_YEARS, FALABR_LAI_BASE_URL, INDICATOR_UPSERT_SQL,
    extract_year_from_date_or_name, extract_year_from_filename, load_adherent_tids_for_falabr,
    load_mun_lookup_by_name_uf_scoped,
};

const FALABR_LAI_SOURCE_NAME: &str = "CGU / Fala.BR e-SIC (LAI Dados Abertos)";

#[derive(Debug, Default, Clone)]
pub(crate) struct FalabrLaiAgg {
    pub total: usize,
    pub attended: usize,
    pub sigilo_denials: usize,
    pub open: usize,
    pub over_30d: usize,
    pub sum_response_days: f64,
    pub count_response_days: usize,
    pub response_days_samples: Vec<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FalabrLaiSyncReport {
    pub status: String,
    pub source_urls: Vec<String>,
    pub cache_paths: Vec<String>,
    pub payload_sha256: Option<String>,
    pub csv_files_read: usize,
    pub rows_read: usize,
    pub municipal_rows_matched: usize,
    pub federal_rows_matched: usize,
    pub territories_updated: usize,
    pub indicators_upserted: usize,
    pub years_covered: Vec<i64>,
    pub detail: String,
}

fn parse_lai_date(raw: &str) -> Option<NaiveDate> {
    let s = raw.trim();
    if s.len() < 10 {
        return None;
    }
    NaiveDate::parse_from_str(&s[..10], "%d/%m/%Y")
        .or_else(|_| NaiveDate::parse_from_str(&s[..10], "%Y-%m-%d"))
        .ok()
}

fn is_lai_attended(decisao: &str, situacao: &str, has_decisao_col: bool) -> bool {
    let dec_norm = normalize_pt_ascii(decisao);
    if !dec_norm.is_empty() {
        return dec_norm.contains("concedid");
    }
    if !has_decisao_col {
        let sit_norm = normalize_pt_ascii(situacao);
        return sit_norm.contains("concluid") || sit_norm.contains("atendid");
    }
    false
}

fn is_lai_sigilo_denial(decisao: &str, especificacao: &str) -> bool {
    let dec_norm = normalize_pt_ascii(decisao);
    let esp_norm = normalize_pt_ascii(especificacao);
    if dec_norm.contains("sigil") {
        return true;
    }
    let is_denial_or_partial =
        dec_norm.contains("negad") || dec_norm.contains("parcialmente concedid");
    let mentions_sigilo = esp_norm.contains("sigil")
        || esp_norm.contains("classificad")
        || esp_norm.contains("artigos 23 e 24")
        || esp_norm.contains("art 23")
        || esp_norm.contains("art 24")
        || esp_norm.contains("dados pessoais")
        || esp_norm.contains("restric");
    is_denial_or_partial && mentions_sigilo
}

fn is_lai_open(
    decisao: &str,
    situacao: &str,
    attended: bool,
    sigilo: bool,
    resp_str: &str,
    response_days: Option<f64>,
) -> bool {
    if attended || sigilo {
        return false;
    }
    let sit_norm = normalize_pt_ascii(situacao);
    if sit_norm.contains("abert")
        || sit_norm.contains("tramit")
        || sit_norm.contains("analis")
        || sit_norm.contains("aguard")
        || sit_norm.contains("prorrog")
        || sit_norm.contains("andament")
        || sit_norm.contains("cadastrad")
    {
        return true;
    }
    let dec_norm = normalize_pt_ascii(decisao);
    dec_norm.is_empty()
        && resp_str.trim().is_empty()
        && response_days.is_none()
        && !sit_norm.contains("concluid")
        && !sit_norm.contains("respondid")
        && !sit_norm.contains("encerrad")
        && !sit_norm.contains("arquivad")
}

fn accumulate_lai_record(
    entry: &mut FalabrLaiAgg,
    attended: bool,
    sigilo: bool,
    open: bool,
    response_days: Option<f64>,
) {
    entry.total += 1;
    if attended {
        entry.attended += 1;
    }
    if sigilo {
        entry.sigilo_denials += 1;
    }
    if open {
        entry.open += 1;
    }
    if let Some(d) = response_days {
        entry.sum_response_days += d;
        entry.count_response_days += 1;
        if d > 30.0 {
            entry.over_30d += 1;
        }
        entry.response_days_samples.push(d);
    }
}

/// Streams a CGU Fala.BR e-SIC (LAI) `Pedidos_csv_{year}.csv` file (Zero-PII).
/// Immediately discards `ResumoSolicitacao`, `DetalhamentoSolicitacao`, `Resposta`,
/// `DetalhamentoDecisao`, `MotivoNegativaAcesso`, `IdSolicitante`, `AssuntoPedido`,
/// `SubAssuntoPedido`, and `Tag`.
pub(crate) fn stream_parse_falabr_lai_csv<R: Read>(
    reader: R,
    fallback_year: Option<i64>,
    uf_filter: Option<&str>,
    years_filter: &[i64],
    mun_agg: &mut BTreeMap<((String, String), i64), FalabrLaiAgg>,
    br_agg: &mut BTreeMap<i64, FalabrLaiAgg>,
    mut adherent_muns: Option<&mut BTreeSet<(String, String)>>,
) -> StoreResult<(usize, usize, usize)> {
    let mut csv_reader = StreamingCsvRecordReader::new(reader);
    let Some(header_cols) = csv_reader.next_record()? else {
        return Ok((0, 0, 0));
    };
    let headers: HashMap<String, usize> = header_cols
        .into_iter()
        .enumerate()
        .map(|(i, h)| (normalize_header_key(&h), i))
        .collect();

    let find_col = |candidates: &[&str]| -> Option<usize> {
        candidates.iter().find_map(|c| headers.get(*c).copied())
    };
    let i_esfera = find_col(&["esfera"]);
    let i_mun_org = find_col(&[
        "municipio_do_orgao",
        "municipiodoorgao",
        "municipio_orgao",
        "municipioorgao",
        "municipio",
    ]);
    let i_uf_org = find_col(&["uf_do_orgao", "ufdoorgao", "uf_orgao", "uforgao", "uf"]);
    let i_situacao = find_col(&["situacao"]);
    let i_data_reg = find_col(&["data_registro", "dataregistro", "data_de_registro"]);
    let i_data_resp = find_col(&["data_resposta", "dataresposta", "data_da_resposta"]);
    let i_dias_res = find_col(&[
        "dias_para_resolucao",
        "diaspararesolucao",
        "tempo_resolucao",
        "tempo_resposta_dias",
    ]);
    let i_decisao = find_col(&["decisao"]);
    let i_espec_decisao = find_col(&[
        "especificacao_decisao",
        "especificacaodecisao",
        "especificacao_da_decisao",
    ]);

    if i_esfera.is_none() && i_decisao.is_none() && i_situacao.is_none() {
        return Ok((0, 0, 0));
    }

    let mut rows_read = 0_usize;
    let mut municipal_rows = 0_usize;
    let mut federal_rows = 0_usize;

    while let Some(cols) = csv_reader.next_record()? {
        if cols.is_empty() {
            continue;
        }
        rows_read += 1;

        let get = |idx: Option<usize>| idx.and_then(|i| cols.get(i)).map(|s| s.trim());
        let esfera = get(i_esfera).unwrap_or("");
        let decisao = get(i_decisao).unwrap_or("");
        let especificacao = get(i_espec_decisao).unwrap_or("");
        let situacao = get(i_situacao).unwrap_or("");
        let reg_str = get(i_data_reg).unwrap_or("");
        let resp_str = get(i_data_resp).unwrap_or("");

        let response_days = get(i_dias_res)
            .and_then(parse_br_float)
            .filter(|d| *d >= 0.0)
            .or_else(|| {
                let d_reg = parse_lai_date(reg_str)?;
                let d_resp = parse_lai_date(resp_str)?;
                let diff = (d_resp - d_reg).num_days();
                (diff >= 0).then_some(diff as f64)
            });

        let attended = is_lai_attended(decisao, situacao, i_decisao.is_some());
        let sigilo = is_lai_sigilo_denial(decisao, especificacao);
        let open = is_lai_open(decisao, situacao, attended, sigilo, resp_str, response_days);

        let Some(year) = extract_year_from_date_or_name(reg_str, fallback_year) else {
            continue;
        };

        if esfera.eq_ignore_ascii_case("municipal") {
            let (Some(m_raw), Some(u_raw)) = (get(i_mun_org), get(i_uf_org)) else {
                continue;
            };
            if m_raw.is_empty()
                || m_raw.eq_ignore_ascii_case("nao informado")
                || m_raw.eq_ignore_ascii_case("não informado")
                || u_raw.len() != 2
                || u_raw.eq_ignore_ascii_case("NI")
            {
                continue;
            }
            let uf_upper = u_raw.to_ascii_uppercase();
            if let Some(uf_req) = uf_filter
                && uf_upper != uf_req
            {
                continue;
            }
            let mun_norm = normalize_pt_ascii(m_raw);
            if mun_norm.is_empty() {
                continue;
            }
            if let Some(ref mut adh) = adherent_muns {
                adh.insert((mun_norm.clone(), uf_upper.clone()));
            }
            if !years_filter.is_empty() && !years_filter.contains(&year) {
                continue;
            }
            municipal_rows += 1;
            let entry = mun_agg.entry(((mun_norm, uf_upper), year)).or_default();
            accumulate_lai_record(entry, attended, sigilo, open, response_days);
        } else {
            if !years_filter.is_empty() && !years_filter.contains(&year) {
                continue;
            }
            federal_rows += 1;
            let entry = br_agg.entry(year).or_default();
            accumulate_lai_record(entry, attended, sigilo, open, response_days);
        }
    }

    Ok((rows_read, municipal_rows, federal_rows))
}

pub(super) fn lai_p90_response_days(samples: &[f64]) -> Option<f64> {
    if samples.len() < 10 {
        return None;
    }
    let mut vals: Vec<f64> = samples
        .iter()
        .copied()
        .filter(|v| v.is_finite() && *v >= 0.0)
        .collect();
    if vals.len() < 10 {
        return None;
    }
    vals.sort_by(|a, b| a.total_cmp(b));
    let idx = ((0.90 * (vals.len() as f64)).ceil() as usize)
        .saturating_sub(1)
        .min(vals.len() - 1);
    vals.get(idx).copied()
}

fn upsert_lai_metrics_for_territory_db(
    tx: &impl capiba_store::sql_db::SqlExec,
    tid: &str,
    year: i64,
    stats: &FalabrLaiAgg,
    source_url: &str,
    is_prov: bool,
    now: &str,
) -> StoreResult<usize> {
    let ref_period = year.to_string();
    let (taxa_atend, neg_sigilo, taxa_censura) = if stats.total > 0 {
        let responded = stats.total.saturating_sub(stats.open);
        let denom = (responded + stats.open) as f64;
        (
            (stats.attended as f64 / stats.total as f64) * 100.0,
            (stats.sigilo_denials as f64 / stats.total as f64) * 100.0,
            if denom > 0.0 {
                (stats.open as f64 / denom) * 100.0
            } else {
                0.0
            },
        )
    } else {
        (0.0, 0.0, 0.0)
    };
    let mut metrics = vec![
        ("lai_pedidos_total", stats.total as f64, "pedidos"),
        ("lai_taxa_atendimento_pct", taxa_atend, "%"),
        ("lai_negativas_sigilo_pct", neg_sigilo, "%"),
        ("lai_pedidos_abertos", stats.open as f64, "pedidos"),
        ("lai_taxa_censura_pct", taxa_censura, "%"),
        ("lai_pedidos_acima_30d", stats.over_30d as f64, "pedidos"),
    ];
    if stats.count_response_days > 0 {
        metrics.push((
            "lai_tempo_medio_resposta_dias",
            stats.sum_response_days / (stats.count_response_days as f64),
            "dias",
        ));
    }
    if let Some(p90) = lai_p90_response_days(&stats.response_days_samples) {
        metrics.push(("lai_tempo_p90_resposta_dias", p90, "dias"));
    }

    let mut upserted = 0_usize;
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
                SqlParam::Int(year),
                SqlParam::from(FALABR_LAI_SOURCE_NAME),
                SqlParam::from(source_url),
                SqlParam::Int(i64::from(is_prov)),
                SqlParam::from(&ref_period),
                SqlParam::from(now),
            ],
        )?;
        upserted += 1;
    }
    Ok(upserted)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn persist_falabr_lai_db(
    db: &CivicSqlDb,
    mun_agg: &BTreeMap<((String, String), i64), FalabrLaiAgg>,
    br_agg: &BTreeMap<i64, FalabrLaiAgg>,
    adherent_muns: &BTreeSet<(String, String)>,
    uf_filter: Option<&str>,
    years_filter: &[i64],
    has_source_data: bool,
    payload_sha256: &str,
    source_url: &str,
) -> StoreResult<(usize, usize, Vec<i64>)> {
    let mun_by_name_uf = load_mun_lookup_by_name_uf_scoped(db, uf_filter)?;
    let has_br = db
        .query_opt("SELECT 1 FROM territories WHERE id = 'br' LIMIT 1", &[])?
        .is_some();
    let current_yr = i64::from(Utc::now().year());
    let max_year = mun_agg
        .keys()
        .map(|(_, yr)| *yr)
        .chain(br_agg.keys().copied())
        .max()
        .or_else(|| years_filter.iter().copied().max())
        .unwrap_or(current_yr);
    let now = utc_now_iso();
    let prov_src_name = "CGU / Fala.BR e-SIC — Pedidos LAI Agregados (Zero-PII)";

    let db_adherent_tids = load_adherent_tids_for_falabr(db, "falabr_cgu_lai")?;

    let mut matched_by_tid: BTreeMap<String, Vec<(i64, &FalabrLaiAgg)>> = BTreeMap::new();
    let mut years_set = BTreeSet::new();
    let mut adherent_tids = db_adherent_tids;

    for (mun_norm, uf) in adherent_muns {
        if let Some(tid) = mun_by_name_uf.get(&(mun_norm.clone(), uf.clone())) {
            adherent_tids.insert(tid.clone());
        }
    }
    for (((mun_norm, uf), yr), stats) in mun_agg {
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
    let mut territories_updated = 0_usize;

    db.in_transaction(|tx| {
        if !matched_by_tid.is_empty() {
            for (tid, series) in &matched_by_tid {
                territories_updated += 1;
                let mut total_all_years = 0_i64;
                let mut latest_yr = 0_i64;
                let mut has_provisional = false;
                for (yr, stats) in series {
                    latest_yr = latest_yr.max(*yr);
                    total_all_years = total_all_years.saturating_add(stats.total as i64);
                    let is_prov = *yr >= max_year && max_year >= current_yr;
                    has_provisional |= is_prov;
                    indicators_upserted += upsert_lai_metrics_for_territory_db(
                        tx, tid, *yr, stats, source_url, is_prov, &now,
                    )?;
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
                        "{total_all_years} pedidos LAI municipais agregados em {} ano(s) (Zero-PII).",
                        series.len()
                    ),
                };
                record_outcome_provenance_with_meta_db(
                    tx,
                    tid,
                    "F",
                    "falabr_cgu_lai",
                    prov_src_name,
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
                                "Município aderente ao Fala.BR e-SIC com 0 pedidos LAI no recorte {prov_period} (zero medido)."
                            ),
                        }
                    } else {
                        OfficialFetchOutcome::Inapplicable {
                            reference_year: Some(max_year),
                            source_url: source_url.to_owned(),
                            payload_sha256: payload_sha256.to_owned(),
                            detail: String::from(
                                "Município sem adesão ou órgão municipal registrado no dump Fala.BR e-SIC (e-SIC próprio / não aderente — inaplicável).",
                            ),
                        }
                    };
                    record_outcome_provenance_with_meta_db(
                        tx,
                        &tid,
                        "F",
                        "falabr_cgu_lai",
                        prov_src_name,
                        &outcome,
                        |&cnt| cnt,
                        &now,
                        &absent_meta,
                    )?;
                }
            }
        }

        // If the CGU LAI filtered dump is federal-only (no municipal rows), aggregate honestly onto
        // `"br"` without fabricating municipal rows or marking municipalities as measured_zero.
        if !br_agg.is_empty() && has_br {
            territories_updated += 1;
            let mut total_br = 0_i64;
            let mut latest_yr = 0_i64;
            let mut has_provisional = false;
            for (yr, stats) in br_agg {
                years_set.insert(*yr);
                latest_yr = latest_yr.max(*yr);
                total_br = total_br.saturating_add(stats.total as i64);
                let is_prov = *yr >= max_year && max_year >= current_yr;
                has_provisional |= is_prov;
                indicators_upserted += upsert_lai_metrics_for_territory_db(
                    tx, "br", *yr, stats, source_url, is_prov, &now,
                )?;
            }
            let prov_period = latest_yr.to_string();
            let meta = ProvenanceMeta {
                source_total_records: Some(total_br),
                is_truncated: false,
                reference_period: Some(&prov_period),
                is_provisional: has_provisional,
                budget_basis: None,
            };
            let outcome: OfficialFetchOutcome<i64> = OfficialFetchOutcome::Ingested {
                items: total_br,
                reference_year: Some(latest_yr),
                source_url: source_url.to_owned(),
                payload_sha256: payload_sha256.to_owned(),
                detail: format!(
                    "{total_br} pedidos LAI federais agregados em 'br' em {} ano(s) (Zero-PII; sem linhas municipais fabricadas).",
                    br_agg.len()
                ),
            };
            record_outcome_provenance_with_meta_db(
                tx,
                "br",
                "F",
                "falabr_cgu_lai",
                prov_src_name,
                &outcome,
                |&cnt| cnt,
                &now,
                &meta,
            )?;
        }

        Ok(())
    })?;

    Ok((
        territories_updated,
        indicators_upserted,
        years_set.into_iter().collect(),
    ))
}

async fn sync_falabr_lai_with_raw_dir_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    uf_filter: Option<&str>,
    years_filter: &[i64],
    online: bool,
) -> StoreResult<FalabrLaiSyncReport> {
    db.init_schema()?;
    let norm_uf = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase);
    let target_years: Vec<i64> = if years_filter.is_empty() {
        DEFAULT_FALABR_LAI_YEARS.to_vec()
    } else {
        years_filter.to_vec()
    };
    let cache_dir = source_cache_dir(raw_dir, "falabr_lai");

    let client = if online {
        Some(
            build_http_client(180).map_err(|e| {
                StoreError::BadRequest(format!("Erro cliente HTTP Fala.BR LAI: {e}"))
            })?,
        )
    } else {
        None
    };

    let mut source_urls = Vec::new();
    let mut cache_paths = Vec::new();
    let mut zip_shas = Vec::new();
    let mut csv_files_read = 0_usize;
    let mut total_rows = 0_usize;
    let mut total_mun_rows = 0_usize;
    let mut total_fed_rows = 0_usize;
    let mut mun_agg: BTreeMap<((String, String), i64), FalabrLaiAgg> = BTreeMap::new();
    let mut br_agg: BTreeMap<i64, FalabrLaiAgg> = BTreeMap::new();
    let mut adherent_muns: BTreeSet<(String, String)> = BTreeSet::new();

    for &yr in &target_years {
        let url = format!("{FALABR_LAI_BASE_URL}/Arquivos_csv_{yr}.zip");
        let zip_path = cache_dir.join(format!("Arquivos_csv_{yr}.zip"));
        let sha_opt = if is_valid_zip_file(&zip_path) {
            Some(
                sha256_file(&zip_path)
                    .map_err(|e| StoreError::BadRequest(format!("Erro SHA-256 Fala.BR LAI: {e}")))?,
            )
        } else if let Some(ref c) = client {
            stream_download_to_cache(c, &[url.as_str()], &zip_path)
                .await
                .ok()
                .map(|(_, sha)| sha)
        } else {
            None
        };

        let Some(sha) = sha_opt else {
            continue;
        };
        source_urls.push(url);
        cache_paths.push(zip_path.display().to_string());
        zip_shas.push(sha);

        let file = File::open(&zip_path).map_err(|e| {
            StoreError::BadRequest(format!("Falha ao abrir {}: {e}", zip_path.display()))
        })?;
        let mut archive = zip::ZipArchive::new(file)
            .map_err(|e| StoreError::BadRequest(format!("ZIP Fala.BR LAI inválido: {e}")))?;

        for idx in 0..archive.len() {
            let entry = archive.by_index(idx).map_err(|e| {
                StoreError::BadRequest(format!("Erro entrada ZIP Fala.BR LAI: {e}"))
            })?;
            let entry_name = entry
                .name()
                .map_err(|e| {
                    StoreError::BadRequest(format!(
                        "Nome de entrada ZIP Fala.BR LAI inválido: {e}"
                    ))
                })?
                .into_owned();
            let name_low = entry_name.to_ascii_lowercase();
            // Read only `*_Pedidos_csv_*.csv`, skipping `Solicitantes*` (demographics),
            // `PedidosLinkArquivo*`, and `Recursos*`.
            if !name_low.ends_with(".csv")
                || !name_low.contains("pedidos")
                || name_low.contains("solicitante")
                || name_low.contains("linkarquivo")
                || name_low.contains("recurso")
            {
                continue;
            }
            let fallback_yr = extract_year_from_filename(&entry_name).or(Some(yr));
            let reader = BufReader::with_capacity(64 * 1024, entry);
            let (rows, mun_rows, fed_rows) = stream_parse_falabr_lai_csv(
                reader,
                fallback_yr,
                norm_uf.as_deref(),
                &target_years,
                &mut mun_agg,
                &mut br_agg,
                Some(&mut adherent_muns),
            )?;
            csv_files_read += 1;
            total_rows += rows;
            total_mun_rows += mun_rows;
            total_fed_rows += fed_rows;
        }
    }

    if source_urls.is_empty() {
        return Ok(FalabrLaiSyncReport {
            status: String::from("source_unavailable"),
            source_urls: target_years
                .iter()
                .map(|yr| format!("{FALABR_LAI_BASE_URL}/Arquivos_csv_{yr}.zip"))
                .collect(),
            cache_paths: Vec::new(),
            payload_sha256: None,
            csv_files_read: 0,
            rows_read: 0,
            municipal_rows_matched: 0,
            federal_rows_matched: 0,
            territories_updated: 0,
            indicators_upserted: 0,
            years_covered: Vec::new(),
            detail: format!(
                "Arquivos_csv_*.zip ausentes em {} e modo offline ou download indisponível.",
                cache_dir.display()
            ),
        });
    }

    let combined_sha = sha256_hex(zip_shas.join(":").as_bytes());
    let primary_url = source_urls[0].clone();
    let (territories_updated, indicators_upserted, years_covered) = persist_falabr_lai_db(
        db,
        &mun_agg,
        &br_agg,
        &adherent_muns,
        norm_uf.as_deref(),
        &target_years,
        csv_files_read > 0 && total_rows > 0,
        &combined_sha,
        &primary_url,
    )?;

    Ok(FalabrLaiSyncReport {
        status: String::from("ingested"),
        source_urls,
        cache_paths,
        payload_sha256: Some(combined_sha),
        csv_files_read,
        rows_read: total_rows,
        municipal_rows_matched: total_mun_rows,
        federal_rows_matched: total_fed_rows,
        territories_updated,
        indicators_upserted,
        years_covered,
        detail: format!(
            "Fala.BR e-SIC LAI processado em streaming Zero-PII: {total_mun_rows} linhas municipais, {total_fed_rows} linhas federais em {territories_updated} território(s)."
        ),
    })
}

/// Synchronizes annual aggregates from CGU Fala.BR e-SIC (LAI requests, Zero-PII) from
/// `Arquivos_csv_{year}.zip` (default `[2025, 2026]`, cached in `data/raw/falabr_lai/`).
pub async fn sync_falabr_lai_db(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
    years_filter: &[i64],
    online: bool,
) -> StoreResult<FalabrLaiSyncReport> {
    sync_falabr_lai_with_raw_dir_db(db, Path::new("data/raw"), uf_filter, years_filter, online)
        .await
}
