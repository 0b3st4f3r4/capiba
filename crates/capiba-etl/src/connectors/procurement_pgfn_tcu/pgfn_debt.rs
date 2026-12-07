//! PGFN Active Tax Debt (SIDA) connector — streaming ZIP ingestion, strict PJ-only / Zero-PII
//! filtering, exact CNPJ + root-8 matching, and territorial aggregation.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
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
use serde_json::{Value, json};

use crate::common::csv::{
    decode_cp1252_line, detect_csv_delimiter, digits_only, is_valid_zip_file,
    normalize_header_key, parse_delimited_line,
};
use crate::common::hash::sha256_file;
use crate::common::http::{build_http_client, source_cache_dir, stream_download_to_cache};
use crate::common::{
    checked_cents_to_x10000, checked_scale_metric_x10000, cnpj_root_8, merge_json_objects,
    normalize_iso_date, parse_decimal_to_cents,
};

use super::INDICATOR_UPSERT_SQL;

pub const PGFN_SIDA_ZIP_URL: &str =
    "https://dadosabertos.pgfn.gov.br/2026_trimestre_03/Dados_abertos_Sistema_SIDA.zip";

#[derive(Debug, Clone, Default)]
pub struct PgfnContractorAgg {
    pub principal_inscricoes_count: usize,
    pub principal_consolidado_cents: i128,
    pub corresponsavel_inscricoes_count: usize,
    pub corresponsavel_consolidado_cents: i128,
    pub matched_cnpjs: BTreeSet<String>,
    pub seen_principal: HashSet<(String, String)>,
    pub corresp_dedup: HashMap<(String, String), i128>,
    pub situacoes: BTreeSet<String>,
    pub sample_inscricoes: Vec<String>,
    pub principal_earliest_data_inscricao: Option<String>,
    pub corresponsavel_earliest_data_inscricao: Option<String>,
}

impl PgfnContractorAgg {
    pub fn effective_inscricoes_count(&self) -> usize {
        if self.principal_inscricoes_count > 0 {
            self.principal_inscricoes_count
        } else {
            self.corresponsavel_inscricoes_count
        }
    }

    pub fn effective_consolidado_cents(&self) -> i128 {
        if self.principal_inscricoes_count > 0 {
            self.principal_consolidado_cents
        } else {
            self.corresponsavel_consolidado_cents
        }
    }

    pub fn debt_role(&self) -> &'static str {
        if self.principal_inscricoes_count > 0 {
            "principal"
        } else {
            "corresponsavel_only"
        }
    }

    pub fn effective_data_inscricao(&self) -> Option<&str> {
        if self.principal_inscricoes_count > 0 {
            self.principal_earliest_data_inscricao.as_deref()
        } else {
            self.corresponsavel_earliest_data_inscricao.as_deref()
        }
    }
}

pub(crate) fn parse_pgfn_vintage(source_url: &str, cache_path: &Path) -> (i64, String) {
    let candidates = [cache_path.to_string_lossy().into_owned(), source_url.to_owned()];
    for src in candidates {
        let lower = src.to_ascii_lowercase();
        let bytes = lower.as_bytes();
        for i in 0..bytes.len() {
            if i + 4 <= bytes.len()
                && bytes[i..i + 4].iter().all(u8::is_ascii_digit)
                && let Ok(yr) = lower[i..i + 4].parse::<i64>()
                && (2015..=2050).contains(&yr)
            {
                let rest = &lower[i + 4..];
                if let Some(q_tail) = rest.strip_prefix("_trimestre_")
                    && let Some(q) = q_tail
                        .chars()
                        .take_while(char::is_ascii_digit)
                        .collect::<String>()
                        .parse::<u8>()
                        .ok()
                        .filter(|q| (1..=4).contains(q))
                {
                    return (yr, format!("{yr}-Q{q}"));
                }
                if (rest.starts_with("-q") || rest.starts_with("_q"))
                    && let Some(q) = rest[2..]
                        .chars()
                        .next()
                        .and_then(|c| c.to_digit(10))
                        .map(|d| d as u8)
                        .filter(|q| (1..=4).contains(q))
                {
                    return (yr, format!("{yr}-Q{q}"));
                }
            }
        }
    }
    let yr = i64::from(Utc::now().year());
    (yr, yr.to_string())
}

#[derive(Debug, Clone, Default)]
pub struct PgfnMunAgg {
    pub inscricoes_count: usize,
    pub total_consolidado_cents: i128,
}

#[derive(Debug, Clone, Default)]
pub struct PgfnStreamStats {
    pub total_rows_scanned: usize,
    pub pf_rows_discarded: usize,
    pub pj_rows_accepted: usize,
    pub pj_total_consolidado_cents: i128,
    pub by_contractor_cnpj: HashMap<String, PgfnContractorAgg>,
    pub by_contractor_root8: HashMap<String, PgfnContractorAgg>,
    pub by_uf_mun: HashMap<(String, String), PgfnMunAgg>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PgfnSyncReport {
    pub status: String,
    pub cache_path: String,
    pub payload_sha256: Option<String>,
    pub total_rows_scanned: usize,
    pub pf_rows_discarded: usize,
    pub pj_rows_accepted: usize,
    pub matched_contractors: usize,
    pub matched_osc_facilities: usize,
    pub territories_updated: usize,
    pub indicators_upserted: usize,
    pub detail: String,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct PgfnColMap {
    delim: char,
    i_tipo_pessoa: Option<usize>,
    i_cpf_cnpj: usize,
    i_tipo_devedor: Option<usize>,
    i_inscricao: Option<usize>,
    i_situacao: Option<usize>,
    i_data_inscricao: Option<usize>,
    i_valor: Option<usize>,
    i_uf: Option<usize>,
    i_mun: Option<usize>,
}

pub(super) fn build_pgfn_col_map(header_line: &str) -> Option<PgfnColMap> {
    let delim = detect_csv_delimiter(header_line);
    let headers: HashMap<String, usize> = parse_delimited_line(header_line, delim)
        .into_iter()
        .enumerate()
        .map(|(i, h)| (normalize_header_key(&h), i))
        .collect();
    let find_col = |names: &[&str]| names.iter().find_map(|&n| headers.get(n).copied());

    let i_cpf_cnpj = find_col(&[
        "cpf_cnpj",
        "cpf_ou_cnpj",
        "cnpj_cpf",
        "cpf_cnpj_devedor",
        "cpf_ou_cnpj_do_devedor",
        "cnpj",
    ])?;

    Some(PgfnColMap {
        delim,
        i_tipo_pessoa: find_col(&["tipo_pessoa", "tipo_de_pessoa", "tp_pessoa"]),
        i_cpf_cnpj,
        i_tipo_devedor: find_col(&["tipo_devedor", "tp_devedor"]),
        i_inscricao: find_col(&["numero_inscricao", "nr_inscricao", "inscricao"]),
        i_situacao: find_col(&["situacao_inscricao", "situacao", "indicador_ajuizado"]),
        i_data_inscricao: find_col(&[
            "data_inscricao",
            "dt_inscricao",
            "data_de_inscricao",
            "data_da_inscricao",
        ]),
        i_valor: find_col(&["valor_consolidado", "vl_consolidado", "valor_total"]),
        i_uf: find_col(&["uf_devedor", "uf_unidade_responsavel", "uf"]),
        i_mun: find_col(&["municipio_devedor", "municipio"]),
    })
}

fn accumulate_pgfn_contractor_hit(
    entry: &mut PgfnContractorAgg,
    cols: &[String],
    cmap: PgfnColMap,
    cnpj14: &str,
    is_principal: bool,
    valor_cents: i128,
    row_seq: usize,
) {
    let insc_raw = cmap
        .i_inscricao
        .and_then(|i| cols.get(i))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let dedup_insc = insc_raw
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("__row_{row_seq}"));
    let dedup_key = (cnpj14.to_owned(), dedup_insc);

    entry.matched_cnpjs.insert(cnpj14.to_owned());

    if is_principal {
        if entry.seen_principal.insert(dedup_key.clone()) {
            entry.principal_inscricoes_count += 1;
            entry.principal_consolidado_cents =
                entry.principal_consolidado_cents.saturating_add(valor_cents);
        }
        if let Some(prev_corresp) = entry.corresp_dedup.remove(&dedup_key) {
            entry.corresponsavel_inscricoes_count =
                entry.corresponsavel_inscricoes_count.saturating_sub(1);
            entry.corresponsavel_consolidado_cents = entry
                .corresponsavel_consolidado_cents
                .saturating_sub(prev_corresp);
        }
    } else if !entry.seen_principal.contains(&dedup_key)
        && !entry.corresp_dedup.contains_key(&dedup_key)
    {
        entry.corresp_dedup.insert(dedup_key, valor_cents);
        entry.corresponsavel_inscricoes_count += 1;
        entry.corresponsavel_consolidado_cents = entry
            .corresponsavel_consolidado_cents
            .saturating_add(valor_cents);
    }

    if let Some(sit) = cmap
        .i_situacao
        .and_then(|i| cols.get(i))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        && entry.situacoes.len() < 10
    {
        entry.situacoes.insert(sit.to_owned());
    }
    if let Some(insc) = insc_raw
        && entry.sample_inscricoes.len() < 10
        && !entry.sample_inscricoes.iter().any(|x| x == insc)
    {
        entry.sample_inscricoes.push(insc.to_owned());
    }
    if let Some(dt_iso) = cmap
        .i_data_inscricao
        .and_then(|i| cols.get(i))
        .and_then(|s| normalize_iso_date(s))
    {
        let slot = if is_principal {
            &mut entry.principal_earliest_data_inscricao
        } else {
            &mut entry.corresponsavel_earliest_data_inscricao
        };
        if slot.as_deref().is_none_or(|cur| dt_iso.as_str() < cur) {
            *slot = Some(dt_iso);
        }
    }
}

/// Processes a single PGFN CSV line in streaming mode, keeping STRICTLY PJ (14-digit CNPJ)
/// and immediately discarding any PF/CPF/masked record without retaining personal identifiers.
pub(crate) fn process_pgfn_csv_line_with_roots(
    line: &str,
    cmap: PgfnColMap,
    known_cnpjs: &HashSet<String>,
    known_roots: &HashSet<String>,
    stats: &mut PgfnStreamStats,
) {
    if line.trim().is_empty() {
        return;
    }
    let cols = parse_delimited_line(line, cmap.delim);
    stats.total_rows_scanned += 1;

    // Zero-PII: reject PF by explicit person type or masked / non-14-digit document
    if let Some(i_tp) = cmap.i_tipo_pessoa {
        let tp = cols
            .get(i_tp)
            .map(|s| normalize_pt_ascii(s).to_ascii_uppercase())
            .unwrap_or_default();
        if !tp.is_empty() && tp != "J" && tp != "PJ" && !tp.contains("JURIDICA") {
            stats.pf_rows_discarded += 1;
            return;
        }
    }

    let raw_doc = cols
        .get(cmap.i_cpf_cnpj)
        .map(String::as_str)
        .unwrap_or("")
        .trim();
    if raw_doc.contains('*') {
        stats.pf_rows_discarded += 1;
        return;
    }
    let cnpj14 = digits_only(raw_doc);
    if cnpj14.len() != 14 {
        stats.pf_rows_discarded += 1;
        return;
    }

    let valor_cents = cmap
        .i_valor
        .and_then(|i| cols.get(i))
        .and_then(|s| parse_decimal_to_cents(s))
        .unwrap_or(0)
        .max(0);

    let is_principal = cmap.i_tipo_devedor.is_none_or(|i| {
        let td = cols
            .get(i)
            .map(|s| normalize_pt_ascii(s))
            .unwrap_or_default();
        td.is_empty() || td.contains("principal")
    });

    stats.pj_rows_accepted += 1;
    if is_principal {
        stats.pj_total_consolidado_cents = stats
            .pj_total_consolidado_cents
            .saturating_add(valor_cents);
    }

    let row_seq = stats.total_rows_scanned;
    if known_cnpjs.contains(&cnpj14) {
        let entry = stats.by_contractor_cnpj.entry(cnpj14.clone()).or_default();
        accumulate_pgfn_contractor_hit(
            entry,
            &cols,
            cmap,
            &cnpj14,
            is_principal,
            valor_cents,
            row_seq,
        );
    }
    if let Some(root8) = cnpj_root_8(&cnpj14)
        && known_roots.contains(&root8)
    {
        let entry = stats.by_contractor_root8.entry(root8).or_default();
        accumulate_pgfn_contractor_hit(
            entry,
            &cols,
            cmap,
            &cnpj14,
            is_principal,
            valor_cents,
            row_seq,
        );
    }

    if is_principal
        && let (Some(i_uf), Some(i_mun)) = (cmap.i_uf, cmap.i_mun)
    {
        let uf = cols
            .get(i_uf)
            .map(|s| s.trim().to_ascii_uppercase())
            .unwrap_or_default();
        let mun = cols
            .get(i_mun)
            .map(|s| normalize_pt_ascii(s))
            .unwrap_or_default();
        if uf.len() == 2 && !mun.is_empty() {
            let agg = stats.by_uf_mun.entry((uf, mun)).or_default();
            agg.inscricoes_count += 1;
            agg.total_consolidado_cents = agg.total_consolidado_cents.saturating_add(valor_cents);
        }
    }
}

/// Streams a PGFN SIDA ZIP archive with constant RAM footprint.
pub(crate) fn stream_pgfn_zip_into_stats(
    zip_path: &Path,
    known_cnpjs: &HashSet<String>,
) -> StoreResult<PgfnStreamStats> {
    let f = File::open(zip_path)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao abrir {}: {e}", zip_path.display())))?;
    let mut archive = zip::ZipArchive::new(f).map_err(|e| {
        StoreError::BadRequest(format!("ZIP PGFN inválido ({}): {e}", zip_path.display()))
    })?;

    let known_roots: HashSet<String> = known_cnpjs.iter().filter_map(|c| cnpj_root_8(c)).collect();
    let mut stats = PgfnStreamStats::default();
    let mut buf = Vec::with_capacity(2048);

    for idx in 0..archive.len() {
        let entry = archive
            .by_index(idx)
            .map_err(|e| StoreError::BadRequest(format!("Erro entrada ZIP PGFN: {e}")))?;
        if entry.is_dir() {
            continue;
        }
        let name_low = entry
            .name()
            .map_err(|e| StoreError::BadRequest(format!("Nome de entrada ZIP PGFN inválido: {e}")))?
            .to_ascii_lowercase();
        if !name_low.ends_with(".csv") && !name_low.ends_with(".txt") {
            continue;
        }

        let mut reader = BufReader::with_capacity(131_072, entry);
        buf.clear();
        let header_bytes = reader
            .read_until(b'\n', &mut buf)
            .map_err(|e| StoreError::BadRequest(format!("Erro leitura header PGFN: {e}")))?;
        if header_bytes == 0 {
            continue;
        }
        let header_line = decode_cp1252_line(&buf);
        let Some(cmap) = build_pgfn_col_map(&header_line) else {
            continue;
        };

        loop {
            buf.clear();
            let n = reader
                .read_until(b'\n', &mut buf)
                .map_err(|e| StoreError::BadRequest(format!("Erro leitura streaming PGFN: {e}")))?;
            if n == 0 {
                break;
            }
            let line = decode_cp1252_line(&buf);
            process_pgfn_csv_line_with_roots(&line, cmap, known_cnpjs, &known_roots, &mut stats);
        }
    }

    Ok(stats)
}

pub fn persist_pgfn_stats_db(
    db: &CivicSqlDb,
    stats: &PgfnStreamStats,
    payload_sha256: &str,
    source_url: &str,
    cache_path: &Path,
) -> StoreResult<PgfnSyncReport> {
    let contractors: Vec<(String, String, String)> = db
        .query_rows(
            "SELECT id, cnpj, COALESCE(metadata_json, '{}') FROM contractors",
            &[],
        )?
        .into_iter()
        .filter_map(|r| Some((r.get_string(0).ok()?, r.get_string(1).ok()?, r.get_string(2).ok()?)))
        .collect();

    let osc_facilities: Vec<(String, String, String, String)> = db
        .query_rows(
            "SELECT id, territory_id, COALESCE(external_id, ''), COALESCE(metadata_json, '{}')
             FROM public_facilities WHERE facility_type = 'osc'",
            &[],
        )?
        .into_iter()
        .filter_map(|r| {
            Some((
                r.get_string(0).ok()?,
                r.get_string(1).ok()?,
                r.get_string(2).ok()?,
                r.get_string(3).ok()?,
            ))
        })
        .collect();

    let mut mun_by_uf_name: HashMap<(String, String), String> = HashMap::new();
    let mun_rows = db.query_rows(
        "SELECT id, parent_id, name FROM territories WHERE level = 'municipality'",
        &[],
    )?;
    for r in mun_rows {
        let tid = r.get_string(0)?;
        let pid = r.get_opt_string(1)?.unwrap_or_default();
        let name = r.get_string(2)?;
        let uf = pid.strip_prefix("br-").unwrap_or("").to_ascii_uppercase();
        if uf.len() == 2 {
            mun_by_uf_name.insert((uf, normalize_pt_ascii(&name)), tid);
        }
    }

    let has_br = db
        .query_opt("SELECT 1 FROM territories WHERE id = 'br'", &[])?
        .is_some();

    let contract_terrs: Vec<(String, String)> = db
        .query_rows(
            "SELECT DISTINCT contractor_id, territory_id FROM public_contracts",
            &[],
        )?
        .into_iter()
        .filter_map(|r| Some((r.get_string(0).ok()?, r.get_string(1).ok()?)))
        .collect();
    let mut terrs_by_contractor: HashMap<String, Vec<String>> = HashMap::new();
    for (cid, tid) in contract_terrs {
        terrs_by_contractor.entry(cid).or_default().push(tid);
    }

    let now = utc_now_iso();
    let (ref_year, ref_period) = parse_pgfn_vintage(source_url, cache_path);
    let src_name = "PGFN — Dívida Ativa da União (Sistema SIDA PJ-only)";

    let mut matched_contractors = 0_usize;
    let mut matched_osc = 0_usize;
    let mut indicators_upserted = 0_usize;
    let mut flagged_by_terr: HashMap<String, HashSet<String>> = HashMap::new();
    let mut mun_totals: BTreeMap<String, PgfnMunAgg> = BTreeMap::new();

    for ((uf, mun_norm), agg) in &stats.by_uf_mun {
        if let Some(tid) = mun_by_uf_name.get(&(uf.clone(), mun_norm.clone())) {
            let entry = mun_totals.entry(tid.clone()).or_default();
            entry.inscricoes_count += agg.inscricoes_count;
            entry.total_consolidado_cents = entry
                .total_consolidado_cents
                .saturating_add(agg.total_consolidado_cents);
        }
    }

    db.in_transaction(|tx| {
        for (cid, cnpj_raw, existing_meta) in &contractors {
            let cnpj14 = digits_only(cnpj_raw);
            let root8_opt = cnpj_root_8(&cnpj14);
            let matched = if let Some(hit) = stats.by_contractor_cnpj.get(&cnpj14) {
                Some((hit, "cnpj_exact"))
            } else if let Some(ref r8) = root8_opt {
                stats
                    .by_contractor_root8
                    .get(r8)
                    .map(|hit| (hit, "cnpj_root_8"))
            } else {
                None
            };
            let Some((hit, match_scope)) = matched else {
                continue;
            };
            matched_contractors += 1;
            let eff_cents_i128 = hit.effective_consolidado_cents();
            let eff_cnt = hit.effective_inscricoes_count();
            let debt_cents = i64::try_from(eff_cents_i128).unwrap_or(i64::MAX);
            let principal_cents_i64 =
                i64::try_from(hit.principal_consolidado_cents).unwrap_or(i64::MAX);
            let corresp_cents_i64 =
                i64::try_from(hit.corresponsavel_consolidado_cents).unwrap_or(i64::MAX);
            let debt_role = hit.debt_role();
            let sit_vec: Vec<&str> = hit.situacoes.iter().map(String::as_str).collect();
            let first_code = hit
                .sample_inscricoes
                .first()
                .map(String::as_str)
                .unwrap_or("SIDA-PJ");
            let total_brl_approx = (debt_cents as f64) / 100.0;
            let eff_data_inscricao = hit.effective_data_inscricao();
            let merged = if match_scope == "cnpj_root_8" {
                // Anti-Gatecrasher (Cap. 35 §5): match solely by 8-digit group root
                // does NOT populate `pgfn_sanctions` or `pgfn_divida_ativa` (and clears stale keys).
                let mut base_map = match serde_json::from_str::<Value>(existing_meta) {
                    Ok(Value::Object(m)) => m,
                    _ => serde_json::Map::new(),
                };
                base_map.remove("pgfn_sanctions");
                base_map.remove("pgfn_divida_ativa");
                if let Some(ref r8) = root8_opt {
                    base_map.insert(String::from("cnpj_root_8"), json!(r8));
                }
                base_map.insert(
                    String::from("pgfn_group_root8_exposure"),
                    json!({
                        "inscricoes_count": eff_cnt,
                        "principal_inscricoes_count": hit.principal_inscricoes_count,
                        "principal_consolidado_cents": principal_cents_i64,
                        "corresponsavel_inscricoes_count": hit.corresponsavel_inscricoes_count,
                        "corresponsavel_consolidado_cents": corresp_cents_i64,
                        "debt_role": debt_role,
                        "matched_cnpjs_count": hit.matched_cnpjs.len(),
                        "vintage_period": ref_period,
                        "data_inscricao": eff_data_inscricao,
                        "total_consolidado_brl": total_brl_approx,
                        "total_consolidado_cents": debt_cents,
                        "cnpj_root_8": root8_opt,
                        "match_scope": "cnpj_root_8",
                        "situacoes": sit_vec,
                        "sample_inscricoes": hit.sample_inscricoes,
                        "checked_at": now,
                        "payload_sha256": payload_sha256,
                    }),
                );
                Value::Object(base_map).to_string()
            } else {
                let overlay = json!({
                    "cnpj_root_8": root8_opt,
                    "pgfn_divida_ativa": {
                        "inscricoes_count": eff_cnt,
                        "principal_inscricoes_count": hit.principal_inscricoes_count,
                        "principal_consolidado_cents": principal_cents_i64,
                        "corresponsavel_inscricoes_count": hit.corresponsavel_inscricoes_count,
                        "corresponsavel_consolidado_cents": corresp_cents_i64,
                        "debt_role": debt_role,
                        "matched_cnpjs_count": hit.matched_cnpjs.len(),
                        "vintage_period": ref_period,
                        "start_date": eff_data_inscricao,
                        "data_inscricao": eff_data_inscricao,
                        "total_consolidado_brl": total_brl_approx,
                        "total_consolidado_cents": debt_cents,
                        "cnpj_root_8": root8_opt,
                        "match_scope": match_scope,
                        "situacoes": sit_vec,
                        "sample_inscricoes": hit.sample_inscricoes,
                        "checked_at": now,
                        "payload_sha256": payload_sha256,
                    },
                    "pgfn_sanctions": [{
                        "issuer": "PGFN",
                        "registry": "SIDA",
                        "code": first_code,
                        "category": format!("Dívida Ativa SIDA ({eff_cnt} inscrições PJ, {debt_role}, {match_scope})"),
                        "fine_cents": debt_cents,
                        "start_date": eff_data_inscricao,
                        "data_inscricao": eff_data_inscricao,
                        "is_principal": hit.principal_inscricoes_count > 0,
                        "principal_inscricoes_count": hit.principal_inscricoes_count,
                        "principal_consolidado_cents": principal_cents_i64,
                        "corresponsavel_inscricoes_count": hit.corresponsavel_inscricoes_count,
                        "corresponsavel_consolidado_cents": corresp_cents_i64,
                        "debt_role": debt_role,
                        "matched_cnpjs_count": hit.matched_cnpjs.len(),
                        "vintage_period": ref_period,
                        "cnpj_root_8": root8_opt,
                        "match_scope": match_scope,
                    }],
                })
                .to_string();
                merge_json_objects(existing_meta, &overlay)
            };
            tx.execute(
                "UPDATE contractors SET metadata_json = ?1 WHERE id = ?2",
                &[SqlParam::from(merged), SqlParam::from(cid)],
            )?;
            if match_scope == "cnpj_exact"
                && let Some(tids) = terrs_by_contractor.get(cid)
            {
                for tid in tids {
                    flagged_by_terr
                        .entry(tid.clone())
                        .or_default()
                        .insert(cid.clone());
                }
            }
        }

        for (fid, _tid, ext_id, existing_meta) in &osc_facilities {
            let cnpj14 = digits_only(ext_id);
            if cnpj14.len() != 14 {
                continue;
            }
            let Some(hit) = stats.by_contractor_cnpj.get(&cnpj14) else {
                continue;
            };
            matched_osc += 1;
            let debt_cents = i64::try_from(hit.effective_consolidado_cents()).unwrap_or(i64::MAX);
            let overlay = json!({
                "pgfn_divida_ativa": {
                    "inscricoes_count": hit.effective_inscricoes_count(),
                    "principal_inscricoes_count": hit.principal_inscricoes_count,
                    "principal_consolidado_cents": i64::try_from(hit.principal_consolidado_cents).unwrap_or(i64::MAX),
                    "corresponsavel_inscricoes_count": hit.corresponsavel_inscricoes_count,
                    "corresponsavel_consolidado_cents": i64::try_from(hit.corresponsavel_consolidado_cents).unwrap_or(i64::MAX),
                    "debt_role": hit.debt_role(),
                    "vintage_period": ref_period,
                    "total_consolidado_cents": debt_cents,
                    "total_consolidado_brl": (debt_cents as f64) / 100.0,
                    "cnpj_root_8": cnpj_root_8(&cnpj14),
                    "match_scope": "cnpj_exact",
                    "checked_at": now,
                }
            })
            .to_string();
            let merged = merge_json_objects(existing_meta, &overlay);
            tx.execute(
                "UPDATE public_facilities SET metadata_json = ?1, updated_at = ?2 WHERE id = ?3",
                &[SqlParam::from(merged), SqlParam::from(&now), SqlParam::from(fid)],
            )?;
        }

        if has_br {
            if let Some(cnt_scaled) = checked_scale_metric_x10000(stats.pj_rows_accepted as f64) {
                tx.execute(
                    INDICATOR_UPSERT_SQL,
                    &[
                        SqlParam::from("br"),
                        SqlParam::from("pgfn_pj_inscricoes_total"),
                        SqlParam::Int(cnt_scaled),
                        SqlParam::from("inscricoes"),
                        SqlParam::Int(ref_year),
                        SqlParam::from(src_name),
                        SqlParam::from(source_url),
                        SqlParam::Int(0),
                        SqlParam::from(&ref_period),
                        SqlParam::from(&now),
                    ],
                )?;
                indicators_upserted += 1;
            }
            if let Some(total_scaled) = checked_cents_to_x10000(stats.pj_total_consolidado_cents) {
                tx.execute(
                    INDICATOR_UPSERT_SQL,
                    &[
                        SqlParam::from("br"),
                        SqlParam::from("pgfn_pj_divida_consolidada_total_brl"),
                        SqlParam::Int(total_scaled),
                        SqlParam::from("BRL"),
                        SqlParam::Int(ref_year),
                        SqlParam::from(src_name),
                        SqlParam::from(source_url),
                        SqlParam::Int(0),
                        SqlParam::from(&ref_period),
                        SqlParam::from(&now),
                    ],
                )?;
                indicators_upserted += 1;
            }
            let br_meta = ProvenanceMeta {
                source_total_records: Some(stats.pj_rows_accepted as i64),
                is_truncated: false,
                reference_period: Some(&ref_period),
                is_provisional: false,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                "br",
                "A",
                "pgfn_divida_ativa",
                src_name,
                if stats.pj_rows_accepted > 0 {
                    "ingested"
                } else {
                    "measured_zero"
                },
                Some(ref_year),
                stats.pj_rows_accepted as i64,
                Some(source_url),
                Some(payload_sha256),
                &format!(
                    "PGFN SIDA PJ-only: {} inscrições PJ (PF descartadas={}); R$ {}.{:02} consolidados; {} contratadas cruzadas.",
                    stats.pj_rows_accepted,
                    stats.pf_rows_discarded,
                    stats.pj_total_consolidado_cents / 100,
                    (stats.pj_total_consolidado_cents % 100).abs(),
                    matched_contractors
                ),
                &now,
                &br_meta,
            )?;
        }

        let all_terrs: BTreeSet<String> = mun_totals
            .keys()
            .chain(flagged_by_terr.keys())
            .cloned()
            .collect();

        for tid in &all_terrs {
            let agg = mun_totals.get(tid).cloned().unwrap_or_default();
            let flagged_ctrs = flagged_by_terr.get(tid).map_or(0, HashSet::len);
            for (k, val_opt, unit) in [
                (
                    "pgfn_pj_inscricoes_qtd",
                    checked_scale_metric_x10000(agg.inscricoes_count as f64),
                    "inscricoes",
                ),
                (
                    "pgfn_pj_divida_consolidada_brl",
                    checked_cents_to_x10000(agg.total_consolidado_cents),
                    "BRL",
                ),
                (
                    "contratadas_divida_ativa_pgfn_count",
                    checked_scale_metric_x10000(flagged_ctrs as f64),
                    "entidades",
                ),
            ] {
                if let Some(scaled) = val_opt {
                    tx.execute(
                        INDICATOR_UPSERT_SQL,
                        &[
                            SqlParam::from(tid),
                            SqlParam::from(k),
                            SqlParam::Int(scaled),
                            SqlParam::from(unit),
                            SqlParam::Int(ref_year),
                            SqlParam::from(src_name),
                            SqlParam::from(source_url),
                            SqlParam::Int(0),
                            SqlParam::from(&ref_period),
                            SqlParam::from(&now),
                        ],
                    )?;
                    indicators_upserted += 1;
                }
            }
            let meta = ProvenanceMeta {
                source_total_records: Some(agg.inscricoes_count as i64),
                is_truncated: false,
                reference_period: Some(&ref_period),
                is_provisional: false,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                tid,
                "A",
                "pgfn_divida_ativa",
                src_name,
                if agg.inscricoes_count > 0 || flagged_ctrs > 0 {
                    "ingested"
                } else {
                    "measured_zero"
                },
                Some(ref_year),
                agg.inscricoes_count as i64,
                Some(source_url),
                Some(payload_sha256),
                &format!(
                    "PGFN SIDA PJ-only: {} inscrições (R$ {}.{:02}), {} contratadas locais inscritas.",
                    agg.inscricoes_count,
                    agg.total_consolidado_cents / 100,
                    (agg.total_consolidado_cents % 100).abs(),
                    flagged_ctrs
                ),
                &now,
                &meta,
            )?;
        }

        Ok(())
    })?;

    Ok(PgfnSyncReport {
        status: String::from("ingested"),
        cache_path: cache_path.display().to_string(),
        payload_sha256: Some(payload_sha256.to_owned()),
        total_rows_scanned: stats.total_rows_scanned,
        pf_rows_discarded: stats.pf_rows_discarded,
        pj_rows_accepted: stats.pj_rows_accepted,
        matched_contractors,
        matched_osc_facilities: matched_osc,
        territories_updated: mun_totals.len().max(flagged_by_terr.len()),
        indicators_upserted,
        detail: format!(
            "PGFN SIDA PJ-only: {} linhas lidas, {} PF descartadas, {} PJ aceitas, {} contratadas cruzadas.",
            stats.total_rows_scanned,
            stats.pf_rows_discarded,
            stats.pj_rows_accepted,
            matched_contractors
        ),
    })
}

pub async fn sync_pgfn_divida_ativa_db(
    db: &CivicSqlDb,
    raw_cache_dir: &Path,
    online: bool,
) -> StoreResult<PgfnSyncReport> {
    db.init_schema()?;
    let cache_dir = source_cache_dir(raw_cache_dir, "pgfn");
    std::fs::create_dir_all(&cache_dir)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao criar cache PGFN: {e}")))?;
    let zip_path = cache_dir.join("Dados_abertos_Sistema_SIDA.zip");

    if !is_valid_zip_file(&zip_path) {
        if !online {
            return Ok(PgfnSyncReport {
                status: String::from("source_unavailable"),
                cache_path: zip_path.display().to_string(),
                payload_sha256: None,
                total_rows_scanned: 0,
                pf_rows_discarded: 0,
                pj_rows_accepted: 0,
                matched_contractors: 0,
                matched_osc_facilities: 0,
                territories_updated: 0,
                indicators_upserted: 0,
                detail: format!("Cache PGFN ausente em {} (modo offline).", zip_path.display()),
            });
        }
        let client = build_http_client(1800)
            .map_err(|e| StoreError::BadRequest(format!("Erro cliente HTTP PGFN: {e}")))?;
        if let Err(err) = stream_download_to_cache(&client, &[PGFN_SIDA_ZIP_URL], &zip_path).await
        {
            return Ok(PgfnSyncReport {
                status: String::from("source_unavailable"),
                cache_path: zip_path.display().to_string(),
                payload_sha256: None,
                total_rows_scanned: 0,
                pf_rows_discarded: 0,
                pj_rows_accepted: 0,
                matched_contractors: 0,
                matched_osc_facilities: 0,
                territories_updated: 0,
                indicators_upserted: 0,
                detail: format!("Falha ao baixar PGFN SIDA: {err}"),
            });
        }
    }

    let mut known_cnpjs: HashSet<String> = HashSet::new();
    for r in db.query_rows("SELECT cnpj FROM contractors", &[])? {
        let d = digits_only(&r.get_string(0)?);
        if d.len() == 14 {
            known_cnpjs.insert(d);
        }
    }
    for r in db.query_rows(
        "SELECT COALESCE(external_id, '') FROM public_facilities WHERE facility_type = 'osc'",
        &[],
    )? {
        let d = digits_only(&r.get_string(0)?);
        if d.len() == 14 {
            known_cnpjs.insert(d);
        }
    }

    let sha = sha256_file(&zip_path)?;
    let stats = stream_pgfn_zip_into_stats(&zip_path, &known_cnpjs)?;
    persist_pgfn_stats_db(db, &stats, &sha, PGFN_SIDA_ZIP_URL, &zip_path)
}
