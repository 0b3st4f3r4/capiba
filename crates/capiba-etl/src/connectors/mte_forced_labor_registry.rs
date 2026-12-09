#![forbid(unsafe_code)]

//! Official MTE Employer Registry ("Lista Suja" / Forced Labor Registry — Zero-PII).
//!
//! Employer names and 11-digit CPFs are never stored in SQLite or `metadata_json`;
//! only 14-digit PJ CNPJs are cross-referenced with `contractors`, while municipality counts
//! enforce a <=10% unmatched guard before allowing `measured_zero`.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use chrono::{Datelike, Utc};
use serde::Serialize;
use serde_json::json;

use crate::common::csv::{decode_cp1252_line, detect_csv_delimiter, normalize_header_key, parse_delimited_line};
use crate::common::hash::{sha256_file, sha256_hex};
use crate::common::http::{build_http_client, source_cache_dir, stream_download_to_cache};
use crate::common::privacy::apply_k_anonymity_count;
use crate::common::{checked_scale_metric_x10000, merge_json_objects, normalize_iso_date};

pub const MTE_LISTA_SUJA_CSV_URL: &str =
    "https://www.gov.br/trabalho-e-emprego/pt-br/assuntos/inspecao-do-trabalho/areas-de-atuacao/cadastro_de_empregadores.csv";
pub const MTE_LISTA_SUJA_SOURCE_CODE: &str = "mte_lista_suja";
pub const MTE_LISTA_SUJA_SOURCE_NAME: &str =
    "MTE — Cadastro de Empregadores (Lista Suja Oficial, Zero-PII)";
pub(crate) const MTE_CACHE_TTL_SECS: u64 = 24 * 3600;

fn is_mte_cache_fresh(path: &Path, ttl_secs: u64) -> bool {
    let Ok(meta) = path.metadata() else {
        return false;
    };
    if !meta.is_file() || meta.len() == 0 {
        return false;
    }
    meta.modified()
        .ok()
        .and_then(|m| m.elapsed().ok())
        .is_some_and(|age| age.as_secs() < ttl_secs)
}

use crate::connectors::axis_c_common::INDICATOR_UPSERT_NONPROVISIONAL_SQL as INDICATOR_UPSERT_SQL;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MteCleanRow {
    pub uf: String,
    pub cnpj_14: Option<String>,
    pub municipio_candidates: Vec<String>,
    pub workers_rescued: i64,
    pub fiscal_action_year: Option<i64>,
    pub inclusion_iso: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MteListaSujaSyncReport {
    pub status: String,
    pub source_url: String,
    pub payload_sha256: String,
    pub rows_parsed: usize,
    pub pj_rows: usize,
    pub pf_redacted_rows: usize,
    pub unmatched_municipalities: usize,
    pub municipalities_ingested: usize,
    pub municipalities_measured_zero: usize,
    pub municipalities_unavailable: usize,
    pub contractors_crossed: usize,
    pub indicators_upserted: usize,
    pub detail: String,
}

fn strip_mte_uf_suffix<'a>(raw: &'a str, uf_up: &str) -> &'a str {
    let t = raw.trim_end_matches(['.', ',', '-', ' ']).trim();
    if let Some(slash) = t.rfind('/') {
        let after = t[slash + 1..].trim().to_ascii_uppercase();
        if after.is_empty()
            || after == uf_up
            || after.starts_with(&format!("{uf_up} "))
            || after.starts_with(&format!("{uf_up}."))
            || after.starts_with(&format!("{uf_up},"))
        {
            return t[..slash].trim();
        }
    }
    let up = t.to_ascii_uppercase();
    for sep in [
        format!(" - {uf_up}"),
        format!("-{uf_up}"),
        format!(", {uf_up}"),
        format!(",{uf_up}"),
        format!(" ({uf_up})"),
        format!("({uf_up})"),
        format!(" {uf_up}"),
    ] {
        if up.ends_with(&sep) && t.len() > sep.len() {
            return t[..t.len() - sep.len()].trim();
        }
    }
    t
}

fn has_explicit_other_uf_suffix(raw: &str, expected_uf_up: &str) -> bool {
    let t = raw.trim_end_matches(['.', ',', '-', ' ']).trim();
    if let Some(slash) = t.rfind('/') {
        let after = t[slash + 1..].trim().to_ascii_uppercase();
        if after.len() == 2 && after.chars().all(|c| c.is_ascii_alphabetic()) && after != expected_uf_up {
            return true;
        }
    }
    false
}

/// Extrai candidatos ordenados de nome de município a partir do endereço `Estabelecimento`
/// (ex.: `"AV. X, APTO 14, NOSSA SENHORA DO Ó, IPOJUCA/ PE"` -> `["ipojuca"]`).
pub(crate) fn extract_mun_candidates(estabelecimento: &str, uf: &str) -> Vec<String> {
    let normalized_text = estabelecimento
        .trim()
        .replace(['\u{2013}', '\u{2014}'], "-")
        .replace(['\u{2018}', '\u{2019}'], "'");
    if normalized_text.is_empty() {
        return Vec::new();
    }
    let uf_up = uf.trim().to_ascii_uppercase();
    if uf_up == "DF" && !has_explicit_other_uf_suffix(&normalized_text, "DF") {
        return vec![String::from("brasilia")];
    }

    let before_uf = strip_mte_uf_suffix(&normalized_text, &uf_up);
    let clean = before_uf.trim_end_matches(['.', ',', '-', ' ']).trim();
    let mut cands = Vec::new();
    let mut push_cand = |raw: &str| {
        let n = normalize_pt_ascii(raw);
        if n.is_empty() {
            return;
        }
        if !cands.contains(&n) {
            cands.push(n.clone());
        }
        for prefix in [
            "municipio de ",
            "municipio do ",
            "municipio da ",
            "cidade de ",
            "zona rural de ",
            "zona rural do ",
            "zona rural da ",
            "zona rual de ",
            "distrito de ",
        ] {
            if let Some(rest) = n.strip_prefix(prefix) {
                let r = rest.trim();
                if !r.is_empty() && !cands.contains(&r.to_owned()) {
                    cands.push(r.to_owned());
                }
            }
        }
        for marker in [
            " municipio de ",
            " municipio do ",
            " municipio da ",
            " cidade de ",
            " em ",
            " de ",
        ] {
            if let Some(idx) = n.rfind(marker) {
                let tail = n[idx + marker.len()..].trim();
                if !tail.is_empty() && !cands.contains(&tail.to_owned()) {
                    cands.push(tail.to_owned());
                }
            }
        }
    };

    let parts: Vec<&str> = clean
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    for seg in parts.iter().rev().take(3) {
        push_cand(seg);
        if seg.contains(" - ") {
            for sub in seg.rsplit(" - ") {
                push_cand(sub);
            }
        } else if seg.contains('-') {
            for sub in seg.rsplit('-') {
                push_cand(sub);
            }
        }
    }
    push_cand(clean);
    cands
}

pub(crate) fn parse_mte_lista_suja_csv(bytes: &[u8]) -> StoreResult<Vec<MteCleanRow>> {
    let prefix = std::str::from_utf8(&bytes[..bytes.len().min(256)])
        .unwrap_or("")
        .trim_start()
        .to_ascii_lowercase();
    if prefix.starts_with("<!doctype") || prefix.starts_with("<html") {
        return Err(StoreError::BadRequest(String::from(
            "Resposta HTML/restrita recebida do portal MTE em vez de CSV oficial.",
        )));
    }
    let mut lines = bytes.split(|&b| b == b'\n');
    let Some(hdr_raw) = lines.next() else {
        return Ok(Vec::new());
    };
    let hdr_line = decode_cp1252_line(hdr_raw);
    let delim = detect_csv_delimiter(&hdr_line);
    let headers: Vec<String> = parse_delimited_line(&hdr_line, delim)
        .into_iter()
        .map(|h| normalize_header_key(&h))
        .collect();

    let i_uf = headers
        .iter()
        .position(|h| h == "uf")
        .ok_or_else(|| StoreError::BadRequest(String::from("Coluna UF ausente no CSV MTE Lista Suja.")))?;
    let i_doc = headers
        .iter()
        .position(|h| h == "cnpj/cpf" || h == "cnpj_cpf" || h == "cnpjcpf" || (h.contains("cnpj") && h.contains("cpf")))
        .ok_or_else(|| StoreError::BadRequest(String::from("Coluna CNPJ/CPF ausente no CSV MTE Lista Suja.")))?;
    let i_est = headers
        .iter()
        .position(|h| h == "estabelecimento")
        .ok_or_else(|| StoreError::BadRequest(String::from("Coluna Estabelecimento ausente no CSV MTE Lista Suja.")))?;
    let i_trab = headers
        .iter()
        .position(|h| h.starts_with("trabalhadores"))
        .ok_or_else(|| StoreError::BadRequest(String::from("Coluna Trabalhadores envolvidos ausente no CSV MTE Lista Suja.")))?;
    let i_ano = headers
        .iter()
        .position(|h| h.starts_with("ano_da_acao"));
    let i_inc = headers
        .iter()
        .position(|h| h.starts_with("inclusao"));

    let mut out = Vec::new();
    for raw in lines {
        if raw.is_empty() {
            continue;
        }
        let line = decode_cp1252_line(raw);
        if line.trim().is_empty() {
            continue;
        }
        let cols = parse_delimited_line(&line, delim);
        let uf = cols
            .get(i_uf)
            .map(|s| s.trim().trim_matches('"').to_ascii_uppercase())
            .unwrap_or_default();
        if uf.len() != 2 {
            continue;
        }
        let doc_digits: String = cols
            .get(i_doc)
            .map(|s| s.chars().filter(char::is_ascii_digit).collect())
            .unwrap_or_default();
        // Zero-PII: preserva estritamente CNPJs PJ (14 dígitos); CPFs nunca são guardados.
        let cnpj_14 = (doc_digits.len() == 14).then_some(doc_digits);

        let est = cols.get(i_est).map(|s| s.trim().trim_matches('"')).unwrap_or("");
        let workers = cols
            .get(i_trab)
            .and_then(|s| s.trim().trim_matches('"').parse::<i64>().ok())
            .unwrap_or(0)
            .max(0);
        let ano = i_ano
            .and_then(|idx| cols.get(idx))
            .and_then(|s| s.trim().trim_matches('"').parse::<i64>().ok());
        let inclusion_iso = i_inc
            .and_then(|idx| cols.get(idx))
            .and_then(|s| normalize_iso_date(s.trim().trim_matches('"')));

        out.push(MteCleanRow {
            uf: uf.clone(),
            cnpj_14,
            municipio_candidates: extract_mun_candidates(est, &uf),
            workers_rescued: workers,
            fiscal_action_year: ano,
            inclusion_iso,
        });
    }
    Ok(out)
}

#[derive(Debug, Default)]
struct MteMunAgg {
    empregadores_total: i64,
    empregadores_pj: i64,
    workers_rescued: i64,
}

#[derive(Debug, Clone)]
struct MteContractorHit<'a> {
    cnpj: &'a str,
    ano_acao_fiscal: Option<i64>,
    workers_rescued: i64,
    data_inclusao: Option<&'a str>,
}

pub(crate) fn persist_mte_lista_suja_rows_db(
    db: &CivicSqlDb,
    rows: &[MteCleanRow],
    uf_filter: Option<&str>,
    payload_sha256: &str,
) -> StoreResult<MteListaSujaSyncReport> {
    let norm_uf = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase);
    let terr_rows = db.query_rows(
        "SELECT id, name, COALESCE(parent_id, '')
         FROM territories
         WHERE level = 'municipality'",
        &[],
    )?;
    let mut lookup: HashMap<(String, String), String> = HashMap::with_capacity(terr_rows.len() * 2);
    let mut scoped_tids = Vec::new();
    for r in terr_rows {
        let tid = r.get_string(0)?;
        let name = r.get_string(1)?;
        let parent_id = r.get_string(2)?;
        let uf = parent_id
            .strip_prefix("br-")
            .unwrap_or("")
            .to_ascii_uppercase();
        if uf.len() != 2 {
            continue;
        }
        if let Some(ref req) = norm_uf
            && &uf != req
        {
            continue;
        }
        scoped_tids.push(tid.clone());
        let n1 = normalize_pt_ascii(&name);
        lookup.insert((uf.clone(), n1.clone()), tid.clone());
        lookup.entry((uf, n1.replace('-', " "))).or_insert(tid);
    }
    scoped_tids.sort();
    scoped_tids.dedup();

    let latest_inclusion = rows
        .iter()
        .filter_map(|r| r.inclusion_iso.as_deref())
        .max()
        .map(str::to_owned);
    let current_year = i64::from(Utc::now().year());
    let ref_year = latest_inclusion
        .as_deref()
        .and_then(|d| d.get(..4))
        .and_then(|y| y.parse::<i64>().ok())
        .unwrap_or(current_year);
    let ref_period = latest_inclusion.unwrap_or_else(|| ref_year.to_string());

    let mut by_tid: BTreeMap<String, MteMunAgg> = BTreeMap::new();
    let mut pj_hits: HashMap<String, MteContractorHit<'_>> = HashMap::new();
    let mut scoped_rows = 0_usize;
    let mut pj_rows = 0_usize;
    let mut pf_rows = 0_usize;
    let mut unmatched_muns = 0_usize;
    let mut uf_scoped_rows: HashMap<String, usize> = HashMap::new();
    let mut uf_unmatched_muns: HashMap<String, usize> = HashMap::new();
    let mut tid_uf: HashMap<String, String> = HashMap::new();
    for (uf_name, _) in lookup.keys() {
        let _ = uf_name;
    }
    for ((uf_k, _), tid_v) in &lookup {
        tid_uf.entry(tid_v.clone()).or_insert_with(|| uf_k.clone());
    }

    for row in rows {
        if let Some(ref req) = norm_uf
            && &row.uf != req
        {
            continue;
        }
        scoped_rows += 1;
        *uf_scoped_rows.entry(row.uf.clone()).or_insert(0) += 1;
        if let Some(ref cnpj) = row.cnpj_14 {
            pj_rows += 1;
            pj_hits.insert(
                cnpj.clone(),
                MteContractorHit {
                    cnpj: cnpj.as_str(),
                    ano_acao_fiscal: row.fiscal_action_year,
                    workers_rescued: row.workers_rescued,
                    data_inclusao: row.inclusion_iso.as_deref(),
                },
            );
        } else {
            pf_rows += 1;
        }

        let tid_opt = row.municipio_candidates.iter().find_map(|cand| {
            lookup
                .get(&(row.uf.clone(), cand.clone()))
                .or_else(|| lookup.get(&(row.uf.clone(), cand.replace('-', " "))))
        });
        let Some(tid) = tid_opt else {
            unmatched_muns += 1;
            *uf_unmatched_muns.entry(row.uf.clone()).or_insert(0) += 1;
            continue;
        };
        let e = by_tid.entry(tid.clone()).or_default();
        e.empregadores_total += 1;
        if row.cnpj_14.is_some() {
            e.empregadores_pj += 1;
        }
        e.workers_rescued += row.workers_rescued;
    }

    let allow_measured_zero_global = scoped_rows > 0 && unmatched_muns * 10 <= scoped_rows;
    let allow_measured_zero_for_tid = |tid: &str| -> bool {
        if rows.is_empty() {
            return false;
        }
        if let Some(uf) = tid_uf.get(tid) {
            let uf_scoped = uf_scoped_rows.get(uf).copied().unwrap_or(0);
            if uf_scoped > 0 {
                let uf_unmatched = uf_unmatched_muns.get(uf).copied().unwrap_or(0);
                return uf_unmatched * 10 <= uf_scoped;
            }
        }
        allow_measured_zero_global
    };
    let now = utc_now_iso();
    let mut muns_ingested = 0_usize;
    let mut muns_zero = 0_usize;
    let mut muns_unavail = 0_usize;
    let mut contractors_crossed = 0_usize;
    let mut indicators_upserted = 0_usize;

    // Carrega contratadas PJ que coincidem com a Lista Suja.
    let mut contractor_rows: Vec<(String, String, String)> = Vec::new();
    if !pj_hits.is_empty() {
        let rows_c = db.query_rows(
            "SELECT id, cnpj, COALESCE(metadata_json, '{}') FROM contractors WHERE cnpj IS NOT NULL",
            &[],
        )?;
        for r in rows_c {
            let cid = r.get_string(0)?;
            let cnpj_raw = r.get_string(1)?;
            let meta = r.get_string(2)?;
            let digits: String = cnpj_raw.chars().filter(char::is_ascii_digit).collect();
            if pj_hits.contains_key(&digits) {
                contractor_rows.push((cid, digits, meta));
            }
        }
    }

    db.in_transaction(|tx| {
        for (cid, digits, existing_meta) in &contractor_rows {
            if let Some(hit) = pj_hits.get(digits) {
                let overlay = json!({
                    "mte_lista_suja": {
                        "ativo": true,
                        "cnpj": hit.cnpj,
                        "ano_acao_fiscal": hit.ano_acao_fiscal,
                        "trabalhadores_envolvidos": hit.workers_rescued,
                        "data_inclusao": hit.data_inclusao,
                        "payload_sha256": payload_sha256,
                        "checked_at": now,
                    }
                })
                .to_string();
                let merged = merge_json_objects(existing_meta, &overlay);
                tx.execute(
                    "UPDATE contractors SET metadata_json = ?1 WHERE id = ?2",
                    &[SqlParam::from(merged), SqlParam::from(cid)],
                )?;
                contractors_crossed += 1;
            }
        }

        for tid in &scoped_tids {
            if let Some(agg) = by_tid.get(tid) {
                muns_ingested += 1;
                for (key, val_opt, unit) in [
                    (
                        "mte_lista_suja_empregadores_total",
                        Some(agg.empregadores_total),
                        "empregadores",
                    ),
                    (
                        "mte_lista_suja_empregadores_pj",
                        Some(agg.empregadores_pj),
                        "empregadores",
                    ),
                    (
                        "mte_lista_suja_trabalhadores_resgatados",
                        apply_k_anonymity_count(agg.workers_rescued),
                        "trabalhadores",
                    ),
                ] {
                    if let Some(val) = val_opt
                        && let Some(scaled) = checked_scale_metric_x10000(val as f64)
                    {
                        tx.execute(
                            INDICATOR_UPSERT_SQL,
                            &[
                                SqlParam::from(tid),
                                SqlParam::from(key),
                                SqlParam::Int(scaled),
                                SqlParam::from(unit),
                                SqlParam::Int(ref_year),
                                SqlParam::from(MTE_LISTA_SUJA_SOURCE_NAME),
                                SqlParam::from(MTE_LISTA_SUJA_CSV_URL),
                                SqlParam::from(&ref_period),
                                SqlParam::from(&now),
                            ],
                        )?;
                        indicators_upserted += 1;
                    }
                }
                let meta = ProvenanceMeta {
                    source_total_records: Some(rows.len() as i64),
                    is_truncated: false,
                    reference_period: Some(&ref_period),
                    is_provisional: false,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    MTE_LISTA_SUJA_SOURCE_CODE,
                    MTE_LISTA_SUJA_SOURCE_NAME,
                    "ingested",
                    Some(ref_year),
                    agg.empregadores_total,
                    Some(payload_sha256),
                    Some(MTE_LISTA_SUJA_CSV_URL),
                    "Empregadores ativos na Lista Suja MTE agregados por município (Zero-PII).",
                    &now,
                    &meta,
                )?;
            } else if allow_measured_zero_for_tid(tid) {
                muns_zero += 1;
                for (key, unit) in [
                    ("mte_lista_suja_empregadores_total", "empregadores"),
                    ("mte_lista_suja_trabalhadores_resgatados", "trabalhadores"),
                ] {
                    tx.execute(
                        INDICATOR_UPSERT_SQL,
                        &[
                            SqlParam::from(tid),
                            SqlParam::from(key),
                            SqlParam::Int(0),
                            SqlParam::from(unit),
                            SqlParam::Int(ref_year),
                            SqlParam::from(MTE_LISTA_SUJA_SOURCE_NAME),
                            SqlParam::from(MTE_LISTA_SUJA_CSV_URL),
                            SqlParam::from(&ref_period),
                            SqlParam::from(&now),
                        ],
                    )?;
                    indicators_upserted += 1;
                }
                let meta = ProvenanceMeta {
                    source_total_records: Some(rows.len() as i64),
                    is_truncated: false,
                    reference_period: Some(&ref_period),
                    is_provisional: false,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    MTE_LISTA_SUJA_SOURCE_CODE,
                    MTE_LISTA_SUJA_SOURCE_NAME,
                    "measured_zero",
                    Some(ref_year),
                    0,
                    Some(payload_sha256),
                    Some(MTE_LISTA_SUJA_CSV_URL),
                    "Zero empregadores na Lista Suja MTE para o município (arquivo oficial completo).",
                    &now,
                    &meta,
                )?;
            } else {
                muns_unavail += 1;
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    MTE_LISTA_SUJA_SOURCE_CODE,
                    MTE_LISTA_SUJA_SOURCE_NAME,
                    "source_unavailable",
                    Some(ref_year),
                    0,
                    Some(payload_sha256),
                    Some(MTE_LISTA_SUJA_CSV_URL),
                    "Taxa de não-pareamento > 10% no cadastro MTE; bloqueio de zero medido falso.",
                    &now,
                    &ProvenanceMeta::default(),
                )?;
            }
        }
        Ok(())
    })?;

    Ok(MteListaSujaSyncReport {
        status: String::from("ingested"),
        source_url: String::from(MTE_LISTA_SUJA_CSV_URL),
        payload_sha256: payload_sha256.to_owned(),
        rows_parsed: scoped_rows,
        pj_rows,
        pf_redacted_rows: pf_rows,
        unmatched_municipalities: unmatched_muns,
        municipalities_ingested: muns_ingested,
        municipalities_measured_zero: muns_zero,
        municipalities_unavailable: muns_unavail,
        contractors_crossed,
        indicators_upserted,
        detail: format!(
            "MTE Lista Suja ({}): {} linhas ({} PJ / {} PF anonimizadas, unmatched={}): {} muns com registros, {} zero medido, {} contratadas PJ cruzadas.",
            ref_period,
            scoped_rows,
            pj_rows,
            pf_rows,
            unmatched_muns,
            muns_ingested,
            muns_zero,
            contractors_crossed
        ),
    })
}

fn mte_unavailable_report(detail: String) -> MteListaSujaSyncReport {
    MteListaSujaSyncReport {
        status: String::from("source_unavailable"),
        source_url: String::from(MTE_LISTA_SUJA_CSV_URL),
        payload_sha256: String::new(),
        rows_parsed: 0,
        pj_rows: 0,
        pf_redacted_rows: 0,
        unmatched_municipalities: 0,
        municipalities_ingested: 0,
        municipalities_measured_zero: 0,
        municipalities_unavailable: 0,
        contractors_crossed: 0,
        indicators_upserted: 0,
        detail,
    }
}

pub(crate) fn validate_and_promote_mte_csv(
    staging_path: &Path,
    dest_path: &Path,
) -> StoreResult<Vec<MteCleanRow>> {
    let read_and_parse = || -> StoreResult<Vec<MteCleanRow>> {
        let bytes = std::fs::read(staging_path).map_err(|e| {
            StoreError::BadRequest(format!("Falha ao ler staging {}: {e}", staging_path.display()))
        })?;
        let rows = parse_mte_lista_suja_csv(&bytes)?;
        if rows.is_empty() {
            return Err(StoreError::BadRequest(String::from(
                "CSV da Lista Suja MTE vazio após parse; cache existente preservado.",
            )));
        }
        if let Some(parent) = dest_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| {
                StoreError::BadRequest(format!("Falha ao criar diretório {}: {e}", parent.display()))
            })?;
        }
        std::fs::rename(staging_path, dest_path).map_err(|e| {
            StoreError::BadRequest(format!("Falha ao promover CSV {}: {e}", dest_path.display()))
        })?;
        Ok(rows)
    };
    let res = read_and_parse();
    if res.is_err() {
        let _ = std::fs::remove_file(staging_path);
    }
    res
}

pub async fn sync_mte_lista_suja_db(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<MteListaSujaSyncReport> {
    sync_mte_lista_suja_with_raw_dir_ttl_db(
        db,
        Path::new("data/raw"),
        uf_filter,
        online,
        MTE_CACHE_TTL_SECS,
    )
    .await
}

pub(crate) async fn sync_mte_lista_suja_with_raw_dir_ttl_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    uf_filter: Option<&str>,
    online: bool,
    cache_ttl_secs: u64,
) -> StoreResult<MteListaSujaSyncReport> {
    let cache_dir = source_cache_dir(raw_dir, "mte");
    let csv_path = cache_dir.join("cadastro_de_empregadores.csv");

    if online {
        let staging_path = cache_dir.join("cadastro_de_empregadores.csv.staging");
        let client = build_http_client(60)
            .map_err(|e| StoreError::BadRequest(format!("Erro cliente HTTP MTE: {e}")))?;
        let download_res = stream_download_to_cache(&client, &[MTE_LISTA_SUJA_CSV_URL], &staging_path)
            .await
            .map_err(StoreError::BadRequest)
            .and_then(|_| validate_and_promote_mte_csv(&staging_path, &csv_path));
        match download_res {
            Ok(rows) => {
                let bytes = std::fs::read(&csv_path).map_err(|e| {
                    StoreError::BadRequest(format!("Falha ao ler {}: {e}", csv_path.display()))
                })?;
                let sha = sha256_file(&csv_path).unwrap_or_else(|_| sha256_hex(&bytes));
                return persist_mte_lista_suja_rows_db(db, &rows, uf_filter, &sha);
            }
            Err(upstream_err) => {
                let _ = std::fs::remove_file(&staging_path);
                if is_mte_cache_fresh(&csv_path, cache_ttl_secs)
                    && let Ok(bytes) = std::fs::read(&csv_path)
                    && let Ok(rows) = parse_mte_lista_suja_csv(&bytes)
                    && !rows.is_empty()
                {
                    let sha = sha256_file(&csv_path).unwrap_or_else(|_| sha256_hex(&bytes));
                    return persist_mte_lista_suja_rows_db(db, &rows, uf_filter, &sha);
                }
                return Ok(mte_unavailable_report(format!(
                    "Portal MTE indisponível/restrito e sem cache CSV válido dentro do TTL ({cache_ttl_secs}s) em {}: {upstream_err}",
                    csv_path.display()
                )));
            }
        }
    }

    if !csv_path.exists() {
        return Ok(mte_unavailable_report(String::from(
            "Cache local da Lista Suja MTE ausente no modo offline.",
        )));
    }
    if !is_mte_cache_fresh(&csv_path, cache_ttl_secs) {
        return Ok(mte_unavailable_report(format!(
            "Cache local {} expirado (TTL={}s); recusado cache eterno em modo offline.",
            csv_path.display(),
            cache_ttl_secs
        )));
    }
    let Ok(bytes) = std::fs::read(&csv_path) else {
        return Ok(mte_unavailable_report(format!(
            "Falha ao ler cache local {} no modo offline.",
            csv_path.display()
        )));
    };
    let Ok(rows) = parse_mte_lista_suja_csv(&bytes) else {
        return Ok(mte_unavailable_report(format!(
            "Cache local {} inválido ou HTML em vez de CSV oficial.",
            csv_path.display()
        )));
    };
    if rows.is_empty() {
        return Ok(mte_unavailable_report(String::from(
            "Cache local da Lista Suja MTE vazio.",
        )));
    }
    let sha = sha256_file(&csv_path).unwrap_or_else(|_| sha256_hex(&bytes));
    persist_mte_lista_suja_rows_db(db, &rows, uf_filter, &sha)
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;

    #[test]
    fn enforces_zero_pii_and_parses_spaced_uf_addresses() {
        let cands = extract_mun_candidates(
            "AV. MANOEL GOMES DA SILVA, 282, APTO 14, NOSSA SENHORA DO Ó, IPOJUCA/ PE",
            "PE",
        );
        assert_eq!(cands.first().map(String::as_str), Some("ipojuca"));
        let csv = "ID;Ano da ação fiscal;UF;Empregador;CNPJ/CPF;Estabelecimento;Trabalhadores envolvidos;CNAE;Decisão administrativa de procedência;Inclusão no Cadastro de Empregadores\r\n\
            1;2024;PE;FULANO PF SECRETO;123.456.789-01;SITIO X, ZONA RURAL, IPOJUCA/ PE;4;0111-3/01;15/05/2025;06/10/2025\r\n\
            2;2024;PE;EMPRESA ALFA LTDA;10.835.932/0001-08;RUA Y, CENTRO, RECIFE/PE;7;4120-4/00;10/01/2025;06/10/2025\r\n";
        let rows = parse_mte_lista_suja_csv(csv.as_bytes()).expect("parse mte");
        assert_eq!(rows.len(), 2);
        assert!(rows[0].cnpj_14.is_none());
        assert_eq!(rows[1].cnpj_14.as_deref(), Some("10835932000108"));

        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                        ('br-pe', 'br', 'state', 'Pernambuco', '26', '2026-01-01T00:00:00Z'),
                        ('br-pe-ipojuca', 'br-pe', 'municipality', 'Ipojuca', '2607208', '2026-01-01T00:00:00Z'),
                        ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z'),
                        ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO contractors (id, cnpj, legal_name, source_name, metadata_json, created_at)
                 VALUES ('c1', '10835932000108', 'EMPRESA ALFA LTDA', 'PNCP', '{}', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let rep = persist_mte_lista_suja_rows_db(&db, &rows, Some("PE"), "cafebabe").expect("persist");
        assert_eq!(rep.municipalities_ingested, 2);
        assert_eq!(rep.municipalities_measured_zero, 1);
        assert_eq!(rep.contractors_crossed, 1);

        let ipo_emp = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id='br-pe-ipojuca' AND metric_key='mte_lista_suja_empregadores_total'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(ipo_emp, 10_000);

        // Ipojuca tem 4 trabalhadores resgatados (< 5): suprimido pelo k-anonimato; Recife tem 7 (>= 5): mantido.
        assert!(
            db.query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id='br-pe-ipojuca' AND metric_key='mte_lista_suja_trabalhadores_resgatados'",
                &[],
            )
            .unwrap()
            .is_none()
        );
        assert_eq!(
            db.query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id='br-pe-recife' AND metric_key='mte_lista_suja_trabalhadores_resgatados'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap(),
            70_000
        );

        let olinda_st = db
            .query_opt(
                "SELECT status FROM territory_data_provenance WHERE territory_id='br-pe-olinda' AND source_code='mte_lista_suja'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_string(0)
            .unwrap();
        assert_eq!(olinda_st, "measured_zero");

        // Garante Zero-PII: nome PF "FULANO PF SECRETO" jamais aparece no banco.
        let c_meta = db
            .query_opt("SELECT metadata_json FROM contractors WHERE id='c1'", &[])
            .unwrap()
            .unwrap()
            .get_string(0)
            .unwrap();
        assert!(c_meta.contains("mte_lista_suja"));
        assert!(!c_meta.contains("FULANO"));
    }

    #[test]
    fn blocks_measured_zero_when_unmatched_exceeds_ten_percent() {
        let csv = "ID;UF;Estabelecimento;CNPJ/CPF;Trabalhadores envolvidos\n\
            1;PE;RUA X, CIDADE DESCONHECIDA/PE;;3\n";
        let rows = parse_mte_lista_suja_csv(csv.as_bytes()).expect("parse");
        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                        ('br-pe', 'br', 'state', 'Pernambuco', '26', '2026-01-01T00:00:00Z'),
                        ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let rep = persist_mte_lista_suja_rows_db(&db, &rows, Some("PE"), "hash").expect("persist");
        assert_eq!(rep.municipalities_measured_zero, 0);
        assert_eq!(rep.municipalities_unavailable, 1);
    }

    #[test]
    fn extracts_diverse_mte_address_formats_and_df_ras_safely() {
        assert!(extract_mun_candidates("SÍTIO SERRA, ZONA RURAL, EXU-PE", "PE").contains(&String::from("exu")));
        assert!(extract_mun_candidates("FAZENDA BARBOSA, ZONA RURAL, INGAÍ, MG", "MG").contains(&String::from("ingai")));
        assert!(extract_mun_candidates("FAZENDA CONCEIÇÃO, SANTA INÊS – BA,", "BA").contains(&String::from("santa ines")));
        assert!(extract_mun_candidates("BAIRRO RIOZINHO, IRATI PR.", "PR").contains(&String::from("irati")));
        assert!(
            extract_mun_candidates("SÍTIO APARECIDA, ZONA RURAL, SANTA RITA D’OESTE/SP", "SP")
                .contains(&String::from("santa rita doeste"))
        );
        assert!(
            extract_mun_candidates("FAZENDA SÃO JOSÉ, MUNICÍPIO DE CORUMBÁ/MS", "MS")
                .contains(&String::from("corumba"))
        );
        assert!(
            extract_mun_candidates("ALOJAMENTOS LOCALIZADOS NA CIDADE DE GASTÃO VIDIGAL/SP", "SP")
                .contains(&String::from("gastao vidigal"))
        );
        assert_eq!(
            extract_mun_candidates("QUADRA QNA 11, TAGUATINGA/DF", "DF"),
            vec![String::from("brasilia")]
        );
        assert!(!extract_mun_candidates("TRAVESSA X, JARDIM NOVO, OSASCO/SP", "DF").contains(&String::from("brasilia")));
    }

    #[test]
    fn staging_validation_preserves_existing_valid_csv_when_upstream_returns_html() {
        let dir = std::env::temp_dir().join(format!("capiba_mte_staging_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");

        let dest = dir.join("cadastro_de_empregadores.csv");
        let valid_csv = "ID;UF;Estabelecimento;CNPJ/CPF;Trabalhadores envolvidos\n1;PE;RUA X, RECIFE/PE;;5\n";
        std::fs::write(&dest, valid_csv).expect("write valid cache");

        let staging = dir.join("cadastro_de_empregadores.csv.staging");
        std::fs::write(
            &staging,
            "<!DOCTYPE html><html><title>Info Conteúdo Restrito</title></html>",
        )
        .expect("write html staging");

        let err = validate_and_promote_mte_csv(&staging, &dest).expect_err("html must be rejected");
        assert!(err.to_string().contains("HTML"));
        assert!(!staging.exists(), "rejected staging file must be cleaned up");
        assert_eq!(
            std::fs::read_to_string(&dest).expect("read preserved cache"),
            valid_csv
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mte_enforces_cache_ttl_and_per_uf_local_10pct_guard() {
        let dir = std::env::temp_dir().join(format!("capiba_mte_ttl_uf_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mte_dir = source_cache_dir(&dir, "mte");
        std::fs::create_dir_all(&mte_dir).unwrap();
        std::fs::write(
            mte_dir.join("cadastro_de_empregadores.csv"),
            "ID;UF;Estabelecimento;CNPJ/CPF;Trabalhadores envolvidos\n1;PE;RUA X, RECIFE/PE;;5\n",
        )
        .unwrap();

        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");

        // 1. TTL=0 expirado em modo offline retorna source_unavailable (sem cache eterno)
        let expired = sync_mte_lista_suja_with_raw_dir_ttl_db(&db, &dir, None, false, 0)
            .await
            .expect("ttl check");
        assert_eq!(expired.status, "source_unavailable");
        assert!(expired.detail.contains("TTL"));

        // 2. Guarda >10% é local por UF: PE tem 0% não pareado (Olinda = measured_zero),
        //    enquanto MG tem 50% não pareado (Belo Horizonte = source_unavailable).
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                        ('br-pe', 'br', 'state', 'Pernambuco', '26', '2026-01-01T00:00:00Z'),
                        ('br-mg', 'br', 'state', 'Minas Gerais', '31', '2026-01-01T00:00:00Z'),
                        ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z'),
                        ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', '2026-01-01T00:00:00Z'),
                        ('br-mg-bh', 'br-mg', 'municipality', 'Belo Horizonte', '3106200', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .unwrap();

        let csv_multi_uf = "\
ID;UF;Estabelecimento;CNPJ/CPF;Trabalhadores envolvidos
1;PE;FAZENDA A, RECIFE/PE;;4
2;MG;DISTRITO DESCONHECIDO NAO MAPEADO/MG;;7
";
        let rows = parse_mte_lista_suja_csv(csv_multi_uf.as_bytes()).expect("parse");
        let rep = persist_mte_lista_suja_rows_db(&db, &rows, None, "sha-local-uf").expect("persist");
        assert_eq!(rep.municipalities_measured_zero, 1);
        assert_eq!(rep.municipalities_unavailable, 1);

        let prov_status = |tid: &str| -> String {
            db.query_opt(
                "SELECT status FROM territory_data_provenance WHERE territory_id = ?1 AND source_code = 'mte_lista_suja'",
                &[SqlParam::from(tid)],
            )
            .unwrap()
            .unwrap()
            .get_string(0)
            .unwrap()
        };
        assert_eq!(prov_status("br-pe-olinda"), "measured_zero");
        assert_eq!(prov_status("br-mg-bh"), "source_unavailable");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
