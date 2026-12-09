//! Official CGU Federal Sanctions connector (CEIS, CNEP, and CEPIM — Axis A + Antifraud).
//!
//! Strict Zero-PII / LGPD policy:
//! - Retains exclusively Legal Entities (14-digit CNPJ), discarding all natural-person CPF rows.
//! - Cross-references sanctioned entities against PNCP `contractors` and `public_facilities` (`osc`),
//!   preserving exact 14-digit `cgu_sanctioned` while recording `cnpj_root_8` exposure separately.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{
    ProvenanceMeta, upsert_data_provenance_db, upsert_data_provenance_with_meta_db,
};
use chrono::{Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::csv::{
    decode_latin1_or_utf8, detect_csv_delimiter, digits_only, normalize_header_key,
    parse_delimited_line,
};
use crate::common::hash::{hash_multiple_files, sha256_hex};
use crate::common::http::{
    build_http_client, get_bytes_with_retry, source_cache_dir, stream_download_to_cache,
};
use crate::common::{merge_json_objects, normalize_iso_date, parse_decimal_to_cents};

const CGU_PORTAL_BASE: &str = "https://portaldatransparencia.gov.br/download-de-dados";
pub(crate) const CGU_SANCTIONS_CACHE_TTL_SECS: u64 = 24 * 3600;

pub(crate) fn is_cgu_cache_fresh(path: &Path, min_bytes: u64, ttl_secs: u64) -> bool {
    let Ok(meta) = path.metadata() else {
        return false;
    };
    if !meta.is_file() || meta.len() <= min_bytes {
        return false;
    }
    meta.modified()
        .ok()
        .and_then(|m| m.elapsed().ok())
        .is_some_and(|age| age.as_secs() < ttl_secs)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CguSanctionRecord {
    pub registry: String, // "CEIS" | "CNEP" | "CEPIM"
    pub cnpj: String,
    pub entity_name: String,
    pub sanction_code: String,
    pub category: String,
    pub start_date: Option<String>,
    pub end_date: Option<String>,
    pub sanctioning_organ: Option<String>,
    pub uf: Option<String>,
    pub fine_cents: Option<i64>,
    #[serde(default)]
    pub situacao: Option<String>,
    #[serde(default)]
    pub observacoes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CguSanctionsSyncReport {
    pub ceis_pj_records: usize,
    pub cnep_pj_records: usize,
    pub cepim_records: usize,
    #[serde(default)]
    pub ceaf_expulsions_total: usize,
    pub unique_sanctioned_cnpjs: usize,
    pub matched_contractors: usize,
    pub matched_osc_facilities: usize,
    pub territories_flagged: usize,
    pub payload_sha256: Option<String>,
    pub source_url: String,
}

#[derive(Debug, Clone, Default)]
pub struct CguCeafSummary {
    pub total: usize,
    pub federal_total: usize,
    pub by_uf: HashMap<String, usize>,
    pub by_sphere: HashMap<String, usize>,
    pub by_organ: HashMap<String, usize>,
}

fn parse_brl_cents_opt(raw: Option<&str>) -> Option<i64> {
    let s = raw?.trim();
    if s.is_empty() {
        return None;
    }
    let cents = parse_decimal_to_cents(s)?;
    (cents >= 0).then(|| i64::try_from(cents).unwrap_or(i64::MAX))
}

/// Classifica vigência de uma sanção CGU (`"active" | "expired" | "suspended"`) a partir de
/// texto de suspensão judicial/situação e comparação `end_date < today_ymd`.
pub(crate) fn classify_cgu_sanction_status(
    rec: &CguSanctionRecord,
    today_ymd: &str,
) -> &'static str {
    let text = [
        rec.situacao.as_deref().unwrap_or(""),
        rec.observacoes.as_deref().unwrap_or(""),
        rec.category.as_str(),
    ]
    .join(" ");
    let up = normalize_pt_ascii(&text).to_ascii_uppercase();
    if up.contains("SUSPENS")
        || up.contains("LIMINAR")
        || up.contains("SUB JUDICE")
        || up.contains("DECISAO JUDICIAL")
        || up.contains("REVOGAD")
        || up.contains("ANULAD")
        || up.contains("CANCELAD")
    {
        return "suspended";
    }
    if up.contains("CUMPRID")
        || up.contains("EXPIRAD")
        || up.contains("VENCID")
        || up.contains("ENCERRAD")
        || up.contains("EXTINT")
        || up.contains("BAIXAD")
    {
        return "expired";
    }
    if let Some(end_ymd) = rec.end_date.as_deref().and_then(normalize_iso_date)
        && end_ymd.as_str() < today_ymd
    {
        return "expired";
    }
    "active"
}

/// Extrai datas `YYYYMMDD` anunciadas em `arquivos.push({"ano":"2026","mes":"12","dia":"04",...})`
/// na página oficial de downloads da CGU.
pub(crate) fn extract_latest_cgu_date_yyyymmdd(html: &str) -> Option<String> {
    let mut candidates: Vec<String> = Vec::new();
    let mut pos = 0;
    while let Some(rel) = html[pos..].find("\"ano\"") {
        let start = pos + rel;
        let window_end = (start + 220).min(html.len());
        let snippet = &html[start..window_end];
        let extract_field = |key: &str| -> Option<String> {
            let kpat = format!("\"{key}\"");
            let kidx = snippet.find(&kpat)?;
            let after = &snippet[kidx + kpat.len()..];
            let q1 = after.find('"')?;
            let rest = &after[q1 + 1..];
            let q2 = rest.find('"')?;
            let val: String = rest[..q2].chars().filter(|c| c.is_ascii_digit()).collect();
            (!val.is_empty()).then_some(val)
        };
        if let (Some(ano), Some(mes), Some(dia)) = (
            extract_field("ano"),
            extract_field("mes"),
            extract_field("dia"),
        ) && ano.len() == 4
            && mes.len() <= 2
            && dia.len() <= 2
        {
            candidates.push(format!("{ano}{:0>2}{:0>2}", mes, dia));
        }
        pos = start + 5;
    }
    candidates.into_iter().max()
}

/// Faz o parsing de CSV do CEIS/CNEP (filtrando estritamente `TIPO DE PESSOA == "J"`).
pub(crate) fn parse_cgu_ceis_cnep_csv(raw_bytes: &[u8], registry: &str) -> Vec<CguSanctionRecord> {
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
    let find_col = |names: &[&str]| names.iter().find_map(|&n| headers.get(n).copied());

    let i_tipo = find_col(&["tipo_de_pessoa", "tipo_pessoa"]);
    let i_doc = find_col(&["cpf_ou_cnpj_do_sancionado", "cnpj", "cpf_cnpj"]);
    let i_nome = find_col(&["nome_do_sancionado", "razao_social", "nome"]);
    let i_cod = find_col(&["codigo_da_sancao", "codigo_sancao"]);
    let i_cat = find_col(&["categoria_da_sancao", "tipo_de_sancao", "categoria"]);
    let i_ini = find_col(&["data_inicio_sancao", "data_inicio_da_sancao"]);
    let i_fim = find_col(&["data_final_sancao", "data_fim_sancao"]);
    let i_org = find_col(&["orgao_sancionador"]);
    let i_uf = find_col(&["uf_orgao_sancionador", "uf"]);
    let i_multa = find_col(&["valor_da_multa", "valor_multa"]);
    let i_sit = find_col(&["situacao", "situacao_da_sancao", "situacao_sancao", "status"]);
    let i_obs = find_col(&[
        "observacoes",
        "observacao",
        "decisao_judicial",
        "justificativa_decisao_judicial",
    ]);

    let mut out = Vec::new();
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let cols = parse_delimited_line(line, delim);
        let get = |idx: Option<usize>| -> Option<String> {
            idx.and_then(|i| cols.get(i))
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        };
        // Zero-PII: rejeita Pessoa Física (CPF)
        let tipo = get(i_tipo).unwrap_or_default().to_uppercase();
        if tipo != "J" && !tipo.starts_with("JUR") {
            continue;
        }
        let cnpj = digits_only(&get(i_doc).unwrap_or_default());
        if cnpj.len() != 14 {
            continue;
        }
        let entity_name = get(i_nome).unwrap_or_else(|| format!("CNPJ {cnpj}"));
        let sanction_code = get(i_cod).unwrap_or_else(|| format!("{registry}-{cnpj}"));
        let category = get(i_cat).unwrap_or_else(|| String::from(registry));
        out.push(CguSanctionRecord {
            registry: String::from(registry),
            cnpj,
            entity_name,
            sanction_code,
            category,
            start_date: get(i_ini).and_then(|s| normalize_iso_date(&s)),
            end_date: get(i_fim).and_then(|s| normalize_iso_date(&s)),
            sanctioning_organ: get(i_org),
            uf: get(i_uf).map(|u| u.to_uppercase()),
            fine_cents: parse_brl_cents_opt(get(i_multa).as_deref()),
            situacao: get(i_sit),
            observacoes: get(i_obs),
        });
    }
    out
}

/// Faz o parsing agregado Zero-PII do CSV do CEAF (Expulsões de Servidores Federais).
/// Descarta integralmente nomes e CPFs de pessoas físicas, retendo apenas totais por UF e esfera.
pub(crate) fn parse_cgu_ceaf_csv_aggregated(raw_bytes: &[u8]) -> CguCeafSummary {
    let text = decode_latin1_or_utf8(raw_bytes);
    let mut lines = text.lines();
    let Some(header) = lines.next() else {
        return CguCeafSummary::default();
    };
    let delim = detect_csv_delimiter(header);
    let headers: HashMap<String, usize> = parse_delimited_line(header, delim)
        .into_iter()
        .enumerate()
        .map(|(i, h)| (normalize_header_key(&h), i))
        .collect();
    let find_col = |names: &[&str]| names.iter().find_map(|&n| headers.get(n).copied());

    let i_uf = find_col(&["uf_orgao_sancionador", "uf"]);
    let i_esf = find_col(&["esfera_orgao_sancionador", "esfera"]);
    let i_org = find_col(&["orgao_sancionador", "orgao_de_lotacao"]);
    let i_cat = find_col(&["categoria_da_sancao", "tipo_de_sancao", "cadastro"]);

    let mut summary = CguCeafSummary::default();
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let cols = parse_delimited_line(line, delim);
        let get = |idx_opt: Option<usize>| -> String {
            idx_opt
                .and_then(|i| cols.get(i))
                .map(|s| s.trim().to_ascii_uppercase())
                .unwrap_or_default()
        };
        let cat = get(i_cat);
        let uf = get(i_uf);
        let esf = get(i_esf);
        let org = get(i_org);
        if cat.is_empty() && uf.is_empty() && esf.is_empty() && org.is_empty() {
            continue;
        }
        summary.total += 1;
        if esf.contains("FEDERAL") || esf == "F" {
            summary.federal_total += 1;
        }
        if !esf.is_empty() {
            *summary.by_sphere.entry(esf).or_insert(0) += 1;
        }
        if !org.is_empty() {
            *summary.by_organ.entry(org).or_insert(0) += 1;
        }
        if uf.len() == 2 && uf.bytes().all(|b| b.is_ascii_alphabetic()) {
            *summary.by_uf.entry(uf).or_insert(0) += 1;
        }
    }
    summary
}

pub fn persist_cgu_ceaf_summary_db(
    db: &CivicSqlDb,
    summary: &CguCeafSummary,
    payload_sha256: &str,
    source_url: &str,
) -> StoreResult<usize> {
    let now = utc_now_iso();
    let ref_year = now
        .get(..4)
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(2026);
    let ref_year_str = ref_year.to_string();
    let known_terrs: HashSet<String> = db
        .query_rows("SELECT id FROM territories WHERE level IN ('country', 'state')", &[])?
        .into_iter()
        .filter_map(|r| r.get_string(0).ok())
        .collect();

    let mut top_organs: Vec<(&String, &usize)> = summary.by_organ.iter().collect();
    top_organs.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    let top_organs_str: String = top_organs
        .into_iter()
        .take(5)
        .map(|(o, c)| format!("{o}:{c}"))
        .collect::<Vec<_>>()
        .join(", ");

    let ind_sql = "INSERT INTO territory_indicators (
            territory_id, metric_key, metric_value_x10000, unit, reference_year,
            source_name, source_url, updated_at
         ) VALUES (?1, ?2, ?3, 'expulsoes', ?4, 'CGU / Portal da Transparência — CEAF (Zero-PII Agregado)', ?5, ?6)
         ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
            metric_value_x10000 = excluded.metric_value_x10000,
            updated_at = excluded.updated_at";

    let mut ufs_touched = 0_usize;
    db.in_transaction(|tx| {
        if known_terrs.contains("br") {
            for (k, v) in [
                ("cgu_ceaf_expulsoes_total", summary.total),
                ("cgu_ceaf_expulsoes_federal_total", summary.federal_total),
            ] {
                if let Some(scaled) = crate::common::checked_scale_metric_x10000(v as f64) {
                    tx.execute(
                        ind_sql,
                        &[
                            SqlParam::from("br"),
                            SqlParam::from(k),
                            SqlParam::Int(scaled),
                            SqlParam::Int(ref_year),
                            SqlParam::from(source_url),
                            SqlParam::from(&now),
                        ],
                    )?;
                }
            }
            let detail = if top_organs_str.is_empty() {
                format!(
                    "{} expulsões agregadas por UF/órgão/esfera no CEAF (zero PII: nomes e CPFs descartados).",
                    summary.total
                )
            } else {
                format!(
                    "{} expulsões agregadas por UF/órgão/esfera no CEAF (zero PII: nomes e CPFs descartados; principais órgãos: {top_organs_str}).",
                    summary.total
                )
            };
            let br_meta = ProvenanceMeta {
                source_total_records: Some(summary.total as i64),
                is_truncated: false,
                reference_period: Some(&ref_year_str),
                is_provisional: false,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                "br",
                "A",
                "cgu_ceaf_expulsoes",
                "CGU / Portal da Transparência — CEAF (Expulsões Agregadas Zero-PII)",
                if summary.total > 0 { "ingested" } else { "measured_zero" },
                Some(ref_year),
                summary.total as i64,
                Some(source_url),
                Some(payload_sha256),
                &detail,
                &now,
                &br_meta,
            )?;
        }
        for (uf, &cnt) in &summary.by_uf {
            let tid = format!("br-{}", uf.to_ascii_lowercase());
            if !known_terrs.contains(&tid) {
                continue;
            }
            ufs_touched += 1;
            if let Some(scaled) = crate::common::checked_scale_metric_x10000(cnt as f64) {
                tx.execute(
                    ind_sql,
                    &[
                        SqlParam::from(&tid),
                        SqlParam::from("cgu_ceaf_expulsoes_uf_total"),
                        SqlParam::Int(scaled),
                        SqlParam::Int(ref_year),
                        SqlParam::from(source_url),
                        SqlParam::from(&now),
                    ],
                )?;
            }
            let uf_meta = ProvenanceMeta {
                source_total_records: Some(cnt as i64),
                is_truncated: false,
                reference_period: Some(&ref_year_str),
                is_provisional: false,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                &tid,
                "A",
                "cgu_ceaf_expulsoes",
                "CGU / Portal da Transparência — CEAF (Expulsões Agregadas Zero-PII)",
                "ingested",
                Some(ref_year),
                cnt as i64,
                Some(source_url),
                Some(payload_sha256),
                &format!("{cnt} expulsões no CEAF vinculadas a órgãos sancionadores em {uf} (zero PII)."),
                &now,
                &uf_meta,
            )?;
        }
        Ok(())
    })?;
    Ok(ufs_touched)
}

/// Faz o parsing de CSV do CEPIM (entidades privadas sem fins lucrativos impedidas).
pub(crate) fn parse_cgu_cepim_csv(raw_bytes: &[u8]) -> Vec<CguSanctionRecord> {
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
    let find_col = |names: &[&str]| names.iter().find_map(|&n| headers.get(n).copied());

    let i_cnpj = find_col(&["cnpj_entidade", "cnpj", "cnpj_da_entidade"]);
    let i_nome = find_col(&["nome_entidade", "entidade", "nome"]);
    let i_conv = find_col(&["numero_convenio", "convenio"]);
    let i_org = find_col(&["orgao_concedente", "orgao"]);
    let i_mot = find_col(&["motivo_do_impedimento", "motivo"]);

    let mut out = Vec::new();
    for (idx, line) in lines.enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let cols = parse_delimited_line(line, delim);
        let get = |idx_opt: Option<usize>| -> Option<String> {
            idx_opt
                .and_then(|i| cols.get(i))
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        };
        let cnpj = digits_only(&get(i_cnpj).unwrap_or_default());
        if cnpj.len() != 14 {
            continue;
        }
        let entity_name = get(i_nome).unwrap_or_else(|| format!("Entidade {cnpj}"));
        let conv = get(i_conv).unwrap_or_else(|| format!("CEPIM-{}", idx + 1));
        out.push(CguSanctionRecord {
            registry: String::from("CEPIM"),
            cnpj,
            entity_name,
            sanction_code: conv,
            category: get(i_mot).unwrap_or_else(|| String::from("Impedimento CEPIM")),
            start_date: None,
            end_date: None,
            sanctioning_organ: get(i_org),
            uf: None,
            fine_cents: None,
            situacao: None,
            observacoes: None,
        });
    }
    out
}

fn read_all_csvs_from_zip(zip_path: &Path) -> StoreResult<Vec<Vec<u8>>> {
    let f = File::open(zip_path)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao abrir {}: {e}", zip_path.display())))?;
    let mut archive = crate::common::zip::open_zip_archive(f, &format!("CGU {}", zip_path.display()))?;
    if archive.is_empty() {
        return Err(StoreError::BadRequest(format!("ZIP vazio: {}", zip_path.display())));
    }
    let mut csvs = Vec::new();
    for idx in 0..archive.len() {
        let mut entry = archive
            .by_index(idx)
            .map_err(|e| StoreError::BadRequest(format!("Erro entrada ZIP CGU: {e}")))?;
        let name = entry
            .name()
            .map_err(|e| StoreError::BadRequest(format!("Nome de entrada ZIP CGU inválido: {e}")))?
            .into_owned();
        if entry.is_dir() || name.starts_with("__MACOSX/") {
            continue;
        }
        if !name.to_ascii_lowercase().ends_with(".csv") {
            continue;
        }
        let mut buf = Vec::new();
        entry
            .read_to_end(&mut buf)
            .map_err(|e| StoreError::BadRequest(format!("Erro leitura CSV CGU ({name}): {e}")))?;
        csvs.push(buf);
    }
    if csvs.is_empty() {
        return Err(StoreError::BadRequest(format!(
            "Nenhum arquivo .csv encontrado em {}",
            zip_path.display()
        )));
    }
    Ok(csvs)
}

fn json_flag_is_true(meta_json: &str, key: &str) -> bool {
    serde_json::from_str::<Value>(meta_json)
        .ok()
        .and_then(|v| v.get(key).and_then(Value::as_bool))
        .unwrap_or(false)
}

async fn download_cgu_registry_zip(
    client: &reqwest::Client,
    registry_slug: &str,
    dest_path: &Path,
) -> StoreResult<(String, String)> {
    let page_url = format!("{CGU_PORTAL_BASE}/{registry_slug}");
    let mut candidate_urls = Vec::new();
    if let Ok((status, html_bytes)) = get_bytes_with_retry(client, &page_url, &[], 1).await
        && (200..300).contains(&status)
    {
        let html = String::from_utf8_lossy(&html_bytes);
        if let Some(ymd) = extract_latest_cgu_date_yyyymmdd(&html) {
            candidate_urls.push(format!("{CGU_PORTAL_BASE}/{registry_slug}/{ymd}"));
        }
    }
    let today = Utc::now().date_naive();
    for back in 0..=4_i64 {
        let d = (today - ChronoDuration::days(back)).format("%Y%m%d").to_string();
        let u = format!("{CGU_PORTAL_BASE}/{registry_slug}/{d}");
        if !candidate_urls.contains(&u) {
            candidate_urls.push(u);
        }
    }
    let refs: Vec<&str> = candidate_urls.iter().map(String::as_str).collect();
    stream_download_to_cache(client, &refs, dest_path)
        .await
        .map_err(|e| StoreError::BadRequest(format!("Falha download CGU {registry_slug}: {e}")))
}

fn build_cgu_sanction_overlay(
    hits: &[&CguSanctionRecord],
    today_ymd: &str,
    payload_sha256: Option<&str>,
    now: &str,
) -> (bool, String) {
    let mut classified: Vec<(&CguSanctionRecord, &'static str)> = hits
        .iter()
        .map(|&h| (h, classify_cgu_sanction_status(h, today_ymd)))
        .collect();
    // Preserva histórico tipado completo, ordenando vigentes primeiro.
    classified.sort_by_key(|(_, st)| match *st {
        "active" => 0_u8,
        "suspended" => 1_u8,
        _ => 2_u8,
    });

    let mut active_count = 0_usize;
    let mut expired_count = 0_usize;
    let mut suspended_count = 0_usize;
    let sanctions_json: Vec<Value> = classified
        .iter()
        .map(|(h, st)| {
            match *st {
                "active" => active_count += 1,
                "suspended" => suspended_count += 1,
                _ => expired_count += 1,
            }
            json!({
                "registry": h.registry,
                "code": h.sanction_code,
                "category": h.category,
                "status": *st,
                "active": *st == "active",
                "start_date": h.start_date,
                "end_date": h.end_date,
                "organ": h.sanctioning_organ,
                "uf": h.uf,
                "fine_cents": h.fine_cents,
                "situacao": h.situacao,
            })
        })
        .collect();

    let has_active = active_count > 0;
    let mut obj = serde_json::Map::new();
    obj.insert(String::from("cgu_sanctioned"), json!(has_active));
    obj.insert(String::from("has_active_sanction"), json!(has_active));
    obj.insert(String::from("cgu_sanctions_count"), json!(hits.len()));
    obj.insert(String::from("cgu_active_sanctions_count"), json!(active_count));
    obj.insert(String::from("cgu_expired_sanctions_count"), json!(expired_count));
    obj.insert(String::from("cgu_suspended_sanctions_count"), json!(suspended_count));
    obj.insert(String::from("cgu_sanctions"), Value::Array(sanctions_json));
    if let Some(sha) = payload_sha256 {
        obj.insert(String::from("cgu_payload_sha256"), json!(sha));
    }
    obj.insert(String::from("cgu_checked_at"), json!(now));
    (has_active, Value::Object(obj).to_string())
}

fn cnpj_root8(cnpj_digits: &str) -> Option<&str> {
    (cnpj_digits.len() == 14).then(|| &cnpj_digits[..8])
}

fn build_cgu_root8_exposure_value(
    own_cnpj_14: &str,
    root8: &str,
    root_hits: Option<&Vec<&CguSanctionRecord>>,
    today_ymd: &str,
    now: &str,
) -> (bool, Value) {
    let mut sibling_cnpjs: BTreeSet<&str> = BTreeSet::new();
    let mut registries: BTreeSet<&str> = BTreeSet::new();
    let mut active_hits_count = 0_usize;
    if let Some(hits) = root_hits {
        for &rec in hits {
            if rec.cnpj != own_cnpj_14 && classify_cgu_sanction_status(rec, today_ymd) == "active" {
                active_hits_count += 1;
                sibling_cnpjs.insert(rec.cnpj.as_str());
                registries.insert(rec.registry.as_str());
            }
        }
    }
    let exposed = active_hits_count > 0;
    let val = json!({
        "exposed": exposed,
        "root8": root8,
        "active_hits_count": active_hits_count,
        "sibling_cnpjs_count": sibling_cnpjs.len(),
        "registries": registries.into_iter().collect::<Vec<_>>(),
        "checked_at": now,
    });
    (exposed, val)
}

fn json_root8_exposure_is_true(raw_json: &str) -> bool {
    serde_json::from_str::<Value>(raw_json)
        .ok()
        .and_then(|v| {
            v.get("cgu_group_root8_exposure")
                .and_then(|g| g.get("exposed"))
                .and_then(Value::as_bool)
        })
        .unwrap_or(false)
}

pub fn persist_cgu_sanctions_db(
    db: &CivicSqlDb,
    records: &[CguSanctionRecord],
    payload_sha256: &str,
    source_url: &str,
) -> StoreResult<CguSanctionsSyncReport> {
    let today_ymd = Utc::now().format("%Y-%m-%d").to_string();
    persist_cgu_sanctions_as_of_db(db, records, payload_sha256, source_url, &today_ymd)
}

pub fn persist_cgu_sanctions_as_of_db(
    db: &CivicSqlDb,
    records: &[CguSanctionRecord],
    payload_sha256: &str,
    source_url: &str,
    today_ymd: &str,
) -> StoreResult<CguSanctionsSyncReport> {
    let mut ceis_cnt = 0_usize;
    let mut cnep_cnt = 0_usize;
    let mut cepim_cnt = 0_usize;
    let mut by_cnpj: HashMap<String, Vec<&CguSanctionRecord>> = HashMap::new();
    let mut by_root8: HashMap<String, Vec<&CguSanctionRecord>> = HashMap::new();

    for rec in records {
        match rec.registry.as_str() {
            "CEIS" => ceis_cnt += 1,
            "CNEP" => cnep_cnt += 1,
            "CEPIM" => cepim_cnt += 1,
            _ => {}
        }
        by_cnpj.entry(rec.cnpj.clone()).or_default().push(rec);
        if let Some(r8) = cnpj_root8(&rec.cnpj) {
            by_root8.entry(r8.to_owned()).or_default().push(rec);
        }
    }

    let now = utc_now_iso();
    let contractors: Vec<(String, String, String)> = db
        .query_rows(
            "SELECT id, cnpj, COALESCE(metadata_json, '{}') FROM contractors",
            &[],
        )?
        .into_iter()
        .map(|r| Ok((r.get_string(0)?, r.get_string(1)?, r.get_string(2)?)))
        .collect::<StoreResult<Vec<_>>>()?;

    let osc_facilities: Vec<(String, String, String, String)> = db
        .query_rows(
            "SELECT id, territory_id, COALESCE(external_id, ''), COALESCE(metadata_json, '{}')
             FROM public_facilities WHERE facility_type = 'osc'",
            &[],
        )?
        .into_iter()
        .map(|r| {
            Ok((
                r.get_string(0)?,
                r.get_string(1)?,
                r.get_string(2)?,
                r.get_string(3)?,
            ))
        })
        .collect::<StoreResult<Vec<_>>>()?;

    let contract_terrs: Vec<(String, String)> = db
        .query_rows(
            "SELECT DISTINCT pc.contractor_id, pc.territory_id
             FROM public_contracts pc",
            &[],
        )?
        .into_iter()
        .map(|r| Ok((r.get_string(0)?, r.get_string(1)?)))
        .collect::<StoreResult<Vec<_>>>()?;

    let mut terrs_by_contractor: HashMap<String, Vec<String>> = HashMap::new();
    let mut active_contract_terrs: BTreeSet<String> = BTreeSet::new();
    for (cid, tid) in contract_terrs {
        active_contract_terrs.insert(tid.clone());
        terrs_by_contractor.entry(cid).or_default().push(tid);
    }

    let mut matched_contractors = 0_usize;
    let mut matched_osc_facilities = 0_usize;
    let mut sanctioned_count_by_terr: HashMap<String, HashSet<String>> = HashMap::new();

    db.in_transaction(|tx| {
        let clear_overlay = json!({
            "cgu_sanctioned": false,
            "has_active_sanction": false,
            "cgu_sanctions_count": 0,
            "cgu_active_sanctions_count": 0,
            "cgu_expired_sanctions_count": 0,
            "cgu_suspended_sanctions_count": 0,
            "cgu_sanctions": [],
            "cgu_payload_sha256": payload_sha256,
            "cgu_checked_at": &now,
        })
        .to_string();

        for (cid, cnpj_raw, existing_meta) in &contractors {
            let cnpj_14 = digits_only(cnpj_raw);
            let root8_overlay = cnpj_root8(&cnpj_14).and_then(|r8| {
                let (exposed, val) = build_cgu_root8_exposure_value(
                    &cnpj_14,
                    r8,
                    by_root8.get(r8),
                    today_ymd,
                    &now,
                );
                if exposed || json_root8_exposure_is_true(existing_meta) {
                    Some(json!({ "cgu_group_root8_exposure": val }).to_string())
                } else {
                    None
                }
            });

            if let Some(hits) = by_cnpj.get(&cnpj_14) {
                matched_contractors += 1;
                let (has_active, overlay) =
                    build_cgu_sanction_overlay(hits, today_ymd, Some(payload_sha256), &now);
                let mut merged = merge_json_objects(existing_meta, &overlay);
                if let Some(ref r8_ov) = root8_overlay {
                    merged = merge_json_objects(&merged, r8_ov);
                }
                tx.execute(
                    "UPDATE contractors SET metadata_json = ?1 WHERE id = ?2",
                    &[SqlParam::from(merged), SqlParam::from(cid)],
                )?;
                if has_active
                    && let Some(tids) = terrs_by_contractor.get(cid)
                {
                    for tid in tids {
                        sanctioned_count_by_terr
                            .entry(tid.clone())
                            .or_default()
                            .insert(cid.clone());
                    }
                }
            } else if json_flag_is_true(existing_meta, "cgu_sanctioned")
                || json_flag_is_true(existing_meta, "has_active_sanction")
            {
                let mut cleared = merge_json_objects(existing_meta, &clear_overlay);
                if let Some(ref r8_ov) = root8_overlay {
                    cleared = merge_json_objects(&cleared, r8_ov);
                }
                tx.execute(
                    "UPDATE contractors SET metadata_json = ?1 WHERE id = ?2",
                    &[SqlParam::from(cleared), SqlParam::from(cid)],
                )?;
            } else if let Some(ref r8_ov) = root8_overlay {
                let merged = merge_json_objects(existing_meta, r8_ov);
                tx.execute(
                    "UPDATE contractors SET metadata_json = ?1 WHERE id = ?2",
                    &[SqlParam::from(merged), SqlParam::from(cid)],
                )?;
            }
        }

        for (fid, tid, ext_id, existing_meta) in &osc_facilities {
            let cnpj_14 = digits_only(ext_id);
            if cnpj_14.len() == 14
                && let Some(hits) = by_cnpj.get(&cnpj_14)
            {
                matched_osc_facilities += 1;
                let (has_active, overlay) =
                    build_cgu_sanction_overlay(hits, today_ymd, None, &now);
                let merged = merge_json_objects(existing_meta, &overlay);
                tx.execute(
                    "UPDATE public_facilities SET metadata_json = ?1 WHERE id = ?2",
                    &[SqlParam::from(merged), SqlParam::from(fid)],
                )?;
                if has_active {
                    sanctioned_count_by_terr
                        .entry(tid.clone())
                        .or_default()
                        .insert(fid.clone());
                }
            } else if json_flag_is_true(existing_meta, "cgu_sanctioned")
                || json_flag_is_true(existing_meta, "has_active_sanction")
            {
                let cleared = merge_json_objects(existing_meta, &clear_overlay);
                tx.execute(
                    "UPDATE public_facilities SET metadata_json = ?1 WHERE id = ?2",
                    &[SqlParam::from(cleared), SqlParam::from(fid)],
                )?;
            }
        }

        let ref_year = today_ymd
            .get(..4)
            .and_then(|s| s.parse::<i64>().ok())
            .or_else(|| now.get(..4).and_then(|s| s.parse::<i64>().ok()))
            .unwrap_or(2026);
        let ind_sql = "INSERT INTO territory_indicators (
                territory_id, metric_key, metric_value_x10000, unit, reference_year,
                source_name, source_url, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, 'CGU / Portal da Transparência — CEIS/CNEP/CEPIM', ?6, ?7)
             ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
                metric_value_x10000 = excluded.metric_value_x10000,
                updated_at = excluded.updated_at";

        for (key, val) in [
            ("cgu_ceis_pj_total", ceis_cnt as f64),
            ("cgu_cnep_pj_total", cnep_cnt as f64),
            ("cgu_cepim_total", cepim_cnt as f64),
        ] {
            if let Some(scaled) = crate::common::checked_scale_metric_x10000(val) {
                tx.execute(
                    ind_sql,
                    &[
                        SqlParam::from("br"),
                        SqlParam::from(key),
                        SqlParam::Int(scaled),
                        SqlParam::from("entidades"),
                        SqlParam::Int(ref_year),
                        SqlParam::from(source_url),
                        SqlParam::from(&now),
                    ],
                )?;
            }
        }

        upsert_data_provenance_db(
            tx,
            "br",
            "A",
            "cgu_ceis_cnep_cepim",
            "CGU / Portal da Transparência — CEIS, CNEP e CEPIM (PJ Antifraude)",
            "ingested",
            Some(ref_year),
            records.len() as i64,
            Some(source_url),
            Some(payload_sha256),
            &format!(
                "CEIS PJ={ceis_cnt}, CNEP PJ={cnep_cnt}, CEPIM={cepim_cnt}; contratadas cruzadas={matched_contractors}, OSCs cruzadas={matched_osc_facilities}."
            ),
            &now,
        )?;

        let mut all_checked_terrs: BTreeSet<String> = active_contract_terrs;
        for tid in sanctioned_count_by_terr.keys() {
            all_checked_terrs.insert(tid.clone());
        }
        for tid in &all_checked_terrs {
            let hits = sanctioned_count_by_terr.get(tid).map_or(0, HashSet::len);
            if let Some(scaled) = crate::common::checked_scale_metric_x10000(hits as f64) {
                tx.execute(
                    ind_sql,
                    &[
                        SqlParam::from(tid),
                        SqlParam::from("contratadas_sancionadas_cgu_count"),
                        SqlParam::Int(scaled),
                        SqlParam::from("entidades"),
                        SqlParam::Int(ref_year),
                        SqlParam::from(source_url),
                        SqlParam::from(&now),
                    ],
                )?;
            }
            let status = if hits > 0 { "ingested" } else { "measured_zero" };
            upsert_data_provenance_db(
                tx,
                tid,
                "A",
                "cgu_ceis_cnep_cepim",
                "CGU / Portal da Transparência — CEIS, CNEP e CEPIM (PJ Antifraude)",
                status,
                Some(ref_year),
                hits as i64,
                Some(source_url),
                Some(payload_sha256),
                &format!("{hits} entidades contratadas/OSCs com registro ativo no CEIS/CNEP/CEPIM."),
                &now,
            )?;
        }

        Ok(())
    })?;

    Ok(CguSanctionsSyncReport {
        ceis_pj_records: ceis_cnt,
        cnep_pj_records: cnep_cnt,
        cepim_records: cepim_cnt,
        ceaf_expulsions_total: 0,
        unique_sanctioned_cnpjs: by_cnpj.len(),
        matched_contractors,
        matched_osc_facilities,
        territories_flagged: sanctioned_count_by_terr.len(),
        payload_sha256: Some(payload_sha256.to_owned()),
        source_url: source_url.to_owned(),
    })
}

/// Sincroniza CEIS, CNEP, CEPIM e CEAF (CGU Portal da Transparência) com cache em `data/raw/cgu_sancoes/`
/// respeitando TTL explícito (sem cache eterno).
pub async fn sync_cgu_sancoes_db(
    db: &CivicSqlDb,
    raw_cache_dir: &Path,
    online: bool,
) -> StoreResult<CguSanctionsSyncReport> {
    sync_cgu_sancoes_with_ttl_db(db, raw_cache_dir, online, CGU_SANCTIONS_CACHE_TTL_SECS).await
}

pub(crate) async fn sync_cgu_sancoes_with_ttl_db(
    db: &CivicSqlDb,
    raw_cache_dir: &Path,
    online: bool,
    cache_ttl_secs: u64,
) -> StoreResult<CguSanctionsSyncReport> {
    db.init_schema()?;
    let cache_dir = source_cache_dir(raw_cache_dir, "cgu_sancoes");
    std::fs::create_dir_all(&cache_dir)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao criar cache CGU Sanções: {e}")))?;

    let specs = [
        ("ceis", "ceis.zip"),
        ("cnep", "cnep.zip"),
        ("cepim", "cepim.zip"),
    ];
    let client = if online {
        Some(
            build_http_client(60)
                .map_err(|e| StoreError::BadRequest(format!("Erro cliente HTTP CGU: {e}")))?,
        )
    } else {
        None
    };

    let mut zip_paths: Vec<PathBuf> = Vec::new();
    for (slug, fname) in specs {
        let dest = cache_dir.join(fname);
        let has_fresh = is_cgu_cache_fresh(&dest, 22, cache_ttl_secs);
        if !has_fresh {
            let Some(ref cli) = client else {
                return Err(StoreError::BadRequest(format!(
                    "Modo offline sem dump CGU válido dentro do TTL ({cache_ttl_secs}s) em {}",
                    dest.display()
                )));
            };
            let staging = cache_dir.join(format!("{fname}.staging"));
            download_cgu_registry_zip(cli, slug, &staging).await?;
            std::fs::rename(&staging, &dest).map_err(|e| {
                StoreError::BadRequest(format!("Falha ao promover dump CGU {fname}: {e}"))
            })?;
        }
        zip_paths.push(dest);
    }

    let combined_hash = hash_multiple_files(&zip_paths)
        .unwrap_or_else(|_| sha256_hex(b"cgu_sancoes"));

    let mut ceis_records = Vec::new();
    for buf in read_all_csvs_from_zip(&zip_paths[0])? {
        ceis_records.extend(parse_cgu_ceis_cnep_csv(&buf, "CEIS"));
    }
    let mut cnep_records = Vec::new();
    for buf in read_all_csvs_from_zip(&zip_paths[1])? {
        cnep_records.extend(parse_cgu_ceis_cnep_csv(&buf, "CNEP"));
    }
    let mut cepim_records = Vec::new();
    for buf in read_all_csvs_from_zip(&zip_paths[2])? {
        cepim_records.extend(parse_cgu_cepim_csv(&buf));
    }

    let ceis_cnt = ceis_records.len();
    let cnep_cnt = cnep_records.len();
    let cepim_cnt = cepim_records.len();

    // Guarda T2: carga nacional incompleta não pode gravar `measured_zero` sobre os municípios.
    let mut rep = if ceis_cnt == 0 || cnep_cnt == 0 || cepim_cnt == 0 {
        let now = utc_now_iso();
        let ref_year = now.get(..4).and_then(|s| s.parse::<i64>().ok()).unwrap_or(2026);
        let source_url = format!("{CGU_PORTAL_BASE}/ceis");
        let meta = ProvenanceMeta {
            source_total_records: Some((ceis_cnt + cnep_cnt + cepim_cnt) as i64),
            is_truncated: true,
            reference_period: None,
            is_provisional: true,
            budget_basis: None,
        };
        db.in_transaction(|tx| {
            upsert_data_provenance_with_meta_db(
                tx,
                "br",
                "A",
                "cgu_ceis_cnep_cepim",
                "CGU / Portal da Transparência — CEIS, CNEP e CEPIM (PJ Antifraude)",
                "source_unavailable",
                Some(ref_year),
                (ceis_cnt + cnep_cnt + cepim_cnt) as i64,
                Some(&source_url),
                Some(&combined_hash),
                &format!(
                    "Dump CGU incompleto/quebrado (CEIS={ceis_cnt}, CNEP={cnep_cnt}, CEPIM={cepim_cnt}): recusado measured_zero."
                ),
                &now,
                &meta,
            )
        })?;
        CguSanctionsSyncReport {
            ceis_pj_records: ceis_cnt,
            cnep_pj_records: cnep_cnt,
            cepim_records: cepim_cnt,
            ceaf_expulsions_total: 0,
            unique_sanctioned_cnpjs: 0,
            matched_contractors: 0,
            matched_osc_facilities: 0,
            territories_flagged: 0,
            payload_sha256: Some(combined_hash.clone()),
            source_url,
        }
    } else {
        let mut records = Vec::with_capacity(ceis_cnt + cnep_cnt + cepim_cnt);
        records.extend(ceis_records);
        records.extend(cnep_records);
        records.extend(cepim_records);
        persist_cgu_sanctions_db(
            db,
            &records,
            &combined_hash,
            &format!("{CGU_PORTAL_BASE}/ceis"),
        )?
    };

    // CEAF (Expulsões de Servidores — Zero-PII agregado por UF/esfera)
    let ceaf_dest = cache_dir.join("ceaf.zip");
    let mut ceaf_ready = is_cgu_cache_fresh(&ceaf_dest, 22, cache_ttl_secs);
    if !ceaf_ready
        && let Some(ref cli) = client
    {
        let ceaf_staging = cache_dir.join("ceaf.zip.staging");
        if download_cgu_registry_zip(cli, "ceaf", &ceaf_staging).await.is_ok()
            && std::fs::rename(&ceaf_staging, &ceaf_dest).is_ok()
        {
            ceaf_ready = true;
        } else {
            let _ = std::fs::remove_file(&ceaf_staging);
        }
    }
    if ceaf_ready
        && let Ok(ceaf_csvs) = read_all_csvs_from_zip(&ceaf_dest)
    {
        let ceaf_sha = crate::common::hash::sha256_file(&ceaf_dest)
            .unwrap_or_else(|_| sha256_hex(&ceaf_csvs[0]));
        let mut ceaf_bytes = Vec::new();
        for (i, buf) in ceaf_csvs.iter().enumerate() {
            if i == 0 {
                ceaf_bytes.extend_from_slice(buf);
            } else {
                // Pula cabeçalho das partições adicionais.
                if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                    ceaf_bytes.extend_from_slice(&buf[pos + 1..]);
                }
            }
        }
        let ceaf_summary = parse_cgu_ceaf_csv_aggregated(&ceaf_bytes);
        let _ = persist_cgu_ceaf_summary_db(
            db,
            &ceaf_summary,
            &ceaf_sha,
            &format!("{CGU_PORTAL_BASE}/ceaf"),
        )?;
        rep.ceaf_expulsions_total = ceaf_summary.total;
    }

    Ok(rep)
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;

    #[test]
    fn filters_out_cpf_and_parses_pj_ceis_cnep_cepim_and_crosses_contractors() {
        let ceis_csv = "\
\"CADASTRO\";\"CÓDIGO DA SANÇÃO\";\"TIPO DE PESSOA\";\"CPF OU CNPJ DO SANCIONADO\";\"NOME DO SANCIONADO\";\"CATEGORIA DA SANÇÃO\";\"DATA INÍCIO SANÇÃO\";\"DATA FINAL SANÇÃO\";\"ÓRGÃO SANCIONADOR\";\"UF ÓRGÃO SANCIONADOR\"
\"CEIS\";\"1001\";\"F\";\"***.123.456-**\";\"PESSOA FISICA OMITIDA\";\"INIDONEIDADE\";\"01/01/2025\";\"01/01/2027\";\"CGU\";\"DF\"
\"CEIS\";\"1002\";\"J\";\"12.345.678/0001-99\";\"CONSTRUTORA TESTE LTDA\";\"IMPEDIMENTO\";\"10/02/2025\";\"10/02/2027\";\"MGI\";\"PE\"
";
        let cnep_csv = "\
\"CADASTRO\";\"CÓDIGO DA SANÇÃO\";\"TIPO DE PESSOA\";\"CPF OU CNPJ DO SANCIONADO\";\"NOME DO SANCIONADO\";\"CATEGORIA DA SANÇÃO\";\"VALOR DA MULTA\";\"DATA INÍCIO SANÇÃO\";\"DATA FINAL SANÇÃO\";\"ÓRGÃO SANCIONADOR\";\"UF ÓRGÃO SANCIONADOR\"
\"CNEP\";\"2001\";\"J\";\"12.345.678/0001-99\";\"CONSTRUTORA TESTE LTDA\";\"MULTA LEI ANTICORRUPCAO\";\"50.000,00\";\"01/03/2025\";\"\";\"CGU\";\"DF\"
";
        let cepim_csv = "\
\"CNPJ ENTIDADE\";\"NOME ENTIDADE\";\"NÚMERO CONVÊNIO\";\"ÓRGÃO CONCEDENTE\";\"MOTIVO DO IMPEDIMENTO\"
\"98.765.432/0001-10\";\"INSTITUTO EXEMPLO\";\"CONV-99\";\"MCID\";\"PRESTACAO DE CONTAS REJEITADA\"
";
        let mut all = parse_cgu_ceis_cnep_csv(ceis_csv.as_bytes(), "CEIS");
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].cnpj, "12345678000199");
        let cnep = parse_cgu_ceis_cnep_csv(cnep_csv.as_bytes(), "CNEP");
        assert_eq!(cnep.len(), 1);
        assert_eq!(cnep[0].fine_cents, Some(5_000_000));
        all.extend(cnep);
        let cepim = parse_cgu_cepim_csv(cepim_csv.as_bytes());
        assert_eq!(cepim.len(), 1);
        all.extend(cepim);

        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', '2026-01-01T00:00:00Z'),
                        ('br-pe-recife', 'br', 'municipality', 'Recife', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO policy_domains (code, popular_label, loa_function_code)
                 VALUES ('educacao', 'Educacao', '12') ON CONFLICT DO NOTHING",
                &[],
            )?;
            tx.execute(
                "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, created_at)
                 VALUES ('pref-recife', 'Prefeitura', 'executive', 'executive_head', 'municipal', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO contractors (id, cnpj, legal_name, source_name, created_at)
                 VALUES ('ctr-1', '12.345.678/0001-99', 'Construtora Teste LTDA', 'PNCP', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO public_contracts (id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code, object_summary, initial_value_cents, start_date, source_name, updated_at)
                 VALUES ('pc-1', 'CT-1', 'ctr-1', 'pref-recife', 'br-pe-recife', 'educacao', 'Obra', 10000, '2026-01-01', 'PNCP', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let sha = sha256_hex(b"fixture");
        let rep = persist_cgu_sanctions_db(&db, &all, &sha, "https://portaldatransparencia.gov.br/download-de-dados/ceis")
            .expect("persist");
        assert_eq!(rep.ceis_pj_records, 1);
        assert_eq!(rep.cnep_pj_records, 1);
        assert_eq!(rep.cepim_records, 1);
        assert_eq!(rep.matched_contractors, 1);
        assert_eq!(rep.territories_flagged, 1);

        let meta: String = db
            .query_opt("SELECT metadata_json FROM contractors WHERE id = 'ctr-1'", &[])
            .expect("q")
            .unwrap()
            .get_string(0)
            .unwrap();
        assert!(meta.contains("\"cgu_sanctioned\":true"));
        assert!(meta.contains("\"cgu_sanctions_count\":2"));
    }

    #[test]
    fn extracts_latest_cgu_date_from_html() {
        let html = r#"
            arquivos.push({"ano":"2026","mes":"12","dia":"03"});
            arquivos.push({"ano":"2026","mes":"12","dia":"04"});
        "#;
        assert_eq!(extract_latest_cgu_date_yyyymmdd(html).as_deref(), Some("20261204"));
    }

    #[test]
    fn parses_ceaf_aggregated_zero_pii_by_uf_and_sphere() {
        let ceaf_csv = "\
\"CADASTRO\";\"CÓDIGO DA SANÇÃO\";\"TIPO DE PESSOA\";\"CPF OU CNPJ DO SANCIONADO\";\"NOME DO SANCIONADO\";\"CATEGORIA DA SANÇÃO\";\"CARGO EFETIVO\";\"ÓRGÃO DE LOTAÇÃO\";\"ÓRGÃO SANCIONADOR\";\"UF ÓRGÃO SANCIONADOR\";\"ESFERA ÓRGÃO SANCIONADOR\"
\"CEAF\";\"9001\";\"F\";\"***.433.393-**\";\"FULANO EXPULSO\";\"DEMISSAO\";\"AUDITOR\";\"MINISTERIO X\";\"CGU\";\"PE\";\"Federal\"
\"CEAF\";\"9002\";\"F\";\"***.999.111-**\";\"BELTRANO EXPULSO\";\"CASSACAO\";\"TECNICO\";\"INSS\";\"MPS\";\"SP\";\"Federal\"
";
        let sum = parse_cgu_ceaf_csv_aggregated(ceaf_csv.as_bytes());
        assert_eq!(sum.total, 2);
        assert_eq!(sum.federal_total, 2);
        assert_eq!(sum.by_uf.get("PE"), Some(&1));
        assert_eq!(sum.by_uf.get("SP"), Some(&1));

        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', '2026-01-01T00:00:00Z'),
                        ('br-pe', 'br', 'state', 'Pernambuco', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let touched = persist_cgu_ceaf_summary_db(&db, &sum, "abc", "https://portaldatransparencia.gov.br/download-de-dados/ceaf")
            .expect("persist ceaf");
        assert_eq!(touched, 1);

        let pe_cnt: i64 = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe' AND metric_key = 'cgu_ceaf_expulsoes_uf_total'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(pe_cnt, 10_000);
    }

    #[test]
    fn cgu_sanctions_classify_active_expired_and_suspended_as_of_today() {
        let ceis_csv = "\
\"CADASTRO\";\"CÓDIGO DA SANÇÃO\";\"TIPO DE PESSOA\";\"CPF OU CNPJ DO SANCIONADO\";\"NOME DO SANCIONADO\";\"CATEGORIA DA SANÇÃO\";\"DATA INÍCIO SANÇÃO\";\"DATA FINAL SANÇÃO\";\"ÓRGÃO SANCIONADOR\";\"UF ÓRGÃO SANCIONADOR\";\"OBSERVAÇÕES\"\n\
\"CEIS\";\"EXP-1\";\"J\";\"11.111.111/0001-11\";\"EMPRESA EXPIRADA\";\"IMPEDIMENTO\";\"01/01/2020\";\"31/12/2023\";\"MGI\";\"PE\";\"\"\n\
\"CEIS\";\"SUSP-1\";\"J\";\"11.111.111/0001-11\";\"EMPRESA EXPIRADA\";\"IMPEDIMENTO\";\"01/01/2025\";\"31/12/2028\";\"MGI\";\"PE\";\"Sanção suspensa por decisão judicial liminar\"\n\
\"CEIS\";\"EXP-2\";\"J\";\"22.222.222/0001-22\";\"EMPRESA MISTA\";\"IMPEDIMENTO\";\"01/01/2021\";\"31/12/2022\";\"CGU\";\"PE\";\"\"\n\
\"CEIS\";\"ACT-1\";\"J\";\"22.222.222/0001-22\";\"EMPRESA MISTA\";\"INIDONEIDADE\";\"01/06/2025\";\"01/06/2028\";\"CGU\";\"PE\";\"\"\n";

        let records = parse_cgu_ceis_cnep_csv(ceis_csv.as_bytes(), "CEIS");
        assert_eq!(records.len(), 4);
        assert_eq!(records[0].end_date.as_deref(), Some("2023-12-31"));

        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', '2026-01-01T00:00:00Z'),
                        ('br-pe-recife', 'br', 'municipality', 'Recife', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO policy_domains (code, popular_label, loa_function_code)
                 VALUES ('educacao', 'Educacao', '12') ON CONFLICT DO NOTHING",
                &[],
            )?;
            tx.execute(
                "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, created_at)
                 VALUES ('pref-recife', 'Prefeitura', 'executive', 'executive_head', 'municipal', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO contractors (id, cnpj, legal_name, source_name, created_at)
                 VALUES ('ctr-inact', '11111111000111', 'Empresa Expirada', 'PNCP', '2026-01-01T00:00:00Z'),
                        ('ctr-mixed', '22222222000122', 'Empresa Mista', 'PNCP', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO public_contracts (id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code, object_summary, initial_value_cents, start_date, source_name, updated_at)
                 VALUES ('pc-inact', 'CT-1', 'ctr-inact', 'pref-recife', 'br-pe-recife', 'educacao', 'Obra 1', 10000, '2026-01-01', 'PNCP', '2026-01-01T00:00:00Z'),
                        ('pc-mixed', 'CT-2', 'ctr-mixed', 'pref-recife', 'br-pe-recife', 'educacao', 'Obra 2', 10000, '2026-01-01', 'PNCP', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let rep = persist_cgu_sanctions_as_of_db(
            &db,
            &records,
            "sha_cgu_test",
            "https://portaldatransparencia.gov.br/download-de-dados/ceis",
            "2026-12-06",
        )
        .expect("persist");
        assert_eq!(rep.matched_contractors, 2);
        assert_eq!(rep.territories_flagged, 1);

        let inact_meta: Value = serde_json::from_str(
            &db.query_opt("SELECT metadata_json FROM contractors WHERE id = 'ctr-inact'", &[])
                .unwrap()
                .unwrap()
                .get_string(0)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(inact_meta["cgu_sanctioned"].as_bool(), Some(false));
        assert_eq!(inact_meta["has_active_sanction"].as_bool(), Some(false));
        assert_eq!(inact_meta["cgu_active_sanctions_count"].as_u64(), Some(0));
        assert_eq!(inact_meta["cgu_expired_sanctions_count"].as_u64(), Some(1));
        assert_eq!(inact_meta["cgu_suspended_sanctions_count"].as_u64(), Some(1));
        assert_eq!(inact_meta["cgu_sanctions"].as_array().unwrap().len(), 2);

        let mixed_meta: Value = serde_json::from_str(
            &db.query_opt("SELECT metadata_json FROM contractors WHERE id = 'ctr-mixed'", &[])
                .unwrap()
                .unwrap()
                .get_string(0)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(mixed_meta["cgu_sanctioned"].as_bool(), Some(true));
        assert_eq!(mixed_meta["has_active_sanction"].as_bool(), Some(true));
        assert_eq!(mixed_meta["cgu_active_sanctions_count"].as_u64(), Some(1));
        assert_eq!(mixed_meta["cgu_expired_sanctions_count"].as_u64(), Some(1));
        assert_eq!(mixed_meta["cgu_sanctions"][0]["status"].as_str(), Some("active"));
        assert_eq!(mixed_meta["cgu_sanctions"][1]["status"].as_str(), Some("expired"));

        let terr_flagged_cnt: i64 = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-pe-recife' AND metric_key = 'contratadas_sancionadas_cgu_count'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        // Apenas ctr-mixed tem sanção ativa -> 1 entidade (10_000)
        assert_eq!(terr_flagged_cnt, 10_000);
    }

    #[test]
    fn ceaf_uses_dynamic_reference_year_from_runtime_clock() {
        let ceaf_csv = "\
\"CADASTRO\";\"CÓDIGO DA SANÇÃO\";\"TIPO DE PESSOA\";\"CPF OU CNPJ DO SANCIONADO\";\"NOME DO SANCIONADO\";\"CATEGORIA DA SANÇÃO\";\"CARGO EFETIVO\";\"ÓRGÃO DE LOTAÇÃO\";\"ÓRGÃO SANCIONADOR\";\"UF ÓRGÃO SANCIONADOR\";\"ESFERA ÓRGÃO SANCIONADOR\"
\"CEAF\";\"9001\";\"F\";\"***.433.393-**\";\"FULANO\";\"DEMISSAO\";\"AUDITOR\";\"MINISTERIO X\";\"CGU\";\"PE\";\"Federal\"
";
        let sum = parse_cgu_ceaf_csv_aggregated(ceaf_csv.as_bytes());
        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', '2026-01-01T00:00:00Z'),
                        ('br-pe', 'br', 'state', 'Pernambuco', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        persist_cgu_ceaf_summary_db(&db, &sum, "sha-dyn", "https://portaldatransparencia.gov.br/download-de-dados/ceaf")
            .expect("persist ceaf");
        let expected_year = utc_now_iso()[..4].parse::<i64>().unwrap();
        let stored_year: i64 = db
            .query_opt(
                "SELECT reference_year FROM territory_indicators WHERE territory_id = 'br' AND metric_key = 'cgu_ceaf_expulsoes_total'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(stored_year, expected_year);
    }

    #[test]
    fn multi_csv_zip_skips_readme_clears_stale_sanctions_and_guards_empty_dump() {
        use std::io::Write;
        let tmp_dir = std::env::temp_dir().join(format!("capiba-cgu-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let cgu_dir = tmp_dir.join("cgu_sancoes");
        std::fs::create_dir_all(&cgu_dir).expect("mkdir");

        let write_zip = |path: &Path, entries: &[(&str, &str)]| {
            let f = File::create(path).expect("zip create");
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            for (name, body) in entries {
                zw.start_file(name, opts).expect("start file");
                zw.write_all(body.as_bytes()).expect("write");
            }
            zw.finish().expect("finish");
        };

        // 1. Multi-CSV ZIP ignorando README.txt na posição 0
        let test_zip = tmp_dir.join("multi.zip");
        let csv_p1 = "\"CADASTRO\";\"CÓDIGO\";\"TIPO DE PESSOA\";\"CPF OU CNPJ DO SANCIONADO\";\"NOME\";\"CATEGORIA\";\"DATA INÍCIO\";\"DATA FINAL\";\"ÓRGÃO\";\"UF\"\n\
                      \"CEIS\";\"1\";\"J\";\"11.111.111/0001-11\";\"A\";\"IMP\";\"01/01/2025\";\"01/01/2028\";\"CGU\";\"PE\"\n";
        let csv_p2 = "\"CADASTRO\";\"CÓDIGO\";\"TIPO DE PESSOA\";\"CPF OU CNPJ DO SANCIONADO\";\"NOME\";\"CATEGORIA\";\"DATA INÍCIO\";\"DATA FINAL\";\"ÓRGÃO\";\"UF\"\n\
                      \"CEIS\";\"2\";\"J\";\"22.222.222/0001-22\";\"B\";\"IMP\";\"01/01/2025\";\"01/01/2028\";\"CGU\";\"PE\"\n";
        write_zip(&test_zip, &[("00_README.txt", "ignorar"), ("part1.csv", csv_p1), ("part2.csv", csv_p2)]);
        let all_bufs = read_all_csvs_from_zip(&test_zip).expect("read all");
        assert_eq!(all_bufs.len(), 2);

        // 2. Reconciliação limpa cgu_sanctioned=true obsoleto em contractor e OSC ausentes do novo dump
        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', '2026-01-01T00:00:00Z'),
                        ('br-pe', 'br', 'state', 'Pernambuco', '2026-01-01T00:00:00Z'),
                        ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO contractors (id, cnpj, legal_name, source_name, metadata_json, created_at)
                 VALUES ('ctr-stale', '11111111000111', 'Reabilitada Ltda', 'PNCP', '{\"cgu_sanctioned\":true,\"has_active_sanction\":true,\"tag\":\"keep\"}', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO public_facilities (id, territory_id, facility_type, name, source_name, external_id, metadata_json, updated_at)
                 VALUES ('osc-stale', 'br-pe-recife', 'osc', 'OSC Reabilitada', 'IPEA', '22222222000122', '{\"cgu_sanctioned\":true,\"has_active_sanction\":true}', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        }).expect("seed");

        let other_rec = CguSanctionRecord {
            registry: String::from("CEIS"),
            sanction_code: String::from("99"),
            cnpj: String::from("99999999000199"),
            entity_name: String::from("Outra PJ"),
            category: String::from("IMP"),
            start_date: Some(String::from("2025-01-01")),
            end_date: Some(String::from("2028-01-01")),
            sanctioning_organ: Some(String::from("CGU")),
            uf: Some(String::from("DF")),
            fine_cents: None,
            situacao: None,
            observacoes: None,
        };
        persist_cgu_sanctions_as_of_db(&db, std::slice::from_ref(&other_rec), "sha-reconcile", "https://cgu", "2026-12-07")
            .expect("reconcile");
        let ctr_meta: Value = serde_json::from_str(
            &db.query_opt("SELECT metadata_json FROM contractors WHERE id = 'ctr-stale'", &[])
                .unwrap().unwrap().get_string(0).unwrap(),
        ).unwrap();
        assert_eq!(ctr_meta["cgu_sanctioned"].as_bool(), Some(false));
        assert_eq!(ctr_meta["has_active_sanction"].as_bool(), Some(false));
        assert_eq!(ctr_meta["tag"].as_str(), Some("keep"));

        let osc_meta: Value = serde_json::from_str(
            &db.query_opt("SELECT metadata_json FROM public_facilities WHERE id = 'osc-stale'", &[])
                .unwrap().unwrap().get_string(0).unwrap(),
        ).unwrap();
        assert_eq!(osc_meta["cgu_sanctioned"].as_bool(), Some(false));
        assert_eq!(osc_meta["has_active_sanction"].as_bool(), Some(false));

        // 3. sync_cgu_sancoes_db recusa measured_zero quando CNEP está vazio
        write_zip(&cgu_dir.join("ceis.zip"), &[("ceis.csv", csv_p1)]);
        write_zip(&cgu_dir.join("cnep.zip"), &[("cnep.csv", "\"CADASTRO\";\"TIPO DE PESSOA\";\"CPF OU CNPJ DO SANCIONADO\"\n")]);
        write_zip(&cgu_dir.join("cepim.zip"), &[("cepim.csv", "\"CNPJ ENTIDADE\";\"NOME ENTIDADE\"\n\"33.333.333/0001-33\";\"OSC\"\n")]);
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let rep = rt.block_on(sync_cgu_sancoes_db(&db, &tmp_dir, false)).expect("incomplete guard");
        assert_eq!(rep.ceis_pj_records, 1);
        assert_eq!(rep.cnep_pj_records, 0);
        let st: String = db.query_opt(
            "SELECT status FROM territory_data_provenance WHERE territory_id = 'br' AND source_code = 'cgu_ceis_cnep_cepim'",
            &[],
        ).unwrap().unwrap().get_string(0).unwrap();
        assert_eq!(st, "source_unavailable");

        // 4. Exposição de grupo econômico (CNPJ raiz 8 dígitos) sem contaminar cgu_sanctioned + reconciliação e imutabilidade de updated_at em public_facilities
        let db2 = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem2");
        db2.init_schema().expect("schema2");
        db2.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO contractors (id, cnpj, legal_name, source_name, metadata_json, created_at)
                 VALUES ('ctr-matriz', '11222333000199', 'Grupo Matriz Ltda', 'PNCP', '{}', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO public_facilities (id, territory_id, facility_type, name, source_name, external_id, managing_sphere, metadata_json, updated_at)
                 VALUES ('osc-keep', 'br', 'osc', 'OSC Teste', 'IPEA', '33333333000133', 'community_nonprofit', '{}', '2020-05-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        }).expect("seed2");
        let rec_filial = CguSanctionRecord {
            registry: String::from("CEIS"),
            sanction_code: String::from("S-FILIAL"),
            cnpj: String::from("11222333000277"),
            entity_name: String::from("Filial Sancionada Ltda"),
            category: String::from("Inidoneidade"),
            start_date: Some(String::from("2025-01-01")),
            end_date: Some(String::from("2028-01-01")),
            sanctioning_organ: Some(String::from("CGU")),
            uf: Some(String::from("SP")),
            fine_cents: None,
            situacao: None,
            observacoes: None,
        };
        let rec_osc = CguSanctionRecord {
            registry: String::from("CEPIM"),
            sanction_code: String::from("OSC-1"),
            cnpj: String::from("33333333000133"),
            entity_name: String::from("OSC Teste"),
            category: String::from("Impedimento"),
            start_date: None,
            end_date: None,
            sanctioning_organ: None,
            uf: None,
            fine_cents: None,
            situacao: None,
            observacoes: None,
        };
        persist_cgu_sanctions_as_of_db(&db2, &[rec_filial, rec_osc], "sha-r8", "https://cgu", "2026-12-07").expect("persist r8");
        let matriz_meta: Value = serde_json::from_str(
            &db2.query_opt("SELECT metadata_json FROM contractors WHERE id = 'ctr-matriz'", &[]).unwrap().unwrap().get_string(0).unwrap()
        ).unwrap();
        assert!(matriz_meta.get("cgu_sanctioned").is_none());
        assert_eq!(matriz_meta["cgu_group_root8_exposure"]["exposed"].as_bool(), Some(true));
        assert_eq!(matriz_meta["cgu_group_root8_exposure"]["active_hits_count"].as_i64(), Some(1));
        assert_eq!(matriz_meta["cgu_group_root8_exposure"]["sibling_cnpjs_count"].as_i64(), Some(1));
        let osc_updated: String = db2.query_opt("SELECT updated_at FROM public_facilities WHERE id = 'osc-keep'", &[]).unwrap().unwrap().get_string(0).unwrap();
        assert_eq!(osc_updated, "2020-05-01T00:00:00Z");

        persist_cgu_sanctions_as_of_db(&db2, &[other_rec], "sha-r8-clear", "https://cgu", "2026-12-07").expect("clear r8");
        let matriz_cleared: Value = serde_json::from_str(
            &db2.query_opt("SELECT metadata_json FROM contractors WHERE id = 'ctr-matriz'", &[]).unwrap().unwrap().get_string(0).unwrap()
        ).unwrap();
        assert_eq!(matriz_cleared["cgu_group_root8_exposure"]["exposed"].as_bool(), Some(false));
        assert_eq!(matriz_cleared["cgu_group_root8_exposure"]["active_hits_count"].as_i64(), Some(0));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn refuses_expired_cgu_cache_beyond_ttl_offline() {
        use std::io::Write;
        use zip::write::SimpleFileOptions;

        let tmp = std::env::temp_dir().join(format!("capiba_cgu_ttl_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let cache_dir = source_cache_dir(&tmp, "cgu_sancoes");
        std::fs::create_dir_all(&cache_dir).unwrap();
        for (name, csv_name) in [
            ("ceis.zip", "ceis.csv"),
            ("cnep.zip", "cnep.csv"),
            ("cepim.zip", "cepim.csv"),
        ] {
            let f = std::fs::File::create(cache_dir.join(name)).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file(csv_name, SimpleFileOptions::default()).unwrap();
            zw.write_all(b"CADASTRO;CODIGO\n").unwrap();
            zw.finish().unwrap();
        }
        assert!(is_cgu_cache_fresh(&cache_dir.join("ceis.zip"), 10, CGU_SANCTIONS_CACHE_TTL_SECS));
        assert!(!is_cgu_cache_fresh(&cache_dir.join("ceis.zip"), 10, 0));

        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        let err = sync_cgu_sancoes_with_ttl_db(&db, &tmp, false, 0)
            .await
            .expect_err("expired cache TTL=0 must be refused offline");
        assert!(format!("{err}").contains("TTL"));
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
