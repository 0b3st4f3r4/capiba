//! Conector Oficial de QSA da Receita Federal (BrasilAPI / Minha Receita) — Eixo A.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use capiba_core::cpf::normalize_pt_ascii;
#[cfg(feature = "sqlite")]
use capiba_store::db::Connection;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam};
#[cfg(feature = "sqlite")]
use capiba_store::sql_db::SqliteConnRef;
use capiba_store::territory_repo::upsert_data_provenance_db;
use chrono::{Datelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::csv::{
    decode_latin1_or_utf8, digits_only, is_valid_zip_file, parse_csv_line_semicolon,
};
use crate::common::hash::{hash_multiple_files, sha256_hex};
use crate::common::http::{build_http_client, source_cache_dir, stream_download_to_cache};
use crate::common::provenance::{OfficialFetchOutcome, record_outcome_provenance_db};
use crate::common::{merge_json_objects, normalize_iso_date};

pub const RFB_CNPJ_WEBDAV_ROOT: &str =
    "https://arquivos.receitafederal.gov.br/public.php/dav/files/YggdBLfdninEJX9/";
pub const RFB_CNPJ_DEFAULT_MONTH: &str = "2026-11";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QsaPartner {
    pub nome_socio: String,
    pub doc_masked: Option<String>,
    pub qualificacao: Option<String>,
    pub data_entrada: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QsaCompanyResult {
    pub cnpj_digits: String,
    pub razao_social: Option<String>,
    #[serde(default)]
    pub natureza_juridica: Option<String>,
    #[serde(default)]
    pub codigo_natureza_juridica: Option<i64>,
    pub data_inicio_atividade: Option<String>,
    pub partners: Vec<QsaPartner>,
    pub source_url: String,
    pub payload_sha256: String,
}

/// Retorna `true` quando um CNPJ sem sócios no QSA corresponde a uma estrutura jurídica
/// em que a Receita Federal não publica QSA (S.A., Empresário Individual/MEI, EIRELI, órgão público).
pub fn is_qsa_structurally_inapplicable(res: &QsaCompanyResult) -> bool {
    if let Some(code) = res.codigo_natureza_juridica
        && (matches!(code, 2046 | 2054 | 2135 | 2305 | 2313) || (1000..=1999).contains(&code))
    {
        return true;
    }
    if let Some(ref nj) = res.natureza_juridica {
        let norm = normalize_pt_ascii(nj).to_uppercase();
        if norm.contains("SOCIEDADE ANONIMA")
            || norm.contains("EMPRESARIO")
            || norm.contains("INDIVIDUAL")
            || norm.contains("EIRELI")
            || norm.contains("MEI")
            || norm.contains("ORGAO PUBLICO")
            || norm.contains("AUTARQUIA")
            || norm.contains("FUNDACAO PUBLICA")
            || norm.contains("204-6")
            || norm.contains("205-4")
            || norm.contains("213-5")
            || norm.contains("230-5")
        {
            return true;
        }
    }
    if let Some(ref razao) = res.razao_social {
        let norm = normalize_pt_ascii(razao).to_uppercase();
        let trimmed = norm.trim();
        if trimmed.ends_with(" S/A")
            || trimmed.ends_with(" S.A")
            || trimmed.ends_with(" S.A.")
            || trimmed.ends_with(" SA")
            || trimmed.ends_with(" EIRELI")
            || trimmed.ends_with(" MEI")
            || trimmed.contains("SOCIEDADE ANONIMA")
        {
            return true;
        }
    }
    false
}

/// Classifica o resultado de uma consulta QSA (HTTP 200) segundo os 4 estados de Codd.
pub fn classify_qsa_company_outcome(res: &QsaCompanyResult) -> OfficialFetchOutcome<Vec<QsaPartner>> {
    if !res.partners.is_empty() {
        let cnt = res.partners.len();
        return OfficialFetchOutcome::Ingested {
            items: res.partners.clone(),
            reference_year: Some(Utc::now().year() as i64),
            source_url: res.source_url.clone(),
            payload_sha256: res.payload_sha256.clone(),
            detail: format!("{cnt} sócios reais ingeridos via Receita Federal QSA para contratada ativa."),
        };
    }
    if is_qsa_structurally_inapplicable(res) {
        return OfficialFetchOutcome::Inapplicable {
            reference_year: Some(Utc::now().year() as i64),
            source_url: res.source_url.clone(),
            payload_sha256: res.payload_sha256.clone(),
            detail: String::from(
                "CNPJ consultado (HTTP 200) sem QSA por natureza jurídica (S.A./Empresário Individual/órgão público — estruturalmente inaplicável).",
            ),
        };
    }
    OfficialFetchOutcome::MeasuredZero {
        reference_year: Some(Utc::now().year() as i64),
        source_url: res.source_url.clone(),
        payload_sha256: res.payload_sha256.clone(),
        detail: String::from(
            "CNPJ consultado na Receita Federal (HTTP 200) com 0 sócios listados no QSA (zero medido).",
        ),
    }
}

pub async fn fetch_rfb_qsa_for_cnpj(cnpj_raw: &str, online: bool) -> Option<QsaCompanyResult> {
    if !online {
        return None;
    }
    let digits: String = cnpj_raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() != 14 {
        return None;
    }
    let client = build_http_client(8).ok()?;

    for url in [
        format!("https://brasilapi.com.br/api/cnpj/v1/{digits}"),
        format!("https://minhareceita.org/{digits}"),
    ] {
        if let Ok(resp) = client.get(&url).send().await
            && resp.status().is_success()
            && let Ok(bytes) = resp.bytes().await
            && let Ok(val) = serde_json::from_slice::<Value>(&bytes)
        {
            let hash = sha256_hex(&bytes);
            let razao = val
                .get("razao_social")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let natureza_juridica = val
                .get("natureza_juridica")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let codigo_natureza_juridica = val
                .get("codigo_natureza_juridica")
                .and_then(Value::as_i64);
            let inicio = val
                .get("data_inicio_atividade")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let mut partners = Vec::new();
            if let Some(qsa) = val.get("qsa").and_then(Value::as_array) {
                for p in qsa {
                    let Some(nome) = p
                        .get("nome_socio")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                    else {
                        continue;
                    };
                    partners.push(QsaPartner {
                        nome_socio: nome.trim().to_owned(),
                        doc_masked: p
                            .get("cnpj_cpf_do_socio")
                            .and_then(Value::as_str)
                            .map(|s| s.trim().to_owned()),
                        qualificacao: p
                            .get("qualificacao_socio")
                            .and_then(Value::as_str)
                            .map(|s| s.trim().to_owned()),
                        data_entrada: p
                            .get("data_entrada_sociedade")
                            .and_then(Value::as_str)
                            .map(|s| s.trim().to_owned()),
                    });
                }
            }
            return Some(QsaCompanyResult {
                cnpj_digits: digits,
                razao_social: razao,
                natureza_juridica,
                codigo_natureza_juridica,
                data_inicio_atividade: inicio,
                partners,
                source_url: url,
                payload_sha256: hash,
            });
        }
    }
    None
}

/// Busca QSA na Receita Federal retornando `OfficialFetchOutcome` explícito (`Ingested`, `Inapplicable`,
/// `MeasuredZero` ou `SourceUnavailable`).
pub async fn fetch_rfb_qsa_outcome(
    cnpj_raw: &str,
    online: bool,
) -> OfficialFetchOutcome<QsaCompanyResult> {
    let digits: String = cnpj_raw.chars().filter(|c| c.is_ascii_digit()).collect();
    let default_url = format!("https://brasilapi.com.br/api/cnpj/v1/{digits}");
    if !online || digits.len() != 14 {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: default_url,
            detail: String::from("Modo offline ou CNPJ inválido para consulta QSA."),
        };
    }
    let Some(res) = fetch_rfb_qsa_for_cnpj(&digits, online).await else {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: default_url,
            detail: String::from("API QSA (BrasilAPI / Minha Receita) indisponível."),
        };
    };
    match classify_qsa_company_outcome(&res) {
        OfficialFetchOutcome::Ingested {
            reference_year,
            source_url,
            payload_sha256,
            detail,
            ..
        } => OfficialFetchOutcome::Ingested {
            items: res,
            reference_year,
            source_url,
            payload_sha256,
            detail,
        },
        OfficialFetchOutcome::Inapplicable {
            reference_year,
            source_url,
            payload_sha256,
            detail,
        } => OfficialFetchOutcome::Inapplicable {
            reference_year,
            source_url,
            payload_sha256,
            detail,
        },
        OfficialFetchOutcome::MeasuredZero {
            reference_year,
            source_url,
            payload_sha256,
            detail,
        } => OfficialFetchOutcome::MeasuredZero {
            reference_year,
            source_url,
            payload_sha256,
            detail,
        },
        OfficialFetchOutcome::EntityOmissionVerified {
            reference_year,
            source_url,
            payload_sha256,
            detail,
        } => OfficialFetchOutcome::EntityOmissionVerified {
            reference_year,
            source_url,
            payload_sha256,
            detail,
        },
        OfficialFetchOutcome::SourceUnavailable { source_url, detail } => {
            OfficialFetchOutcome::SourceUnavailable { source_url, detail }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QsaSyncReport {
    pub contractors_checked: usize,
    pub contractors_enriched: usize,
    pub partners_inserted: usize,
}

/// Sincroniza QSA real da Receita Federal exclusivamente para os CNPJs já presentes em `contractors`.
#[cfg(feature = "sqlite")]
pub async fn sync_qsa_for_contractors(
    db_path: &Path,
    online: bool,
    limit: usize,
) -> StoreResult<QsaSyncReport> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    sync_qsa_for_contractors_db(&db, online, limit).await
}

fn qsa_outcome_rank<T>(outcome: &OfficialFetchOutcome<T>) -> u8 {
    match outcome {
        OfficialFetchOutcome::Ingested { .. } => 4,
        OfficialFetchOutcome::EntityOmissionVerified { .. } => 3,
        OfficialFetchOutcome::MeasuredZero { .. } => 2,
        OfficialFetchOutcome::Inapplicable { .. } => 1,
        OfficialFetchOutcome::SourceUnavailable { .. } => 0,
    }
}

pub(crate) fn merge_qsa_territory_outcome(
    current: Option<OfficialFetchOutcome<Vec<QsaPartner>>>,
    next: OfficialFetchOutcome<Vec<QsaPartner>>,
) -> OfficialFetchOutcome<Vec<QsaPartner>> {
    let Some(curr) = current else {
        return next;
    };
    match (curr, next) {
        (
            OfficialFetchOutcome::Ingested {
                mut items,
                reference_year,
                source_url,
                payload_sha256,
                ..
            },
            OfficialFetchOutcome::Ingested {
                items: next_items, ..
            },
        ) => {
            items.extend(next_items);
            let cnt = items.len();
            OfficialFetchOutcome::Ingested {
                items,
                reference_year,
                source_url,
                payload_sha256,
                detail: format!(
                    "{cnt} sócios reais ingeridos via Receita Federal QSA para contratadas ativas no território."
                ),
            }
        }
        (curr, next) => {
            if qsa_outcome_rank(&next) > qsa_outcome_rank(&curr) {
                next
            } else {
                curr
            }
        }
    }
}

fn build_qsa_contractor_metadata_json(
    existing_meta: &str,
    data_abertura: Option<&str>,
    partner_entries: &[(String, Option<String>)],
    extra_overlay: Option<serde_json::Map<String, Value>>,
) -> String {
    let mut overlay = extra_overlay.unwrap_or_default();
    if let Some(abertura) = data_abertura.filter(|s| !s.trim().is_empty()) {
        overlay.insert(
            String::from("data_abertura"),
            Value::String(abertura.to_owned()),
        );
    }

    let mut entries_map = match serde_json::from_str::<Value>(existing_meta) {
        Ok(Value::Object(root)) => match root.get("qsa_partner_entries") {
            Some(Value::Object(m)) => m.clone(),
            _ => serde_json::Map::new(),
        },
        _ => serde_json::Map::new(),
    };
    for (doc_hash, raw_dt) in partner_entries {
        if let Some(iso_dt) = raw_dt.as_deref().and_then(normalize_iso_date) {
            entries_map.insert(
                doc_hash.clone(),
                json!({ "data_entrada_sociedade": iso_dt }),
            );
        }
    }
    if !entries_map.is_empty() {
        overlay.insert(
            String::from("qsa_partner_entries"),
            Value::Object(entries_map),
        );
    }

    if overlay.is_empty() {
        return existing_meta.to_owned();
    }
    merge_json_objects(existing_meta, &Value::Object(overlay).to_string())
}

/// Versão dual-SQL de [`sync_qsa_for_contractors`] operando sobre [`CivicSqlDb`].
pub async fn sync_qsa_for_contractors_db(
    db: &CivicSqlDb,
    online: bool,
    limit: usize,
) -> StoreResult<QsaSyncReport> {
    let candidates: Vec<(String, String)> = {
        db.init_schema()?;
        let rows = db.query_rows(
            "SELECT c.id, c.cnpj
             FROM contractors c
             WHERE NOT EXISTS (SELECT 1 FROM contractor_partners_qsa q WHERE q.contractor_id = c.id)
             LIMIT ?1",
            &[SqlParam::from(limit as i64)],
        )?;
        rows.into_iter()
            .map(|r| Ok((r.get_string(0)?, r.get_string(1)?)))
            .collect::<StoreResult<Vec<_>>>()?
    };

    let mut checked = 0_usize;
    let mut enriched = 0_usize;
    let mut partners_inserted = 0_usize;
    let mut per_territory_outcomes: HashMap<String, OfficialFetchOutcome<Vec<QsaPartner>>> =
        HashMap::new();

    for (cid, cnpj) in candidates {
        checked += 1;
        let terr_rows = db.query_rows(
            "SELECT DISTINCT territory_id FROM public_contracts WHERE contractor_id = ?1",
            &[SqlParam::from(&cid)],
        )?;
        let terr_ids: Vec<String> = terr_rows
            .into_iter()
            .filter_map(|r| r.get_string(0).ok())
            .collect();

        if let Some(res) = fetch_rfb_qsa_for_cnpj(&cnpj, online).await {
            let inserted = db.in_transaction(|tx| persist_qsa_company_result_db(tx, &cid, &res))?;
            partners_inserted += inserted;
            enriched += 1;
            let outcome = classify_qsa_company_outcome(&res);
            for tid in terr_ids {
                let merged = merge_qsa_territory_outcome(
                    per_territory_outcomes.remove(&tid),
                    outcome.clone(),
                );
                per_territory_outcomes.insert(tid, merged);
            }
        } else {
            let digits: String = cnpj.chars().filter(|c| c.is_ascii_digit()).collect();
            let outcome = OfficialFetchOutcome::SourceUnavailable {
                source_url: format!("https://brasilapi.com.br/api/cnpj/v1/{digits}"),
                detail: String::from("API QSA (BrasilAPI / Minha Receita) indisponível ou modo offline."),
            };
            for tid in terr_ids {
                let merged = merge_qsa_territory_outcome(
                    per_territory_outcomes.remove(&tid),
                    outcome.clone(),
                );
                per_territory_outcomes.insert(tid, merged);
            }
        }
    }

    if !per_territory_outcomes.is_empty() {
        let now = utc_now_iso();
        db.in_transaction(|tx| {
            for (tid, outcome) in &per_territory_outcomes {
                record_outcome_provenance_db(
                    tx,
                    tid,
                    "A",
                    "rfb_qsa",
                    "Receita Federal — QSA (Quadro de Sócios de Contratadas/OSCs)",
                    outcome,
                    |v| v.len() as i64,
                    &now,
                )?;
            }
            Ok(())
        })?;
    }

    Ok(QsaSyncReport {
        contractors_checked: checked,
        contractors_enriched: enriched,
        partners_inserted,
    })
}

/// Calcula o hash determinístico do sócio para deduplicação idempotente em `contractor_partners_qsa`.
pub fn compute_qsa_partner_doc_hash(partner_name: &str, doc_masked: Option<&str>) -> String {
    let doc_sig = format!(
        "{}|{}",
        normalize_pt_ascii(partner_name),
        doc_masked.unwrap_or("").trim()
    );
    sha256_hex(doc_sig.as_bytes())
}

#[cfg(feature = "sqlite")]
#[allow(dead_code)]
pub(crate) fn persist_qsa_company_result(
    tx: &Connection,
    contractor_id: &str,
    res: &QsaCompanyResult,
) -> StoreResult<usize> {
    persist_qsa_company_result_db(&SqliteConnRef(tx), contractor_id, res)
}

pub(crate) fn persist_qsa_company_result_db(
    tx: &impl SqlExec,
    contractor_id: &str,
    res: &QsaCompanyResult,
) -> StoreResult<usize> {
    let mut existing_hashes: HashSet<String> = tx
        .query_rows(
            "SELECT partner_doc_hash FROM contractor_partners_qsa WHERE contractor_id = ?1",
            &[SqlParam::from(contractor_id)],
        )?
        .into_iter()
        .filter_map(|r| r.get_string(0).ok())
        .collect();

    let ref_year = i64::from(Utc::now().year());
    let mut inserted = 0_usize;
    let mut partner_entries: Vec<(String, Option<String>)> = Vec::with_capacity(res.partners.len());

    for p in &res.partners {
        let masked_doc = p
            .doc_masked
            .as_deref()
            .map(mask_partner_doc_lgpd)
            .filter(|s| !s.is_empty());
        let doc_hash = compute_qsa_partner_doc_hash(&p.nome_socio, masked_doc.as_deref());
        partner_entries.push((doc_hash.clone(), p.data_entrada.clone()));
        if !existing_hashes.insert(doc_hash.clone()) {
            continue;
        }
        let role = p
            .qualificacao
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("Sócio-Administrador");
        let changed = tx.execute(
            "INSERT INTO contractor_partners_qsa (
                contractor_id, partner_name, partner_doc_hash, cpf_cnpj_socio, role_description, reference_year, source_name
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'Receita Federal — Dados Abertos CNPJ/QSA')
             ON CONFLICT(contractor_id, partner_doc_hash, reference_year) DO UPDATE SET
                cpf_cnpj_socio = COALESCE(excluded.cpf_cnpj_socio, contractor_partners_qsa.cpf_cnpj_socio)",
            &[
                SqlParam::from(contractor_id),
                SqlParam::from(&p.nome_socio),
                SqlParam::from(doc_hash),
                SqlParam::from(masked_doc),
                SqlParam::from(role),
                SqlParam::from(ref_year),
            ],
        )?;
        inserted += changed as usize;
    }

    let data_abertura_iso = res
        .data_inicio_atividade
        .as_deref()
        .and_then(|s| normalize_iso_date(s).or_else(|| Some(s.trim().to_owned()).filter(|x| !x.is_empty())));
    if data_abertura_iso.is_some() || !partner_entries.is_empty() {
        let existing_meta: String = tx
            .query_rows(
                "SELECT COALESCE(metadata_json, '{}') FROM contractors WHERE id = ?1",
                &[SqlParam::from(contractor_id)],
            )?
            .into_iter()
            .next()
            .and_then(|r| r.get_string(0).ok())
            .unwrap_or_else(|| String::from("{}"));
        let merged_meta = build_qsa_contractor_metadata_json(
            &existing_meta,
            data_abertura_iso.as_deref(),
            &partner_entries,
            None,
        );
        tx.execute(
            "UPDATE contractors SET metadata_json = ?1 WHERE id = ?2",
            &[SqlParam::from(merged_meta), SqlParam::from(contractor_id)],
        )?;
    }

    Ok(inserted)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QsaBulkSyncReport {
    pub source_url: String,
    pub target_cnpjs_count: usize,
    pub zip_files_processed: usize,
    pub empresas_matched: usize,
    pub estabelecimentos_matched: usize,
    pub socios_matched: usize,
    pub contractors_updated: usize,
    pub osc_facilities_updated: usize,
    pub partners_inserted: usize,
    pub payload_sha256: Option<String>,
}

fn mask_partner_doc_lgpd(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let digits = digits_only(trimmed);
    if trimmed.contains('*') {
        if digits.len() == 6 {
            return format!("***{digits}**");
        }
        return trimmed.to_owned();
    }
    if digits.len() == 11 {
        format!("***{}**", &digits[3..9])
    } else if digits.len() == 14 {
        digits
    } else {
        String::new()
    }
}

fn extract_cnpjs_from_text(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut run = String::new();
    let push_run = |buf: &mut String, out: &mut Vec<String>| {
        if buf.len() == 14 {
            out.push(buf.clone());
        }
        buf.clear();
    };
    for ch in text.chars() {
        if ch.is_ascii_digit() {
            run.push(ch);
        } else if matches!(ch, '.' | '/' | '-') {
            // mantém separadores padrão de CNPJ
        } else {
            push_run(&mut run, &mut out);
        }
    }
    push_run(&mut run, &mut out);
    out
}

fn parse_rfb_decimal_cents(raw: &str) -> Option<i64> {
    let clean = raw.trim().replace('.', "").replace(',', ".");
    let val = clean.parse::<f64>().ok()?;
    (val >= 0.0 && val.is_finite()).then(|| (val * 100.0).round() as i64)
}

fn extract_webdav_hrefs(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = xml.to_ascii_lowercase();
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find("href>") {
        let start = pos + rel + 5;
        let Some(end_rel) = lower[start..].find("</") else {
            break;
        };
        let href = xml[start..start + end_rel].trim();
        if !href.is_empty() {
            out.push(href.to_owned());
        }
        pos = start + end_rel;
    }
    out
}

async fn discover_rfb_webdav_zip_urls(client: &reqwest::Client) -> Vec<(String, String)> {
    let propfind = reqwest::Method::from_bytes(b"PROPFIND").unwrap_or(reqwest::Method::GET);
    let mut month = String::from(RFB_CNPJ_DEFAULT_MONTH);
    if let Ok(resp) = client
        .request(propfind.clone(), RFB_CNPJ_WEBDAV_ROOT)
        .header("Depth", "1")
        .send()
        .await
        && resp.status().as_u16() < 400
        && let Ok(xml) = resp.text().await
        && let Some(best_m) = extract_webdav_hrefs(&xml)
            .into_iter()
            .filter_map(|h| {
                let seg = h.trim_end_matches('/').rsplit('/').next()?.trim();
                (seg.len() == 7
                    && seg.as_bytes()[4] == b'-'
                    && seg[..4].bytes().all(|b| b.is_ascii_digit())
                    && seg[5..].bytes().all(|b| b.is_ascii_digit()))
                .then(|| seg.to_owned())
            })
            .max()
    {
        month = best_m;
    }

    let month_url = format!("{RFB_CNPJ_WEBDAV_ROOT}{month}/");
    if let Ok(resp) = client
        .request(propfind, &month_url)
        .header("Depth", "1")
        .send()
        .await
        && resp.status().as_u16() < 400
        && let Ok(xml) = resp.text().await
    {
        let mut zips: Vec<(String, String)> = Vec::new();
        for href in extract_webdav_hrefs(&xml) {
            let fname = href.trim_end_matches('/').rsplit('/').next().unwrap_or("").trim();
            if (fname.starts_with("Empresas")
                || fname.starts_with("Estabelecimentos")
                || fname.starts_with("Socios"))
                && fname.ends_with(".zip")
            {
                zips.push((fname.to_owned(), format!("{month_url}{fname}")));
            }
        }
        zips.sort_by(|a, b| a.0.cmp(&b.0));
        zips.dedup_by(|a, b| a.0 == b.0);
        if !zips.is_empty() {
            return zips;
        }
    }

    let mut fallback = Vec::new();
    for i in 0..=9 {
        for prefix in ["Empresas", "Estabelecimentos", "Socios"] {
            let fname = format!("{prefix}{i}.zip");
            fallback.push((fname.clone(), format!("{month_url}{fname}")));
        }
    }
    fallback
}

#[derive(Default)]
struct RfbEmpresaMeta {
    razao_social: Option<String>,
    natureza_juridica: Option<String>,
    capital_social_cents: Option<i64>,
    porte: Option<String>,
}

#[derive(Default)]
struct RfbEstabMeta {
    nome_fantasia: Option<String>,
    situacao_cadastral: Option<String>,
    data_abertura: Option<String>,
    cnae_principal: Option<String>,
    endereco: Option<String>,
}

struct RfbSocioRow {
    nome_socio: String,
    doc_masked: String,
    qualificacao: String,
    data_entrada: Option<String>,
}

fn stream_rfb_zip_rows<F: FnMut(&[String])>(zip_path: &Path, mut on_cols: F) -> StoreResult<()> {
    let f = File::open(zip_path)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao abrir ZIP RFB {}: {e}", zip_path.display())))?;
    let mut archive = crate::common::zip::open_zip_archive(f, &format!("RFB {}", zip_path.display()))?;
    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|e| StoreError::BadRequest(format!("Erro entrada ZIP RFB: {e}")))?;
        if entry.is_dir() {
            continue;
        }
        let mut reader = BufReader::with_capacity(131_072, entry);
        let mut buf = Vec::with_capacity(1024);
        loop {
            buf.clear();
            let n = reader
                .read_until(b'\n', &mut buf)
                .map_err(|e| StoreError::BadRequest(format!("Erro leitura CSV RFB: {e}")))?;
            if n == 0 {
                break;
            }
            let line = decode_latin1_or_utf8(&buf);
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let cols = parse_csv_line_semicolon(trimmed);
            on_cols(&cols);
        }
    }
    Ok(())
}

/// Sincroniza QSA + dados cadastrais RFB em lote via WebDAV oficial (Empresas/Estabelecimentos/Socios ZIP)
/// aplicando semi-join estrito contra os CNPJs presentes em `contractors` e `public_facilities` (`osc`).
pub async fn sync_rfb_qsa_bulk_db(
    db: &CivicSqlDb,
    raw_cache_dir: &Path,
    online: bool,
) -> StoreResult<QsaBulkSyncReport> {
    db.init_schema()?;
    let cache_dir = source_cache_dir(raw_cache_dir, "rfb_cnpj");
    std::fs::create_dir_all(&cache_dir)
        .map_err(|e| StoreError::BadRequest(format!("Erro ao criar cache RFB CNPJ: {e}")))?;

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
        .map(|r| Ok((r.get_string(0)?, r.get_string(1)?, r.get_string(2)?, r.get_string(3)?)))
        .collect::<StoreResult<Vec<_>>>()?;

    let community_orgs: Vec<(String, String, String)> = db
        .query_rows(
            "SELECT id, territory_id, COALESCE(contact_public_json, '{}') FROM community_orgs",
            &[],
        )?
        .into_iter()
        .map(|r| Ok((r.get_string(0)?, r.get_string(1)?, r.get_string(2)?)))
        .collect::<StoreResult<Vec<_>>>()?;

    let amendment_texts: Vec<String> = db
        .query_rows(
            "SELECT COALESCE(id, '') || ' ' || COALESCE(purpose, '') || ' ' || COALESCE(source_name, '')
             FROM parliamentary_amendments",
            &[],
        )?
        .into_iter()
        .filter_map(|r| r.get_string(0).ok())
        .collect();

    let mut target_cnpjs: HashSet<String> = HashSet::new();
    let mut target_basicos: HashSet<String> = HashSet::new();
    let mut add_target_cnpj = |d: String| {
        if d.len() == 14 {
            target_basicos.insert(d[..8].to_owned());
            target_cnpjs.insert(d);
        }
    };
    for (_, cnpj, _) in &contractors {
        add_target_cnpj(digits_only(cnpj));
    }
    for (_, _, ext, _) in &osc_facilities {
        add_target_cnpj(digits_only(ext));
    }
    for (oid, _, contact_json) in &community_orgs {
        for c in extract_cnpjs_from_text(oid)
            .into_iter()
            .chain(extract_cnpjs_from_text(contact_json))
        {
            add_target_cnpj(c);
        }
    }
    for txt in &amendment_texts {
        for c in extract_cnpjs_from_text(txt) {
            add_target_cnpj(c);
        }
    }

    let mut zip_files: Vec<PathBuf> = std::fs::read_dir(&cache_dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("zip"))
                && is_valid_zip_file(p)
        })
        .collect();

    if online {
        let client = build_http_client(3600)
            .map_err(|e| StoreError::BadRequest(format!("Erro cliente HTTP RFB: {e}")))?;
        let urls = discover_rfb_webdav_zip_urls(&client).await;
        for (fname, url) in urls {
            let dest = cache_dir.join(&fname);
            if dest.is_file() && is_valid_zip_file(&dest) {
                if !zip_files.contains(&dest) {
                    zip_files.push(dest);
                }
                continue;
            }
            if stream_download_to_cache(&client, &[url.as_str()], &dest)
                .await
                .is_ok()
                && is_valid_zip_file(&dest)
                && !zip_files.contains(&dest)
            {
                zip_files.push(dest);
            } else {
                let _ = std::fs::remove_file(&dest);
            }
        }
    }

    zip_files.sort();
    if zip_files.is_empty() {
        return Err(StoreError::BadRequest(format!(
            "Nenhum ZIP RFB CNPJ encontrado em {} (execute com --online para baixar do WebDAV oficial).",
            cache_dir.display()
        )));
    }

    let mut empresas: HashMap<String, RfbEmpresaMeta> = HashMap::new();
    let mut estabs: HashMap<String, RfbEstabMeta> = HashMap::new();
    let mut socios: HashMap<String, Vec<RfbSocioRow>> = HashMap::new();

    for zpath in &zip_files {
        let name_low = zpath
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if name_low.contains("empresas") {
            stream_rfb_zip_rows(zpath, |cols| {
                let basico = digits_only(cols.first().map(String::as_str).unwrap_or(""));
                if basico.len() == 8 && target_basicos.contains(&basico) {
                    empresas.insert(
                        basico,
                        RfbEmpresaMeta {
                            razao_social: cols.get(1).map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()),
                            natureza_juridica: cols.get(2).map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()),
                            capital_social_cents: cols.get(4).and_then(|s| parse_rfb_decimal_cents(s)),
                            porte: cols.get(5).map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()),
                        },
                    );
                }
            })?;
        } else if name_low.contains("estabelecimentos") {
            stream_rfb_zip_rows(zpath, |cols| {
                if cols.len() < 12 {
                    return;
                }
                let b = digits_only(cols.first().map(String::as_str).unwrap_or(""));
                let o = digits_only(cols.get(1).map(String::as_str).unwrap_or(""));
                let dv = digits_only(cols.get(2).map(String::as_str).unwrap_or(""));
                if b.len() != 8 || o.len() != 4 || dv.len() != 2 {
                    return;
                }
                let cnpj14 = format!("{b}{o}{dv}");
                if !target_cnpjs.contains(&cnpj14) {
                    return;
                }
                let get = |i: usize| cols.get(i).map(|s| s.trim()).filter(|s| !s.is_empty());
                let addr_parts: Vec<&str> = [get(13), get(14), get(15), get(17), get(19), get(18)]
                    .into_iter()
                    .flatten()
                    .collect();
                let endereco = (!addr_parts.is_empty()).then(|| addr_parts.join(", "));
                estabs.insert(
                    cnpj14,
                    RfbEstabMeta {
                        nome_fantasia: get(4).map(str::to_owned),
                        situacao_cadastral: get(5).map(str::to_owned),
                        data_abertura: get(10).map(str::to_owned),
                        cnae_principal: get(11).map(str::to_owned),
                        endereco,
                    },
                );
            })?;
        } else if name_low.contains("socios") {
            stream_rfb_zip_rows(zpath, |cols| {
                let basico = digits_only(cols.first().map(String::as_str).unwrap_or(""));
                if basico.len() != 8 || !target_basicos.contains(&basico) {
                    return;
                }
                let nome = cols.get(2).map(|s| s.trim()).unwrap_or("");
                if nome.is_empty() {
                    return;
                }
                let doc_masked = mask_partner_doc_lgpd(cols.get(3).map(String::as_str).unwrap_or(""));
                let qual = cols
                    .get(4)
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Sócio-Administrador")
                    .to_owned();
                let dt = cols.get(5).map(|s| s.trim().to_owned()).filter(|s| !s.is_empty());
                socios.entry(basico).or_default().push(RfbSocioRow {
                    nome_socio: nome.to_owned(),
                    doc_masked,
                    qualificacao: qual,
                    data_entrada: dt,
                });
            })?;
        }
    }

    let combined_sha = hash_multiple_files(&zip_files)
        .unwrap_or_else(|_| sha256_hex(b"rfb_qsa_bulk"));
    let ref_year = i64::from(Utc::now().year());
    let now = utc_now_iso();

    let contract_terrs: Vec<(String, String)> = db
        .query_rows("SELECT DISTINCT contractor_id, territory_id FROM public_contracts", &[])?
        .into_iter()
        .map(|r| Ok((r.get_string(0)?, r.get_string(1)?)))
        .collect::<StoreResult<Vec<_>>>()?;
    let mut terrs_by_contractor: HashMap<String, Vec<String>> = HashMap::new();
    for (cid, tid) in contract_terrs {
        terrs_by_contractor.entry(cid).or_default().push(tid);
    }

    let mut contractors_updated = 0_usize;
    let mut osc_facilities_updated = 0_usize;
    let mut partners_inserted = 0_usize;
    let mut touched_terrs: HashMap<String, i64> = HashMap::new();

    db.in_transaction(|tx| {
        for (cid, cnpj_raw, existing_meta) in &contractors {
            let d = digits_only(cnpj_raw);
            if d.len() != 14 {
                continue;
            }
            let basico = &d[..8];
            let emp = empresas.get(basico);
            let est = estabs.get(&d);
            let socs = socios.get(basico);
            if emp.is_none() && est.is_none() && socs.is_none() {
                continue;
            }
            contractors_updated += 1;
            let capital_social_brl = emp
                .and_then(|e| e.capital_social_cents)
                .map(|c| (c as f64) / 100.0);
            let mut extra_overlay = match json!({
                "rfb_bulk_enriched": true,
                "razao_social_rfb": emp.and_then(|e| e.razao_social.as_deref()),
                "natureza_juridica": emp.and_then(|e| e.natureza_juridica.as_deref()),
                "capital_social": capital_social_brl,
                "capital_social_cents": emp.and_then(|e| e.capital_social_cents),
                "porte_empresa": emp.and_then(|e| e.porte.as_deref()),
                "nome_fantasia": est.and_then(|e| e.nome_fantasia.as_deref()),
                "situacao_cadastral": est.and_then(|e| e.situacao_cadastral.as_deref()),
                "data_abertura": est.and_then(|e| e.data_abertura.as_deref()),
                "cnae_principal": est.and_then(|e| e.cnae_principal.as_deref()),
                "endereco": est.and_then(|e| e.endereco.as_deref()),
                "endereco_rfb": est.and_then(|e| e.endereco.as_deref()),
                "rfb_payload_sha256": combined_sha,
            }) {
                Value::Object(m) => m,
                _ => serde_json::Map::new(),
            };
            if let Some(abertura_iso) = est
                .and_then(|e| e.data_abertura.as_deref())
                .and_then(normalize_iso_date)
            {
                extra_overlay.insert(
                    String::from("data_abertura_iso"),
                    Value::String(abertura_iso),
                );
            }

            let mut partner_entries: Vec<(String, Option<String>)> = Vec::new();
            if let Some(soc_list) = socs {
                for s in soc_list {
                    let doc_hash = compute_qsa_partner_doc_hash(&s.nome_socio, Some(&s.doc_masked));
                    partner_entries.push((doc_hash.clone(), s.data_entrada.clone()));
                    let role = if let Some(ref dt) = s.data_entrada {
                        format!("{} (Desde {dt})", s.qualificacao)
                    } else {
                        s.qualificacao.clone()
                    };
                    let masked_opt = (!s.doc_masked.is_empty()).then_some(s.doc_masked.as_str());
                    let changed = tx.execute(
                        "INSERT INTO contractor_partners_qsa (
                            contractor_id, partner_name, partner_doc_hash, cpf_cnpj_socio, role_description, reference_year, source_name
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'Receita Federal — Dados Abertos CNPJ/QSA Bulk')
                         ON CONFLICT(contractor_id, partner_doc_hash, reference_year) DO UPDATE SET
                            cpf_cnpj_socio = COALESCE(excluded.cpf_cnpj_socio, contractor_partners_qsa.cpf_cnpj_socio)",
                        &[
                            SqlParam::from(cid),
                            SqlParam::from(&s.nome_socio),
                            SqlParam::from(doc_hash),
                            SqlParam::from(masked_opt),
                            SqlParam::from(role),
                            SqlParam::Int(ref_year),
                        ],
                    )?;
                    partners_inserted += changed as usize;
                }
            }
            let merged = build_qsa_contractor_metadata_json(
                existing_meta,
                None,
                &partner_entries,
                Some(extra_overlay),
            );
            tx.execute(
                "UPDATE contractors SET metadata_json = ?1 WHERE id = ?2",
                &[SqlParam::from(&merged), SqlParam::from(cid)],
            )?;
            if let Some(tids) = terrs_by_contractor.get(cid) {
                for tid in tids {
                    *touched_terrs.entry(tid.clone()).or_insert(0) += 1;
                }
            }
        }

        for (fid, tid, ext, existing_meta) in &osc_facilities {
            let d = digits_only(ext);
            if d.len() != 14 {
                continue;
            }
            let basico = &d[..8];
            let emp = empresas.get(basico);
            let est = estabs.get(&d);
            if emp.is_none() && est.is_none() {
                continue;
            }
            osc_facilities_updated += 1;
            let overlay = json!({
                "rfb_bulk_enriched": true,
                "situacao_cadastral": est.and_then(|e| e.situacao_cadastral.as_deref()),
                "data_abertura": est.and_then(|e| e.data_abertura.as_deref()),
                "cnae_principal": est.and_then(|e| e.cnae_principal.as_deref()),
                "capital_social_cents": emp.and_then(|e| e.capital_social_cents),
            })
            .to_string();
            let merged = merge_json_objects(existing_meta, &overlay);
            tx.execute(
                "UPDATE public_facilities SET metadata_json = ?1, updated_at = ?2 WHERE id = ?3",
                &[SqlParam::from(merged), SqlParam::from(&now), SqlParam::from(fid)],
            )?;
            *touched_terrs.entry(tid.clone()).or_insert(0) += 1;
        }

        for (tid, cnt) in &touched_terrs {
            upsert_data_provenance_db(
                tx,
                tid,
                "A",
                "rfb_qsa",
                "Receita Federal — Dados Abertos CNPJ/QSA Bulk",
                "ingested",
                Some(ref_year),
                *cnt,
                Some(RFB_CNPJ_WEBDAV_ROOT),
                Some(&combined_sha),
                &format!("{cnt} CNPJs/OSCs enriquecidos via base bulk oficial RFB CNPJ."),
                &now,
            )?;
        }
        Ok(())
    })?;

    Ok(QsaBulkSyncReport {
        source_url: String::from(RFB_CNPJ_WEBDAV_ROOT),
        target_cnpjs_count: target_cnpjs.len(),
        zip_files_processed: zip_files.len(),
        empresas_matched: empresas.len(),
        estabelecimentos_matched: estabs.len(),
        socios_matched: socios.values().map(Vec::len).sum(),
        contractors_updated,
        osc_facilities_updated,
        partners_inserted,
        payload_sha256: Some(combined_sha),
    })
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;

    #[test]
    fn empty_qsa_distinguishes_inapplicable_sa_and_ei_from_measured_zero() {
        let sa = QsaCompanyResult {
            cnpj_digits: String::from("00000000000191"),
            razao_social: Some(String::from("BANCO DO BRASIL S.A.")),
            natureza_juridica: Some(String::from("203-8 - Sociedade de Economia Mista")),
            codigo_natureza_juridica: Some(2046),
            data_inicio_atividade: None,
            partners: Vec::new(),
            source_url: String::from("https://brasilapi.com.br/api/cnpj/v1/00000000000191"),
            payload_sha256: String::from("abc"),
        };
        assert!(matches!(
            classify_qsa_company_outcome(&sa),
            OfficialFetchOutcome::Inapplicable { .. }
        ));

        let ei = QsaCompanyResult {
            cnpj_digits: String::from("12345678000195"),
            razao_social: Some(String::from("JOAO DA SILVA")),
            natureza_juridica: Some(String::from("213-5 - Empresário (Individual)")),
            codigo_natureza_juridica: Some(2135),
            data_inicio_atividade: None,
            partners: Vec::new(),
            source_url: String::from("https://brasilapi.com.br/api/cnpj/v1/12345678000195"),
            payload_sha256: String::from("def"),
        };
        assert!(matches!(
            classify_qsa_company_outcome(&ei),
            OfficialFetchOutcome::Inapplicable { .. }
        ));

        let ltda_empty = QsaCompanyResult {
            cnpj_digits: String::from("98765432000100"),
            razao_social: Some(String::from("EMPRESA EXEMPLO LTDA")),
            natureza_juridica: Some(String::from("206-2 - Sociedade Empresária Limitada")),
            codigo_natureza_juridica: Some(2062),
            data_inicio_atividade: None,
            partners: Vec::new(),
            source_url: String::from("https://brasilapi.com.br/api/cnpj/v1/98765432000100"),
            payload_sha256: String::from("ghi"),
        };
        assert!(matches!(
            classify_qsa_company_outcome(&ltda_empty),
            OfficialFetchOutcome::MeasuredZero { .. }
        ));
    }

    #[tokio::test]
    async fn sync_rfb_qsa_bulk_semi_joins_contractors_and_oscs_with_masked_cpf() {
        use std::io::Write;
        use capiba_store::db::open_connection;

        let base = std::env::temp_dir().join(format!("capiba-rfb-bulk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let raw_dir = base.join("raw");
        let rfb_dir = raw_dir.join("rfb_cnpj");
        std::fs::create_dir_all(&rfb_dir).expect("mkdir");
        let db_path = base.join("test.db");
        let db = CivicSqlDb::open_sqlite(&db_path).expect("open");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, created_at)
                 VALUES ('br-pe-recife', NULL, 'municipality', 'Recife', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO policy_domains (code, popular_label, loa_function_code)
                 VALUES ('educacao', 'Educação', '12') ON CONFLICT DO NOTHING",
                &[],
            )?;
            tx.execute(
                "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, created_at)
                 VALUES ('pref-rec', 'Prefeitura', 'executive', 'executive_head', 'municipal', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO contractors (id, cnpj, legal_name, source_name, created_at)
                 VALUES ('ctr-1', '12345678000199', 'Empresa Alvo LTDA', 'PNCP', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO public_contracts (id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code, object_summary, initial_value_cents, start_date, source_name, updated_at)
                 VALUES ('pc-1', 'CT-1', 'ctr-1', 'pref-rec', 'br-pe-recife', 'educacao', 'Merenda', 10000, '2026-01-01', 'PNCP', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let make_zip = |fname: &str, inner: &str, body: &[u8]| {
            let f = File::create(rfb_dir.join(fname)).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            zw.start_file(inner, zip::write::SimpleFileOptions::default()).unwrap();
            zw.write_all(body).unwrap();
            zw.finish().unwrap();
        };
        make_zip(
            "Empresas0.zip",
            "Empresas0.csv",
            b"\"12345678\";\"EMPRESA ALVO LTDA\";\"2062\";\"49\";\"500000,00\";\"03\";\"\"\n\"99999999\";\"IGNORADA\";\"2062\";\"49\";\"100,00\";\"01\";\"\"\n",
        );
        make_zip(
            "Estabelecimentos0.zip",
            "Estabelecimentos0.csv",
            b"\"12345678\";\"0001\";\"99\";\"1\";\"ALVO FANTASIA\";\"02\";\"20200101\";\"00\";\"\";\"\";\"20200101\";\"4711302\";\"\";\"RUA\";\"DA AURORA\";\"10\";\"\";\"BOA VISTA\";\"50050000\";\"PE\";\"2531\"\n",
        );
        make_zip(
            "Socios0.zip",
            "Socios0.csv",
            b"\"12345678\";\"2\";\"SOCIO EXEMPLO\";\"***456789**\";\"49\";\"20200101\"\n",
        );

        let rep = sync_rfb_qsa_bulk_db(&db, &raw_dir, false)
            .await
            .expect("sync rfb bulk");
        assert_eq!(rep.empresas_matched, 1);
        assert_eq!(rep.estabelecimentos_matched, 1);
        assert_eq!(rep.socios_matched, 1);
        assert_eq!(rep.contractors_updated, 1);
        assert_eq!(rep.partners_inserted, 1);

        let conn = open_connection(&db_path).expect("conn");
        let (src_name, meta, partner_doc, partner_yr): (String, String, Option<String>, i64) = conn
            .query_row(
                "SELECT c.source_name, c.metadata_json, q.cpf_cnpj_socio, q.reference_year
                 FROM contractors c
                 JOIN contractor_partners_qsa q ON q.contractor_id = c.id
                 WHERE c.id = 'ctr-1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .expect("meta");
        assert_eq!(src_name, "PNCP");
        assert_eq!(partner_yr, i64::from(Utc::now().year()));
        assert!(meta.contains("\"capital_social\":500000.0"));
        assert!(meta.contains("\"capital_social_cents\":50000000"));
        assert!(meta.contains("\"cnae_principal\":\"4711302\""));
        assert!(meta.contains("\"data_abertura\":\"20200101\""));
        let parsed_meta: Value = serde_json::from_str(&meta).expect("meta json");
        let expected_hash = compute_qsa_partner_doc_hash("SOCIO EXEMPLO", Some("***456789**"));
        assert_eq!(
            parsed_meta["qsa_partner_entries"][&expected_hash]["data_entrada_sociedade"],
            "2020-01-01"
        );
        assert_eq!(partner_doc.as_deref(), Some("***456789**"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn qsa_aggregates_territory_outcome_by_priority_and_preserves_source_name_and_partner_entry_dates() {
        // 1) Outcome aggregation: Ingested > MeasuredZero > Inapplicable > SourceUnavailable
        let unavailable: OfficialFetchOutcome<Vec<QsaPartner>> =
            OfficialFetchOutcome::SourceUnavailable {
                source_url: String::from("https://brasilapi.com.br/api/cnpj/v1/1"),
                detail: String::from("timeout"),
            };
        let inapp = OfficialFetchOutcome::Inapplicable {
            reference_year: Some(2026),
            source_url: String::from("https://brasilapi.com.br/api/cnpj/v1/2"),
            payload_sha256: String::from("h2"),
            detail: String::from("MEI"),
        };
        let zero = OfficialFetchOutcome::MeasuredZero {
            reference_year: Some(2026),
            source_url: String::from("https://brasilapi.com.br/api/cnpj/v1/3"),
            payload_sha256: String::from("h3"),
            detail: String::from("0 socios"),
        };
        let ing = OfficialFetchOutcome::Ingested {
            items: vec![QsaPartner {
                nome_socio: String::from("MARIA"),
                doc_masked: None,
                qualificacao: None,
                data_entrada: Some(String::from("2021-05-10")),
            }],
            reference_year: Some(2026),
            source_url: String::from("https://brasilapi.com.br/api/cnpj/v1/4"),
            payload_sha256: String::from("h4"),
            detail: String::from("1 socio"),
        };

        let m1 = merge_qsa_territory_outcome(Some(unavailable.clone()), inapp.clone());
        assert!(matches!(m1, OfficialFetchOutcome::Inapplicable { .. }));
        let m2 = merge_qsa_territory_outcome(Some(m1), zero.clone());
        assert!(matches!(m2, OfficialFetchOutcome::MeasuredZero { .. }));
        let m3 = merge_qsa_territory_outcome(Some(m2), ing.clone());
        assert!(matches!(m3, OfficialFetchOutcome::Ingested { .. }));
        // Lower-priority outcome arriving later must not downgrade Ingested
        let m4 = merge_qsa_territory_outcome(Some(m3), unavailable);
        assert!(matches!(m4, OfficialFetchOutcome::Ingested { .. }));

        // 2) persist_qsa_company_result_db keeps contractors.source_name and stores ISO data_entrada_sociedade + data_abertura in metadata_json
        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem db");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO contractors (id, cnpj, legal_name, source_name, metadata_json, created_at)
                 VALUES ('ctr-pncp', '11222333000181', 'CONSTRUTORA LTDA', 'PNCP Oficial', '{\"pncp_tag\":true}', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            let res = QsaCompanyResult {
                cnpj_digits: String::from("11222333000181"),
                razao_social: Some(String::from("CONSTRUTORA LTDA")),
                natureza_juridica: Some(String::from("206-2 - Sociedade Empresária Limitada")),
                codigo_natureza_juridica: Some(2062),
                data_inicio_atividade: Some(String::from("15/03/2018")),
                partners: vec![QsaPartner {
                    nome_socio: String::from("CARLOS SOCIO"),
                    doc_masked: Some(String::from("12345678901")),
                    qualificacao: Some(String::from("Sócio-Administrador")),
                    data_entrada: Some(String::from("20200601")),
                }],
                source_url: String::from("https://brasilapi.com.br/api/cnpj/v1/11222333000181"),
                payload_sha256: String::from("sha-qsa"),
            };
            let ins = persist_qsa_company_result_db(tx, "ctr-pncp", &res)?;
            assert_eq!(ins, 1);
            Ok(())
        })
        .expect("persist qsa");

        let rows = db
            .query_rows(
                "SELECT c.source_name, c.metadata_json, q.partner_doc_hash, q.reference_year
                 FROM contractors c
                 JOIN contractor_partners_qsa q ON q.contractor_id = c.id
                 WHERE c.id = 'ctr-pncp'",
                &[],
            )
            .expect("query ctr");
        assert_eq!(rows[0].get_string(0).unwrap(), "PNCP Oficial");
        let meta: Value = serde_json::from_str(&rows[0].get_string(1).unwrap()).expect("json");
        assert_eq!(meta["pncp_tag"], true);
        assert_eq!(meta["data_abertura"], "2018-03-15");
        let doc_hash = rows[0].get_string(2).unwrap();
        assert_eq!(
            meta["qsa_partner_entries"][&doc_hash]["data_entrada_sociedade"],
            "2020-06-01"
        );
        assert_eq!(rows[0].get_i64(3).unwrap(), i64::from(Utc::now().year()));
    }
}

