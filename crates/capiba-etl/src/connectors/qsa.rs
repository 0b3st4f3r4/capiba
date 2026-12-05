//! Conector Oficial de QSA da Receita Federal (BrasilAPI / Minha Receita) — Eixo A.

use std::collections::HashSet;
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::db::Connection;
use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam, SqliteConnRef};
use chrono::{Datelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::hash::sha256_hex;
use crate::common::http::build_http_client;
use crate::common::provenance::{OfficialFetchOutcome, record_outcome_provenance_db};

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
pub async fn sync_qsa_for_contractors(
    db_path: &Path,
    online: bool,
    limit: usize,
) -> StoreResult<QsaSyncReport> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    sync_qsa_for_contractors_db(&db, online, limit).await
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

    for (cid, cnpj) in candidates {
        checked += 1;
        if let Some(res) = fetch_rfb_qsa_for_cnpj(&cnpj, online).await {
            let now = utc_now_iso();
            let inserted = db.in_transaction(|tx| {
                if let Some(ref inicio) = res.data_inicio_atividade {
                    // Registra data de abertura real no source_name para auditoria < 180 dias
                    tx.execute(
                        "UPDATE contractors SET source_name = ?1 WHERE id = ?2",
                        &[
                            SqlParam::from(format!("Receita Federal QSA (Abertura: {inicio})")),
                            SqlParam::from(&cid),
                        ],
                    )?;
                }
                let mut ins_cnt = 0_usize;
                for p in &res.partners {
                    let doc_sig = format!(
                        "{}|{}",
                        normalize_pt_ascii(&p.nome_socio),
                        p.doc_masked.as_deref().unwrap_or("")
                    );
                    let doc_hash = sha256_hex(doc_sig.as_bytes());
                    let role = p
                        .qualificacao
                        .as_deref()
                        .unwrap_or("Sócio-Administrador");
                    let changed = tx.execute(
                        "INSERT INTO contractor_partners_qsa (
                            contractor_id, partner_name, partner_doc_hash, role_description, reference_year, source_name
                         ) VALUES (?1, ?2, ?3, ?4, 2026, 'Receita Federal — Dados Abertos CNPJ/QSA')
                         ON CONFLICT DO NOTHING",
                        &[
                            SqlParam::from(&cid),
                            SqlParam::from(&p.nome_socio),
                            SqlParam::from(doc_hash),
                            SqlParam::from(role),
                        ],
                    )?;
                    ins_cnt += changed as usize;
                }
                // Atualiza proveniência `rfb_qsa` dos territórios onde essa contratada possui contratos
                let terr_rows = tx.query_rows(
                    "SELECT DISTINCT territory_id FROM public_contracts WHERE contractor_id = ?1",
                    &[SqlParam::from(&cid)],
                )?;
                let outcome = classify_qsa_company_outcome(&res);
                for tr in terr_rows {
                    let tid = tr.get_string(0)?;
                    record_outcome_provenance_db(
                        tx,
                        &tid,
                        "A",
                        "rfb_qsa",
                        "Receita Federal — QSA (Quadro de Sócios de Contratadas/OSCs)",
                        &outcome,
                        |v| v.len() as i64,
                        &now,
                    )?;
                }
                Ok(ins_cnt)
            })?;
            partners_inserted += inserted;
            enriched += 1;
        }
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
    if let Some(ref inicio) = res.data_inicio_atividade {
        tx.execute(
            "UPDATE contractors SET source_name = ?1 WHERE id = ?2",
            &[
                SqlParam::from(format!("Receita Federal QSA (Abertura: {inicio})")),
                SqlParam::from(contractor_id),
            ],
        )?;
    }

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

    for p in &res.partners {
        let doc_hash = compute_qsa_partner_doc_hash(&p.nome_socio, p.doc_masked.as_deref());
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
                contractor_id, partner_name, partner_doc_hash, role_description, reference_year, source_name
             ) VALUES (?1, ?2, ?3, ?4, ?5, 'Receita Federal — Dados Abertos CNPJ/QSA')
             ON CONFLICT DO NOTHING",
            &[
                SqlParam::from(contractor_id),
                SqlParam::from(&p.nome_socio),
                SqlParam::from(doc_hash),
                SqlParam::from(role),
                SqlParam::from(ref_year),
            ],
        )?;
        inserted += changed as usize;
    }

    Ok(inserted)
}

#[cfg(test)]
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
}

