//! Conector Oficial de QSA da Receita Federal (BrasilAPI / Minha Receita) — Eixo A.

use std::collections::HashSet;
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::db::{Connection, init_schema, open_connection};
use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::territory_repo::upsert_data_provenance;
use chrono::{Datelike, Utc};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::hash::sha256_hex;
use crate::common::http::build_http_client;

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
    pub data_inicio_atividade: Option<String>,
    pub partners: Vec<QsaPartner>,
    pub source_url: String,
    pub payload_sha256: String,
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
                data_inicio_atividade: inicio,
                partners,
                source_url: url,
                payload_sha256: hash,
            });
        }
    }
    None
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
    let candidates: Vec<(String, String)> = {
        let conn = open_connection(db_path)?;
        init_schema(&conn)?;
        let mut stmt = conn.prepare(
            "SELECT c.id, c.cnpj
             FROM contractors c
             WHERE NOT EXISTS (SELECT 1 FROM contractor_partners_qsa q WHERE q.contractor_id = c.id)
             LIMIT ?1",
        )?;
        let rows: Vec<(String, String)> = stmt
            .query_map([limit as i64], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };

    let mut checked = 0_usize;
    let mut enriched = 0_usize;
    let mut partners_inserted = 0_usize;

    for (cid, cnpj) in candidates {
        checked += 1;
        if let Some(res) = fetch_rfb_qsa_for_cnpj(&cnpj, online).await {
            let now = utc_now_iso();
            let mut conn = open_connection(db_path)?;
            let tx = conn.transaction()?;
            if let Some(ref inicio) = res.data_inicio_atividade {
                // Registra data de abertura real no source_name para auditoria < 180 dias
                tx.execute(
                    "UPDATE contractors SET source_name = ?1 WHERE id = ?2",
                    params![format!("Receita Federal QSA (Abertura: {inicio})"), cid],
                )?;
            }
            {
                let mut qstmt = tx.prepare(
                    "INSERT INTO contractor_partners_qsa (
                        contractor_id, partner_name, partner_doc_hash, role_description, reference_year, source_name
                     ) VALUES (?1, ?2, ?3, ?4, 2026, 'Receita Federal — Dados Abertos CNPJ/QSA')",
                )?;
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
                    qstmt.execute(params![cid, p.nome_socio, doc_hash, role])?;
                    partners_inserted += 1;
                }
            }
            // Atualiza proveniência `rfb_qsa` dos territórios onde essa contratada possui contratos
            let terrs: Vec<String> = {
                let mut ts = tx.prepare(
                    "SELECT DISTINCT territory_id FROM public_contracts WHERE contractor_id = ?1",
                )?;
                let rows: Vec<String> = ts
                    .query_map([&cid], |r| r.get(0))?
                    .collect::<Result<Vec<_>, _>>()?;
                rows
            };
            for tid in terrs {
                upsert_data_provenance(
                    &tx,
                    &tid,
                    "A",
                    "rfb_qsa",
                    "Receita Federal — QSA (Quadro de Sócios de Contratadas/OSCs)",
                    "ingested",
                    Some(2026),
                    res.partners.len() as i64,
                    Some(&res.source_url),
                    Some(&res.payload_sha256),
                    "Sócios reais ingeridos via Receita Federal QSA para contratada ativa.",
                    &now,
                )?;
            }
            tx.commit()?;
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

pub(crate) fn persist_qsa_company_result(
    tx: &Connection,
    contractor_id: &str,
    res: &QsaCompanyResult,
) -> StoreResult<usize> {
    if let Some(ref inicio) = res.data_inicio_atividade {
        tx.execute(
            "UPDATE contractors SET source_name = ?1 WHERE id = ?2",
            params![format!("Receita Federal QSA (Abertura: {inicio})"), contractor_id],
        )?;
    }

    let mut existing_hashes: HashSet<String> = {
        let mut q = tx.prepare(
            "SELECT partner_doc_hash FROM contractor_partners_qsa WHERE contractor_id = ?1",
        )?;
        let rows: Vec<String> = q
            .query_map([contractor_id], |r| r.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter().collect()
    };

    let ref_year = i64::from(Utc::now().year());
    let mut inserted = 0_usize;
    let mut ins = tx.prepare(
        "INSERT INTO contractor_partners_qsa (
            contractor_id, partner_name, partner_doc_hash, role_description, reference_year, source_name
         ) VALUES (?1, ?2, ?3, ?4, ?5, 'Receita Federal — Dados Abertos CNPJ/QSA')",
    )?;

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
        ins.execute(params![contractor_id, p.nome_socio, doc_hash, role, ref_year])?;
        inserted += 1;
    }

    Ok(inserted)
}

