//! TCU Consolidated Clearances APF connector (TCU / CNJ / CEIS / CNEP).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use chrono::{Datelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::csv::digits_only;
use crate::common::hash::sha256_hex;
use crate::common::http::{build_http_client, get_bytes_with_retry};
use crate::common::{checked_scale_metric_x10000, cnpj_root_8, merge_json_objects};

use super::INDICATOR_UPSERT_SQL;

pub const TCU_CERTIDOES_BASE_URL: &str =
    "https://certidoes-apf.apps.tcu.gov.br/api/rest/publico/certidoes";

const TCU_POLITE_DELAY_MS: u64 = 400;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TcuCertidaoFinding {
    pub issuer: String,
    pub emissor_raw: String,
    pub tipo: String,
    pub situacao: String,
    pub descricao: String,
    pub data_hora_emissao: Option<String>,
    pub is_consta: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TcuCertidoesSyncReport {
    pub status: String,
    pub cnpjs_checked: usize,
    pub cnpjs_with_findings: usize,
    pub contractors_updated: usize,
    pub indicators_upserted: usize,
    pub detail: String,
}

fn normalize_tcu_issuer(emissor_raw: &str, tipo: &str) -> String {
    let norm = normalize_pt_ascii(emissor_raw).to_ascii_uppercase();
    let tipo_norm = normalize_pt_ascii(tipo).to_ascii_uppercase();
    if norm.contains("TCU") {
        String::from("TCU")
    } else if norm.contains("CNJ") || tipo_norm.contains("CNIA") {
        String::from("CNJ")
    } else if norm.contains("IBAMA") {
        String::from("IBAMA")
    } else if norm.contains("PGFN") {
        String::from("PGFN")
    } else if norm.contains("PORTAL DA TRANSPARENCIA") || norm.contains("CGU") {
        String::from("CGU")
    } else if norm.is_empty() {
        String::from("TCU")
    } else {
        norm
    }
}

pub(crate) fn is_tcu_situacao_consta(situacao: &str) -> bool {
    let up = normalize_pt_ascii(situacao).to_ascii_uppercase();
    up.contains("CONSTA") && !up.contains("NADA") && !up.contains("INDISPONIVEL")
}

pub(crate) fn parse_tcu_certidoes_response(
    raw_bytes: &[u8],
) -> Result<Vec<TcuCertidaoFinding>, String> {
    let val: Value = serde_json::from_slice(raw_bytes)
        .map_err(|e| format!("JSON inválido TCU Certidões: {e}"))?;
    let Some(arr) = val.get("certidoes").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for it in arr {
        let emissor_raw = it
            .get("emissor")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        let tipo = it
            .get("tipo")
            .and_then(Value::as_str)
            .unwrap_or("Certidao")
            .trim()
            .to_owned();
        let situacao = it
            .get("situacao")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        let descricao = it
            .get("descricao")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        let data_hora_emissao = it
            .get("dataHoraEmissao")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let issuer = normalize_tcu_issuer(&emissor_raw, &tipo);
        let is_consta = is_tcu_situacao_consta(&situacao);
        out.push(TcuCertidaoFinding {
            issuer,
            emissor_raw,
            tipo,
            situacao,
            descricao,
            data_hora_emissao,
            is_consta,
        });
    }
    Ok(out)
}

pub async fn sync_tcu_certidoes_db(
    db: &CivicSqlDb,
    online: bool,
    limit: Option<usize>,
) -> StoreResult<TcuCertidoesSyncReport> {
    db.init_schema()?;

    let contractors: Vec<(String, String, String)> = db
        .query_rows(
            "SELECT id, cnpj, COALESCE(metadata_json, '{}')
             FROM contractors
             ORDER BY CASE WHEN metadata_json LIKE '%tcu_certidoes%' THEN 1 ELSE 0 END, id ASC",
            &[],
        )?
        .into_iter()
        .filter_map(|r| Some((r.get_string(0).ok()?, r.get_string(1).ok()?, r.get_string(2).ok()?)))
        .collect();

    // Optionally include 14-digit PJ partner CNPJs from QSA — never 11-digit CPFs
    let qsa_pj_rows: Vec<(String, String)> = db
        .query_rows(
            "SELECT DISTINCT contractor_id, cpf_cnpj_socio
             FROM contractor_partners_qsa
             WHERE cpf_cnpj_socio IS NOT NULL",
            &[],
        )?
        .into_iter()
        .filter_map(|r| Some((r.get_string(0).ok()?, r.get_string(1).ok()?)))
        .collect();

    let mut targets_by_cnpj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut existing_meta_by_cid: HashMap<String, String> = HashMap::new();
    for (cid, cnpj_raw, meta) in contractors {
        existing_meta_by_cid.insert(cid.clone(), meta);
        let d = digits_only(&cnpj_raw);
        if d.len() == 14 {
            targets_by_cnpj.entry(d).or_default().push(cid);
        }
    }
    for (cid, doc_raw) in qsa_pj_rows {
        if doc_raw.contains('*') {
            continue;
        }
        let d = digits_only(&doc_raw);
        if d.len() == 14 {
            targets_by_cnpj.entry(d).or_default().push(cid);
        }
    }

    let mut cnpj_list: Vec<String> = targets_by_cnpj.keys().cloned().collect();
    if let Some(n) = limit.filter(|&v| v > 0) {
        cnpj_list.truncate(n);
    }

    if !online || cnpj_list.is_empty() {
        return Ok(TcuCertidoesSyncReport {
            status: String::from("source_unavailable"),
            cnpjs_checked: 0,
            cnpjs_with_findings: 0,
            contractors_updated: 0,
            indicators_upserted: 0,
            detail: String::from(
                "Modo offline ou sem CNPJs contratados/QSA PJ para consultar no TCU.",
            ),
        });
    }

    let Ok(client) = build_http_client(20) else {
        return Ok(TcuCertidoesSyncReport {
            status: String::from("source_unavailable"),
            cnpjs_checked: 0,
            cnpjs_with_findings: 0,
            contractors_updated: 0,
            indicators_upserted: 0,
            detail: String::from("Falha ao inicializar cliente HTTP TCU Certidões."),
        });
    };

    let mut results_by_cnpj: HashMap<String, (Vec<TcuCertidaoFinding>, String, String)> =
        HashMap::new();
    for (idx, cnpj) in cnpj_list.iter().enumerate() {
        if idx > 0 {
            tokio::time::sleep(Duration::from_millis(TCU_POLITE_DELAY_MS)).await;
        }
        let url = format!("{TCU_CERTIDOES_BASE_URL}/{cnpj}?seEmitirPDF=false");
        let Ok((status, bytes)) = get_bytes_with_retry(&client, &url, &[], 2).await else {
            continue;
        };
        if !(200..300).contains(&status) {
            continue;
        }
        if let Ok(findings) = parse_tcu_certidoes_response(&bytes)
            && !findings.is_empty()
        {
            results_by_cnpj.insert(cnpj.clone(), (findings, url, sha256_hex(&bytes)));
        }
    }

    if results_by_cnpj.is_empty() {
        return Ok(TcuCertidoesSyncReport {
            status: String::from("source_unavailable"),
            cnpjs_checked: cnpj_list.len(),
            cnpjs_with_findings: 0,
            contractors_updated: 0,
            indicators_upserted: 0,
            detail: String::from("API TCU Certidões Consolidadas indisponível ou sem retorno válido."),
        });
    }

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
    let ref_year = i64::from(Utc::now().year());
    let ref_period = ref_year.to_string();
    let src_name = "TCU — Certidões Consolidadas APF (TCU/CNJ/CEIS/CNEP)";
    let mut cnpjs_with_findings = 0_usize;
    let mut contractors_updated = 0_usize;
    let mut indicators_upserted = 0_usize;
    let mut terr_checked: HashMap<String, HashSet<String>> = HashMap::new();
    let mut terr_consta: HashMap<String, HashSet<String>> = HashMap::new();

    db.in_transaction(|tx| {
        for (cnpj, (findings, url, sha)) in &results_by_cnpj {
            let consta_list: Vec<&TcuCertidaoFinding> =
                findings.iter().filter(|f| f.is_consta).collect();
            if !consta_list.is_empty() {
                cnpjs_with_findings += 1;
            }
            let Some(cids) = targets_by_cnpj.get(cnpj) else {
                continue;
            };
            let certidoes_json: Vec<Value> = findings
                .iter()
                .map(|f| {
                    json!({
                        "issuer": f.issuer,
                        "emissor": f.emissor_raw,
                        "tipo": f.tipo,
                        "situacao": f.situacao,
                        "descricao": f.descricao,
                        "dataHoraEmissao": f.data_hora_emissao,
                    })
                })
                .collect();
            let multi_issuer_sanctions: Vec<Value> = consta_list
                .iter()
                .map(|f| {
                    json!({
                        "issuer": f.issuer,
                        "registry": f.tipo,
                        "code": format!("{}-{}", f.issuer, f.tipo),
                        "category": if f.descricao.is_empty() { f.situacao.clone() } else { f.descricao.clone() },
                        "situacao": f.situacao,
                    })
                })
                .collect();

            for cid in cids {
                let base_meta = existing_meta_by_cid
                    .get(cid)
                    .map(String::as_str)
                    .unwrap_or("{}");
                let overlay = json!({
                    "cnpj_root_8": cnpj_root_8(cnpj),
                    "tcu_match_scope": "cnpj_exact",
                    "tcu_consta": !consta_list.is_empty(),
                    "tcu_certidoes": certidoes_json,
                    "multi_issuer_sanctions": multi_issuer_sanctions,
                    "tcu_certidao_url": url,
                    "tcu_certidao_sha256": sha,
                    "tcu_certidao_checked_at": now,
                })
                .to_string();
                let merged = merge_json_objects(base_meta, &overlay);
                existing_meta_by_cid.insert(cid.clone(), merged.clone());
                tx.execute(
                    "UPDATE contractors SET metadata_json = ?1 WHERE id = ?2",
                    &[SqlParam::from(merged), SqlParam::from(cid)],
                )?;
                contractors_updated += 1;

                if let Some(tids) = terrs_by_contractor.get(cid) {
                    for tid in tids {
                        terr_checked
                            .entry(tid.clone())
                            .or_default()
                            .insert(cid.clone());
                        if !consta_list.is_empty() {
                            terr_consta
                                .entry(tid.clone())
                                .or_default()
                                .insert(cid.clone());
                        }
                    }
                }
            }
        }

        for (tid, checked_set) in &terr_checked {
            let checked_cnt = checked_set.len();
            let consta_cnt = terr_consta.get(tid).map_or(0, HashSet::len);
            for (k, v) in [
                ("tcu_certidoes_consultadas_qtd", checked_cnt as f64),
                ("tcu_certidoes_consta_qtd", consta_cnt as f64),
            ] {
                if let Some(scaled) = checked_scale_metric_x10000(v) {
                    tx.execute(
                        INDICATOR_UPSERT_SQL,
                        &[
                            SqlParam::from(tid),
                            SqlParam::from(k),
                            SqlParam::Int(scaled),
                            SqlParam::from("entidades"),
                            SqlParam::Int(ref_year),
                            SqlParam::from(src_name),
                            SqlParam::from(TCU_CERTIDOES_BASE_URL),
                            SqlParam::Int(0),
                            SqlParam::from(&ref_period),
                            SqlParam::from(&now),
                        ],
                    )?;
                    indicators_upserted += 1;
                }
            }
            let meta = ProvenanceMeta {
                source_total_records: Some(checked_cnt as i64),
                is_truncated: false,
                reference_period: Some(&ref_period),
                is_provisional: false,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                tid,
                "A",
                "tcu_certidoes_apf",
                src_name,
                if consta_cnt > 0 {
                    "ingested"
                } else {
                    "measured_zero"
                },
                Some(ref_year),
                checked_cnt as i64,
                Some(TCU_CERTIDOES_BASE_URL),
                None,
                &format!(
                    "TCU Certidões Consolidadas: {checked_cnt} contratadas consultadas, {consta_cnt} com apontamento CONSTA (TCU/CNJ/CEIS/CNEP)."
                ),
                &now,
                &meta,
            )?;
        }
        Ok(())
    })?;

    Ok(TcuCertidoesSyncReport {
        status: String::from("ingested"),
        cnpjs_checked: results_by_cnpj.len(),
        cnpjs_with_findings,
        contractors_updated,
        indicators_upserted,
        detail: format!(
            "TCU Certidões: {} CNPJs consultados ({} com CONSTA), {} registros de contratadas atualizados.",
            results_by_cnpj.len(),
            cnpjs_with_findings,
            contractors_updated
        ),
    })
}
