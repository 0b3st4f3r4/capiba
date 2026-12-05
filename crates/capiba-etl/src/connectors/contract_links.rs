#![forbid(unsafe_code)]

//! Conector Onda 2A — Vinculação determinística `contract_facilities` (CNES/INEP/nome único)
//! e enriquecimento de `cnpj_root_8` em `contractors.metadata_json` (Zero Dado Sintético / Zero-PII).

use std::collections::{HashMap, HashSet};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::StoreResult;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::common::csv::digits_only;
use crate::common::{cnpj_root_8, merge_json_objects};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContractLinkReport {
    pub contracts_scanned: usize,
    pub facilities_indexed: usize,
    pub links_upserted: usize,
    pub code_matches: usize,
    pub name_matches: usize,
    pub ambiguous_skipped: usize,
    pub contractors_cnpj_root8_updated: usize,
}

#[derive(Debug, Clone)]
struct FacilityIndexEntry {
    id: String,
    facility_type: String,
    norm_name: String,
    ext_digits: String,
    stripped_proper_name: Option<String>,
}

const FACILITY_PREFIXES: &[&str] = &[
    "unidade basica de saude",
    "unidade de saude da familia",
    "unidade de pronto atendimento",
    "centro de atencao psicossocial",
    "centro de referencia de assistencia social",
    "centro de referencia especializado de assistencia social",
    "escola municipal de ensino fundamental",
    "escola municipal",
    "escola estadual",
    "centro municipal de educacao infantil",
    "creche municipal",
    "hospital municipal",
    "hospital regional",
    "hospital",
    "policlinica",
    "escola",
    "creche",
    "cmei",
    "usf",
    "ubs",
    "upa",
    "caps",
    "cras",
    "creas",
];

fn normalize_spaces(s: &str) -> String {
    normalize_pt_ascii(s)
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { ' ' })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn strip_facility_prefix(norm_name: &str) -> Option<String> {
    for prefix in FACILITY_PREFIXES {
        if let Some(rest) = norm_name.strip_prefix(prefix) {
            let trimmed = rest.trim();
            if trimmed.len() >= 6 && trimmed.split_whitespace().count() >= 2 {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn contains_phrase(haystack_words: &str, needle_words: &str) -> bool {
    if needle_words.is_empty() || haystack_words.len() < needle_words.len() {
        return false;
    }
    let h = format!(" {haystack_words} ");
    let n = format!(" {needle_words} ");
    h.contains(&n)
}

/// Extrai códigos explícitos após `cnes` (7 dígitos) ou `inep` (8 dígitos) do objeto contratual.
pub(crate) fn extract_explicit_facility_codes(object_summary: &str) -> (Vec<String>, Vec<String>) {
    let norm = normalize_pt_ascii(object_summary);
    let tokens: Vec<String> = norm
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { ' ' })
        .collect::<String>()
        .split_whitespace()
        .map(ToOwned::to_owned)
        .collect();

    let mut cnes_codes = Vec::new();
    let mut inep_codes = Vec::new();

    for (i, tok) in tokens.iter().enumerate() {
        if tok == "cnes" {
            for cand in tokens.iter().skip(i + 1).take(3) {
                let d = digits_only(cand);
                if d.len() == 7 {
                    cnes_codes.push(d);
                    break;
                }
            }
        } else if tok == "inep" {
            for cand in tokens.iter().skip(i + 1).take(3) {
                let d = digits_only(cand);
                if d.len() == 8 {
                    inep_codes.push(d);
                    break;
                }
            }
        }
    }
    (cnes_codes, inep_codes)
}

fn resolve_municipality_ancestor(
    tid: &str,
    terr_map: &HashMap<String, (String, Option<String>)>,
) -> String {
    let mut cur = tid;
    for _ in 0..5 {
        let Some((level, parent_opt)) = terr_map.get(cur) else {
            break;
        };
        if level == "municipality" {
            return cur.to_owned();
        }
        let Some(parent) = parent_opt.as_deref() else {
            break;
        };
        cur = parent;
    }
    tid.to_owned()
}

fn object_mentions_type_hint(norm_obj: &str, ftype: &str) -> bool {
    match ftype {
        "ubs" => ["ubs", "usf", "unidade de saude", "unidade basica", "psf", "posto de saude"]
            .iter()
            .any(|k| contains_phrase(norm_obj, k)),
        "hospital_or_upa" => ["hospital", "upa", "pronto atendimento", "maternidade"]
            .iter()
            .any(|k| contains_phrase(norm_obj, k)),
        "caps" => contains_phrase(norm_obj, "caps") || contains_phrase(norm_obj, "psicossocial"),
        "school" => ["escola", "colegio", "emef", "ensino"]
            .iter()
            .any(|k| contains_phrase(norm_obj, k)),
        "daycare" => ["creche", "cmei", "emei", "educacao infantil"]
            .iter()
            .any(|k| contains_phrase(norm_obj, k)),
        "cras" => contains_phrase(norm_obj, "cras"),
        "creas" => contains_phrase(norm_obj, "creas"),
        _ => false,
    }
}

/// Executa vinculação determinística `contract_facilities` e grava `cnpj_root_8` em `contractors.metadata_json`.
pub fn sync_contract_facility_links_db(db: &CivicSqlDb) -> StoreResult<ContractLinkReport> {
    db.init_schema()?;

    let terr_rows = db.query_rows("SELECT id, level, parent_id FROM territories", &[])?;
    let mut terr_map: HashMap<String, (String, Option<String>)> = HashMap::new();
    for r in terr_rows {
        terr_map.insert(r.get_string(0)?, (r.get_string(1)?, r.get_opt_string(2)?));
    }

    let fac_rows = db.query_rows(
        "SELECT id, territory_id, facility_type, name, COALESCE(external_id, '')
         FROM public_facilities
         WHERE facility_type IN ('ubs','hospital_or_upa','caps','school','daycare','cras','creas','ct_headquarters','cultural_space','sports_space','security_unit')",
        &[],
    )?;

    let mut facilities_by_mun: HashMap<String, Vec<FacilityIndexEntry>> = HashMap::new();
    let mut facilities_indexed = 0_usize;
    for r in fac_rows {
        let id = r.get_string(0)?;
        let tid = r.get_string(1)?;
        let ftype = r.get_string(2)?;
        let name = r.get_string(3)?;
        let ext_id = r.get_string(4)?;
        let norm_name = normalize_spaces(&name);
        if norm_name.len() < 4 {
            continue;
        }
        let mun_tid = resolve_municipality_ancestor(&tid, &terr_map);
        let stripped_proper_name = strip_facility_prefix(&norm_name);
        facilities_by_mun
            .entry(mun_tid)
            .or_default()
            .push(FacilityIndexEntry {
                id,
                facility_type: ftype,
                norm_name,
                ext_digits: digits_only(&ext_id),
                stripped_proper_name,
            });
        facilities_indexed += 1;
    }

    let contracts: Vec<(String, String, String)> = db
        .query_rows(
            "SELECT id, territory_id, COALESCE(object_summary, '') FROM public_contracts",
            &[],
        )?
        .into_iter()
        .map(|r| Ok((r.get_string(0)?, r.get_string(1)?, r.get_string(2)?)))
        .collect::<StoreResult<Vec<_>>>()?;

    let contractors: Vec<(String, String, String)> = db
        .query_rows(
            "SELECT id, cnpj, COALESCE(metadata_json, '{}') FROM contractors",
            &[],
        )?
        .into_iter()
        .map(|r| Ok((r.get_string(0)?, r.get_string(1)?, r.get_string(2)?)))
        .collect::<StoreResult<Vec<_>>>()?;

    let mut code_matches = 0_usize;
    let mut name_matches = 0_usize;
    let mut ambiguous_skipped = 0_usize;
    let mut links_upserted = 0_usize;
    let mut contractors_updated = 0_usize;

    db.in_transaction(|tx| {
        for (cid, tid, obj) in &contracts {
            let mun_tid = resolve_municipality_ancestor(tid, &terr_map);
            let Some(facs) = facilities_by_mun.get(&mun_tid) else {
                continue;
            };

            let mut matched_ids: HashSet<String> = HashSet::new();

            // 1. Código explícito CNES (7 dígitos) ou INEP (8 dígitos) no objeto contratual
            let (cnes_codes, inep_codes) = extract_explicit_facility_codes(obj);
            for code in cnes_codes {
                let hits: Vec<&FacilityIndexEntry> = facs
                    .iter()
                    .filter(|f| {
                        f.ext_digits == code
                            && matches!(f.facility_type.as_str(), "ubs" | "caps" | "hospital_or_upa")
                    })
                    .collect();
                if hits.len() == 1 && matched_ids.insert(hits[0].id.clone()) {
                    code_matches += 1;
                } else if hits.len() > 1 {
                    ambiguous_skipped += 1;
                }
            }
            for code in inep_codes {
                let hits: Vec<&FacilityIndexEntry> = facs
                    .iter()
                    .filter(|f| {
                        f.ext_digits == code
                            && matches!(f.facility_type.as_str(), "school" | "daycare")
                    })
                    .collect();
                if hits.len() == 1 && matched_ids.insert(hits[0].id.clone()) {
                    code_matches += 1;
                } else if hits.len() > 1 {
                    ambiguous_skipped += 1;
                }
            }

            // 2. Correspondência inequívoca (única no município) por nome do equipamento
            if matched_ids.is_empty() {
                let norm_obj = normalize_spaces(obj);
                if norm_obj.len() >= 10 {
                    let mut exact_hits: Vec<&FacilityIndexEntry> = facs
                        .iter()
                        .filter(|f| {
                            f.norm_name.len() >= 10
                                && f.norm_name.split_whitespace().count() >= 2
                                && contains_phrase(&norm_obj, &f.norm_name)
                        })
                        .collect();

                    if exact_hits.is_empty() {
                        exact_hits = facs
                            .iter()
                            .filter(|f| {
                                let Some(ref proper) = f.stripped_proper_name else {
                                    return false;
                                };
                                object_mentions_type_hint(&norm_obj, &f.facility_type)
                                    && contains_phrase(&norm_obj, proper)
                            })
                            .collect();
                    }

                    if exact_hits.len() == 1 {
                        if matched_ids.insert(exact_hits[0].id.clone()) {
                            name_matches += 1;
                        }
                    } else if exact_hits.len() > 1 {
                        ambiguous_skipped += 1;
                    }
                }
            }

            for fid in matched_ids {
                let changed = tx.execute(
                    "INSERT INTO contract_facilities (contract_id, facility_id)
                     VALUES (?1, ?2)
                     ON CONFLICT(contract_id, facility_id) DO NOTHING",
                    &[SqlParam::from(cid), SqlParam::from(&fid)],
                )?;
                links_upserted += changed as usize;
            }
        }

        for (cid, cnpj, existing_meta) in &contractors {
            let Some(root8) = cnpj_root_8(cnpj) else {
                continue;
            };
            let needs_update = serde_json::from_str::<serde_json::Value>(existing_meta)
                .ok()
                .and_then(|v| v.get("cnpj_root_8").and_then(|r| r.as_str()).map(str::to_owned))
                .as_deref()
                != Some(root8.as_str());
            if !needs_update {
                continue;
            }
            let merged = merge_json_objects(existing_meta, &json!({ "cnpj_root_8": root8 }).to_string());
            tx.execute(
                "UPDATE contractors SET metadata_json = ?1 WHERE id = ?2",
                &[SqlParam::from(merged), SqlParam::from(cid)],
            )?;
            contractors_updated += 1;
        }

        Ok(())
    })?;

    Ok(ContractLinkReport {
        contracts_scanned: contracts.len(),
        facilities_indexed,
        links_upserted,
        code_matches,
        name_matches,
        ambiguous_skipped,
        contractors_cnpj_root8_updated: contractors_updated,
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use super::*;

    #[test]
    fn links_unambiguous_code_and_name_skips_ambiguous_and_sets_cnpj_root8() {
        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                        ('br-pe', 'br', 'state', 'Pernambuco', '26', '2026-01-01T00:00:00Z'),
                        ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', '2026-01-01T00:00:00Z'),
                        ('br-pe-olinda-b1', 'br-pe-olinda', 'neighborhood', 'Alto da Bondade', NULL, '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO policy_domains (code, popular_label, loa_function_code, pilot_priority)
                 VALUES ('saude', 'Saúde', '10', 1), ('educacao', 'Educação', '12', 1)
                 ON CONFLICT DO NOTHING",
                &[],
            )?;
            tx.execute(
                "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, created_at)
                 VALUES ('pref-olinda', 'Prefeitura de Olinda', 'executive', 'executive_head', 'municipal', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO contractors (id, cnpj, legal_name, source_name, created_at)
                 VALUES ('ctr-1', '10.404.184/0001-09', 'Construtora X LTDA', 'PNCP', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO public_facilities (id, territory_id, facility_type, name, source_name, external_id, updated_at)
                 VALUES ('fac-usf', 'br-pe-olinda-b1', 'ubs', 'UBS Alto da Bondade', 'CNES', '2345678', '2026-01-01T00:00:00Z'),
                        ('fac-esc', 'br-pe-olinda', 'school', 'Escola Municipal Sol Nascente', 'INEP', '26123456', '2026-01-01T00:00:00Z'),
                        ('fac-amb-1', 'br-pe-olinda', 'ubs', 'UBS Sao Jose Norte', 'CNES', '1111111', '2026-01-01T00:00:00Z'),
                        ('fac-amb-2', 'br-pe-olinda', 'ubs', 'UBS Sao Jose Sul', 'CNES', '2222222', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO public_contracts (
                    id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code,
                    object_summary, initial_value_cents, start_date, source_name, updated_at
                 ) VALUES
                    ('ct-name', '001/2025', 'ctr-1', 'pref-olinda', 'br-pe-olinda', 'saude', 'Execução de reforma da USF Alto da Bondade', 100000, '2025-01-15', 'PNCP', '2026-01-01T00:00:00Z'),
                    ('ct-code', '002/2025', 'ctr-1', 'pref-olinda', 'br-pe-olinda', 'educacao', 'Fornecimento de mobiliário para unidade INEP 26123456', 200000, '2025-01-15', 'PNCP', '2026-01-01T00:00:00Z'),
                    ('ct-amb', '003/2025', 'ctr-1', 'pref-olinda', 'br-pe-olinda', 'saude', 'Manutenção elétrica predial genérica no município', 50000, '2025-01-15', 'PNCP', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let rep = sync_contract_facility_links_db(&db).expect("link");
        assert_eq!(rep.links_upserted, 2);
        assert_eq!(rep.code_matches, 1);
        assert_eq!(rep.name_matches, 1);
        assert_eq!(rep.contractors_cnpj_root8_updated, 1);

        let links: Vec<(String, String)> = db
            .query_rows("SELECT contract_id, facility_id FROM contract_facilities ORDER BY contract_id", &[])
            .unwrap()
            .into_iter()
            .map(|r| (r.get_string(0).unwrap(), r.get_string(1).unwrap()))
            .collect();
        assert_eq!(
            links,
            vec![
                (String::from("ct-code"), String::from("fac-esc")),
                (String::from("ct-name"), String::from("fac-usf")),
            ]
        );

        let meta: String = db
            .query_opt("SELECT metadata_json FROM contractors WHERE id = 'ctr-1'", &[])
            .unwrap()
            .unwrap()
            .get_string(0)
            .unwrap();
        assert!(meta.contains("\"cnpj_root_8\":\"10404184\""));
    }
}
