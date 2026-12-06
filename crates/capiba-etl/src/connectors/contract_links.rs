#![forbid(unsafe_code)]

//! Conector Onda 2A — Vinculação determinística `contract_facilities` (CNES/INEP/nome único)
//! e enriquecimento de `cnpj_root_8` em `contractors.metadata_json` (Zero Dado Sintético / Zero-PII).

use std::collections::{BTreeMap, HashMap, HashSet};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use chrono::Datelike;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::common::csv::digits_only;
use crate::common::{checked_cents_to_x10000, cnpj_root_8, merge_json_objects};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContractLinkReport {
    pub contracts_scanned: usize,
    pub facilities_indexed: usize,
    pub links_upserted: usize,
    pub code_matches: usize,
    pub name_matches: usize,
    pub ambiguous_skipped: usize,
    #[serde(default)]
    pub unlinked_contracts: usize,
    pub contractors_cnpj_root8_updated: usize,
    pub tail_quantile_indicators_upserted: usize,
}

#[derive(Default)]
struct MunLinkStats {
    contracts_scanned: usize,
    links_upserted: usize,
    linked_contracts: usize,
    code_matches: usize,
    name_matches: usize,
    ambiguous_skipped: usize,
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
    let mut contracts_linked = 0_usize;
    let mut per_mun: BTreeMap<String, MunLinkStats> = BTreeMap::new();
    let mut contractors_updated = 0_usize;
    let mut tail_quantile_indicators_upserted = 0_usize;
    let now = utc_now_iso();
    let fallback_year = i64::from(chrono::Utc::now().year());

    db.in_transaction(|tx| {
        for (cid, tid, obj) in &contracts {
            let mun_tid = resolve_municipality_ancestor(tid, &terr_map);
            let mun_stats = per_mun.entry(mun_tid.clone()).or_default();
            mun_stats.contracts_scanned += 1;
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
                    mun_stats.code_matches += 1;
                } else if hits.len() > 1 {
                    ambiguous_skipped += 1;
                    mun_stats.ambiguous_skipped += 1;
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
                    mun_stats.code_matches += 1;
                } else if hits.len() > 1 {
                    ambiguous_skipped += 1;
                    mun_stats.ambiguous_skipped += 1;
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
                            mun_stats.name_matches += 1;
                        }
                    } else if exact_hits.len() > 1 {
                        ambiguous_skipped += 1;
                        mun_stats.ambiguous_skipped += 1;
                    }
                }
            }

            if !matched_ids.is_empty() {
                contracts_linked += 1;
                mun_stats.linked_contracts += 1;
            }

            for fid in matched_ids {
                let changed = tx.execute(
                    "INSERT INTO contract_facilities (contract_id, facility_id)
                     VALUES (?1, ?2)
                     ON CONFLICT(contract_id, facility_id) DO NOTHING",
                    &[SqlParam::from(cid), SqlParam::from(&fid)],
                )?;
                let ch = changed as usize;
                links_upserted += ch;
                mun_stats.links_upserted += ch;
            }
        }

        let yr_str = fallback_year.to_string();
        let upsert_link_prov = |tid: &str, stats: &MunLinkStats| -> StoreResult<()> {
            let unlinked = stats.contracts_scanned.saturating_sub(stats.linked_contracts);
            let status = if stats.contracts_scanned == 0
                || (stats.links_upserted == 0 && stats.linked_contracts == 0)
            {
                "measured_zero"
            } else {
                "ingested"
            };
            let rec_cnt = if stats.links_upserted > 0 {
                stats.links_upserted as i64
            } else {
                stats.linked_contracts as i64
            };
            let meta = ProvenanceMeta {
                source_total_records: Some(stats.contracts_scanned as i64),
                is_truncated: false,
                reference_period: Some(&yr_str),
                is_provisional: false,
                budget_basis: None,
            };
            let detail = format!(
                "links_upserted={}; contracts_scanned={}; code_matches={}; name_matches={}; ambiguous_skipped={}; unlinked_contracts={}",
                stats.links_upserted,
                stats.contracts_scanned,
                stats.code_matches,
                stats.name_matches,
                stats.ambiguous_skipped,
                unlinked,
            );
            upsert_data_provenance_with_meta_db(
                tx,
                tid,
                "A",
                "contract_facility_links",
                "Capiba — Vinculação Determinística Contrato–Equipamento (CNES/INEP/Nome)",
                status,
                Some(fallback_year),
                rec_cnt,
                None,
                None,
                &detail,
                &now,
                &meta,
            )
        };

        if terr_map.contains_key("br") {
            let global_stats = MunLinkStats {
                contracts_scanned: contracts.len(),
                links_upserted,
                linked_contracts: contracts_linked,
                code_matches,
                name_matches,
                ambiguous_skipped,
            };
            upsert_link_prov("br", &global_stats)?;
        }
        for (mun_tid, stats) in &per_mun {
            if mun_tid != "br" && terr_map.contains_key(mun_tid) {
                upsert_link_prov(mun_tid, stats)?;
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

        tail_quantile_indicators_upserted =
            compute_contract_tail_quantiles_tx(tx, &terr_map, fallback_year, &now)?;

        Ok(())
    })?;

    Ok(ContractLinkReport {
        contracts_scanned: contracts.len(),
        facilities_indexed,
        links_upserted,
        code_matches,
        name_matches,
        ambiguous_skipped,
        unlinked_contracts: contracts.len().saturating_sub(contracts_linked),
        contractors_cnpj_root8_updated: contractors_updated,
        tail_quantile_indicators_upserted,
    })
}

/// Pré-computa mediana, P90, P99 e razão `max / sum` de contratos + aditivos por município em `i128` exato.
pub(crate) fn compute_contract_tail_quantiles_tx(
    tx: &impl SqlExec,
    terr_map: &HashMap<String, (String, Option<String>)>,
    fallback_year: i64,
    now: &str,
) -> StoreResult<usize> {
    let rows = tx.query_rows(
        "SELECT territory_id, initial_value_cents, amendments_value_cents, COALESCE(start_date, '')
         FROM public_contracts",
        &[],
    )?;
    let mut by_mun: BTreeMap<String, (Vec<i128>, i64)> = BTreeMap::new();
    for r in rows {
        let tid = r.get_string(0)?;
        let init_c = i128::from(r.get_i64(1)?);
        let amend_c = i128::from(r.get_i64(2)?);
        let start_date = r.get_string(3)?;
        let tot_c = init_c.saturating_add(amend_c);
        if tot_c <= 0 {
            continue;
        }
        let mun_tid = resolve_municipality_ancestor(&tid, terr_map);
        let yr = start_date
            .get(0..4)
            .and_then(|s| s.parse::<i64>().ok())
            .filter(|y| (2000..=fallback_year + 1).contains(y))
            .unwrap_or(fallback_year);
        let entry = by_mun.entry(mun_tid).or_insert_with(|| (Vec::new(), yr));
        entry.0.push(tot_c);
        entry.1 = entry.1.max(yr);
    }

    let ind_sql = "INSERT INTO territory_indicators (
            territory_id, metric_key, metric_value_x10000, unit, reference_year,
            source_name, source_url, is_provisional, reference_period, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, 'Capiba — Auditoria de Cauda Pesada de Contratos (PNCP/TCE)', 'https://pncp.gov.br/api/consulta/v1/contratacoes', 0, ?6, ?7)
         ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
            metric_value_x10000 = EXCLUDED.metric_value_x10000,
            reference_period = EXCLUDED.reference_period,
            updated_at = EXCLUDED.updated_at";

    let mut upserted = 0_usize;
    for (mun_tid, (mut vals, ref_year)) in by_mun {
        if vals.is_empty() {
            continue;
        }
        vals.sort_unstable();
        let n = vals.len();
        let sum_cents: i128 = vals.iter().copied().fold(0_i128, i128::saturating_add);
        if sum_cents <= 0 {
            continue;
        }
        let median_cents = if n % 2 == 1 {
            vals[n / 2]
        } else {
            (vals[n / 2 - 1] + vals[n / 2]) / 2
        };
        let p90_idx = (n * 90).div_ceil(100).saturating_sub(1).min(n - 1);
        let p99_idx = (n * 99).div_ceil(100).saturating_sub(1).min(n - 1);
        let p90_cents = vals[p90_idx];
        let p99_cents = vals[p99_idx];
        let max_cents = vals[n - 1];
        let max_share_x10000 = max_cents
            .checked_mul(1_000_000)
            .and_then(|num| num.checked_div(sum_cents))
            .and_then(|v| i64::try_from(v).ok());
        let yr_str = ref_year.to_string();

        for (key, scaled_opt, unit) in [
            ("contracts_value_median_brl", checked_cents_to_x10000(median_cents), "BRL"),
            ("contracts_value_p90_brl", checked_cents_to_x10000(p90_cents), "BRL"),
            ("contracts_value_p99_brl", checked_cents_to_x10000(p99_cents), "BRL"),
            ("contracts_max_share_pct", max_share_x10000, "pct"),
        ] {
            if let Some(scaled) = scaled_opt {
                tx.execute(
                    ind_sql,
                    &[
                        SqlParam::from(&mun_tid),
                        SqlParam::from(key),
                        SqlParam::Int(scaled),
                        SqlParam::from(unit),
                        SqlParam::Int(ref_year),
                        SqlParam::from(&yr_str),
                        SqlParam::from(now),
                    ],
                )?;
                upserted += 1;
            }
        }
    }
    Ok(upserted)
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
        assert_eq!(rep.unlinked_contracts, 1);
        assert_eq!(rep.contractors_cnpj_root8_updated, 1);
        assert_eq!(rep.tail_quantile_indicators_upserted, 4);

        for expected_tid in ["br", "br-pe-olinda"] {
            let prov = db
                .query_opt(
                    "SELECT axis_code, status, records_count, source_total_records, detail
                     FROM territory_data_provenance
                     WHERE territory_id = ?1 AND source_code = 'contract_facility_links'",
                    &[SqlParam::from(expected_tid)],
                )
                .unwrap()
                .expect("provenance row");
            assert_eq!(prov.get_string(0).unwrap(), "A");
            assert_eq!(prov.get_string(1).unwrap(), "ingested");
            assert_eq!(prov.get_i64(2).unwrap(), 2);
            assert_eq!(prov.get_opt_i64(3).unwrap(), Some(3));
            let detail = prov.get_string(4).unwrap();
            assert!(detail.contains("links_upserted=2"));
            assert!(detail.contains("contracts_scanned=3"));
            assert!(detail.contains("code_matches=1"));
            assert!(detail.contains("name_matches=1"));
            assert!(detail.contains("ambiguous_skipped=0"));
            assert!(detail.contains("unlinked_contracts=1"));
        }

        let get_tail = |key: &str| -> i64 {
            db.query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id = 'br-pe-olinda' AND metric_key = ?1",
                &[SqlParam::from(key)],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap()
        };
        // Contratos em Olinda: 50_000, 100_000, 200_000 (cents) -> R$ 500, R$ 1000, R$ 2000; sum = 350_000 cents
        assert_eq!(get_tail("contracts_value_median_brl"), 10_000_000); // R$ 1.000,00
        assert_eq!(get_tail("contracts_value_p90_brl"), 20_000_000); // R$ 2.000,00
        assert_eq!(get_tail("contracts_value_p99_brl"), 20_000_000); // R$ 2.000,00
        assert_eq!(get_tail("contracts_max_share_pct"), 571_428); // 200_000 * 1_000_000 / 350_000 = 571_428 (~57.14%)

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
