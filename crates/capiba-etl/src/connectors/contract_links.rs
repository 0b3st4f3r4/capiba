#![forbid(unsafe_code)]

//! Conector Onda 2A — Vinculação determinística `contract_facilities` (CNES/INEP/nome único)
//! e enriquecimento de `cnpj_root_8` em `contractors.metadata_json` (Zero Dado Sintético / Zero-PII).

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};

use capiba_core::capital::MIN_CONTRACTS_FOR_CONCENTRATION;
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

#[derive(Debug, Clone)]
struct MunicipalityFacilityIndex {
    entries: Vec<FacilityIndexEntry>,
    cnes_by_code: HashMap<String, Vec<usize>>,
    inep_by_code: HashMap<String, Vec<usize>>,
    exact_name_by_anchor: HashMap<String, Vec<usize>>,
    proper_name_by_anchor: HashMap<String, Vec<usize>>,
}

fn select_rarest_anchor(phrase: &str, token_freq: &HashMap<&str, usize>) -> Option<String> {
    phrase
        .split_whitespace()
        .min_by_key(|&tok| (token_freq.get(tok).copied().unwrap_or(0), Reverse(tok.len()), tok))
        .map(str::to_owned)
}

impl MunicipalityFacilityIndex {
    fn from_entries(entries: Vec<FacilityIndexEntry>) -> Self {
        let mut token_freq: HashMap<&str, usize> = HashMap::new();
        for e in &entries {
            let mut seen: HashSet<&str> = HashSet::new();
            for tok in e.norm_name.split_whitespace() {
                if seen.insert(tok) {
                    *token_freq.entry(tok).or_insert(0) += 1;
                }
            }
            if let Some(ref proper) = e.stripped_proper_name {
                for tok in proper.split_whitespace() {
                    if seen.insert(tok) {
                        *token_freq.entry(tok).or_insert(0) += 1;
                    }
                }
            }
        }

        let mut cnes_by_code: HashMap<String, Vec<usize>> = HashMap::new();
        let mut inep_by_code: HashMap<String, Vec<usize>> = HashMap::new();
        let mut exact_name_by_anchor: HashMap<String, Vec<usize>> = HashMap::new();
        let mut proper_name_by_anchor: HashMap<String, Vec<usize>> = HashMap::new();

        for (idx, e) in entries.iter().enumerate() {
            if !e.ext_digits.is_empty() {
                match e.facility_type.as_str() {
                    "ubs" | "caps" | "hospital_or_upa" => {
                        cnes_by_code.entry(e.ext_digits.clone()).or_default().push(idx);
                    }
                    "school" | "daycare" => {
                        inep_by_code.entry(e.ext_digits.clone()).or_default().push(idx);
                    }
                    _ => {}
                }
            }

            if e.norm_name.len() >= 10
                && e.norm_name.split_whitespace().count() >= 2
                && let Some(anchor) = select_rarest_anchor(&e.norm_name, &token_freq)
            {
                exact_name_by_anchor.entry(anchor).or_default().push(idx);
            }

            if let Some(ref proper) = e.stripped_proper_name
                && let Some(anchor) = select_rarest_anchor(proper, &token_freq)
            {
                proper_name_by_anchor.entry(anchor).or_default().push(idx);
            }
        }

        Self {
            entries,
            cnes_by_code,
            inep_by_code,
            exact_name_by_anchor,
            proper_name_by_anchor,
        }
    }

    fn find_cnes(&self, code: &str) -> &[usize] {
        self.cnes_by_code.get(code).map_or(&[], Vec::as_slice)
    }

    fn find_inep(&self, code: &str) -> &[usize] {
        self.inep_by_code.get(code).map_or(&[], Vec::as_slice)
    }

    fn find_exact_name_hits<'a>(&'a self, norm_obj: &str, obj_tokens: &[&str]) -> Vec<&'a FacilityIndexEntry> {
        let mut seen: HashSet<usize> = HashSet::new();
        let mut hits = Vec::new();
        for &tok in obj_tokens {
            let Some(cands) = self.exact_name_by_anchor.get(tok) else {
                continue;
            };
            for &idx in cands {
                if seen.insert(idx) {
                    let f = &self.entries[idx];
                    if contains_phrase(norm_obj, &f.norm_name) {
                        hits.push(f);
                    }
                }
            }
        }
        hits
    }

    fn find_proper_name_hits<'a>(&'a self, norm_obj: &str, obj_tokens: &[&str]) -> Vec<&'a FacilityIndexEntry> {
        let mut seen: HashSet<usize> = HashSet::new();
        let mut type_hint_cache: HashMap<&'a str, bool> = HashMap::new();
        let mut hits = Vec::new();
        for &tok in obj_tokens {
            let Some(cands) = self.proper_name_by_anchor.get(tok) else {
                continue;
            };
            for &idx in cands {
                if seen.insert(idx) {
                    let f = &self.entries[idx];
                    let Some(ref proper) = f.stripped_proper_name else {
                        continue;
                    };
                    let mentions_type = *type_hint_cache
                        .entry(f.facility_type.as_str())
                        .or_insert_with(|| object_mentions_type_hint(norm_obj, &f.facility_type));
                    if mentions_type && contains_phrase(norm_obj, proper) {
                        hits.push(f);
                    }
                }
            }
        }
        hits
    }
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
    let hbytes = haystack_words.as_bytes();
    let nlen = needle_words.len();
    let mut pos = 0_usize;
    while let Some(rel) = haystack_words[pos..].find(needle_words) {
        let start = pos + rel;
        let end = start + nlen;
        let left_ok = start == 0 || hbytes[start - 1] == b' ';
        let right_ok = end == hbytes.len() || hbytes[end] == b' ';
        if left_ok && right_ok {
            return true;
        }
        // Advance past the current word boundary so overlapping matches stay visible.
        match haystack_words[start..].find(' ') {
            Some(sp) => pos = start + sp + 1,
            None => break,
        }
    }
    false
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

    let mut raw_facilities_by_mun: HashMap<String, Vec<FacilityIndexEntry>> = HashMap::new();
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
        raw_facilities_by_mun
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
    let facilities_by_mun: HashMap<String, MunicipalityFacilityIndex> = raw_facilities_by_mun
        .into_iter()
        .map(|(mun, entries)| (mun, MunicipalityFacilityIndex::from_entries(entries)))
        .collect();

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
                let hits = facs.find_cnes(&code);
                if hits.len() == 1 && matched_ids.insert(facs.entries[hits[0]].id.clone()) {
                    code_matches += 1;
                    mun_stats.code_matches += 1;
                } else if hits.len() > 1 {
                    ambiguous_skipped += 1;
                    mun_stats.ambiguous_skipped += 1;
                }
            }
            for code in inep_codes {
                let hits = facs.find_inep(&code);
                if hits.len() == 1 && matched_ids.insert(facs.entries[hits[0]].id.clone()) {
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
                    let mut seen_tok: HashSet<&str> = HashSet::new();
                    let obj_tokens: Vec<&str> = norm_obj
                        .split_whitespace()
                        .filter(|tok| seen_tok.insert(*tok))
                        .collect();
                    let mut exact_hits = facs.find_exact_name_hits(&norm_obj, &obj_tokens);

                    if exact_hits.is_empty() {
                        exact_hits = facs.find_proper_name_hits(&norm_obj, &obj_tokens);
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
                "UPDATE contractors SET metadata_json = ?1, cnpj_root_8 = ?2 WHERE id = ?3",
                &[
                    SqlParam::from(merged),
                    SqlParam::from(root8.as_str()),
                    SqlParam::from(cid),
                ],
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

fn extract_contract_fiscal_year(start_date: &str, fallback_year: i64) -> i64 {
    let trimmed = start_date.trim();
    let max_year = fallback_year + 1;
    if let Some(yr) = trimmed
        .get(0..4)
        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|y| (2000..=max_year).contains(y))
    {
        return yr;
    }
    if trimmed.len() >= 10
        && trimmed.as_bytes()[2] == b'/'
        && trimmed.as_bytes()[5] == b'/'
        && let Some(yr) = trimmed
            .get(6..10)
            .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse::<i64>().ok())
            .filter(|y| (2000..=max_year).contains(y))
    {
        return yr;
    }
    fallback_year
}

/// Pré-computa mediana (`n >= 1`), `max_share_pct` (`!truncated && n >= 5`),
/// `P90` (`!truncated && n >= 10`) e `P99` (`!truncated && n >= 100`)
/// de contratos + aditivos estritamente por `(município, exercício)` em `i128` exato,
/// suprimindo métricas de cauda sob truncamento MNAR (`pncp_contracts`, `tce_*`, `tcm_*`)
/// e limpando eventuais resíduos obsoletos de execuções anteriores.
pub(crate) fn compute_contract_tail_quantiles_tx(
    tx: &impl SqlExec,
    terr_map: &HashMap<String, (String, Option<String>)>,
    fallback_year: i64,
    now: &str,
) -> StoreResult<usize> {
    let mut truncated_by_mun_year: HashSet<(String, Option<i64>)> = HashSet::new();
    for r in tx.query_rows(
        "SELECT territory_id, reference_year
         FROM territory_data_provenance
         WHERE (source_code = 'pncp_contracts'
                OR source_code LIKE 'tce_%'
                OR source_code LIKE 'tcm_%')
           AND is_truncated = 1",
        &[],
    )? {
        if let Ok(tid) = r.get_string(0) {
            let mun_tid = resolve_municipality_ancestor(&tid, terr_map);
            let ref_yr = r.get_opt_i64(1).ok().flatten();
            truncated_by_mun_year.insert((mun_tid, ref_yr));
        }
    }

    let rows = tx.query_rows(
        "SELECT territory_id, initial_value_cents, amendments_value_cents, COALESCE(start_date, '')
         FROM public_contracts",
        &[],
    )?;
    let mut by_mun_year: BTreeMap<(String, i64), Vec<i128>> = BTreeMap::new();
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
        let yr = extract_contract_fiscal_year(&start_date, fallback_year);
        by_mun_year.entry((mun_tid, yr)).or_default().push(tot_c);
    }

    let src_name = "Capiba — Auditoria de Cauda Pesada de Contratos (PNCP/TCE)";
    let ind_sql = "INSERT INTO territory_indicators (
            territory_id, metric_key, metric_value_x10000, unit, reference_year,
            source_name, source_url, is_provisional, reference_period, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, 'Capiba — Auditoria de Cauda Pesada de Contratos (PNCP/TCE)', 'https://pncp.gov.br/api/consulta/v1/contratacoes', ?6, ?7, ?8)
         ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
            metric_value_x10000 = EXCLUDED.metric_value_x10000,
            is_provisional = EXCLUDED.is_provisional,
            reference_period = EXCLUDED.reference_period,
            updated_at = EXCLUDED.updated_at";
    let delete_tail_sql = "DELETE FROM territory_indicators
         WHERE territory_id = ?1
           AND metric_key = ?2
           AND reference_year = ?3
           AND source_name = ?4";

    let mut upserted = 0_usize;
    for ((mun_tid, ref_year), mut vals) in by_mun_year {
        if vals.is_empty() {
            continue;
        }
        vals.sort_unstable();
        let n = vals.len();
        let sum_cents: i128 = vals.iter().copied().fold(0_i128, i128::saturating_add);
        if sum_cents <= 0 {
            continue;
        }
        let is_truncated = truncated_by_mun_year.contains(&(mun_tid.clone(), Some(ref_year)))
            || truncated_by_mun_year.contains(&(mun_tid.clone(), None));
        let is_prov = i64::from(is_truncated);
        let yr_str = ref_year.to_string();

        // Mediana robusta pode ser emitida mesmo sob truncamento (marcada como provisória).
        // Métricas de cauda (`max_share_pct`, `P90`, `P99`) saturam sob truncamento MNAR ou n pequeno.
        let median_cents = if n % 2 == 1 {
            vals[n / 2]
        } else {
            (vals[n / 2 - 1] + vals[n / 2]) / 2
        };
        let mut metrics: Vec<(&str, Option<i64>, &str)> = vec![(
            "contracts_value_median_brl",
            checked_cents_to_x10000(median_cents),
            "BRL",
        )];

        let emit_max_share = !is_truncated && n >= MIN_CONTRACTS_FOR_CONCENTRATION;
        let emit_p90 = !is_truncated && n >= 10;
        let emit_p99 = !is_truncated && n >= 100;

        if emit_p90 {
            let p90_idx = (n * 90).div_ceil(100).saturating_sub(1).min(n - 1);
            metrics.push((
                "contracts_value_p90_brl",
                checked_cents_to_x10000(vals[p90_idx]),
                "BRL",
            ));
        }
        if emit_p99 {
            let p99_idx = (n * 99).div_ceil(100).saturating_sub(1).min(n - 1);
            metrics.push((
                "contracts_value_p99_brl",
                checked_cents_to_x10000(vals[p99_idx]),
                "BRL",
            ));
        }
        if emit_max_share {
            let max_cents = vals[n - 1];
            let max_share_x10000 = max_cents
                .checked_mul(1_000_000)
                .and_then(|num| num.checked_div(sum_cents))
                .and_then(|v| i64::try_from(v).ok());
            metrics.push(("contracts_max_share_pct", max_share_x10000, "pct"));
        }

        for (suppressed_flag, key) in [
            (!emit_p90, "contracts_value_p90_brl"),
            (!emit_p99, "contracts_value_p99_brl"),
            (!emit_max_share, "contracts_max_share_pct"),
        ] {
            if suppressed_flag {
                tx.execute(
                    delete_tail_sql,
                    &[
                        SqlParam::from(&mun_tid),
                        SqlParam::from(key),
                        SqlParam::Int(ref_year),
                        SqlParam::from(src_name),
                    ],
                )?;
            }
        }

        for (key, scaled_opt, unit) in metrics {
            if let Some(scaled) = scaled_opt {
                tx.execute(
                    ind_sql,
                    &[
                        SqlParam::from(&mun_tid),
                        SqlParam::from(key),
                        SqlParam::Int(scaled),
                        SqlParam::from(unit),
                        SqlParam::Int(ref_year),
                        SqlParam::Int(is_prov),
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

#[cfg(all(test, feature = "sqlite"))]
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
        assert_eq!(rep.tail_quantile_indicators_upserted, 1); // n=3 < 5: apenas mediana emitida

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

        let get_tail_opt = |key: &str| -> Option<i64> {
            db.query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id = 'br-pe-olinda' AND metric_key = ?1",
                &[SqlParam::from(key)],
            )
            .unwrap()
            .map(|r| r.get_i64(0).unwrap())
        };
        // Contratos em Olinda (n=3 < 5): 50_000, 100_000, 200_000 -> mediana R$ 1.000,00; P90/P99/max_share suprimidos pelo quórum
        assert_eq!(get_tail_opt("contracts_value_median_brl"), Some(10_000_000));
        assert_eq!(get_tail_opt("contracts_value_p90_brl"), None);
        assert_eq!(get_tail_opt("contracts_value_p99_brl"), None);
        assert_eq!(get_tail_opt("contracts_max_share_pct"), None);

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

    #[test]
    fn tail_quantiles_split_by_year_enforce_quorum_and_propagate_pncp_truncation() {
        let db = CivicSqlDb::open_sqlite(Path::new(":memory:")).expect("mem");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                        ('br-pe', 'br', 'state', 'Pernambuco', '26', '2026-01-01T00:00:00Z'),
                        ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', '2026-01-01T00:00:00Z'),
                        ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO policy_domains (code, popular_label, loa_function_code, pilot_priority)
                 VALUES ('saude', 'Saúde', '10', 1) ON CONFLICT DO NOTHING",
                &[],
            )?;
            tx.execute(
                "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, created_at)
                 VALUES ('pref-olinda', 'Prefeitura de Olinda', 'executive', 'executive_head', 'municipal', '2026-01-01T00:00:00Z'),
                        ('pref-recife', 'Prefeitura do Recife', 'executive', 'executive_head', 'municipal', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO contractors (id, cnpj, legal_name, source_name, created_at)
                 VALUES ('ctr-1', '10.404.184/0001-09', 'Construtora X LTDA', 'PNCP', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            // Olinda tem pncp_contracts truncado (is_truncated = 1); Recife tem completo (is_truncated = 0)
            tx.execute(
                "INSERT INTO territory_data_provenance (
                    territory_id, axis_code, source_code, source_label, status,
                    reference_year, records_count, is_truncated, detail, checked_at
                 ) VALUES
                    ('br-pe-olinda', 'A', 'pncp_contracts', 'PNCP', 'ingested', 2025, 7, 1, 'truncated', '2026-01-01T00:00:00Z'),
                    ('br-pe-recife', 'A', 'pncp_contracts', 'PNCP', 'ingested', 2025, 5, 0, 'complete', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            // Olinda: 2 contratos em 2024 (< 5 -> só mediana) + 5 contratos em 2025 (>= 5 -> mediana + p90 + p99 + max_share)
            // Recife: 5 contratos em 2025 (não truncado -> is_provisional = 0)
            tx.execute(
                "INSERT INTO public_contracts (
                    id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code,
                    object_summary, initial_value_cents, amendments_value_cents, start_date, source_name, updated_at
                 ) VALUES
                    ('ol-24-1', '01/2024', 'ctr-1', 'pref-olinda', 'br-pe-olinda', 'saude', 'C1', 500000, 0, '2024-03-10', 'PNCP', '2026-01-01T00:00:00Z'),
                    ('ol-24-2', '02/2024', 'ctr-1', 'pref-olinda', 'br-pe-olinda', 'saude', 'C2', 900000, 0, '2024-06-15', 'PNCP', '2026-01-01T00:00:00Z'),
                    ('ol-25-1', '01/2025', 'ctr-1', 'pref-olinda', 'br-pe-olinda', 'saude', 'C3', 100000, 0, '2025-01-10', 'PNCP', '2026-01-01T00:00:00Z'),
                    ('ol-25-2', '02/2025', 'ctr-1', 'pref-olinda', 'br-pe-olinda', 'saude', 'C4', 200000, 0, '2025-02-10', 'PNCP', '2026-01-01T00:00:00Z'),
                    ('ol-25-3', '03/2025', 'ctr-1', 'pref-olinda', 'br-pe-olinda', 'saude', 'C5', 300000, 0, '2025-03-10', 'PNCP', '2026-01-01T00:00:00Z'),
                    ('ol-25-4', '04/2025', 'ctr-1', 'pref-olinda', 'br-pe-olinda', 'saude', 'C6', 400000, 0, '2025-04-10', 'PNCP', '2026-01-01T00:00:00Z'),
                    ('ol-25-5', '05/2025', 'ctr-1', 'pref-olinda', 'br-pe-olinda', 'saude', 'C7', 1000000, 0, '2025-05-10', 'PNCP', '2026-01-01T00:00:00Z'),
                    ('rc-25-1', '11/2025', 'ctr-1', 'pref-recife', 'br-pe-recife', 'saude', 'R1', 100000, 0, '2025-01-10', 'PNCP', '2026-01-01T00:00:00Z'),
                    ('rc-25-2', '12/2025', 'ctr-1', 'pref-recife', 'br-pe-recife', 'saude', 'R2', 100000, 0, '2025-02-10', 'PNCP', '2026-01-01T00:00:00Z'),
                    ('rc-25-3', '13/2025', 'ctr-1', 'pref-recife', 'br-pe-recife', 'saude', 'R3', 100000, 0, '2025-03-10', 'PNCP', '2026-01-01T00:00:00Z'),
                    ('rc-25-4', '14/2025', 'ctr-1', 'pref-recife', 'br-pe-recife', 'saude', 'R4', 100000, 0, '2025-04-10', 'PNCP', '2026-01-01T00:00:00Z'),
                    ('rc-25-5', '15/2025', 'ctr-1', 'pref-recife', 'br-pe-recife', 'saude', 'R5', 600000, 0, '2025-05-10', 'PNCP', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let rep = sync_contract_facility_links_db(&db).expect("sync");
        // Olinda 2024 (1: median, n=2<5) + Olinda 2025 (1: apenas median porque is_truncated=1) + Recife 2025 (2: median + max_share para n=5 < 10) = 4
        assert_eq!(rep.tail_quantile_indicators_upserted, 4);

        let get_row = |tid: &str, key: &str, yr: i64| -> Option<(i64, i64)> {
            db.query_opt(
                "SELECT metric_value_x10000, is_provisional FROM territory_indicators
                 WHERE territory_id = ?1 AND metric_key = ?2 AND reference_year = ?3",
                &[SqlParam::from(tid), SqlParam::from(key), SqlParam::Int(yr)],
            )
            .unwrap()
            .map(|r| (r.get_i64(0).unwrap(), r.get_i64(1).unwrap()))
        };

        // 2024 em Olinda: sem provedor truncado -> is_provisional=0, apenas mediana (n=2 < 5)
        assert_eq!(get_row("br-pe-olinda", "contracts_value_median_brl", 2024), Some((70_000_000, 0)));
        assert_eq!(get_row("br-pe-olinda", "contracts_value_p90_brl", 2024), None);
        assert_eq!(get_row("br-pe-olinda", "contracts_value_p99_brl", 2024), None);
        assert_eq!(get_row("br-pe-olinda", "contracts_max_share_pct", 2024), None);

        // 2025 em Olinda (pncp_contracts truncado): Saturação MNAR suprime P90/P99/max_share e marca mediana provisória
        assert_eq!(get_row("br-pe-olinda", "contracts_value_median_brl", 2025), Some((30_000_000, 1)));
        assert_eq!(get_row("br-pe-olinda", "contracts_value_p90_brl", 2025), None);
        assert_eq!(get_row("br-pe-olinda", "contracts_value_p99_brl", 2025), None);
        assert_eq!(get_row("br-pe-olinda", "contracts_max_share_pct", 2025), None);

        // 2025 em Recife (não truncado, n=5 < 10): mediana + max_share emitidos (is_provisional=0); P90 (n>=10) e P99 (n>=100) suprimidos
        assert_eq!(get_row("br-pe-recife", "contracts_value_median_brl", 2025), Some((10_000_000, 0)));
        assert_eq!(get_row("br-pe-recife", "contracts_max_share_pct", 2025), Some((600_000, 0)));
        assert_eq!(get_row("br-pe-recife", "contracts_value_p90_brl", 2025), None);
        assert_eq!(get_row("br-pe-recife", "contracts_value_p99_brl", 2025), None);

        // Testa n=10 em Recife (emite P90, suprime P99) e posterior limpeza residual quando tce_pe trunca 2025
        db.in_transaction(|tx| {
            for idx in 6..=10 {
                tx.execute(
                    "INSERT INTO public_contracts (
                        id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code,
                        object_summary, initial_value_cents, amendments_value_cents, start_date, source_name, updated_at
                     ) VALUES (?1, '99/2025', 'ctr-1', 'pref-recife', 'br-pe-recife', 'saude', 'RX', 200000, 0, '2025-06-10', 'PNCP', '2026-01-01T00:00:00Z')",
                    &[SqlParam::from(format!("rc-25-{idx}"))],
                )?;
            }
            Ok(())
        }).expect("seed recife 10");
        sync_contract_facility_links_db(&db).expect("sync n=10");
        assert!(get_row("br-pe-recife", "contracts_value_p90_brl", 2025).is_some());
        assert_eq!(get_row("br-pe-recife", "contracts_value_p99_brl", 2025), None);

        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territory_data_provenance (
                    territory_id, axis_code, source_code, source_label, status,
                    reference_year, records_count, is_truncated, detail, checked_at
                 ) VALUES ('br-pe-recife', 'A', 'tce_pe_contratos', 'TCE-PE', 'ingested', 2025, 10, 1, 'truncated', '2026-01-02T00:00:00Z')",
                &[],
            )?;
            Ok(())
        }).expect("seed tce trunc");
        sync_contract_facility_links_db(&db).expect("sync post-trunc");
        // Resíduos P90 e max_share devem ter sido deletados pelo DELETE residual
        assert_eq!(get_row("br-pe-recife", "contracts_value_p90_brl", 2025), None);
        assert_eq!(get_row("br-pe-recife", "contracts_max_share_pct", 2025), None);
        assert_eq!(get_row("br-pe-recife", "contracts_value_median_brl", 2025).map(|r| r.1), Some(1));
    }

    #[test]
    fn municipality_facility_index_preserves_cnes_inep_exact_and_ambiguous_parity() {
        let entries = vec![
            FacilityIndexEntry {
                id: String::from("f-usf-1"),
                facility_type: String::from("ubs"),
                norm_name: normalize_spaces("UBS Alto da Bondade"),
                ext_digits: String::from("2345678"),
                stripped_proper_name: strip_facility_prefix(&normalize_spaces("UBS Alto da Bondade")),
            },
            FacilityIndexEntry {
                id: String::from("f-esc-1"),
                facility_type: String::from("school"),
                norm_name: normalize_spaces("Escola Municipal Sol Nascente"),
                ext_digits: String::from("26123456"),
                stripped_proper_name: strip_facility_prefix(&normalize_spaces("Escola Municipal Sol Nascente")),
            },
            FacilityIndexEntry {
                id: String::from("f-sj-1"),
                facility_type: String::from("ubs"),
                norm_name: normalize_spaces("UBS Sao Jose Norte"),
                ext_digits: String::from("9999999"),
                stripped_proper_name: strip_facility_prefix(&normalize_spaces("UBS Sao Jose Norte")),
            },
            FacilityIndexEntry {
                id: String::from("f-sj-2"),
                facility_type: String::from("ubs"),
                norm_name: normalize_spaces("UBS Sao Jose Norte II"),
                ext_digits: String::from("9999999"),
                stripped_proper_name: strip_facility_prefix(&normalize_spaces("UBS Sao Jose Norte II")),
            },
        ];

        let idx = MunicipalityFacilityIndex::from_entries(entries);
        assert_eq!(idx.find_cnes("2345678"), &[0]);
        assert_eq!(idx.find_cnes("9999999").len(), 2); // ambiguous CNES preserved
        assert_eq!(idx.find_inep("26123456"), &[1]);

        let obj_proper = normalize_spaces("Reforma geral da USF Alto da Bondade");
        let toks_proper: Vec<&str> = obj_proper.split_whitespace().collect();
        assert!(idx.find_exact_name_hits(&obj_proper, &toks_proper).is_empty());
        let proper_hits = idx.find_proper_name_hits(&obj_proper, &toks_proper);
        assert_eq!(proper_hits.len(), 1);
        assert_eq!(proper_hits[0].id, "f-usf-1");

        // Exact multi-match (if contract literally mentions both Sao Jose names, or prefix overlaps)
        let obj_exact = normalize_spaces("Reforma da Escola Municipal Sol Nascente no bairro");
        let toks_exact: Vec<&str> = obj_exact.split_whitespace().collect();
        let exact_hits = idx.find_exact_name_hits(&obj_exact, &toks_exact);
        assert_eq!(exact_hits.len(), 1);
        assert_eq!(exact_hits[0].id, "f-esc-1");

        // Zero-alloc word-boundary phrase check handles repeated self-overlapping patterns
        assert!(contains_phrase("xaa bb aa bb aa", "aa bb aa"));
        assert!(!contains_phrase("xaa bb aax", "aa bb aa"));
    }
}
