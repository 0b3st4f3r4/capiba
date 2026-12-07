//! TSE campaign finance (`prestacao_de_contas_eleitorais`) streaming ingestion and
//! strict Zero-PII cross-referencing against `contractors` and `public_contracts`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::csv::{
    decode_cp1252_line as decode_tse_line, digits_only, is_valid_zip_file,
    parse_csv_line_semicolon as parse_tse_csv_line,
};
use crate::common::hash::sha256_file as sha256_file_streaming;
use crate::common::{
    checked_cents_to_x10000, checked_scale_non_negative_x10000, merge_json_objects,
};

use super::download::{
    collect_zip_csv_entries, infer_year_from_path, open_zip_archive, tse_accounts_url,
};
use super::lookup::{TerritoryAuthorityLookup, clean_tse_field};

#[derive(Debug, Clone, Default)]
struct PjCampaignAgg {
    legal_name: String,
    donations_cents: i64,
    donations_count: usize,
    supplier_cents: i64,
    supplier_count: usize,
    cycles: BTreeSet<i64>,
    /// `(sq_candidato, year, role_kind, amount_cents, territory_id)`
    linked_candidates: Vec<(String, i64, &'static str, i64, String)>,
}

#[derive(Debug, Default)]
pub struct TseAccountsAccumulator {
    pub rows_read: usize,
    pub pj_donor_records: usize,
    pub pj_supplier_records: usize,
    pub pf_masked_records: usize,
    by_pj_cnpj: HashMap<String, PjCampaignAgg>,
    /// `(territory_id, year)` -> `(pj_donors_cents, pj_suppliers_cents, pf_masked_count)`
    by_terr_year: HashMap<(String, i64), (i64, i64, usize)>,
    /// `(territory_id, year)` -> `{ cnpj -> donor_cents }` for zero-PII integer HHI
    pj_donor_cents_by_terr_year: HashMap<(String, i64), HashMap<String, i64>>,
}

/// Computes integer Herfindahl–Hirschman Index (`0..=10_000`) in pure fixed-point `i128` arithmetic.
#[must_use]
pub(crate) fn compute_hhi_10000(values: &[i64]) -> Option<i64> {
    let mut sum: i128 = 0;
    let mut sum_sq: i128 = 0;
    for &v in values {
        if v > 0 {
            let vi = i128::from(v);
            sum = sum.checked_add(vi)?;
            sum_sq = sum_sq.checked_add(vi.checked_mul(vi)?)?;
        }
    }
    if sum <= 0 {
        return None;
    }
    let denom = sum.checked_mul(sum)?;
    let num = sum_sq.checked_mul(10_000)?;
    let hhi = (num + denom / 2) / denom;
    Some(i64::try_from(hhi).unwrap_or(10_000).clamp(0, 10_000))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TseAccountsCrossRefReport {
    pub rows_read: usize,
    pub pj_donor_records: usize,
    pub pj_supplier_records: usize,
    pub pf_masked_records: usize,
    pub unique_pj_cnpjs: usize,
    pub contractors_crossref_updated: usize,
    pub contracts_crossref_updated: usize,
    #[serde(skip_serializing)]
    pub territory_counts: HashMap<String, usize>,
}

enum TsePartyDoc {
    Pj { cnpj: String, name: String },
    PfMasked,
}

fn classify_tse_account_doc(raw_doc: &str, raw_name: &str) -> Option<TsePartyDoc> {
    let trimmed = raw_doc.trim();
    if trimmed.is_empty() || trimmed == "-1" || trimmed.eq_ignore_ascii_case("#NULO#") {
        return None;
    }
    if trimmed.contains('*') {
        return Some(TsePartyDoc::PfMasked);
    }
    let digits = digits_only(trimmed);
    if digits.len() == 14 && digits.bytes().any(|b| b != digits.as_bytes()[0]) {
        let name_clean = raw_name.trim();
        let name = if name_clean.is_empty() || name_clean.eq_ignore_ascii_case("#NULO#") {
            format!("CNPJ {digits}")
        } else {
            name_clean.to_owned()
        };
        return Some(TsePartyDoc::Pj { cnpj: digits, name });
    }
    if digits.len() == 11 {
        // Zero-PII: discard personal CPF and civil name, counting only as masked PF.
        return Some(TsePartyDoc::PfMasked);
    }
    None
}

fn parse_tse_brl_cents(raw: &str) -> Option<i64> {
    let s = raw.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("#NULO#") || s == "-1" {
        return None;
    }
    let clean = s.replace(' ', "");
    let val = if clean.contains(',') && clean.contains('.') {
        clean.replace('.', "").replace(',', ".").parse::<f64>().ok()?
    } else if clean.contains(',') {
        clean.replace(',', ".").parse::<f64>().ok()?
    } else {
        clean.parse::<f64>().ok()?
    };
    (val.is_finite() && val > 0.0).then(|| (val * 100.0).round() as i64)
}

pub(super) fn select_accounts_zip_csv_entries(
    archive: &mut zip::ZipArchive<File>,
    uf_filter: Option<&str>,
) -> Vec<String> {
    let mut all_csv = collect_zip_csv_entries(archive, |name| {
        let low = name.to_ascii_lowercase();
        low.contains("receitas_candidatos") || low.contains("despesas_")
    });
    if all_csv.is_empty() {
        all_csv = collect_zip_csv_entries(archive, |_| true);
    }

    if let Some(uf) = uf_filter {
        let uf_suffix = format!("_{}.CSV", uf.trim().to_ascii_uppercase());
        let br_suffix = "_BR.CSV";
        let matched: Vec<String> = all_csv
            .iter()
            .filter(|n| {
                let up = n.to_ascii_uppercase();
                up.ends_with(&uf_suffix) || up.ends_with(br_suffix) || up.ends_with("_BRASIL.CSV")
            })
            .cloned()
            .collect();
        if !matched.is_empty() {
            return matched;
        }
    }
    all_csv
}

fn resolve_account_territory(
    lookup: &TerritoryAuthorityLookup,
    uf_raw: &str,
    ue_raw: &str,
    cargo_up: &str,
) -> Option<String> {
    if cargo_up.contains("PRESIDENTE") {
        return lookup
            .known_territories
            .contains("br")
            .then(|| String::from("br"));
    }
    if (cargo_up.contains("PREFEITO") || cargo_up.contains("VEREADOR"))
        && let Some(m) = lookup.resolve_municipality(uf_raw, ue_raw)
    {
        return Some(m.clone());
    }
    if uf_raw.len() == 2 {
        let state_tid = format!("br-{}", uf_raw.to_ascii_lowercase());
        if lookup.known_territories.contains(&state_tid) {
            return Some(state_tid);
        }
    }
    None
}

/// Streams TSE `receitas_candidatos_*.csv` or `despesas_*_candidatos_*.csv` files,
/// discarding personal PII (names/CPFs) and aggregating PJ and masked-PF counts.
pub(super) fn ingest_tse_accounts_stream_into_acc<R: BufRead>(
    reader: &mut R,
    lookup: &TerritoryAuthorityLookup,
    default_year: i64,
    uf_filter: Option<&str>,
    acc: &mut TseAccountsAccumulator,
) -> StoreResult<()> {
    let mut raw_buf = Vec::with_capacity(4096);
    let header_bytes = reader.read_until(b'\n', &mut raw_buf).map_err(|e| {
        StoreError::BadRequest(format!(
            "Erro ao ler cabeçalho CSV prestação de contas TSE: {e}"
        ))
    })?;
    if header_bytes == 0 {
        return Ok(());
    }
    let header_line = decode_tse_line(&raw_buf);
    let headers: HashMap<String, usize> = parse_tse_csv_line(&header_line)
        .into_iter()
        .enumerate()
        .map(|(i, h)| (h.trim().trim_start_matches('\u{feff}').to_ascii_uppercase(), i))
        .collect();

    let is_receita =
        headers.contains_key("NR_CPF_CNPJ_DOADOR") || headers.contains_key("VR_RECEITA");
    let is_despesa = headers.contains_key("NR_CPF_CNPJ_FORNECEDOR")
        || headers.contains_key("VR_DESPESA_CONTRATADA")
        || headers.contains_key("VR_PAGTO_DESPESA");
    if !is_receita && !is_despesa {
        return Ok(());
    }

    let i_ano = headers.get("ANO_ELEICAO").copied();
    let i_uf = headers.get("SG_UF").copied();
    let i_ue = headers.get("NM_UE").copied();
    let i_cargo = headers.get("DS_CARGO").copied();
    let i_sq = headers.get("SQ_CANDIDATO").copied();

    let (i_doc, i_name, i_val, role_kind) = if is_receita {
        (
            headers.get("NR_CPF_CNPJ_DOADOR").copied(),
            headers
                .get("NM_DOADOR_RFB")
                .or_else(|| headers.get("NM_DOADOR"))
                .copied(),
            headers.get("VR_RECEITA").copied(),
            "donor",
        )
    } else {
        (
            headers.get("NR_CPF_CNPJ_FORNECEDOR").copied(),
            headers
                .get("NM_FORNECEDOR_RFB")
                .or_else(|| headers.get("NM_FORNECEDOR"))
                .copied(),
            headers
                .get("VR_DESPESA_CONTRATADA")
                .or_else(|| headers.get("VR_PAGTO_DESPESA"))
                .copied(),
            "supplier",
        )
    };

    let (Some(i_doc), Some(i_val)) = (i_doc, i_val) else {
        return Ok(());
    };
    let uf_filter_up = uf_filter.map(|s| s.trim().to_ascii_uppercase());

    loop {
        raw_buf.clear();
        let n = reader.read_until(b'\n', &mut raw_buf).map_err(|e| {
            StoreError::BadRequest(format!(
                "Erro ao ler linha CSV prestação de contas TSE: {e}"
            ))
        })?;
        if n == 0 {
            break;
        }
        let line = decode_tse_line(&raw_buf);
        if line.trim().is_empty() {
            continue;
        }
        acc.rows_read += 1;

        let fields = parse_tse_csv_line(&line);
        let uf_raw = i_uf
            .map(|i| clean_tse_field(fields.get(i)).to_ascii_uppercase())
            .unwrap_or_default();
        if let Some(ref target_uf) = uf_filter_up
            && !uf_raw.is_empty()
            && uf_raw != *target_uf
            && uf_raw != "BR"
        {
            continue;
        }
        let Some(cents) = parse_tse_brl_cents(clean_tse_field(fields.get(i_val))) else {
            continue;
        };
        let raw_doc = clean_tse_field(fields.get(i_doc));
        let raw_name = i_name
            .map(|i| clean_tse_field(fields.get(i)))
            .unwrap_or("");
        let Some(party) = classify_tse_account_doc(raw_doc, raw_name) else {
            continue;
        };

        let year = i_ano
            .and_then(|i| clean_tse_field(fields.get(i)).parse::<i64>().ok())
            .unwrap_or(default_year);
        let ue_raw = i_ue.map(|i| clean_tse_field(fields.get(i))).unwrap_or("");
        let cargo_up = i_cargo
            .map(|i| normalize_pt_ascii(clean_tse_field(fields.get(i))).to_ascii_uppercase())
            .unwrap_or_default();
        let sq = i_sq
            .map(|i| clean_tse_field(fields.get(i)).to_owned())
            .unwrap_or_default();
        let terr_id = resolve_account_territory(lookup, &uf_raw, ue_raw, &cargo_up);

        match party {
            TsePartyDoc::PfMasked => {
                acc.pf_masked_records += 1;
                if let Some(tid) = terr_id {
                    let e = acc.by_terr_year.entry((tid, year)).or_insert((0, 0, 0));
                    e.2 += 1;
                }
            }
            TsePartyDoc::Pj { cnpj, name } => {
                if role_kind == "donor" {
                    acc.pj_donor_records += 1;
                } else {
                    acc.pj_supplier_records += 1;
                }
                if let Some(ref tid) = terr_id {
                    let e = acc.by_terr_year.entry((tid.clone(), year)).or_insert((0, 0, 0));
                    if role_kind == "donor" {
                        e.0 += cents;
                        *acc.pj_donor_cents_by_terr_year
                            .entry((tid.clone(), year))
                            .or_default()
                            .entry(cnpj.clone())
                            .or_insert(0) += cents;
                    } else {
                        e.1 += cents;
                    }
                }
                let agg = acc.by_pj_cnpj.entry(cnpj).or_default();
                if agg.legal_name.is_empty() {
                    agg.legal_name = name;
                }
                agg.cycles.insert(year);
                if role_kind == "donor" {
                    agg.donations_cents += cents;
                    agg.donations_count += 1;
                } else {
                    agg.supplier_cents += cents;
                    agg.supplier_count += 1;
                }
                if agg.linked_candidates.len() < 20 && !sq.is_empty() {
                    agg.linked_candidates.push((
                        sq,
                        year,
                        role_kind,
                        cents,
                        terr_id.unwrap_or_default(),
                    ));
                }
            }
        }
    }

    Ok(())
}

pub(super) fn repair_tse_polluted_contract_updated_at_tx(tx: &impl SqlExec) -> StoreResult<usize> {
    let rows = tx.query_rows(
        "SELECT id, start_date, updated_at
         FROM public_contracts
         WHERE metadata_json LIKE '%\"tse_contractor_campaign_match\":true%'
           AND start_date IS NOT NULL
           AND length(start_date) = 10",
        &[],
    )?;
    let mut repaired = 0_usize;
    for r in rows {
        let id = r.get_string(0)?;
        let start_date = r.get_string(1)?;
        let updated_at = r.get_string(2)?;
        let valid_date = start_date.as_bytes().get(4) == Some(&b'-')
            && start_date.as_bytes().get(7) == Some(&b'-')
            && start_date[0..4].bytes().all(|b| b.is_ascii_digit())
            && start_date[5..7].bytes().all(|b| b.is_ascii_digit())
            && start_date[8..10].bytes().all(|b| b.is_ascii_digit());
        if !valid_date {
            continue;
        }
        let restored = format!("{start_date}T00:00:00Z");
        if updated_at.as_str() > restored.as_str() {
            tx.execute(
                "UPDATE public_contracts SET updated_at = ?1 WHERE id = ?2",
                &[SqlParam::from(restored), SqlParam::from(id)],
            )?;
            repaired += 1;
        }
    }
    Ok(repaired)
}

/// Cross-references PJ campaign donors/suppliers from `prestacao_de_contas_eleitorais` against
/// `contractors` and `public_contracts` (enriching `metadata_json` without PII while preserving
/// bitemporal `updated_at` for S3*) and persists indicators and provenance.
pub fn persist_tse_accounts_crossref_db(
    tx: &impl SqlExec,
    acc: &TseAccountsAccumulator,
    default_year: i64,
    source_url: &str,
    payload_sha256: &str,
    now: &str,
) -> StoreResult<TseAccountsCrossRefReport> {
    let _repaired_s3_clocks = repair_tse_polluted_contract_updated_at_tx(tx)?;
    let contractors: Vec<(String, String, String)> = tx
        .query_rows(
            "SELECT id, cnpj, COALESCE(metadata_json, '{}') FROM contractors",
            &[],
        )?
        .into_iter()
        .map(|r| Ok((r.get_string(0)?, r.get_string(1)?, r.get_string(2)?)))
        .collect::<StoreResult<Vec<_>>>()?;

    let contracts: Vec<(String, String, String, String)> = tx
        .query_rows(
            "SELECT id, contractor_id, territory_id, COALESCE(metadata_json, '{}') FROM public_contracts",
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

    let mut contracts_by_contractor: HashMap<String, Vec<(String, String, String)>> =
        HashMap::new();
    for (pc_id, cid, tid, meta) in contracts {
        contracts_by_contractor
            .entry(cid)
            .or_default()
            .push((pc_id, tid, meta));
    }

    let mut known_mandate_ids: HashSet<String> = HashSet::new();
    for r in tx.query_rows("SELECT id FROM mandates", &[])? {
        if let Ok(mid) = r.get_string(0) {
            known_mandate_ids.insert(mid);
        }
    }

    let mut contractors_updated = 0_usize;
    let mut contracts_updated = 0_usize;
    let mut matched_contracts_by_terr: HashMap<String, usize> = HashMap::new();

    for (cid, cnpj_raw, existing_meta) in &contractors {
        let cnpj_14 = digits_only(cnpj_raw);
        let Some(agg) = acc.by_pj_cnpj.get(&cnpj_14) else {
            continue;
        };
        contractors_updated += 1;
        let cycles: Vec<i64> = agg.cycles.iter().copied().collect();
        let linked_json: Vec<Value> = agg
            .linked_candidates
            .iter()
            .map(|(sq, yr, kind, cents, tid)| {
                let cand_mid = format!("mand-tse-{yr}-{sq}");
                let mid_opt = known_mandate_ids.contains(&cand_mid).then_some(cand_mid);
                json!({
                    "mandate_id": mid_opt,
                    "sq_candidato": sq,
                    "election_year": yr,
                    "role_kind": kind,
                    "amount_cents": cents,
                    "territory_id": (!tid.is_empty()).then_some(tid.as_str()),
                })
            })
            .collect();

        let overlay = json!({
            "tse_campaign_crossref": true,
            "tse_donations_total_cents": agg.donations_cents,
            "tse_donations_count": agg.donations_count,
            "tse_supplier_total_cents": agg.supplier_cents,
            "tse_supplier_count": agg.supplier_count,
            "tse_cycles": cycles,
            "tse_linked_mandates": linked_json,
            "tse_accounts_sha256": payload_sha256,
            "tse_checked_at": now,
        })
        .to_string();
        let merged = merge_json_objects(existing_meta, &overlay);
        tx.execute(
            "UPDATE contractors SET metadata_json = ?1 WHERE id = ?2",
            &[SqlParam::from(merged), SqlParam::from(cid)],
        )?;

        if let Some(pc_list) = contracts_by_contractor.get(cid) {
            let pc_overlay = json!({
                "tse_contractor_campaign_match": true,
                "tse_donations_total_cents": agg.donations_cents,
                "tse_supplier_total_cents": agg.supplier_cents,
                "tse_cycles": cycles,
                "tse_accounts_sha256": payload_sha256,
                "tse_enriched_at": now,
            })
            .to_string();
            for (pc_id, pc_tid, pc_meta) in pc_list {
                let pc_merged = merge_json_objects(pc_meta, &pc_overlay);
                tx.execute(
                    "UPDATE public_contracts SET metadata_json = ?1 WHERE id = ?2",
                    &[SqlParam::from(pc_merged), SqlParam::from(pc_id)],
                )?;
                contracts_updated += 1;
                *matched_contracts_by_terr.entry(pc_tid.clone()).or_insert(0) += 1;
            }
        }
    }

    let current_year = i64::from(chrono::Datelike::year(&chrono::Utc::now()));
    let ind_sql = "INSERT INTO territory_indicators (
            territory_id, metric_key, metric_value_x10000, unit, reference_year,
            source_name, source_url, is_provisional, reference_period, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, 'TSE Dados Abertos — Prestação de Contas (Zero-PII)', ?6, ?7, ?8, ?9)
         ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
            metric_value_x10000 = EXCLUDED.metric_value_x10000,
            unit = EXCLUDED.unit,
            source_url = EXCLUDED.source_url,
            is_provisional = EXCLUDED.is_provisional,
            reference_period = EXCLUDED.reference_period,
            updated_at = EXCLUDED.updated_at";

    let mut territory_counts: HashMap<String, usize> = HashMap::new();
    for ((tid, yr), &(don_cents, sup_cents, pf_cnt)) in &acc.by_terr_year {
        let yr_str = yr.to_string();
        let is_prov = i64::from(*yr >= current_year);
        let mut upserts = 0_usize;
        if don_cents > 0 {
            if let Some(scaled) = checked_cents_to_x10000(i128::from(don_cents)) {
                tx.execute(
                    ind_sql,
                    &[
                        SqlParam::from(tid),
                        SqlParam::from("tse_doadores_pj_total_brl"),
                        SqlParam::Int(scaled),
                        SqlParam::from("BRL"),
                        SqlParam::Int(*yr),
                        SqlParam::from(source_url),
                        SqlParam::Int(is_prov),
                        SqlParam::from(&yr_str),
                        SqlParam::from(now),
                    ],
                )?;
                upserts += 1;
            } else {
                eprintln!("WARN tse_doadores_pj_total_brl overflow em {tid} ({yr}): skipped");
            }
            if let Some(donor_map) = acc.pj_donor_cents_by_terr_year.get(&(tid.clone(), *yr)) {
                let vals: Vec<i64> = donor_map.values().copied().collect();
                if let Some(hhi) = compute_hhi_10000(&vals) {
                    tx.execute(
                        ind_sql,
                        &[
                            SqlParam::from(tid),
                            SqlParam::from("tse_doadores_pj_hhi"),
                            SqlParam::Int(hhi.saturating_mul(10_000)),
                            SqlParam::from("hhi_0_10000"),
                            SqlParam::Int(*yr),
                            SqlParam::from(source_url),
                            SqlParam::Int(is_prov),
                            SqlParam::from(&yr_str),
                            SqlParam::from(now),
                        ],
                    )?;
                    upserts += 1;
                }
            }
        }
        if sup_cents > 0 {
            if let Some(scaled) = checked_cents_to_x10000(i128::from(sup_cents)) {
                tx.execute(
                    ind_sql,
                    &[
                        SqlParam::from(tid),
                        SqlParam::from("tse_fornecedores_pj_total_brl"),
                        SqlParam::Int(scaled),
                        SqlParam::from("BRL"),
                        SqlParam::Int(*yr),
                        SqlParam::from(source_url),
                        SqlParam::Int(is_prov),
                        SqlParam::from(&yr_str),
                        SqlParam::from(now),
                    ],
                )?;
                upserts += 1;
            } else {
                eprintln!("WARN tse_fornecedores_pj_total_brl overflow em {tid} ({yr}): skipped");
            }
        }
        if pf_cnt > 0 {
            if let Some(scaled) = checked_scale_non_negative_x10000(pf_cnt as f64) {
                tx.execute(
                    ind_sql,
                    &[
                        SqlParam::from(tid),
                        SqlParam::from("tse_doadores_pf_mascarados_count"),
                        SqlParam::Int(scaled),
                        SqlParam::from("registros"),
                        SqlParam::Int(*yr),
                        SqlParam::from(source_url),
                        SqlParam::Int(is_prov),
                        SqlParam::from(&yr_str),
                        SqlParam::from(now),
                    ],
                )?;
                upserts += 1;
            } else {
                eprintln!(
                    "WARN tse_doadores_pf_mascarados_count overflow em {tid} ({yr}): skipped"
                );
            }
        }
        *territory_counts.entry(tid.clone()).or_insert(0) += upserts;
    }

    let def_yr_str = default_year.to_string();
    let def_is_prov = i64::from(default_year >= current_year);
    for (tid, &cnt) in &matched_contracts_by_terr {
        if let Some(scaled) = checked_scale_non_negative_x10000(cnt as f64) {
            tx.execute(
                ind_sql,
                &[
                    SqlParam::from(tid),
                    SqlParam::from("tse_contratos_cruzados_campanha_count"),
                    SqlParam::Int(scaled),
                    SqlParam::from("contratos"),
                    SqlParam::Int(default_year),
                    SqlParam::from(source_url),
                    SqlParam::Int(def_is_prov),
                    SqlParam::from(&def_yr_str),
                    SqlParam::from(now),
                ],
            )?;
        } else {
            eprintln!(
                "WARN tse_contratos_cruzados_campanha_count overflow em {tid} ({default_year}): skipped"
            );
        }
        *territory_counts.entry(tid.clone()).or_insert(0) += cnt;
    }

    let source_code = format!("tse_prestacao_contas_{default_year}");
    for (tid, &cnt) in &territory_counts {
        let prov_meta = ProvenanceMeta {
            source_total_records: Some(cnt as i64),
            is_truncated: false,
            reference_period: Some(&def_yr_str),
            is_provisional: default_year >= current_year,
            budget_basis: None,
        };
        upsert_data_provenance_with_meta_db(
            tx,
            tid,
            "D",
            &source_code,
            "TSE Dados Abertos — Prestação de Contas Eleitorais (Zero-PII)",
            "ingested",
            Some(default_year),
            cnt as i64,
            Some(source_url),
            Some(payload_sha256),
            &format!(
                "Prestação de contas TSE {default_year} (Zero-PII): {} doadores PJ, {} fornecedores PJ, {} PF mascarados; {} fornecedores e {} contratos públicos cruzados.",
                acc.pj_donor_records,
                acc.pj_supplier_records,
                acc.pf_masked_records,
                contractors_updated,
                contracts_updated,
            ),
            now,
            &prov_meta,
        )?;
    }

    Ok(TseAccountsCrossRefReport {
        rows_read: acc.rows_read,
        pj_donor_records: acc.pj_donor_records,
        pj_supplier_records: acc.pj_supplier_records,
        pf_masked_records: acc.pf_masked_records,
        unique_pj_cnpjs: acc.by_pj_cnpj.len(),
        contractors_crossref_updated: contractors_updated,
        contracts_crossref_updated: contracts_updated,
        territory_counts,
    })
}

/// Imports a local `.zip` or `.csv` file of `prestacao_de_contas_eleitorais` (Zero-PII)
/// and cross-references against `contractors` and `public_contracts`.
pub fn import_tse_accounts_db(
    db: &CivicSqlDb,
    path: &Path,
    year_opt: Option<i64>,
    uf_filter: Option<&str>,
) -> StoreResult<TseAccountsCrossRefReport> {
    if !path.is_file() {
        return Err(StoreError::BadRequest(format!(
            "Arquivo TSE prestação de contas não encontrado: {}",
            path.display()
        )));
    }
    let year = year_opt.unwrap_or_else(|| infer_year_from_path(path, 2024));
    let file_hash = sha256_file_streaming(path)?;
    let accounts_url = tse_accounts_url(year);
    let normalized_uf = uf_filter
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| s.len() == 2);
    let now = utc_now_iso();

    db.init_schema()?;
    db.in_transaction(|tx| {
        let lookup = TerritoryAuthorityLookup::load_db(tx)?;
        let mut acc = TseAccountsAccumulator::default();
        if is_valid_zip_file(path) {
            let mut archive = open_zip_archive(path, "ZIP")?;
            let entries = select_accounts_zip_csv_entries(&mut archive, normalized_uf.as_deref());
            for entry_name in entries {
                let entry = archive.by_name(&entry_name).map_err(|e| {
                    StoreError::BadRequest(format!(
                        "Erro ao ler entrada {entry_name} em {}: {e}",
                        path.display()
                    ))
                })?;
                let mut reader = BufReader::with_capacity(64 * 1024, entry);
                ingest_tse_accounts_stream_into_acc(
                    &mut reader,
                    &lookup,
                    year,
                    normalized_uf.as_deref(),
                    &mut acc,
                )?;
            }
        } else {
            let f = File::open(path).map_err(|e| {
                StoreError::BadRequest(format!("Erro ao abrir CSV {}: {e}", path.display()))
            })?;
            let mut reader = BufReader::with_capacity(64 * 1024, f);
            ingest_tse_accounts_stream_into_acc(
                &mut reader,
                &lookup,
                year,
                normalized_uf.as_deref(),
                &mut acc,
            )?;
        }
        persist_tse_accounts_crossref_db(tx, &acc, year, &accounts_url, &file_hash, &now)
    })
}
