#![forbid(unsafe_code)]

//! DATASUS SIH/SUS Origin × Destination (`MUNIC_RES` × `MUNIC_MOV`) hospital-admission connector,
//! paired with IBGE REGIC 2018 regional healthcare centrality (`§6.7B.1 C4–C5`).
//!
//! Mandatory semantics:
//! - Strictly filters `IDENT == "1"` (normal AIHs; excludes `IDENT == "5"` long-stay monthly continuations).
//! - Separates Primary Care-Sensitive (`ICSAP`, Portaria SAS/MS 221/2008) evasion from general and
//!   high-complexity (`COMPLEX == "03"`) flows, paired with `REGIC 2018` so referral hubs are never misclassified.
//! - Marks any ingested competence within the latest 2 published FTP months as `is_provisional = 1`.
//! - Zero-PII: only municipal flow aggregates (`ibge6` -> `ibge7`) are kept; decompressed `.dbc` tables are dropped per file.
//! - Strictly outside `s_vital_ppm`, `s_epi_ppm`, and `s_gov_ppm`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::regional_repo::{
    MESH_KIND_SUS_CIR, RegionalMeshSeed, TerritoryFlowInput, TerritoryFlowKind,
    TransversalMeshGroupSeed, seed_transversal_mesh_db, upsert_territory_flows_db,
};
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use serde::Serialize;

use crate::common::checked_scale_metric_x10000;
use crate::common::csv::{
    decode_latin1_or_utf8, detect_csv_delimiter, digits_only, normalize_header_key,
    parse_delimited_line,
};
use crate::common::dbc::{DbcTable, is_valid_dbc_file, read_dbc_file};
use crate::common::hash::hash_multiple_files;
use crate::common::http::{list_ftp_dir_curl, source_cache_dir, stream_download_ftp_curl};
use crate::common::neighborhood_match::slugify;
use crate::common::privacy::{apply_k_anonymity_count, apply_k_anonymity_rate_pct};
use crate::connectors::axis_c_common::INDICATOR_UPSERT_SQL;

pub const SIHSUS_FTP_DIR_URL: &str = "ftp://ftp.datasus.gov.br/dissemin/publicos/SIHSUS/200801_/Dados/";

const SRC_SIH_CODE: &str = "datasus_sih_od_regic";
const SRC_SIH_NAME: &str =
    "DATASUS SIH/SUS — Matriz Origem × Destino (Pareada com IBGE REGIC 2018)";

const VALID_UFS: &[&str] = &[
    "AC", "AL", "AM", "AP", "BA", "CE", "DF", "ES", "GO", "MA", "MG", "MS", "MT", "PA", "PB",
    "PE", "PI", "PR", "RJ", "RN", "RO", "RR", "RS", "SC", "SE", "SP", "TO",
];

/// Classifies an ICD-10 primary diagnosis (`DIAG_PRINC`, 3 or 4 chars without dot) according to
/// the official Brazilian list of Primary Care-Sensitive Conditions (`ICSAP`, Portaria SAS/MS 221/2008).
#[must_use]
pub fn is_icsap_cid10(raw_diag: &str) -> bool {
    let cleaned: String = raw_diag
        .trim()
        .to_ascii_uppercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    if cleaned.len() < 3 {
        return false;
    }
    let prefix3 = &cleaned[..3];
    let prefix4 = if cleaned.len() >= 4 {
        &cleaned[..4]
    } else {
        prefix3
    };

    // Exact 3-character categories and inclusive ranges from Portaria SAS/MS nº 221/2008:
    if matches!(
        prefix3,
        "A00" | "A01" | "A02" | "A03" | "A04" | "A05" | "A06" | "A07" | "A08" | "A09"
            | "A18" | "A33" | "A34" | "A35" | "A36" | "A37" | "A50" | "A95"
            | "B05" | "B06" | "B16" | "B26" | "B50" | "B51" | "B52" | "B53" | "B54" | "B77"
            | "D50"
            | "E40" | "E41" | "E42" | "E43" | "E44" | "E45" | "E46" | "E50" | "E51" | "E52"
            | "E53" | "E54" | "E55" | "E56" | "E57" | "E58" | "E59" | "E60" | "E61" | "E62"
            | "E63" | "E64" | "E86"
            | "E10" | "E11" | "E12" | "E13" | "E14"
            | "G00" | "G40" | "G41"
            | "H66"
            | "I10" | "I11" | "I20" | "I50" | "I63" | "I64" | "I65" | "I66" | "I67" | "I69"
            | "J00" | "J01" | "J02" | "J03" | "J06" | "J13" | "J14" | "J20" | "J21"
            | "J40" | "J41" | "J42" | "J43" | "J44" | "J45" | "J46" | "J47" | "J81"
            | "K25" | "K26" | "K27" | "K28"
            | "L01" | "L02" | "L03" | "L04" | "L08"
            | "N10" | "N11" | "N12" | "N30" | "N34"
            | "N70" | "N71" | "N72" | "N73" | "N75" | "N76"
            | "O23" | "P35"
    ) {
        return true;
    }

    matches!(
        prefix4,
        "A150" | "A151" | "A152" | "A153" | "A154" | "A155" | "A156" | "A157" | "A158" | "A159"
            | "A160" | "A161" | "A162" | "A163" | "A164" | "A165" | "A166" | "A167" | "A168" | "A169"
            | "A170" | "A171" | "A172" | "A173" | "A174" | "A175" | "A176" | "A177" | "A178" | "A179"
            | "A190" | "A191" | "A192" | "A198" | "A199"
            | "G450" | "G451" | "G452" | "G453" | "G454" | "G458" | "G459" | "G460" | "G461"
            | "J153" | "J154" | "J158" | "J159" | "J181"
            | "J310"
            | "K920" | "K921" | "K922"
            | "N390"
            | "A511" | "A512" | "A513" | "A514" | "A515" | "A519"
            | "A520" | "A521" | "A522" | "A523" | "A527" | "A528" | "A529"
            | "A530" | "A539"
    )
}

/// Municipal Origin × Destination accumulator keyed by 6-digit IBGE municipality code (`ibge6`).
#[derive(Debug, Clone, Default)]
pub struct SihMunAccumulator {
    pub resident_total: i64,
    pub resident_evasion_total: i64,
    pub resident_icsap_total: i64,
    pub resident_icsap_evasion: i64,
    pub resident_evasion_high_complexity: i64,
    pub local_attended_total: i64,
    pub non_resident_received: i64,
    pub non_resident_high_complexity: i64,
    pub non_resident_med_complexity: i64,
}

#[derive(Debug, Default)]
struct BatchAccumStats {
    rows_read: usize,
    normal_aihs: usize,
    skipped_continuation_aihs: usize,
    skipped_invalid_mun_codes: usize,
}

/// Summary report emitted by [`sync_datasus_sih_od_db`].
#[derive(Debug, Clone, Serialize)]
pub struct DatasusSihOdSyncReport {
    pub status: String,
    pub reference_year: i64,
    pub as_of_competencia: String,
    pub is_provisional: bool,
    pub files_expected: usize,
    pub files_processed: usize,
    pub files_failed: usize,
    pub rows_read: usize,
    pub normal_aihs_processed: usize,
    pub skipped_continuation_aihs: usize,
    pub skipped_invalid_mun_codes: usize,
    pub municipalities_ingested: usize,
    pub indicators_upserted: usize,
    pub payload_sha256: Option<String>,
}

fn normalize_ibge6(raw: &str) -> Option<String> {
    let d = digits_only(raw);
    (d.len() == 6 && d != "000000" && !d.ends_with("0000")).then_some(d)
}

/// Origin × Destination municipal pair accumulator `(mun_res_ibge6, mun_mov_ibge6)`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SihOdPairAccumulator {
    pub total_aihs: i64,
    pub icsap_aihs: i64,
    pub high_complexity_aihs: i64,
    pub med_complexity_aihs: i64,
}

/// Official SUS CIR / Região de Saúde membership row parsed from DATASUS/IBGE CSV.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SusCirRecord {
    pub ibge6: String,
    pub cir_code: String,
    pub cir_name: String,
}

/// Accumulates one decoded DATASUS `.dbc` table into municipal origin/destination buckets.
pub fn accumulate_sih_dbc_table(
    table: &DbcTable,
    acc: &mut HashMap<String, SihMunAccumulator>,
) -> Result<(usize, usize, usize, usize), String> {
    let mut pairs = HashMap::new();
    accumulate_sih_dbc_table_with_pairs(table, acc, &mut pairs)
}

/// Accumulates one decoded DATASUS `.dbc` table into municipal totals AND O-D pair flows.
pub fn accumulate_sih_dbc_table_with_pairs(
    table: &DbcTable,
    acc: &mut HashMap<String, SihMunAccumulator>,
    pairs: &mut HashMap<(String, String), SihOdPairAccumulator>,
) -> Result<(usize, usize, usize, usize), String> {
    let f_ident = table
        .field("IDENT")
        .ok_or_else(|| String::from("SIH DBC missing IDENT column"))?;
    let f_res = table
        .field("MUNIC_RES")
        .ok_or_else(|| String::from("SIH DBC missing MUNIC_RES column"))?;
    let f_mov = table
        .field("MUNIC_MOV")
        .ok_or_else(|| String::from("SIH DBC missing MUNIC_MOV column"))?;
    let f_diag = table.field("DIAG_PRINC");
    let f_complex = table.field("COMPLEX");

    let mut rows_read = 0_usize;
    let mut normal = 0_usize;
    let mut skipped_cont = 0_usize;
    let mut skipped_bad_mun = 0_usize;

    for idx in 0..table.record_count {
        if !table.is_record_active(idx) {
            continue;
        }
        rows_read += 1;
        let ident = table.record_field_trimmed(idx, f_ident);
        if ident != "1" {
            skipped_cont += 1;
            continue;
        }
        let Some(mun_res) = normalize_ibge6(&table.record_field_trimmed(idx, f_res)) else {
            skipped_bad_mun += 1;
            continue;
        };
        let Some(mun_mov) = normalize_ibge6(&table.record_field_trimmed(idx, f_mov)) else {
            skipped_bad_mun += 1;
            continue;
        };

        normal += 1;
        let is_icsap = f_diag.is_some_and(|f| is_icsap_cid10(&table.record_field_trimmed(idx, f)));
        let complex = f_complex
            .map(|f| table.record_field_trimmed(idx, f))
            .unwrap_or_default();
        let cross_mun = mun_res != mun_mov;

        if cross_mun {
            let p_entry = pairs
                .entry((mun_res.clone(), mun_mov.clone()))
                .or_default();
            p_entry.total_aihs += 1;
            if is_icsap {
                p_entry.icsap_aihs += 1;
            }
            if complex == "03" {
                p_entry.high_complexity_aihs += 1;
            } else if complex == "02" {
                p_entry.med_complexity_aihs += 1;
            }
        }

        let res_entry = acc.entry(mun_res).or_default();
        res_entry.resident_total += 1;
        if is_icsap {
            res_entry.resident_icsap_total += 1;
        }
        if cross_mun {
            res_entry.resident_evasion_total += 1;
            if is_icsap {
                res_entry.resident_icsap_evasion += 1;
            }
            if complex == "03" {
                res_entry.resident_evasion_high_complexity += 1;
            }
        }

        let mov_entry = acc.entry(mun_mov).or_default();
        mov_entry.local_attended_total += 1;
        if cross_mun {
            mov_entry.non_resident_received += 1;
            if complex == "03" {
                mov_entry.non_resident_high_complexity += 1;
            } else if complex == "02" {
                mov_entry.non_resident_med_complexity += 1;
            }
        }
    }

    Ok((rows_read, normal, skipped_cont, skipped_bad_mun))
}

fn parse_rd_filename(filename: &str) -> Option<(String, i64, String)> {
    let base = filename.rsplit('/').next().unwrap_or(filename).trim();
    let up = base.to_ascii_uppercase();
    if up.len() != 12 || !up.starts_with("RD") || !up.ends_with(".DBC") {
        return None;
    }
    let uf = &up[2..4];
    if !VALID_UFS.contains(&uf) {
        return None;
    }
    let yymm = &up[4..8];
    if !yymm.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let yy: i64 = yymm[..2].parse().ok()?;
    let mm: i64 = yymm[2..4].parse().ok()?;
    if !(1..=12).contains(&mm) {
        return None;
    }
    Some((uf.to_owned(), 2000 + yy, yymm.to_owned()))
}

fn prev_yymm(yymm: &str) -> Option<String> {
    let yy: i64 = yymm.get(..2)?.parse().ok()?;
    let mm: i64 = yymm.get(2..4)?.parse().ok()?;
    if mm > 1 {
        Some(format!("{yy:02}{:02}", mm - 1))
    } else if yy > 0 {
        Some(format!("{:02}12", yy - 1))
    } else {
        None
    }
}

fn load_mun_maps_by_ibge6(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
) -> StoreResult<HashMap<String, String>> {
    let norm_uf = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| format!("br-{}", u.to_ascii_lowercase()));
    let rows = if let Some(ref pid) = norm_uf {
        db.query_rows(
            "SELECT id, ibge_code FROM territories WHERE level = 'municipality' AND parent_id = ?1 AND ibge_code IS NOT NULL",
            &[SqlParam::from(pid)],
        )?
    } else {
        db.query_rows(
            "SELECT id, ibge_code FROM territories WHERE level = 'municipality' AND ibge_code IS NOT NULL",
            &[],
        )?
    };
    Ok(rows
        .into_iter()
        .filter_map(|r| {
            let tid = r.get_string(0).ok()?;
            let ibge7 = digits_only(&r.get_string(1).ok()?);
            (ibge7.len() >= 6).then(|| (ibge7[..6].to_owned(), tid))
        })
        .collect())
}

fn load_regic_health_hub_flags(db: &CivicSqlDb) -> StoreResult<HashMap<String, bool>> {
    let rows = db.query_rows(
        "SELECT territory_id, MAX(metric_value_x10000)
         FROM territory_indicators
         WHERE metric_key IN (
            'regic2018_saude_alta_complexidade_atracao_idx',
            'regic2018_saude_baixa_media_atracao_idx'
         )
         GROUP BY territory_id",
        &[],
    )?;
    let mut out = HashMap::new();
    for r in rows {
        let tid = r.get_string(0)?;
        let max_val = r.get_opt_i64(1)?.unwrap_or(0);
        out.insert(tid, max_val > 0);
    }
    Ok(out)
}

pub(crate) struct PersistSihOdCtx<'a> {
    year: i64,
    as_of_comp: &'a str,
    is_provisional: bool,
    is_truncated: bool,
    sha256: &'a str,
}

fn persist_sih_od_db(
    db: &CivicSqlDb,
    tid_by_ibge6: &HashMap<String, String>,
    regic_hubs: &HashMap<String, bool>,
    acc: &HashMap<String, SihMunAccumulator>,
    ctx: &PersistSihOdCtx<'_>,
) -> StoreResult<(usize, usize)> {
    let now = utc_now_iso();
    let prov_flag = i64::from(ctx.is_provisional);
    let year = ctx.year;
    let as_of_comp = ctx.as_of_comp;
    let is_provisional = ctx.is_provisional;
    let is_truncated = ctx.is_truncated;
    let sha256 = ctx.sha256;
    let mut muns_ingested = 0_usize;
    let mut indicators_upserted = 0_usize;

    db.in_transaction(|tx| {
        for (ibge6, tid) in tid_by_ibge6 {
            let Some(m) = acc.get(ibge6) else {
                let meta = ProvenanceMeta {
                    source_total_records: Some(0),
                    is_truncated,
                    reference_period: Some(as_of_comp),
                    is_provisional,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "B",
                    SRC_SIH_CODE,
                    SRC_SIH_NAME,
                    "source_unavailable",
                    Some(year),
                    0,
                    Some(SIHSUS_FTP_DIR_URL),
                    Some(sha256),
                    "No SIH/SUS hospital admissions matched this municipality in the processed RD*.dbc files.",
                    &now,
                    &meta,
                )?;
                continue;
            };

            let evasion_pct = apply_k_anonymity_rate_pct(m.resident_evasion_total, m.resident_total);
            // Minimum 10 resident ICSAP admissions required for a stable ICSAP evasion rate.
            let icsap_evasion_pct = (m.resident_icsap_total >= 10).then(|| {
                (m.resident_icsap_evasion as f64 / m.resident_icsap_total as f64) * 100.0
            });
            let non_res_share_pct =
                apply_k_anonymity_rate_pct(m.non_resident_received, m.local_attended_total);
            let k_count = |v: i64| apply_k_anonymity_count(v).map(|n| n as f64);
            let net_flow = match (
                apply_k_anonymity_count(m.non_resident_received),
                apply_k_anonymity_count(m.resident_evasion_total),
            ) {
                (Some(rx), Some(ev)) => Some((rx - ev) as f64),
                _ => None,
            };
            let regic_flag = regic_hubs
                .get(tid)
                .map(|is_hub| if *is_hub { 1.0 } else { 0.0 });

            let mut local_count = 0_i64;
            for (key, val_opt, unit) in [
                ("sih_aih_residentes_total", k_count(m.resident_total), "count"),
                (
                    "sih_aih_residentes_evasao_total",
                    k_count(m.resident_evasion_total),
                    "count",
                ),
                ("sih_taxa_evasao_residentes_pct", evasion_pct, "percent"),
                (
                    "sih_aih_residentes_icsap_total",
                    k_count(m.resident_icsap_total),
                    "count",
                ),
                (
                    "sih_aih_residentes_icsap_evasao",
                    k_count(m.resident_icsap_evasion),
                    "count",
                ),
                ("sih_taxa_evasao_icsap_pct", icsap_evasion_pct, "percent"),
                (
                    "sih_aih_residentes_evasao_alta_complexidade",
                    k_count(m.resident_evasion_high_complexity),
                    "count",
                ),
                (
                    "sih_aih_atendidas_local_total",
                    k_count(m.local_attended_total),
                    "count",
                ),
                (
                    "sih_aih_nao_residentes_recebidas",
                    k_count(m.non_resident_received),
                    "count",
                ),
                ("sih_fracao_nao_residentes_pct", non_res_share_pct, "percent"),
                (
                    "sih_aih_nao_residentes_alta_complexidade",
                    k_count(m.non_resident_high_complexity),
                    "count",
                ),
                (
                    "sih_aih_nao_residentes_media_complexidade",
                    k_count(m.non_resident_med_complexity),
                    "count",
                ),
                ("sih_aih_fluxo_liquido_externo", net_flow, "count"),
                ("sih_polo_regic_saude_pactuado", regic_flag, "flag"),
            ] {
                if let Some(val) = val_opt
                    && let Some(scaled) = checked_scale_metric_x10000(val)
                {
                    tx.execute(
                        INDICATOR_UPSERT_SQL,
                        &[
                            SqlParam::from(tid),
                            SqlParam::from(key),
                            SqlParam::Int(scaled),
                            SqlParam::from(unit),
                            SqlParam::Int(year),
                            SqlParam::from(SRC_SIH_NAME),
                            SqlParam::from(SIHSUS_FTP_DIR_URL),
                            SqlParam::Int(prov_flag),
                            SqlParam::from(as_of_comp),
                            SqlParam::from(&now),
                        ],
                    )?;
                    local_count += 1;
                    indicators_upserted += 1;
                }
            }

            muns_ingested += 1;
            let meta = ProvenanceMeta {
                source_total_records: Some(local_count),
                is_truncated,
                reference_period: Some(as_of_comp),
                is_provisional,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                tid,
                "B",
                SRC_SIH_CODE,
                SRC_SIH_NAME,
                "ingested",
                Some(year),
                local_count,
                Some(SIHSUS_FTP_DIR_URL),
                Some(sha256),
                "SIH/SUS normal AIHs (IDENT=1) origin-destination matrix paired with IBGE REGIC 2018 health centrality (separating ICSAP evasion from referral high/medium complexity; outside s_vital_ppm).",
                &now,
                &meta,
            )?;
        }
        Ok(())
    })?;

    Ok((muns_ingested, indicators_upserted))
}

/// Parses an official DATASUS/IBGE CIR / Região de Saúde CSV (`co_cir`/`co_regsaud`, `no_cir`/`no_regsaud`, `ibge6`/`ibge7`).
pub fn parse_sus_cir_csv(raw_bytes: &[u8]) -> Vec<SusCirRecord> {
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
    let Some(i_ibge) = find_col(&[
        "co_municipio_ibge",
        "co_ibge",
        "cod_ibge",
        "codigo_ibge",
        "ibge",
        "ibge6",
        "ibge7",
        "co_mun",
        "co_munic",
        "mun_ibge",
    ]) else {
        return Vec::new();
    };
    let Some(i_code) = find_col(&[
        "co_cir",
        "cod_cir",
        "co_regsaud",
        "co_regiao_saude",
        "cod_regiao_saude",
        "codigo_regiao_saude",
    ]) else {
        return Vec::new();
    };
    let i_name = find_col(&[
        "no_cir",
        "nome_cir",
        "no_regsaud",
        "no_regiao_saude",
        "nome_regiao_saude",
        "regiao_saude",
    ]);

    let mut by_ibge6: BTreeMap<String, SusCirRecord> = BTreeMap::new();
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let cols = parse_delimited_line(line, delim);
        let ibge_digits = digits_only(cols.get(i_ibge).map(String::as_str).unwrap_or(""));
        let Some(ibge6) = ibge_digits.get(..6).and_then(normalize_ibge6) else {
            continue;
        };
        let cir_code_raw = cols.get(i_code).map(String::as_str).unwrap_or("").trim();
        let cir_code = slugify(cir_code_raw);
        if cir_code.is_empty() {
            continue;
        }
        let cir_name = i_name
            .and_then(|idx| cols.get(idx))
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("Região de Saúde / CIR {cir_code_raw}"));
        by_ibge6.insert(
            ibge6.clone(),
            SusCirRecord {
                ibge6,
                cir_code,
                cir_name,
            },
        );
    }
    by_ibge6.into_values().collect()
}

/// Seeds the `sus_cir` transversal mesh from parsed official SUS CIR / Região de Saúde records.
pub fn sync_sus_cir_from_records_db(
    db: &CivicSqlDb,
    records: &[SusCirRecord],
    reference_year: i64,
    source_name: &str,
) -> StoreResult<usize> {
    if records.is_empty() {
        return Ok(0);
    }
    let tid_by_ibge6 = load_mun_maps_by_ibge6(db, None)?;
    let mut groups: BTreeMap<String, (String, String, BTreeSet<String>)> = BTreeMap::new();
    for r in records {
        let Some(tid) = tid_by_ibge6.get(&r.ibge6) else {
            continue;
        };
        let gid = format!("cir-{}", r.cir_code);
        let entry = groups
            .entry(gid)
            .or_insert_with(|| (r.cir_name.clone(), r.cir_code.clone(), BTreeSet::new()));
        entry.2.insert(tid.clone());
    }
    let group_seeds: Vec<TransversalMeshGroupSeed> = groups
        .into_iter()
        .filter(|(_, (_, _, m))| !m.is_empty())
        .map(|(gid, (name, code, members))| TransversalMeshGroupSeed {
            group_id: gid,
            name,
            ibge_code: Some(code),
            member_municipality_ids: members.into_iter().collect(),
        })
        .collect();
    if group_seeds.is_empty() {
        return Ok(0);
    }
    seed_transversal_mesh_db(
        db,
        &RegionalMeshSeed {
            mesh_id: String::from("sus_cir"),
            mesh_kind: String::from(MESH_KIND_SUS_CIR),
            vintage_year: reference_year,
            valid_from: format!("{reference_year}-01-01"),
            valid_to: None,
            is_exact_partition: false,
            source_name: source_name.to_owned(),
        },
        &group_seeds,
    )
}

/// Persists DATASUS SIH/SUS indicators, provenance, real O-D flows in `territory_flows`
/// (with strict `k >= 5` LGPD k-anonymity), and `sus_cir` referral clusters.
pub(crate) fn persist_sih_od_with_pairs_db(
    db: &CivicSqlDb,
    tid_by_ibge6: &HashMap<String, String>,
    regic_hubs: &HashMap<String, bool>,
    acc: &HashMap<String, SihMunAccumulator>,
    pairs: &HashMap<(String, String), SihOdPairAccumulator>,
    ctx: &PersistSihOdCtx<'_>,
) -> StoreResult<(usize, usize, usize, usize)> {
    let (muns_ingested, indicators_upserted) =
        persist_sih_od_db(db, tid_by_ibge6, regic_hubs, acc, ctx)?;

    if pairs.is_empty() {
        return Ok((muns_ingested, indicators_upserted, 0, 0));
    }

    let all_tid_by_ibge6 = load_mun_maps_by_ibge6(db, None)?;
    let resolve_tid = |ibge6: &str| tid_by_ibge6.get(ibge6).or_else(|| all_tid_by_ibge6.get(ibge6));

    let mut flow_inputs: Vec<TerritoryFlowInput> = Vec::new();
    let mut dominant_hub_for_origin: BTreeMap<String, (String, i64)> = BTreeMap::new();

    for ((orig_6, dest_6), pair) in pairs {
        if orig_6 == dest_6 || pair.total_aihs < 5 {
            continue;
        }
        let (Some(orig_tid), Some(dest_tid)) = (resolve_tid(orig_6), resolve_tid(dest_6)) else {
            continue;
        };
        let res_evasion = acc
            .get(orig_6)
            .map_or(pair.total_aihs, |m| m.resident_evasion_total.max(pair.total_aihs));
        let share_ppm = if res_evasion > 0 {
            i64::try_from((i128::from(pair.total_aihs) * 1_000_000) / i128::from(res_evasion))
                .unwrap_or(1_000_000)
                .clamp(0, 1_000_000)
        } else {
            0
        };

        flow_inputs.push(TerritoryFlowInput {
            flow_kind: TerritoryFlowKind::DatasusSihOd,
            origin_territory_id: orig_tid.clone(),
            destination_territory_id: dest_tid.clone(),
            reference_year: ctx.year,
            flow_count: pair.total_aihs,
            flow_value_x10000: pair.high_complexity_aihs.saturating_mul(10_000),
            flow_share_ppm: share_ppm,
            policy_domain_code: Some(String::from("saude")),
            source_name: String::from(SRC_SIH_NAME),
            metadata_json: Some(
                serde_json::json!({
                    "icsap_aihs": pair.icsap_aihs,
                    "high_complexity_aihs": pair.high_complexity_aihs,
                    "med_complexity_aihs": pair.med_complexity_aihs,
                    "as_of_competencia": ctx.as_of_comp,
                })
                .to_string(),
            ),
        });

        let replace = dominant_hub_for_origin
            .get(orig_tid)
            .is_none_or(|(_, best)| pair.total_aihs > *best);
        if replace {
            dominant_hub_for_origin.insert(orig_tid.clone(), (dest_tid.clone(), pair.total_aihs));
        }
    }

    let flows_upserted = if flow_inputs.is_empty() {
        0
    } else {
        upsert_territory_flows_db(db, &flow_inputs)?
    };

    // Deriva agrupamento `sus_cir` a partir dos polos hospitalares reais quando não houver tabela CIR oficial prévia
    let mut cir_groups: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (orig_tid, (hub_tid, _)) in dominant_hub_for_origin {
        let entry = cir_groups.entry(hub_tid.clone()).or_default();
        entry.insert(hub_tid);
        entry.insert(orig_tid);
    }
    let has_official_cir = db
        .query_opt(
            "SELECT 1 FROM territory_meshes WHERE mesh_id = 'sus_cir' AND source_name NOT LIKE '%DATASUS SIH%' LIMIT 1",
            &[],
        )?
        .is_some();
    let cir_seeded = if !has_official_cir && !cir_groups.is_empty() {
        let seeds: Vec<TransversalMeshGroupSeed> = cir_groups
            .into_iter()
            .filter(|(_, m)| m.len() >= 2)
            .map(|(hub_tid, members)| {
                let slug = slugify(&hub_tid);
                TransversalMeshGroupSeed {
                    group_id: format!("cir-sih-{slug}"),
                    name: format!("Região de Saúde / Polo SIH ({hub_tid})"),
                    ibge_code: None,
                    member_municipality_ids: members.into_iter().collect(),
                }
            })
            .collect();
        if seeds.is_empty() {
            0
        } else {
            seed_transversal_mesh_db(
                db,
                &RegionalMeshSeed {
                    mesh_id: String::from("sus_cir"),
                    mesh_kind: String::from(MESH_KIND_SUS_CIR),
                    vintage_year: ctx.year,
                    valid_from: format!("{}-01-01", ctx.year),
                    valid_to: None,
                    is_exact_partition: false,
                    source_name: String::from(SRC_SIH_NAME),
                },
                &seeds,
            )?
        }
    } else {
        0
    };

    Ok((muns_ingested, indicators_upserted, flows_upserted, cir_seeded))
}

fn discover_cached_year_files(
    year_dir: &Path,
    target_year: i64,
    uf_up: Option<&str>,
) -> Vec<(String, String)> {
    let Ok(entries) = std::fs::read_dir(year_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some((uf, yr, yymm)) = parse_rd_filename(&name)
            && yr == target_year
            && uf_up.is_none_or(|want| want == uf)
            && is_valid_dbc_file(&entry.path())
        {
            out.push((name, yymm));
        }
    }
    out.sort();
    out
}

/// Synchronizes DATASUS SIH/SUS Origin × Destination hospital admissions paired with IBGE REGIC 2018.
pub async fn sync_datasus_sih_od_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    uf_filter: Option<&str>,
    years: &[i64],
    online: bool,
) -> StoreResult<DatasusSihOdSyncReport> {
    let target_year = years.first().copied().unwrap_or(2025);
    let uf_up = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase);

    let tid_by_ibge6 = load_mun_maps_by_ibge6(db, uf_filter)?;
    let regic_hubs = load_regic_health_hub_flags(db)?;
    let year_dir = source_cache_dir(raw_dir, "sih_datasus").join(target_year.to_string());
    let _ = std::fs::create_dir_all(&year_dir);

    let mut max_ftp_yymm: Option<String> = None;
    let files_to_sync: Vec<(String, String)> = if online {
        let dir_entries = list_ftp_dir_curl(SIHSUS_FTP_DIR_URL)
            .map_err(StoreError::BadRequest)?;
        let mut selected = Vec::new();
        for raw_entry in dir_entries {
            if let Some((uf, yr, yymm)) = parse_rd_filename(&raw_entry) {
                if max_ftp_yymm.as_deref().is_none_or(|cur| yymm.as_str() > cur) {
                    max_ftp_yymm = Some(yymm.clone());
                }
                if yr == target_year && uf_up.as_deref().is_none_or(|want| want == uf) {
                    selected.push((raw_entry, yymm));
                }
            }
        }
        selected.sort();
        selected
    } else {
        discover_cached_year_files(&year_dir, target_year, uf_up.as_deref())
    };

    if files_to_sync.is_empty() {
        return Ok(DatasusSihOdSyncReport {
            status: String::from("source_unavailable"),
            reference_year: target_year,
            as_of_competencia: format!("{target_year}-00"),
            is_provisional: false,
            files_expected: 0,
            files_processed: 0,
            files_failed: 0,
            rows_read: 0,
            normal_aihs_processed: 0,
            skipped_continuation_aihs: 0,
            skipped_invalid_mun_codes: 0,
            municipalities_ingested: 0,
            indicators_upserted: 0,
            payload_sha256: None,
        });
    }

    let provisional_yymms: BTreeSet<String> = max_ftp_yymm
        .iter()
        .flat_map(|latest| {
            let mut s = vec![latest.clone()];
            if let Some(prev) = prev_yymm(latest) {
                s.push(prev);
            }
            s
        })
        .collect();

    let mut acc: HashMap<String, SihMunAccumulator> = HashMap::new();
    let mut pairs: HashMap<(String, String), SihOdPairAccumulator> = HashMap::new();
    let mut stats = BatchAccumStats::default();
    let mut processed_paths: Vec<PathBuf> = Vec::with_capacity(files_to_sync.len());
    let mut files_processed = 0_usize;
    let mut files_failed = 0_usize;
    let mut ingested_yymms: BTreeSet<String> = BTreeSet::new();

    for (filename, yymm) in &files_to_sync {
        let local_path = year_dir.join(filename);
        let mut ready = is_valid_dbc_file(&local_path);
        if !ready && online {
            let ftp_url = format!("{SIHSUS_FTP_DIR_URL}{filename}");
            for attempt in 1..=3 {
                if stream_download_ftp_curl(&ftp_url, &local_path).is_ok()
                    && is_valid_dbc_file(&local_path)
                {
                    ready = true;
                    break;
                }
                if attempt < 3 {
                    tokio::time::sleep(std::time::Duration::from_millis(800 * attempt)).await;
                }
            }
        }
        if !ready {
            files_failed += 1;
            continue;
        }

        match read_dbc_file(&local_path)
            .and_then(|tbl| accumulate_sih_dbc_table_with_pairs(&tbl, &mut acc, &mut pairs))
        {
            Ok((r, norm, cont, bad)) => {
                stats.rows_read += r;
                stats.normal_aihs += norm;
                stats.skipped_continuation_aihs += cont;
                stats.skipped_invalid_mun_codes += bad;
                files_processed += 1;
                ingested_yymms.insert(yymm.clone());
                processed_paths.push(local_path);
            }
            Err(_) => {
                files_failed += 1;
            }
        }
    }

    let as_of_comp = ingested_yymms
        .iter()
        .max()
        .map(|ym| format!("20{}-{}", &ym[..2], &ym[2..4]))
        .unwrap_or_else(|| format!("{target_year}-12"));
    let is_provisional = ingested_yymms
        .iter()
        .any(|ym| provisional_yymms.contains(ym));
    let is_truncated = files_failed > 0;

    if processed_paths.is_empty() {
        return Ok(DatasusSihOdSyncReport {
            status: String::from("source_unavailable"),
            reference_year: target_year,
            as_of_competencia: as_of_comp,
            is_provisional,
            files_expected: files_to_sync.len(),
            files_processed,
            files_failed,
            rows_read: 0,
            normal_aihs_processed: 0,
            skipped_continuation_aihs: 0,
            skipped_invalid_mun_codes: 0,
            municipalities_ingested: 0,
            indicators_upserted: 0,
            payload_sha256: None,
        });
    }

    let cir_csv_path = source_cache_dir(raw_dir, "sus_cir").join("sus_cir.csv");
    if cir_csv_path.is_file()
        && let Ok(raw_cir) = std::fs::read(&cir_csv_path)
    {
        let cir_records = parse_sus_cir_csv(&raw_cir);
        if !cir_records.is_empty() {
            let _ = sync_sus_cir_from_records_db(
                db,
                &cir_records,
                target_year,
                "DATASUS / IBGE — Regiões de Saúde (CIR)",
            )?;
        }
    }

    let sha = hash_multiple_files(&processed_paths)?;
    let ctx = PersistSihOdCtx {
        year: target_year,
        as_of_comp: &as_of_comp,
        is_provisional,
        is_truncated,
        sha256: &sha,
    };
    let (muns_ingested, indicators_upserted, _flows_upserted, _cir_seeded) =
        persist_sih_od_with_pairs_db(db, &tid_by_ibge6, &regic_hubs, &acc, &pairs, &ctx)?;

    Ok(DatasusSihOdSyncReport {
        status: String::from(if is_truncated { "partial" } else { "ingested" }),
        reference_year: target_year,
        as_of_competencia: as_of_comp,
        is_provisional,
        files_expected: files_to_sync.len(),
        files_processed,
        files_failed,
        rows_read: stats.rows_read,
        normal_aihs_processed: stats.normal_aihs,
        skipped_continuation_aihs: stats.skipped_continuation_aihs,
        skipped_invalid_mun_codes: stats.skipped_invalid_mun_codes,
        municipalities_ingested: muns_ingested,
        indicators_upserted,
        payload_sha256: Some(sha),
    })
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;
    use crate::common::dbc::DbfField;
    use capiba_store::db::{init_schema, open_connection};

    fn seed_test_db() -> CivicSqlDb {
        let conn = open_connection(Path::new(":memory:")).expect("mem db");
        init_schema(&conn).expect("schema");
        let now = utc_now_iso();
        conn.execute_batch(&format!(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, '{now}'),
             ('br-pe', 'br', 'state', 'PE', '26', '{now}'),
             ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '{now}'),
             ('br-pe-olinda', 'br-pe', 'municipality', 'Olinda', '2609600', '{now}');
             INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at)
             VALUES ('br-pe-recife', 'regic2018_saude_alta_complexidade_atracao_idx', 850000, 'indice', 2018, 'IBGE REGIC 2018', '{now}');"
        ))
        .unwrap();
        CivicSqlDb::from_sqlite_connection(conn)
    }

    #[test]
    fn classifies_icsap_cid10_codes_accurately() {
        assert!(is_icsap_cid10("J181"));
        assert!(is_icsap_cid10("N390"));
        assert!(is_icsap_cid10("I10"));
        assert!(is_icsap_cid10("E119"));
        assert!(is_icsap_cid10("A09"));
        assert!(!is_icsap_cid10("C509")); // Breast cancer -> not ICSAP
        assert!(!is_icsap_cid10("S720")); // Hip fracture -> not ICSAP
        assert!(!is_icsap_cid10("I219")); // Acute MI -> not ICSAP (angina I20 is)
    }

    #[test]
    fn filters_ident5_aggregates_bilateral_flows_and_guards_icsap_threshold() {
        let mut data = Vec::new();
        // Fixed 24-byte records: [del:1][IDENT:1][MUNIC_RES:6][MUNIC_MOV:6][DIAG_PRINC:4][COMPLEX:2] = 20B
        // Record 1: Olinda -> Recife, IDENT=1, DIAG=C509 (non-ICSAP), COMPLEX=03 (high)
        data.extend_from_slice(b" 1260960261160C50903");
        // Record 2: Olinda -> Recife, IDENT=1, DIAG=J181 (ICSAP), COMPLEX=02 (med)
        data.extend_from_slice(b" 1260960261160J18102");
        // Record 3: Olinda -> Recife, IDENT=5 (continuation -> MUST be skipped!)
        data.extend_from_slice(b" 5260960261160C50903");
        // Record 4: Olinda -> Olinda, IDENT=1, DIAG=N390 (ICSAP), COMPLEX=02
        data.extend_from_slice(b" 1260960260960N39002");

        let tbl = DbcTable {
            record_count: 4,
            record_len: 20,
            fields: vec![
                DbfField { name: String::from("IDENT"), field_type: b'C', offset: 1, len: 1 },
                DbfField { name: String::from("MUNIC_RES"), field_type: b'C', offset: 2, len: 6 },
                DbfField { name: String::from("MUNIC_MOV"), field_type: b'C', offset: 8, len: 6 },
                DbfField { name: String::from("DIAG_PRINC"), field_type: b'C', offset: 14, len: 4 },
                DbfField { name: String::from("COMPLEX"), field_type: b'C', offset: 18, len: 2 },
            ],
            data,
        };

        let mut acc = HashMap::new();
        let (rows, norm, cont, bad) = accumulate_sih_dbc_table(&tbl, &mut acc).unwrap();
        assert_eq!((rows, norm, cont, bad), (4, 3, 1, 0));

        let olinda = &acc["260960"];
        assert_eq!(olinda.resident_total, 3);
        assert_eq!(olinda.resident_evasion_total, 2);
        assert_eq!(olinda.resident_icsap_total, 2);
        assert_eq!(olinda.resident_icsap_evasion, 1);
        assert_eq!(olinda.resident_evasion_high_complexity, 1);
        assert_eq!(olinda.local_attended_total, 1);
        assert_eq!(olinda.non_resident_received, 0);

        let recife = &acc["261160"];
        assert_eq!(recife.local_attended_total, 2);
        assert_eq!(recife.non_resident_received, 2);
        assert_eq!(recife.non_resident_high_complexity, 1);
        assert_eq!(recife.non_resident_med_complexity, 1);

        let db = seed_test_db();
        let tid_map = load_mun_maps_by_ibge6(&db, None).unwrap();
        let regic = load_regic_health_hub_flags(&db).unwrap();
        let ctx = PersistSihOdCtx {
            year: 2025,
            as_of_comp: "2025-12",
            is_provisional: false,
            is_truncated: false,
            sha256: "sha_sih",
        };
        let (muns, inds) = persist_sih_od_db(&db, &tid_map, &regic, &acc, &ctx).unwrap();
        assert_eq!(muns, 2);
        // k-anonymity (< 5) suppresses small non-zero counts while keeping MeasuredZero (0) & REGIC=1:
        // Olinda preserves 3 MeasuredZero non-resident metrics; Recife preserves 5 MeasuredZero resident metrics + REGIC = 6.
        assert_eq!(inds, 9);
        assert!(
            db.query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id = 'br-pe-olinda' AND metric_key = 'sih_aih_residentes_total'",
                &[],
            )
            .unwrap()
            .is_none()
        );
        let recife_hub = db
            .query_rows(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id = 'br-pe-recife' AND metric_key = 'sih_polo_regic_saude_pactuado'",
                &[],
            )
            .unwrap()[0]
            .get_i64(0)
            .unwrap();
        assert_eq!(recife_hub, 10_000);
    }

    #[test]
    fn sih_od_persists_k_anonymous_territory_flows_and_sus_cir_transversal_mesh() {
        let mut data = Vec::new();
        // 6 admissions Olinda (260960) -> Recife (261160) (passes k >= 5)
        for _ in 0..4 {
            data.extend_from_slice(b" 1260960261160C50903");
        }
        for _ in 0..2 {
            data.extend_from_slice(b" 1260960261160J18102");
        }
        // 3 admissions Paulista (261070) -> Recife (261160) (suppressed by k < 5!)
        for _ in 0..3 {
            data.extend_from_slice(b" 1261070261160C50903");
        }

        let tbl = DbcTable {
            record_count: 9,
            record_len: 20,
            fields: vec![
                DbfField { name: String::from("IDENT"), field_type: b'C', offset: 1, len: 1 },
                DbfField { name: String::from("MUNIC_RES"), field_type: b'C', offset: 2, len: 6 },
                DbfField { name: String::from("MUNIC_MOV"), field_type: b'C', offset: 8, len: 6 },
                DbfField { name: String::from("DIAG_PRINC"), field_type: b'C', offset: 14, len: 4 },
                DbfField { name: String::from("COMPLEX"), field_type: b'C', offset: 18, len: 2 },
            ],
            data,
        };

        let mut acc = HashMap::new();
        let mut pairs = HashMap::new();
        accumulate_sih_dbc_table_with_pairs(&tbl, &mut acc, &mut pairs).unwrap();

        let db = seed_test_db();
        let now = utc_now_iso();
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at)
                 VALUES ('br-pe-paulista', 'br-pe', 'municipality', 'Paulista', '2610707', ?1)",
                &[SqlParam::from(now.as_str())],
            )?;
            Ok(())
        })
        .unwrap();

        let tid_map = load_mun_maps_by_ibge6(&db, None).unwrap();
        let regic = load_regic_health_hub_flags(&db).unwrap();
        let ctx = PersistSihOdCtx {
            year: 2025,
            as_of_comp: "2025-12",
            is_provisional: false,
            is_truncated: false,
            sha256: "sha_sih_pairs",
        };
        let (_, _, flows_upserted, cir_seeded) =
            persist_sih_od_with_pairs_db(&db, &tid_map, &regic, &acc, &pairs, &ctx).unwrap();
        assert_eq!(flows_upserted, 1, "only Olinda -> Recife (>= 5 AIHs) must persist");
        assert_eq!(cir_seeded, 2, "sus_cir must link Recife + Olinda");

        let flows = capiba_store::regional_repo::list_territory_flows_db(
            &db,
            "br-pe-recife",
            Some(TerritoryFlowKind::DatasusSihOd),
            Some(2025),
        )
        .unwrap();
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].origin_territory_id, "br-pe-olinda");
        assert_eq!(flows[0].flow_count, 6);
        assert_eq!(flows[0].flow_share_ppm, 1_000_000);

        // Official SUS CIR CSV overrides derived SIH cluster cleanly
        let cir_csv = b"CO_IBGE;CO_CIR;NO_CIR\n2611606;26001;I GERES / CIR Recife\n2609600;26001;I GERES / CIR Recife\n2610707;26001;I GERES / CIR Recife\n";
        let cir_recs = parse_sus_cir_csv(cir_csv);
        assert_eq!(cir_recs.len(), 3);
        let seeded = sync_sus_cir_from_records_db(&db, &cir_recs, 2025, "DATASUS CIR").unwrap();
        assert_eq!(seeded, 3);
        let regions = capiba_store::regional_repo::list_regions_db(&db, None, Some("sus_cir")).unwrap();
        assert_eq!(regions.len(), 1);
        assert_eq!(regions[0].id, "cir-26001");
        assert_eq!(regions[0].leaf_municipality_count, 3);
    }
}
