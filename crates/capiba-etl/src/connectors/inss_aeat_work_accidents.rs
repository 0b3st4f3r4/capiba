#![forbid(unsafe_code)]

//! INSS / Ministry of Social Security AEAT connector: Municipal work accidents (CAT registered)
//! vs new annual non-CAT occupational benefit concessions (`Sem CAT Registrada` / NTEP / B91) and fatalities.
//!
//! Mandatory semantics (Phase 7B §4.7B.2 C6):
//! - Registered CAT counts and new annual non-CAT benefit concessions MUST stay strictly separated
//!   (never sum CAT + non-CAT or mix multi-year stocks).
//! - Covers formal RGPS labor market indexed by employer municipality (not worker residence;
//!   excludes informal-sector underreporting).
//! - IBGE integer zero convention `"-"` maps to `Some(0)` (`MeasuredZero`) strictly for counts.
//! - Strictly outside `s_vital_ppm`, `s_epi_ppm`, and `s_gov_ppm`.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use serde::Serialize;

use crate::common::checked_scale_metric_x10000;
use crate::common::csv::{digits_only, is_valid_zip_file};
use crate::common::hash::sha256_file;
use crate::common::http::{build_http_client, source_cache_dir, stream_download_to_cache};
use crate::common::privacy::apply_k_anonymity_count;
use crate::common::xlsx::read_xlsx_all_sheets_ordered_from_bytes;
use crate::common::zip::{list_zip_file_entries, open_zip_archive, read_zip_entry_bytes};

pub const INSS_AEAT_2024_ZIP_URL: &str =
    "https://www.gov.br/previdencia/pt-br/assuntos/previdencia-social/arquivos/aeat_2024.zip";

const SRC_AEAT_CODE: &str = "inss_aeat_acidentes_trabalho";
const SRC_AEAT_NAME: &str =
    "INSS / Previdência Social — AEAT 2024 (Acidentes do Trabalho por Município)";

const INDICATOR_UPSERT_SQL: &str = "INSERT INTO territory_indicators (
        territory_id, metric_key, metric_value_x10000, unit, reference_year,
        source_name, source_url, is_provisional, reference_period, updated_at
     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9)
     ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
        metric_value_x10000 = EXCLUDED.metric_value_x10000,
        unit = EXCLUDED.unit,
        source_url = EXCLUDED.source_url,
        is_provisional = 0,
        reference_period = EXCLUDED.reference_period,
        updated_at = EXCLUDED.updated_at";

/// Official IBGE UF order used in AEAT Chapter 58 so state subtotal headers (`São Paulo`,
/// `Rio de Janeiro`, `Goiás`, `Espírito Santo`) are unambiguously distinguished from homonymous municipalities.
const AEAT_STATE_SEQUENCE: &[(&str, &str)] = &[
    ("rondonia", "RO"),
    ("acre", "AC"),
    ("amazonas", "AM"),
    ("roraima", "RR"),
    ("para", "PA"),
    ("amapa", "AP"),
    ("tocantins", "TO"),
    ("maranhao", "MA"),
    ("piaui", "PI"),
    ("ceara", "CE"),
    ("rio grande do norte", "RN"),
    ("paraiba", "PB"),
    ("pernambuco", "PE"),
    ("alagoas", "AL"),
    ("sergipe", "SE"),
    ("bahia", "BA"),
    ("minas gerais", "MG"),
    ("espirito santo", "ES"),
    ("rio de janeiro", "RJ"),
    ("sao paulo", "SP"),
    ("parana", "PR"),
    ("santa catarina", "SC"),
    ("rio grande do sul", "RS"),
    ("mato grosso do sul", "MS"),
    ("mato grosso", "MT"),
    ("goias", "GO"),
    ("distrito federal", "DF"),
];

/// Parsed work-accident counts for one municipality and reference year (`2023` or `2024`).
#[derive(Debug, Clone, Default)]
pub struct AeatMunYearMetrics {
    pub cat_registered_total: Option<i64>,
    pub cat_typical: Option<i64>,
    pub cat_commute: Option<i64>,
    pub cat_occupational_disease: Option<i64>,
    pub non_cat_new_concessions: Option<i64>,
    pub fatalities: Option<i64>,
}

/// Historical / legacy spelling aliases used by INSS AEAT Chapter 58 relative to IBGE municipality names.
fn aeat_historical_alias(uf: &str, norm_name: &str) -> Option<&'static str> {
    match (uf, norm_name) {
        ("RR", "sao luiz") => Some("sao luiz do anaua"),
        ("PA", "eldorado dos carajas") => Some("eldorado do carajas"),
        ("PA", "santa isabel do para") => Some("santa izabel do para"),
        ("TO", "couto de magalhaes") => Some("couto magalhaes"),
        ("TO", "fortaleza do tabocao") => Some("tabocao"),
        ("TO", "sao valerio da natividade") => Some("sao valerio"),
        ("MA", "governador edison lobao") => Some("governador edson lobao"),
        ("CE", "itapage") => Some("itapaje"),
        ("RN", "acu") => Some("assu"),
        ("RN", "ares") => Some("arez"),
        ("RN", "augusto severo") => Some("campo grande"),
        ("RN", "presidente juscelino") => Some("serra caiada"),
        ("RN", "sao miguel de touros") => Some("sao miguel do gostoso"),
        ("PB", "santarem") => Some("joca claudino"),
        ("PB", "sao domingos de pombal") => Some("sao domingos"),
        ("PB", "serido") => Some("sao vicente do serido"),
        ("PB", "campo de santana") => Some("tacima"),
        ("PE", "belem de sao francisco") => Some("belem do sao francisco"),
        ("PE", "itamaraca") => Some("ilha de itamaraca"),
        ("PE", "lagoa do itaenga") => Some("lagoa de itaenga"),
        ("SE", "amparo de sao francisco") => Some("amparo do sao francisco"),
        ("BA", "muquem de sao francisco") => Some("muquem do sao francisco"),
        ("BA", "santa teresinha") => Some("santa terezinha"),
        ("MG", "barao de monte alto") => Some("barao do monte alto"),
        ("MG", "brasopolis") => Some("brazopolis"),
        ("MG", "gouvea") => Some("gouveia"),
        ("MG", "itabirinha de mantena") => Some("itabirinha"),
        ("MG", "piui") => Some("piumhi"),
        ("MG", "queluzita") => Some("queluzito"),
        ("MG", "santa rita do ibitipoca") => Some("santa rita de ibitipoca"),
        ("RJ", "armacao de buzios") => Some("armacao dos buzios"),
        ("RJ", "parati") => Some("paraty"),
        ("RJ", "trajano de morais") => Some("trajano de moraes"),
        ("SP", "brodosqui") => Some("brodowski"),
        ("SP", "embu") => Some("embu das artes"),
        ("SP", "florinia") => Some("florinea"),
        ("SP", "ipaucu") => Some("ipaussu"),
        ("SP", "moji das cruzes") => Some("mogi das cruzes"),
        ("SP", "moji-guacu") => Some("mogi guacu"),
        ("SP", "moji-mirim") => Some("mogi mirim"),
        ("SP", "sao luis do paraitinga") => Some("sao luiz do paraitinga"),
        ("PR", "bela vista do caroba") => Some("bela vista da caroba"),
        ("PR", "vila alta") => Some("alto paraiso"),
        ("SC", "picarras") => Some("balneario picarras"),
        ("SC", "presidente castelo branco") => Some("presidente castello branco"),
        ("SC", "sao miguel doeste") => Some("sao miguel do oeste"),
        ("RS", "chiapeta") => Some("chiapetta"),
        ("MS", "bataipora") => Some("bataypora"),
        ("MT", "poxoreo") => Some("poxoreu"),
        ("MT", "santo antonio do leverger") => Some("santo antonio de leverger"),
        _ => None,
    }
}

#[derive(Debug, Clone, Default)]
struct MunNameResolver {
    exact_by_name_uf: HashMap<(String, String), String>,
    compact_by_name_uf: HashMap<(String, String), Option<String>>,
    by_ibge6: HashMap<String, String>,
    names_by_uf: HashMap<String, Vec<(String, String)>>,
}

impl MunNameResolver {
    fn compact_key(norm_ascii: &str) -> String {
        norm_ascii
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect()
    }

    fn from_db(db: &CivicSqlDb, uf_filter: Option<&str>) -> StoreResult<Self> {
        let norm_uf = uf_filter
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|u| format!("br-{}", u.to_ascii_lowercase()));
        let rows = if let Some(ref pid) = norm_uf {
            db.query_rows(
                "SELECT id, name, parent_id, ibge_code FROM territories WHERE level = 'municipality' AND parent_id = ?1",
                &[SqlParam::from(pid)],
            )?
        } else {
            db.query_rows(
                "SELECT id, name, parent_id, ibge_code FROM territories WHERE level = 'municipality'",
                &[],
            )?
        };
        let entries: Vec<(String, String, String, Option<String>)> = rows
            .into_iter()
            .filter_map(|r| {
                let tid = r.get_string(0).ok()?;
                let name = r.get_string(1).ok()?;
                let pid = r.get_opt_string(2).ok().flatten().unwrap_or_default();
                let uf = pid.strip_prefix("br-")?.to_ascii_uppercase();
                let ibge = r.get_opt_string(3).ok().flatten();
                Some((tid, name, uf, ibge))
            })
            .collect();
        Ok(Self::from_entries(&entries))
    }

    fn from_entries(entries: &[(String, String, String, Option<String>)]) -> Self {
        let mut exact_by_name_uf = HashMap::with_capacity(entries.len());
        let mut compact_by_name_uf: HashMap<(String, String), Option<String>> =
            HashMap::with_capacity(entries.len());
        let mut by_ibge6 = HashMap::with_capacity(entries.len());
        let mut names_by_uf: HashMap<String, Vec<(String, String)>> = HashMap::new();

        for (tid, name, uf, ibge_opt) in entries {
            let norm = normalize_pt_ascii(name);
            let uf_up = uf.to_ascii_uppercase();
            exact_by_name_uf.insert((norm.clone(), uf_up.clone()), tid.clone());
            let ckey = (Self::compact_key(&norm), uf_up.clone());
            compact_by_name_uf
                .entry(ckey)
                .and_modify(|slot| *slot = None)
                .or_insert_with(|| Some(tid.clone()));
            names_by_uf
                .entry(uf_up)
                .or_default()
                .push((norm, tid.clone()));
            if let Some(raw_ibge) = ibge_opt {
                let d = digits_only(raw_ibge);
                if d.len() >= 6 {
                    by_ibge6.insert(d[..6].to_owned(), tid.clone());
                }
            }
        }
        Self {
            exact_by_name_uf,
            compact_by_name_uf,
            by_ibge6,
            names_by_uf,
        }
    }

    fn resolve(&self, raw_name: &str, uf: &str) -> Option<&str> {
        let trimmed = raw_name.trim();
        let uf_up = uf.to_ascii_uppercase();

        // 1. Legacy 8-digit `{uf2}{ibge6}` DATAPREV codes (newest municipalities before label update).
        if trimmed.len() == 8
            && trimmed.bytes().all(|b| b.is_ascii_digit())
            && let Some(tid) = self.by_ibge6.get(&trimmed[2..8])
        {
            return Some(tid.as_str());
        }

        // 2. Strip trailing `"-{UF}"` disambiguation suffix appended by AEAT for homonyms.
        let base_name = trimmed
            .strip_suffix(&format!("-{uf_up}"))
            .or_else(|| trimmed.strip_suffix(&format!("-{}", uf_up.to_ascii_lowercase())))
            .map(str::trim)
            .unwrap_or(trimmed);

        let norm = normalize_pt_ascii(base_name);
        if let Some(tid) = self.exact_by_name_uf.get(&(norm.clone(), uf_up.clone())) {
            return Some(tid.as_str());
        }

        // 3. Compact alphanumeric match (handles dropped apostrophes/hyphens like "dOeste").
        let compact = Self::compact_key(&norm);
        if let Some(Some(tid)) = self.compact_by_name_uf.get(&(compact, uf_up.clone())) {
            return Some(tid.as_str());
        }

        // 4. Explicit historical IBGE spelling aliases.
        if let Some(alias) = aeat_historical_alias(&uf_up, &norm)
            && let Some(tid) = self
                .exact_by_name_uf
                .get(&(alias.to_owned(), uf_up.clone()))
        {
            return Some(tid.as_str());
        }

        // 5. Unambiguous long (>= 24-char) column-width truncation prefix match within the UF.
        if norm.len() >= 24
            && let Some(candidates) = self.names_by_uf.get(&uf_up)
        {
            let mut matched: Option<&str> = None;
            for (cand_norm, tid) in candidates {
                if cand_norm.starts_with(&norm) {
                    if matched.is_some() {
                        return None;
                    }
                    matched = Some(tid.as_str());
                }
            }
            if matched.is_some() {
                return matched;
            }
        }

        None
    }
}

/// Overall report emitted by [`sync_inss_aeat_db`].
#[derive(Debug, Clone, Serialize)]
pub struct InssAeatSyncReport {
    pub status: String,
    pub payload_sha256: Option<String>,
    pub sheets_parsed: usize,
    pub municipality_rows_matched: usize,
    pub ignored_or_special_rows: usize,
    pub unmatched_rows: usize,
    pub unmatched_samples: Vec<String>,
    pub indicators_upserted: usize,
}

/// Parses an integer count cell in AEAT Chapter 58, mapping `"-"` strictly to `Some(0)`
/// (`MeasuredZero`) for count columns while treating empty/`"..."`/`"X"` as `None`.
#[must_use]
pub fn parse_aeat_count_cell(raw: &str) -> Option<i64> {
    let cleaned = raw.replace('\u{00a0}', "");
    let s = cleaned.trim();
    if s.is_empty() || s == "..." || s.eq_ignore_ascii_case("x") || s == ".." {
        return None;
    }
    if s == "-" {
        return Some(0);
    }
    let compact: String = s
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    if compact.is_empty() || compact == "-" {
        return Some(0);
    }
    compact.parse::<i64>().ok().filter(|v| *v >= 0)
}

fn is_aeat_numeric_token(raw: &str) -> bool {
    let s = raw.trim();
    s == "-" || (!s.is_empty() && s.chars().all(|c| c.is_ascii_digit() || c == '.' || c == ',' || c == ' '))
}

struct AeatParseOutput {
    by_year_tid: BTreeMap<(i64, String), AeatMunYearMetrics>,
    ignored_rows: usize,
    unmatched_rows: usize,
    unmatched_samples: Vec<String>,
}

/// Parses all ordered worksheets of `24Act58_01.xlsx` into `((year, territory_id) -> metrics)`.
fn parse_aeat_chapter58_sheets(
    sheets: &[(String, Vec<Vec<String>>)],
    resolver: &MunNameResolver,
    uf_filter: Option<&str>,
) -> AeatParseOutput {
    let mut by_year_tid: BTreeMap<(i64, String), AeatMunYearMetrics> = BTreeMap::new();
    let mut current_uf: Option<&'static str> = None;
    let mut next_state_idx = 0_usize;
    let mut ignored_rows = 0_usize;
    let mut unmatched_rows = 0_usize;
    let mut unmatched_samples = Vec::new();
    let target_uf = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase);

    'sheets_loop: for (_sheet_name, rows) in sheets {
        for row in rows {
            let name_raw = row.first().map(String::as_str).unwrap_or("").trim();
            if name_raw.is_empty() {
                continue;
            }
            let b = row.get(1).map(String::as_str).unwrap_or("");
            let c = row.get(2).map(String::as_str).unwrap_or("");
            if !is_aeat_numeric_token(b) || !is_aeat_numeric_token(c) {
                continue;
            }

            let norm_name = normalize_pt_ascii(name_raw);
            if norm_name == "total" || norm_name.starts_with("ignorado") {
                ignored_rows += 1;
                // Stop once national trailing "Ignorado" after DF completes so duplicated sheet 80 is not re-read.
                if next_state_idx == AEAT_STATE_SEQUENCE.len() && norm_name == "ignorado" {
                    break 'sheets_loop;
                }
                continue;
            }

            if let Some(&(expected_state_norm, expected_uf)) = AEAT_STATE_SEQUENCE.get(next_state_idx)
                && norm_name == expected_state_norm
            {
                current_uf = Some(expected_uf);
                next_state_idx += 1;
                continue;
            }

            let Some(uf) = current_uf else {
                continue;
            };
            if let Some(ref want_uf) = target_uf
                && uf != want_uf.as_str()
            {
                continue;
            }

            let Some(tid) = resolver.resolve(name_raw, uf) else {
                unmatched_rows += 1;
                if unmatched_samples.len() < 20 {
                    unmatched_samples.push(format!("{uf}:{name_raw}"));
                }
                continue;
            };

            let get_cnt = |col: usize| -> Option<i64> {
                row.get(col).and_then(|v| parse_aeat_count_cell(v))
            };

            // Columns verified live on 24Act58_01.xlsx across all 80 sheets:
            // D(3)/E(4)=CAT Total, F(5)/G(6)=Typical, H(7)/I(8)=Commute,
            // J(9)/K(10)=Disease, L(11)/M(12)=Non-CAT concessions, N(13)/O(14)=Fatalities.
            let y2023 = AeatMunYearMetrics {
                cat_registered_total: get_cnt(3),
                cat_typical: get_cnt(5),
                cat_commute: get_cnt(7),
                cat_occupational_disease: get_cnt(9),
                non_cat_new_concessions: get_cnt(11),
                fatalities: get_cnt(13),
            };
            let y2024 = AeatMunYearMetrics {
                cat_registered_total: get_cnt(4),
                cat_typical: get_cnt(6),
                cat_commute: get_cnt(8),
                cat_occupational_disease: get_cnt(10),
                non_cat_new_concessions: get_cnt(12),
                fatalities: get_cnt(14),
            };

            by_year_tid.insert((2023, tid.to_owned()), y2023);
            by_year_tid.insert((2024, tid.to_owned()), y2024);
        }
    }

    AeatParseOutput {
        by_year_tid,
        ignored_rows,
        unmatched_rows,
        unmatched_samples,
    }
}

fn persist_aeat_db(
    db: &CivicSqlDb,
    data: &BTreeMap<(i64, String), AeatMunYearMetrics>,
    sha256: &str,
) -> StoreResult<usize> {
    let now = utc_now_iso();
    let mut per_tid_count: HashMap<String, (i64, i64)> = HashMap::new();
    let mut upserted = 0_usize;

    db.in_transaction(|tx| {
        for ((year, tid), m) in data {
            let ref_period = year.to_string();
            let mut local_count = 0_i64;
            for (key, val_opt) in [
                ("aeat_cat_registrada_total", m.cat_registered_total.and_then(apply_k_anonymity_count)),
                ("aeat_cat_tipico", m.cat_typical.and_then(apply_k_anonymity_count)),
                ("aeat_cat_trajeto", m.cat_commute.and_then(apply_k_anonymity_count)),
                ("aeat_cat_doenca_trabalho", m.cat_occupational_disease.and_then(apply_k_anonymity_count)),
                ("aeat_sem_cat_concessoes_novas", m.non_cat_new_concessions.and_then(apply_k_anonymity_count)),
                ("aeat_obitos_trabalho", m.fatalities.and_then(apply_k_anonymity_count)),
            ] {
                if let Some(val) = val_opt
                    && let Some(scaled) = checked_scale_metric_x10000(val as f64)
                {
                    tx.execute(
                        INDICATOR_UPSERT_SQL,
                        &[
                            SqlParam::from(tid),
                            SqlParam::from(key),
                            SqlParam::Int(scaled),
                            SqlParam::from("count"),
                            SqlParam::Int(*year),
                            SqlParam::from(SRC_AEAT_NAME),
                            SqlParam::from(INSS_AEAT_2024_ZIP_URL),
                            SqlParam::from(&ref_period),
                            SqlParam::from(&now),
                        ],
                    )?;
                    local_count += 1;
                    upserted += 1;
                }
            }
            per_tid_count
                .entry(tid.clone())
                .and_modify(|(max_y, tot)| {
                    *max_y = (*max_y).max(*year);
                    *tot += local_count;
                })
                .or_insert((*year, local_count));
        }

        for (tid, (ref_year, total_recs)) in &per_tid_count {
            let ref_period = ref_year.to_string();
            let meta = ProvenanceMeta {
                source_total_records: Some(*total_recs),
                is_truncated: false,
                reference_period: Some(&ref_period),
                is_provisional: false,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                tid,
                "C",
                SRC_AEAT_CODE,
                SRC_AEAT_NAME,
                "ingested",
                Some(*ref_year),
                *total_recs,
                Some(INSS_AEAT_2024_ZIP_URL),
                Some(sha256),
                "Formal RGPS labor market by employer municipality (not worker residence; informal-sector underreporting); registered CATs and new annual non-CAT/NTEP benefit concessions kept strictly separate; outside s_vital_ppm.",
                &now,
                &meta,
            )?;
        }
        Ok(())
    })?;

    Ok(upserted)
}

async fn ensure_cached_aeat_zip(
    client: &reqwest::Client,
    dest_path: &Path,
    online: bool,
) -> StoreResult<Option<PathBuf>> {
    if is_valid_zip_file(dest_path) {
        return Ok(Some(dest_path.to_path_buf()));
    }
    if !online {
        return Ok(None);
    }
    stream_download_to_cache(client, &[INSS_AEAT_2024_ZIP_URL], dest_path)
        .await
        .map_err(|e| StoreError::BadRequest(format!("Failed downloading AEAT 2024 ZIP: {e}")))?;
    Ok(is_valid_zip_file(dest_path).then(|| dest_path.to_path_buf()))
}

/// Synchronizes INSS AEAT 2024 municipal work-accident statistics (`24Act58_01.xlsx`).
pub async fn sync_inss_aeat_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<InssAeatSyncReport> {
    let resolver = MunNameResolver::from_db(db, uf_filter)?;
    let cache_dir = source_cache_dir(raw_dir, "inss_aeat");
    let zip_path = cache_dir.join("aeat_2024.zip");
    let client =
        build_http_client(180).map_err(|e| StoreError::BadRequest(e.to_string()))?;

    let Some(cached_zip) = ensure_cached_aeat_zip(&client, &zip_path, online).await? else {
        return Ok(InssAeatSyncReport {
            status: String::from("source_unavailable"),
            payload_sha256: None,
            sheets_parsed: 0,
            municipality_rows_matched: 0,
            ignored_or_special_rows: 0,
            unmatched_rows: 0,
            unmatched_samples: Vec::new(),
            indicators_upserted: 0,
        });
    };

    let sha = sha256_file(&cached_zip)?;
    let file = std::fs::File::open(&cached_zip).map_err(|e| {
        StoreError::BadRequest(format!("Failed opening AEAT ZIP {}: {e}", cached_zip.display()))
    })?;
    let mut archive = open_zip_archive(file, "aeat_2024.zip")?;
    let entry_name = list_zip_file_entries(&mut archive)
        .into_iter()
        .find(|n| {
            let low = n.to_ascii_lowercase();
            low.ends_with("24act58_01.xlsx") || low.ends_with("act58_01.xlsx")
        })
        .ok_or_else(|| {
            StoreError::BadRequest(String::from("Entry 24Act58_01.xlsx not found inside aeat_2024.zip"))
        })?;
    let xlsx_bytes = read_zip_entry_bytes(&mut archive, &entry_name)?;
    let sheets = read_xlsx_all_sheets_ordered_from_bytes(&xlsx_bytes)?;
    let sheets_parsed = sheets.len();

    let out = parse_aeat_chapter58_sheets(&sheets, &resolver, uf_filter);
    let matched_muns = out.by_year_tid.len() / 2;
    let upserted = persist_aeat_db(db, &out.by_year_tid, &sha)?;

    Ok(InssAeatSyncReport {
        status: String::from(if upserted > 0 {
            "ingested"
        } else {
            "source_unavailable"
        }),
        payload_sha256: Some(sha),
        sheets_parsed,
        municipality_rows_matched: matched_muns,
        ignored_or_special_rows: out.ignored_rows,
        unmatched_rows: out.unmatched_rows,
        unmatched_samples: out.unmatched_samples,
        indicators_upserted: upserted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use capiba_store::db::{init_schema, open_connection};

    fn seed_test_db() -> CivicSqlDb {
        let conn = open_connection(Path::new(":memory:")).expect("mem db");
        init_schema(&conn).expect("schema");
        let now = utc_now_iso();
        conn.execute_batch(&format!(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, '{now}'),
             ('br-ro', 'br', 'state', 'Rondônia', '11', '{now}'),
             ('br-ro-alta-floresta', 'br-ro', 'municipality', 'Alta Floresta D''Oeste', '1100015', '{now}');"
        ))
        .unwrap();
        CivicSqlDb::from_sqlite_connection(conn)
    }

    #[test]
    fn parses_state_headers_compact_apostrophe_names_and_measured_zeros() {
        assert_eq!(parse_aeat_count_cell("-"), Some(0));
        assert_eq!(parse_aeat_count_cell("..."), None);
        assert_eq!(parse_aeat_count_cell("1.234"), Some(1234));

        let db = seed_test_db();
        let resolver = MunNameResolver::from_db(&db, None).unwrap();

        let make_row = |name: &str, vals: [&str; 14]| -> Vec<String> {
            let mut r = vec![name.to_owned()];
            r.extend(vals.into_iter().map(str::to_owned));
            r
        };

        let sheets = vec![(
            String::from("24Act58_01"),
            vec![
                make_row("TOTAL", ["100", "200", "80", "160", "60", "120", "15", "30", "5", "10", "20", "40", "1", "2"]),
                make_row("Rondônia", ["50", "60", "40", "50", "30", "40", "8", "8", "2", "2", "10", "10", "1", "-"]),
                make_row("Alta Floresta dOeste", ["32", "28", "26", "20", "18", "14", "6", "6", "2", "-", "6", "8", "1", "-"]),
                make_row("Ignorado Rondonia", ["1", "2", "1", "2", "-", "-", "-", "-", "-", "-", "-", "-", "-", "-"]),
            ],
        )];

        let out = parse_aeat_chapter58_sheets(&sheets, &resolver, None);
        assert_eq!(out.ignored_rows, 2); // TOTAL + Ignorado Rondonia
        assert_eq!(out.unmatched_rows, 0);
        assert_eq!(out.by_year_tid.len(), 2);

        let y2024 = &out.by_year_tid[&(2024, String::from("br-ro-alta-floresta"))];
        assert_eq!(y2024.cat_registered_total, Some(20));
        assert_eq!(y2024.cat_occupational_disease, Some(0)); // "-" -> MeasuredZero!
        assert_eq!(y2024.non_cat_new_concessions, Some(8)); // Strictly separate from CAT=20!
        assert_eq!(y2024.fatalities, Some(0));

        let upserted = persist_aeat_db(&db, &out.by_year_tid, "sha_aeat").unwrap();
        // 2023 drops cat_occupational_disease=2 and fatalities=1 (< 5); 2024 keeps 0 (MeasuredZero) -> 10.
        assert_eq!(upserted, 10);
        assert!(
            db.query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id='br-ro-alta-floresta' AND metric_key='aeat_obitos_trabalho' AND reference_year=2023",
                &[],
            )
            .unwrap()
            .is_none()
        );
        assert_eq!(
            db.query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators WHERE territory_id='br-ro-alta-floresta' AND metric_key='aeat_obitos_trabalho' AND reference_year=2024",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap(),
            0
        );
    }

    #[test]
    fn disambiguates_homonymous_municipality_after_uf_sequence() {
        let resolver = MunNameResolver::from_entries(&[
            (
                String::from("br-rn-espirito-santo"),
                String::from("Espírito Santo"),
                String::from("RN"),
                Some(String::from("2403507")),
            ),
            (
                String::from("br-sp-sao-paulo"),
                String::from("São Paulo"),
                String::from("SP"),
                Some(String::from("3550308")),
            ),
            (
                String::from("br-ac-rio-branco"),
                String::from("Rio Branco"),
                String::from("AC"),
                Some(String::from("1200401")),
            ),
            (
                String::from("br-pa-mojui"),
                String::from("Mojuí dos Campos"),
                String::from("PA"),
                Some(String::from("1504752")),
            ),
            (
                String::from("br-rr-sao-luiz"),
                String::from("São Luiz do Anauá"),
                String::from("RR"),
                Some(String::from("1400605")),
            ),
            (
                String::from("br-pb-sao-sebastiao-roca"),
                String::from("São Sebastião de Lagoa de Roça"),
                String::from("PB"),
                Some(String::from("2515104")),
            ),
        ]);
        let r = |name: &str| {
            let mut row = vec![name.to_owned()];
            row.extend(
                ["10", "10", "10", "10", "5", "5", "3", "3", "2", "2", "-", "-", "-", "-"]
                    .into_iter()
                    .map(String::from),
            );
            row
        };
        assert_eq!(resolver.resolve("Rio Branco-AC", "AC"), Some("br-ac-rio-branco"));
        assert_eq!(resolver.resolve("15150475", "PA"), Some("br-pa-mojui"));
        assert_eq!(resolver.resolve("São Luiz", "RR"), Some("br-rr-sao-luiz"));
        assert_eq!(
            resolver.resolve("São Sebastião de Lagoa de Ro", "PB"),
            Some("br-pb-sao-sebastiao-roca")
        );

        let mut sheet79: Vec<Vec<String>> = AEAT_STATE_SEQUENCE[..11]
            .iter()
            .map(|(st, _)| r(st))
            .collect();
        sheet79.push(r("Espírito Santo"));
        for (st, _) in &AEAT_STATE_SEQUENCE[11..20] {
            sheet79.push(r(st));
        }
        sheet79.push(r("São Paulo"));
        for (st, _) in &AEAT_STATE_SEQUENCE[20..27] {
            sheet79.push(r(st));
        }
        sheet79.push(r("Ignorado"));
        // Duplicated trailing sheet 80 MUST be ignored once national Ignorado was reached!
        let sheet80 = vec![r("InvalidDuplicateSheet80Name")];

        let out = parse_aeat_chapter58_sheets(
            &[(String::from("S79"), sheet79), (String::from("S80"), sheet80)],
            &resolver,
            None,
        );
        assert_eq!(out.unmatched_rows, 0);
        assert!(out.by_year_tid.contains_key(&(2024, String::from("br-rn-espirito-santo"))));
        assert!(out.by_year_tid.contains_key(&(2024, String::from("br-sp-sao-paulo"))));
    }
}
