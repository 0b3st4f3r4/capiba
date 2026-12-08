//! Multi-cycle TSE orchestrators (`sync_tse_cycles`, `sync_tse_dump`, and CSV batch import).

use std::collections::{BTreeSet, HashSet};
use std::fs::File;
use std::io::BufReader;
use std::path::Path;

use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::{append_event_tx, utc_now_iso};
use capiba_store::sql_db::{CivicSqlDb, SqlExec};
use capiba_store::territory_repo::upsert_data_provenance_db;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::common::csv::is_valid_zip_file;
use crate::common::hash::sha256_file as sha256_file_streaming;
use crate::common::provenance::BatchImportReport;
use crate::connectors::chamber_deputies::{CamaraDeputiesReport, sync_camara_deputies_2022_db};

use super::accounts::{
    TseAccountsAccumulator, TseAccountsCrossRefReport, ingest_tse_accounts_stream_into_acc,
    persist_tse_accounts_crossref_db, select_accounts_zip_csv_entries,
};
use super::candidates_votes::{
    CandidatesStreamStats, VotesStreamStats, current_reference_date_ymd,
    ingest_tse_candidates_stream_db, ingest_tse_votes_stream_db, provenance_meta_for_year,
};
use super::download::{
    CachedDataset, infer_year_from_path, open_zip_archive, resolve_or_download_tse_dataset,
    select_zip_csv_entries, tse_accounts_url, tse_cand_url, tse_votes_url,
};
use super::lookup::TerritoryAuthorityLookup;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TseCycleReport {
    pub year: i64,
    pub source_code: String,
    pub cand_url: String,
    pub votes_url: String,
    pub cand_cache_path: Option<String>,
    pub votes_cache_path: Option<String>,
    pub cand_sha256: Option<String>,
    pub votes_sha256: Option<String>,
    pub status: String,
    pub detail: String,
    pub candidates_rows_read: usize,
    pub mandates_upserted: usize,
    pub votes_rows_read: usize,
    pub votes_upserted: usize,
    pub territories_touched: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TseSyncReport {
    pub years_requested: Vec<i64>,
    pub uf_filter: Option<String>,
    pub raw_cache_dir: String,
    pub cycles: Vec<TseCycleReport>,
    pub camara_deputies_2022: Option<CamaraDeputiesReport>,
    pub total_mandates_upserted: usize,
    pub total_votes_upserted: usize,
    pub total_territories_touched: usize,
}

fn collect_unavailable_provenance_targets_db(
    tx: &impl SqlExec,
    year: i64,
    uf_filter: Option<&str>,
) -> StoreResult<Vec<String>> {
    let mut targets: BTreeSet<String> = BTreeSet::new();
    let uf_low = uf_filter.map(|s| s.trim().to_ascii_lowercase());

    if !matches!(year, 2020 | 2024) {
        // State/federal cycles: country + filtered states
        if uf_low.is_none() {
            let has_br = tx
                .query_opt("SELECT EXISTS(SELECT 1 FROM territories WHERE id = 'br')", &[])?
                .and_then(|r| r.get_bool(0).ok())
                .unwrap_or(false);
            if has_br {
                targets.insert(String::from("br"));
            }
        }
        for r in tx.query_rows("SELECT id FROM territories WHERE level = 'state'", &[])? {
            let id = r.get_string(0)?;
            if let Some(ref u) = uf_low
                && id != format!("br-{u}")
            {
                continue;
            }
            targets.insert(id);
        }
    }

    // Already-active municipalities (with registered provenance in the database)
    for r in tx.query_rows(
        "SELECT DISTINCT t.id, t.parent_id
         FROM territories t
         JOIN territory_data_provenance p ON p.territory_id = t.id
         WHERE t.level = 'municipality'",
        &[],
    )? {
        let id = r.get_string(0)?;
        let pid = r.get_opt_string(1)?;
        if let Some(ref u) = uf_low
            && pid.as_deref() != Some(format!("br-{u}").as_str())
        {
            continue;
        }
        targets.insert(id);
    }

    Ok(targets.into_iter().collect())
}

fn ingest_candidates_zip_tx(
    tx: &impl SqlExec,
    zip_path: &Path,
    year: i64,
    uf_filter: Option<&str>,
    cand_url: &str,
    ref_date: &str,
    now: &str,
) -> StoreResult<CandidatesStreamStats> {
    let mut cand_stats = CandidatesStreamStats::default();
    let mut archive = open_zip_archive(zip_path, "ZIP TSE")?;
    let entries = select_zip_csv_entries(&mut archive, uf_filter, !matches!(year, 2020 | 2024));
    for entry_name in entries {
        let entry = archive.by_name(&entry_name).map_err(|e| {
            StoreError::BadRequest(format!(
                "Erro ao ler entrada {entry_name} em {}: {e}",
                zip_path.display()
            ))
        })?;
        let mut reader = BufReader::with_capacity(64 * 1024, entry);
        let part = ingest_tse_candidates_stream_db(
            tx,
            &mut reader,
            year,
            uf_filter,
            cand_url,
            ref_date,
            now,
        )?;
        cand_stats.rows_read += part.rows_read;
        cand_stats.mandates_upserted += part.mandates_upserted;
        for (tid, c) in part.territory_counts {
            *cand_stats.territory_counts.entry(tid).or_insert(0) += c;
        }
    }
    Ok(cand_stats)
}

fn ingest_votes_zip_tx(
    tx: &impl SqlExec,
    zip_path: &Path,
    year: i64,
    uf_filter: Option<&str>,
) -> StoreResult<VotesStreamStats> {
    let mut stats = VotesStreamStats::default();
    let mut archive = open_zip_archive(zip_path, "ZIP votação TSE")?;
    let entries = select_zip_csv_entries(&mut archive, uf_filter, false);
    for entry_name in entries {
        let entry = archive.by_name(&entry_name).map_err(|e| {
            StoreError::BadRequest(format!(
                "Erro ao ler entrada {entry_name} em {}: {e}",
                zip_path.display()
            ))
        })?;
        let mut reader = BufReader::with_capacity(64 * 1024, entry);
        let part = ingest_tse_votes_stream_db(tx, &mut reader, year, uf_filter)?;
        stats.rows_read += part.rows_read;
        stats.votes_upserted += part.votes_upserted;
        for (tid, c) in part.territory_counts {
            *stats.territory_counts.entry(tid).or_insert(0) += c;
        }
    }
    Ok(stats)
}

#[cfg(feature = "sqlite")]
pub async fn sync_tse_cycles(
    db_path: &Path,
    raw_cache_dir: &Path,
    years: &[i64],
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<TseSyncReport> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    sync_tse_cycles_db(&db, raw_cache_dir, years, uf_filter, online).await
}

/// Dual-SQL version of [`sync_tse_cycles`] operating on [`CivicSqlDb`].
pub async fn sync_tse_cycles_db(
    db: &CivicSqlDb,
    raw_cache_dir: &Path,
    years: &[i64],
    uf_filter: Option<&str>,
    online: bool,
) -> StoreResult<TseSyncReport> {
    let normalized_uf = uf_filter
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| s.len() == 2);
    let requested_years: Vec<i64> = if years.is_empty() {
        vec![2020, 2022, 2024, 2026]
    } else {
        years.to_vec()
    };

    let ref_date = current_reference_date_ymd();
    let mut cycle_reports = Vec::with_capacity(requested_years.len());
    let mut total_mandates = 0_usize;
    let mut total_votes = 0_usize;
    let mut all_touched: HashSet<String> = HashSet::new();

    db.init_schema()?;

    for &year in &requested_years {
        let (source_code, source_label) = provenance_meta_for_year(year);
        let cand_url = tse_cand_url(year);
        let votes_url = tse_votes_url(year);

        let cand_dataset = resolve_or_download_tse_dataset(
            raw_cache_dir,
            "consulta_cand",
            year,
            &cand_url,
            normalized_uf.as_deref(),
            online,
        )
        .await?;

        let now = utc_now_iso();

        let (cand_stats, cand_cache_path, cand_hash, is_csv_source) = match cand_dataset {
            CachedDataset::Unavailable { status, detail } => {
                let touched_len = db.in_transaction(|tx| {
                    let targets = collect_unavailable_provenance_targets_db(
                        tx,
                        year,
                        normalized_uf.as_deref(),
                    )?;
                    for tid in &targets {
                        upsert_data_provenance_db(
                            tx,
                            tid,
                            "D",
                            source_code,
                            source_label,
                            status,
                            Some(year),
                            0,
                            Some(&cand_url),
                            None,
                            &detail,
                            &now,
                        )?;
                    }
                    Ok(targets.len())
                })?;

                cycle_reports.push(TseCycleReport {
                    year,
                    source_code: String::from(source_code),
                    cand_url,
                    votes_url,
                    cand_cache_path: None,
                    votes_cache_path: None,
                    cand_sha256: None,
                    votes_sha256: None,
                    status: String::from(status),
                    detail,
                    candidates_rows_read: 0,
                    mandates_upserted: 0,
                    votes_rows_read: 0,
                    votes_upserted: 0,
                    territories_touched: touched_len,
                });
                continue;
            }
            CachedDataset::ZipFile {
                path: cand_path,
                sha256: cand_hash,
            } => {
                let stats = db.in_transaction(|tx| {
                    ingest_candidates_zip_tx(
                        tx,
                        &cand_path,
                        year,
                        normalized_uf.as_deref(),
                        &cand_url,
                        &ref_date,
                        &now,
                    )
                })?;
                (stats, cand_path.display().to_string(), cand_hash, false)
            }
            CachedDataset::CsvFiles {
                paths: cand_paths,
                sha256: cand_hash,
            } => {
                let stats = db.in_transaction(|tx| {
                    let mut cand_stats = CandidatesStreamStats::default();
                    for csv_path in &cand_paths {
                        let f = File::open(csv_path).map_err(|e| {
                            StoreError::BadRequest(format!(
                                "Erro ao abrir CSV TSE {}: {e}",
                                csv_path.display()
                            ))
                        })?;
                        let mut reader = BufReader::with_capacity(64 * 1024, f);
                        let part = ingest_tse_candidates_stream_db(
                            tx,
                            &mut reader,
                            year,
                            normalized_uf.as_deref(),
                            &cand_url,
                            &ref_date,
                            &now,
                        )?;
                        cand_stats.rows_read += part.rows_read;
                        cand_stats.mandates_upserted += part.mandates_upserted;
                        for (tid, c) in part.territory_counts {
                            *cand_stats.territory_counts.entry(tid).or_insert(0) += c;
                        }
                    }
                    Ok(cand_stats)
                })?;
                let joined_paths = cand_paths
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                (stats, joined_paths, cand_hash, true)
            }
        };

        // Now ingest nominal votes per municipality/zone (if cached or available online)
        let votes_dataset = resolve_or_download_tse_dataset(
            raw_cache_dir,
            "votacao_candidato_munzona",
            year,
            &votes_url,
            normalized_uf.as_deref(),
            online,
        )
        .await?;

        let (votes_cache_path, votes_hash, votes_stats, votes_note) =
            ingest_votes_dataset_db(db, votes_dataset, year, normalized_uf.as_deref())?;

        let touched_len = db.in_transaction(|tx| {
            let mut touched_counts = cand_stats.territory_counts.clone();
            for (tid, c) in &votes_stats.territory_counts {
                *touched_counts.entry(tid.clone()).or_insert(0) += *c;
            }
            let prov_detail = if is_csv_source {
                format!(
                    "Ciclo TSE {year} ingerido de CSV local: {} mandatos eleitos, {} votos municipais. {votes_note}",
                    cand_stats.mandates_upserted, votes_stats.votes_upserted
                )
            } else {
                format!(
                    "Ciclo TSE {year} ingerido: {} mandatos eleitos, {} votos municipais/zona. {votes_note}",
                    cand_stats.mandates_upserted, votes_stats.votes_upserted
                )
            };
            for (tid, rec_cnt) in &touched_counts {
                all_touched.insert(tid.clone());
                upsert_data_provenance_db(
                    tx,
                    tid,
                    "D",
                    source_code,
                    source_label,
                    "ingested",
                    Some(year),
                    *rec_cnt as i64,
                    Some(&cand_url),
                    Some(&cand_hash),
                    &prov_detail,
                    &now,
                )?;
            }
            Ok(touched_counts.len())
        })?;

        total_mandates += cand_stats.mandates_upserted;
        total_votes += votes_stats.votes_upserted;
        cycle_reports.push(TseCycleReport {
            year,
            source_code: String::from(source_code),
            cand_url,
            votes_url,
            cand_cache_path: Some(cand_cache_path),
            votes_cache_path,
            cand_sha256: Some(cand_hash),
            votes_sha256: votes_hash,
            status: String::from("ingested"),
            detail: format!(
                "{} mandatos eleitos e {} registros de votação municipal ingeridos (ciclo {year}). {votes_note}",
                cand_stats.mandates_upserted, votes_stats.votes_upserted
            ),
            candidates_rows_read: cand_stats.rows_read,
            mandates_upserted: cand_stats.mandates_upserted,
            votes_rows_read: votes_stats.rows_read,
            votes_upserted: votes_stats.votes_upserted,
            territories_touched: touched_len,
        });
    }

    // Official complement for 2022 cycle: 513 real Federal Deputies (57th Legislature)
    // via Chamber of Deputies Official API (even when cdn.tse.jus.br returns HTTP 403 WAF).
    let camara_report = if requested_years.contains(&2022) {
        let rep = sync_camara_deputies_2022_db(
            db,
            raw_cache_dir,
            normalized_uf.as_deref(),
            online,
        )
        .await?;
        total_mandates += rep.deputies_upserted;
        Some(rep)
    } else {
        None
    };

    Ok(TseSyncReport {
        years_requested: requested_years,
        uf_filter: normalized_uf,
        raw_cache_dir: raw_cache_dir.display().to_string(),
        cycles: cycle_reports,
        camara_deputies_2022: camara_report,
        total_mandates_upserted: total_mandates,
        total_votes_upserted: total_votes,
        total_territories_touched: all_touched.len(),
    })
}

#[derive(Debug, Clone)]
pub struct TseDumpSyncInput<'a> {
    pub cand_zip: Option<&'a Path>,
    pub votes_zip: Option<&'a Path>,
    pub accounts_zip: Option<&'a Path>,
    pub year: i64,
    pub expected_cand_sha256: Option<&'a str>,
    pub expected_votes_sha256: Option<&'a str>,
    pub expected_accounts_sha256: Option<&'a str>,
    pub uf_filter: Option<&'a str>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TseDumpSyncReport {
    pub year: i64,
    pub source_code: String,
    pub cand_zip_path: Option<String>,
    pub votes_zip_path: Option<String>,
    #[serde(default)]
    pub accounts_zip_path: Option<String>,
    pub cand_sha256: Option<String>,
    pub votes_sha256: Option<String>,
    #[serde(default)]
    pub accounts_sha256: Option<String>,
    pub candidates_rows_read: usize,
    pub mandates_upserted: usize,
    pub votes_rows_read: usize,
    pub votes_upserted: usize,
    #[serde(default)]
    pub accounts_rows_read: usize,
    #[serde(default)]
    pub pj_donors_matched: usize,
    #[serde(default)]
    pub pj_suppliers_matched: usize,
    #[serde(default)]
    pub pf_masked_records: usize,
    #[serde(default)]
    pub contractors_crossref_updated: usize,
    #[serde(default)]
    pub contracts_crossref_updated: usize,
    pub territories_touched: usize,
    pub ledger_seq: i64,
}

fn verify_zip_sha256(
    path: &Path,
    expected_hex: Option<&str>,
    label: &str,
) -> StoreResult<String> {
    if !path.is_file() {
        return Err(StoreError::BadRequest(format!(
            "Arquivo ZIP TSE ({label}) não encontrado: {}",
            path.display()
        )));
    }
    if !is_valid_zip_file(path) {
        return Err(StoreError::BadRequest(format!(
            "Arquivo {label} ({}) não é um ZIP válido.",
            path.display()
        )));
    }
    let actual = sha256_file_streaming(path)?;
    if let Some(exp_raw) = expected_hex {
        let exp = exp_raw.trim().to_ascii_lowercase();
        if exp.len() != 64 || !exp.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(StoreError::BadRequest(format!(
                "Hash SHA-256 esperado inválido para {label}: '{exp_raw}' (esperados 64 hex)."
            )));
        }
        if actual != exp {
            return Err(StoreError::BadRequest(format!(
                "SHA-256 mismatch para {label} ({}): esperado {exp}, obtido {actual}. Ingestão abortada.",
                path.display()
            )));
        }
    }
    Ok(actual)
}

/// Ingests local or mirror TSE dumps (`consulta_cand_<year>.zip`,
/// `votacao_candidato_munzona_<year>.zip`, and/or `prestacao_de_contas_eleitorais_candidatos_<year>.zip`)
/// with strict `SHA-256` verification prior to opening any database transaction, updating
/// `mandates`, `mandate_territory_votes`, Zero-PII cross-references on `contractors`/`public_contracts`,
/// `territory_indicators`, `territory_data_provenance`, and `audit_ledger`.
#[cfg(feature = "sqlite")]
pub fn sync_tse_dump(
    db_path: &Path,
    input: &TseDumpSyncInput<'_>,
) -> StoreResult<TseDumpSyncReport> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    sync_tse_dump_db(&db, input)
}

/// Dual-SQL version of [`sync_tse_dump`] operating on [`CivicSqlDb`].
pub fn sync_tse_dump_db(
    db: &CivicSqlDb,
    input: &TseDumpSyncInput<'_>,
) -> StoreResult<TseDumpSyncReport> {
    if !matches!(input.year, 2020 | 2022 | 2024 | 2026) {
        return Err(StoreError::BadRequest(format!(
            "Ano eleitoral TSE inválido: {} (esperado 2020, 2022, 2024 ou 2026).",
            input.year
        )));
    }
    if input.cand_zip.is_none() && input.accounts_zip.is_none() {
        return Err(StoreError::BadRequest(String::from(
            "Informe ao menos --cand-zip ou --accounts-zip.",
        )));
    }
    if input.cand_zip.is_none() && input.expected_cand_sha256.is_some() {
        return Err(StoreError::BadRequest(String::from(
            "--expected-cand-sha256 informado sem --cand-zip.",
        )));
    }
    if input.votes_zip.is_none() && input.expected_votes_sha256.is_some() {
        return Err(StoreError::BadRequest(String::from(
            "--expected-votes-sha256 informado sem --votes-zip.",
        )));
    }
    if input.accounts_zip.is_none() && input.expected_accounts_sha256.is_some() {
        return Err(StoreError::BadRequest(String::from(
            "--expected-accounts-sha256 informado sem --accounts-zip.",
        )));
    }

    // 1. Strict SHA-256 integrity verification BEFORE any database writes.
    let cand_hash = match input.cand_zip {
        Some(cp) => Some(verify_zip_sha256(
            cp,
            input.expected_cand_sha256,
            "consulta_cand",
        )?),
        None => None,
    };
    let votes_hash = match input.votes_zip {
        Some(vp) => Some(verify_zip_sha256(
            vp,
            input.expected_votes_sha256,
            "votacao_candidato_munzona",
        )?),
        None => None,
    };
    let accounts_hash = match input.accounts_zip {
        Some(ap) => Some(verify_zip_sha256(
            ap,
            input.expected_accounts_sha256,
            "prestacao_de_contas_eleitorais",
        )?),
        None => None,
    };

    let normalized_uf = input
        .uf_filter
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| s.len() == 2);
    let (source_code, source_label) = provenance_meta_for_year(input.year);
    let cand_url = tse_cand_url(input.year);
    let accounts_url = tse_accounts_url(input.year);
    let ref_date = current_reference_date_ymd();
    let now = utc_now_iso();

    db.init_schema()?;
    let (cand_stats, votes_stats, acc_stats, touched_len, ledger_entry) =
        db.in_transaction(|tx| {
            let cand_stats = if let Some(cp) = input.cand_zip {
                ingest_candidates_zip_tx(
                    tx,
                    cp,
                    input.year,
                    normalized_uf.as_deref(),
                    &cand_url,
                    &ref_date,
                    &now,
                )?
            } else {
                CandidatesStreamStats::default()
            };

            let votes_stats = if let Some(vp) = input.votes_zip {
                ingest_votes_zip_tx(tx, vp, input.year, normalized_uf.as_deref())?
            } else {
                VotesStreamStats::default()
            };

            let mut acc_stats = TseAccountsCrossRefReport::default();
            if let (Some(ap), Some(ah)) = (input.accounts_zip, accounts_hash.as_deref()) {
                let mut archive = open_zip_archive(ap, "ZIP prestação de contas TSE")?;
                let entries =
                    select_accounts_zip_csv_entries(&mut archive, normalized_uf.as_deref());
                let lookup = TerritoryAuthorityLookup::load_db(tx)?;
                let mut acc = TseAccountsAccumulator::default();
                for entry_name in entries {
                    let entry = archive.by_name(&entry_name).map_err(|e| {
                        StoreError::BadRequest(format!(
                            "Erro ao ler entrada {entry_name} em {}: {e}",
                            ap.display()
                        ))
                    })?;
                    let mut reader = BufReader::with_capacity(64 * 1024, entry);
                    ingest_tse_accounts_stream_into_acc(
                        &mut reader,
                        &lookup,
                        input.year,
                        normalized_uf.as_deref(),
                        &mut acc,
                    )?;
                }
                acc_stats = persist_tse_accounts_crossref_db(
                    tx,
                    &acc,
                    input.year,
                    &accounts_url,
                    ah,
                    &now,
                )?;
            }

            let mut touched_counts = cand_stats.territory_counts.clone();
            for (tid, c) in &votes_stats.territory_counts {
                *touched_counts.entry(tid.clone()).or_insert(0) += *c;
            }

            let votes_note = match &votes_hash {
                Some(vh) => format!(
                    "Votação nominal ingerida ({} registros; SHA-256 {vh}).",
                    votes_stats.votes_upserted
                ),
                None => String::from("Somente mandatos (consulta_cand) ingeridos."),
            };

            if let Some(ref ch) = cand_hash {
                for (tid, rec_cnt) in &touched_counts {
                    upsert_data_provenance_db(
                        tx,
                        tid,
                        "D",
                        source_code,
                        source_label,
                        "ingested",
                        Some(input.year),
                        *rec_cnt as i64,
                        Some(&cand_url),
                        Some(ch),
                        &format!(
                            "Dump TSE {} verificado via SHA-256: {} mandatos (eleitos + suplentes), {} votos municipais/zona. {votes_note}",
                            input.year, cand_stats.mandates_upserted, votes_stats.votes_upserted
                        ),
                        &now,
                    )?;
                }
            }

            for tid in acc_stats.territory_counts.keys() {
                touched_counts.entry(tid.clone()).or_insert(0);
            }

            let ledger_entry = append_event_tx(
                tx,
                "tse_dump_ingested",
                &format!("tse:{}", input.year),
                &json!({
                    "year": input.year,
                    "source_code": source_code,
                    "cand_zip": input.cand_zip.and_then(|p| p.file_name()).and_then(|s| s.to_str()),
                    "cand_sha256": cand_hash,
                    "votes_zip": input.votes_zip.and_then(|p| p.file_name()).and_then(|s| s.to_str()),
                    "votes_sha256": votes_hash,
                    "accounts_zip": input.accounts_zip.and_then(|p| p.file_name()).and_then(|s| s.to_str()),
                    "accounts_sha256": accounts_hash,
                    "mandates_upserted": cand_stats.mandates_upserted,
                    "votes_upserted": votes_stats.votes_upserted,
                    "contractors_crossref_updated": acc_stats.contractors_crossref_updated,
                    "contracts_crossref_updated": acc_stats.contracts_crossref_updated,
                    "territories_touched": touched_counts.len(),
                }),
                Some(&now),
            )?;

            Ok((
                cand_stats,
                votes_stats,
                acc_stats,
                touched_counts.len(),
                ledger_entry,
            ))
        })?;

    Ok(TseDumpSyncReport {
        year: input.year,
        source_code: String::from(source_code),
        cand_zip_path: input.cand_zip.map(|p| p.display().to_string()),
        votes_zip_path: input.votes_zip.map(|p| p.display().to_string()),
        accounts_zip_path: input.accounts_zip.map(|p| p.display().to_string()),
        cand_sha256: cand_hash,
        votes_sha256: votes_hash,
        accounts_sha256: accounts_hash,
        candidates_rows_read: cand_stats.rows_read,
        mandates_upserted: cand_stats.mandates_upserted,
        votes_rows_read: votes_stats.rows_read,
        votes_upserted: votes_stats.votes_upserted,
        accounts_rows_read: acc_stats.rows_read,
        pj_donors_matched: acc_stats.pj_donor_records,
        pj_suppliers_matched: acc_stats.pj_supplier_records,
        pf_masked_records: acc_stats.pf_masked_records,
        contractors_crossref_updated: acc_stats.contractors_crossref_updated,
        contracts_crossref_updated: acc_stats.contracts_crossref_updated,
        territories_touched: touched_len,
        ledger_seq: ledger_entry.seq,
    })
}

fn ingest_votes_dataset_db(
    db: &CivicSqlDb,
    dataset: CachedDataset,
    year: i64,
    uf_filter: Option<&str>,
) -> StoreResult<(Option<String>, Option<String>, VotesStreamStats, String)> {
    match dataset {
        CachedDataset::Unavailable { detail, .. } => {
            Ok((None, None, VotesStreamStats::default(), detail))
        }
        CachedDataset::ZipFile { path, sha256 } => {
            let stats = db.in_transaction(|tx| ingest_votes_zip_tx(tx, &path, year, uf_filter))?;
            Ok((
                Some(path.display().to_string()),
                Some(sha256),
                stats,
                String::from("Votação nominal município/zona ingerida com sucesso."),
            ))
        }
        CachedDataset::CsvFiles { paths, sha256 } => {
            let stats = db.in_transaction(|tx| {
                let mut stats = VotesStreamStats::default();
                for p in &paths {
                    let f = File::open(p).map_err(|e| {
                        StoreError::BadRequest(format!(
                            "Erro ao abrir CSV votação TSE {}: {e}",
                            p.display()
                        ))
                    })?;
                    let mut reader = BufReader::with_capacity(64 * 1024, f);
                    let part = ingest_tse_votes_stream_db(tx, &mut reader, year, uf_filter)?;
                    stats.rows_read += part.rows_read;
                    stats.votes_upserted += part.votes_upserted;
                    for (tid, c) in part.territory_counts {
                        *stats.territory_counts.entry(tid).or_insert(0) += c;
                    }
                }
                Ok(stats)
            })?;
            let joined = paths
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            Ok((
                Some(joined),
                Some(sha256),
                stats,
                String::from("Votação nominal município/zona ingerida de CSV local."),
            ))
        }
    }
}

/// Imports an official `consulta_cand_{YEAR}.csv` file (supporting 2020/2022/2024/2026,
/// elected + alternates, and `ended`/`in_office`/`elected_transition_2027` status classification
/// with real `term_start`/`term_end` dates).
#[cfg(feature = "sqlite")]
pub fn import_tse_candidates_csv(db_path: &Path, csv_path: &Path) -> StoreResult<BatchImportReport> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    import_tse_candidates_csv_db(&db, csv_path)
}

/// Dual-SQL version of [`import_tse_candidates_csv`] operating on [`CivicSqlDb`].
pub fn import_tse_candidates_csv_db(
    db: &CivicSqlDb,
    csv_path: &Path,
) -> StoreResult<BatchImportReport> {
    if !csv_path.is_file() {
        return Err(StoreError::BadRequest(format!(
            "Arquivo CSV TSE não encontrado: {}",
            csv_path.display()
        )));
    }
    let file_hash = sha256_file_streaming(csv_path)?;
    let default_year = infer_year_from_path(csv_path, 2024);
    let (source_code, source_label) = provenance_meta_for_year(default_year);
    let cand_url = tse_cand_url(default_year);
    let ref_date = current_reference_date_ymd();
    let now = utc_now_iso();

    db.init_schema()?;
    let stats = db.in_transaction(|tx| {
        let f = File::open(csv_path).map_err(|e| {
            StoreError::BadRequest(format!("Erro ao abrir CSV TSE {}: {e}", csv_path.display()))
        })?;
        let mut reader = BufReader::with_capacity(64 * 1024, f);
        let stats = ingest_tse_candidates_stream_db(
            tx,
            &mut reader,
            default_year,
            None,
            &cand_url,
            &ref_date,
            &now,
        )?;

        for (tid, cnt) in &stats.territory_counts {
            upsert_data_provenance_db(
                tx,
                tid,
                "D",
                source_code,
                source_label,
                "ingested",
                Some(default_year),
                *cnt as i64,
                Some(&cand_url),
                Some(&file_hash),
                &format!(
                    "Mandatos reais ({default_year}, eleitos + suplentes) importados de CSV oficial do TSE."
                ),
                &now,
            )?;
        }
        Ok(stats)
    })?;

    Ok(BatchImportReport {
        source_code: String::from("tse_eleicoes_csv"),
        rows_read: stats.rows_read,
        rows_imported: stats.mandates_upserted,
        territories_touched: stats.territory_counts.len(),
        file_sha256: file_hash,
    })
}
