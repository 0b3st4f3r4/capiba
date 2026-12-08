#![forbid(unsafe_code)]

//! OKBR Querido Diário `/gazettes` selective Bronze CAS archival connector &
//! privacy-guarded `VectorCollection::PublicDocuments` indexer.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use capiba_core::privacy::{SanitizedSummary, sanitize_prompt_text, sanitize_signal_text};
use capiba_lakehouse::bronze::{BronzeCasPort, BronzeObjectRef, LocalFsBronzeCas};
use capiba_lakehouse::iceberg_parquet::ParquetVectorStore;
use capiba_lakehouse::vector::{
    EmbeddingPort, EvidenceProvenanceClass, HybridVectorLakehousePort, LocalHybridVectorStore,
    SanitizedVectorChunk, VectorCollection,
};
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::ProvenanceMeta;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::csv::digits_only;
use crate::common::hash::sha256_hex;
use crate::common::http::{build_http_client, get_bytes_with_retry};
use crate::common::provenance::{OfficialFetchOutcome, record_outcome_provenance_with_meta_db};

use super::{MAX_BYTES_PER_ITEM, MAX_GAZETTES_PER_MUN, QUERIDO_DIARIO_GAZETTES_URL};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QdGazettesSyncReport {
    pub status: String,
    pub source_url: String,
    pub municipalities_checked: usize,
    pub municipalities_ingested: usize,
    pub municipalities_measured_zero: usize,
    pub municipalities_unavailable: usize,
    pub bronze_objects_stored: usize,
    pub bronze_bytes_stored: u64,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub(crate) struct QdGazettesArchiveResult {
    pub total_gazettes: i64,
    pub latest_date: Option<String>,
    pub refs: Vec<BronzeObjectRef>,
}

fn serialize_capped_gazette_item(item: &Value, ibge7: &str) -> Result<Vec<u8>, String> {
    let date = item.get("date").and_then(Value::as_str).unwrap_or("");
    let scraped_at = item.get("scraped_at").and_then(Value::as_str);
    let edition = item.get("edition").and_then(Value::as_str);
    let is_extra = item.get("is_extra_edition").and_then(Value::as_bool);
    let url = item.get("url").and_then(Value::as_str);
    let txt_url = item.get("txt_url").and_then(Value::as_str);
    let raw_excerpts: Vec<&str> = item
        .get("excerpts")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();

    let build_bytes = |excerpts: &[&str], truncated: bool| -> Result<Vec<u8>, String> {
        let doc = json!({
            "territory_id": item.get("territory_id").and_then(Value::as_str).unwrap_or(ibge7),
            "date": date,
            "scraped_at": scraped_at,
            "edition": edition,
            "is_extra_edition": is_extra,
            "url": url,
            "txt_url": txt_url,
            "excerpts": excerpts,
            "excerpts_truncated": truncated,
        });
        serde_json::to_vec(&doc).map_err(|e| format!("Falha ao serializar gazette: {e}"))
    };

    let full = build_bytes(&raw_excerpts, false)?;
    if full.len() <= MAX_BYTES_PER_ITEM {
        return Ok(full);
    }

    // Progressively truncate excerpts to strictly respect `MAX_BYTES_PER_ITEM`.
    let mut kept: Vec<&str> = Vec::new();
    for ex in &raw_excerpts {
        kept.push(ex);
        if build_bytes(&kept, true)?.len() > MAX_BYTES_PER_ITEM {
            kept.pop();
            let overhead = build_bytes(&kept, true)?.len();
            let avail = MAX_BYTES_PER_ITEM.saturating_sub(overhead + 32);
            if avail > 0 {
                let mut cut = avail.min(ex.len());
                while cut > 0 && !ex.is_char_boundary(cut) {
                    cut -= 1;
                }
                if cut > 0 {
                    let prefix = &ex[..cut];
                    kept.push(prefix);
                    let candidate = build_bytes(&kept, true)?;
                    if candidate.len() <= MAX_BYTES_PER_ITEM {
                        return Ok(candidate);
                    }
                    kept.pop();
                }
            }
            break;
        }
    }

    let capped = build_bytes(&kept, true)?;
    if capped.len() <= MAX_BYTES_PER_ITEM {
        return Ok(capped);
    }
    let minimal = build_bytes(&[], true)?;
    if minimal.len() <= MAX_BYTES_PER_ITEM {
        Ok(minimal)
    } else {
        Ok(minimal[..MAX_BYTES_PER_ITEM].to_vec())
    }
}

/// Selectively archives up to `MAX_GAZETTES_PER_MUN` editions from `/gazettes`
/// in `LocalFsBronzeCas` with a strict cap of `MAX_BYTES_PER_ITEM` bytes per item.
pub(crate) fn archive_querido_diario_gazettes_to_bronze(
    cas: &LocalFsBronzeCas,
    ibge7: &str,
    raw_bytes: &[u8],
) -> Result<QdGazettesArchiveResult, String> {
    let val: Value = serde_json::from_slice(raw_bytes)
        .map_err(|e| format!("JSON inválido de Querido Diário /gazettes: {e}"))?;
    let total_gazettes = val
        .get("total_gazettes")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let gazettes = val
        .get("gazettes")
        .and_then(Value::as_array)
        .ok_or_else(|| String::from("Campo 'gazettes' ausente na resposta Querido Diário."))?;

    let mut refs = Vec::new();
    let mut latest_date: Option<String> = None;

    for item in gazettes.iter().take(MAX_GAZETTES_PER_MUN) {
        if let Some(d) = item
            .get("date")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && latest_date.as_deref().is_none_or(|cur| d > cur)
        {
            latest_date = Some(d.to_owned());
        }
        let item_bytes = serialize_capped_gazette_item(item, ibge7)?;
        let obj_ref = cas
            .put_immutable_sync("F", "querido_diario_gazettes", &item_bytes)
            .map_err(|e| format!("Falha Bronze CAS Querido Diário: {e}"))?;
        refs.push(obj_ref);
    }

    Ok(QdGazettesArchiveResult {
        total_gazettes: total_gazettes.max(refs.len() as i64),
        latest_date,
        refs,
    })
}

fn select_querido_diario_gazette_targets(
    db: &CivicSqlDb,
    uf_filter: Option<&str>,
    limit: usize,
) -> StoreResult<Vec<(String, String)>> {
    let uf_parent = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| format!("br-{}", u.to_ascii_lowercase()));

    let rows = if let Some(ref pid) = uf_parent {
        db.query_rows(
            "SELECT DISTINCT t.id, t.ibge_code
             FROM territories t
             JOIN territory_data_provenance p ON p.territory_id = t.id
             WHERE t.level = 'municipality'
               AND t.ibge_code IS NOT NULL
               AND length(t.ibge_code) = 7
               AND t.parent_id = ?1
               AND p.source_code = 'querido_diario_municipios'
               AND p.status = 'ingested'
             ORDER BY t.id ASC",
            &[SqlParam::from(pid)],
        )?
    } else {
        db.query_rows(
            "SELECT DISTINCT t.id, t.ibge_code
             FROM territories t
             JOIN territory_data_provenance p ON p.territory_id = t.id
             WHERE t.level = 'municipality'
               AND t.ibge_code IS NOT NULL
               AND length(t.ibge_code) = 7
               AND p.source_code = 'querido_diario_municipios'
               AND p.status = 'ingested'
             ORDER BY t.id ASC",
            &[],
        )?
    };
    let mut targets: Vec<(String, String)> = rows
        .into_iter()
        .map(|r| Ok((r.get_string(0)?, r.get_string(1)?)))
        .collect::<StoreResult<Vec<_>>>()?;
    if limit > 0 {
        targets.truncate(limit);
    }
    Ok(targets)
}

/// Archives selective snapshots of Querido Diário `/gazettes` into `LocalFsBronzeCas`
/// (`<lakehouse_dir>/bronze/F/querido_diario_gazettes/`) for adherent municipalities
/// (`querido_diario_municipios` `status='ingested'`), capped at `MAX_GAZETTES_PER_MUN=5`
/// and `MAX_BYTES_PER_ITEM=65536`, recording provenance in `territory_data_provenance`.
pub async fn sync_querido_diario_gazettes_db(
    db: &CivicSqlDb,
    lakehouse_dir: &Path,
    uf_filter: Option<&str>,
    limit: usize,
    online: bool,
) -> StoreResult<QdGazettesSyncReport> {
    db.init_schema()?;
    let targets = select_querido_diario_gazette_targets(db, uf_filter, limit)?;
    let total_checked = targets.len();
    if targets.is_empty() {
        return Ok(QdGazettesSyncReport {
            status: String::from("measured_zero"),
            source_url: String::from(QUERIDO_DIARIO_GAZETTES_URL),
            municipalities_checked: 0,
            municipalities_ingested: 0,
            municipalities_measured_zero: 0,
            municipalities_unavailable: 0,
            bronze_objects_stored: 0,
            bronze_bytes_stored: 0,
            detail: String::from(
                "Nenhum município aderente em querido_diario_municipios (status='ingested').",
            ),
        });
    }

    if !online {
        let now = utc_now_iso();
        db.in_transaction(|tx| {
            let meta = ProvenanceMeta {
                source_total_records: None,
                is_truncated: false,
                reference_period: None,
                is_provisional: false,
                budget_basis: None,
            };
            for (tid, ibge7) in &targets {
                let url = format!(
                    "{QUERIDO_DIARIO_GAZETTES_URL}?territory_ids={ibge7}&size={MAX_GAZETTES_PER_MUN}"
                );
                let outcome: OfficialFetchOutcome<i64> = OfficialFetchOutcome::SourceUnavailable {
                    source_url: url,
                    detail: String::from("Modo offline ativo para Querido Diário /gazettes."),
                };
                record_outcome_provenance_with_meta_db(
                    tx,
                    tid,
                    "F",
                    "querido_diario_gazettes",
                    "Querido Diário (OKBR) — Snapshots Bronze CAS (/gazettes)",
                    &outcome,
                    |&cnt| cnt,
                    &now,
                    &meta,
                )?;
            }
            Ok(())
        })?;
        return Ok(QdGazettesSyncReport {
            status: String::from("source_unavailable"),
            source_url: String::from(QUERIDO_DIARIO_GAZETTES_URL),
            municipalities_checked: total_checked,
            municipalities_ingested: 0,
            municipalities_measured_zero: 0,
            municipalities_unavailable: total_checked,
            bronze_objects_stored: 0,
            bronze_bytes_stored: 0,
            detail: format!(
                "Modo offline: {total_checked} município(s) marcados como source_unavailable para querido_diario_gazettes."
            ),
        });
    }

    let client = build_http_client(45).map_err(|e| {
        StoreError::BadRequest(format!("Erro cliente HTTP Querido Diário /gazettes: {e}"))
    })?;
    let cas = LocalFsBronzeCas::new(lakehouse_dir.to_path_buf());

    let mut ingested = 0_usize;
    let mut measured_zero = 0_usize;
    let mut unavailable = 0_usize;
    let mut bronze_objects_stored = 0_usize;
    let mut bronze_bytes_stored = 0_u64;

    type QdOutcomeEntry = (String, OfficialFetchOutcome<i64>, Option<i64>, bool, Option<String>);
    let mut outcomes: Vec<QdOutcomeEntry> = Vec::with_capacity(targets.len());

    for (tid, ibge7) in targets {
        let url = format!(
            "{QUERIDO_DIARIO_GAZETTES_URL}?territory_ids={ibge7}&size={MAX_GAZETTES_PER_MUN}"
        );
        match get_bytes_with_retry(&client, &url, &[], 2).await {
            Ok((status, bytes)) if (200..300).contains(&status) => {
                let raw_sha = sha256_hex(&bytes);
                match archive_querido_diario_gazettes_to_bronze(&cas, &ibge7, &bytes) {
                    Ok(arch) if !arch.refs.is_empty() => {
                        ingested += 1;
                        let n_obj = arch.refs.len();
                        let n_bytes: u64 = arch.refs.iter().map(|r| r.byte_len).sum();
                        bronze_objects_stored += n_obj;
                        bronze_bytes_stored += n_bytes;
                        let ref_yr = arch
                            .latest_date
                            .as_deref()
                            .and_then(|d| d.get(..4))
                            .and_then(|y| y.parse::<i64>().ok())
                            .filter(|&y| (2000..=2100).contains(&y));
                        let is_trunc = arch.total_gazettes > n_obj as i64;
                        let outcome = OfficialFetchOutcome::Ingested {
                            items: n_obj as i64,
                            reference_year: ref_yr,
                            source_url: url,
                            payload_sha256: raw_sha,
                            detail: format!(
                                "{n_obj} diário(s) arquivado(s) em Bronze CAS SHA-256 ({n_bytes} B; total API={}).",
                                arch.total_gazettes
                            ),
                        };
                        outcomes.push((
                            tid,
                            outcome,
                            Some(arch.total_gazettes),
                            is_trunc,
                            arch.latest_date,
                        ));
                    }
                    Ok(arch) => {
                        measured_zero += 1;
                        let outcome = OfficialFetchOutcome::MeasuredZero {
                            reference_year: None,
                            source_url: url,
                            payload_sha256: raw_sha,
                            detail: format!(
                                "Querido Diário /gazettes retornou 0 edições para {ibge7} (total={}).",
                                arch.total_gazettes
                            ),
                        };
                        outcomes.push((tid, outcome, Some(0), false, None));
                    }
                    Err(err) => {
                        unavailable += 1;
                        let outcome = OfficialFetchOutcome::SourceUnavailable {
                            source_url: url,
                            detail: err,
                        };
                        outcomes.push((tid, outcome, None, false, None));
                    }
                }
            }
            Ok((status, _)) => {
                unavailable += 1;
                let outcome = OfficialFetchOutcome::SourceUnavailable {
                    source_url: url,
                    detail: format!("Querido Diário /gazettes retornou HTTP {status}."),
                };
                outcomes.push((tid, outcome, None, false, None));
            }
            Err(err) => {
                unavailable += 1;
                let outcome = OfficialFetchOutcome::SourceUnavailable {
                    source_url: url,
                    detail: format!("Querido Diário /gazettes indisponível: {err}"),
                };
                outcomes.push((tid, outcome, None, false, None));
            }
        }
    }

    let now = utc_now_iso();
    db.in_transaction(|tx| {
        for (tid, outcome, src_total, is_trunc, ref_period) in &outcomes {
            let meta = ProvenanceMeta {
                source_total_records: *src_total,
                is_truncated: *is_trunc,
                reference_period: ref_period.as_deref(),
                is_provisional: false,
                budget_basis: None,
            };
            record_outcome_provenance_with_meta_db(
                tx,
                tid,
                "F",
                "querido_diario_gazettes",
                "Querido Diário (OKBR) — Snapshots Bronze CAS (/gazettes)",
                outcome,
                |&cnt| cnt,
                &now,
                &meta,
            )?;
        }
        Ok(())
    })?;

    let status = if ingested > 0 {
        "ingested"
    } else if measured_zero > 0 {
        "measured_zero"
    } else {
        "source_unavailable"
    };

    Ok(QdGazettesSyncReport {
        status: String::from(status),
        source_url: String::from(QUERIDO_DIARIO_GAZETTES_URL),
        municipalities_checked: total_checked,
        municipalities_ingested: ingested,
        municipalities_measured_zero: measured_zero,
        municipalities_unavailable: unavailable,
        bronze_objects_stored,
        bronze_bytes_stored,
        detail: format!(
            "Querido Diário /gazettes: {ingested}/{total_checked} municípios arquivados em Bronze CAS ({bronze_objects_stored} objetos, {bronze_bytes_stored} B)."
        ),
    })
}

fn uf_from_ibge_prefix(ibge7: &str) -> Option<&'static str> {
    match ibge7.get(..2)? {
        "11" => Some("RO"),
        "12" => Some("AC"),
        "13" => Some("AM"),
        "14" => Some("RR"),
        "15" => Some("PA"),
        "16" => Some("AP"),
        "17" => Some("TO"),
        "21" => Some("MA"),
        "22" => Some("PI"),
        "23" => Some("CE"),
        "24" => Some("RN"),
        "25" => Some("PB"),
        "26" => Some("PE"),
        "27" => Some("AL"),
        "28" => Some("SE"),
        "29" => Some("BA"),
        "31" => Some("MG"),
        "32" => Some("ES"),
        "33" => Some("RJ"),
        "35" => Some("SP"),
        "41" => Some("PR"),
        "42" => Some("SC"),
        "43" => Some("RS"),
        "50" => Some("MS"),
        "51" => Some("MT"),
        "52" => Some("GO"),
        "53" => Some("DF"),
        _ => None,
    }
}

/// Enforces both [`sanitize_prompt_text`] and [`sanitize_signal_text`] (Zero-PII / ECA guardrail)
/// before any Querido Diário text can enter [`VectorCollection::PublicDocuments`].
pub(crate) fn sanitize_qd_public_text(raw: &str) -> Option<SanitizedSummary> {
    if sanitize_prompt_text(raw).is_err() {
        return None;
    }
    sanitize_signal_text(raw).ok()
}

fn parse_valid_year(date_raw: &str, scraped_at: Option<&str>) -> Option<i32> {
    for cand in std::iter::once(date_raw).chain(scraped_at) {
        if let Some(yr) = cand
            .trim()
            .get(..4)
            .and_then(|s| s.parse::<i32>().ok())
            .filter(|y| (1990..=2100).contains(y))
        {
            return Some(yr);
        }
    }
    None
}

/// Converts a single archived Querido Diário gazette JSON payload into a privacy-sanitized
/// [`SanitizedVectorChunk`] (`source_ref_id = "qd:{ibge7}:{date}:{sha_short}"`) for
/// [`VectorCollection::PublicDocuments`], rejecting any payload containing PII or ECA violations.
pub fn build_sanitized_qd_gazette_chunk(
    raw_bytes: &[u8],
    bronze_sha256_hex: &str,
    mun_by_ibge: &HashMap<String, (String, String)>,
) -> Option<SanitizedVectorChunk> {
    let val: Value = serde_json::from_slice(raw_bytes).ok()?;
    let ibge7 = digits_only(val.get("territory_id").and_then(Value::as_str)?);
    if ibge7.len() != 7 {
        return None;
    }

    let date_clean = val
        .get("date")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("undated");
    let scraped_at = val
        .get("scraped_at")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let valid_year = parse_valid_year(date_clean, scraped_at);

    let edition = val
        .get("edition")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let raw_excerpts: Vec<String> = val
        .get("excerpts")
        .and_then(Value::as_array)?
        .iter()
        .filter_map(Value::as_str)
        .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|s| !s.is_empty())
        .collect();
    if raw_excerpts.is_empty() {
        return None;
    }

    // Strict zero-PII guardrail: reject any excerpt triggering ECA/LGPD privacy rules.
    let clean_excerpts: Vec<String> = raw_excerpts
        .into_iter()
        .filter(|ex| sanitize_prompt_text(ex).is_ok())
        .collect();
    if clean_excerpts.is_empty() {
        return None;
    }

    let (territory_id, uf) = match mun_by_ibge.get(&ibge7) {
        Some((tid, uf_code)) => (Some(tid.clone()), Some(uf_code.clone())),
        None => (None, uf_from_ibge_prefix(&ibge7).map(str::to_owned)),
    };
    let uf_label = uf.as_deref().unwrap_or("BR");
    let edition_txt = edition.map(|e| format!(" edicao {e}")).unwrap_or_default();
    let date_text = date_clean.replace('-', "/");
    let combined = format!(
        "Diario Oficial Municipal ({ibge7}, {uf_label}, data {date_text}{edition_txt}): {}",
        clean_excerpts.join(" | ")
    );
    let sanitized = sanitize_qd_public_text(&combined)?;

    let sha_short = &bronze_sha256_hex[..12.min(bronze_sha256_hex.len())];
    let source_ref_id = format!("qd:{ibge7}:{date_clean}:{sha_short}");
    let chunk_id = source_ref_id.clone();

    Some(SanitizedVectorChunk::from_sanitized_summary(
        chunk_id,
        source_ref_id,
        bronze_sha256_hex.to_owned(),
        territory_id,
        uf,
        None,
        valid_year,
        &sanitized,
        EvidenceProvenanceClass::OfficialPrimary,
    ))
}

/// Loads municipality `(ibge7 -> (territory_id, uf))` lookup from [`CivicSqlDb`] (read-only).
pub(crate) async fn load_mun_ibge_uf_map_async(
    db: &CivicSqlDb,
) -> StoreResult<HashMap<String, (String, String)>> {
    let rows = db
        .query_rows_async(
            "SELECT t.id, t.ibge_code, t.parent_id, t.metadata_json
             FROM territories t
             WHERE t.level = 'municipality' AND t.ibge_code IS NOT NULL",
            &[],
        )
        .await?;
    let mut map = HashMap::with_capacity(rows.len());
    for r in &rows {
        let tid = r.get_string(0)?;
        let ibge = digits_only(&r.get_string(1)?);
        if ibge.len() != 7 {
            continue;
        }
        let pid = r.get_opt_string(2)?;
        let meta = r.get_opt_string(3)?;
        let uf = pid
            .as_deref()
            .and_then(|p| p.strip_prefix("br-"))
            .map(str::trim)
            .filter(|s| s.len() == 2 && s.chars().all(|c| c.is_ascii_alphabetic()))
            .map(str::to_ascii_uppercase)
            .or_else(|| {
                meta.as_deref()
                    .and_then(|m| serde_json::from_str::<Value>(m).ok())
                    .and_then(|v| {
                        v.get("uf")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| s.len() == 2 && s.chars().all(|c| c.is_ascii_alphabetic()))
                            .map(str::to_ascii_uppercase)
                    })
            })
            .or_else(|| uf_from_ibge_prefix(&ibge).map(str::to_owned))
            .unwrap_or_else(|| String::from("BR"));
        map.insert(ibge, (tid, uf));
    }
    Ok(map)
}

/// Reads all archived Querido Diário gazette payloads from `bronze/F/querido_diario_gazettes/`
/// via [`BronzeCasPort`], enforces the ECA/LGPD privacy guardrail, and returns
/// [`SanitizedVectorChunk`] records ready for [`VectorCollection::PublicDocuments`].
pub async fn collect_qd_gazette_chunks_from_bronze(
    bronze: &dyn BronzeCasPort,
    mun_by_ibge: &HashMap<String, (String, String)>,
) -> StoreResult<Vec<SanitizedVectorChunk>> {
    let objs = bronze
        .list_objects()
        .await
        .map_err(|e| StoreError::BadRequest(format!("Erro ao listar Bronze Querido Diário: {e}")))?;

    let mut qd_objs: Vec<BronzeObjectRef> = objs
        .into_iter()
        .filter(|o| o.axis == "F" && o.source_code == "querido_diario_gazettes")
        .collect();
    qd_objs.sort_by(|a, b| a.sha256_hex.cmp(&b.sha256_hex));

    let mut chunks = Vec::new();
    for obj in qd_objs {
        let bytes = bronze.get_verified(&obj.sha256_hex).await.map_err(|e| {
            StoreError::BadRequest(format!(
                "Erro de integridade Bronze Querido Diário {}: {e}",
                obj.sha256_hex
            ))
        })?;
        if let Some(chunk) = build_sanitized_qd_gazette_chunk(&bytes, &obj.sha256_hex, mun_by_ibge) {
            chunks.push(chunk);
        }
    }
    Ok(chunks)
}

/// Fallback extractor for municipalities with Querido Diário coverage metrics in
/// `territory_indicators` (`querido_diario_*`) that do not yet have archived Bronze gazettes.
pub(crate) async fn collect_qd_indicator_fallback_chunks_from_db(
    db: &CivicSqlDb,
    mun_by_ibge: &HashMap<String, (String, String)>,
    covered_tids: &HashSet<String>,
) -> StoreResult<Vec<SanitizedVectorChunk>> {
    let mut ibge_by_tid: HashMap<&str, (&str, &str)> = HashMap::with_capacity(mun_by_ibge.len());
    for (ibge, (tid, uf)) in mun_by_ibge {
        ibge_by_tid.insert(tid.as_str(), (ibge.as_str(), uf.as_str()));
    }

    let rows = db
        .query_rows_async(
            "SELECT ti.territory_id, t.name, ti.reference_year, ti.metric_key, ti.metric_value_x10000
             FROM territory_indicators ti
             JOIN territories t ON t.id = ti.territory_id
             WHERE ti.metric_key LIKE 'querido_diario_%'
             ORDER BY ti.territory_id ASC, ti.reference_year ASC, ti.metric_key ASC",
            &[],
        )
        .await?;

    let mut by_tid_yr: BTreeMap<(String, i32), (String, Vec<String>)> = BTreeMap::new();
    for r in &rows {
        let tid = r.get_string(0)?;
        if covered_tids.contains(&tid) {
            continue;
        }
        let tname = r.get_string(1)?;
        let yr = r.get_i32(2)?;
        let key = r.get_string(3)?;
        let val = r.get_i64(4)? / 10_000;
        let entry = by_tid_yr
            .entry((tid, yr))
            .or_insert_with(|| (tname, Vec::new()));
        entry.1.push(format!("{key}={val}"));
    }

    let mut out = Vec::new();
    for ((tid, yr), (tname, metrics)) in by_tid_yr {
        let Some(&(ibge7, uf)) = ibge_by_tid.get(tid.as_str()) else {
            continue;
        };
        let raw_text = format!(
            "Cobertura oficial Querido Diario em {tname} ({uf}, IBGE {ibge7}, ano {yr}): {}.",
            metrics.join(", ")
        );
        let Some(sanitized) = sanitize_qd_public_text(&raw_text) else {
            continue;
        };
        let full_sha = sha256_hex(raw_text.as_bytes());
        let sha_short = &full_sha[..12];
        let date_label = format!("{yr}-01-01");
        let source_ref_id = format!("qd:{ibge7}:{date_label}:{sha_short}");
        out.push(SanitizedVectorChunk::from_sanitized_summary(
            source_ref_id.clone(),
            source_ref_id,
            full_sha,
            Some(tid),
            Some(uf.to_owned()),
            None,
            Some(yr),
            &sanitized,
            EvidenceProvenanceClass::OfficialPrimary,
        ));
    }
    Ok(out)
}

/// Indexes archived Querido Diário gazettes from `bronze/F/querido_diario_gazettes/` (plus
/// official `territory_indicators` fallback extracts) into [`VectorCollection::PublicDocuments`]
/// (both [`LocalHybridVectorStore`] and [`ParquetVectorStore`]) using `embedder`.
pub async fn index_qd_gazettes_into_public_documents(
    db: &CivicSqlDb,
    lakehouse_dir: &Path,
    embedder: &dyn EmbeddingPort,
) -> StoreResult<usize> {
    let bronze = LocalFsBronzeCas::new(lakehouse_dir.to_path_buf());
    let mun_by_ibge = load_mun_ibge_uf_map_async(db).await?;
    let mut chunks = collect_qd_gazette_chunks_from_bronze(&bronze, &mun_by_ibge).await?;
    let covered_tids: HashSet<String> = chunks
        .iter()
        .filter_map(|c| c.territory_id.clone())
        .collect();
    let fallback_chunks =
        collect_qd_indicator_fallback_chunks_from_db(db, &mun_by_ibge, &covered_tids).await?;
    chunks.extend(fallback_chunks);

    if chunks.is_empty() {
        return Ok(0);
    }

    let texts: Vec<&str> = chunks.iter().map(SanitizedVectorChunk::text).collect();
    let vectors = embedder
        .embed_batch(&texts)
        .await
        .map_err(|e| StoreError::BadRequest(format!("Erro ao gerar embeddings QD: {e}")))?;

    let local_vec = LocalHybridVectorStore::new(lakehouse_dir.to_path_buf());
    local_vec
        .upsert_chunks(
            VectorCollection::PublicDocuments,
            embedder.spec(),
            &chunks,
            &vectors,
        )
        .await
        .map_err(|e| StoreError::BadRequest(format!("Erro upsert PublicDocuments local: {e}")))?;

    let parquet_vec = ParquetVectorStore::new(lakehouse_dir.to_path_buf());
    parquet_vec
        .upsert_chunks_sync(
            VectorCollection::PublicDocuments,
            embedder.spec(),
            &chunks,
            &vectors,
        )
        .map_err(|e| StoreError::BadRequest(format!("Erro upsert PublicDocuments Parquet: {e}")))?;

    Ok(chunks.len())
}
