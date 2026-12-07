//! OKBR Querido Diário `/gazettes` selective Bronze CAS archival connector.

use std::path::Path;

use capiba_lakehouse::bronze::{BronzeObjectRef, LocalFsBronzeCas};
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::ProvenanceMeta;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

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
