//! OKBR Querido Diário `/cities` coverage and official domain validation connector.

use std::collections::HashMap;
use std::path::Path;

use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::csv::digits_only;
use crate::common::hash::sha256_hex;
use crate::common::http::{build_http_client, get_bytes_with_retry, source_cache_dir};
use crate::common::{checked_scale_metric_x10000, merge_json_objects};
use crate::connectors::channels::is_official_brazilian_domain;

use super::{INDICATOR_UPSERT_SQL, QUERIDO_DIARIO_CITIES_URL};

#[derive(Debug, Clone)]
pub(crate) struct QueridoDiarioCity {
    pub ibge7: String,
    pub level: u8,
    pub total_urls: usize,
    pub official_urls: Vec<String>,
    pub availability_date: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueridoDiarioSyncReport {
    pub status: String,
    pub source_url: String,
    pub cache_path: Option<String>,
    pub payload_sha256: Option<String>,
    pub cities_parsed: usize,
    pub municipalities_updated: usize,
    pub municipalities_with_official_domain: usize,
    pub official_channels_merged: usize,
    pub indicators_upserted: usize,
    pub detail: String,
}

/// Parses `GET https://api.queridodiario.org.br/cities`, filtering URLs through the
/// strict [`is_official_brazilian_domain`] validator.
pub(crate) fn parse_querido_diario_cities(raw_bytes: &[u8]) -> Result<Vec<QueridoDiarioCity>, String> {
    let val: Value = serde_json::from_slice(raw_bytes)
        .map_err(|e| format!("JSON Querido Diário inválido: {e}"))?;
    let items = val
        .get("cities")
        .and_then(Value::as_array)
        .or_else(|| val.as_array())
        .ok_or_else(|| String::from("Campo 'cities' ausente na resposta do Querido Diário."))?;

    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let ibge7 = digits_only(
            item.get("territory_id")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        if ibge7.len() != 7 {
            continue;
        }
        let level = match item.get("level") {
            Some(Value::String(s)) => s.trim().parse::<u8>().unwrap_or(0),
            Some(Value::Number(n)) => n.as_u64().unwrap_or(0).min(255) as u8,
            _ => 0,
        };
        let urls: Vec<String> = item
            .get("publication_urls")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        let total_urls = urls.len();
        let official_urls: Vec<String> = urls
            .into_iter()
            .filter(|u| is_official_brazilian_domain(u))
            .collect();
        let availability_date = item
            .get("availability_date")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        out.push(QueridoDiarioCity {
            ibge7,
            level,
            total_urls,
            official_urls,
            availability_date,
        });
    }
    Ok(out)
}

pub(crate) fn persist_querido_diario_db(
    db: &CivicSqlDb,
    cities: &[QueridoDiarioCity],
    payload_sha256: &str,
    uf_filter: Option<&str>,
) -> StoreResult<(usize, usize, usize, usize)> {
    let norm_uf = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase);
    let uf_parent = norm_uf.as_deref().map(|u| format!("br-{}", u.to_lowercase()));

    let mun_rows = if let Some(ref pid) = uf_parent {
        db.query_rows(
            "SELECT ibge_code, id FROM territories WHERE level = 'municipality' AND ibge_code IS NOT NULL AND parent_id = ?1",
            &[SqlParam::from(pid)],
        )?
    } else {
        db.query_rows(
            "SELECT ibge_code, id FROM territories WHERE level = 'municipality' AND ibge_code IS NOT NULL",
            &[],
        )?
    };
    let mun_by_ibge: HashMap<String, String> = mun_rows
        .into_iter()
        .filter_map(|r| Some((r.get_string(0).ok()?, r.get_string(1).ok()?)))
        .collect();

    // Map municipal executive head (`executive_head`) to enrich `official_channels_json`.
    let auth_rows = db.query_rows(
        "SELECT at.territory_id, au.id, au.official_channels_json
         FROM authority_territories at
         JOIN authority_units au ON au.id = at.authority_unit_id
         WHERE au.scope_level = 'municipal' AND au.unit_kind = 'executive_head'",
        &[],
    )?;
    let mut exec_auth_by_tid: HashMap<String, (String, String)> = HashMap::new();
    for r in auth_rows {
        if let (Ok(tid), Ok(aid), Ok(ch)) = (r.get_string(0), r.get_string(1), r.get_string(2)) {
            exec_auth_by_tid.entry(tid).or_insert((aid, ch));
        }
    }

    let now = utc_now_iso();
    let current_year = now
        .get(..4)
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(2026);
    let src_name = "Querido Diário / Open Knowledge Brasil";

    let mut muns_updated = 0_usize;
    let mut with_official_domain = 0_usize;
    let mut official_channels_merged = 0_usize;
    let mut indicators_upserted = 0_usize;

    db.in_transaction(|tx| {
        for city in cities {
            let Some(tid) = mun_by_ibge.get(&city.ibge7) else {
                continue;
            };
            muns_updated += 1;

            let ref_year = city
                .availability_date
                .as_deref()
                .and_then(|d| d.get(..4))
                .and_then(|y| y.parse::<i64>().ok())
                .filter(|&y| (2000..=2100).contains(&y))
                .unwrap_or(current_year);
            let ref_year_str = ref_year.to_string();

            let metrics = [
                ("querido_diario_nivel_cobertura", f64::from(city.level), "nivel"),
                (
                    "querido_diario_urls_oficiais_qtd",
                    city.official_urls.len() as f64,
                    "canais",
                ),
                (
                    "querido_diario_urls_total_qtd",
                    city.total_urls as f64,
                    "canais",
                ),
            ];
            for (key, val, unit) in metrics {
                let Some(scaled) = checked_scale_metric_x10000(val) else {
                    continue;
                };
                tx.execute(
                    INDICATOR_UPSERT_SQL,
                    &[
                        SqlParam::from(tid),
                        SqlParam::from(key),
                        SqlParam::Int(scaled),
                        SqlParam::from(unit),
                        SqlParam::Int(ref_year),
                        SqlParam::from(src_name),
                        SqlParam::from(QUERIDO_DIARIO_CITIES_URL),
                        SqlParam::Int(0),
                        SqlParam::from(&ref_year_str),
                        SqlParam::from(&now),
                    ],
                )?;
                indicators_upserted += 1;
            }

            let meta = ProvenanceMeta {
                source_total_records: Some(city.total_urls as i64),
                is_truncated: false,
                reference_period: city.availability_date.as_deref().or(Some(&ref_year_str)),
                is_provisional: false,
                budget_basis: None,
            };

            let qd_status = if city.level > 0 || city.total_urls > 0 {
                "ingested"
            } else {
                "connector_pending"
            };
            upsert_data_provenance_with_meta_db(
                tx,
                tid,
                "F",
                "querido_diario_municipios",
                "Querido Diário (OKBR) — Cobertura de Diários Oficiais Municipais",
                qd_status,
                Some(ref_year),
                city.official_urls.len() as i64,
                Some(QUERIDO_DIARIO_CITIES_URL),
                Some(payload_sha256),
                &format!(
                    "Nível {} no Querido Diário; {} URL(s) oficial(is) validada(s) de {} total.",
                    city.level,
                    city.official_urls.len(),
                    city.total_urls
                ),
                &now,
                &meta,
            )?;

            if !city.official_urls.is_empty() {
                with_official_domain += 1;
                if let Some((auth_id, existing_ch)) = exec_auth_by_tid.get(tid) {
                    let overlay = json!({
                        "diario_oficial_url": city.official_urls[0],
                        "diario_oficial_urls_oficiais": city.official_urls,
                        "diario_oficial_dominio_validado": true,
                        "querido_diario_verified_at": now,
                    })
                    .to_string();
                    let merged = merge_json_objects(existing_ch, &overlay);
                    let changed = tx.execute(
                        "UPDATE authority_units SET official_channels_json = ?1 WHERE id = ?2",
                        &[SqlParam::from(merged), SqlParam::from(auth_id)],
                    )?;
                    if changed > 0 {
                        official_channels_merged += 1;
                    }
                }

                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "F",
                    "canais_institucionais_verificados",
                    "Canais Oficiais Validados (.gov.br / .leg.br / .mp.br / .jus.br)",
                    "ingested",
                    Some(ref_year),
                    city.official_urls.len() as i64,
                    Some(city.official_urls[0].as_str()),
                    Some(payload_sha256),
                    &format!(
                        "{} URL(s) de diário oficial validadas por domínio oficial brasileiro via Querido Diário.",
                        city.official_urls.len()
                    ),
                    &now,
                    &meta,
                )?;
            }
        }
        Ok(())
    })?;

    Ok((
        muns_updated,
        with_official_domain,
        official_channels_merged,
        indicators_upserted,
    ))
}

/// Synchronizes municipal official gazette coverage from Querido Diário (`api.queridodiario.org.br/cities`),
/// validating official domains via [`is_official_brazilian_domain`].
pub async fn sync_querido_diario_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    online: bool,
    uf_filter: Option<&str>,
) -> StoreResult<QueridoDiarioSyncReport> {
    db.init_schema()?;
    let cache_dir = source_cache_dir(raw_dir, "querido_diario");
    let cache_path = cache_dir.join("cities.json");

    let (raw_bytes, payload_sha256) = if cache_path.is_file()
        && let Ok(bytes) = std::fs::read(&cache_path)
        && !bytes.is_empty()
        && serde_json::from_slice::<Value>(&bytes).is_ok()
    {
        let sha = sha256_hex(&bytes);
        (bytes, sha)
    } else if online {
        let client = build_http_client(90).map_err(|e| {
            StoreError::BadRequest(format!("Erro cliente HTTP Querido Diário: {e}"))
        })?;
        match get_bytes_with_retry(&client, QUERIDO_DIARIO_CITIES_URL, &[], 2).await {
            Ok((status, bytes)) if (200..300).contains(&status) && !bytes.is_empty() => {
                if serde_json::from_slice::<Value>(&bytes).is_err() {
                    return Ok(QueridoDiarioSyncReport {
                        status: String::from("source_unavailable"),
                        source_url: String::from(QUERIDO_DIARIO_CITIES_URL),
                        cache_path: None,
                        payload_sha256: None,
                        cities_parsed: 0,
                        municipalities_updated: 0,
                        municipalities_with_official_domain: 0,
                        official_channels_merged: 0,
                        indicators_upserted: 0,
                        detail: String::from("Resposta do Querido Diário não é JSON válido."),
                    });
                }
                let _ = std::fs::create_dir_all(&cache_dir);
                let tmp = cache_path.with_extension("json.part");
                if std::fs::write(&tmp, &bytes).is_ok() {
                    let _ = std::fs::rename(&tmp, &cache_path);
                }
                let sha = sha256_hex(&bytes);
                (bytes, sha)
            }
            Ok((status, _)) => {
                return Ok(QueridoDiarioSyncReport {
                    status: String::from("source_unavailable"),
                    source_url: String::from(QUERIDO_DIARIO_CITIES_URL),
                    cache_path: None,
                    payload_sha256: None,
                    cities_parsed: 0,
                    municipalities_updated: 0,
                    municipalities_with_official_domain: 0,
                    official_channels_merged: 0,
                    indicators_upserted: 0,
                    detail: format!("Querido Diário retornou HTTP {status}."),
                });
            }
            Err(err) => {
                return Ok(QueridoDiarioSyncReport {
                    status: String::from("source_unavailable"),
                    source_url: String::from(QUERIDO_DIARIO_CITIES_URL),
                    cache_path: None,
                    payload_sha256: None,
                    cities_parsed: 0,
                    municipalities_updated: 0,
                    municipalities_with_official_domain: 0,
                    official_channels_merged: 0,
                    indicators_upserted: 0,
                    detail: format!("Querido Diário indisponível: {err}"),
                });
            }
        }
    } else {
        return Ok(QueridoDiarioSyncReport {
            status: String::from("source_unavailable"),
            source_url: String::from(QUERIDO_DIARIO_CITIES_URL),
            cache_path: None,
            payload_sha256: None,
            cities_parsed: 0,
            municipalities_updated: 0,
            municipalities_with_official_domain: 0,
            official_channels_merged: 0,
            indicators_upserted: 0,
            detail: format!(
                "Cache Querido Diário ausente em {} e modo offline ativo.",
                cache_path.display()
            ),
        });
    };

    let cities = parse_querido_diario_cities(&raw_bytes).map_err(StoreError::BadRequest)?;
    let (muns_updated, with_official_domain, official_channels_merged, indicators_upserted) =
        persist_querido_diario_db(db, &cities, &payload_sha256, uf_filter)?;

    Ok(QueridoDiarioSyncReport {
        status: String::from("ingested"),
        source_url: String::from(QUERIDO_DIARIO_CITIES_URL),
        cache_path: cache_path.is_file().then(|| cache_path.display().to_string()),
        payload_sha256: Some(payload_sha256),
        cities_parsed: cities.len(),
        municipalities_updated: muns_updated,
        municipalities_with_official_domain: with_official_domain,
        official_channels_merged,
        indicators_upserted,
        detail: format!(
            "{muns_updated} municípios atualizados ({with_official_domain} com domínio oficial validado)."
        ),
    })
}
