//! SALIC API (MinC / Lei Rouanet) Zero-PII municipal cultural projects connector (Axis C).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use chrono::{Datelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::checked_scale_metric_x10000;
use crate::common::csv::parse_br_float;
use crate::common::hash::{hash_multiple_files, sha256_hex};
use crate::common::http::{
    build_http_client, get_bytes_with_retry, percent_encode_query, source_cache_dir,
};
use crate::connectors::axis_c_common::{INDICATOR_UPSERT_SQL, add_opt_f64, load_mun_maps};

pub const SALIC_PROJETOS_URL: &str = "https://api.salic.cultura.gov.br/api/v1/projetos";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SalicSyncReport {
    pub status: String,
    pub source_url: String,
    pub payload_sha256: Option<String>,
    pub projects_fetched: usize,
    pub source_total_records: Option<i64>,
    pub is_truncated: bool,
    pub municipalities_updated: usize,
    pub indicators_upserted: usize,
    pub detail: String,
}

#[derive(Debug, Default, Clone)]
pub(crate) struct SalicMunYearAgg {
    pub projects_count: usize,
    pub valor_aprovado_brl: Option<f64>,
    pub valor_captado_brl: Option<f64>,
    pub valor_solicitado_brl: Option<f64>,
}

fn parse_salic_year(raw_ano: Option<&Value>, raw_data_inicio: Option<&Value>) -> Option<i64> {
    let ano_opt = raw_ano.and_then(|v| match v {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    });
    if let Some(y) = ano_opt {
        if (1990..=2050).contains(&y) {
            return Some(y);
        }
        if (0..=49).contains(&y) {
            return Some(2000 + y);
        }
        if (50..=99).contains(&y) {
            return Some(1900 + y);
        }
    }
    raw_data_inicio
        .and_then(Value::as_str)
        .and_then(|s| s.trim().get(0..4))
        .and_then(|y| y.parse::<i64>().ok())
        .filter(|y| (1990..=2050).contains(y))
}

fn parse_json_num(raw: Option<&Value>) -> Option<f64> {
    match raw {
        Some(Value::Number(n)) => n.as_f64().filter(|v| v.is_finite() && *v >= 0.0),
        Some(Value::String(s)) => parse_br_float(s).filter(|v| v.is_finite() && *v >= 0.0),
        _ => None,
    }
}

pub(crate) fn compute_salic_is_truncated(
    projects_fetched: usize,
    max_items: usize,
    source_total: Option<i64>,
    had_mid_error: bool,
) -> bool {
    if had_mid_error {
        return true;
    }
    match source_total {
        Some(tot) => (projects_fetched as i64) < tot,
        None => projects_fetched >= max_items,
    }
}

/// Parses a SALIC API JSON page while discarding `cgccpf`, `proponente`, `nome`, `PRONAC`,
/// and descriptive texts (Zero-PII), returning `(projects_read, reported_total)`.
pub(crate) fn parse_salic_page_into_agg(
    raw_bytes: &[u8],
    agg: &mut BTreeMap<((String, String), i64), SalicMunYearAgg>,
) -> Result<(usize, Option<i64>), String> {
    let val: Value =
        serde_json::from_slice(raw_bytes).map_err(|e| format!("JSON SALIC inválido: {e}"))?;
    let total = val
        .get("total")
        .or_else(|| val.pointer("/_embedded/total"))
        .and_then(Value::as_i64);
    let items = val
        .pointer("/_embedded/projetos")
        .and_then(Value::as_array)
        .or_else(|| val.as_array())
        .ok_or_else(|| String::from("Lista '_embedded.projetos' ausente na resposta SALIC."))?;

    for proj in items {
        let mun = proj
            .get("municipio")
            .and_then(Value::as_str)
            .map(normalize_pt_ascii)
            .unwrap_or_default();
        let uf = proj
            .get("UF")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_uppercase())
            .unwrap_or_default();
        if mun.is_empty() || uf.len() != 2 {
            continue;
        }
        let Some(yr) = parse_salic_year(proj.get("ano_projeto"), proj.get("data_inicio")) else {
            continue;
        };

        let entry = agg.entry(((mun, uf), yr)).or_default();
        entry.projects_count += 1;
        add_opt_f64(&mut entry.valor_aprovado_brl, parse_json_num(proj.get("valor_aprovado")));
        add_opt_f64(&mut entry.valor_captado_brl, parse_json_num(proj.get("valor_captado")));
        add_opt_f64(&mut entry.valor_solicitado_brl, parse_json_num(proj.get("valor_solicitado")));
    }

    Ok((items.len(), total))
}

pub(crate) fn persist_salic_agg_db(
    db: &CivicSqlDb,
    agg: &BTreeMap<((String, String), i64), SalicMunYearAgg>,
    payload_sha256: &str,
    uf_filter: Option<&str>,
    source_total_records: Option<i64>,
    is_truncated: bool,
) -> StoreResult<(usize, usize)> {
    let (_, mun_by_name_uf) = load_mun_maps(db, uf_filter)?;
    let now = utc_now_iso();
    let src_name = "MinC — SALIC API v1 (Lei Rouanet, Agregado Municipal Zero-PII)";
    let current_year = i64::from(Utc::now().year());

    let mut by_tid: BTreeMap<String, Vec<(i64, &SalicMunYearAgg)>> = BTreeMap::new();
    let mut max_agg_yr: Option<i64> = None;
    for (((mun_norm, uf), yr), stats) in agg {
        if let Some(tid) = mun_by_name_uf.get(&(mun_norm.clone(), uf.clone())) {
            by_tid.entry(tid.clone()).or_default().push((*yr, stats));
            max_agg_yr = Some(max_agg_yr.map_or(*yr, |m| m.max(*yr)));
        }
    }
    let prov_yr = max_agg_yr.or_else(|| agg.keys().map(|(_, yr)| *yr).max());

    let mut all_tids: BTreeSet<String> = mun_by_name_uf.values().cloned().collect();
    for tid in by_tid.keys() {
        all_tids.insert(tid.clone());
    }

    let mut indicators_upserted = 0_usize;
    db.in_transaction(|tx| {
        for tid in &all_tids {
            if let Some(series) = by_tid.get(tid) {
                let mut total_proj = 0_i64;
                let mut max_yr = 0_i64;
                let mut has_provisional = false;
                for (yr, stats) in series {
                    max_yr = max_yr.max(*yr);
                    total_proj = total_proj.saturating_add(stats.projects_count as i64);
                    let is_prov = *yr >= current_year;
                    has_provisional |= is_prov;
                    let yr_str = yr.to_string();

                    let mut metrics: Vec<(&'static str, f64, &'static str)> = vec![
                        ("salic_projetos_qtd", stats.projects_count as f64, "projetos"),
                    ];
                    if let Some(v) = stats.valor_aprovado_brl {
                        metrics.push(("salic_valor_aprovado_brl", v, "BRL"));
                    }
                    if let Some(v) = stats.valor_captado_brl {
                        metrics.push(("salic_valor_captado_brl", v, "BRL"));
                    }
                    if let Some(v) = stats.valor_solicitado_brl {
                        metrics.push(("salic_valor_solicitado_brl", v, "BRL"));
                    }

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
                                SqlParam::Int(*yr),
                                SqlParam::from(src_name),
                                SqlParam::from(SALIC_PROJETOS_URL),
                                SqlParam::Int(i64::from(is_prov)),
                                SqlParam::from(&yr_str),
                                SqlParam::from(&now),
                            ],
                        )?;
                        indicators_upserted += 1;
                    }
                }

                let period = max_yr.to_string();
                let meta = ProvenanceMeta {
                    source_total_records,
                    is_truncated,
                    reference_period: Some(&period),
                    is_provisional: has_provisional,
                    budget_basis: None,
                };
                let detail = if is_truncated {
                    format!(
                        "{total_proj} projetos SALIC agregados por município/ano (Zero-PII; recorte truncado — is_truncated=true)."
                    )
                } else {
                    format!("{total_proj} projetos SALIC agregados por município/ano (Zero-PII).")
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    "salic_rouanet_cultura",
                    "MinC — SALIC (Projetos Culturais Incentivados, Zero-PII)",
                    "ingested",
                    Some(max_yr),
                    total_proj,
                    Some(SALIC_PROJETOS_URL),
                    Some(payload_sha256),
                    &detail,
                    &now,
                    &meta,
                )?;
            } else if !is_truncated {
                let period_str = prov_yr.map(|y| y.to_string());
                let meta = ProvenanceMeta {
                    source_total_records,
                    is_truncated: false,
                    reference_period: period_str.as_deref(),
                    is_provisional: prov_yr.is_some_and(|y| y >= current_year),
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    "salic_rouanet_cultura",
                    "MinC — SALIC (Projetos Culturais Incentivados, Zero-PII)",
                    "measured_zero",
                    prov_yr,
                    0,
                    Some(SALIC_PROJETOS_URL),
                    Some(payload_sha256),
                    "Consulta SALIC API completa (is_truncated=false) sem projetos culturais incentivados registrados para este município (zero medido).",
                    &now,
                    &meta,
                )?;
            } else {
                let meta = ProvenanceMeta {
                    source_total_records,
                    is_truncated: true,
                    reference_period: None,
                    is_provisional: false,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    tid,
                    "C",
                    "salic_rouanet_cultura",
                    "MinC — SALIC (Projetos Culturais Incentivados, Zero-PII)",
                    "source_unavailable",
                    None,
                    0,
                    Some(SALIC_PROJETOS_URL),
                    Some(payload_sha256),
                    "Consulta SALIC API truncada antes da conclusão da paginação (is_truncated=true); ausência neste recorte não equivale a zero medido.",
                    &now,
                    &meta,
                )?;
            }
        }
        Ok(())
    })?;

    Ok((by_tid.len(), indicators_upserted))
}

/// Synchronizes SALIC cultural projects (`--limit N` controls the paginated record cap).
pub async fn sync_salic_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    online: bool,
    uf_filter: Option<&str>,
    limit: Option<usize>,
) -> StoreResult<SalicSyncReport> {
    db.init_schema()?;
    let norm_uf = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase);
    let cache_dir = source_cache_dir(raw_dir, "salic");
    let max_items = limit.unwrap_or(500).max(1);

    let mut agg: BTreeMap<((String, String), i64), SalicMunYearAgg> = BTreeMap::new();
    let mut projects_fetched = 0_usize;
    let mut source_total: Option<i64> = None;
    let mut cache_files: Vec<PathBuf> = Vec::new();
    let mut had_mid_error = false;
    let mut hit_cap_in_cache = false;

    if cache_dir.is_dir()
        && let Ok(entries) = std::fs::read_dir(&cache_dir)
    {
        let mut json_paths: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|de| de.path()))
            .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("json")))
            .collect();
        json_paths.sort();
        for p in json_paths {
            if projects_fetched >= max_items {
                hit_cap_in_cache = true;
                break;
            }
            match std::fs::read(&p) {
                Ok(bytes) => match parse_salic_page_into_agg(&bytes, &mut agg) {
                    Ok((cnt, tot)) => {
                        projects_fetched += cnt;
                        if tot.is_some() {
                            source_total = tot;
                        }
                        cache_files.push(p);
                    }
                    Err(_) => {
                        had_mid_error = true;
                    }
                },
                Err(_) => {
                    had_mid_error = true;
                }
            }
        }
    }

    if projects_fetched == 0 && online {
        had_mid_error = false;
        let client = build_http_client(45)
            .map_err(|e| StoreError::BadRequest(format!("Erro cliente HTTP SALIC: {e}")))?;
        let mut offset = 0_usize;
        let uf_tag = norm_uf.as_deref().unwrap_or("BR");

        while projects_fetched < max_items {
            let page_limit = (max_items - projects_fetched).min(100);
            let mut url = format!(
                "{SALIC_PROJETOS_URL}?limit={page_limit}&offset={offset}&format=json"
            );
            if let Some(ref uf) = norm_uf {
                url.push_str("&UF=");
                url.push_str(&percent_encode_query(uf));
            }

            let Ok((status, bytes)) = get_bytes_with_retry(&client, &url, &[], 2).await else {
                had_mid_error = true;
                break;
            };
            if !(200..300).contains(&status) || bytes.is_empty() {
                had_mid_error = true;
                break;
            }
            let Ok((cnt, tot)) = parse_salic_page_into_agg(&bytes, &mut agg) else {
                had_mid_error = true;
                break;
            };
            if tot.is_some() {
                source_total = tot;
            }
            if cnt == 0 {
                break;
            }
            let _ = std::fs::create_dir_all(&cache_dir);
            let page_path = cache_dir.join(format!("salic_{uf_tag}_offset_{offset}.json"));
            let tmp_path = page_path.with_extension("json.part");
            if std::fs::write(&tmp_path, &bytes).is_ok() {
                let _ = std::fs::rename(&tmp_path, &page_path);
                cache_files.push(page_path);
            }
            projects_fetched += cnt;
            offset += cnt;
            if cnt < page_limit {
                break;
            }
        }
    }

    if projects_fetched == 0 {
        return Ok(SalicSyncReport {
            status: String::from("source_unavailable"),
            source_url: String::from(SALIC_PROJETOS_URL),
            payload_sha256: None,
            projects_fetched: 0,
            source_total_records: source_total,
            is_truncated: false,
            municipalities_updated: 0,
            indicators_upserted: 0,
            detail: String::from(
                "SALIC API sem cache local em data/raw/salic/ e indisponível ou offline.",
            ),
        });
    }

    let payload_sha256 = if cache_files.is_empty() {
        sha256_hex(b"SALIC_EMPTY")
    } else {
        hash_multiple_files(&cache_files)?
    };
    let is_truncated = compute_salic_is_truncated(
        projects_fetched,
        max_items,
        source_total,
        had_mid_error || hit_cap_in_cache,
    );
    let (muns_updated, indicators_upserted) = persist_salic_agg_db(
        db,
        &agg,
        &payload_sha256,
        norm_uf.as_deref(),
        source_total,
        is_truncated,
    )?;

    Ok(SalicSyncReport {
        status: String::from("ingested"),
        source_url: String::from(SALIC_PROJETOS_URL),
        payload_sha256: Some(payload_sha256),
        projects_fetched,
        source_total_records: source_total,
        is_truncated,
        municipalities_updated: muns_updated,
        indicators_upserted,
        detail: if is_truncated {
            format!(
                "SALIC ingerido (recorte truncado): {projects_fetched} projetos agregados em {muns_updated} municípios (Zero-PII)."
            )
        } else {
            format!(
                "SALIC ingerido: {projects_fetched} projetos agregados em {muns_updated} municípios (Zero-PII)."
            )
        },
    })
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use capiba_store::db::{init_schema, open_connection};

    use super::*;

    #[test]
    fn salic_parser_aggregates_zero_pii_and_discards_cpf_proponente() {
        let payload = br#"{
          "total": 200,
          "_embedded": {
            "projetos": [
              {
                "PRONAC": "2616878",
                "nome": "Festival Pessoal",
                "cgccpf": "***551486**",
                "proponente": "Pessoa Fisica Fulano",
                "UF": "MG",
                "municipio": "Itabirito",
                "ano_projeto": "26",
                "valor_solicitado": 100000.0,
                "valor_aprovado": 80000.5,
                "valor_captado": 25000.0
              },
              {
                "PRONAC": "2616879",
                "cgccpf": "12345678000199",
                "proponente": "Outro Proponente",
                "UF": "MG",
                "municipio": "Itabirito",
                "ano_projeto": "2026",
                "valor_solicitado": 50000.0,
                "valor_aprovado": 40000.0,
                "valor_captado": 10000.0
              }
            ]
          }
        }"#;
        let mut agg = BTreeMap::new();
        let (cnt, tot) = parse_salic_page_into_agg(payload, &mut agg).expect("salic");
        assert_eq!(cnt, 2);
        assert_eq!(tot, Some(200));
        let st = agg
            .get(&((String::from("itabirito"), String::from("MG")), 2026))
            .expect("itabirito 2026");
        assert_eq!(st.projects_count, 2);
        assert!((st.valor_aprovado_brl.unwrap() - 120000.5).abs() < 1e-6);
        assert!((st.valor_captado_brl.unwrap() - 35000.0).abs() < 1e-6);
    }

    #[tokio::test]
    async fn salic_null_numbers_truncation_provisional_and_full_uf_provenance() {
        assert_eq!(parse_json_num(Some(&Value::Null)), None);
        assert_eq!(parse_json_num(Some(&Value::String(String::from("N/A")))), None);
        assert_eq!(parse_json_num(None), None);
        assert_eq!(parse_json_num(Some(&serde_json::json!(0))), Some(0.0));

        assert!(compute_salic_is_truncated(10, 500, None, true));
        assert!(compute_salic_is_truncated(500, 500, None, false));
        assert!(compute_salic_is_truncated(500, 500, Some(1000), false));
        assert!(!compute_salic_is_truncated(2, 500, Some(2), false));

        let current_yr = i64::from(Utc::now().year());
        let payload_curr = serde_json::json!({
            "_embedded": {
                "projetos": [
                    {
                        "UF": "MG",
                        "municipio": "Itabirito",
                        "ano_projeto": current_yr,
                        "valor_solicitado": 1000.0,
                        "valor_aprovado": null,
                        "valor_captado": "invalid"
                    },
                    {
                        "UF": "MG",
                        "municipio": "Itabirito",
                        "ano_projeto": 2020,
                        "valor_solicitado": 500.0,
                        "valor_aprovado": 400.0,
                        "valor_captado": 200.0
                    }
                ]
            }
        });
        let raw_curr = serde_json::to_vec(&payload_curr).unwrap();
        let mut agg = BTreeMap::new();
        let (cnt, tot) = parse_salic_page_into_agg(&raw_curr, &mut agg).unwrap();
        assert_eq!(cnt, 2);
        assert_eq!(tot, None);

        let st_curr = agg
            .get(&((String::from("itabirito"), String::from("MG")), current_yr))
            .unwrap();
        assert_eq!(st_curr.projects_count, 1);
        assert_eq!(st_curr.valor_solicitado_brl, Some(1000.0));
        assert_eq!(st_curr.valor_aprovado_brl, None);
        assert_eq!(st_curr.valor_captado_brl, None);

        let conn = open_connection(Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("schema");
        let now = utc_now_iso();
        conn.execute_batch(&format!(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, '{now}'),
             ('br-mg', 'br', 'state', 'Minas Gerais', '31', '{now}'),
             ('br-mg-itabirito', 'br-mg', 'municipality', 'Itabirito', '3131901', '{now}'),
             ('br-mg-bh', 'br-mg', 'municipality', 'Belo Horizonte', '3106200', '{now}');"
        ))
        .expect("seed");
        let db = CivicSqlDb::from_sqlite_connection(conn);

        persist_salic_agg_db(&db, &agg, "sha-salic-full", Some("MG"), Some(2), false).unwrap();

        let null_aprov = db
            .query_opt(
                "SELECT metric_value_x10000 FROM territory_indicators
                 WHERE territory_id = 'br-mg-itabirito' AND metric_key = 'salic_valor_aprovado_brl' AND reference_year = ?1",
                &[SqlParam::Int(current_yr)],
            )
            .unwrap();
        assert!(null_aprov.is_none());

        let prov_curr = db
            .query_opt(
                "SELECT is_provisional FROM territory_indicators
                 WHERE territory_id = 'br-mg-itabirito' AND metric_key = 'salic_projetos_qtd' AND reference_year = ?1",
                &[SqlParam::Int(current_yr)],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(prov_curr, 1);

        let prov_2020 = db
            .query_opt(
                "SELECT is_provisional FROM territory_indicators
                 WHERE territory_id = 'br-mg-itabirito' AND metric_key = 'salic_projetos_qtd' AND reference_year = 2020",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_i64(0)
            .unwrap();
        assert_eq!(prov_2020, 0);

        let bh_complete = db
            .query_opt(
                "SELECT status, is_truncated FROM territory_data_provenance
                 WHERE territory_id = 'br-mg-bh' AND source_code = 'salic_rouanet_cultura'",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(bh_complete.get_string(0).unwrap(), "measured_zero");
        assert_eq!(bh_complete.get_i64(1).unwrap(), 0);

        persist_salic_agg_db(&db, &agg, "sha-salic-trunc", Some("MG"), None, true).unwrap();
        let bh_trunc = db
            .query_opt(
                "SELECT status, is_truncated FROM territory_data_provenance
                 WHERE territory_id = 'br-mg-bh' AND source_code = 'salic_rouanet_cultura'",
                &[],
            )
            .unwrap()
            .unwrap();
        assert_eq!(bh_trunc.get_string(0).unwrap(), "source_unavailable");
        assert_eq!(bh_trunc.get_i64(1).unwrap(), 1);

        let tmp_dir = std::env::temp_dir().join(format!("capiba_salic_test_{}", std::process::id()));
        let salic_cache = tmp_dir.join("salic");
        std::fs::create_dir_all(&salic_cache).unwrap();
        std::fs::write(salic_cache.join("salic_00.json"), &raw_curr).unwrap();
        std::fs::write(salic_cache.join("salic_01.json"), b"{corrupt json").unwrap();

        let rep = sync_salic_db(&db, &tmp_dir, false, Some("MG"), Some(500))
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(&tmp_dir);
        assert!(rep.is_truncated);
    }
}
