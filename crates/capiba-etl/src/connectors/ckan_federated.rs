//! Conector Federado de Catálogos CKAN Brasileiros (17 Portais Verificados — Eixo F/C).
//!
//! Consulta metadados de cobertura (`package_search?rows=0`, fallback `package_list` / `status_show`)
//! nos 17 portais CKAN federais, estaduais e municipais verificados (`ANEEL`, `CAPES`, `RJ`, `ES`,
//! `SP`, `GO`, `RS`, `SC`, `MG`, `SEADE-SP`, `PE`, `PB`, `Fortaleza`, `BH`, `SP-mun`, `Recife`,
//! `POA`), com tolerância a indisponibilidades individuais e registro de proveniência auditável.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use chrono::{Datelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::hash::sha256_hex;
use crate::common::http::{build_http_client, get_bytes_with_retry, source_cache_dir};
use crate::common::checked_scale_metric_x10000;

const INDICATOR_UPSERT_SQL: &str = "INSERT INTO territory_indicators (
        territory_id, metric_key, metric_value_x10000, unit, reference_year,
        source_name, source_url, is_provisional, reference_period, updated_at
     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
     ON CONFLICT(territory_id, metric_key, reference_year, source_name) DO UPDATE SET
        metric_value_x10000 = EXCLUDED.metric_value_x10000,
        source_url = EXCLUDED.source_url,
        is_provisional = EXCLUDED.is_provisional,
        reference_period = EXCLUDED.reference_period,
        updated_at = EXCLUDED.updated_at";

#[derive(Debug, Clone, Copy)]
pub struct CkanPortalSpec {
    pub slug: &'static str,
    pub label: &'static str,
    pub scope: &'static str, // "federal" | "state" | "municipal"
    pub default_territory_id: &'static str,
    pub municipality_ibge: Option<&'static str>,
    pub base_urls: &'static [&'static str],
}

pub const VERIFIED_CKAN_PORTALS: &[CkanPortalSpec] = &[
    CkanPortalSpec {
        slug: "aneel",
        label: "ANEEL Dados Abertos",
        scope: "federal",
        default_territory_id: "br",
        municipality_ibge: None,
        base_urls: &["https://dadosabertos.aneel.gov.br"],
    },
    CkanPortalSpec {
        slug: "capes",
        label: "CAPES Dados Abertos",
        scope: "federal",
        default_territory_id: "br",
        municipality_ibge: None,
        base_urls: &["https://dadosabertos.capes.gov.br"],
    },
    CkanPortalSpec {
        slug: "rj",
        label: "Portal de Dados Abertos RJ",
        scope: "state",
        default_territory_id: "br-rj",
        municipality_ibge: None,
        base_urls: &["https://dadosabertos.rj.gov.br"],
    },
    CkanPortalSpec {
        slug: "es",
        label: "Portal de Dados Abertos ES",
        scope: "state",
        default_territory_id: "br-es",
        municipality_ibge: None,
        base_urls: &["https://dados.es.gov.br"],
    },
    CkanPortalSpec {
        slug: "sp",
        label: "Portal de Dados Abertos SP",
        scope: "state",
        default_territory_id: "br-sp",
        municipality_ibge: None,
        base_urls: &["https://dadosabertos.sp.gov.br"],
    },
    CkanPortalSpec {
        slug: "go",
        label: "Portal de Dados Abertos GO",
        scope: "state",
        default_territory_id: "br-go",
        municipality_ibge: None,
        base_urls: &[
            "https://dadosabertos.go.gov.br",
            "https://dados.go.gov.br",
        ],
    },
    CkanPortalSpec {
        slug: "rs",
        label: "Portal de Dados Abertos RS",
        scope: "state",
        default_territory_id: "br-rs",
        municipality_ibge: None,
        base_urls: &["https://dados.rs.gov.br"],
    },
    CkanPortalSpec {
        slug: "sc",
        label: "Portal de Dados Abertos SC",
        scope: "state",
        default_territory_id: "br-sc",
        municipality_ibge: None,
        base_urls: &["https://dados.sc.gov.br"],
    },
    CkanPortalSpec {
        slug: "mg",
        label: "Portal de Dados Abertos MG",
        scope: "state",
        default_territory_id: "br-mg",
        municipality_ibge: None,
        base_urls: &["https://dados.mg.gov.br"],
    },
    CkanPortalSpec {
        slug: "seade_sp",
        label: "Fundação SEADE (SP)",
        scope: "state",
        default_territory_id: "br-sp",
        municipality_ibge: None,
        base_urls: &["https://repositorio.seade.gov.br"],
    },
    CkanPortalSpec {
        slug: "pe",
        label: "Portal de Dados Abertos PE",
        scope: "state",
        default_territory_id: "br-pe",
        municipality_ibge: None,
        base_urls: &["https://dados.pe.gov.br"],
    },
    CkanPortalSpec {
        slug: "pb",
        label: "Portal de Dados Abertos PB",
        scope: "state",
        default_territory_id: "br-pb",
        municipality_ibge: None,
        base_urls: &["https://dados.pb.gov.br"],
    },
    CkanPortalSpec {
        slug: "fortaleza",
        label: "Dados Abertos Fortaleza (CE)",
        scope: "municipal",
        default_territory_id: "br-ce",
        municipality_ibge: Some("2304400"),
        base_urls: &["https://dados.fortaleza.ce.gov.br"],
    },
    CkanPortalSpec {
        slug: "bh",
        label: "Dados Abertos Belo Horizonte (MG)",
        scope: "municipal",
        default_territory_id: "br-mg",
        municipality_ibge: Some("3106200"),
        base_urls: &["https://ckan.pbh.gov.br", "https://dados.pbh.gov.br"],
    },
    CkanPortalSpec {
        slug: "sp_mun",
        label: "Dados Abertos Prefeitura de São Paulo",
        scope: "municipal",
        default_territory_id: "br-sp",
        municipality_ibge: Some("3550308"),
        base_urls: &["https://dados.prefeitura.sp.gov.br"],
    },
    CkanPortalSpec {
        slug: "recife",
        label: "Dados Abertos Recife (PE)",
        scope: "municipal",
        default_territory_id: "br-pe",
        municipality_ibge: Some("2611606"),
        base_urls: &["https://dados.recife.pe.gov.br"],
    },
    CkanPortalSpec {
        slug: "poa",
        label: "Dados Abertos Porto Alegre (RS)",
        scope: "municipal",
        default_territory_id: "br-rs",
        municipality_ibge: Some("4314902"),
        base_urls: &["https://dadosabertos.poa.br"],
    },
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CkanPortalOutcome {
    pub slug: String,
    pub label: String,
    pub territory_id: String,
    pub status: String,
    pub datasets_count: Option<i64>,
    pub endpoint_used: Option<String>,
    pub ckan_version: Option<String>,
    pub payload_sha256: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CkanFederatedReport {
    pub status: String,
    pub portals_total: usize,
    pub portals_ingested: usize,
    pub portals_unavailable: usize,
    pub total_datasets_cataloged: i64,
    pub indicators_upserted: usize,
    pub portals: Vec<CkanPortalOutcome>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedCkanMeta {
    pub datasets_count: Option<i64>,
    pub ckan_version: Option<String>,
}

/// Faz parsing da resposta JSON de `/api/3/action/{package_search,package_list,status_show}`.
pub(crate) fn parse_ckan_action_response(raw_bytes: &[u8]) -> Option<ParsedCkanMeta> {
    let val: Value = serde_json::from_slice(raw_bytes).ok()?;
    if val.get("success").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    let result = val.get("result")?;
    if let Some(count) = result.get("count").and_then(Value::as_i64) {
        return Some(ParsedCkanMeta {
            datasets_count: Some(count.max(0)),
            ckan_version: None,
        });
    }
    if let Some(arr) = result.as_array() {
        return Some(ParsedCkanMeta {
            datasets_count: Some(arr.len() as i64),
            ckan_version: None,
        });
    }
    if let Some(obj) = result.as_object() {
        let ver = obj
            .get("ckan_version")
            .and_then(Value::as_str)
            .map(str::to_owned);
        if ver.is_some() || obj.contains_key("site_title") {
            return Some(ParsedCkanMeta {
                datasets_count: None,
                ckan_version: ver,
            });
        }
    }
    None
}

pub(crate) fn ckan_endpoint_cache_spec(slug: &str, url: &str) -> (&'static str, String) {
    if url.contains("package_list") {
        ("/api/3/action/package_list", format!("{slug}_package_list.json"))
    } else if url.contains("status_show") {
        ("/api/3/action/status_show", format!("{slug}_status_show.json"))
    } else {
        (
            "/api/3/action/package_search?rows=0",
            format!("{slug}_package_search.json"),
        )
    }
}

pub(crate) fn load_ckan_cached_portal(
    portal: &CkanPortalSpec,
    cache_dir: &Path,
    online: bool,
) -> Option<(ParsedCkanMeta, String, String, String)> {
    let base_trim = portal.base_urls[0].trim_end_matches('/');
    let specs: [(&str, String); 3] = [
        (
            "/api/3/action/package_search?rows=0",
            format!("{}_package_search.json", portal.slug),
        ),
        (
            "/api/3/action/package_list",
            format!("{}_package_list.json", portal.slug),
        ),
        (
            "/api/3/action/status_show",
            format!("{}_status_show.json", portal.slug),
        ),
    ];
    for (suffix, filename) in specs {
        let cache_path = cache_dir.join(filename);
        if cache_path.is_file()
            && let Ok(bytes) = std::fs::read(&cache_path)
            && let Some(meta) = parse_ckan_action_response(&bytes)
        {
            // Quando online, não curto-circuitar com cache apenas de status_show sem contagem de datasets.
            if online && meta.datasets_count.is_none() {
                continue;
            }
            let sha = sha256_hex(&bytes);
            let url = format!("{base_trim}{suffix}");
            return Some((meta, url, sha, String::from("Carregado de cache local.")));
        }
    }
    None
}

async fn probe_single_portal(
    client: Option<&reqwest::Client>,
    portal: &CkanPortalSpec,
    cache_dir: &Path,
    online: bool,
) -> (Option<ParsedCkanMeta>, Option<String>, Option<String>, String) {
    if let Some((meta, url, sha, msg)) = load_ckan_cached_portal(portal, cache_dir, online) {
        return (Some(meta), Some(url), Some(sha), msg);
    }

    if !online {
        return (
            None,
            None,
            None,
            String::from("Cache local ausente e modo offline ativo."),
        );
    }
    let Some(c) = client else {
        return (
            None,
            None,
            None,
            String::from("Cliente HTTP indisponível."),
        );
    };

    let mut last_err = String::from("Sem resposta CKAN");
    for &base in portal.base_urls {
        let base_trim = base.trim_end_matches('/');
        let endpoints = [
            format!("{base_trim}/api/3/action/package_search?rows=0"),
            format!("{base_trim}/api/3/action/package_list"),
            format!("{base_trim}/api/3/action/status_show"),
        ];
        for url in endpoints {
            let headers = [
                ("Accept", "application/json"),
                ("User-Agent", "Mozilla/5.0 (compatible; CapibaCivicTech/0.2)"),
            ];
            match get_bytes_with_retry(c, &url, &headers, 1).await {
                Ok((status, bytes)) if (200..300).contains(&status) && !bytes.is_empty() => {
                    if let Some(meta) = parse_ckan_action_response(&bytes) {
                        let _ = std::fs::create_dir_all(cache_dir);
                        let (_, filename) = ckan_endpoint_cache_spec(portal.slug, &url);
                        let cache_path = cache_dir.join(filename);
                        let tmp = cache_path.with_extension("json.part");
                        if std::fs::write(&tmp, &bytes).is_ok() {
                            let _ = std::fs::rename(&tmp, &cache_path);
                        }
                        let sha = sha256_hex(&bytes);
                        return (
                            Some(meta),
                            Some(url),
                            Some(sha),
                            String::from("Consulta CKAN HTTP 200 OK."),
                        );
                    }
                    last_err = format!("Resposta não-CKAN/HTML em {url}");
                }
                Ok((status, _)) => {
                    last_err = format!("HTTP {status} em {url}");
                }
                Err(err) => {
                    last_err = err;
                }
            }
        }
    }

    (None, None, None, last_err)
}

fn resolve_portal_territory_id(
    portal: &CkanPortalSpec,
    mun_by_ibge: &HashMap<String, String>,
    existing_tids: &std::collections::HashSet<String>,
) -> Option<String> {
    if let Some(ibge) = portal.municipality_ibge
        && let Some(tid) = mun_by_ibge.get(ibge)
    {
        return Some(tid.clone());
    }
    if existing_tids.contains(portal.default_territory_id) {
        return Some(String::from(portal.default_territory_id));
    }
    if existing_tids.contains("br") {
        return Some(String::from("br"));
    }
    None
}

pub(crate) fn persist_ckan_outcomes_db(
    db: &CivicSqlDb,
    outcomes: &[CkanPortalOutcome],
    ref_year: i64,
) -> StoreResult<(usize, usize, i64, usize)> {
    let now = utc_now_iso();
    let ref_period = ref_year.to_string();
    let mut ingested = 0_usize;
    let mut unavailable = 0_usize;
    let mut total_datasets = 0_i64;
    let mut indicators_upserted = 0_usize;

    let mut per_territory_counts: BTreeMap<String, i64> = BTreeMap::new();

    db.in_transaction(|tx| {
        for o in outcomes {
            let source_code = format!("ckan_portal_{}", o.slug);
            let source_label = format!("CKAN Federado — {}", o.label);
            let url_ref = o.endpoint_used.as_deref();

            if o.status == "ingested"
                && let Some(cnt) = o.datasets_count
            {
                ingested += 1;
                total_datasets = total_datasets.saturating_add(cnt);
                *per_territory_counts.entry(o.territory_id.clone()).or_insert(0) += cnt;

                let metric_key = if matches!(o.slug.as_str(), "aneel" | "capes" | "seade_sp") {
                    format!("ckan_datasets_count_{}", o.slug)
                } else {
                    String::from("ckan_datasets_count")
                };
                if let Some(scaled) = checked_scale_metric_x10000(cnt as f64) {
                    tx.execute(
                        INDICATOR_UPSERT_SQL,
                        &[
                            SqlParam::from(&o.territory_id),
                            SqlParam::from(&metric_key),
                            SqlParam::Int(scaled),
                            SqlParam::from("datasets"),
                            SqlParam::Int(ref_year),
                            SqlParam::from(&source_label),
                            SqlParam::from(url_ref.unwrap_or("")),
                            SqlParam::Int(0),
                            SqlParam::from(&ref_period),
                            SqlParam::from(&now),
                        ],
                    )?;
                    indicators_upserted += 1;
                }

                let meta = ProvenanceMeta {
                    source_total_records: o.datasets_count,
                    is_truncated: false,
                    reference_period: Some(&ref_period),
                    is_provisional: false,
                    budget_basis: None,
                };
                upsert_data_provenance_with_meta_db(
                    tx,
                    &o.territory_id,
                    "F",
                    &source_code,
                    &source_label,
                    "ingested",
                    Some(ref_year),
                    cnt,
                    url_ref,
                    o.payload_sha256.as_deref(),
                    &o.detail,
                    &now,
                    &meta,
                )?;
            } else {
                unavailable += 1;
                let meta = ProvenanceMeta::default();
                upsert_data_provenance_with_meta_db(
                    tx,
                    &o.territory_id,
                    "F",
                    &source_code,
                    &source_label,
                    "source_unavailable",
                    None,
                    0,
                    url_ref,
                    None,
                    &o.detail,
                    &now,
                    &meta,
                )?;
            }
        }

        // Resumo nacional agregado em `br` (se existir na tabela territories)
        let has_br = tx
            .query_opt("SELECT id FROM territories WHERE id = 'br'", &[])?
            .is_some();
        if has_br {
            for (k, v, u) in [
                ("ckan_portais_ativos_qtd", ingested as f64, "portais"),
                ("ckan_datasets_federados_total", total_datasets as f64, "datasets"),
            ] {
                if let Some(scaled) = checked_scale_metric_x10000(v) {
                    tx.execute(
                        INDICATOR_UPSERT_SQL,
                        &[
                            SqlParam::from("br"),
                            SqlParam::from(k),
                            SqlParam::Int(scaled),
                            SqlParam::from(u),
                            SqlParam::Int(ref_year),
                            SqlParam::from("CKAN Federado Brasil (17 Portais)"),
                            SqlParam::from("https://dadosabertos.aneel.gov.br"),
                            SqlParam::Int(0),
                            SqlParam::from(&ref_period),
                            SqlParam::from(&now),
                        ],
                    )?;
                    indicators_upserted += 1;
                }
            }
            let agg_status = if ingested > 0 {
                "ingested"
            } else {
                "source_unavailable"
            };
            let meta = ProvenanceMeta {
                source_total_records: Some(total_datasets),
                is_truncated: false,
                reference_period: Some(&ref_period),
                is_provisional: false,
                budget_basis: None,
            };
            upsert_data_provenance_with_meta_db(
                tx,
                "br",
                "F",
                "ckan_federado_catalogo",
                "Catálogo Federado CKAN (17 Portais Oficiais)",
                agg_status,
                Some(ref_year),
                total_datasets,
                None,
                None,
                &format!(
                    "{ingested}/{} portais CKAN ativos ({total_datasets} datasets catalogados; {unavailable} indisponíveis).",
                    outcomes.len()
                ),
                &now,
                &meta,
            )?;
        }

        Ok(())
    })?;

    Ok((ingested, unavailable, total_datasets, indicators_upserted))
}

/// Sincroniza catálogo e cobertura dos 17 portais CKAN federados verificados.
pub async fn sync_ckan_catalog_db(
    db: &CivicSqlDb,
    raw_dir: &Path,
    online: bool,
) -> StoreResult<CkanFederatedReport> {
    db.init_schema()?;
    let cache_dir = source_cache_dir(raw_dir, "ckan");

    let terr_rows = db.query_rows("SELECT id, level, ibge_code FROM territories", &[])?;
    let mut existing_tids = std::collections::HashSet::with_capacity(terr_rows.len());
    let mut mun_by_ibge = HashMap::new();
    for r in terr_rows {
        let tid = r.get_string(0)?;
        let lvl = r.get_string(1)?;
        let ibge_opt = r.get_opt_string(2)?;
        existing_tids.insert(tid.clone());
        if lvl == "municipality"
            && let Some(ibge) = ibge_opt
            && ibge.len() == 7
        {
            mun_by_ibge.insert(ibge, tid);
        }
    }

    let client = if online {
        Some(
            build_http_client(15)
                .map_err(|e| StoreError::BadRequest(format!("Erro cliente HTTP CKAN: {e}")))?,
        )
    } else {
        None
    };

    let mut outcomes = Vec::with_capacity(VERIFIED_CKAN_PORTALS.len());
    for portal in VERIFIED_CKAN_PORTALS {
        let Some(tid) = resolve_portal_territory_id(portal, &mun_by_ibge, &existing_tids) else {
            continue;
        };
        let (meta_opt, endpoint_opt, sha_opt, detail) =
            probe_single_portal(client.as_ref(), portal, &cache_dir, online).await;

        let outcome = if let Some(meta) = meta_opt {
            if let Some(cnt) = meta.datasets_count {
                CkanPortalOutcome {
                    slug: String::from(portal.slug),
                    label: String::from(portal.label),
                    territory_id: tid,
                    status: String::from("ingested"),
                    datasets_count: Some(cnt),
                    endpoint_used: endpoint_opt.or_else(|| Some(String::from(portal.base_urls[0]))),
                    ckan_version: meta.ckan_version,
                    payload_sha256: sha_opt,
                    detail: format!("{detail} ({cnt} datasets)"),
                }
            } else {
                CkanPortalOutcome {
                    slug: String::from(portal.slug),
                    label: String::from(portal.label),
                    territory_id: tid,
                    status: String::from("source_unavailable"),
                    datasets_count: None,
                    endpoint_used: endpoint_opt.or_else(|| Some(String::from(portal.base_urls[0]))),
                    ckan_version: meta.ckan_version,
                    payload_sha256: sha_opt,
                    detail: format!("{detail} (apenas status_show sem contagem de datasets)"),
                }
            }
        } else {
            CkanPortalOutcome {
                slug: String::from(portal.slug),
                label: String::from(portal.label),
                territory_id: tid,
                status: String::from("source_unavailable"),
                datasets_count: None,
                endpoint_used: endpoint_opt.or_else(|| Some(String::from(portal.base_urls[0]))),
                ckan_version: None,
                payload_sha256: None,
                detail,
            }
        };
        outcomes.push(outcome);
    }

    let ref_year = i64::from(Utc::now().year()).max(2026);
    let (ingested, unavailable, total_datasets, indicators_upserted) =
        persist_ckan_outcomes_db(db, &outcomes, ref_year)?;

    let overall_status = if ingested > 0 {
        "ingested"
    } else {
        "source_unavailable"
    };

    Ok(CkanFederatedReport {
        status: String::from(overall_status),
        portals_total: outcomes.len(),
        portals_ingested: ingested,
        portals_unavailable: unavailable,
        total_datasets_cataloged: total_datasets,
        indicators_upserted,
        portals: outcomes,
    })
}

#[cfg(test)]
mod tests {
    use capiba_store::db::{init_schema, open_connection};

    use super::*;

    #[test]
    fn verifies_17_ckan_portals_catalog_and_parsers() {
        assert_eq!(VERIFIED_CKAN_PORTALS.len(), 17);

        let search_json = br#"{"help":"ok","success":true,"result":{"count":615,"results":[]}}"#;
        assert_eq!(
            parse_ckan_action_response(search_json),
            Some(ParsedCkanMeta {
                datasets_count: Some(615),
                ckan_version: None
            })
        );

        let list_json = br#"{"success":true,"result":["ds-1","ds-2","ds-3"]}"#;
        assert_eq!(
            parse_ckan_action_response(list_json),
            Some(ParsedCkanMeta {
                datasets_count: Some(3),
                ckan_version: None
            })
        );

        let status_json = br#"{"success":true,"result":{"site_title":"Portal","ckan_version":"2.9.9"}}"#;
        assert_eq!(
            parse_ckan_action_response(status_json),
            Some(ParsedCkanMeta {
                datasets_count: None,
                ckan_version: Some(String::from("2.9.9"))
            })
        );

        let html_waf = b"<html><title>Acesso Negado</title></html>";
        assert_eq!(parse_ckan_action_response(html_waf), None);
    }

    #[test]
    fn persist_ckan_handles_partial_portal_unavailability() {
        let conn = open_connection(Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("schema");
        let now = utc_now_iso();
        conn.execute_batch(&format!(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, '{now}'),
             ('br-pe', 'br', 'state', 'Pernambuco', '26', '{now}'),
             ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '{now}');"
        ))
        .expect("seed");

        let db = CivicSqlDb::from_sqlite_connection(conn);
        let outcomes = vec![
            CkanPortalOutcome {
                slug: String::from("aneel"),
                label: String::from("ANEEL"),
                territory_id: String::from("br"),
                status: String::from("ingested"),
                datasets_count: Some(72),
                endpoint_used: Some(String::from("https://dadosabertos.aneel.gov.br")),
                ckan_version: None,
                payload_sha256: Some(String::from("sha-aneel")),
                detail: String::from("OK"),
            },
            CkanPortalOutcome {
                slug: String::from("recife"),
                label: String::from("Recife"),
                territory_id: String::from("br-pe-recife"),
                status: String::from("ingested"),
                datasets_count: Some(150),
                endpoint_used: Some(String::from("https://dados.recife.pe.gov.br")),
                ckan_version: None,
                payload_sha256: Some(String::from("sha-rec")),
                detail: String::from("OK"),
            },
            CkanPortalOutcome {
                slug: String::from("go"),
                label: String::from("GO"),
                territory_id: String::from("br"),
                status: String::from("source_unavailable"),
                datasets_count: None,
                endpoint_used: Some(String::from("https://dadosabertos.go.gov.br")),
                ckan_version: None,
                payload_sha256: None,
                detail: String::from("WAF 200 HTML"),
            },
        ];

        let (ing, unavail, total_ds, ind_cnt) =
            persist_ckan_outcomes_db(&db, &outcomes, 2026).expect("persist");
        assert_eq!(ing, 2);
        assert_eq!(unavail, 1);
        assert_eq!(total_ds, 222);
        assert_eq!(ind_cnt, 4); // aneel + recife + 2 summary rows on 'br'

        let prov_rows = db
            .query_rows(
                "SELECT source_code, status, records_count FROM territory_data_provenance
                 WHERE source_code LIKE 'ckan_%' ORDER BY source_code",
                &[],
            )
            .expect("query");
        assert_eq!(prov_rows.len(), 4);
    }

    #[test]
    fn ckan_blocks_ingested_zero_on_status_show_and_separates_endpoint_caches() {
        let tmp = std::env::temp_dir().join(format!("capiba-ckan-cache-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");

        // 1. Nomes de cache separados por endpoint
        let (_, f_search) = ckan_endpoint_cache_spec(
            "recife",
            "https://dados.recife.pe.gov.br/api/3/action/package_search?rows=0",
        );
        let (_, f_list) = ckan_endpoint_cache_spec(
            "recife",
            "https://dados.recife.pe.gov.br/api/3/action/package_list",
        );
        let (_, f_status) = ckan_endpoint_cache_spec(
            "recife",
            "https://dados.recife.pe.gov.br/api/3/action/status_show",
        );
        assert_eq!(f_search, "recife_package_search.json");
        assert_eq!(f_list, "recife_package_list.json");
        assert_eq!(f_status, "recife_status_show.json");

        std::fs::write(
            tmp.join(&f_list),
            br#"{"success":true,"result":["ds-1","ds-2"]}"#,
        )
        .unwrap();
        let portal = VERIFIED_CKAN_PORTALS.iter().find(|p| p.slug == "recife").unwrap();
        let (meta, url, _, _) = load_ckan_cached_portal(portal, &tmp, true).expect("load package_list");
        assert_eq!(meta.datasets_count, Some(2));
        assert!(url.ends_with("/api/3/action/package_list"));

        // 2. status_show (datasets_count == None) nunca grava "ingested" com records_count = 0
        let conn = open_connection(Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("schema");
        let now = utc_now_iso();
        conn.execute_batch(&format!(
            "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
             ('br', NULL, 'country', 'Brasil', NULL, '{now}');"
        ))
        .unwrap();
        let db = CivicSqlDb::from_sqlite_connection(conn);
        let outcomes = vec![CkanPortalOutcome {
            slug: String::from("aneel"),
            label: String::from("ANEEL"),
            territory_id: String::from("br"),
            status: String::from("ingested"),
            datasets_count: None,
            endpoint_used: Some(String::from("https://dadosabertos.aneel.gov.br/api/3/action/status_show")),
            ckan_version: Some(String::from("2.9")),
            payload_sha256: Some(String::from("sha")),
            detail: String::from("status_show only"),
        }];
        let (ing, unavail, total_ds, _) = persist_ckan_outcomes_db(&db, &outcomes, 2026).expect("persist");
        assert_eq!(ing, 0);
        assert_eq!(unavail, 1);
        assert_eq!(total_ds, 0);

        let prov_status: String = db
            .query_opt(
                "SELECT status FROM territory_data_provenance WHERE source_code = 'ckan_portal_aneel'",
                &[],
            )
            .unwrap()
            .unwrap()
            .get_string(0)
            .unwrap();
        assert_eq!(prov_status, "source_unavailable");

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
