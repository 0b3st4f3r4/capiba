#![forbid(unsafe_code)]

//! Rotas territoriais e institucionais: 27 UFs, 5.570 municípios IBGE, ativação sob demanda,
//! comparador intermunicipal, dossiê territorial, proveniência dos 6 eixos, GeoJSON,
//! equipamentos públicos, autoridades, canais oficiais (.gov.br) e organizações populares.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use capiba_etl::brazil::{
    ActivateMunicipalityInput, ActivateMunicipalityReport, BRAZIL_STATES, activate_municipality,
    extract_municipality_geojson_from_state, sync_ibge_national_catalog,
};
use capiba_etl::fase2::ensure_municipality_multilayer_geojson;
use capiba_store::capital_repo::list_equivocation_certificates;
use capiba_store::error::StoreError;
use capiba_store::ledger_repo::{append_event, utc_now_iso};
use capiba_store::official_index::evaluate_official_outcome_index;
use capiba_store::reputation_repo::{
    MunicipalityComparisonItem, StateOverviewOut, compare_municipalities, get_states_overview,
};
use capiba_store::territory_repo::{
    AuthorityUnitOut, CatalogMunicipalityOut, CommunityOrgOut, MunicipalitySummaryOut,
    OscRehabStateOut, PublicFacilityOut, TerritoryOut, TerritoryProvenanceReportOut,
    count_municipalities_catalog, get_territory_dossier, get_territory_provenance,
    list_active_municipalities, list_authorities, list_community_orgs, list_facilities,
    list_territories, list_territories_in_subtree, search_municipalities_catalog,
    upsert_data_provenance,
};
use serde_json::{Value, json};

use crate::dto::{
    ActivateMunicipalityReq, AuthorityQuery, CommunityOrgQuery, CompareMunicipalitiesQuery,
    FacilityQuery, MunicipalitySearchQuery, OfficialChannelReq, TerritoryQuery,
};
use crate::error::{ApiError, ApiResult};
use crate::security::{
    authorize_operator_or_citizen, has_operator_headers, header_str, verify_operator_headers,
};
use crate::state::{AppState, run_db, run_dual_db};
use crate::sync::emit_outbox_event;

pub async fn list_states_handler() -> Json<Vec<Value>> {
    let states: Vec<Value> = BRAZIL_STATES
        .iter()
        .map(|s| {
            json!({
                "uf": s.uf,
                "ibge_code": s.ibge_code,
                "name": s.name,
                "region": s.region,
                "capital": s.capital,
                "capital_ibge": s.capital_ibge,
            })
        })
        .collect();
    Json(states)
}

pub async fn states_overview_handler(
    State(state): State<AppState>,
) -> ApiResult<Json<Vec<StateOverviewOut>>> {
    let mut items = run_db(&state, |conn| get_states_overview(conn)).await?;
    if items.len() < BRAZIL_STATES.len() {
        for st in BRAZIL_STATES {
            if !items
                .iter()
                .any(|existing| existing.uf.eq_ignore_ascii_case(st.uf))
            {
                items.push(StateOverviewOut {
                    state_id: format!("br-{}", st.uf.to_lowercase()),
                    uf: String::from(st.uf),
                    name: String::from(st.name),
                    total_municipalities: 0,
                    active_municipalities: 0,
                    facilities_count: 0,
                    avg_ideb_iniciais: None,
                    avg_renda_per_capita_brl: None,
                    ingested_sources: 0,
                    entity_omissions_verified: 0,
                });
            }
        }
        items.sort_by(|a, b| a.name.cmp(&b.name));
    }
    Ok(Json(items))
}

pub async fn list_municipalities_handler(
    State(state): State<AppState>,
) -> ApiResult<Json<Vec<MunicipalitySummaryOut>>> {
    let items = run_db(&state, |conn| list_active_municipalities(conn)).await?;
    Ok(Json(items))
}

pub async fn compare_municipalities_handler(
    State(state): State<AppState>,
    Query(q): Query<CompareMunicipalitiesQuery>,
) -> ApiResult<Json<Vec<MunicipalityComparisonItem>>> {
    let mut ids: Vec<String> = Vec::new();
    for raw in q.ids.split(',') {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !ids.iter().any(|existing| existing == trimmed) {
            ids.push(trimmed.to_owned());
        }
    }
    if ids.is_empty() || ids.len() > 6 {
        return Err(ApiError(StoreError::BadRequest(String::from(
            "Informe entre 1 e 6 IDs de municípios separados por vírgula em ?ids=...",
        ))));
    }
    let items = run_db(&state, move |conn| compare_municipalities(conn, &ids)).await?;
    Ok(Json(items))
}

pub async fn search_municipalities_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<MunicipalitySearchQuery>,
) -> ApiResult<Json<Vec<CatalogMunicipalityOut>>> {
    let max_limit = if q
        .uf
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
    {
        1_000
    } else {
        100
    };
    let limit = q.limit.clamp(1, max_limit);
    if q.sync {
        let op_keys = state.operator_public_keys_hex.clone();
        run_dual_db(&state, move |id_conn, pub_conn| {
            let nonce = header_str(&headers, "x-capiba-nonce");
            let msg = format!("capiba:sync-catalog:v1|{}", nonce.as_deref().unwrap_or(""));
            authorize_operator_or_citizen(
                id_conn,
                pub_conn,
                &headers,
                &op_keys,
                !op_keys.is_empty(),
                nonce.as_deref(),
                None,
                "sync-catalog",
                msg.as_bytes(),
            )
        })
        .await?;

        let existing = run_db(&state, |conn| count_municipalities_catalog(conn)).await?;
        if existing < 5_500 {
            let _ = sync_ibge_national_catalog(&state.db_path, true).await;
        }
    }
    let items = run_db(&state, move |conn| {
        search_municipalities_catalog(conn, q.q.as_deref(), q.uf.as_deref(), limit)
    })
    .await?;
    Ok(Json(items))
}

pub async fn activate_municipality_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ActivateMunicipalityReq>,
) -> ApiResult<(StatusCode, Json<ActivateMunicipalityReport>)> {
    let op_keys = state.operator_public_keys_hex.clone();
    let ibge_str = body.ibge_code.as_deref().unwrap_or("").to_owned();
    let name_str = body.name.as_deref().unwrap_or("").to_owned();
    let uf_str = body.uf.as_deref().unwrap_or("").to_owned();
    let use_operator_only = !state.role.has_identity_db() && has_operator_headers(&headers);
    if use_operator_only {
        run_db(&state, move |pub_conn| {
            let nonce = header_str(&headers, "x-capiba-nonce");
            let msg = format!(
                "capiba:activate:v1|{ibge_str}|{name_str}|{uf_str}|{}",
                nonce.as_deref().unwrap_or("")
            );
            if verify_operator_headers(
                pub_conn,
                &headers,
                &op_keys,
                nonce.as_deref(),
                None,
                "activate-municipality",
                msg.as_bytes(),
            )?
            .is_none()
            {
                return Err(StoreError::Auth {
                    status: 401,
                    message: String::from("Assinatura de operador obrigatória neste papel de nó."),
                });
            }
            Ok(())
        })
        .await?;
    } else {
        run_dual_db(&state, move |id_conn, pub_conn| {
            let nonce = header_str(&headers, "x-capiba-nonce");
            let msg = format!(
                "capiba:activate:v1|{ibge_str}|{name_str}|{uf_str}|{}",
                nonce.as_deref().unwrap_or("")
            );
            authorize_operator_or_citizen(
                id_conn,
                pub_conn,
                &headers,
                &op_keys,
                !op_keys.is_empty(),
                nonce.as_deref(),
                None,
                "activate-municipality",
                msg.as_bytes(),
            )
        })
        .await?;
    }

    let report = activate_municipality(
        &state.db_path,
        &state.static_data_dir,
        &ActivateMunicipalityInput {
            ibge_code: body.ibge_code,
            name: body.name,
            uf: body.uf,
            online: body.online,
        },
    )
    .await?;
    let mun_id_for_notif = report.territory_id.clone();
    let mun_name_sync = report.name.clone();
    let mun_uf_sync = report.uf.clone();
    let mun_ibge_sync = report.ibge_code.clone();
    let already_active = report.already_active;
    let node_id = state.node_id.clone();
    let ed_seed = state.ed_signing_seed_bytes;
    let _ = run_db(&state, move |conn| {
        let _ = capiba_store::notifications_repo::sync_notifications_from_data(
            conn,
            Some(&mun_id_for_notif),
        )?;
        if !already_active {
            let parent_id = format!("br-{}", mun_uf_sync.to_ascii_lowercase());
            let _ = emit_outbox_event(
                conn,
                &node_id,
                &ed_seed,
                "municipality_activated",
                &mun_id_for_notif,
                &mun_id_for_notif,
                &json!({
                    "territory_id": mun_id_for_notif,
                    "name": mun_name_sync,
                    "uf": mun_uf_sync,
                    "parent_id": parent_id,
                    "ibge_code": mun_ibge_sync,
                }),
                false,
            )?;
        }
        Ok(())
    })
    .await;

    let code = if report.already_active {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    Ok((code, Json(report)))
}

static GEOJSON_ENRICH_LOCKS: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> =
    OnceLock::new();

fn geojson_enrich_lock(tid: &str) -> Arc<tokio::sync::Mutex<()>> {
    let map = GEOJSON_ENRICH_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = match map.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    if guard.len() > 2048 {
        guard.retain(|_, l| Arc::strong_count(l) > 1);
    }
    guard
        .entry(tid.to_owned())
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

pub async fn territory_geojson_handler(
    State(state): State<AppState>,
    AxumPath(territory_id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    // 1. Malha GeoJSON multi-camada (distritos + bairros + setores rurais) em cache gravável ou static_data_dir
    let safe_id = territory_id.replace(['/', '\\', '.'], "");
    let db_dir = state
        .db_path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("data"))
        .to_path_buf();
    let cache_geo = db_dir.join("geojson-cache").join(format!("{safe_id}.geojson"));
    let p = state
        .static_data_dir
        .join("municipalities")
        .join(format!("{safe_id}.geojson"));

    for candidate in [&cache_geo, &p] {
        if let Ok(raw) = std::fs::read_to_string(candidate)
            && let Ok(v) = serde_json::from_str::<Value>(&raw)
            && (v.get("layers").is_some()
                || v.get("multilayer_checked").and_then(Value::as_bool) == Some(true))
        {
            return Ok(Json(v));
        }
    }

    // 1.5. Enriquecimento oficial sob demanda (distritos + setores rurais do IBGE GPKG)
    let enrich_disabled = capiba_store::env_file::get_env_var("CAPIBA_GEOJSON_ON_DEMAND_ENRICH")
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no" | "off"));
    if !enrich_disabled {
        let lock = geojson_enrich_lock(&safe_id);
        let _guard = lock.lock().await;
        let online = state.search.online_server_override != Some(false);
        let raw_cache_dir = db_dir.join("raw");
        if let Ok(Some(enriched)) = ensure_municipality_multilayer_geojson(
            &state.db_path,
            &state.static_data_dir,
            &raw_cache_dir,
            &territory_id,
            online,
        )
        .await
        {
            return Ok(Json(enriched));
        }
    }

    if let Ok(raw) = std::fs::read_to_string(&p)
        && let Ok(v) = serde_json::from_str::<Value>(&raw)
    {
        return Ok(Json(v));
    }

    // 2.5. Extrai o polígono oficial IBGE direto da malha estadual (data/static/states/br-{uf}.geojson)
    let tid_lookup = territory_id.clone();
    let state_geo_meta: Option<(String, String, String)> = run_db(&state, move |conn| {
        struct TerrGeoRow {
            name: String,
            ibge: Option<String>,
            parent_id: Option<String>,
            meta_raw: Option<String>,
        }
        let row: Option<TerrGeoRow> = conn
            .query_row(
                "SELECT name, ibge_code, parent_id, metadata_json
                 FROM territories WHERE id = ?1",
                [&tid_lookup],
                |r| {
                    Ok(TerrGeoRow {
                        name: r.get(0)?,
                        ibge: r.get(1)?,
                        parent_id: r.get(2)?,
                        meta_raw: r.get(3)?,
                    })
                },
            )
            .ok();
        if let Some(TerrGeoRow {
            name,
            ibge: Some(ibge),
            parent_id,
            meta_raw,
        }) = row
        {
            let uf = meta_raw
                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                .and_then(|v| v.get("uf").and_then(Value::as_str).map(str::to_uppercase))
                .or_else(|| {
                    parent_id
                        .as_deref()
                        .and_then(|p| p.strip_prefix("br-"))
                        .filter(|s| s.len() == 2)
                        .map(str::to_uppercase)
                });
            if let Some(u) = uf {
                return Ok(Some((u, ibge, name)));
            }
        }
        Ok(None)
    })
    .await?;

    if let Some((uf, ibge, name)) = state_geo_meta
        && let Some(v) = extract_municipality_geojson_from_state(
            &state.static_data_dir,
            &uf,
            &ibge,
            &territory_id,
            &name,
        )
    {
        return Ok(Json(v));
    }

    // 3. Fallback dinâmico a partir dos centroides cadastrados no SQLite
    let geo = run_db(&state, move |conn| {
        let children = list_territories(conn, Some("rpa_or_district"), Some(&territory_id))?;
        let items = if !children.is_empty() {
            children
        } else {
            let mut stmt = conn.prepare("SELECT * FROM territories WHERE id = ?1")?;
            let mut one = Vec::new();
            let found = stmt
                .query_map([&territory_id], |r| {
                    Ok((
                        r.get::<_, String>("id")?,
                        r.get::<_, String>("name")?,
                        r.get::<_, Option<f64>>("centroid_lat")?,
                        r.get::<_, Option<f64>>("centroid_lon")?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            for (id, name, lat, lon) in found {
                one.push(TerritoryOut {
                    id,
                    parent_id: None,
                    level: String::from("municipality"),
                    name,
                    ibge_code: None,
                    geometry_ref: None,
                    centroid_lat: lat,
                    centroid_lon: lon,
                    metadata: json!({}),
                });
            }
            one
        };

        if items.is_empty() {
            return Err(StoreError::NotFound(format!(
                "Território inexistente: {territory_id}"
            )));
        }

        let features: Vec<Value> = items
            .iter()
            .filter_map(|t| {
                let (lat, lon) = (t.centroid_lat?, t.centroid_lon?);
                let r = 0.04_f64;
                let ring: Vec<[f64; 2]> = [0.0_f64, 60.0, 120.0, 180.0, 240.0, 300.0, 0.0]
                    .into_iter()
                    .map(|deg| {
                        let rad = deg.to_radians();
                        [lon + r * rad.cos(), lat + r * rad.sin()]
                    })
                    .collect();
                Some(json!({
                    "type": "Feature",
                    "id": t.id,
                    "properties": {
                        "id": t.id,
                        "name": t.name,
                        "short_name": t.name,
                        "centroid_lat": lat,
                        "centroid_lon": lon,
                    },
                    "geometry": {
                        "type": "Polygon",
                        "coordinates": [ring],
                    }
                }))
            })
            .collect();
        Ok(json!({
            "type": "FeatureCollection",
            "name": territory_id,
            "features": features,
        }))
    })
    .await?;
    Ok(Json(geo))
}

pub async fn list_territories_handler(
    State(state): State<AppState>,
    Query(q): Query<TerritoryQuery>,
) -> ApiResult<Json<Vec<TerritoryOut>>> {
    let items = run_db(&state, move |conn| {
        if let Some(root_id) = q.root_id.as_deref().filter(|s| !s.trim().is_empty()) {
            list_territories_in_subtree(conn, root_id, q.level.as_deref())
        } else {
            list_territories(conn, q.level.as_deref(), q.parent_id.as_deref())
        }
    })
    .await?;
    Ok(Json(items))
}

pub async fn territory_dossier_handler(
    State(state): State<AppState>,
    AxumPath(territory_id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let out = run_db(&state, move |conn| {
        let dossier = get_territory_dossier(conn, &territory_id)?;
        let official_outcome_index = evaluate_official_outcome_index(conn, Some(&territory_id))?;
        let equivocation_certificates =
            list_equivocation_certificates(conn, None, None, Some(&territory_id))?;
        let mut val = serde_json::to_value(&dossier)?;
        if let Some(obj) = val.as_object_mut() {
            let blind_spot = official_outcome_index
                .as_ref()
                .and_then(|oi| oi.epistemic_blind_spot.clone());
            obj.insert(
                String::from("official_outcome_index"),
                serde_json::to_value(official_outcome_index)?,
            );
            obj.insert(
                String::from("epistemic_blind_spot"),
                serde_json::to_value(blind_spot)?,
            );
            obj.insert(
                String::from("equivocation_certificates"),
                serde_json::to_value(equivocation_certificates)?,
            );
        }
        Ok(val)
    })
    .await?;
    Ok(Json(out))
}

pub async fn territory_provenance_handler(
    State(state): State<AppState>,
    AxumPath(territory_id): AxumPath<String>,
) -> ApiResult<Json<TerritoryProvenanceReportOut>> {
    let report =
        run_db(&state, move |conn| get_territory_provenance(conn, &territory_id)).await?;
    Ok(Json(report))
}

pub async fn list_facilities_handler(
    State(state): State<AppState>,
    Query(q): Query<FacilityQuery>,
) -> ApiResult<Json<Vec<PublicFacilityOut>>> {
    let items = run_db(&state, move |conn| {
        list_facilities(
            conn,
            q.territory_id.as_deref(),
            q.facility_type.as_deref(),
            q.policy_domain_code.as_deref(),
        )
    })
    .await?;
    Ok(Json(items))
}

pub async fn list_authorities_handler(
    State(state): State<AppState>,
    Query(q): Query<AuthorityQuery>,
) -> ApiResult<Json<Vec<AuthorityUnitOut>>> {
    let items = run_db(&state, move |conn| {
        list_authorities(
            conn,
            q.branch.as_deref(),
            q.scope_level.as_deref(),
            q.unit_kind.as_deref(),
            q.territory_id.as_deref(),
        )
    })
    .await?;
    Ok(Json(items))
}

pub async fn list_community_orgs_handler(
    State(state): State<AppState>,
    Query(q): Query<CommunityOrgQuery>,
) -> ApiResult<Json<Vec<CommunityOrgOut>>> {
    let items = run_db(&state, move |conn| {
        list_community_orgs(conn, q.territory_id.as_deref(), q.verified_only)
    })
    .await?;
    Ok(Json(items))
}

/// Curadoria auditada do Eixo F: registra canal oficial (.gov.br / .leg.br / .mp.br / .jus.br /
/// .def.br / .tc.br) mediante organização comunitária verificada e grava prova no `audit_ledger`.
pub async fn register_official_channel_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(authority_id): AxumPath<String>,
    Json(body): Json<OfficialChannelReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let channel_type = body.channel_type.trim().to_lowercase();
    let channel_value = body.channel_value.trim().to_owned();
    if channel_type.is_empty() || channel_type.len() > 40 {
        return Err(ApiError(StoreError::BadRequest(String::from(
            "channel_type inválido (ex.: falabr, ouvidoria, email_oficial, esic).",
        ))));
    }
    if !capiba_etl::fase2::is_official_brazilian_domain(&channel_value) {
        return Err(ApiError(StoreError::BadRequest(String::from(
            "Domínio rejeitado pelo Eixo F: apenas canais oficiais terminados em .gov.br, .leg.br, .mp.br, .jus.br, .def.br ou .tc.br são aceitos.",
        ))));
    }

    let op_keys = state.operator_public_keys_hex.clone();
    let node_id = state.node_id.clone();
    let ed_seed = state.ed_signing_seed_bytes;
    let use_operator_only = !state.role.has_identity_db() && has_operator_headers(&headers);

    let register_channel_fn = move |id_conn_opt: Option<&capiba_store::db::Connection>,
                                    conn: &mut capiba_store::db::Connection|
          -> Result<Value, StoreError> {
        let nonce = header_str(&headers, "x-capiba-nonce");
        let msg = format!(
            "capiba:official-channel:v1|{authority_id}|{channel_type}|{channel_value}|{}",
            nonce.as_deref().unwrap_or("")
        );
        if let Some(id_conn) = id_conn_opt {
            authorize_operator_or_citizen(
                id_conn,
                conn,
                &headers,
                &op_keys,
                !op_keys.is_empty(),
                nonce.as_deref(),
                None,
                "official-channels",
                msg.as_bytes(),
            )?;
        } else if verify_operator_headers(
            conn,
            &headers,
            &op_keys,
            nonce.as_deref(),
            None,
            "official-channels",
            msg.as_bytes(),
        )?
        .is_none()
        {
            return Err(StoreError::Auth {
                status: 401,
                message: String::from("Assinatura de operador obrigatória neste papel de nó."),
            });
        }

        let org_status: Option<String> = conn
            .query_row(
                "SELECT verification_status FROM community_orgs WHERE id = ?1",
                [&body.community_org_id],
                |r| r.get(0),
            )
            .ok();
        if org_status.as_deref() != Some("verified") {
            return Err(StoreError::Auth {
                status: 403,
                message: String::from(
                    "Apenas organizações comunitárias verificadas podem registrar canais oficiais.",
                ),
            });
        }

        let current_raw: String = conn
            .query_row(
                "SELECT official_channels_json FROM authority_units WHERE id = ?1",
                [&authority_id],
                |r| r.get(0),
            )
            .map_err(|_| StoreError::NotFound(format!("Autoridade inexistente: {authority_id}")))?;

        let mut map = serde_json::from_str::<serde_json::Map<String, Value>>(&current_raw)
            .unwrap_or_default();
        let now = utc_now_iso();
        map.insert(channel_type.clone(), Value::String(channel_value.clone()));
        map.insert(String::from("dominio_validado"), Value::Bool(true));
        map.insert(
            String::from("verified_by_org"),
            Value::String(body.community_org_id.clone()),
        );
        map.insert(String::from("verified_at"), Value::String(now.clone()));
        let new_json = Value::Object(map).to_string();

        let tx = conn.transaction()?;
        tx.execute(
            "UPDATE authority_units SET official_channels_json = ?1 WHERE id = ?2",
            rusqlite::params![new_json, authority_id],
        )?;

        let primary_terr: Option<String> = tx
            .query_row(
                "SELECT territory_id FROM authority_territories WHERE authority_unit_id = ?1 LIMIT 1",
                [&authority_id],
                |r| r.get(0),
            )
            .ok();
        if let Some(ref tid) = primary_terr {
            upsert_data_provenance(
                &tx,
                tid,
                "F",
                "canais_institucionais_verificados",
                "Canais Oficiais Validados (.gov.br / .leg.br / .mp.br / .jus.br)",
                "ingested",
                Some(2026),
                1,
                Some(&channel_value),
                None,
                &format!(
                    "Canal '{channel_type}' validado para {authority_id} por {}.",
                    body.community_org_id
                ),
                &now,
            )?;
        }

        let entry = append_event(
            &tx,
            "official_channel_verified",
            &authority_id,
            &json!({
                "authority_unit_id": authority_id,
                "channel_type": channel_type,
                "channel_value": channel_value,
                "verified_by_org": body.community_org_id,
                "justification": body.justification,
            }),
            Some(&now),
        )?;
        tx.commit()?;

        let _ = emit_outbox_event(
            conn,
            &node_id,
            &ed_seed,
            "authority_official_channel_registered",
            &authority_id,
            &format!("{authority_id}:{channel_type}"),
            &json!({
                "authority_unit_id": authority_id,
                "channel_type": channel_type,
                "channel_value": channel_value,
                "community_org_id": body.community_org_id,
                "verified_at": now,
            }),
            false,
        )?;

        Ok(json!({
            "authority_unit_id": authority_id,
            "official_channels": serde_json::from_str::<Value>(&new_json).unwrap_or_else(|_| json!({})),
            "ledger_seq": entry.seq,
            "entry_hash": entry.entry_hash,
        }))
    };

    let out = if use_operator_only {
        run_db(&state, move |conn| register_channel_fn(None, conn)).await?
    } else {
        run_dual_db(&state, move |id_conn, conn| {
            register_channel_fn(Some(id_conn), conn)
        })
        .await?
    };

    Ok((StatusCode::CREATED, Json(out)))
}

pub async fn community_org_rehab_handler(
    State(state): State<AppState>,
    AxumPath(org_id): AxumPath<String>,
) -> ApiResult<Json<OscRehabStateOut>> {
    let rehab = state.oltp.get_osc_rehab_state(&org_id).await?;
    Ok(Json(rehab))
}
