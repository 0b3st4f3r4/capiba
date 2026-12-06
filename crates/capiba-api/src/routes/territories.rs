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
use capiba_core::sha256::sha256_hex;
use capiba_etl::brazil::{
    ActivateMunicipalityInput, ActivateMunicipalityReport, BRAZIL_STATES, activate_municipality_db,
    extract_municipality_geojson_from_state, sync_ibge_national_catalog_db,
};
use capiba_etl::fase2::ensure_municipality_multilayer_geojson_db;
use capiba_store::error::StoreError;
use capiba_store::ports::RegisterOfficialChannelInput;
use capiba_store::pqc::verify_ed25519_strict_hex;
use capiba_store::reputation_repo::{MunicipalityComparisonItem, StateOverviewOut};
use capiba_store::territory_repo::{
    AuthorityUnitOut, CatalogMunicipalityOut, CommunityOrgOut, MunicipalitySummaryOut,
    OscRehabStateOut, PublicFacilityOut, TerritoryOut, TerritoryProvenanceReportOut,
};
use chrono::{Duration as ChronoDuration, Utc};
use serde_json::{Value, json};

use crate::dto::{
    ActivateMunicipalityReq, AuthorityQuery, CommunityOrgQuery, CompareMunicipalitiesQuery,
    FacilityQuery, MunicipalitySearchQuery, OfficialChannelReq, TerritoryQuery,
    VoteOscQuarantineReq, VoteOscRehabReq,
};
use crate::error::{ApiError, ApiResult};
use crate::security::{
    authorize_operator_or_citizen_async, has_operator_headers, header_str,
    verify_operator_headers_async,
};
use crate::state::{AppState, extract_session_token, require_citizen_async};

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
    let mut items = state.oltp.get_states_overview().await?;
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
                    avg_ideb_finais: None,
                    avg_renda_per_capita_brl: None,
                    ideb_iniciais_summary: None,
                    ideb_finais_summary: None,
                    renda_per_capita_summary: None,
                    ingested_sources: 0,
                    entity_omissions_verified: 0,
                    measured_zero_sources: 0,
                    inapplicable_sources: 0,
                    pending_connectors: 0,
                    unavailable_sources: 0,
                    data_status_label: String::from("Não ingerido"),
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
    let items = state.oltp.list_active_municipalities().await?;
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
    let items = state.oltp.compare_municipalities(&ids).await?;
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
        let nonce = header_str(&headers, "x-capiba-nonce");
        let msg = format!("capiba:sync-catalog:v1|{}", nonce.as_deref().unwrap_or(""));
        authorize_operator_or_citizen_async(
            &state,
            &headers,
            !state.operator_public_keys_hex.is_empty(),
            nonce.as_deref(),
            None,
            "sync-catalog",
            msg.as_bytes(),
        )
        .await?;

        let existing = state.oltp.count_municipalities_catalog().await?;
        if existing < 5_500 {
            let sql_db = state.civic_sql_db()?;
            let _ = sync_ibge_national_catalog_db(&sql_db, true).await;
        }
    }
    let items = state
        .oltp
        .search_municipalities_catalog(q.q.as_deref(), q.uf.as_deref(), limit)
        .await?;
    Ok(Json(items))
}

pub async fn activate_municipality_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ActivateMunicipalityReq>,
) -> ApiResult<(StatusCode, Json<ActivateMunicipalityReport>)> {
    let ibge_str = body.ibge_code.as_deref().unwrap_or("").to_owned();
    let name_str = body.name.as_deref().unwrap_or("").to_owned();
    let uf_str = body.uf.as_deref().unwrap_or("").to_owned();
    let use_operator_only = !state.role.has_identity_db() && has_operator_headers(&headers);
    let nonce = header_str(&headers, "x-capiba-nonce");
    let msg = format!(
        "capiba:activate:v1|{ibge_str}|{name_str}|{uf_str}|{}",
        nonce.as_deref().unwrap_or("")
    );
    if use_operator_only {
        if verify_operator_headers_async(
            &state,
            &headers,
            nonce.as_deref(),
            None,
            "activate-municipality",
            msg.as_bytes(),
        )
        .await?
        .is_none()
        {
            return Err(ApiError(StoreError::Auth {
                status: 401,
                message: String::from("Assinatura de operador obrigatória neste papel de nó."),
            }));
        }
    } else {
        authorize_operator_or_citizen_async(
            &state,
            &headers,
            !state.operator_public_keys_hex.is_empty(),
            nonce.as_deref(),
            None,
            "activate-municipality",
            msg.as_bytes(),
        )
        .await?;
    }

    let sql_db = state.civic_sql_db()?;
    let report = activate_municipality_db(
        &sql_db,
        &state.static_data_dir,
        &ActivateMunicipalityInput {
            ibge_code: body.ibge_code,
            name: body.name,
            uf: body.uf,
            online: body.online,
        },
    )
    .await?;
    let _ = state
        .oltp
        .sync_notifications_for_territory(Some(&report.territory_id))
        .await;
    if !report.already_active {
        let parent_id = format!("br-{}", report.uf.to_ascii_lowercase());
        let outbox_ctx = state.outbox_ctx();
        let _ = state
            .oltp
            .emit_outbox_event(
                &outbox_ctx,
                "municipality_activated",
                &report.territory_id,
                &report.territory_id,
                &json!({
                    "territory_id": report.territory_id,
                    "name": report.name,
                    "uf": report.uf,
                    "parent_id": parent_id,
                    "ibge_code": report.ibge_code,
                }),
                false,
            )
            .await;
    }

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
        if let Ok(sql_db) = state.civic_sql_db()
            && let Ok(Some(enriched)) = ensure_municipality_multilayer_geojson_db(
                &sql_db,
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
    let territory_opt = state.oltp.get_territory_by_id(&territory_id).await?;
    let state_geo_meta: Option<(String, String, String)> = territory_opt.as_ref().and_then(|t| {
        let ibge = t.ibge_code.as_ref()?;
        let uf = t
            .metadata
            .get("uf")
            .and_then(Value::as_str)
            .map(str::to_uppercase)
            .or_else(|| {
                t.parent_id
                    .as_deref()
                    .and_then(|p| p.strip_prefix("br-"))
                    .filter(|s| s.len() == 2)
                    .map(str::to_uppercase)
            })?;
        Some((uf, ibge.clone(), t.name.clone()))
    });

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

    // 3. Fallback dinâmico a partir dos centroides cadastrados na porta OLTP
    let children = state
        .oltp
        .list_territories(Some("rpa_or_district"), Some(&territory_id))
        .await?;
    let items = if !children.is_empty() {
        children
    } else if let Some(t) = territory_opt {
        vec![t]
    } else {
        return Err(ApiError(StoreError::NotFound(format!(
            "Território inexistente: {territory_id}"
        ))));
    };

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
    Ok(Json(json!({
        "type": "FeatureCollection",
        "name": territory_id,
        "features": features,
    })))
}

pub async fn list_territories_handler(
    State(state): State<AppState>,
    Query(q): Query<TerritoryQuery>,
) -> ApiResult<Json<Vec<TerritoryOut>>> {
    let items = if let Some(root_id) = q.root_id.as_deref().filter(|s| !s.trim().is_empty()) {
        state
            .oltp
            .list_territories_in_subtree(root_id, q.level.as_deref())
            .await?
    } else {
        state
            .oltp
            .list_territories(q.level.as_deref(), q.parent_id.as_deref())
            .await?
    };
    Ok(Json(items))
}

pub async fn territory_dossier_handler(
    State(state): State<AppState>,
    AxumPath(territory_id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let dossier = state.oltp.get_territory_dossier(&territory_id).await?;
    let official_outcome_index = state
        .oltp
        .evaluate_official_outcome_index(Some(&territory_id))
        .await?;
    let equivocation_certificates = state
        .oltp
        .list_equivocation_certificates(None, None, Some(&territory_id))
        .await?;
    let mut val = serde_json::to_value(&dossier).map_err(StoreError::from)?;
    if let Some(obj) = val.as_object_mut() {
        let blind_spot = official_outcome_index
            .as_ref()
            .and_then(|oi| oi.epistemic_blind_spot.clone());
        obj.insert(
            String::from("official_outcome_index"),
            serde_json::to_value(official_outcome_index).map_err(StoreError::from)?,
        );
        obj.insert(
            String::from("epistemic_blind_spot"),
            serde_json::to_value(blind_spot).map_err(StoreError::from)?,
        );
        obj.insert(
            String::from("equivocation_certificates"),
            serde_json::to_value(equivocation_certificates).map_err(StoreError::from)?,
        );
    }
    Ok(Json(val))
}

pub async fn territory_provenance_handler(
    State(state): State<AppState>,
    AxumPath(territory_id): AxumPath<String>,
) -> ApiResult<Json<TerritoryProvenanceReportOut>> {
    let report = state.oltp.get_provenance(&territory_id).await?;
    Ok(Json(report))
}

pub async fn list_facilities_handler(
    State(state): State<AppState>,
    Query(q): Query<FacilityQuery>,
) -> ApiResult<Json<Vec<PublicFacilityOut>>> {
    let items = state
        .oltp
        .list_facilities(
            q.territory_id.as_deref(),
            q.facility_type.as_deref(),
            q.policy_domain_code.as_deref(),
        )
        .await?;
    Ok(Json(items))
}

pub async fn list_authorities_handler(
    State(state): State<AppState>,
    Query(q): Query<AuthorityQuery>,
) -> ApiResult<Json<Vec<AuthorityUnitOut>>> {
    let items = state
        .oltp
        .list_authorities(
            q.branch.as_deref(),
            q.scope_level.as_deref(),
            q.unit_kind.as_deref(),
            q.territory_id.as_deref(),
        )
        .await?;
    Ok(Json(items))
}

pub async fn list_community_orgs_handler(
    State(state): State<AppState>,
    Query(q): Query<CommunityOrgQuery>,
) -> ApiResult<Json<Vec<CommunityOrgOut>>> {
    let items = state
        .oltp
        .list_community_orgs(q.territory_id.as_deref(), q.verified_only)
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

    let use_operator_only = !state.role.has_identity_db() && has_operator_headers(&headers);
    let nonce = header_str(&headers, "x-capiba-nonce");
    let msg = format!(
        "capiba:official-channel:v1|{authority_id}|{channel_type}|{channel_value}|{}",
        nonce.as_deref().unwrap_or("")
    );
    if use_operator_only {
        if verify_operator_headers_async(
            &state,
            &headers,
            nonce.as_deref(),
            None,
            "official-channels",
            msg.as_bytes(),
        )
        .await?
        .is_none()
        {
            return Err(ApiError(StoreError::Auth {
                status: 401,
                message: String::from("Assinatura de operador obrigatória neste papel de nó."),
            }));
        }
    } else {
        authorize_operator_or_citizen_async(
            &state,
            &headers,
            !state.operator_public_keys_hex.is_empty(),
            nonce.as_deref(),
            None,
            "official-channels",
            msg.as_bytes(),
        )
        .await?;
    }

    let outbox_ctx = state.outbox_ctx();
    let registered = state
        .oltp
        .register_official_channel(
            &RegisterOfficialChannelInput {
                authority_id,
                channel_type,
                channel_value,
                community_org_id: body.community_org_id,
                justification: body.justification,
            },
            Some(&outbox_ctx),
        )
        .await?;
    let out = serde_json::to_value(registered).map_err(StoreError::from)?;
    Ok((StatusCode::CREATED, Json(out)))
}

pub async fn community_org_rehab_handler(
    State(state): State<AppState>,
    AxumPath(org_id): AxumPath<String>,
) -> ApiResult<Json<OscRehabStateOut>> {
    let rehab = state.oltp.get_osc_rehab_state(&org_id).await?;
    Ok(Json(rehab))
}

fn extract_org_pubkeys(org: &CommunityOrgOut) -> Vec<String> {
    let mut keys = Vec::new();
    let mut push_if_hex64 = |raw: &str| {
        let clean = raw.trim().to_ascii_lowercase();
        if clean.len() == 64 && clean.chars().all(|c| c.is_ascii_hexdigit()) && !keys.contains(&clean)
        {
            keys.push(clean);
        }
    };
    if let Some(ref pem) = org.public_key_pem {
        push_if_hex64(pem);
    }
    for field in [
        "public_key_hex",
        "ed25519_public_key_hex",
        "ed25519_pubkey_hex",
        "public_key_pem",
    ] {
        if let Some(s) = org.contact_public.get(field).and_then(Value::as_str) {
            push_if_hex64(s);
        }
    }
    keys
}

async fn authorize_osc_governance_vote(
    state: &AppState,
    headers: &HeaderMap,
    org_id: &str,
    voter_org_id: &str,
    nonce: Option<&str>,
    sig_hex: Option<&str>,
    action: &str,
) -> ApiResult<Option<String>> {
    if voter_org_id.is_empty() {
        return Err(ApiError(StoreError::BadRequest(String::from(
            "voter_org_id é obrigatório.",
        ))));
    }
    if voter_org_id == org_id {
        return Err(ApiError(StoreError::BadRequest(String::from(
            "Auto-votação na mesma OSC é proibida.",
        ))));
    }
    let eff_nonce = nonce
        .map(str::to_owned)
        .or_else(|| header_str(headers, "x-capiba-nonce"));
    let msg = format!(
        "capiba:{action}:v1|{org_id}|{voter_org_id}|{}",
        eff_nonce.as_deref().unwrap_or("")
    );
    if verify_operator_headers_async(
        state,
        headers,
        eff_nonce.as_deref(),
        sig_hex,
        action,
        msg.as_bytes(),
    )
    .await?
    .is_some()
    {
        return Ok(None);
    }

    if let Some(org_pk_raw) =
        header_str(headers, "x-capiba-org-pubkey").or_else(|| header_str(headers, "x-capiba-pubkey"))
    {
        let pk_norm = org_pk_raw.trim().to_ascii_lowercase();
        let verified_orgs = state.oltp.list_community_orgs(None, true).await?;
        let voter_org = verified_orgs
            .iter()
            .find(|o| o.id == voter_org_id)
            .ok_or_else(|| {
                ApiError(StoreError::Auth {
                    status: 403,
                    message: format!(
                        "Organização votante '{voter_org_id}' não está ativa/verificada para votação OSC."
                    ),
                })
            })?;
        let registered = extract_org_pubkeys(voter_org);
        if !registered.iter().any(|k| k == &pk_norm) {
            return Err(ApiError(StoreError::Auth {
                status: 403,
                message: format!(
                    "Chave pública informada não corresponde à chave Ed25519 registrada da OSC '{voter_org_id}'."
                ),
            }));
        }
        let nonce_val = eff_nonce
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ApiError(StoreError::Auth {
                    status: 401,
                    message: String::from(
                        "Nonce obrigatório (x-capiba-nonce) para votação assinada por OSC.",
                    ),
                })
            })?;
        let eff_sig = sig_hex
            .map(str::to_owned)
            .or_else(|| header_str(headers, "x-capiba-org-signature"))
            .or_else(|| header_str(headers, "x-capiba-signature"));
        let sig_val = eff_sig
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ApiError(StoreError::Auth {
                    status: 401,
                    message: String::from("Assinatura Ed25519 da OSC votante ausente."),
                })
            })?;
        if !verify_ed25519_strict_hex(&pk_norm, msg.as_bytes(), sig_val) {
            return Err(ApiError(StoreError::Auth {
                status: 401,
                message: String::from("Assinatura Ed25519 da OSC votante inválida."),
            }));
        }
        let cap_id = sha256_hex(
            format!("osc-gov|{action}|{org_id}|{voter_org_id}|{pk_norm}|{nonce_val}").as_bytes(),
        );
        let expires_at = (Utc::now() + ChronoDuration::hours(24)).to_rfc3339();
        let outbox_ctx = state.outbox_ctx();
        if !state
            .oltp
            .consume_capability(&cap_id, &expires_at, Some(&outbox_ctx))
            .await?
        {
            return Err(ApiError(StoreError::Auth {
                status: 401,
                message: String::from("Nonce de voto OSC já utilizado (replay bloqueado)."),
            }));
        }
        return Ok(None);
    }

    if !state.role.has_identity_db() {
        return Err(ApiError(StoreError::Auth {
            status: 401,
            message: String::from(
                "Assinatura Ed25519 de operador ou da OSC votante obrigatória neste papel de nó.",
            ),
        }));
    }
    let token = extract_session_token(headers);
    let _citizen = require_citizen_async(state, token.as_deref()).await?;
    Err(ApiError(StoreError::Auth {
        status: 403,
        message: String::from(
            "Sessão cidadã avulsa não pode votar em nome de uma OSC; exige assinatura Ed25519 registrada da OSC votante ou de operador autorizado.",
        ),
    }))
}

pub async fn community_org_quarantine_vote_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(org_id): AxumPath<String>,
    Json(body): Json<VoteOscQuarantineReq>,
) -> ApiResult<Json<OscRehabStateOut>> {
    let oid = org_id.trim().to_owned();
    let vid = body.voter_org_id.trim().to_owned();
    let digest = body.fraud_digest_hex.trim().to_ascii_lowercase();
    if digest.len() != 64 || !digest.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ApiError(StoreError::BadRequest(String::from(
            "fraud_digest_hex deve conter 64 caracteres hexadecimais (SHA-256).",
        ))));
    }
    let action_nullifier = authorize_osc_governance_vote(
        &state,
        &headers,
        &oid,
        &vid,
        body.nonce.as_deref(),
        body.signature_hex.as_deref(),
        "osc-quarantine",
    )
    .await?;
    let rehab = state
        .oltp
        .vote_osc_quarantine(&oid, &vid, &digest, action_nullifier.as_deref())
        .await?;
    Ok(Json(rehab))
}

pub async fn community_org_rehab_vote_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(org_id): AxumPath<String>,
    Json(body): Json<VoteOscRehabReq>,
) -> ApiResult<Json<OscRehabStateOut>> {
    let oid = org_id.trim().to_owned();
    let vid = body.voter_org_id.trim().to_owned();
    let action_nullifier = authorize_osc_governance_vote(
        &state,
        &headers,
        &oid,
        &vid,
        body.nonce.as_deref(),
        body.signature_hex.as_deref(),
        "osc-rehab",
    )
    .await?;
    let cur = state.oltp.get_osc_rehab_state(&oid).await?;
    let server_vigil_ticks = if cur.phase == "pharmacovigilance" {
        let tick_secs = std::env::var("CAPIBA_OSC_VIGIL_TICK_SECS")
            .ok()
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(86_400);
        cur.pharmacovigilance_entered_at
            .as_deref()
            .and_then(|raw| chrono::DateTime::parse_from_rfc3339(raw).ok())
            .map(|entered| {
                let elapsed = (chrono::Utc::now().timestamp() - entered.timestamp()).max(0);
                (elapsed / tick_secs) as u64
            })
            .unwrap_or(0)
    } else {
        0
    };
    let _client_vigil_ticks_ignored = body.vigil_ticks;
    let rehab = state
        .oltp
        .vote_osc_rehab_advance(&oid, &vid, server_vigil_ticks, action_nullifier.as_deref())
        .await?;
    Ok(Json(rehab))
}
