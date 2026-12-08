#![forbid(unsafe_code)]

//! Territorial and institutional routes: 27 UFs, 5,570 IBGE municipalities, on-demand activation,
//! inter-municipal comparison, territorial dossier, 6-axis provenance, GeoJSON,
//! public facilities, authorities, official channels (.gov.br), and community organizations.

use std::path::Path;

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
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
use ed25519_dalek::VerifyingKey;
use serde::Deserialize;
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
                    avg_ideb_early_years: None,
                    avg_ideb_late_years: None,
                    avg_per_capita_income_brl: None,
                    ideb_early_years_summary: None,
                    ideb_late_years_summary: None,
                    per_capita_income_summary: None,
                    gini_summary: None,
                    sanitation_summary: None,
                    infant_mortality_summary: None,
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

pub async fn territory_geojson_handler(
    State(state): State<AppState>,
    AxumPath(territory_id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    // 1. Multi-layer GeoJSON mesh (districts + neighborhoods + rural sectors) in writable cache or static_data_dir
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

    // 1.5. On-demand official enrichment (districts + rural sectors from IBGE GPKG)
    let enrich_disabled = !state.runtime_flags.geojson_on_demand_enrich;
    if !enrich_disabled {
        let lock = state.geojson_enrich_locks.lock_for(&safe_id);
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

    // 2.5. Extract official IBGE polygon directly from state mesh (data/static/states/br-{uf}.geojson)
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

    // 3. Dynamic fallback from centroids registered in the OLTP port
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

#[derive(Deserialize, Default)]
pub struct TerritoryDossierQuery {
    #[serde(default)]
    pub include_anomalies: bool,
}

pub async fn territory_dossier_handler(
    State(state): State<AppState>,
    AxumPath(territory_id): AxumPath<String>,
    Query(q): Query<TerritoryDossierQuery>,
) -> ApiResult<Json<Value>> {
    let mut dossier = state.oltp.get_territory_dossier(&territory_id).await?;
    if q.include_anomalies && dossier.flagged_anomaly_count > 0 {
        let (all_signals, _) = state
            .oltp
            .list_signals_page(Some(&territory_id), None, None, None, 50, 0)
            .await?;
        dossier.signals = all_signals;
    }
    let official_outcome_index = state
        .oltp
        .evaluate_official_outcome_index(Some(&territory_id))
        .await?;
    let equivocation_certificates = state
        .oltp
        .list_equivocation_certificates(None, None, Some(&territory_id))
        .await?;

    let pop_from_ind = dossier
        .indicators
        .iter()
        .find(|i| i.metric_key == "populacao_total" && !i.municipal_fallback)
        .or_else(|| dossier.indicators.iter().find(|i| i.metric_key == "populacao_total"))
        .map(|i| (i.metric_value.round() as i64).max(0));
    let pop_opt = if pop_from_ind.is_some() {
        pop_from_ind
    } else if let Ok(db) = state.civic_sql_db() {
        db.query_opt(
            "SELECT metric_value_x10000 FROM territory_indicators
             WHERE territory_id = ?1 AND metric_key = 'populacao_total'
             ORDER BY reference_year DESC LIMIT 1",
            &[capiba_store::sql_db::SqlParam::from(territory_id.as_str())],
        )
        .ok()
        .flatten()
        .and_then(|r| r.get_i64(0).ok())
        .map(|v| (v / 10_000).max(0))
    } else {
        None
    };

    let sig_count = i64::try_from(dossier.signals.len()).unwrap_or(i64::MAX);
    let small_pop = pop_opt.is_some_and(|p| p < capiba_core::privacy::MIN_SMALL_CELL_POP);
    let small_cell_suppressed = !dossier.signals.is_empty()
        && capiba_core::privacy::requires_small_cell_suppression(pop_opt, sig_count);
    let digital_coercion_shadow_flag = small_pop || dossier.signals.is_empty();

    let mut val = serde_json::to_value(&dossier).map_err(StoreError::from)?;
    if let Some(obj) = val.as_object_mut() {
        if small_cell_suppressed
            && (small_pop || sig_count < capiba_core::privacy::MIN_SIGNAL_DISCLOSURE_K)
            && let Some(arr) = obj.get_mut("signals").and_then(Value::as_array_mut)
        {
            for item in arr {
                if let Some(sig_obj) = item.as_object_mut() {
                    sig_obj.insert(
                        String::from("summary"),
                        Value::String(String::from(
                            "[Proteção pequeno-N (<5 mil hab ou k<5): síntese suprimida da vitrine pública; encaminhada à fila protegida S1/S2+S3*]",
                        )),
                    );
                    sig_obj.insert(String::from("facility_id"), Value::Null);
                    sig_obj.insert(String::from("facility_name"), Value::Null);
                    sig_obj.insert(String::from("small_cell_suppressed"), Value::Bool(true));
                }
            }
        }
        let blind_spot = official_outcome_index
            .as_ref()
            .and_then(|oi| oi.epistemic_blind_spot.clone());
        let outcome_available = official_outcome_index.is_some();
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
        obj.insert(
            String::from("small_cell_suppressed"),
            Value::Bool(small_cell_suppressed),
        );
        obj.insert(
            String::from("digital_coercion_shadow_flag"),
            Value::Bool(digital_coercion_shadow_flag),
        );
        obj.insert(
            String::from("contextual_evidence_pack"),
            json!({
                "territory_id": territory_id,
                "population_estimate": pop_opt,
                "official_outcome_available": outcome_available,
                "small_cell_protection_active": small_cell_suppressed,
                "excluded_attribution": ["emenda_pix", "fungible_pool"],
                "note": "Contexto fiscal/estrutural local sem atribuição direta de Emenda Pix ou fonte fungível.",
            }),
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

/// Axis F audited curation: registers official channel (.gov.br / .leg.br / .mp.br / .jus.br /
/// .def.br / .tc.br) via verified community organization and records proof in `audit_ledger`.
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

/// Decodes an Ed25519 public key from hex (64 chars) or SubjectPublicKeyInfo PEM (RFC 8410).
fn parse_ed25519_pubkey_material(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        let clean = trimmed.to_ascii_lowercase();
        let bytes = hex::decode(&clean).ok()?;
        let arr: [u8; 32] = bytes.try_into().ok()?;
        VerifyingKey::from_bytes(&arr).ok()?;
        return Some(clean);
    }
    if trimmed.contains("BEGIN PUBLIC KEY") {
        let b64: String = trimmed
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with("-----"))
            .collect();
        let der = BASE64_STANDARD.decode(b64.as_bytes()).ok()?;
        const ED25519_SPKI_PREFIX: [u8; 12] = [
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        let raw_pk: [u8; 32] = if der.len() == 44 && der.starts_with(&ED25519_SPKI_PREFIX) {
            der[12..44].try_into().ok()?
        } else if der.len() == 32 {
            der.try_into().ok()?
        } else {
            return None;
        };
        VerifyingKey::from_bytes(&raw_pk).ok()?;
        return Some(hex::encode(raw_pk));
    }
    None
}

fn extract_org_pubkeys(org: &CommunityOrgOut) -> Vec<String> {
    let mut keys = Vec::new();
    let mut push_key = |raw: &str| {
        if let Some(clean) = parse_ed25519_pubkey_material(raw)
            && !keys.contains(&clean)
        {
            keys.push(clean);
        }
    };
    if let Some(ref pem) = org.public_key_pem {
        push_key(pem);
    }
    for field in [
        "public_key_hex",
        "ed25519_public_key_hex",
        "ed25519_pubkey_hex",
        "public_key_pem",
    ] {
        if let Some(s) = org.contact_public.get(field).and_then(Value::as_str) {
            push_key(s);
        }
    }
    keys
}

#[allow(clippy::too_many_arguments)]
async fn authorize_osc_governance_vote(
    state: &AppState,
    headers: &HeaderMap,
    org_id: &str,
    voter_org_id: &str,
    nonce: Option<&str>,
    sig_hex: Option<&str>,
    action: &str,
    payload_digest: Option<&str>,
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
    let nonce_clean = eff_nonce.as_deref().unwrap_or("");
    let bound_msg = format!(
        "capiba:{action}:v2|{org_id}|{voter_org_id}|{}|{nonce_clean}",
        payload_digest.unwrap_or("")
    );
    let legacy_msg = format!("capiba:{action}:v1|{org_id}|{voter_org_id}|{nonce_clean}");
    let strict_v2 = header_str(headers, "x-capiba-sig-version")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("v2"));

    if verify_operator_headers_async(
        state,
        headers,
        eff_nonce.as_deref(),
        sig_hex,
        action,
        bound_msg.as_bytes(),
    )
    .await?
    .is_some()
    {
        return Ok(None);
    }
    if !strict_v2
        && verify_operator_headers_async(
            state,
            headers,
            eff_nonce.as_deref(),
            sig_hex,
            action,
            legacy_msg.as_bytes(),
        )
        .await?
        .is_some()
    {
        return Ok(None);
    }

    if let Some(org_pk_raw) =
        header_str(headers, "x-capiba-org-pubkey").or_else(|| header_str(headers, "x-capiba-pubkey"))
    {
        let pk_norm = parse_ed25519_pubkey_material(&org_pk_raw).ok_or_else(|| {
            ApiError(StoreError::Auth {
                status: 401,
                message: String::from(
                    "Chave pública Ed25519 da OSC votante inválida (esperado hex 64 chars ou PEM SPKI).",
                ),
            })
        })?;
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
        if registered.is_empty() {
            return Err(ApiError(StoreError::Auth {
                status: 403,
                message: format!(
                    "OSC votante '{voter_org_id}' não possui chave pública Ed25519 registrada para votação de governança."
                ),
            }));
        }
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
        let sig_valid = verify_ed25519_strict_hex(&pk_norm, bound_msg.as_bytes(), sig_val)
            || (!strict_v2
                && verify_ed25519_strict_hex(&pk_norm, legacy_msg.as_bytes(), sig_val));
        if !sig_valid {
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
        Some(&digest),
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
        None,
    )
    .await?;
    let cur = state.oltp.get_osc_rehab_state(&oid).await?;
    let server_vigil_ticks = if cur.phase == "pharmacovigilance" {
        let tick_secs = state.runtime_flags.osc_vigil_tick_secs.max(1);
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use ed25519_dalek::{Signer as _, SigningKey};
    use std::path::PathBuf;

    fn make_territories_test_state(tag: &str) -> (AppState, PathBuf) {
        let tmp = std::env::temp_dir().join(format!(
            "capiba_terr_route_test_{tag}_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");
        let state = AppState::new_with_paths(
            tmp.join("pub.db"),
            tmp.join("id.db"),
            tmp.join("custody.redb"),
            tmp.join("static"),
            web_dir,
            String::from("test-salt"),
            String::from("test-pepper"),
            "test-seed-territories-unit",
        )
        .expect("AppState");
        (state, tmp)
    }

    fn encode_ed25519_spki_pem(vk_bytes: &[u8; 32]) -> String {
        const PREFIX: [u8; 12] = [
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        let mut der = Vec::with_capacity(44);
        der.extend_from_slice(&PREFIX);
        der.extend_from_slice(vk_bytes);
        let b64 = BASE64_STANDARD.encode(&der);
        format!("-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----")
    }

    #[test]
    fn extract_org_pubkeys_parses_ed25519_spki_pem_and_rejects_malformed() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk_bytes = sk.verifying_key().to_bytes();
        let pem = encode_ed25519_spki_pem(&pk_bytes);
        let org = CommunityOrgOut {
            id: String::from("org-pem"),
            name: String::from("OSC PEM"),
            territory_id: String::from("recife"),
            org_type: String::from("associacao_comunitaria"),
            verification_status: String::from("verified"),
            public_key_pem: Some(pem),
            contact_public: json!({}),
            created_at: String::from("2026-01-01T00:00:00Z"),
        };
        let keys = extract_org_pubkeys(&org);
        assert_eq!(keys, vec![hex::encode(pk_bytes)]);

        let bad_org = CommunityOrgOut {
            public_key_pem: Some(String::from("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----")),
            ..org
        };
        assert!(extract_org_pubkeys(&bad_org).is_empty());
    }

    #[tokio::test]
    async fn authorize_osc_vote_enforces_pem_key_registration_and_v2_payload_binding() {
        let (state, tmp) = make_territories_test_state("osc_pem_v2");
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let pk_bytes = sk.verifying_key().to_bytes();
        let pk_hex = hex::encode(pk_bytes);
        let pem = encode_ed25519_spki_pem(&pk_bytes);

        {
            let conn = capiba_store::db::open_connection(&state.db_path).expect("open db");
            conn.execute_batch(
                "INSERT INTO territories (id, parent_id, level, name, created_at) VALUES
                    ('recife', NULL, 'municipality', 'Recife', '2026-01-01T00:00:00Z');
                 INSERT INTO community_orgs (id, name, territory_id, org_type, verification_status, public_key_pem, contact_public_json, created_at) VALUES
                    ('org-target', 'OSC Alvo', 'recife', 'associacao_comunitaria', 'verified', NULL, '{}', '2026-01-01T00:00:00Z'),
                    ('org-nokey', 'OSC Sem Chave', 'recife', 'associacao_comunitaria', 'verified', NULL, '{}', '2026-01-01T00:00:00Z');",
            )
            .expect("seed orgs");
            conn.execute(
                "INSERT INTO community_orgs (id, name, territory_id, org_type, verification_status, public_key_pem, contact_public_json, created_at)
                 VALUES ('org-pem', 'OSC PEM', 'recife', 'associacao_comunitaria', 'verified', ?1, '{}', '2026-01-01T00:00:00Z')",
                rusqlite::params![pem],
            )
            .expect("seed org pem");
        }

        // 1. OSC without registered key gets explicit 403 error
        let mut h_nokey = HeaderMap::new();
        h_nokey.insert("x-capiba-pubkey", HeaderValue::from_str(&pk_hex).unwrap());
        h_nokey.insert("x-capiba-nonce", HeaderValue::from_static("n-1"));
        h_nokey.insert("x-capiba-signature", HeaderValue::from_static("00"));
        let err_nokey = authorize_osc_governance_vote(
            &state,
            &h_nokey,
            "org-target",
            "org-nokey",
            Some("n-1"),
            None,
            "osc-quarantine",
            Some(&"aa".repeat(32)),
        )
        .await
        .map_err(|e| e.0)
        .expect_err("osc without key must fail");
        assert!(err_nokey.to_string().contains("não possui chave pública Ed25519 registrada"));

        // 2. PEM-registered OSC signing v2 payload-bound digest passes for matching digest,
        //    and rejects tampered fraud_digest_hex!
        let digest_a = "aa".repeat(32);
        let digest_b = "bb".repeat(32);
        let msg_v2 = format!("capiba:osc-quarantine:v2|org-target|org-pem|{digest_a}|n-v2");
        let sig_v2 = hex::encode(sk.sign(msg_v2.as_bytes()).to_bytes());
        let mut h_v2 = HeaderMap::new();
        h_v2.insert("x-capiba-pubkey", HeaderValue::from_str(&pk_hex).unwrap());
        h_v2.insert("x-capiba-nonce", HeaderValue::from_static("n-v2"));
        h_v2.insert("x-capiba-signature", HeaderValue::from_str(&sig_v2).unwrap());
        h_v2.insert("x-capiba-sig-version", HeaderValue::from_static("v2"));

        // Tampered digest fails 401 before consuming nonce
        let err_tamper = authorize_osc_governance_vote(
            &state,
            &h_v2,
            "org-target",
            "org-pem",
            Some("n-v2"),
            None,
            "osc-quarantine",
            Some(&digest_b),
        )
        .await
        .map_err(|e| e.0)
        .expect_err("tampered payload digest must fail");
        assert!(matches!(err_tamper, StoreError::Auth { status: 401, .. }));

        // Exact matching digest succeeds
        authorize_osc_governance_vote(
            &state,
            &h_v2,
            "org-target",
            "org-pem",
            Some("n-v2"),
            None,
            "osc-quarantine",
            Some(&digest_a),
        )
        .await
        .map_err(|e| e.0)
        .expect("v2 payload-bound PEM vote succeeds");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn territory_dossier_handler_supports_include_anomalies_opt_in() {
        let (state, tmp) = make_territories_test_state("dossier_anom");
        {
            let conn = capiba_store::db::open_connection(&state.db_path).expect("open db");
            conn.execute_batch(
                "INSERT INTO territories (id, parent_id, level, name, created_at) VALUES
                    ('recife', NULL, 'municipality', 'Recife', '2026-01-01T00:00:00Z');
                 INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, sla_days, official_channels_json, active, created_at) VALUES
                    ('sec-1', 'Secretaria', 'executive', 'secretariat_or_ministry', 'municipal', 1, 15, '{}', 1, '2026-01-01T00:00:00Z');
                 INSERT INTO algedonic_signals (
                    id, protocol_code, territory_id, policy_domain_code, demand_nature,
                    federative_sphere, primary_authority_unit_id, severity, algedonic_score_x100,
                    summary, reporter_pseudonym_hash, trust_tier, created_at, updated_at
                 ) VALUES
                    ('sig-ok', 'CAP-2026-OK', 'recife', 'educacao', 'service_or_infrastructure_gap', 'municipal', 'sec-1', 3, 300, 'Normal', 'r1', 'logged', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'),
                    ('sig-an', 'CAP-2026-AN', 'recife', 'educacao', 'service_or_infrastructure_gap', 'municipal', 'sec-1', 5, 9900, 'Anomalia', 'r2', 'flagged_anomaly', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');",
            )
            .expect("seed dossier");
        }

        let Json(def_val) = territory_dossier_handler(
            State(state.clone()),
            AxumPath(String::from("recife")),
            Query(TerritoryDossierQuery { include_anomalies: false }),
        )
        .await
        .map_err(|e| e.0)
        .expect("default dossier");
        assert_eq!(def_val["flagged_anomaly_count"], 1);
        assert_eq!(def_val["signals"].as_array().unwrap().len(), 1);

        let Json(opt_val) = territory_dossier_handler(
            State(state),
            AxumPath(String::from("recife")),
            Query(TerritoryDossierQuery { include_anomalies: true }),
        )
        .await
        .map_err(|e| e.0)
        .expect("opt-in dossier");
        assert_eq!(opt_val["flagged_anomaly_count"], 1);
        assert_eq!(opt_val["signals"].as_array().unwrap().len(), 2);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
