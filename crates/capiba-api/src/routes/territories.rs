#![forbid(unsafe_code)]

//! Territorial and institutional routes: 27 UFs, 5,570 IBGE municipalities, on-demand activation,
//! inter-municipal comparison, territorial dossier, 6-axis provenance, GeoJSON,
//! public facilities, authorities, official channels (.gov.br), and community organizations.

use std::path::{Path, PathBuf};

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use capiba_core::regional::{
    IntersectionalEquitySummary, IntersectionalGroupPool, IntersectionalStratumInput,
    compute_intersectional_equity_summary,
};
use capiba_core::sha256::sha256_hex;
use capiba_etl::brazil::{
    ActivateMunicipalityInput, ActivateMunicipalityReport, BRAZIL_STATES, activate_municipality_db,
    extract_municipality_geojson_from_state, sync_ibge_national_catalog_db,
};
use capiba_etl::fase2::ensure_municipality_multilayer_geojson_db;
use capiba_stoch::math::CoddValue;
use capiba_store::comparison_repo::DidThreeLevelResult;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ports::RegisterOfficialChannelInput;
use capiba_store::pqc::verify_ed25519_strict_hex;
use capiba_store::regional_repo::get_territory_intersectional_sanitation_gaps_db;
use capiba_store::reputation_repo::{MunicipalityComparisonItem, StateOverviewOut};
use capiba_store::sql_db::{CivicSqlDb, SqlParam};
use capiba_store::territory_repo::{
    AuthorityUnitOut, CatalogMunicipalityOut, CommunityOrgOut, ContractedSubjectsForTerritoryOut,
    MunicipalitySummaryOut, OscRehabStateOut, PublicFacilityOut, TerritoryOut,
    TerritoryProvenanceReportOut,
};
use chrono::{Duration as ChronoDuration, Utc};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::dto::{
    ActivateMunicipalityReq, AuthorityQuery, CommunityOrgQuery, CompareMunicipalitiesQuery,
    FacilityQuery, MunicipalitySearchQuery, OfficialChannelReq, TerritoryQuery,
    VoteOscQuarantineReq, VoteOscRehabReq,
};
use crate::error::{ApiError, ApiResult};
use crate::routes::privacy::{load_suppression_contexts_batch, redact_signal_summary};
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

fn geojson_bytes_response(bytes: Bytes) -> Response {
    ([(CONTENT_TYPE, HeaderValue::from_static("application/json"))], bytes).into_response()
}

fn read_multilayer_geojson_bytes_sync(
    candidates: &[PathBuf],
) -> Option<(std::time::SystemTime, Bytes)> {
    for candidate in candidates {
        if let Ok(meta) = std::fs::metadata(candidate)
            && let Ok(mtime) = meta.modified()
            && let Ok(raw) = std::fs::read(candidate)
            && let Ok(v) = serde_json::from_slice::<Value>(&raw)
            && (v.get("layers").is_some()
                || v.get("multilayer_checked").and_then(Value::as_bool) == Some(true))
        {
            return Some((mtime, Bytes::from(raw)));
        }
    }
    None
}

pub async fn territory_geojson_handler(
    State(state): State<AppState>,
    AxumPath(territory_id): AxumPath<String>,
) -> ApiResult<Response> {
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

    let cached_entry = state
        .geojson_bytes_cache
        .read()
        .ok()
        .and_then(|c| c.get(&safe_id).cloned());
    let candidates = vec![cache_geo.clone(), p.clone()];
    if let Ok(Some((mtime, bytes, from_cache))) = tokio::task::spawn_blocking(move || {
        if let Some((cached_mtime, cached_bytes)) = cached_entry {
            let current_mtime = candidates.iter().find_map(|cand| {
                std::fs::metadata(cand).ok().and_then(|m| m.modified().ok())
            });
            if current_mtime == Some(cached_mtime) {
                return Some((cached_mtime, cached_bytes, true));
            }
        }
        read_multilayer_geojson_bytes_sync(&candidates).map(|(m, b)| (m, b, false))
    })
    .await
    {
        if !from_cache
            && let Ok(mut cache) = state.geojson_bytes_cache.write()
        {
            if cache.len() >= 128 {
                cache.clear();
            }
            cache.insert(safe_id, (mtime, bytes.clone()));
        }
        return Ok(geojson_bytes_response(bytes));
    }

    // 1.5. On-demand official enrichment (districts + rural sectors from IBGE GPKG)
    let enrich_disabled = !state.runtime_flags.geojson_on_demand_enrich;
    if !enrich_disabled {
        let lock = state.geojson_enrich_locks.lock_for(&safe_id);
        let _guard = lock.lock().await;
        // Double-checked locking after acquiring per-municipality lock
        let candidates = vec![cache_geo, p.clone()];
        if let Ok(Some((mtime, bytes))) =
            tokio::task::spawn_blocking(move || read_multilayer_geojson_bytes_sync(&candidates))
                .await
        {
            if let Ok(mut cache) = state.geojson_bytes_cache.write() {
                if cache.len() >= 128 {
                    cache.clear();
                }
                cache.insert(safe_id, (mtime, bytes.clone()));
            }
            return Ok(geojson_bytes_response(bytes));
        }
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
            return Ok(Json(enriched).into_response());
        }
    }

    let fallback_path = p.clone();
    if let Ok(Some(v)) = tokio::task::spawn_blocking(move || {
        let raw = std::fs::read_to_string(&fallback_path).ok()?;
        serde_json::from_str::<Value>(&raw).ok()
    })
    .await
    {
        return Ok(Json(v).into_response());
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

    if let Some((uf, ibge, name)) = state_geo_meta {
        let static_dir = state.static_data_dir.clone();
        let tid = territory_id.clone();
        if let Ok(Some(v)) = tokio::task::spawn_blocking(move || {
            extract_municipality_geojson_from_state(&static_dir, &uf, &ibge, &tid, &name)
        })
        .await
        {
            return Ok(Json(v).into_response());
        }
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
    }))
    .into_response())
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

    let terr_ids = std::iter::once(territory_id.clone())
        .chain(dossier.signals.iter().map(|s| s.territory_id.clone()));
    let (supp_contexts, _) =
        load_suppression_contexts_batch(&state, terr_ids, std::iter::empty()).await?;
    let dossier_ctx = supp_contexts
        .get(&territory_id)
        .expect("dossier territory context loaded");
    let pop_opt = dossier_ctx.population_total;
    let small_cell_suppressed = dossier_ctx.small_cell_suppressed;
    let oi_mte_employers_n = official_outcome_index
        .as_ref()
        .and_then(|oi| oi.territorial_equity.as_ref())
        .and_then(|te| te.mte_dirty_list_employers_n);
    let digital_coercion_shadow_flag =
        dossier_ctx.digital_coercion_shadow_flag(oi_mte_employers_n);

    let mut redacted_flags = Vec::with_capacity(dossier.signals.len());
    for sig in &mut dossier.signals {
        let sig_ctx = supp_contexts.get(&sig.territory_id).unwrap_or(dossier_ctx);
        let was_redacted = redact_signal_summary(sig, sig_ctx, small_cell_suppressed);
        redacted_flags.push(was_redacted);
    }

    let mut val = serde_json::to_value(&dossier).map_err(StoreError::from)?;
    if let Some(obj) = val.as_object_mut() {
        if let Some(arr) = obj.get_mut("signals").and_then(Value::as_array_mut) {
            for (item, &was_redacted) in arr.iter_mut().zip(redacted_flags.iter()) {
                if was_redacted && let Some(sig_obj) = item.as_object_mut() {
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
                "digital_coercion_shadow_flag": digital_coercion_shadow_flag,
                "anatel_sombra_digital_flag": dossier_ctx.anatel_shadow_flag,
                "mte_lista_suja_empregadores_total": dossier_ctx.mte_dirty_list_total,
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

#[derive(Deserialize, Default)]
pub struct ContractedSubjectsQuery {
    pub policy_domain_code: Option<String>,
}

#[derive(Serialize)]
pub struct ContractedSubjectGroupMeta {
    pub key: &'static str,
    pub label: &'static str,
    pub count: usize,
}

#[derive(Serialize)]
pub struct ContractedSubjectsApiOut {
    #[serde(flatten)]
    pub subjects: ContractedSubjectsForTerritoryOut,
    pub groups: Vec<ContractedSubjectGroupMeta>,
}

/// `GET /api/territories/{territory_id}/contracted-subjects`: lists public contracts and regulated
/// concessions covering the territory across the 4 Phase 2 accountability buckets with locked
/// `policy_domain_code` and `federative_sphere`.
pub async fn territory_contracted_subjects_handler(
    State(state): State<AppState>,
    AxumPath(territory_id): AxumPath<String>,
    Query(q): Query<ContractedSubjectsQuery>,
) -> ApiResult<Json<ContractedSubjectsApiOut>> {
    let subjects = state
        .oltp
        .list_contracted_subjects_for_territory(&territory_id, q.policy_domain_code.as_deref())
        .await?;
    let groups = vec![
        ContractedSubjectGroupMeta {
            key: "municipal_contracts",
            label: "Contratos Municipais",
            count: subjects.municipal_contracts.len(),
        },
        ContractedSubjectGroupMeta {
            key: "state_or_consortium_contracts",
            label: "Estaduais Multi-Municipais & Consórcios",
            count: subjects.state_or_consortium_contracts.len(),
        },
        ContractedSubjectGroupMeta {
            key: "federal_local_contracts",
            label: "Federais Locais",
            count: subjects.federal_local_contracts.len(),
        },
        ContractedSubjectGroupMeta {
            key: "concession_operators",
            label: "Concessionárias",
            count: subjects.concession_operators.len(),
        },
    ];
    Ok(Json(ContractedSubjectsApiOut { subjects, groups }))
}

#[derive(Deserialize, Default)]
pub struct IntersectionalEquityQuery {
    pub year: Option<i64>,
}

fn codd_ppm_value_json(v: CoddValue) -> Value {
    match v {
        CoddValue::Known(ppm) => json!({ "status": "known", "value_ppm": ppm }),
        CoddValue::ApplicableUnknown => json!({ "status": "applicable_unknown", "value_ppm": null }),
        CoddValue::Inapplicable => json!({ "status": "inapplicable", "value_ppm": null }),
        CoddValue::NotAskable => json!({ "status": "not_askable", "value_ppm": null }),
    }
}

fn codd_ppm_opt(v: CoddValue) -> Option<i64> {
    match v {
        CoddValue::Known(ppm) => Some(ppm),
        _ => None,
    }
}

fn query_latest_indicator_x10k(
    db: &CivicSqlDb,
    territory_id: &str,
    metric_key: &str,
    max_year: i64,
) -> StoreResult<Option<i64>> {
    let row = db.query_opt(
        "SELECT metric_value_x10000 FROM territory_indicators
         WHERE territory_id = ?1 AND metric_key = ?2 AND reference_year <= ?3
         ORDER BY reference_year DESC, updated_at DESC LIMIT 1",
        &[
            SqlParam::from(territory_id),
            SqlParam::from(metric_key),
            SqlParam::from(max_year),
        ],
    )?;
    Ok(row.and_then(|r| r.get_i64(0).ok()))
}

fn load_region_stratum_pool(
    db: &CivicSqlDb,
    mun_id: &str,
    mesh_id: &str,
    metric_key: &str,
    valid_year: i64,
) -> StoreResult<Option<IntersectionalGroupPool>> {
    let row = db.query_opt(
        "SELECT tc.ancestor_id, rs.eligible_universe, rs.n_known, rs.ratio_ppm
         FROM territory_closure tc
         JOIN territory_rollup_snapshots rs
           ON rs.territory_id = tc.ancestor_id
          AND rs.mesh_id = tc.mesh_id
         WHERE tc.descendant_id = ?1
           AND tc.mesh_id = ?2
           AND tc.depth >= 1
           AND rs.metric_code = ?3
           AND rs.valid_year <= ?4
         ORDER BY tc.depth ASC, rs.valid_year DESC LIMIT 1",
        &[
            SqlParam::from(mun_id),
            SqlParam::from(mesh_id),
            SqlParam::from(metric_key),
            SqlParam::from(valid_year),
        ],
    )?;
    let Some(r) = row else {
        return Ok(None);
    };
    let ancestor_id = r.get_string(0)?;
    let eligible_universe = r.get_opt_i64(1)?.unwrap_or(0);
    let n_known = r.get_opt_i64(2)?.unwrap_or(0);
    let val_ppm = r.get_opt_i64(3)?;
    let Some(ppm) = val_ppm else {
        return Ok(None);
    };
    let pop = query_latest_indicator_x10k(db, &ancestor_id, "populacao_total", valid_year)?
        .map_or(eligible_universe, |v| (v / 10_000).max(0));
    Ok(Some(IntersectionalGroupPool {
        population: pop.max(0),
        event_count: n_known.max(0),
        num: ppm.clamp(0, 1_000_000),
        den: 1_000_000,
    }))
}

fn query_stratum_specific_sanitation_x10k(
    db: &CivicSqlDb,
    territory_id: &str,
    stratum_kind: &str,
    max_year: i64,
) -> StoreResult<Option<(i64, i64)>> {
    let metric_keys: (&str, &str) = match stratum_kind {
        "quilombola" => (
            "quilombola_saneamento_adequado_pct",
            "saneamento_quilombola_pct",
        ),
        "indigena" => ("indigena_saneamento_adequado_pct", "saneamento_indigena_pct"),
        _ => return Ok(None),
    };
    if let Some(direct) = query_latest_indicator_x10k(db, territory_id, metric_keys.0, max_year)?
        .or(query_latest_indicator_x10k(
            db,
            territory_id,
            metric_keys.1,
            max_year,
        )?)
    {
        return Ok(Some((direct.clamp(0, 1_000_000), 1)));
    }

    let child_filter = match stratum_kind {
        "quilombola" => {
            "(LOWER(COALESCE(t.metadata_json, '')) LIKE '%\"quilombo\":true%' OR LOWER(t.name) LIKE '%quilombo%')"
        }
        "indigena" => {
            "(LOWER(COALESCE(t.metadata_json, '')) LIKE '%\"ti\":true%' OR LOWER(COALESCE(t.metadata_json, '')) LIKE '%\"terra_indigena\":true%' OR LOWER(t.name) LIKE '%terra indigena%' OR LOWER(t.name) LIKE '%terra indígena%' OR LOWER(t.name) LIKE 'ti %')"
        }
        _ => return Ok(None),
    };

    let sql = format!(
        "SELECT ti.metric_value_x10000
         FROM territories t
         JOIN territory_indicators ti ON ti.territory_id = t.id
         WHERE t.parent_id = ?1
           AND ti.metric_key = 'saneamento_adequado_pct'
           AND ti.reference_year <= ?2
           AND {child_filter}
         ORDER BY ti.reference_year DESC, ti.updated_at DESC"
    );
    let rows = db.query_rows(&sql, &[SqlParam::from(territory_id), SqlParam::from(max_year)])?;
    let mut vals = Vec::new();
    for r in rows {
        if let Ok(v) = r.get_i64(0) {
            vals.push(v.clamp(0, 1_000_000));
        }
    }
    if vals.is_empty() {
        return Ok(None);
    }
    let min_val = vals.iter().copied().min().unwrap_or(0);
    Ok(Some((min_val, i64::try_from(vals.len()).unwrap_or(1))))
}

pub(crate) fn compute_intersectional_equity_json_db(
    db: &CivicSqlDb,
    territory_id: &str,
    year_opt: Option<i64>,
) -> StoreResult<Value> {
    let valid_year = if let Some(y) = year_opt.filter(|&y| y > 0) {
        y
    } else {
        db.query_opt(
            "SELECT MAX(reference_year) FROM territory_indicators WHERE territory_id = ?1",
            &[SqlParam::from(territory_id)],
        )?
        .and_then(|r| r.get_opt_i64(0).ok().flatten())
        .filter(|&y| y > 0)
        .unwrap_or(2025)
    };

    let gaps = get_territory_intersectional_sanitation_gaps_db(db, territory_id, valid_year)?;
    let intra_codd = gaps
        .intra_mun_sanitation_gap_ppm
        .map_or(CoddValue::ApplicableUnknown, CoddValue::Known);
    let favela_codd = gaps
        .favela_sanitation_gap_ppm
        .map_or(CoddValue::ApplicableUnknown, CoddValue::Known);

    let pop_x10k = query_latest_indicator_x10k(db, territory_id, "populacao_total", valid_year)?;
    let pop_total = pop_x10k.map_or(0, |v| (v / 10_000).max(0));
    let san_x10k =
        query_latest_indicator_x10k(db, territory_id, "saneamento_adequado_pct", valid_year)?;
    let signals_cnt = db
        .query_opt(
            "SELECT COUNT(*) FROM algedonic_signals WHERE territory_id = ?1 AND trust_tier != 'retracted'",
            &[SqlParam::from(territory_id)],
        )?
        .and_then(|r| r.get_i64(0).ok())
        .unwrap_or(0);

    let rgi_pool = load_region_stratum_pool(db, territory_id, "rgi_2017", "saneamento_adequado_pct", valid_year)?;
    let rgint_pool = load_region_stratum_pool(db, territory_id, "rgint_2017", "saneamento_adequado_pct", valid_year)?;

    let mut strata = Vec::new();
    if let Some(san) = san_x10k {
        let eff_events = signals_cnt.max(if pop_total >= 5_000 { 5 } else { 0 });
        strata.push(IntersectionalStratumInput {
            municipal: IntersectionalGroupPool {
                population: pop_total,
                event_count: eff_events,
                num: san.clamp(0, 1_000_000),
                den: 1_000_000,
            },
            rgi: rgi_pool,
            rgint: rgint_pool,
        });
    }

    // Never fabricate quilombola/indigenous sanitation strata from general municipal SINISA
    // indicators (`sinisa_esgoto_atendimento_pop_pct` / `sinisa_agua_atendimento_pop_pct`) or
    // general RGI/RGInt rollups: emit honest `ApplicableUnknown` or `NotAskable` when absent.
    let mut missing_vulnerable_stratum_sanitation = false;
    let quilombola_codd =
        match query_latest_indicator_x10k(db, territory_id, "populacao_quilombola", valid_year)? {
            None => CoddValue::NotAskable,
            Some(q_x10k) if q_x10k <= 0 => CoddValue::Inapplicable,
            Some(q_x10k) => {
                let q_pop = (q_x10k / 10_000).max(0);
                if let Some((q_san, q_events)) =
                    query_stratum_specific_sanitation_x10k(db, territory_id, "quilombola", valid_year)?
                {
                    strata.push(IntersectionalStratumInput {
                        municipal: IntersectionalGroupPool {
                            population: q_pop,
                            event_count: signals_cnt.max(q_events).max(if q_pop >= 5_000 { 5 } else { 0 }),
                            num: q_san,
                            den: 1_000_000,
                        },
                        rgi: None,
                        rgint: None,
                    });
                    CoddValue::Known(q_san)
                } else {
                    missing_vulnerable_stratum_sanitation = true;
                    CoddValue::ApplicableUnknown
                }
            }
        };

    let indigena_codd =
        match query_latest_indicator_x10k(db, territory_id, "populacao_indigena", valid_year)? {
            None => CoddValue::NotAskable,
            Some(i_x10k) if i_x10k <= 0 => CoddValue::Inapplicable,
            Some(i_x10k) => {
                let i_pop = (i_x10k / 10_000).max(0);
                if let Some((i_san, i_events)) =
                    query_stratum_specific_sanitation_x10k(db, territory_id, "indigena", valid_year)?
                {
                    strata.push(IntersectionalStratumInput {
                        municipal: IntersectionalGroupPool {
                            population: i_pop,
                            event_count: signals_cnt.max(i_events).max(if i_pop >= 5_000 { 5 } else { 0 }),
                            num: i_san,
                            den: 1_000_000,
                        },
                        rgi: None,
                        rgint: None,
                    });
                    CoddValue::Known(i_san)
                } else {
                    missing_vulnerable_stratum_sanitation = true;
                    CoddValue::ApplicableUnknown
                }
            }
        };

    let summary: IntersectionalEquitySummary =
        compute_intersectional_equity_summary(&strata, intra_codd, favela_codd);
    let effective_equity_gap = if missing_vulnerable_stratum_sanitation
        && matches!(summary.equity_gap_ppm, CoddValue::Inapplicable)
    {
        CoddValue::ApplicableUnknown
    } else {
        summary.equity_gap_ppm
    };

    Ok(json!({
        "territory_id": territory_id,
        "valid_year": valid_year,
        "resolved_scale": summary.resolved_scale.as_code(),
        "escalated_strata_count": summary.escalated_strata_count,
        "suppressed_strata_count": summary.suppressed_strata_count,
        "intersectional_floor_ppm": codd_ppm_opt(summary.intersectional_floor_ppm),
        "intersectional_floor": codd_ppm_value_json(summary.intersectional_floor_ppm),
        "equity_gap_ppm": codd_ppm_opt(effective_equity_gap),
        "equity_gap": codd_ppm_value_json(effective_equity_gap),
        "intra_mun_sanitation_gap_ppm": codd_ppm_opt(summary.intra_mun_sanitation_gap_ppm),
        "intra_mun_sanitation_gap": codd_ppm_value_json(summary.intra_mun_sanitation_gap_ppm),
        "favela_sanitation_gap_ppm": codd_ppm_opt(summary.favela_sanitation_gap_ppm),
        "favela_sanitation_gap": codd_ppm_value_json(summary.favela_sanitation_gap_ppm),
        "quilombola_sanitation": codd_ppm_value_json(quilombola_codd),
        "indigena_sanitation": codd_ppm_value_json(indigena_codd),
        "strata_evaluated": strata.len(),
    }))
}

/// `GET /api/territories/{territory_id}/intersectional-equity`: computes `IntersectionalEquitySummary`
/// with automatic RGI/RGInt privacy & stability escalation (`< 5k` hab or `< 5` events) and
/// intraurban / favela sanitation gaps (`i128` pure integer).
pub async fn territory_intersectional_equity_handler(
    State(state): State<AppState>,
    AxumPath(territory_id): AxumPath<String>,
    Query(q): Query<IntersectionalEquityQuery>,
) -> ApiResult<Json<Value>> {
    let resolved_tid = match state.oltp.resolve_municipality_info(&territory_id).await? {
        Some(info) => info.municipality_id,
        None => {
            if state.oltp.get_territory_by_id(&territory_id).await?.is_none() {
                return Err(StoreError::NotFound(format!(
                    "Território inexistente: {territory_id}"
                ))
                .into());
            }
            territory_id
        }
    };
    let db = state.civic_sql_db()?;
    let year = q.year;
    let out = tokio::task::spawn_blocking(move || {
        compute_intersectional_equity_json_db(&db, &resolved_tid, year)
    })
    .await
    .map_err(|e| StoreError::BadRequest(format!("Erro interno de tarefa: {e}")))??;
    Ok(Json(out))
}

#[derive(Deserialize, Default)]
pub struct DidThreeLevelQuery {
    pub metric_key: Option<String>,
    pub pre_year: Option<i64>,
    pub post_year: Option<i64>,
    pub treated_ids: Option<String>,
}

/// `GET /api/territories/{territory_id}/did-3-level`: executes `evaluate_did_3_level_for_municipality`
/// (`i128` pure integer stratified by `(population_size_tier, rcl_per_capita_tier)` across
/// Level 1 UF, Level 2 Macroregion, and Level 3 National).
pub async fn territory_did_3_level_handler(
    State(state): State<AppState>,
    AxumPath(territory_id): AxumPath<String>,
    Query(q): Query<DidThreeLevelQuery>,
) -> ApiResult<Json<DidThreeLevelResult>> {
    let metric_key = q
        .metric_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("saneamento_adequado_pct")
        .to_owned();
    if let Err(msg) = capiba_core::regional::validate_did_metric_scale(&metric_key) {
        return Err(StoreError::BadRequest(format!("{msg}: '{metric_key}'")).into());
    }
    let pre_year = q.pre_year.unwrap_or(2022);
    let post_year = q.post_year.unwrap_or(2024);
    if pre_year >= post_year {
        return Err(StoreError::BadRequest(format!(
            "Intervalo DiD inválido: pre_year ({pre_year}) deve ser menor que post_year ({post_year})."
        ))
        .into());
    }
    let resolved_tid = match state.oltp.resolve_municipality_info(&territory_id).await? {
        Some(info) => info.municipality_id,
        None => territory_id,
    };
    let mut treated_ids: Vec<String> = Vec::new();
    if let Some(raw) = q.treated_ids.as_deref() {
        for part in raw.split(',') {
            let clean = part.trim();
            if !clean.is_empty() && !treated_ids.iter().any(|x| x == clean) {
                treated_ids.push(clean.to_owned());
            }
        }
    }
    let res = state
        .oltp
        .evaluate_did_3_level_for_municipality(
            &resolved_tid,
            &metric_key,
            pre_year,
            post_year,
            &treated_ids,
        )
        .await?;
    Ok(Json(res))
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

    let nonce = header_str(&headers, "x-capiba-nonce");
    let msg = format!(
        "capiba:official-channel:v1|{authority_id}|{channel_type}|{channel_value}|{}",
        nonce.as_deref().unwrap_or("")
    );
    let has_osc_sig_headers = header_str(&headers, "x-capiba-org-pubkey").is_some()
        || header_str(&headers, "x-capiba-pubkey").is_some()
        || header_str(&headers, "x-capiba-org-signature").is_some()
        || header_str(&headers, "x-capiba-signature").is_some();

    if verify_operator_headers_async(
        &state,
        &headers,
        nonce.as_deref(),
        None,
        "official-channels",
        msg.as_bytes(),
    )
    .await?
    .is_some()
    {
        // Operator Ed25519 signature verified.
    } else if has_osc_sig_headers {
        let (profile, _pk_norm) = super::signals::verify_mediated_entity_ed25519(
            &state,
            &headers,
            super::signals::MediatedAuthChallenge {
                entity_id: &body.community_org_id,
                body_pk: None,
                nonce: nonce.as_deref(),
                sig_hex: None,
                cap_prefix: "official-channel",
                canonical_msg: msg.as_bytes(),
            },
        )
        .await?;
        if !profile.is_community_org {
            return Err(ApiError(StoreError::Auth {
                status: 403,
                message: String::from(
                    "Apenas organizações comunitárias verificadas podem registrar canais oficiais.",
                ),
            }));
        }
    } else if !state.role.has_identity_db() {
        return Err(ApiError(StoreError::Auth {
            status: 401,
            message: String::from(
                "Assinatura Ed25519 de operador ou da OSC verificada obrigatória neste papel de nó.",
            ),
        }));
    } else {
        let token = extract_session_token(&headers);
        let _citizen = require_citizen_async(&state, token.as_deref()).await?;
        return Err(ApiError(StoreError::Auth {
            status: 403,
            message: String::from(
                "Sessão cidadã avulsa não pode registrar canal oficial; exige assinatura Ed25519 de operador autorizado ou da OSC verificada.",
            ),
        }));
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
    #[cfg(feature = "sqlite")]
    use axum::http::HeaderValue;
    #[cfg(feature = "sqlite")]
    use ed25519_dalek::Signer as _;
    use ed25519_dalek::SigningKey;
    #[cfg(feature = "sqlite")]
    use std::path::PathBuf;

    #[cfg(feature = "sqlite")]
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

    #[cfg(feature = "sqlite")]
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

    #[cfg(feature = "sqlite")]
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

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn territory_did_3_level_handler_vetoes_ordinal_and_nominal_metrics() {
        let (state, tmp) = make_territories_test_state("did_scale_veto");
        for bad_metric in ["capag", "capag_nota_score", "infodengue", "infodengue_nivel_alerta", "bioma"] {
            let err = territory_did_3_level_handler(
                State(state.clone()),
                AxumPath(String::from("recife")),
                Query(DidThreeLevelQuery {
                    metric_key: Some(String::from(bad_metric)),
                    pre_year: Some(2022),
                    post_year: Some(2024),
                    treated_ids: None,
                }),
            )
            .await
            .expect_err("ordinal/nominal DiD must fail closed with BadRequest");
            assert!(
                matches!(err.0, StoreError::BadRequest(_)),
                "expected BadRequest for {bad_metric}, got {:?}",
                err.0
            );
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn intersectional_equity_never_fabricates_quilombola_or_indigena_strata_from_sinisa() {
        let (state, tmp) = make_territories_test_state("intersectional_no_sinisa_fab");
        {
            let conn = capiba_store::db::open_connection(&state.db_path).expect("open db");
            conn.execute_batch(
                "INSERT INTO territories (id, parent_id, level, name, created_at) VALUES
                    ('br-pe-mun', NULL, 'municipality', 'Município Teste', '2026-01-01T00:00:00Z');
                 INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at) VALUES
                    ('br-pe-mun', 'populacao_total', 500000000, 'habitantes', 2024, 'IBGE', '2026-01-01T00:00:00Z'),
                    ('br-pe-mun', 'saneamento_adequado_pct', 750000, 'pct', 2024, 'IBGE', '2026-01-01T00:00:00Z'),
                    ('br-pe-mun', 'sinisa_esgoto_atendimento_pop_pct', 350000, 'pct', 2024, 'SINISA', '2026-01-01T00:00:00Z'),
                    ('br-pe-mun', 'sinisa_agua_atendimento_pop_pct', 920000, 'pct', 2024, 'SINISA', '2026-01-01T00:00:00Z'),
                    ('br-pe-mun', 'populacao_quilombola', 60000000, 'habitantes', 2022, 'IBGE', '2026-01-01T00:00:00Z'),
                    ('br-pe-mun', 'populacao_indigena', 70000000, 'habitantes', 2022, 'IBGE', '2026-01-01T00:00:00Z');",
            )
            .expect("seed indicators");
        }

        let Json(eq) = territory_intersectional_equity_handler(
            State(state),
            AxumPath(String::from("br-pe-mun")),
            Query(IntersectionalEquityQuery { year: Some(2024) }),
        )
        .await
        .map_err(|e| e.0)
        .expect("intersectional equity");

        // Only municipal stratum exists; general SINISA indicators must NEVER be forged into quilombola/indigena strata!
        assert_eq!(eq["strata_evaluated"], 1);
        assert_eq!(eq["intersectional_floor_ppm"], 750_000);
        assert_eq!(eq["quilombola_sanitation"]["status"], "applicable_unknown");
        assert!(eq["quilombola_sanitation"]["value_ppm"].is_null());
        assert_eq!(eq["indigena_sanitation"]["status"], "applicable_unknown");
        assert!(eq["indigena_sanitation"]["value_ppm"].is_null());
        assert_eq!(eq["equity_gap"]["status"], "applicable_unknown");
        assert!(eq["equity_gap_ppm"].is_null());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn intersectional_equity_emits_not_askable_when_minority_population_absent() {
        let (state, tmp) = make_territories_test_state("intersectional_not_askable");
        {
            let conn = capiba_store::db::open_connection(&state.db_path).expect("open db");
            conn.execute_batch(
                "INSERT INTO territories (id, parent_id, level, name, created_at) VALUES
                    ('br-pe-mun2', NULL, 'municipality', 'Município Sem Censo Étnico', '2026-01-01T00:00:00Z');
                 INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at) VALUES
                    ('br-pe-mun2', 'populacao_total', 500000000, 'habitantes', 2024, 'IBGE', '2026-01-01T00:00:00Z'),
                    ('br-pe-mun2', 'saneamento_adequado_pct', 800000, 'pct', 2024, 'IBGE', '2026-01-01T00:00:00Z');",
            )
            .expect("seed mun2");
        }

        let Json(eq) = territory_intersectional_equity_handler(
            State(state),
            AxumPath(String::from("br-pe-mun2")),
            Query(IntersectionalEquityQuery { year: Some(2024) }),
        )
        .await
        .map_err(|e| e.0)
        .expect("intersectional equity");

        assert_eq!(eq["strata_evaluated"], 1);
        assert_eq!(eq["quilombola_sanitation"]["status"], "not_askable");
        assert_eq!(eq["indigena_sanitation"]["status"], "not_askable");
        assert_eq!(eq["equity_gap"]["status"], "inapplicable");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn register_official_channel_rejects_citizen_fallback_and_requires_operator_or_osc_ed25519() {
        use axum::body::Body;
        use axum::http::{Method, Request};
        use tower::ServiceExt;

        let (state, tmp) = make_territories_test_state("official_channel_auth");
        let osc_sk = SigningKey::from_bytes(&[17u8; 32]);
        let osc_pk_hex = hex::encode(osc_sk.verifying_key().to_bytes());
        let other_sk = SigningKey::from_bytes(&[18u8; 32]);
        let other_pk_hex = hex::encode(other_sk.verifying_key().to_bytes());
        let op_sk = SigningKey::from_bytes(&[19u8; 32]);
        let op_pk_hex = hex::encode(op_sk.verifying_key().to_bytes());

        {
            let conn = capiba_store::db::open_connection(&state.db_path).expect("open db");
            conn.execute_batch(
                "INSERT INTO territories (id, parent_id, level, name, created_at) VALUES
                    ('recife', NULL, 'municipality', 'Recife', '2026-01-01T00:00:00Z');
                 INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, sla_days, official_channels_json, active, created_at) VALUES
                    ('sec-edu', 'Secretaria Educacao', 'executive', 'secretariat_or_ministry', 'municipal', 1, 15, '{}', 1, '2026-01-01T00:00:00Z');",
            )
            .expect("seed terr & auth");
            conn.execute(
                "INSERT INTO community_orgs (id, name, territory_id, org_type, verification_status, public_key_pem, contact_public_json, created_at)
                 VALUES ('org-verified', 'OSC Verificada', 'recife', 'associacao_comunitaria', 'verified', ?1, '{}', '2026-01-01T00:00:00Z')",
                rusqlite::params![osc_pk_hex],
            )
            .expect("seed org");
        }

        // Empty operator_public_keys_hex: citizen fallback MUST still be rejected (403)!
        let app_no_op = crate::create_router(state.clone());
        let reg_req = Request::builder()
            .method(Method::POST)
            .uri("/api/auth/register")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({
                    "cpf": "11144477735",
                    "password": "SenhaForte!2026",
                    "display_name": "Cidada Comum",
                    "housing_status": "fixed_residence",
                    "cep": "51220-000",
                    "address_street": "Rua Teste, 10",
                    "address_neighborhood": "Recife",
                    "territory_id": "recife"
                })
                .to_string(),
            ))
            .unwrap();
        let reg_resp = app_no_op.clone().oneshot(reg_req).await.unwrap();
        assert_eq!(reg_resp.status(), StatusCode::CREATED);
        let reg_bytes = axum::body::to_bytes(reg_resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let reg_val: Value = serde_json::from_slice(&reg_bytes).unwrap();
        let citizen_tok = reg_val["access_token"].as_str().unwrap().to_owned();

        let body_json = json!({
            "community_org_id": "org-verified",
            "channel_type": "ouvidoria",
            "channel_value": "https://ouvidoria.recife.pe.gov.br/",
            "justification": "Canal oficial"
        });

        // 1. Citizen token without OSC/operator signature -> 403 even with empty operator_public_keys_hex
        let cit_req = Request::builder()
            .method(Method::POST)
            .uri("/api/authorities/sec-edu/official-channels")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {citizen_tok}"))
            .body(Body::from(body_json.to_string()))
            .unwrap();
        let cit_resp = app_no_op.clone().oneshot(cit_req).await.unwrap();
        assert_eq!(cit_resp.status(), StatusCode::FORBIDDEN);

        // 2. Wrong OSC pubkey -> 403
        let bad_nonce = "osc-bad-1";
        let bad_msg = format!(
            "capiba:official-channel:v1|sec-edu|ouvidoria|https://ouvidoria.recife.pe.gov.br/|{bad_nonce}"
        );
        let bad_sig = hex::encode(other_sk.sign(bad_msg.as_bytes()).to_bytes());
        let bad_req = Request::builder()
            .method(Method::POST)
            .uri("/api/authorities/sec-edu/official-channels")
            .header("content-type", "application/json")
            .header("x-capiba-org-pubkey", &other_pk_hex)
            .header("x-capiba-org-signature", &bad_sig)
            .header("x-capiba-nonce", bad_nonce)
            .body(Body::from(body_json.to_string()))
            .unwrap();
        let bad_resp = app_no_op.clone().oneshot(bad_req).await.unwrap();
        assert_eq!(bad_resp.status(), StatusCode::FORBIDDEN);

        // 3. Valid OSC Ed25519 signature -> 201 CREATED
        let osc_nonce = "osc-ok-1";
        let osc_msg = format!(
            "capiba:official-channel:v1|sec-edu|ouvidoria|https://ouvidoria.recife.pe.gov.br/|{osc_nonce}"
        );
        let osc_sig = hex::encode(osc_sk.sign(osc_msg.as_bytes()).to_bytes());
        let ok_req = Request::builder()
            .method(Method::POST)
            .uri("/api/authorities/sec-edu/official-channels")
            .header("content-type", "application/json")
            .header("x-capiba-org-pubkey", &osc_pk_hex)
            .header("x-capiba-org-signature", &osc_sig)
            .header("x-capiba-nonce", osc_nonce)
            .body(Body::from(body_json.to_string()))
            .unwrap();
        let ok_resp = app_no_op.clone().oneshot(ok_req).await.unwrap();
        assert_eq!(ok_resp.status(), StatusCode::CREATED);

        // 4. Valid operator Ed25519 signature -> 201 CREATED
        let mut state_with_op = state;
        state_with_op.operator_public_keys_hex = vec![op_pk_hex.clone()];
        let app_with_op = crate::create_router(state_with_op);
        let op_nonce = "op-ok-1";
        let op_msg = format!(
            "capiba:official-channel:v1|sec-edu|esic|https://esic.recife.pe.gov.br/|{op_nonce}"
        );
        let op_sig = hex::encode(op_sk.sign(op_msg.as_bytes()).to_bytes());
        let op_req = Request::builder()
            .method(Method::POST)
            .uri("/api/authorities/sec-edu/official-channels")
            .header("content-type", "application/json")
            .header("x-capiba-operator-pubkey", &op_pk_hex)
            .header("x-capiba-operator-sig", &op_sig)
            .header("x-capiba-nonce", op_nonce)
            .body(Body::from(
                json!({
                    "community_org_id": "org-verified",
                    "channel_type": "esic",
                    "channel_value": "https://esic.recife.pe.gov.br/",
                    "justification": "Canal e-SIC validado"
                })
                .to_string(),
            ))
            .unwrap();
        let op_resp = app_with_op.oneshot(op_req).await.unwrap();
        assert_eq!(op_resp.status(), StatusCode::CREATED);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
