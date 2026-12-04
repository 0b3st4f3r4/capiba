#![forbid(unsafe_code)]

//! Rotas de autenticação cidadã soberana (CPF único + Argon2id + inclusão habitacional +
//! estadias temporárias + Gov.br OIDC) e resolução de localização em memória (zero GPS salvo).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path as AxumPath, State};
use axum::http::header::{HeaderValue, SET_COOKIE};
use axum::http::{HeaderMap, StatusCode};
use capiba_etl::brazil::{
    ActivateMunicipalityInput, activate_municipality, reverse_lookup_brazil_city,
    sync_ibge_national_catalog,
};
use capiba_store::auth_repo::{
    GovBrOidcStatus, RegisterCitizenInput, TemporaryStayOut, UpdateCitizenProfileInput,
    authenticate_citizen, build_citizen_profile_json_with_policy, cancel_temporary_stay,
    create_temporary_stay, current_epoch_day, govbr_oidc_status_from_env,
    issue_territorial_eligibility_pass, register_citizen, revoke_session, update_citizen_profile,
};
use capiba_store::error::StoreError;
use capiba_store::geo_repo::{
    DeviceLocationResolution, find_nearest_catalog_municipality, parse_device_coords,
    resolve_device_location,
};
use serde_json::{Value, json};

use crate::dto::{
    AutoCityLocationReq, AutoCityLocationResp, CreateStayReq, IssueEligibilityPassReq, LoginReq,
    RegisterReq, ResolveLocationReq, UpdateProfileReq,
};
use crate::error::{ApiError, ApiResult};
use crate::state::{
    AppState, extract_session_token, require_citizen_sync, run_db, run_dual_db, run_identity_db,
};

fn build_session_cookie(token: &str, hsts_enabled: bool) -> HeaderValue {
    let secure_attr = if hsts_enabled { "; Secure" } else { "" };
    let raw = format!(
        "capiba_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=1209600{secure_attr}"
    );
    HeaderValue::from_str(&raw).unwrap_or_else(|_| {
        HeaderValue::from_static("capiba_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
    })
}

fn build_clear_session_cookie(hsts_enabled: bool) -> HeaderValue {
    let secure_attr = if hsts_enabled { "; Secure" } else { "" };
    let raw = format!("capiba_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{secure_attr}");
    HeaderValue::from_str(&raw).unwrap_or_else(|_| {
        HeaderValue::from_static("capiba_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
    })
}

pub async fn auth_register_handler(
    State(state): State<AppState>,
    Json(body): Json<RegisterReq>,
) -> ApiResult<(StatusCode, HeaderMap, Json<Value>)> {
    let pepper = state.identity_pepper.clone();
    let policy = state.profile_update_policy;
    let hsts_enabled = state.security.hsts_enabled;
    let (token, payload) = run_dual_db(&state, move |id_conn, pub_conn| {
        let (acc, token, expires_at) = register_citizen(
            id_conn,
            pub_conn,
            RegisterCitizenInput {
                cpf_raw: body.cpf,
                password: body.password,
                display_name: body.display_name,
                housing_status: body.housing_status,
                cep: body.cep,
                address_street: body.address_street,
                address_neighborhood: body.address_neighborhood,
                address_city: body.address_city,
                address_state: body.address_state,
                territory_id: body.territory_id,
                reference_facility_id: body.reference_facility_id,
            },
            &pepper,
        )?;
        let citizen = build_citizen_profile_json_with_policy(id_conn, pub_conn, &acc, policy)?;
        let payload = json!({
            "access_token": token,
            "token_type": "bearer",
            "expires_at": expires_at,
            "citizen": citizen,
        });
        Ok((token, payload))
    })
    .await?;

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(SET_COOKIE, build_session_cookie(&token, hsts_enabled));
    Ok((StatusCode::CREATED, resp_headers, Json(payload)))
}

pub async fn auth_login_handler(
    State(state): State<AppState>,
    Json(body): Json<LoginReq>,
) -> ApiResult<(HeaderMap, Json<Value>)> {
    let pepper = state.identity_pepper.clone();
    let policy = state.profile_update_policy;
    let hsts_enabled = state.security.hsts_enabled;
    let (token, payload) = run_dual_db(&state, move |id_conn, pub_conn| {
        let (acc, token, expires_at) =
            authenticate_citizen(id_conn, &body.cpf, &body.password, &pepper)?;
        let citizen = build_citizen_profile_json_with_policy(id_conn, pub_conn, &acc, policy)?;
        let payload = json!({
            "access_token": token,
            "token_type": "bearer",
            "expires_at": expires_at,
            "citizen": citizen,
        });
        Ok((token, payload))
    })
    .await?;

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(SET_COOKIE, build_session_cookie(&token, hsts_enabled));
    Ok((resp_headers, Json(payload)))
}

pub async fn auth_me_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let token = extract_session_token(&headers);
    let policy = state.profile_update_policy;
    let profile = run_dual_db(&state, move |id_conn, pub_conn| {
        let acc = require_citizen_sync(id_conn, token.as_deref())?;
        build_citizen_profile_json_with_policy(id_conn, pub_conn, &acc, policy)
    })
    .await?;
    Ok(Json(profile))
}

pub async fn auth_update_profile_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<UpdateProfileReq>,
) -> ApiResult<Json<Value>> {
    let token = extract_session_token(&headers);
    let pepper = state.identity_pepper.clone();
    let policy = state.profile_update_policy;
    let profile = run_dual_db(&state, move |id_conn, pub_conn| {
        let acc = require_citizen_sync(id_conn, token.as_deref())?;
        let (updated, _quota) = update_citizen_profile(
            id_conn,
            pub_conn,
            &acc.id,
            UpdateCitizenProfileInput {
                display_name: body.display_name,
                housing_status: body.housing_status,
                cep: body.cep,
                address_street: body.address_street,
                address_neighborhood: body.address_neighborhood,
                address_city: body.address_city,
                address_state: body.address_state,
                territory_id: body.territory_id,
                reference_facility_id: body.reference_facility_id,
                clear_reference_facility: body.clear_reference_facility,
                current_password: body.current_password,
                new_password: body.new_password,
            },
            &pepper,
            policy,
        )?;
        build_citizen_profile_json_with_policy(id_conn, pub_conn, &updated, policy)
    })
    .await?;
    Ok(Json(profile))
}

pub async fn auth_logout_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<(HeaderMap, Json<Value>)> {
    let token = extract_session_token(&headers);
    let hsts_enabled = state.security.hsts_enabled;
    let logged_out = run_identity_db(&state, move |id_conn| {
        let _acc = require_citizen_sync(id_conn, token.as_deref())?;
        revoke_session(id_conn, token.as_deref().unwrap_or(""))
    })
    .await?;
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(SET_COOKIE, build_clear_session_cookie(hsts_enabled));
    Ok((resp_headers, Json(json!({ "logged_out": logged_out }))))
}

pub async fn auth_issue_eligibility_pass_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<IssueEligibilityPassReq>,
) -> ApiResult<Json<Value>> {
    let token = extract_session_token(&headers);
    let now_epoch = current_epoch_day();
    let epoch_day = body.epoch_day.unwrap_or(now_epoch);
    if (epoch_day - now_epoch).abs() > 1 {
        return Err(ApiError(StoreError::BadRequest(String::from(
            "epoch_day fora da janela permitida (+/- 1 dia).",
        ))));
    }
    let kp = Arc::clone(&state.keypair);
    let pass = run_dual_db(&state, move |id_conn, pub_conn| {
        let acc = require_citizen_sync(id_conn, token.as_deref())?;
        issue_territorial_eligibility_pass(
            id_conn,
            pub_conn,
            kp.as_ref(),
            &acc,
            body.territory_id.trim(),
            &body.ephemeral_pubkey_hex,
            epoch_day,
        )
    })
    .await?;
    Ok(Json(json!({ "pass": pass })))
}

pub async fn auth_create_stay_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateStayReq>,
) -> ApiResult<(StatusCode, Json<TemporaryStayOut>)> {
    let token = extract_session_token(&headers);
    let stay = run_dual_db(&state, move |id_conn, pub_conn| {
        let acc = require_citizen_sync(id_conn, token.as_deref())?;
        create_temporary_stay(
            id_conn,
            pub_conn,
            &acc.id,
            &body.territory_id,
            &body.stay_reason,
            body.cep.as_deref(),
            body.duration_days,
        )
    })
    .await?;
    Ok((StatusCode::CREATED, Json(stay)))
}

pub async fn auth_cancel_stay_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(stay_id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let token = extract_session_token(&headers);
    let cancelled = run_identity_db(&state, move |id_conn| {
        let acc = require_citizen_sync(id_conn, token.as_deref())?;
        let ok = cancel_temporary_stay(id_conn, &acc.id, &stay_id)?;
        if !ok {
            return Err(StoreError::NotFound(String::from(
                "Estadia temporária não encontrada ou já encerrada.",
            )));
        }
        Ok(true)
    })
    .await?;
    Ok(Json(json!({ "cancelled": cancelled })))
}

pub async fn auth_govbr_status_handler() -> Json<GovBrOidcStatus> {
    Json(govbr_oidc_status_from_env())
}

pub async fn auth_govbr_config_handler() -> Json<Value> {
    let st = govbr_oidc_status_from_env();
    Json(json!({
        "enabled": st.enabled,
        "sovereign_cpf_always_enabled": true,
        "sovereign_cpf_login_always_enabled": st.sovereign_cpf_login_always_enabled,
        "authorize_url": if st.enabled { Value::String(st.authorize_url) } else { Value::Null },
        "csrf_state_supported": true,
        "pkce_recommended": true,
        "note": st.note,
    }))
}

pub async fn resolve_location_handler(
    State(state): State<AppState>,
    Json(body): Json<ResolveLocationReq>,
) -> ApiResult<Json<DeviceLocationResolution>> {
    let coords = parse_device_coords(body.lat, body.lon, body.accuracy_m)?;
    let res = run_db(&state, move |conn| resolve_device_location(conn, &coords)).await?;
    Ok(Json(res))
}

/// Detecta automaticamente o município brasileiro do usuário na home a partir da localização do
/// dispositivo (em memória, sem jamais salvar GPS), ativando a cidade sob demanda se necessário.
pub async fn auto_city_location_handler(
    State(state): State<AppState>,
    Json(body): Json<AutoCityLocationReq>,
) -> ApiResult<Json<AutoCityLocationResp>> {
    let coords_for_active = parse_device_coords(body.lat, body.lon, body.accuracy_m)?;
    let coords_for_catalog = parse_device_coords(body.lat, body.lon, body.accuracy_m)?;

    // 1. Verifica primeiro nos municípios carregados no banco (incluindo os 5.570 da base nacional)
    let active_res =
        run_db(&state, move |conn| resolve_device_location(conn, &coords_for_active)).await?;
    if active_res.within_supported_area
        && let Some(ref mun) = active_res.nearest_municipality
    {
        let mun_id = mun.id.clone();
        let (has_full_detail, ibge_code_opt, uf_opt): (bool, Option<String>, Option<String>) =
            run_db(&state, move |conn| {
                let full = capiba_etl::city_detail::municipality_has_full_detail(conn, &mun_id)?;
                let row: Option<(Option<String>, Option<String>)> = conn
                    .query_row(
                        "SELECT ibge_code, metadata_json FROM territories WHERE id = ?1",
                        [&mun_id],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .ok();
                let (ibge, meta_raw) = row.unwrap_or((None, None));
                let u = meta_raw
                    .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                    .and_then(|v| v.get("uf").and_then(Value::as_str).map(str::to_uppercase));
                Ok((full, ibge, u))
            })
            .await?;

        if !has_full_detail {
            let rep = activate_municipality(
                &state.db_path,
                &state.static_data_dir,
                &ActivateMunicipalityInput {
                    ibge_code: ibge_code_opt,
                    name: Some(mun.name.clone()),
                    uf: uf_opt.clone(),
                    online: body.online,
                },
            )
            .await?;
            return Ok(Json(AutoCityLocationResp {
                detected: true,
                auto_activated: !rep.already_active,
                municipality_id: Some(rep.territory_id.clone()),
                municipality_name: Some(rep.name.clone()),
                uf: Some(rep.uf.clone()),
                preferred_territory_id: Some(rep.territory_id),
                preferred_territory_name: Some(rep.name.clone()),
                distance_km: active_res.distance_km,
                detail: format!(
                    "Cidade {}/{} detectada na base nacional e ativada instantaneamente (GPS não armazenado).",
                    rep.name, rep.uf
                ),
            }));
        }

        let preferred = active_res
            .nearest_rpa
            .as_ref()
            .filter(|r| r.parent_id.as_deref() == Some(mun.id.as_str()))
            .or(active_res.nearest_municipality.as_ref());

        return Ok(Json(AutoCityLocationResp {
            detected: true,
            auto_activated: false,
            municipality_id: Some(mun.id.clone()),
            municipality_name: Some(mun.name.clone()),
            uf: uf_opt,
            preferred_territory_id: preferred.map(|p| p.id.clone()),
            preferred_territory_name: preferred.map(|p| p.name.clone()),
            distance_km: active_res.distance_km,
            detail: format!(
                "Município detectado em memória pela localização: {} (coordenadas não armazenadas).",
                mun.name
            ),
        }));
    }

    // 2. Procura no catálogo IBGE com centroides conhecidos (raio de 65 km)
    let catalog_match = run_db(&state, move |conn| {
        find_nearest_catalog_municipality(conn, &coords_for_catalog, 65_000)
    })
    .await?;

    if let Some(m) = catalog_match {
        let rep = activate_municipality(
            &state.db_path,
            &state.static_data_dir,
            &ActivateMunicipalityInput {
                ibge_code: Some(m.ibge_code),
                name: Some(m.name),
                uf: Some(m.uf),
                online: body.online,
            },
        )
        .await?;

        return Ok(Json(AutoCityLocationResp {
            detected: true,
            auto_activated: !rep.already_active,
            municipality_id: Some(rep.territory_id.clone()),
            municipality_name: Some(rep.name.clone()),
            uf: Some(rep.uf.clone()),
            preferred_territory_id: Some(rep.territory_id),
            preferred_territory_name: Some(rep.name.clone()),
            distance_km: Some(m.distance_km),
            detail: format!(
                "Cidade {}/{} detectada e ativada automaticamente pela localização (GPS não armazenado).",
                rep.name, rep.uf
            ),
        }));
    }

    // 3. Se online, geocodificação reversa grosseira (~1 km, nível municipal) para qualquer dos 5.570 municípios
    if body.online
        && let Some((city_name, city_uf)) = reverse_lookup_brazil_city(body.lat, body.lon).await
    {
        let _ = sync_ibge_national_catalog(&state.db_path, true).await;
        let rep = activate_municipality(
            &state.db_path,
            &state.static_data_dir,
            &ActivateMunicipalityInput {
                ibge_code: None,
                name: Some(city_name),
                uf: Some(city_uf),
                online: true,
            },
        )
        .await?;

        return Ok(Json(AutoCityLocationResp {
            detected: true,
            auto_activated: !rep.already_active,
            municipality_id: Some(rep.territory_id.clone()),
            municipality_name: Some(rep.name.clone()),
            uf: Some(rep.uf.clone()),
            preferred_territory_id: Some(rep.territory_id),
            preferred_territory_name: Some(rep.name.clone()),
            distance_km: None,
            detail: format!(
                "Cidade {}/{} identificada via IBGE e ativada automaticamente (GPS não armazenado).",
                rep.name, rep.uf
            ),
        }));
    }

    Ok(Json(AutoCityLocationResp {
        detected: false,
        auto_activated: false,
        municipality_id: None,
        municipality_name: None,
        uf: None,
        preferred_territory_id: None,
        preferred_territory_name: None,
        distance_km: active_res.distance_km,
        detail: String::from(
            "Não foi possível identificar automaticamente um município brasileiro para esta posição. Escolha sua cidade no seletor do topo.",
        ),
    }))
}
