#![forbid(unsafe_code)]

//! Sovereign citizen authentication routes (unique CPF + Argon2id + housing inclusion +
//! temporary stays + Gov.br OIDC) and in-memory location resolution (zero GPS stored).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, HeaderValue, PRAGMA, SET_COOKIE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use capiba_etl::brazil::{
    ActivateMunicipalityInput, activate_municipality_db, reverse_lookup_brazil_city,
    sync_ibge_national_catalog_db,
};
use capiba_store::auth_repo::{
    CompleteGovBrRegistrationInput, GovBrLoginOutcome, GovBrOidcStatus, RegisterCitizenInput,
    TemporaryStayOut, UpdateCitizenProfileInput, current_epoch_day,
};
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::geo_repo::{DeviceLocationResolution, parse_device_coords};
use reqwest::Url;
use serde_json::{Value, json};

use crate::dto::{
    AutoCityLocationReq, AutoCityLocationResp, CompleteGovBrRegistrationReq, CreateStayReq,
    GovBrCallbackQuery, GovBrPendingQuery, GovBrStartQuery, IssueEligibilityPassReq, LoginReq,
    PassBrokerIssueReq, RegisterReq, ResendTwoFactorReq, ResolveLocationReq, UpdateProfileReq,
    VerifyTwoFactorReq,
};
use crate::email::send_two_factor_code_email;
use crate::error::{ApiError, ApiResult};
use crate::state::{AppState, extract_session_token, require_citizen_async};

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

fn build_two_factor_challenge_payload(
    challenge_id: &str,
    email_masked: &str,
    purpose: &str,
    expires_in_seconds: i64,
    delivery_mode: &str,
    dev_otp_code: Option<&str>,
) -> Value {
    let mut payload = json!({
        "requires_two_factor": true,
        "two_factor_method": "email_otp",
        "purpose": purpose,
        "challenge_id": challenge_id,
        "email_masked": email_masked,
        "expires_in_seconds": expires_in_seconds,
        "delivery_mode": delivery_mode,
        "message": format!("Código de 6 dígitos enviado para {email_masked}. Informe-o para concluir."),
    });
    if let (Some(code), Some(obj)) = (dev_otp_code, payload.as_object_mut()) {
        obj.insert(String::from("dev_otp_code"), Value::String(code.to_owned()));
    }
    payload
}

pub async fn auth_register_handler(
    State(state): State<AppState>,
    Json(body): Json<RegisterReq>,
) -> ApiResult<(StatusCode, HeaderMap, Json<Value>)> {
    let id_store = state.require_identity_store()?;
    let pepper = &state.identity_pepper;
    let policy = state.profile_update_policy;
    let hsts_enabled = state.security.hsts_enabled;
    let has_email = body
        .email
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let require_2fa = has_email && body.two_factor_email_enabled.unwrap_or(true);

    let input = RegisterCitizenInput {
        cpf_raw: body.cpf,
        password: body.password,
        display_name: body.display_name,
        email: body.email,
        two_factor_email_enabled: if require_2fa {
            Some(true)
        } else {
            body.two_factor_email_enabled
        },
        housing_status: body.housing_status,
        cep: body.cep,
        address_street: body.address_street,
        address_neighborhood: body.address_neighborhood,
        address_city: body.address_city,
        address_state: body.address_state,
        territory_id: body.territory_id,
        reference_facility_id: body.reference_facility_id,
        public_exposure_status: body.public_exposure_status,
        public_exposure_role: body.public_exposure_role,
        public_exposure_org: body.public_exposure_org,
        public_exposure_relationship: body.public_exposure_relationship,
        lgpd_consent_version: body.lgpd_consent_version,
        lgpd_consent_accepted: body.lgpd_consent_accepted,
    };

    if require_2fa {
        let acc = id_store.register_citizen_account_only(input, pepper).await?;
        let target_email = acc.email.clone().ok_or_else(|| StoreError::Auth {
            status: 422,
            message: String::from("Informe um e-mail válido para verificação em 2 fatores."),
        })?;
        let challenge = id_store
            .create_email_2fa_challenge(&acc.id, "register_verify", &target_email, pepper)
            .await?;

        let delivery = send_two_factor_code_email(
            &state.email,
            &challenge.target_email,
            &acc.display_name,
            &challenge.code,
            &challenge.purpose,
        )
        .await?;

        let payload = build_two_factor_challenge_payload(
            &challenge.challenge_id,
            &challenge.email_masked,
            &challenge.purpose,
            challenge.expires_in_seconds,
            delivery.delivery_mode,
            delivery.dev_otp_code.as_deref(),
        );
        return Ok((StatusCode::CREATED, HeaderMap::new(), Json(payload)));
    }

    let (acc, token, expires_at) = id_store.register_citizen(input, pepper).await?;
    let citizen = id_store.build_citizen_profile_json(&acc, policy).await?;
    let payload = json!({
        "access_token": token,
        "token_type": "bearer",
        "expires_at": expires_at,
        "citizen": citizen,
    });

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(SET_COOKIE, build_session_cookie(&token, hsts_enabled));
    Ok((StatusCode::CREATED, resp_headers, Json(payload)))
}

pub async fn auth_login_handler(
    State(state): State<AppState>,
    Json(body): Json<LoginReq>,
) -> ApiResult<(HeaderMap, Json<Value>)> {
    let id_store = state.require_identity_store()?;
    let pepper = &state.identity_pepper;
    let policy = state.profile_update_policy;
    let hsts_enabled = state.security.hsts_enabled;

    let acc = id_store
        .verify_citizen_credentials(&body.cpf, &body.password, pepper)
        .await?;
    if acc.two_factor_email_enabled
        && let Some(ref target_email) = acc.email
    {
        let challenge = id_store
            .create_email_2fa_challenge(&acc.id, "login_2fa", target_email, pepper)
            .await?;
        let delivery = send_two_factor_code_email(
            &state.email,
            &challenge.target_email,
            &acc.display_name,
            &challenge.code,
            &challenge.purpose,
        )
        .await?;
        let payload = build_two_factor_challenge_payload(
            &challenge.challenge_id,
            &challenge.email_masked,
            &challenge.purpose,
            challenge.expires_in_seconds,
            delivery.delivery_mode,
            delivery.dev_otp_code.as_deref(),
        );
        return Ok((HeaderMap::new(), Json(payload)));
    }

    let (token, expires_at) = id_store.create_session_for_account(&acc.id).await?;
    let citizen = id_store.build_citizen_profile_json(&acc, policy).await?;
    let payload = json!({
        "access_token": token,
        "token_type": "bearer",
        "expires_at": expires_at,
        "citizen": citizen,
    });

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(SET_COOKIE, build_session_cookie(&token, hsts_enabled));
    Ok((resp_headers, Json(payload)))
}

pub async fn auth_verify_2fa_handler(
    State(state): State<AppState>,
    Json(body): Json<VerifyTwoFactorReq>,
) -> ApiResult<(HeaderMap, Json<Value>)> {
    let id_store = state.require_identity_store()?;
    let pepper = &state.identity_pepper;
    let policy = state.profile_update_policy;
    let hsts_enabled = state.security.hsts_enabled;

    let (acc, purpose) = id_store
        .verify_email_2fa_challenge(&body.challenge_id, &body.code, pepper)
        .await?;
    let citizen = id_store.build_citizen_profile_json(&acc, policy).await?;
    if purpose == "verify_email" {
        return Ok((
            HeaderMap::new(),
            Json(json!({
                "verified": true,
                "purpose": purpose,
                "citizen": citizen,
            })),
        ));
    }

    let (token, expires_at) = id_store.create_session_for_account(&acc.id).await?;
    let payload = json!({
        "access_token": token,
        "token_type": "bearer",
        "expires_at": expires_at,
        "two_factor_verified": true,
        "purpose": purpose,
        "citizen": citizen,
    });

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(SET_COOKIE, build_session_cookie(&token, hsts_enabled));
    Ok((resp_headers, Json(payload)))
}

pub async fn auth_resend_2fa_handler(
    State(state): State<AppState>,
    Json(body): Json<ResendTwoFactorReq>,
) -> ApiResult<Json<Value>> {
    let id_store = state.require_identity_store()?;
    let (acc, challenge) = id_store
        .resend_email_2fa_challenge(&body.challenge_id, &state.identity_pepper)
        .await?;

    let delivery = send_two_factor_code_email(
        &state.email,
        &challenge.target_email,
        &acc.display_name,
        &challenge.code,
        &challenge.purpose,
    )
    .await?;

    Ok(Json(build_two_factor_challenge_payload(
        &challenge.challenge_id,
        &challenge.email_masked,
        &challenge.purpose,
        challenge.expires_in_seconds,
        delivery.delivery_mode,
        delivery.dev_otp_code.as_deref(),
    )))
}

pub async fn auth_send_email_verification_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let token = extract_session_token(&headers);
    let acc = require_citizen_async(&state, token.as_deref()).await?;
    let id_store = state.require_identity_store()?;
    let target_email = acc.email.clone().ok_or_else(|| StoreError::Auth {
        status: 422,
        message: String::from("Cadastre um e-mail na sua conta antes de solicitar confirmação."),
    })?;
    let challenge = id_store
        .create_email_2fa_challenge(&acc.id, "verify_email", &target_email, &state.identity_pepper)
        .await?;

    let delivery = send_two_factor_code_email(
        &state.email,
        &challenge.target_email,
        &acc.display_name,
        &challenge.code,
        &challenge.purpose,
    )
    .await?;

    Ok(Json(build_two_factor_challenge_payload(
        &challenge.challenge_id,
        &challenge.email_masked,
        &challenge.purpose,
        challenge.expires_in_seconds,
        delivery.delivery_mode,
        delivery.dev_otp_code.as_deref(),
    )))
}

pub async fn auth_me_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let token = extract_session_token(&headers);
    let acc = require_citizen_async(&state, token.as_deref()).await?;
    let id_store = state.require_identity_store()?;
    let profile = id_store
        .build_citizen_profile_json(&acc, state.profile_update_policy)
        .await?;
    Ok(Json(profile))
}

pub async fn auth_update_profile_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<UpdateProfileReq>,
) -> ApiResult<Json<Value>> {
    let token = extract_session_token(&headers);
    let acc = require_citizen_async(&state, token.as_deref()).await?;
    let id_store = state.require_identity_store()?;
    let (updated, _quota) = id_store
        .update_citizen_profile(
            &acc.id,
            UpdateCitizenProfileInput {
                display_name: body.display_name,
                email: body.email,
                two_factor_email_enabled: body.two_factor_email_enabled,
                housing_status: body.housing_status,
                cep: body.cep,
                address_street: body.address_street,
                address_neighborhood: body.address_neighborhood,
                address_city: body.address_city,
                address_state: body.address_state,
                territory_id: body.territory_id,
                reference_facility_id: body.reference_facility_id,
                clear_reference_facility: body.clear_reference_facility,
                public_exposure_status: body.public_exposure_status,
                public_exposure_role: body.public_exposure_role,
                public_exposure_org: body.public_exposure_org,
                public_exposure_relationship: body.public_exposure_relationship,
                lgpd_consent_version: body.lgpd_consent_version,
                revoke_lgpd_consent: body.revoke_lgpd_consent,
                carcara_enabled: body.carcara_enabled,
                carcara_term_version: body.carcara_term_version,
                carcara_term_accepted: body.carcara_term_accepted,
                current_password: body.current_password,
                new_password: body.new_password,
            },
            &state.identity_pepper,
            state.profile_update_policy,
        )
        .await?;
    let profile = id_store
        .build_citizen_profile_json(&updated, state.profile_update_policy)
        .await?;
    Ok(Json(profile))
}

pub async fn auth_logout_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<(HeaderMap, Json<Value>)> {
    let token = extract_session_token(&headers);
    let _acc = require_citizen_async(&state, token.as_deref()).await?;
    let id_store = state.require_identity_store()?;
    let logged_out = id_store
        .revoke_session(token.as_deref().unwrap_or(""))
        .await?;
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        SET_COOKIE,
        build_clear_session_cookie(state.security.hsts_enabled),
    );
    Ok((resp_headers, Json(json!({ "logged_out": logged_out }))))
}

/// Portabilidade de dados do titular em formato JSON (LGPD Art. 18, V).
pub async fn auth_export_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<(HeaderMap, Json<Value>)> {
    let token = extract_session_token(&headers);
    let acc = require_citizen_async(&state, token.as_deref()).await?;
    let id_store = state.require_identity_store()?;
    let exported = id_store
        .export_citizen_data(&acc.id, state.profile_update_policy)
        .await?;
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, max-age=0"),
    );
    resp_headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    resp_headers.insert(
        CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"capiba-dados-titular.json\""),
    );
    Ok((resp_headers, Json(exported)))
}

/// Eliminação/anonimização integral da conta e revogação de consentimento (LGPD Art. 18, VI e IX).
pub async fn auth_delete_me_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<(HeaderMap, Json<Value>)> {
    let token = extract_session_token(&headers);
    let acc = require_citizen_async(&state, token.as_deref()).await?;
    let id_store = state.require_identity_store()?;
    let outcome = id_store.delete_citizen_account(&acc.id).await?;
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, max-age=0"),
    );
    resp_headers.insert(
        SET_COOKIE,
        build_clear_session_cookie(state.security.hsts_enabled),
    );
    Ok((resp_headers, Json(outcome)))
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
    let acc = require_citizen_async(&state, token.as_deref()).await?;
    let id_store = state.require_identity_store()?;
    let pass = id_store
        .issue_territorial_eligibility_pass(
            Arc::clone(&state.keypair),
            &acc,
            body.territory_id.trim(),
            &body.ephemeral_pubkey_hex,
            epoch_day,
            body.action_scope.as_deref(),
            state.nullifier_pepper(),
        )
        .await?;
    Ok(Json(json!({ "pass": pass })))
}

fn normalize_broker_origin(raw: &str) -> StoreResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(StoreError::BadRequest(String::from("return_origin vazio.")));
    }
    let parsed = Url::parse(trimmed).map_err(|_| {
        StoreError::BadRequest(String::from("return_origin inválido (esperado URL de origem)."))
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(StoreError::BadRequest(String::from(
            "return_origin deve usar http ou https.",
        )));
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || (parsed.path() != "" && parsed.path() != "/")
    {
        return Err(StoreError::BadRequest(String::from(
            "return_origin deve conter apenas esquema, host e porta.",
        )));
    }
    Ok(parsed.origin().ascii_serialization())
}

pub async fn auth_pass_broker_info_handler(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "protocol": "capiba-pass-broker-v1",
        "node_id": state.node_id,
        "role": state.role.as_str(),
        "pass_issuer_enabled": state.role.has_identity_db(),
        "public_key": state.keypair.public_key_info(),
        "allowed_origins": state.security.allowed_origins,
    }))
}

pub async fn auth_pass_broker_issue_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<PassBrokerIssueReq>,
) -> ApiResult<Json<Value>> {
    if !state.role.has_identity_db() {
        return Err(ApiError(StoreError::Auth {
            status: 403,
            message: String::from(
                "Emissão de passe territorial disponível apenas em nós Primary ou IdP.",
            ),
        }));
    }

    let validated_return_origin = if let Some(ref raw_origin) = body.return_origin {
        let normalized = normalize_broker_origin(raw_origin)?;
        let allowed = state.security.allowed_origins.iter().any(|entry| {
            normalize_broker_origin(entry).is_ok_and(|allow_norm| allow_norm == normalized)
        });
        if !allowed {
            return Err(ApiError(StoreError::Auth {
                status: 403,
                message: format!(
                    "return_origin '{normalized}' não autorizado em CAPIBA_ALLOWED_ORIGINS."
                ),
            }));
        }
        Some(normalized)
    } else {
        None
    };

    let token = extract_session_token(&headers);
    let now_epoch = current_epoch_day();
    let epoch_day = body.epoch_day.unwrap_or(now_epoch);
    if (epoch_day - now_epoch).abs() > 1 {
        return Err(ApiError(StoreError::BadRequest(String::from(
            "epoch_day fora da janela permitida (+/- 1 dia).",
        ))));
    }

    let acc = require_citizen_async(&state, token.as_deref()).await?;
    let id_store = state.require_identity_store()?;
    let pass = id_store
        .issue_territorial_eligibility_pass(
            Arc::clone(&state.keypair),
            &acc,
            body.territory_id.trim(),
            &body.ephemeral_pubkey_hex,
            epoch_day,
            body.action_scope.as_deref(),
            state.nullifier_pepper(),
        )
        .await?;

    Ok(Json(json!({
        "protocol": "capiba-pass-broker-v1",
        "broker_node_id": state.node_id,
        "return_origin": validated_return_origin,
        "issuer_public_key": state.keypair.public_key_info(),
        "pass": pass,
    })))
}

pub async fn auth_create_stay_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateStayReq>,
) -> ApiResult<(StatusCode, Json<TemporaryStayOut>)> {
    let token = extract_session_token(&headers);
    let acc = require_citizen_async(&state, token.as_deref()).await?;
    let id_store = state.require_identity_store()?;
    let stay = id_store
        .create_temporary_stay(
            &acc.id,
            &body.territory_id,
            &body.stay_reason,
            body.cep.as_deref(),
            body.duration_days,
        )
        .await?;
    Ok((StatusCode::CREATED, Json(stay)))
}

pub async fn auth_cancel_stay_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(stay_id): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    let token = extract_session_token(&headers);
    let acc = require_citizen_async(&state, token.as_deref()).await?;
    let id_store = state.require_identity_store()?;
    let ok = id_store.cancel_temporary_stay(&acc.id, &stay_id).await?;
    if !ok {
        return Err(StoreError::NotFound(String::from(
            "Estadia temporária não encontrada ou já encerrada.",
        ))
        .into());
    }
    Ok(Json(json!({ "cancelled": true })))
}

pub async fn auth_govbr_status_handler(State(state): State<AppState>) -> Json<GovBrOidcStatus> {
    Json(state.govbr.to_status())
}

pub async fn auth_govbr_config_handler(State(state): State<AppState>) -> Json<Value> {
    let st = state.govbr.to_status();
    Json(json!({
        "enabled": st.enabled,
        "sovereign_cpf_always_enabled": true,
        "sovereign_cpf_login_always_enabled": st.sovereign_cpf_login_always_enabled,
        "authorize_url": if st.enabled { Value::String(st.authorize_url) } else { Value::Null },
        "start_url": "/api/auth/govbr/start",
        "scopes": state.govbr.scopes,
        "csrf_state_supported": true,
        "pkce_recommended": true,
        "pkce_method": "S256",
        "note": st.note,
    }))
}

fn format_redirect_with_pairs(base: &str, pairs: &[(&str, &str)], as_fragment: bool) -> String {
    let base_trimmed = base.trim();
    let is_abs = base_trimmed.starts_with("http://") || base_trimmed.starts_with("https://");
    let synthetic = if is_abs {
        base_trimmed.to_owned()
    } else {
        let path = if base_trimmed.starts_with('/') {
            base_trimmed
        } else {
            "/"
        };
        format!("https://capiba.local{path}")
    };
    if let Ok(mut url) = Url::parse(&synthetic) {
        if as_fragment {
            let mut dummy = url.clone();
            {
                let mut qp = dummy.query_pairs_mut();
                qp.clear();
                for &(k, v) in pairs {
                    qp.append_pair(k, v);
                }
            }
            if let Some(encoded_pairs) = dummy.query() {
                let combined = match url.fragment() {
                    Some(existing) if !existing.is_empty() => format!("{existing}&{encoded_pairs}"),
                    _ => encoded_pairs.to_owned(),
                };
                url.set_fragment(Some(&combined));
            }
        } else {
            let mut qp = url.query_pairs_mut();
            for &(k, v) in pairs {
                qp.append_pair(k, v);
            }
        }
        if is_abs {
            return url.to_string();
        }
        let mut out = url.path().to_owned();
        if let Some(q) = url.query() {
            out.push('?');
            out.push_str(q);
        }
        if let Some(f) = url.fragment() {
            out.push('#');
            out.push_str(f);
        }
        return out;
    }
    String::from("/")
}

fn append_redirect_query(base: &str, pairs: &[(&str, &str)]) -> String {
    format_redirect_with_pairs(base, pairs, false)
}

fn append_redirect_fragment(base: &str, pairs: &[(&str, &str)]) -> String {
    format_redirect_with_pairs(base, pairs, true)
}

pub async fn auth_govbr_start_handler(
    State(state): State<AppState>,
    Query(query): Query<GovBrStartQuery>,
) -> ApiResult<Response> {
    if !state.govbr.enabled {
        return Err(ApiError(StoreError::Auth {
            status: 503,
            message: String::from(
                "Login Único Gov.br não habilitado neste servidor (defina CAPIBA_GOVBR_CLIENT_ID e CAPIBA_GOVBR_REDIRECT_URI).",
            ),
        }));
    }

    let id_store = state.require_identity_store()?;
    let return_to = query
        .return_to
        .unwrap_or_else(|| state.govbr.frontend_url.clone());
    let oauth_state = id_store.create_govbr_oauth_state(&return_to).await?;

    let authorize_url = state.govbr.build_authorize_url(
        &oauth_state.state,
        &oauth_state.nonce,
        &oauth_state.pkce_challenge,
    )?;

    if query.mode.as_deref() == Some("json") {
        return Ok(Json(json!({
            "authorize_url": authorize_url,
            "state": oauth_state.state,
            "pkce_method": "S256",
        }))
        .into_response());
    }

    Ok(Redirect::temporary(&authorize_url).into_response())
}

pub async fn auth_govbr_callback_handler(
    State(state): State<AppState>,
    Query(query): Query<GovBrCallbackQuery>,
) -> ApiResult<Response> {
    let want_json = query.mode.as_deref() == Some("json");
    if let Some(ref err_code) = query.error {
        let msg = query
            .error_description
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(err_code.as_str());
        if want_json {
            return Err(ApiError(StoreError::Auth {
                status: 401,
                message: format!("Autenticação Gov.br cancelada ou negada: {msg}"),
            }));
        }
        let target = append_redirect_query(
            &state.govbr.frontend_url,
            &[("govbr_error", msg)],
        );
        return Ok(Redirect::temporary(&target).into_response());
    }

    if !state.govbr.enabled {
        return Err(ApiError(StoreError::Auth {
            status: 503,
            message: String::from("Login Único Gov.br não habilitado neste servidor."),
        }));
    }

    let code = query.code.as_deref().map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| {
        ApiError(StoreError::Auth {
            status: 400,
            message: String::from("Parâmetro 'code' do Gov.br ausente."),
        })
    })?;
    let state_param = query
        .state
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError(StoreError::Auth {
                status: 400,
                message: String::from("Parâmetro 'state' do Gov.br ausente."),
            })
        })?
        .to_owned();

    let id_store = state.require_identity_store()?;
    let (expected_nonce, pkce_verifier, return_to) =
        id_store.consume_govbr_oauth_state(&state_param).await?;

    let claims = state
        .govbr
        .exchange_code_and_fetch_claims(code, &pkce_verifier, &expected_nonce)
        .await?;

    let policy = state.profile_update_policy;
    let hsts_enabled = state.security.hsts_enabled;

    match id_store
        .resolve_or_prepare_govbr_login(claims, &state.identity_pepper)
        .await?
    {
        GovBrLoginOutcome::Authenticated(acc) => {
            let (token, expires_at) = id_store.create_session_for_account(&acc.id).await?;
            let citizen = id_store.build_citizen_profile_json(&acc, policy).await?;
            if want_json {
                let mut resp = Json(json!({
                    "status": "authenticated",
                    "access_token": token,
                    "token_type": "bearer",
                    "expires_at": expires_at,
                    "citizen": citizen,
                }))
                .into_response();
                resp.headers_mut()
                    .insert(SET_COOKIE, build_session_cookie(&token, hsts_enabled));
                return Ok(resp);
            }
            let dest_base = if return_to != "/" {
                return_to
            } else {
                state.govbr.frontend_url.clone()
            };
            let target = append_redirect_query(&dest_base, &[("govbr_login", "ok")]);
            let mut resp = Redirect::temporary(&target).into_response();
            resp.headers_mut()
                .insert(SET_COOKIE, build_session_cookie(&token, hsts_enabled));
            Ok(resp)
        }
        GovBrLoginOutcome::PendingRegistration {
            pending_token,
            cpf_masked,
            display_name,
            email,
            email_masked,
            email_verified,
            govbr_level,
        } => {
            if want_json {
                return Ok(Json(json!({
                    "status": "pending_registration",
                    "pending_token": pending_token,
                    "cpf_masked": cpf_masked,
                    "display_name": display_name,
                    "email": email,
                    "email_masked": email_masked,
                    "email_verified": email_verified,
                    "govbr_level": govbr_level,
                }))
                .into_response());
            }
            let dest_base = if return_to != "/" {
                return_to
            } else {
                state.govbr.frontend_url.clone()
            };
            let target =
                append_redirect_fragment(&dest_base, &[("govbr_pending", &pending_token)]);
            Ok(Redirect::temporary(&target).into_response())
        }
    }
}

pub async fn auth_govbr_pending_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<GovBrPendingQuery>,
) -> ApiResult<Json<Value>> {
    let header_tok = headers
        .get("x-capiba-govbr-pending")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let query_tok = query
        .token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let token = header_tok.or(query_tok).ok_or_else(|| {
        ApiError(StoreError::BadRequest(String::from(
            "Token Gov.br pendente ausente (envie header X-Capiba-GovBr-Pending).",
        )))
    })?;
    let id_store = state.require_identity_store()?;
    let preview = id_store.get_govbr_pending_signup_preview(token).await?;
    Ok(Json(preview))
}

pub async fn auth_govbr_complete_registration_handler(
    State(state): State<AppState>,
    Json(body): Json<CompleteGovBrRegistrationReq>,
) -> ApiResult<(StatusCode, HeaderMap, Json<Value>)> {
    let id_store = state.require_identity_store()?;
    let hsts_enabled = state.security.hsts_enabled;

    let (acc, token, expires_at) = id_store
        .complete_govbr_registration(
            CompleteGovBrRegistrationInput {
                pending_token: body.pending_token,
                display_name: body.display_name,
                email: body.email,
                housing_status: body.housing_status,
                cep: body.cep,
                address_street: body.address_street,
                address_neighborhood: body.address_neighborhood,
                address_city: body.address_city,
                address_state: body.address_state,
                territory_id: body.territory_id,
                reference_facility_id: body.reference_facility_id,
                public_exposure_status: body.public_exposure_status,
                public_exposure_role: body.public_exposure_role,
                public_exposure_org: body.public_exposure_org,
                public_exposure_relationship: body.public_exposure_relationship,
                lgpd_consent_version: body.lgpd_consent_version,
                lgpd_consent_accepted: body.lgpd_consent_accepted,
            },
            &state.identity_pepper,
        )
        .await?;
    let citizen = id_store
        .build_citizen_profile_json(&acc, state.profile_update_policy)
        .await?;
    let payload = json!({
        "access_token": token,
        "token_type": "bearer",
        "expires_at": expires_at,
        "citizen": citizen,
    });

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(SET_COOKIE, build_session_cookie(&token, hsts_enabled));
    Ok((StatusCode::CREATED, resp_headers, Json(payload)))
}

pub async fn resolve_location_handler(
    State(state): State<AppState>,
    Json(body): Json<ResolveLocationReq>,
) -> ApiResult<Json<DeviceLocationResolution>> {
    let coords = parse_device_coords(body.lat, body.lon, body.accuracy_m)?;
    let res = state.oltp.resolve_device_location(coords).await?;
    Ok(Json(res))
}

/// Automatically detects the user's Brazilian municipality on the home screen from device
/// location (in memory, never storing GPS), activating the city on demand if needed.
pub async fn auto_city_location_handler(
    State(state): State<AppState>,
    Json(body): Json<AutoCityLocationReq>,
) -> ApiResult<Json<AutoCityLocationResp>> {
    let coords_for_active = parse_device_coords(body.lat, body.lon, body.accuracy_m)?;
    let coords_for_catalog = parse_device_coords(body.lat, body.lon, body.accuracy_m)?;

    // 1. Check first among municipalities loaded in the OLTP port (including the 5,570 national base)
    let active_res = state.oltp.resolve_device_location(coords_for_active).await?;
    if active_res.within_supported_area
        && let Some(ref mun) = active_res.nearest_municipality
    {
        let mun_id = mun.id.clone();
        let muni_info = state.oltp.resolve_municipality_info(&mun_id).await?;
        let ibge_code_opt = muni_info.as_ref().and_then(|i| i.ibge_code.clone());
        let uf_opt = muni_info.and_then(|i| i.uf);

        // Check full detail readiness on the active SQL backend (SQLite or PostgreSQL) before invoking activate_municipality_db.
        let sql_db = state.civic_sql_db()?;
        let mun_id_for_detail = mun_id.clone();
        let db_for_detail = sql_db.clone();
        let has_full_detail = tokio::task::spawn_blocking(move || {
            capiba_etl::city_detail::municipality_has_full_detail_db(
                &db_for_detail,
                &mun_id_for_detail,
            )
        })
        .await
        .map_err(|e| ApiError(StoreError::BadRequest(format!("Erro interno de tarefa: {e}"))))??;

        if !has_full_detail {
            let rep = activate_municipality_db(
                &sql_db,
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

    // 2. Search IBGE catalog with known centroids (65 km radius)
    let catalog_match = state
        .oltp
        .find_nearest_catalog_municipality(coords_for_catalog, 65_000)
        .await?;

    if let Some(m) = catalog_match {
        let sql_db = state.civic_sql_db()?;
        let rep = activate_municipality_db(
            &sql_db,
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

    // 3. If online, coarse reverse geocoding (~1 km, municipal level) for any of the 5,570 municipalities
    if body.online
        && let Some((city_name, city_uf)) = reverse_lookup_brazil_city(body.lat, body.lon).await
    {
        let sql_db = state.civic_sql_db()?;
        let _ = sync_ibge_national_catalog_db(&sql_db, true).await;
        let rep = activate_municipality_db(
            &sql_db,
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

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use std::path::PathBuf;

    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode, header};
    use serde_json::{Value, json};
    use tower::ServiceExt as _;

    use crate::create_router;
    use crate::state::AppState;

    #[tokio::test]
    async fn lgpd_export_and_delete_me_routes_enforce_portability_erasure_and_consent() {
        let tmp = std::env::temp_dir().join(format!(
            "capiba_auth_lgpd_route_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let db_path = tmp.join("pub.db");
        let id_path = tmp.join("id.db");
        let custody_path = tmp.join("custody.redb");
        let static_dir = tmp.join("static");
        let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

        let state = AppState::new_with_paths(
            db_path.clone(),
            id_path,
            custody_path,
            static_dir,
            web_dir,
            String::from("test-auth-lgpd-salt"),
            String::from("test-auth-lgpd-pepper"),
            "test-auth-lgpd-seed",
        )
        .expect("AppState");

        {
            let conn = capiba_store::db::open_connection(&db_path).expect("open pub db");
            conn.execute(
                "INSERT OR IGNORE INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at)
                 VALUES ('br', NULL, 'country', 'Brasil', NULL, '{}', '2026-01-01T00:00:00Z'),
                        ('br-pe', 'br', 'state', 'Pernambuco', '26', '{\"uf\":\"PE\"}', '2026-01-01T00:00:00Z'),
                        ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '{\"uf\":\"PE\"}', '2026-01-01T00:00:00Z')",
                [],
            )
            .expect("seed territories");
        }

        let app = create_router(state);

        // 1. Unauthenticated export & delete must return 401
        let resp_unauth_exp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/auth/export")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_unauth_exp.status(), StatusCode::UNAUTHORIZED);

        let resp_unauth_del = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri("/api/auth/me")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_unauth_del.status(), StatusCode::UNAUTHORIZED);

        // 2. Register with versioned LGPD consent
        let reg_req = Request::builder()
            .method(Method::POST)
            .uri("/api/auth/register")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "cpf": "52998224725",
                    "password": "LgpdRoutePass#2026",
                    "display_name": "Cidadao Portabilidade",
                    "housing_status": "fixed_residence",
                    "cep": "50030-230",
                    "address_street": "Rua do Bom Jesus, 10",
                    "address_neighborhood": "Recife",
                    "territory_id": "br-pe-recife",
                    "lgpd_consent_version": "lgpd-v2-2026",
                    "lgpd_consent_accepted": true
                })
                .to_string(),
            ))
            .unwrap();
        let reg_resp = app.clone().oneshot(reg_req).await.unwrap();
        assert_eq!(reg_resp.status(), StatusCode::CREATED);
        let reg_bytes = axum::body::to_bytes(reg_resp.into_body(), 1024 * 64)
            .await
            .unwrap();
        let reg_json: Value = serde_json::from_slice(&reg_bytes).unwrap();
        let tok = reg_json["access_token"].as_str().unwrap().to_owned();
        assert_eq!(
            reg_json["citizen"]["lgpd_consent"]["version"],
            "lgpd-v2-2026"
        );

        // 3. GET /api/auth/export returns full JSON portability bundle with no-store
        let exp_req = Request::builder()
            .method(Method::GET)
            .uri("/api/auth/export")
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .body(Body::empty())
            .unwrap();
        let exp_resp = app.clone().oneshot(exp_req).await.unwrap();
        assert_eq!(exp_resp.status(), StatusCode::OK);
        let exp_cc = exp_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(exp_cc.contains("no-store"));
        let exp_cd = exp_resp
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(exp_cd.contains("capiba-dados-titular.json"));
        let exp_bytes = axum::body::to_bytes(exp_resp.into_body(), 1024 * 128)
            .await
            .unwrap();
        let exp_json: Value = serde_json::from_slice(&exp_bytes).unwrap();
        assert_eq!(exp_json["schema_version"], "capiba-lgpd-export-v1");
        assert_eq!(exp_json["citizen"]["display_name"], "Cidadao Portabilidade");
        assert_eq!(
            exp_json["citizen"]["lgpd_consent"]["version"],
            "lgpd-v2-2026"
        );

        // 4. DELETE /api/auth/me deletes & anonymizes account and invalidates session token
        let del_req = Request::builder()
            .method(Method::DELETE)
            .uri("/api/auth/me")
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .body(Body::empty())
            .unwrap();
        let del_resp = app.clone().oneshot(del_req).await.unwrap();
        assert_eq!(del_resp.status(), StatusCode::OK);
        let del_cookie = del_resp
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(del_cookie.contains("Max-Age=0"));
        let del_bytes = axum::body::to_bytes(del_resp.into_body(), 1024 * 64)
            .await
            .unwrap();
        let del_json: Value = serde_json::from_slice(&del_bytes).unwrap();
        assert_eq!(del_json["deleted"], true);
        assert_eq!(del_json["anonymized"], true);

        // Token must now be rejected with 401
        let after_me = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/auth/me")
                    .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(after_me.status(), StatusCode::UNAUTHORIZED);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
