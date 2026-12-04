#![forbid(unsafe_code)]

//! Rotas de autenticação cidadã soberana (CPF único + Argon2id + inclusão habitacional +
//! estadias temporárias + Gov.br OIDC) e resolução de localização em memória (zero GPS salvo).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::header::{HeaderValue, SET_COOKIE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use capiba_etl::brazil::{
    ActivateMunicipalityInput, activate_municipality, reverse_lookup_brazil_city,
    sync_ibge_national_catalog,
};
use capiba_store::auth_repo::{
    CompleteGovBrRegistrationInput, GovBrLoginOutcome, GovBrOidcStatus, RegisterCitizenInput,
    TemporaryStayOut, UpdateCitizenProfileInput, build_citizen_profile_json_with_policy,
    cancel_temporary_stay, complete_govbr_registration, consume_govbr_oauth_state,
    create_email_2fa_challenge, create_govbr_oauth_state, create_session_for_account,
    create_temporary_stay, current_epoch_day, get_govbr_pending_signup_preview,
    issue_territorial_eligibility_pass, register_citizen, register_citizen_account_only,
    resend_email_2fa_challenge, resolve_or_prepare_govbr_login, revoke_session,
    update_citizen_profile, verify_citizen_credentials, verify_email_2fa_challenge,
};
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::geo_repo::{
    DeviceLocationResolution, find_nearest_catalog_municipality, parse_device_coords,
    resolve_device_location,
};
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
    let pepper = state.identity_pepper.clone();
    let policy = state.profile_update_policy;
    let hsts_enabled = state.security.hsts_enabled;
    let email_cfg = state.email.clone();
    let has_email = body
        .email
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let require_2fa = has_email && body.two_factor_email_enabled.unwrap_or(true);

    if require_2fa {
        let (display_name, challenge) = run_dual_db(&state, move |id_conn, pub_conn| {
            let acc = register_citizen_account_only(
                id_conn,
                pub_conn,
                RegisterCitizenInput {
                    cpf_raw: body.cpf,
                    password: body.password,
                    display_name: body.display_name,
                    email: body.email,
                    two_factor_email_enabled: Some(true),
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
            let target_email = acc.email.clone().ok_or_else(|| StoreError::Auth {
                status: 422,
                message: String::from("Informe um e-mail válido para verificação em 2 fatores."),
            })?;
            let ch = create_email_2fa_challenge(
                id_conn,
                &acc.id,
                "register_verify",
                &target_email,
                &pepper,
            )?;
            Ok((acc.display_name, ch))
        })
        .await?;

        let delivery = send_two_factor_code_email(
            &email_cfg,
            &challenge.target_email,
            &display_name,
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

    let (token, payload) = run_dual_db(&state, move |id_conn, pub_conn| {
        let (acc, token, expires_at) = register_citizen(
            id_conn,
            pub_conn,
            RegisterCitizenInput {
                cpf_raw: body.cpf,
                password: body.password,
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
    let email_cfg = state.email.clone();

    enum LoginStep {
        Session {
            token: String,
            payload: Value,
        },
        NeedsTwoFactor {
            display_name: String,
            challenge: capiba_store::auth_repo::EmailOtpChallengeCreated,
        },
    }

    let step = run_dual_db(&state, move |id_conn, pub_conn| {
        let acc = verify_citizen_credentials(id_conn, &body.cpf, &body.password, &pepper)?;
        if acc.two_factor_email_enabled
            && let Some(ref target_email) = acc.email
        {
            let ch =
                create_email_2fa_challenge(id_conn, &acc.id, "login_2fa", target_email, &pepper)?;
            return Ok(LoginStep::NeedsTwoFactor {
                display_name: acc.display_name,
                challenge: ch,
            });
        }
        let (token, expires_at) = create_session_for_account(id_conn, &acc.id)?;
        let citizen = build_citizen_profile_json_with_policy(id_conn, pub_conn, &acc, policy)?;
        let payload = json!({
            "access_token": token,
            "token_type": "bearer",
            "expires_at": expires_at,
            "citizen": citizen,
        });
        Ok(LoginStep::Session { token, payload })
    })
    .await?;

    match step {
        LoginStep::Session { token, payload } => {
            let mut resp_headers = HeaderMap::new();
            resp_headers.insert(SET_COOKIE, build_session_cookie(&token, hsts_enabled));
            Ok((resp_headers, Json(payload)))
        }
        LoginStep::NeedsTwoFactor {
            display_name,
            challenge,
        } => {
            let delivery = send_two_factor_code_email(
                &email_cfg,
                &challenge.target_email,
                &display_name,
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
            Ok((HeaderMap::new(), Json(payload)))
        }
    }
}

pub async fn auth_verify_2fa_handler(
    State(state): State<AppState>,
    Json(body): Json<VerifyTwoFactorReq>,
) -> ApiResult<(HeaderMap, Json<Value>)> {
    let pepper = state.identity_pepper.clone();
    let policy = state.profile_update_policy;
    let hsts_enabled = state.security.hsts_enabled;

    let (maybe_token, payload) = run_dual_db(&state, move |id_conn, pub_conn| {
        let (acc, purpose) =
            verify_email_2fa_challenge(id_conn, &body.challenge_id, &body.code, &pepper)?;
        let citizen = build_citizen_profile_json_with_policy(id_conn, pub_conn, &acc, policy)?;
        if purpose == "verify_email" {
            return Ok((
                None,
                json!({
                    "verified": true,
                    "purpose": purpose,
                    "citizen": citizen,
                }),
            ));
        }
        let (token, expires_at) = create_session_for_account(id_conn, &acc.id)?;
        let payload = json!({
            "access_token": token,
            "token_type": "bearer",
            "expires_at": expires_at,
            "two_factor_verified": true,
            "purpose": purpose,
            "citizen": citizen,
        });
        Ok((Some(token), payload))
    })
    .await?;

    let mut resp_headers = HeaderMap::new();
    if let Some(tok) = maybe_token {
        resp_headers.insert(SET_COOKIE, build_session_cookie(&tok, hsts_enabled));
    }
    Ok((resp_headers, Json(payload)))
}

pub async fn auth_resend_2fa_handler(
    State(state): State<AppState>,
    Json(body): Json<ResendTwoFactorReq>,
) -> ApiResult<Json<Value>> {
    let pepper = state.identity_pepper.clone();
    let email_cfg = state.email.clone();
    let (display_name, challenge) = run_identity_db(&state, move |id_conn| {
        let (acc, ch) = resend_email_2fa_challenge(id_conn, &body.challenge_id, &pepper)?;
        Ok((acc.display_name, ch))
    })
    .await?;

    let delivery = send_two_factor_code_email(
        &email_cfg,
        &challenge.target_email,
        &display_name,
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
    let pepper = state.identity_pepper.clone();
    let email_cfg = state.email.clone();
    let (display_name, challenge) = run_identity_db(&state, move |id_conn| {
        let acc = require_citizen_sync(id_conn, token.as_deref())?;
        let target_email = acc.email.clone().ok_or_else(|| StoreError::Auth {
            status: 422,
            message: String::from("Cadastre um e-mail na sua conta antes de solicitar confirmação."),
        })?;
        let ch =
            create_email_2fa_challenge(id_conn, &acc.id, "verify_email", &target_email, &pepper)?;
        Ok((acc.display_name, ch))
    })
    .await?;

    let delivery = send_two_factor_code_email(
        &email_cfg,
        &challenge.target_email,
        &display_name,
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

fn append_redirect_query(base: &str, pairs: &[(&str, &str)]) -> String {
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
        {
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
        return out;
    }
    String::from("/")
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

    let return_to = query
        .return_to
        .unwrap_or_else(|| state.govbr.frontend_url.clone());
    let oauth_state = run_identity_db(&state, move |id_conn| {
        create_govbr_oauth_state(id_conn, &return_to)
    })
    .await?;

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

    let (expected_nonce, pkce_verifier, return_to) =
        run_identity_db(&state, move |id_conn| consume_govbr_oauth_state(id_conn, &state_param))
            .await?;

    let claims = state
        .govbr
        .exchange_code_and_fetch_claims(code, &pkce_verifier, &expected_nonce)
        .await?;

    let pepper = state.identity_pepper.clone();
    let policy = state.profile_update_policy;
    let hsts_enabled = state.security.hsts_enabled;

    enum CallbackResult {
        LoggedIn {
            token: String,
            expires_at: String,
            citizen: Value,
        },
        Pending {
            pending_token: String,
            cpf_masked: String,
            display_name: String,
            email: Option<String>,
            email_masked: Option<String>,
            email_verified: bool,
            govbr_level: Option<String>,
        },
    }

    let outcome = run_dual_db(&state, move |id_conn, pub_conn| {
        match resolve_or_prepare_govbr_login(id_conn, claims, &pepper)? {
            GovBrLoginOutcome::Authenticated(acc) => {
                let (token, expires_at) = create_session_for_account(id_conn, &acc.id)?;
                let citizen =
                    build_citizen_profile_json_with_policy(id_conn, pub_conn, &acc, policy)?;
                Ok(CallbackResult::LoggedIn {
                    token,
                    expires_at,
                    citizen,
                })
            }
            GovBrLoginOutcome::PendingRegistration {
                pending_token,
                cpf_masked,
                display_name,
                email,
                email_masked,
                email_verified,
                govbr_level,
            } => Ok(CallbackResult::Pending {
                pending_token,
                cpf_masked,
                display_name,
                email,
                email_masked,
                email_verified,
                govbr_level,
            }),
        }
    })
    .await?;

    match outcome {
        CallbackResult::LoggedIn {
            token,
            expires_at,
            citizen,
        } => {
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
        CallbackResult::Pending {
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
                append_redirect_query(&dest_base, &[("govbr_pending", &pending_token)]);
            Ok(Redirect::temporary(&target).into_response())
        }
    }
}

pub async fn auth_govbr_pending_handler(
    State(state): State<AppState>,
    Query(query): Query<GovBrPendingQuery>,
) -> ApiResult<Json<Value>> {
    let preview = run_identity_db(&state, move |id_conn| {
        get_govbr_pending_signup_preview(id_conn, &query.token)
    })
    .await?;
    Ok(Json(preview))
}

pub async fn auth_govbr_complete_registration_handler(
    State(state): State<AppState>,
    Json(body): Json<CompleteGovBrRegistrationReq>,
) -> ApiResult<(StatusCode, HeaderMap, Json<Value>)> {
    let pepper = state.identity_pepper.clone();
    let policy = state.profile_update_policy;
    let hsts_enabled = state.security.hsts_enabled;

    let (token, payload) = run_dual_db(&state, move |id_conn, pub_conn| {
        let (acc, token, expires_at) = complete_govbr_registration(
            id_conn,
            pub_conn,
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
