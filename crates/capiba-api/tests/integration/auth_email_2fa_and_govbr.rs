#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{Form, State as AxumState};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64_STANDARD, URL_SAFE_NO_PAD};
use capiba_api::email::EmailConfig;
use capiba_api::govbr::GovBrConfig;
use capiba_api::{AppState, create_router};
use capiba_core::sha256::sha256;
use capiba_etl::run_offline_fixture;
use reqwest::Url;
use serde_json::{Value, json};
use tower::ServiceExt;

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        builder = builder.header("authorization", format!("Bearer {t}"));
    }
    let req = if let Some(b) = body {
        builder
            .header("content-type", "application/json")
            .body(Body::from(b.to_string()))
            .expect("req")
    } else {
        builder.body(Body::empty()).expect("req")
    };
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let st = resp.status();
    let hdrs = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("bytes");
    let val = serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null);
    (st, hdrs, val)
}

#[tokio::test]
async fn email_registration_and_login_2fa_via_webhook_and_profile_verification() {
    let tmp = std::env::temp_dir().join(format!("capiba_email_2fa_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("brasil.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");
    run_offline_fixture(&db_path, &static_dir).expect("fixture");

    let sent_emails: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&sent_emails);
    let webhook_router = Router::new().route(
        "/send",
        post(move |headers: HeaderMap, Json(payload): Json<Value>| {
            let captured = Arc::clone(&captured);
            async move {
                assert_eq!(
                    headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok()),
                    Some("Bearer webhook-secret-token")
                );
                captured.lock().expect("lock").push(payload);
                (StatusCode::OK, Json(json!({ "ok": true })))
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind webhook");
    let addr = listener.local_addr().expect("addr");
    let webhook_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, webhook_router).await;
    });

    let mut state = AppState::new(
        db_path,
        static_dir,
        web_dir,
        String::from("email-2fa-salt-strong"),
        "email-2fa-seed-strong",
    )
    .expect("state");
    state.email = EmailConfig {
        webhook_url: Some(format!("http://{addr}/send")),
        webhook_token: Some(String::from("webhook-secret-token")),
        dev_mode: false,
        expose_dev_code: false,
        ..EmailConfig::default()
    };

    let app = create_router(state);

    // 1. Registration with email requires email 2FA and does NOT issue cookie before confirmation
    let (st, hdrs, reg) = send(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        Some(json!({
            "cpf": "52998224725",
            "password": "senha-forte-email",
            "display_name": "Maria do E-mail",
            "email": "Maria.Capiba@Exemplo.COM.BR",
            "housing_status": "fixed_residence",
            "cep": "50740-000",
            "address_street": "Rua da Várzea, 100",
            "address_neighborhood": "Várzea",
            "territory_id": "br-pe-recife-varzea"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "register failed: {reg}");
    assert_eq!(reg["requires_two_factor"], true);
    assert_eq!(reg["purpose"], "register_verify");
    assert!(reg.get("access_token").is_none());
    assert!(reg.get("dev_otp_code").is_none());
    assert!(!hdrs.contains_key("set-cookie"));

    let ch1 = reg["challenge_id"].as_str().unwrap().to_owned();
    let otp1 = {
        let guard = sent_emails.lock().expect("lock");
        assert_eq!(guard.len(), 1);
        assert_eq!(guard[0]["to"], "maria.capiba@exemplo.com.br");
        guard[0]["code"].as_str().unwrap().to_owned()
    };

    // 2. Wrong code fails with 401
    let (st_bad, _, err_bad) = send(
        &app,
        Method::POST,
        "/api/auth/2fa/verify",
        None,
        Some(json!({
            "challenge_id": ch1,
            "code": if otp1 == "000000" { "111111" } else { "000000" }
        })),
    )
    .await;
    assert_eq!(st_bad, StatusCode::UNAUTHORIZED, "expected 401: {err_bad}");

    // 3. Correct code completes verification, issues SameSite=Strict cookie, and enables email_verified
    let (st_ok, hdrs_ok, verified) = send(
        &app,
        Method::POST,
        "/api/auth/2fa/verify",
        None,
        Some(json!({
            "challenge_id": ch1,
            "code": otp1
        })),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK, "2fa verify failed: {verified}");
    assert_eq!(verified["two_factor_verified"], true);
    assert_eq!(verified["citizen"]["email"], "maria.capiba@exemplo.com.br");
    assert_eq!(verified["citizen"]["email_verified"], true);
    assert_eq!(verified["citizen"]["two_factor_email_enabled"], true);
    let cookie = hdrs_ok
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(cookie.contains("capiba_session="));
    assert!(cookie.contains("SameSite=Strict"));

    // 4. Replay of the same 2FA code is rejected
    let (st_rep, _, _) = send(
        &app,
        Method::POST,
        "/api/auth/2fa/verify",
        None,
        Some(json!({
            "challenge_id": ch1,
            "code": otp1
        })),
    )
    .await;
    assert_eq!(st_rep, StatusCode::UNAUTHORIZED);

    // 5. Duplicate e-mail on registration returns 409 Conflict
    let (st_dup, _, _) = send(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        Some(json!({
            "cpf": "11144477735",
            "password": "outra-senha-123",
            "display_name": "Outro Usuário",
            "email": "maria.capiba@exemplo.com.br",
            "housing_status": "unhoused_nomadic_choice",
            "address_neighborhood": "Várzea",
            "territory_id": "br-pe-recife-varzea"
        })),
    )
    .await;
    assert_eq!(st_dup, StatusCode::CONFLICT);

    // 6. Login usando e-mail dispara novo 2FA
    let (st_login, hdrs_login, login_res) = send(
        &app,
        Method::POST,
        "/api/auth/login",
        None,
        Some(json!({
            "cpf": "maria.capiba@exemplo.com.br",
            "password": "senha-forte-email"
        })),
    )
    .await;
    assert_eq!(st_login, StatusCode::OK, "login failed: {login_res}");
    assert_eq!(login_res["requires_two_factor"], true);
    assert_eq!(login_res["purpose"], "login_2fa");
    assert!(!hdrs_login.contains_key("set-cookie"));

    let ch2 = login_res["challenge_id"].as_str().unwrap().to_owned();
    let otp2 = {
        let guard = sent_emails.lock().expect("lock");
        assert_eq!(guard.len(), 2);
        guard[1]["code"].as_str().unwrap().to_owned()
    };

    let (st_v2, _, v2) = send(
        &app,
        Method::POST,
        "/api/auth/2fa/verify",
        None,
        Some(json!({
            "challenge_id": ch2,
            "code": otp2
        })),
    )
    .await;
    assert_eq!(st_v2, StatusCode::OK, "login 2fa verify failed: {v2}");
    let bearer = v2["access_token"].as_str().unwrap().to_owned();

    // 7. Updating email in profile resets email_verified=false and allows new authenticated verification
    let (st_upd, _, upd) = send(
        &app,
        Method::PATCH,
        "/api/auth/me",
        Some(&bearer),
        Some(json!({
            "email": "novo.email@exemplo.com.br"
        })),
    )
    .await;
    assert_eq!(st_upd, StatusCode::OK, "update email failed: {upd}");
    assert_eq!(upd["email"], "novo.email@exemplo.com.br");
    assert_eq!(upd["email_verified"], false);

    let (st_sv, _, sv) = send(
        &app,
        Method::POST,
        "/api/auth/email/send-verification",
        Some(&bearer),
        None,
    )
    .await;
    assert_eq!(st_sv, StatusCode::OK, "send verification failed: {sv}");
    let ch3 = sv["challenge_id"].as_str().unwrap().to_owned();
    let otp3 = {
        let guard = sent_emails.lock().expect("lock");
        assert_eq!(guard.len(), 3);
        assert_eq!(guard[2]["to"], "novo.email@exemplo.com.br");
        guard[2]["code"].as_str().unwrap().to_owned()
    };

    let (st_v3, _, v3) = send(
        &app,
        Method::POST,
        "/api/auth/2fa/verify",
        None,
        Some(json!({
            "challenge_id": ch3,
            "code": otp3
        })),
    )
    .await;
    assert_eq!(st_v3, StatusCode::OK, "verify_email failed: {v3}");
    assert_eq!(v3["verified"], true);
    assert_eq!(v3["citizen"]["email_verified"], true);

    webhook_handle.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[derive(Clone)]
struct MockGovBrState {
    expected_challenge: Arc<Mutex<String>>,
    expected_nonce: Arc<Mutex<String>>,
}

#[tokio::test]
async fn govbr_oidc_pkce_full_flow_new_and_existing_citizen() {
    let tmp = std::env::temp_dir().join(format!("capiba_govbr_oidc_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("brasil.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");
    run_offline_fixture(&db_path, &static_dir).expect("fixture");

    let expected_challenge = Arc::new(Mutex::new(String::new()));
    let expected_nonce = Arc::new(Mutex::new(String::new()));
    let mock_state = MockGovBrState {
        expected_challenge: Arc::clone(&expected_challenge),
        expected_nonce: Arc::clone(&expected_nonce),
    };

    let mock_govbr = Router::new()
        .route(
            "/token",
            post(
                |AxumState(st): AxumState<MockGovBrState>,
                 headers: HeaderMap,
                 Form(form): Form<Vec<(String, String)>>| async move {
                    let expected_auth = format!(
                        "Basic {}",
                        B64_STANDARD.encode("capiba-client-id:capiba-client-secret")
                    );
                    assert_eq!(
                        headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok()),
                        Some(expected_auth.as_str())
                    );
                    let verifier = form
                        .iter()
                        .find(|(k, _)| k == "code_verifier")
                        .map(|(_, v)| v.as_str())
                        .expect("code_verifier");
                    let computed_challenge = URL_SAFE_NO_PAD.encode(sha256(verifier.as_bytes()));
                    assert_eq!(
                        computed_challenge,
                        *st.expected_challenge.lock().expect("lock")
                    );

                    let nonce = st.expected_nonce.lock().expect("lock").clone();
                    let header_b64 = URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#);
                    let payload_b64 = URL_SAFE_NO_PAD.encode(
                        json!({
                            "sub": "52998224725",
                            "nonce": nonce,
                            "acr": "ouro"
                        })
                        .to_string(),
                    );
                    let id_token = format!("{header_b64}.{payload_b64}.sig");
                    Json(json!({
                        "access_token": "mock-govbr-at",
                        "token_type": "Bearer",
                        "id_token": id_token
                    }))
                },
            ),
        )
        .route(
            "/userinfo",
            get(|headers: HeaderMap| async move {
                assert_eq!(
                    headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok()),
                    Some("Bearer mock-govbr-at")
                );
                Json(json!({
                    "sub": "52998224725",
                    "cpf": "52998224725",
                    "name": "Cidadã Gov.br Ouro",
                    "email": "ouro.cidada@gov.exemplo.br",
                    "email_verified": true,
                    "acr": "ouro"
                }))
            }),
        )
        .with_state(mock_state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind govbr mock");
    let addr = listener.local_addr().expect("addr");
    let mock_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_govbr).await;
    });

    let mut state = AppState::new(
        db_path,
        static_dir,
        web_dir,
        String::from("govbr-oidc-salt-strong"),
        "govbr-oidc-seed-strong",
    )
    .expect("state");
    state.govbr = GovBrConfig {
        client_id: Some(String::from("capiba-client-id")),
        client_secret: Some(String::from("capiba-client-secret")),
        redirect_uri: Some(String::from("https://capiba.org/api/auth/govbr/callback")),
        authorize_url: format!("http://{addr}/authorize"),
        token_url: format!("http://{addr}/token"),
        userinfo_url: format!("http://{addr}/userinfo"),
        scopes: String::from("openid email profile govbr_confiabilidades"),
        frontend_url: String::from("/"),
        enabled: true,
    };

    let app = create_router(state);

    // 1. Config never leaks client_secret
    let (st_cfg, _, cfg) = send(&app, Method::GET, "/api/auth/govbr/config", None, None).await;
    assert_eq!(st_cfg, StatusCode::OK);
    assert_eq!(cfg["enabled"], true);
    assert_eq!(cfg["pkce_method"], "S256");
    assert!(cfg.get("client_secret").is_none());

    // 2. /start?mode=json gera state, nonce e PKCE challenge S256
    let (st_start, _, start_res) =
        send(&app, Method::GET, "/api/auth/govbr/start?mode=json", None, None).await;
    assert_eq!(st_start, StatusCode::OK, "govbr start failed: {start_res}");
    let auth_url = Url::parse(start_res["authorize_url"].as_str().unwrap()).expect("url");
    let oauth_state = auth_url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    let nonce = auth_url
        .query_pairs()
        .find(|(k, _)| k == "nonce")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    let challenge = auth_url
        .query_pairs()
        .find(|(k, _)| k == "code_challenge")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    *expected_challenge.lock().expect("lock") = challenge;
    *expected_nonce.lock().expect("lock") = nonce;

    // 3. Callback for unregistered CPF returns pending_registration
    let cb_uri = format!(
        "/api/auth/govbr/callback?code=auth-code-1&state={}&mode=json",
        oauth_state
    );
    let (st_cb, _, cb) = send(&app, Method::GET, &cb_uri, None, None).await;
    assert_eq!(st_cb, StatusCode::OK, "govbr callback failed: {cb}");
    assert_eq!(cb["status"], "pending_registration");
    let pending_tok = cb["pending_token"].as_str().unwrap().to_owned();

    // 4. State replay is rejected with 400
    let (st_replay, _, _) = send(&app, Method::GET, &cb_uri, None, None).await;
    assert_eq!(st_replay, StatusCode::BAD_REQUEST);

    // 5. Preview + completion of territorial binding create the account and issue session cookie
    let (st_prev, _, prev) = send(
        &app,
        Method::GET,
        &format!("/api/auth/govbr/pending?token={pending_tok}"),
        None,
        None,
    )
    .await;
    assert_eq!(st_prev, StatusCode::OK, "pending preview failed: {prev}");
    assert_eq!(prev["govbr_level"], "ouro");

    let (st_comp, hdrs_comp, comp) = send(
        &app,
        Method::POST,
        "/api/auth/govbr/complete-registration",
        None,
        Some(json!({
            "pending_token": pending_tok,
            "housing_status": "fixed_residence",
            "cep": "50740-000",
            "address_street": "Rua da Várzea, 200",
            "address_neighborhood": "Várzea",
            "territory_id": "br-pe-recife-varzea"
        })),
    )
    .await;
    assert_eq!(st_comp, StatusCode::CREATED, "complete govbr failed: {comp}");
    assert_eq!(comp["citizen"]["govbr_linked"], true);
    assert_eq!(comp["citizen"]["govbr_level"], "ouro");
    assert_eq!(comp["citizen"]["email_verified"], true);
    assert_eq!(comp["citizen"]["two_factor_email_enabled"], true);
    assert!(hdrs_comp.contains_key("set-cookie"));

    // 6. Second login via Gov.br authenticates directly without pending step
    let (_, _, start2) =
        send(&app, Method::GET, "/api/auth/govbr/start?mode=json", None, None).await;
    let auth_url2 = Url::parse(start2["authorize_url"].as_str().unwrap()).expect("url2");
    let state2 = auth_url2
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    let nonce2 = auth_url2
        .query_pairs()
        .find(|(k, _)| k == "nonce")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    let challenge2 = auth_url2
        .query_pairs()
        .find(|(k, _)| k == "code_challenge")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    *expected_challenge.lock().expect("lock") = challenge2;
    *expected_nonce.lock().expect("lock") = nonce2;

    let (st_cb2, hdrs_cb2, cb2) = send(
        &app,
        Method::GET,
        &format!("/api/auth/govbr/callback?code=auth-code-2&state={state2}&mode=json"),
        None,
        None,
    )
    .await;
    assert_eq!(st_cb2, StatusCode::OK, "2nd govbr callback failed: {cb2}");
    assert_eq!(cb2["status"], "authenticated");
    assert_eq!(cb2["citizen"]["govbr_linked"], true);
    assert!(hdrs_cb2.contains_key("set-cookie"));

    mock_handle.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn pwa_email_2fa_and_govbr_contract() {
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");
    let index_html = std::fs::read_to_string(web_dir.join("index.html")).expect("read index.html");
    let auth_js = std::fs::read_to_string(web_dir.join("js/auth.js")).expect("read auth.js");

    for needle in [
        "reg-email",
        "edit-email",
        "edit-two-factor-email",
        "auth-2fa-view",
        "auth-2fa-code",
        "btn-govbr-login",
        "govbr-complete-form",
    ] {
        assert!(index_html.contains(needle), "index.html missing {needle}");
    }

    for endpoint in [
        "/api/auth/2fa/verify",
        "/api/auth/2fa/resend",
        "/api/auth/email/send-verification",
        "/api/auth/govbr/config",
        "/api/auth/govbr/start",
        "/api/auth/govbr/pending",
        "/api/auth/govbr/complete-registration",
    ] {
        assert!(auth_js.contains(endpoint), "auth.js missing {endpoint}");
    }
}
