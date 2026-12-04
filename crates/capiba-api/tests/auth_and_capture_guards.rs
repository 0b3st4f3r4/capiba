#![forbid(unsafe_code)]

use std::path::PathBuf;

use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::{Json, Router, routing::post};
use capiba_api::security::validate_startup_secrets;
use capiba_api::{AppState, create_router};
use capiba_etl::run_offline_fixture;
use capiba_store::env_file::EnvSource;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use tower::ServiceExt;

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        builder = builder.header("authorization", format!("Bearer {t}"));
    }
    for (k, v) in headers {
        builder = builder.header(*k, *v);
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
async fn unauthenticated_mutations_blocked_operator_guards_and_cors_allowlist() {
    let tmp = std::env::temp_dir().join(format!("capiba_api_guards_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("guards.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    run_offline_fixture(&db_path, &static_dir).expect("fixture");

    let op_sk = SigningKey::from_bytes(&[77u8; 32]);
    let op_pk_hex = hex::encode(op_sk.verifying_key().to_bytes());

    let mut state = AppState::new(
        db_path.clone(),
        static_dir,
        web_dir,
        String::from("guards-salt-strong"),
        "guards-seed-strong",
    )
    .expect("state");
    state.operator_public_keys_hex = vec![op_pk_hex.clone()];

    // Also register an authority Ed25519 pubkey in official_channels_json
    let auth_sk = SigningKey::from_bytes(&[88u8; 32]);
    let auth_pk_hex = hex::encode(auth_sk.verifying_key().to_bytes());
    {
        let conn = capiba_store::db::open_connection(&db_path).expect("open db");
        conn.execute(
            "UPDATE authority_units SET official_channels_json = ?1 WHERE id = 'sec-educ-recife'",
            [json!({ "public_key_hex": auth_pk_hex }).to_string()],
        )
        .expect("set auth pubkey");
    }

    let app = create_router(state);

    // 1. Register citizen + create a signal to target in route checks
    let (st, _, reg) = send(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        &[],
        Some(json!({
            "cpf": "52998224725",
            "password": "senha-forte-guards",
            "display_name": "Cidadã Guards",
            "housing_status": "fixed_residence",
            "cep": "51220-000",
            "address_street": "Av Dois Rios, 50",
            "address_neighborhood": "Ibura",
            "territory_id": "br-pe-recife-ibura"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let citizen_tok = reg["access_token"].as_str().unwrap().to_owned();

    let (st, _, sig) = send(
        &app,
        Method::POST,
        "/api/signals",
        Some(&citizen_tok),
        &[],
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "facility_id": "fac-cmei-ibura",
            "severity": 4,
            "summary": "Falta de energia elétrica no CMEI Ibura há dois dias."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let signal_id = sig["signal_id"].as_str().unwrap().to_owned();

    // 2. ALL unauthenticated mutating & admin routes MUST return 401
    let unauth_cases: Vec<(Method, String, Option<Value>)> = vec![
        (
            Method::GET,
            String::from("/api/auth/me"),
            None,
        ),
        (
            Method::PATCH,
            String::from("/api/auth/me"),
            Some(json!({ "display_name": "Anon" })),
        ),
        (
            Method::POST,
            String::from("/api/auth/logout"),
            None,
        ),
        (
            Method::POST,
            String::from("/api/auth/eligibility-pass"),
            Some(json!({ "territory_id": "br-pe-recife-ibura", "ephemeral_pubkey_hex": op_pk_hex })),
        ),
        (
            Method::POST,
            String::from("/api/auth/temporary-stays"),
            Some(json!({ "territory_id": "br-pe-recife-rpa1", "stay_reason": "travel", "duration_days": 5 })),
        ),
        (
            Method::DELETE,
            String::from("/api/auth/temporary-stays/nonexistent"),
            None,
        ),
        (
            Method::POST,
            String::from("/api/signals"),
            Some(json!({ "territory_id": "br-pe-recife-ibura", "severity": 3, "summary": "Sinal sem auth" })),
        ),
        (
            Method::POST,
            format!("/api/signals/{signal_id}/corroborate"),
            Some(json!({ "corroborator_type": "community_org", "community_org_id": "org-rpa6-ibura-em-rede" })),
        ),
        (
            Method::POST,
            format!("/api/signals/{signal_id}/me-too"),
            Some(json!({ "note": "Sem auth" })),
        ),
        (
            Method::POST,
            format!("/api/signals/{signal_id}/authorities"),
            Some(json!({
                "authority_unit_id": "sec-educ-recife",
                "raci_role": "consulted",
                "activation_stage": 1,
                "added_by_org_id": "org-rpa6-ibura-em-rede",
                "justification": "Sem auth"
            })),
        ),
        (
            Method::POST,
            format!("/api/signals/{signal_id}/dossier"),
            None,
        ),
        (
            Method::POST,
            format!("/api/signals/{signal_id}/respond"),
            Some(json!({ "authority_unit_id": "sec-educ-recife", "summary": "Resposta sem auth" })),
        ),
        (
            Method::POST,
            format!("/api/signals/{signal_id}/contest"),
            Some(json!({ "summary": "Contestação sem auth" })),
        ),
        (
            Method::POST,
            format!("/api/signals/{signal_id}/escalate"),
            Some(json!({ "summary": "Escalonamento sem auth" })),
        ),
        (
            Method::POST,
            format!("/api/signals/{signal_id}/confirm-resolution"),
            Some(json!({ "summary": "Confirmação sem auth" })),
        ),
        (
            Method::POST,
            String::from("/api/audit/field-audits"),
            Some(json!({
                "territory_id": "br-pe-recife-ibura",
                "contract_id": "ct-rec-edu-merenda-2025",
                "finding_status": "irregularity_found",
                "summary": "Vistoria sem auth",
                "evidence_hash": "abc"
            })),
        ),
        (
            Method::POST,
            String::from("/api/authorities/sec-educ-recife/official-channels"),
            Some(json!({
                "community_org_id": "org-rpa6-ibura-em-rede",
                "channel_type": "ouvidoria",
                "channel_value": "https://ouvidoria.recife.pe.gov.br/"
            })),
        ),
        (
            Method::POST,
            String::from("/api/ledger/checkpoints"),
            Some(json!({ "external_anchor_ref": "anon" })),
        ),
        (
            Method::POST,
            String::from("/api/municipalities/activate"),
            Some(json!({ "ibge_code": "2927408", "online": false })),
        ),
        (
            Method::GET,
            String::from("/api/municipalities/search?q=salvador&sync=true"),
            None,
        ),
    ];

    for (method, uri, body) in unauth_cases {
        let (st, _, resp) = send(&app, method.clone(), &uri, None, &[], body).await;
        assert_eq!(
            st,
            StatusCode::UNAUTHORIZED,
            "expected 401 for unauthenticated {method} {uri}, got {st}: {resp}"
        );
    }

    // 3. Read-only municipality search without sync=true remains public (200)
    let (st, _, _) = send(
        &app,
        Method::GET,
        "/api/municipalities/search?q=salvador",
        None,
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 4. Regular citizen cannot invoke operator-restricted endpoints when operator keys are configured (403)
    for (method, uri, body) in [
        (
            Method::POST,
            String::from("/api/ledger/checkpoints"),
            Some(json!({ "external_anchor_ref": "citizen" })),
        ),
        (
            Method::POST,
            String::from("/api/municipalities/activate"),
            Some(json!({ "ibge_code": "2927408", "online": false })),
        ),
        (
            Method::GET,
            String::from("/api/municipalities/search?q=salvador&sync=true"),
            None,
        ),
        (
            Method::POST,
            String::from("/api/authorities/sec-educ-recife/official-channels"),
            Some(json!({
                "community_org_id": "org-rpa6-ibura-em-rede",
                "channel_type": "ouvidoria",
                "channel_value": "https://ouvidoria.recife.pe.gov.br/"
            })),
        ),
    ] {
        let (st, _, resp) = send(&app, method.clone(), &uri, Some(&citizen_tok), &[], body).await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "expected 403 for citizen on operator route {method} {uri}: {resp}"
        );
    }

    // 5. Operator Ed25519 signature unlocks operator routes and blocks replay
    let cp_nonce = "cp-nonce-001";
    let cp_msg = format!("capiba:checkpoint:v1|op-anchor|{cp_nonce}");
    let cp_sig = hex::encode(op_sk.sign(cp_msg.as_bytes()).to_bytes());
    let (st, _, _) = send(
        &app,
        Method::POST,
        "/api/ledger/checkpoints",
        None,
        &[
            ("x-capiba-operator-pubkey", &op_pk_hex),
            ("x-capiba-operator-sig", &cp_sig),
            ("x-capiba-nonce", cp_nonce),
        ],
        Some(json!({ "external_anchor_ref": "op-anchor" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Replay of same operator nonce blocked (401)
    let (st, _, _) = send(
        &app,
        Method::POST,
        "/api/ledger/checkpoints",
        None,
        &[
            ("x-capiba-operator-pubkey", &op_pk_hex),
            ("x-capiba-operator-sig", &cp_sig),
            ("x-capiba-nonce", cp_nonce),
        ],
        Some(json!({ "external_anchor_ref": "op-anchor" })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 6. /respond rejects citizen without official protocol ref (403), accepts authority Ed25519 sig
    // First corroborate via operator OSC sig so signal reaches alert_ready
    let corr_nonce = "corr-op-1";
    let corr_msg = format!("capiba:corroborate-org:v1|{signal_id}|org-rpa6-ibura-em-rede|{corr_nonce}");
    let corr_sig = hex::encode(op_sk.sign(corr_msg.as_bytes()).to_bytes());
    let (st, _, _) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{signal_id}/corroborate"),
        None,
        &[
            ("x-capiba-operator-pubkey", &op_pk_hex),
            ("x-capiba-operator-sig", &corr_sig),
            ("x-capiba-nonce", corr_nonce),
        ],
        Some(json!({
            "corroborator_type": "community_org",
            "community_org_id": "org-rpa6-ibura-em-rede"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, _) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{signal_id}/respond"),
        Some(&citizen_tok),
        &[],
        Some(json!({
            "authority_unit_id": "sec-educ-recife",
            "summary": "Tentativa sem protocolo oficial"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let auth_nonce = "auth-resp-1";
    let auth_msg = format!("capiba:respond:v1|{signal_id}|sec-educ-recife|{auth_nonce}");
    let auth_sig = hex::encode(auth_sk.sign(auth_msg.as_bytes()).to_bytes());
    let (st, _, resp_ok) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{signal_id}/respond"),
        None,
        &[
            ("x-capiba-pubkey", &auth_pk_hex),
            ("x-capiba-signature", &auth_sig),
            ("x-capiba-nonce", auth_nonce),
        ],
        Some(json!({
            "authority_unit_id": "sec-educ-recife",
            "summary": "Equipe técnica enviada ao CMEI."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "authority-signed respond failed: {resp_ok}");
    assert_eq!(resp_ok["payload"]["verified_by_authority"], true);

    // 7. CORS allowlist check
    let (st, hdrs_ok, _) = send(
        &app,
        Method::GET,
        "/api/health",
        None,
        &[("origin", "http://localhost:8080")],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs_ok["access-control-allow-origin"], "http://localhost:8080");
    assert_eq!(hdrs_ok["access-control-allow-credentials"], "true");

    let (st, hdrs_bad, _) = send(
        &app,
        Method::GET,
        "/api/health",
        None,
        &[("origin", "https://evil.example")],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!hdrs_bad.contains_key("access-control-allow-origin"));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn assistant_byok_precedence_ssrf_and_startup_secrets_fail_closed() {
    let tmp = std::env::temp_dir().join(format!("capiba_api_byok_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("byok.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    let mock_router = Router::new().route(
        "/chat/completions",
        post(|headers: HeaderMap, Json(payload): Json<Value>| async move {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            let model = payload["model"].as_str().unwrap_or("");
            Json(json!({
                "model": model,
                "choices": [{ "message": { "role": "assistant", "content": format!("auth={auth}") } }]
            }))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_router).await;
    });

    let mut state = AppState::new(
        db_path,
        static_dir,
        web_dir,
        String::from("byok-salt"),
        "byok-seed",
    )
    .expect("state");
    state.search.deepseek_base_url = format!("http://{addr}");
    state.search.deepseek_api_key = Some(String::from("sk-server-fallback"));
    let app = create_router(state);

    // 1. Anonymous without BYOK fails with 401 when server key is configured
    let (st, _, _) = send(
        &app,
        Method::POST,
        "/api/assistant/ask",
        None,
        &[],
        Some(json!({ "prompt": "Teste anônimo" })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 2. BYOK overrides server key even when server key is set
    let (st, _, byok_res) = send(
        &app,
        Method::POST,
        "/api/assistant/ask",
        None,
        &[
            ("x-deepseek-api-key", "sk-user-byok"),
            ("x-llm-model", "custom-model-v1"),
        ],
        Some(json!({ "prompt": "Teste BYOK" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "BYOK ask failed: {byok_res}");
    assert_eq!(byok_res["model"], "custom-model-v1");
    assert!(byok_res["answer"].as_str().unwrap().contains("Bearer sk-user-byok"));

    // 3. SSRF protection on x-llm-base-url
    for bad_url in [
        "http://api.openai.com/v1",
        "https://169.254.169.254/latest",
        "https://10.0.0.1/v1",
        "https://127.0.0.1:8080/v1",
        "https://localhost:11434/v1",
    ] {
        let (st, _, err) = send(
            &app,
            Method::POST,
            "/api/assistant/ask",
            None,
            &[
                ("x-deepseek-api-key", "sk-user-byok"),
                ("x-llm-base-url", bad_url),
            ],
            Some(json!({ "prompt": "Teste SSRF" })),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "expected SSRF rejection for {bad_url}: {err}");
    }

    // 4. Fail-closed startup secrets check on non-loopback bind
    let weak_env = EnvSource::parse("CAPIBA_SALT=capiba-dev-salt-brasil-v1\n");
    assert!(validate_startup_secrets("0.0.0.0:8000", &weak_env).is_err());
    assert!(validate_startup_secrets("127.0.0.1:8000", &weak_env).is_ok());

    let allow_dev_env = EnvSource::parse("CAPIBA_ALLOW_INSECURE_DEV_SECRETS=true\n");
    assert!(validate_startup_secrets("0.0.0.0:8000", &allow_dev_env).is_ok());

    let strong_env = EnvSource::parse(
        "CAPIBA_SALT=prod-salt-999\nCAPIBA_IDENTITY_PEPPER=prod-pepper-888\nCAPIBA_SIGNING_SEED=prod-seed-777\n",
    );
    assert!(validate_startup_secrets("0.0.0.0:8000", &strong_env).is_ok());

    handle.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}
