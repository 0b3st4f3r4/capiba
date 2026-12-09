#![forbid(unsafe_code)]

use std::path::PathBuf;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use capiba_api::scheduler::run_merkle_anchor_once;
use capiba_api::security::{CSP_POLICY, HSTS_VALUE, SecurityConfig};
use capiba_api::{AppState, create_router, create_router_with_security};
use capiba_etl::run_offline_fixture;
use capiba_store::pqc::{HybridPublicKeyInfo, HybridSignatureEnvelope, verify_with_public_key};
use serde_json::{Value, json};
use tower::ServiceExt;

async fn send_json_with_headers(
    app: &axum::Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        builder = builder.header("authorization", format!("Bearer {t}"));
    }
    for (k, v) in extra_headers {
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
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("bytes");
    let val = serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null);
    (status, headers, val)
}

async fn send_json(
    app: &axum::Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (status, _headers, val) = send_json_with_headers(app, method, uri, token, &[], body).await;
    (status, val)
}

#[tokio::test]
async fn full_brazil_e2e_pqc_inclusion_gps_matrix3d_antishadow_and_pwa_contract() {
    let tmp = std::env::temp_dir().join(format!("capiba_api_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("brasil.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    let report = run_offline_fixture(&db_path, &static_dir).expect("etl");
    assert_eq!(report.territories_count, 103);
    assert_eq!(report.contracts_count, 5);

    let auth_sk = ed25519_dalek::SigningKey::from_bytes(&[61u8; 32]);
    let auth_pk_hex = hex::encode(auth_sk.verifying_key().to_bytes());
    let osc_sk = ed25519_dalek::SigningKey::from_bytes(&[62u8; 32]);
    let osc_pk_hex = hex::encode(osc_sk.verifying_key().to_bytes());
    {
        let conn = capiba_store::db::open_connection(&db_path).expect("open e2e db");
        let ch_raw: String = conn
            .query_row(
                "SELECT official_channels_json FROM authority_units WHERE id = 'sec-educ-recife'",
                [],
                |r| r.get(0),
            )
            .expect("channels");
        let mut ch_val: Value = serde_json::from_str(&ch_raw).unwrap_or_else(|_| json!({}));
        ch_val["ed25519_pubkey_hex"] = json!(auth_pk_hex);
        conn.execute(
            "UPDATE authority_units SET official_channels_json = ?1 WHERE id = 'sec-educ-recife'",
            [ch_val.to_string()],
        )
        .expect("set e2e auth pubkey");
        conn.execute(
            "UPDATE community_orgs SET public_key_pem = ?1 WHERE id = 'org-rpa6-ibura-em-rede'",
            [osc_pk_hex.as_str()],
        )
        .expect("set e2e osc pubkey");
    }

    let state = AppState::new(
        db_path.clone(),
        static_dir.clone(),
        web_dir.clone(),
        String::from("e2e-salt-brasil"),
        "e2e-pqc-signing-seed",
    )
    .expect("state");
    let op_sk = ed25519_dalek::SigningKey::from_bytes(&[91_u8; 32]);
    let op_pk_hex = hex::encode(op_sk.verifying_key().to_bytes());
    let mut op_state = state.clone();
    op_state.operator_public_keys_hex = vec![op_pk_hex.clone()];
    let op_app = create_router(op_state);
    let app = create_router(state);

    // 1. Health & PQC Public Key
    let (st, health) = send_json(&app, Method::GET, "/api/health", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(health["status"], "ok");
    assert_eq!(health["ledger_valid"], true);
    assert_eq!(health["signature_scheme"], "ed25519+ml-dsa-65");

    let (st, pubkey_val) = send_json(&app, Method::GET, "/api/crypto/public-key", None, None).await;
    assert_eq!(st, StatusCode::OK);
    let pub_info: HybridPublicKeyInfo = serde_json::from_value(pubkey_val).expect("pub info");
    assert_eq!(pub_info.signature_scheme, "ed25519+ml-dsa-65");

    // 2. Gov.br status + Domains + Territories + Territory Dossier
    let (st, gov) = send_json(&app, Method::GET, "/api/auth/govbr/status", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(gov["sovereign_cpf_login_always_enabled"], true);

    let (st, domains) = send_json(&app, Method::GET, "/api/domains", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(domains.as_array().unwrap().len(), 10);

    let (st, rpas) = send_json(
        &app,
        Method::GET,
        "/api/territories?level=rpa_or_district",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rpas.as_array().unwrap().len(), 6);

    let (st, terr_dossier) = send_json(
        &app,
        Method::GET,
        "/api/territories/br-pe-recife-rpa6/dossier",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(terr_dossier["signals"].is_array());
    assert!(terr_dossier["indicators"].as_array().unwrap().len() >= 10);

    // 3. Unhoused citizen registration (no required ZIP) + Argon2id Login + HttpOnly Cookie + unique CPF
    let (st, reg_headers, reg1) = send_json_with_headers(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        &[],
        Some(json!({
            "cpf": "52998224725",
            "password": "senha-cidada-segura",
            "display_name": "Joana do Coque",
            "housing_status": "unhoused_vulnerability",
            "address_neighborhood": "Ilha Joana Bezerra",
            "reference_facility_id": "fac-cras-rpa1"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "register failed: {reg1}");
    let token1 = reg1["access_token"].as_str().unwrap().to_owned();
    let reg_cookie = reg_headers
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(reg_cookie.contains("capiba_session="), "expected Set-Cookie: {reg_cookie}");
    assert!(reg_cookie.contains("HttpOnly"));
    assert!(reg_cookie.contains("SameSite=Strict"));
    assert_eq!(reg1["citizen"]["cpf_masked"], "***.***.***-25");

    // Cookie authentication works on /api/auth/me without Bearer header
    let cookie_pair = reg_cookie.split(';').next().unwrap();
    let (st, _, me_cookie) = send_json_with_headers(
        &app,
        Method::GET,
        "/api/auth/me",
        None,
        &[("cookie", cookie_pair)],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "cookie auth failed: {me_cookie}");
    assert_eq!(me_cookie["cpf_masked"], "***.***.***-25");

    // Duplicate CPF must return 409
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        Some(json!({
            "cpf": "529.982.247-25",
            "password": "outra-senha",
            "display_name": "Clone",
            "housing_status": "unhoused_nomadic_choice",
            "address_neighborhood": "Boa Vista"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Login
    let (st, login) = send_json(
        &app,
        Method::POST,
        "/api/auth/login",
        None,
        Some(json!({
            "cpf": "529.982.247-25",
            "password": "senha-cidada-segura"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let _tok_login = login["access_token"].as_str().unwrap();

    // /api/auth/me
    let (st, me) = send_json(&app, Method::GET, "/api/auth/me", Some(&token1), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(me["housing_status"], "unhoused_vulnerability");

    // 4. In-memory location resolution (/api/location/resolve)
    let (st, loc) = send_json(
        &app,
        Method::POST,
        "/api/location/resolve",
        None,
        Some(json!({
            "lat": -8.1265,
            "lon": -34.9382,
            "accuracy_m": 25.0
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(loc["within_recife"], true);
    assert_eq!(loc["nearest_rpa"]["id"], "br-pe-recife-rpa6");

    // 5. Out-of-base territory block (403) + unlock via Temporary Stay
    let (st, denied) = send_json(
        &app,
        Method::POST,
        "/api/signals",
        Some(&token1),
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "facility_id": "fac-cmei-ibura",
            "severity": 4,
            "summary": "Falta de merenda na creche do Ibura há dez dias consecutivos."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(denied["code"], "territory_not_eligible");

    // Declare temporary stay in RPA 6
    let (st, stay) = send_json(
        &app,
        Method::POST,
        "/api/auth/temporary-stays",
        Some(&token1),
        Some(json!({
            "territory_id": "br-pe-recife-rpa6",
            "stay_reason": "family_care",
            "duration_days": 15
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let stay_id = stay["id"].as_str().unwrap().to_owned();

    // 6. Guardrail ECA/LGPD (422 + Disque 100)
    let (st, priv_err) = send_json(
        &app,
        Method::POST,
        "/api/signals",
        Some(&token1),
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "policy_domain_code": "infancia_juventude",
            "severity": 5,
            "summary": "Suspeita de abuso sexual infantil contra a criança João na rua."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(priv_err["requires_official_redirect"], true);

    // 7. 3D Matrix preview + Signal submission with GPS (zero lat/lon persisted)
    let (st, prev) = send_json(
        &app,
        Method::POST,
        "/api/signals/preview-routing",
        None,
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "facility_id": "fac-cmei-ibura",
            "demand_nature": "service_or_infrastructure_gap"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let targets = prev["targets"].as_array().unwrap();
    assert!(targets.iter().any(|t| t["assignment_origin"] == "tse_territorial_rule"));
    assert!(targets.iter().any(|t| t["status"] == "reference_only"));

    let (st, sig) = send_json(
        &app,
        Method::POST,
        "/api/signals",
        Some(&token1),
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "facility_id": "fac-cmei-ibura",
            "severity": 4,
            "summary": "Falta de merenda escolar e infiltração grave no refeitório do CMEI Ibura.",
            "external_protocol_channel": "conecta_recife_156",
            "external_protocol_code": "156-2026-0042",
            "device_lat": -8.1264,
            "device_lon": -34.9381,
            "device_accuracy_m": 20.0
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "submit signal failed: {sig}");
    let signal_id = sig["signal_id"].as_str().unwrap().to_owned();

    // Verify that GPS was never persisted in audit_ledger or in the signal
    let (st, detail) = send_json(
        &app,
        Method::GET,
        &format!("/api/signals/{signal_id}"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(detail["location_verification_status"], "gps_matched");
    assert!(detail["events"].is_array());
    assert_eq!(detail["corroborations"]["total"], 0);
    let detail_str = detail.to_string();
    assert!(!detail_str.contains("-8.1264"));
    assert!(!detail_str.contains("-34.9381"));

    // 8. Similar signals + Me-too by 2nd citizen + CSO corroboration
    let (st, sim) = send_json(
        &app,
        Method::GET,
        "/api/signals/similar?territory_id=br-pe-recife-ibura&policy_domain_code=educacao",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sim.as_array().unwrap().len(), 1);

    let (st, reg2) = send_json(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        Some(json!({
            "cpf": "11144477735",
            "password": "outra-senha-segura",
            "display_name": "Carlos do Ibura",
            "housing_status": "fixed_residence",
            "cep": "51220-000",
            "address_street": "Av Dois Rios, 100",
            "address_neighborhood": "Ibura"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let token2 = reg2["access_token"].as_str().unwrap().to_owned();

    let (st, mt) = send_json(
        &app,
        Method::POST,
        &format!("/api/signals/{signal_id}/me-too"),
        Some(&token2),
        Some(json!({ "note": "Meu filho também ficou sem merenda esta semana." })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(mt["algedonic_score"].as_f64().unwrap() > 4.0);

    use ed25519_dalek::Signer;
    let corr_n = "e2e-osc-corr-1";
    let corr_m = format!("capiba:corroborate-org:v1|{signal_id}|org-rpa6-ibura-em-rede|{corr_n}");
    let corr_s = hex::encode(osc_sk.sign(corr_m.as_bytes()).to_bytes());
    let (st, _, org_corr) = send_json_with_headers(
        &app,
        Method::POST,
        &format!("/api/signals/{signal_id}/corroborate"),
        Some(&token1),
        &[
            ("x-capiba-org-pubkey", &osc_pk_hex),
            ("x-capiba-org-signature", &corr_s),
            ("x-capiba-nonce", corr_n),
        ],
        Some(json!({
            "corroborator_type": "community_org",
            "community_org_id": "org-rpa6-ibura-em-rede",
            "note": "Confirmado em visita comunitária presencial."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "osc corroborate failed: {org_corr}");
    assert_eq!(org_corr["trust_tier"], "alert_ready");

    // 9. System 3* (High-Value Silence) + Field Audit + Financial Divergence Alert
    let (st, silent_q) =
        send_json(&app, Method::GET, "/api/audit/silent-high-value", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(!silent_q.as_array().unwrap().is_empty());

    let (st, _) = send_json(
        &app,
        Method::POST,
        "/api/audit/field-audits",
        Some(&token1),
        Some(json!({
            "community_org_id": "org-rpa6-ibura-em-rede",
            "territory_id": "br-pe-recife-ibura",
            "contract_id": "ct-rec-edu-merenda-2025",
            "facility_id": "fac-cmei-ibura",
            "finding_status": "irregularity_found",
            "summary": "Desabastecimento constatado em cozinha mesmo com 82% pago."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, div_contracts) = send_json(
        &app,
        Method::GET,
        "/api/capital/contracts?divergence_only=true",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!div_contracts.as_array().unwrap().is_empty());

    let (st, loa) = send_json(&app, Method::GET, "/api/capital/loa", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(loa.as_array().unwrap().len(), 5);

    // 10. Verifiable dossier with publicly verified hybrid PQC signature (ed25519+ml-dsa-65)!
    //     Sub-municipal signal restricts public/citizen dossier (403); operator Ed25519 succeeds (200).
    let (st_cit_dos, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/signals/{signal_id}/dossier"),
        Some(&token1),
        None,
    )
    .await;
    assert_eq!(st_cit_dos, StatusCode::FORBIDDEN);

    let dos_n = "e2e-dos-nonce-1";
    let dos_m = format!("capiba:dossier:v1|{signal_id}|{dos_n}");
    let dos_s = hex::encode(op_sk.sign(dos_m.as_bytes()).to_bytes());
    let (st, _, dossier) = send_json_with_headers(
        &op_app,
        Method::POST,
        &format!("/api/signals/{signal_id}/dossier"),
        None,
        &[
            ("x-capiba-operator-pubkey", &op_pk_hex),
            ("x-capiba-operator-sig", &dos_s),
            ("x-capiba-nonce", dos_n),
        ],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "operator dossier failed: {dossier}");
    let ver = &dossier["verification"];
    let env = HybridSignatureEnvelope {
        signature_scheme: ver["signature_scheme"].as_str().unwrap().to_owned(),
        ed25519_signature_hex: ver["ed25519_signature_hex"].as_str().unwrap().to_owned(),
        ml_dsa_65_signature_hex: ver["ml_dsa_65_signature_hex"].as_str().unwrap().to_owned(),
        combined_signature_hex: ver["combined_signature_hex"].as_str().unwrap().to_owned(),
    };
    let signed_msg = ver["signed_message"].as_str().unwrap();
    assert!(verify_with_public_key(&pub_info, signed_msg.as_bytes(), &env));
    assert!(dossier["formal_letter_text"].as_str().unwrap().contains("OFÍCIO"));
    assert_eq!(
        dossier["capital_context"]["financial_oversight_triggered"],
        true
    );

    // 11. Anti-greenwashing: signed official response -> contestation (stage 2) -> new signed response -> community confirmation
    let auth_n1 = "e2e-auth-resp-1";
    let auth_m1 = format!("capiba:respond:v1|{signal_id}|sec-educ-recife|{auth_n1}");
    let auth_s1 = hex::encode(auth_sk.sign(auth_m1.as_bytes()).to_bytes());
    let ev_e2e_1 = capiba_core::sha256::sha256_hex(b"oficio-e2e-0042");
    let (st, _, resp_sig) = send_json_with_headers(
        &app,
        Method::POST,
        &format!("/api/signals/{signal_id}/respond"),
        None,
        &[
            ("x-capiba-pubkey", &auth_pk_hex),
            ("x-capiba-signature", &auth_s1),
            ("x-capiba-nonce", auth_n1),
        ],
        Some(json!({
            "authority_unit_id": "sec-educ-recife",
            "summary": "Lote emergencial em trâmite.",
            "evidence_hash": ev_e2e_1
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "respond failed: {resp_sig}");

    let cnt_n = "e2e-osc-cnt-1";
    let cnt_m = format!("capiba:osc-contest:v1|{signal_id}|org-rpa6-ibura-em-rede|{cnt_n}");
    let cnt_s = hex::encode(osc_sk.sign(cnt_m.as_bytes()).to_bytes());
    let (st, _, cnt_res) = send_json_with_headers(
        &app,
        Method::POST,
        &format!("/api/signals/{signal_id}/contest"),
        Some(&token1),
        &[
            ("x-capiba-org-pubkey", &osc_pk_hex),
            ("x-capiba-org-signature", &cnt_s),
            ("x-capiba-nonce", cnt_n),
        ],
        Some(json!({
            "community_org_id": "org-rpa6-ibura-em-rede",
            "contested_authority_id": "sec-educ-recife",
            "summary": "Insumos não chegaram ao CMEI após o prazo."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "contest failed: {cnt_res}");

    // After contestation (escalated), new signed official response moves to response_under_review before confirmation
    let auth_n2 = "e2e-auth-resp-2";
    let auth_m2 = format!("capiba:respond:v1|{signal_id}|sec-educ-recife|{auth_n2}");
    let auth_s2 = hex::encode(auth_sk.sign(auth_m2.as_bytes()).to_bytes());
    let ev_e2e_2 = capiba_core::sha256::sha256_hex(b"oficio-e2e-0043");
    let (st, _, resp_sig2) = send_json_with_headers(
        &app,
        Method::POST,
        &format!("/api/signals/{signal_id}/respond"),
        None,
        &[
            ("x-capiba-pubkey", &auth_pk_hex),
            ("x-capiba-signature", &auth_s2),
            ("x-capiba-nonce", auth_n2),
        ],
        Some(json!({
            "authority_unit_id": "sec-educ-recife",
            "summary": "Lote emergencial entregue e refeitório reformado.",
            "evidence_hash": ev_e2e_2
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "respond 2 failed: {resp_sig2}");

    let cnf_n = "e2e-osc-cnf-1";
    let cnf_m = format!("capiba:osc-confirm_resolution:v1|{signal_id}|org-rpa6-ibura-em-rede|{cnf_n}");
    let cnf_s = hex::encode(osc_sk.sign(cnf_m.as_bytes()).to_bytes());
    let ev_cnf = capiba_core::sha256::sha256_hex(b"termo-confirm-e2e-0044");
    let (st, _, cnf_res) = send_json_with_headers(
        &app,
        Method::POST,
        &format!("/api/signals/{signal_id}/confirm-resolution"),
        Some(&token1),
        &[
            ("x-capiba-org-pubkey", &osc_pk_hex),
            ("x-capiba-org-signature", &cnf_s),
            ("x-capiba-nonce", cnf_n),
        ],
        Some(json!({
            "community_org_id": "org-rpa6-ibura-em-rede",
            "summary": "Merenda normalizada e refeitório reparado.",
            "evidence_hash": ev_cnf
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "confirm failed: {cnf_res}");

    // 11b. Phase 3 — Axis F: audited official channel curation (rejects .com, accepts .gov.br) + PQC protocol pack
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/api/authorities/sec-educ-recife/official-channels",
        Some(&token1),
        Some(json!({
            "community_org_id": "org-rpa6-ibura-em-rede",
            "channel_type": "ouvidoria",
            "channel_value": "https://ouvidoria-falsa.com/recife",
            "justification": "Teste de domínio não oficial"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Citizen-only session without OSC/operator Ed25519 signature MUST fail 403
    let (st_cit_ch, _) = send_json(
        &app,
        Method::POST,
        "/api/authorities/sec-educ-recife/official-channels",
        Some(&token1),
        Some(json!({
            "community_org_id": "org-rpa6-ibura-em-rede",
            "channel_type": "ouvidoria_oficial",
            "channel_value": "https://ouvidoria.recife.pe.gov.br/",
            "justification": "Tentativa sem assinatura Ed25519 da OSC."
        })),
    )
    .await;
    assert_eq!(st_cit_ch, StatusCode::FORBIDDEN);

    let ch_nonce = "e2e-osc-ch-1";
    let ch_msg = "capiba:official-channel:v1|sec-educ-recife|ouvidoria_oficial|https://ouvidoria.recife.pe.gov.br/|e2e-osc-ch-1";
    let ch_sig = hex::encode(osc_sk.sign(ch_msg.as_bytes()).to_bytes());
    let (st, _, ch_ok) = send_json_with_headers(
        &app,
        Method::POST,
        "/api/authorities/sec-educ-recife/official-channels",
        Some(&token1),
        &[
            ("x-capiba-org-pubkey", &osc_pk_hex),
            ("x-capiba-org-signature", &ch_sig),
            ("x-capiba-nonce", ch_nonce),
        ],
        Some(json!({
            "community_org_id": "org-rpa6-ibura-em-rede",
            "channel_type": "ouvidoria_oficial",
            "channel_value": "https://ouvidoria.recife.pe.gov.br/",
            "justification": "Canal validado na página institucional da Prefeitura do Recife."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "official-channels failed: {ch_ok}");
    assert_eq!(
        ch_ok["official_channels"]["ouvidoria_oficial"],
        "https://ouvidoria.recife.pe.gov.br/"
    );
    assert!(ch_ok["ledger_seq"].as_i64().unwrap() > 0);

    let (st_unauth_dp, _) = send_json(
        &app,
        Method::GET,
        &format!("/api/signals/{signal_id}/dispatch-pack"),
        None,
        None,
    )
    .await;
    assert_eq!(st_unauth_dp, StatusCode::FORBIDDEN);

    let dp_nonce = "e2e-dp-nonce-1";
    let dp_msg = format!("capiba:dispatch-pack:v1|{signal_id}|{dp_nonce}");
    let dp_sig = hex::encode(op_sk.sign(dp_msg.as_bytes()).to_bytes());
    let (st, _hdrs, dpack) = send_json_with_headers(
        &op_app,
        Method::GET,
        &format!("/api/signals/{signal_id}/dispatch-pack"),
        None,
        &[
            ("x-capiba-operator-pubkey", &op_pk_hex),
            ("x-capiba-operator-sig", &dp_sig),
            ("x-capiba-nonce", dp_nonce),
        ],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "dispatch-pack failed: {dpack}");
    assert_eq!(dpack["falabr_url"], "https://falabr.cgu.gov.br/");
    assert_eq!(dpack["signature_scheme"], "ed25519+ml-dsa-65");
    assert!(dpack["oficio_markdown"].as_str().unwrap().contains("OFÍCIO CÍVICO ALGEDÔNICO"));
    assert_eq!(dpack["payload_sha256"].as_str().unwrap().len(), 64);
    assert!(!dpack["signature_hex"].as_str().unwrap().is_empty());

    // 12. 4D Anti-Shadow Reputation across all 5 entity profiles
    for etype in ["authority", "facility", "territory", "mandate", "contractor"] {
        let (st, rank) = send_json(
            &app,
            Method::GET,
            &format!("/api/reputation/rankings?entity_type={etype}&limit=5"),
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "ranking {etype} failed");
        let arr = rank.as_array().unwrap();
        assert!(!arr.is_empty(), "ranking {etype} empty");
        let eid = arr[0]["entity_id"].as_str().unwrap();
        let (st, prof) = send_json(
            &app,
            Method::GET,
            &format!("/api/reputation/{etype}/{eid}"),
            None,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "profile {etype}/{eid} failed");
        assert!(prof["reputation"]["axis_verdicts"].is_object());
    }

    // 13. Cancel stay + Logout + PQC Merkle Checkpoint + Verify Ledger
    let (st, _) = send_json(
        &app,
        Method::DELETE,
        &format!("/api/auth/temporary-stays/{stay_id}"),
        Some(&token1),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, out_hdrs, _) = send_json_with_headers(
        &app,
        Method::POST,
        "/api/auth/logout",
        Some(&token1),
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let clear_cookie = out_hdrs
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(clear_cookie.contains("Max-Age=0"));

    let (st, cp) = send_json(
        &app,
        Method::POST,
        "/api/ledger/checkpoints",
        Some(&token2),
        Some(json!({ "external_anchor_ref": "e2e-anchor" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(cp["signature_scheme"], "ed25519+ml-dsa-65");

    let (st, ver_out) = send_json(&app, Method::GET, "/api/ledger/verify", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ver_out["valid"], true);

    // 14. Static GeoJSON & PWA index.html served directly by Axum
    let req_index = Request::builder().uri("/").body(Body::empty()).unwrap();
    let resp_index = app.clone().oneshot(req_index).await.unwrap();
    assert_eq!(resp_index.status(), StatusCode::OK);

    let req_geo = Request::builder()
        .uri("/static-data/municipalities/br-pe-recife.geojson")
        .body(Body::empty())
        .unwrap();
    let resp_geo = app.clone().oneshot(req_geo).await.unwrap();
    assert_eq!(resp_geo.status(), StatusCode::OK);

    let resp_uf_css = app
        .clone()
        .oneshot(Request::builder().uri("/uf-themes.css").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp_uf_css.status(), StatusCode::OK);

    let resp_uf_js = app
        .clone()
        .oneshot(Request::builder().uri("/js/uf-theme.js").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp_uf_js.status(), StatusCode::OK);

    let uf_themes_css = std::fs::read_to_string(web_dir.join("uf-themes.css"))
        .expect("read web/uf-themes.css");
    let uf_theme_js = std::fs::read_to_string(web_dir.join("js/uf-theme.js"))
        .expect("read web/js/uf-theme.js");
    assert!(
        uf_theme_js.contains("export function getSignalTerm"),
        "web/js/uf-theme.js should export getSignalTerm"
    );
    assert!(
        uf_theme_js.contains("export function applyUfSignalLabels"),
        "web/js/uf-theme.js should export applyUfSignalLabels"
    );
    assert!(
        uf_theme_js.contains("export const SIGNAL_TAB_ICONS"),
        "web/js/uf-theme.js should export SIGNAL_TAB_ICONS"
    );
    for uf in [
        "AC", "AL", "AM", "AP", "BA", "CE", "DF", "ES", "GO", "MA", "MG", "MS", "MT", "PA",
        "PB", "PE", "PI", "PR", "RJ", "RN", "RO", "RR", "RS", "SC", "SE", "SP", "TO",
    ] {
        let needle = format!(":root[data-uf=\"{uf}\"]");
        assert!(
            uf_themes_css.contains(&needle),
            "web/uf-themes.css should define theme for {uf} ({needle})"
        );
        let uf_prefix = format!("  {uf}: {{");
        let uf_line = uf_theme_js
            .lines()
            .find(|line| line.starts_with(&uf_prefix))
            .unwrap_or_else(|| panic!("web/js/uf-theme.js should define {uf} in UF_THEMES"));
        assert!(
            uf_line.contains("signalTerm:")
                && uf_line.contains("tabLabel:")
                && uf_line.contains("tabIcon:"),
            "web/js/uf-theme.js should define signalTerm, tabLabel, and tabIcon for {uf}"
        );
    }

    // 15. Automated PWA contract audit: concatenate web/app.js + web/js/*.js + web/offline-queue.js
    let mut pwa_js = std::fs::read_to_string(web_dir.join("app.js")).expect("read web/app.js");
    let web_js_dir = web_dir.join("js");
    if web_js_dir.is_dir() {
        let mut js_paths: Vec<PathBuf> = std::fs::read_dir(&web_js_dir)
            .expect("read web/js")
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("js"))
            .collect();
        js_paths.sort();
        for js_path in js_paths {
            let chunk = std::fs::read_to_string(&js_path)
                .unwrap_or_else(|e| panic!("read {}: {e}", js_path.display()));
            pwa_js.push('\n');
            pwa_js.push_str(&chunk);
        }
    }
    let offline_queue_path = web_dir.join("offline-queue.js");
    if offline_queue_path.is_file() {
        let chunk =
            std::fs::read_to_string(&offline_queue_path).expect("read web/offline-queue.js");
        pwa_js.push('\n');
        pwa_js.push_str(&chunk);
    }
    for expected_path in [
        "/api/auth/me",
        "/api/auth/login",
        "/api/auth/register",
        "/api/auth/logout",
        "/api/auth/temporary-stays",
        "/api/location/resolve",
        "/api/territories",
        "/api/domains",
        "/api/community-orgs",
        "/api/facilities",
        "/api/signals/preview-routing",
        "/api/signals/similar",
        "/api/signals",
        "/api/reputation/rankings",
        "/api/audit/silent-high-value",
        "/api/audit/field-audits",
        "/api/ledger/verify",
        "/api/ledger/checkpoints",
        "/api/states/overview",
        "/api/municipalities/compare",
        "/api/capital/contracts",
        "/api/capital/qsa-alerts",
        "/api/capital/amendments",
        "/api/search/web",
        "/api/assistant/config",
        "/api/assistant/ask",
        "/api/notifications/algedonic",
        "/dispatch-pack",
        "/official-channels",
    ] {
        assert!(
            pwa_js.contains(expected_path),
            "PWA (web/app.js + web/js/*.js + web/offline-queue.js) should reference {expected_path}"
        );
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn national_multicity_e2e_salvador_manaus_and_interior_city() {
    let tmp = std::env::temp_dir().join(format!("capiba_api_national_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("brasil.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    let state = AppState::new(
        db_path.clone(),
        static_dir.clone(),
        web_dir.clone(),
        String::from("national-salt-br"),
        "national-pqc-seed-br",
    )
    .expect("state");
    let op_sk = ed25519_dalek::SigningKey::from_bytes(&[92_u8; 32]);
    let op_pk_hex = hex::encode(op_sk.verifying_key().to_bytes());
    let mut op_state = state.clone();
    op_state.operator_public_keys_hex = vec![op_pk_hex.clone()];
    let op_app = create_router(op_state);
    let app = create_router(state);

    // 1. 27 Brazilian states (UFs)
    let (st, states) = send_json(&app, Method::GET, "/api/states", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(states.as_array().unwrap().len(), 27);

    // 2. Search national catalog (offline fallback already includes 27 capitals + regional hubs)
    let (st, search) = send_json(
        &app,
        Method::GET,
        "/api/municipalities/search?q=salvador&sync=false",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let arr = search.as_array().unwrap();
    assert!(!arr.is_empty());
    assert_eq!(arr[0]["ibge_code"], "2927408");
    assert_eq!(arr[0]["uf"], "BA");

    // 3. Register initial national citizen to activate municipalities on demand (Salvador/BA, Manaus/AM, Xique-Xique/BA)!
    let (st, admin_reg) = send_json(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        Some(json!({
            "cpf": "11144477735",
            "password": "senha-operacao-123",
            "display_name": "Ana Coordenadora",
            "housing_status": "unhoused_nomadic_choice",
            "territory_id": "br"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "admin register failed: {admin_reg}");
    let act_token = admin_reg["access_token"].as_str().unwrap().to_owned();

    let (st, ssa) = send_json(
        &app,
        Method::POST,
        "/api/municipalities/activate",
        Some(&act_token),
        Some(json!({ "ibge_code": "2927408", "online": false })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "activate salvador failed: {ssa}");
    assert_eq!(ssa["territory_id"], "br-ba-salvador");
    assert_eq!(ssa["uf"], "BA");

    let (st, mao) = send_json(
        &app,
        Method::POST,
        "/api/municipalities/activate",
        Some(&act_token),
        Some(json!({ "ibge_code": "1302603", "online": false })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(mao["territory_id"], "br-am-manaus");

    let (st, xq) = send_json(
        &app,
        Method::POST,
        "/api/municipalities/activate",
        Some(&act_token),
        Some(json!({ "name": "Xique-Xique", "uf": "BA", "online": false })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "activate interior failed: {xq}");
    assert_eq!(xq["territory_id"], "br-ba-xique-xique");

    // 4. Active municipalities list sorted by descending population + Salvador GeoJSON
    let (st, muns) = send_json(&app, Method::GET, "/api/municipalities", None, None).await;
    assert_eq!(st, StatusCode::OK);
    let muns_arr = muns.as_array().unwrap();
    assert_eq!(muns_arr.len(), 3);
    assert_eq!(muns_arr[0]["id"], "br-ba-salvador");
    assert_eq!(muns_arr[1]["id"], "br-am-manaus");
    assert_eq!(muns_arr[2]["id"], "br-ba-xique-xique");
    assert!(muns_arr[0]["population"].as_i64().unwrap() > muns_arr[1]["population"].as_i64().unwrap());
    assert!(muns_arr[2]["population"].is_null());

    // 4.1 Search by UF sorted by descending population with population field populated
    let (st, ba_search) = send_json(
        &app,
        Method::GET,
        "/api/municipalities/search?uf=BA&sync=false",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let ba_arr = ba_search.as_array().unwrap();
    assert_eq!(ba_arr[0]["ibge_code"], "2927408");
    assert!(ba_arr[0]["population"].as_i64().unwrap() >= 2_000_000);

    let (st, geo) = send_json(
        &app,
        Method::GET,
        "/api/territories/br-ba-salvador/geojson",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(geo["type"], "FeatureCollection");
    assert!(!geo["features"].as_array().unwrap().is_empty());

    // 4.5. Official provenance audit across all 6 axes (zero synthetic data policy)
    let (st, prov) = send_json(
        &app,
        Method::GET,
        "/api/territories/br-ba-salvador/provenance",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "provenance failed: {prov}");
    assert_eq!(prov["zero_synthetic_policy"], true);
    assert_eq!(prov["axes_summary"].as_array().unwrap().len(), 6);
    assert!(prov["pending_connectors"].as_u64().unwrap() > 0);

    // 5. Citizen registers in Salvador/BA (without specifying city/UF — derived automatically!)
    let (st, reg) = send_json(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        Some(json!({
            "cpf": "52998224725",
            "password": "senha-salvador-123",
            "display_name": "Iara de Salvador",
            "housing_status": "unhoused_nomadic_choice",
            "territory_id": "br-ba-salvador"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "register ssa failed: {reg}");
    assert_eq!(reg["citizen"]["address_city"], "Salvador");
    assert_eq!(reg["citizen"]["address_state"], "BA");
    let token = reg["access_token"].as_str().unwrap().to_owned();

    // 6. Signal in Salvador automatically routes to SMS Salvador + MPBA + TCE-BA + TJBA (reference_only)
    let (st, sig_ssa) = send_json(
        &app,
        Method::POST,
        "/api/signals",
        Some(&token),
        Some(json!({
            "territory_id": "br-ba-salvador",
            "policy_domain_code": "saude",
            "severity": 4,
            "summary": "Falta de medicamentos básicos e vacinas na unidade de saúde central de Salvador.",
            "external_protocol_channel": "ouvidoria_156",
            "external_protocol_code": "SSA-156-9001"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "signal ssa failed: {sig_ssa}");
    let targets = sig_ssa["resolved_targets"].as_array().unwrap();
    assert!(targets.iter().any(|t| t["authority_unit_id"] == "sec-saude-ba-salvador"));
    assert!(targets.iter().any(|t| t["authority_unit_id"] == "tce-ba"));
    assert!(targets.iter().any(|t| t["status"] == "reference_only" && t["authority_unit_id"] == "vara-comarca-ba-salvador"));

    // 7. Strict territorial eligibility: Salvador citizen CANNOT submit in Manaus
    //    even with GPS coordinates (bypass removed -> 403), but declaring Temporary Stay authorizes it!
    let (st, _) = send_json(
        &app,
        Method::POST,
        "/api/signals",
        Some(&token),
        Some(json!({
            "territory_id": "br-am-manaus",
            "policy_domain_code": "educacao",
            "severity": 3,
            "summary": "Falta de ventilação em escola municipal de Manaus."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _) = send_json(
        &app,
        Method::POST,
        "/api/signals",
        Some(&token),
        Some(json!({
            "territory_id": "br-am-manaus",
            "policy_domain_code": "educacao",
            "severity": 3,
            "summary": "Tentativa com GPS sem vínculo territorial em Manaus.",
            "device_lat": -3.1190,
            "device_lon": -60.0217,
            "device_accuracy_m": 30.0
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _) = send_json(
        &app,
        Method::POST,
        "/api/auth/temporary-stays",
        Some(&token),
        Some(json!({
            "territory_id": "br-am-manaus",
            "stay_reason": "work_or_study",
            "duration_days": 10
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, sig_mao) = send_json(
        &app,
        Method::POST,
        "/api/signals",
        Some(&token),
        Some(json!({
            "territory_id": "br-am-manaus",
            "policy_domain_code": "educacao",
            "severity": 3,
            "summary": "Falta de climatização em escola municipal durante onda de calor em Manaus.",
            "device_lat": -3.1190,
            "device_lon": -60.0217,
            "device_accuracy_m": 30.0
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "stay+gps manaus signal failed: {sig_mao}");
    let mao_targets = sig_mao["resolved_targets"].as_array().unwrap();
    assert!(mao_targets.iter().any(|t| t["authority_unit_id"] == "sec-educ-am-manaus"));
    assert!(mao_targets.iter().any(|t| t["authority_unit_id"] == "tce-am"));

    // 8. PQC Dossier for Salvador + ranking scoped to Salvador
    //    (With k_eligible < 5 in Salvador, citizen dossier returns 403 while operator Ed25519 succeeds 200.)
    use ed25519_dalek::Signer;
    let sig_id = sig_ssa["signal_id"].as_str().unwrap();
    let (st_ssa_cit, _) = send_json(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/dossier"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(st_ssa_cit, StatusCode::FORBIDDEN);

    let ssa_dos_n = "nat-ssa-dos-1";
    let ssa_dos_m = format!("capiba:dossier:v1|{sig_id}|{ssa_dos_n}");
    let ssa_dos_s = hex::encode(op_sk.sign(ssa_dos_m.as_bytes()).to_bytes());
    let (st, _, dossier) = send_json_with_headers(
        &op_app,
        Method::POST,
        &format!("/api/signals/{sig_id}/dossier"),
        None,
        &[
            ("x-capiba-operator-pubkey", &op_pk_hex),
            ("x-capiba-operator-sig", &ssa_dos_s),
            ("x-capiba-nonce", ssa_dos_n),
        ],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "operator ssa dossier failed: {dossier}");
    assert!(dossier["formal_letter_text"].as_str().unwrap().contains("Salvador"));
    assert_eq!(dossier["verification"]["signature_scheme"], "ed25519+ml-dsa-65");

    let (st, rank_ssa) = send_json(
        &app,
        Method::GET,
        "/api/reputation/rankings?entity_type=authority&territory_id=br-ba-salvador",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let r_arr = rank_ssa.as_array().unwrap();
    assert!(!r_arr.is_empty());
    assert!(r_arr.iter().any(|r| r["entity_id"] == "sec-saude-ba-salvador"));
    assert!(!r_arr.iter().any(|r| r["entity_id"] == "sec-educ-am-manaus"));

    // 9. Home auto-detection by location: user opens home in Porto Alegre/RS
    //    (not yet activated!) -> detects, auto-activates, and returns br-rs-porto-alegre without storing GPS!
    let (st, auto_poa) = send_json(
        &app,
        Method::POST,
        "/api/location/auto-city",
        None,
        Some(json!({
            "lat": -30.0346,
            "lon": -51.2177,
            "accuracy_m": 40.0,
            "online": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "auto-city poa failed: {auto_poa}");
    assert_eq!(auto_poa["detected"], true);
    assert_eq!(auto_poa["auto_activated"], true);
    assert_eq!(auto_poa["municipality_id"], "br-rs-porto-alegre");
    assert_eq!(auto_poa["uf"], "RS");

    // Second call on the same city returns already active (auto_activated = false)
    let (st, auto_poa2) = send_json(
        &app,
        Method::POST,
        "/api/location/auto-city",
        None,
        Some(json!({
            "lat": -30.0400,
            "lon": -51.2200,
            "accuracy_m": 30.0,
            "online": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(auto_poa2["detected"], true);
    assert_eq!(auto_poa2["auto_activated"], false);
    assert_eq!(auto_poa2["municipality_id"], "br-rs-porto-alegre");

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn phase5_states_overview_municipality_compare_and_official_outcome_index() {
    let tmp = std::env::temp_dir().join(format!("capiba_api_phase5_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("phase5.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    let _ = run_offline_fixture(&db_path, &static_dir).expect("offline fixture");

    let state = AppState::new(
        db_path.clone(),
        static_dir.clone(),
        web_dir.clone(),
        String::from("phase5-salt"),
        "phase5-pqc-seed",
    )
    .expect("state");
    let app = create_router(state);

    // Register citizen in Recife to activate Salvador/BA
    let (st, reg_p5) = send_json(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        Some(json!({
            "cpf": "52998224725",
            "password": "senha-phase5-123",
            "display_name": "Cidadã Recife",
            "housing_status": "unhoused_nomadic_choice",
            "territory_id": "br-pe-recife"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let p5_token = reg_p5["access_token"].as_str().unwrap().to_owned();

    // Activate Salvador/BA to compare 2 cities
    let (st, ssa) = send_json(
        &app,
        Method::POST,
        "/api/municipalities/activate",
        Some(&p5_token),
        Some(json!({ "ibge_code": "2927408", "online": false })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "activate salvador failed: {ssa}");

    // 1. GET /api/states/overview -> 27 UFs
    let (st, overview) = send_json(&app, Method::GET, "/api/states/overview", None, None).await;
    assert_eq!(st, StatusCode::OK, "states overview failed: {overview}");
    let ov_arr = overview.as_array().unwrap();
    assert_eq!(ov_arr.len(), 27);
    let pe = ov_arr.iter().find(|s| s["uf"] == "PE").expect("PE in overview");
    assert!(pe["active_municipalities"].as_i64().unwrap() >= 1);
    assert!(pe["facilities_count"].as_i64().unwrap() > 0);

    // 2. GET /api/municipalities/compare (400 validation + 2-city comparison)
    let (st, _) = send_json(
        &app,
        Method::GET,
        "/api/municipalities/compare?ids=",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _) = send_json(
        &app,
        Method::GET,
        "/api/municipalities/compare?ids=a,b,c,d,e,f,g",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, cmp) = send_json(
        &app,
        Method::GET,
        "/api/municipalities/compare?ids=br-pe-recife,br-ba-salvador",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "compare failed: {cmp}");
    let cmp_arr = cmp.as_array().unwrap();
    assert_eq!(cmp_arr.len(), 2);
    assert_eq!(cmp_arr[0]["id"], "br-pe-recife");
    assert_eq!(cmp_arr[1]["id"], "br-ba-salvador");
    assert!(cmp_arr[0]["official_outcome_index"].is_object());
    assert!(cmp_arr[0]["facilities_count"].as_i64().unwrap() > 0);
    assert!(cmp_arr[0]["pncp_contracts_count"].as_i64().unwrap() > 0);

    // 3. official_outcome_index in reputation rankings and profile:
    //    connector_pending does NOT penalize (opacity_penalty_ppm == 0, opacity_alert == false)
    let (st, rank_terr) = send_json(
        &app,
        Method::GET,
        "/api/reputation/rankings?entity_type=territory&territory_id=br-ba-salvador",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "ranking territory failed: {rank_terr}");
    let ssa_rank = rank_terr
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["entity_id"] == "br-ba-salvador")
        .expect("br-ba-salvador in territory rankings");
    assert!(ssa_rank["official_outcome_index"].is_object());
    assert!(
        ssa_rank["official_outcome_index"]["pending_connectors"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert_eq!(ssa_rank["official_outcome_index"]["opacity_penalty_ppm"], 0);
    assert_eq!(ssa_rank["official_outcome_index"]["opacity_alert"], false);

    // Territory profile before and after entity_omission_verified
    let (st, prof_before) = send_json(
        &app,
        Method::GET,
        "/api/reputation/territory/br-pe-recife",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "profile before failed: {prof_before}");
    assert_eq!(prof_before["official_outcome_index"]["opacity_penalty_ppm"], 0);
    assert_eq!(prof_before["official_outcome_index"]["opacity_alert"], false);

    // Insert a verified public-entity omission in territory_data_provenance
    {
        let conn = capiba_store::db::open_connection(&db_path).expect("open db");
        capiba_store::territory_repo::upsert_data_provenance(
            &conn,
            "br-pe-recife",
            "C",
            "pncp_contracts",
            "PNCP — Contratos Públicos",
            "entity_omission_verified",
            Some(2026),
            0,
            Some("https://pncp.gov.br/api/consulta/v1/contratos"),
            None,
            "Omissão verificada em auditoria de teste.",
            "2026-12-03T19:00:00Z",
        )
        .expect("upsert omission");
    }

    let (st, prof_after) = send_json(
        &app,
        Method::GET,
        "/api/reputation/territory/br-pe-recife",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "profile after failed: {prof_after}");
    assert_eq!(
        prof_after["official_outcome_index"]["opacity_penalty_ppm"],
        120_000
    );
    assert_eq!(prof_after["official_outcome_index"]["opacity_alert"], true);
    assert_eq!(
        prof_after["official_outcome_index"]["entity_omissions_verified"],
        1
    );

    // 4. Capital endpoints filtered by territory (including neighborhood -> municipality fallback!)
    let (st, contracts_sub) = send_json(
        &app,
        Method::GET,
        "/api/capital/contracts?territory_id=br-pe-recife-ibura",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!contracts_sub.as_array().unwrap().is_empty());

    let (st, qsa) = send_json(
        &app,
        Method::GET,
        "/api/capital/qsa-alerts?territory_id=br-pe-recife",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(qsa.is_array());

    let (st, amends) = send_json(
        &app,
        Method::GET,
        "/api/capital/amendments?territory_id=br-pe-recife",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(amends.is_array());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn phase6_security_headers_rate_limit_merkle_anchors_and_govbr_config() {
    let tmp = std::env::temp_dir().join(format!("capiba_api_phase6_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("phase6.db");
    let static_dir = tmp.join("static");
    let anchor_path = tmp.join("merkle_anchors.jsonl");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    let _ = run_offline_fixture(&db_path, &static_dir).expect("offline fixture");

    let mut state = AppState::new(
        db_path.clone(),
        static_dir.clone(),
        web_dir.clone(),
        String::from("phase6-salt"),
        "phase6-pqc-seed",
    )
    .expect("state");
    state.scheduler.merkle_anchor_path = anchor_path.clone();

    // Write an extra ledger entry to test run_merkle_anchor_once -> JSONL
    {
        let conn = capiba_store::db::open_connection(&db_path).expect("open db");
        capiba_store::ledger_repo::append_event(
            &conn,
            "phase6_anchor_test",
            "br-pe-recife",
            &json!({"ok": true}),
            None,
        )
        .expect("append event");
    }
    let anchored = run_merkle_anchor_once(&db_path, &anchor_path, state.keypair.as_ref())
        .expect("anchor once")
        .expect("anchor record");
    assert_eq!(anchored.signature_scheme, "ed25519+ml-dsa-65");

    // 1. Default security headers (HSTS disabled by default)
    let app_default = create_router(state.clone());
    let req = Request::builder()
        .uri("/api/health")
        .body(Body::empty())
        .unwrap();
    let resp = app_default.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["content-security-policy"], CSP_POLICY);
    assert_eq!(resp.headers()["x-content-type-options"], "nosniff");
    assert_eq!(resp.headers()["x-frame-options"], "DENY");
    assert_eq!(resp.headers()["referrer-policy"], "no-referrer");
    assert!(resp.headers().contains_key("permissions-policy"));
    assert!(!resp.headers().contains_key("strict-transport-security"));

    // 2. GET /api/ledger/anchors with verifiable PQC signature (manifest + JSONL entry)
    let (st, anchors_val) =
        send_json(&app_default, Method::GET, "/api/ledger/anchors", None, None).await;
    assert_eq!(st, StatusCode::OK, "anchors failed: {anchors_val}");
    assert_eq!(anchors_val["signature_scheme"], "ed25519+ml-dsa-65");
    assert_eq!(anchors_val["ledger_valid"], true);
    assert_eq!(anchors_val["anchors_count"], 1);
    let pub_info: HybridPublicKeyInfo =
        serde_json::from_value(anchors_val["public_key"].clone()).expect("pub_info");
    let manifest_env: HybridSignatureEnvelope =
        serde_json::from_value(anchors_val["manifest_signature"].clone()).expect("manifest_env");
    let manifest_msg = anchors_val["manifest_signed_message"].as_str().unwrap();
    assert!(verify_with_public_key(
        &pub_info,
        manifest_msg.as_bytes(),
        &manifest_env
    ));

    let item = &anchors_val["anchors"][0];
    let item_env: HybridSignatureEnvelope =
        serde_json::from_value(item["signature_envelope"].clone()).expect("item_env");
    let item_msg = item["signed_message"].as_str().unwrap();
    assert!(verify_with_public_key(
        &pub_info,
        item_msg.as_bytes(),
        &item_env
    ));

    // 3. GET /api/auth/govbr/config (never leaks secrets)
    let (st, gov_cfg) =
        send_json(&app_default, Method::GET, "/api/auth/govbr/config", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(gov_cfg["sovereign_cpf_always_enabled"], true);
    assert_eq!(gov_cfg["csrf_state_supported"], true);
    assert!(gov_cfg.get("client_secret").is_none());

    // 4. Strict hardening: HSTS enabled + deterministic 429 rate-limit + Retry-After + trust_proxy
    let strict_app = create_router_with_security(
        state,
        SecurityConfig {
            hsts_enabled: true,
            trust_proxy: true,
            rate_limit_read_per_min: 2,
            rate_limit_write_per_min: 1,
            ..SecurityConfig::default()
        },
    );

    for attempt in 1..=3 {
        let req = Request::builder()
            .uri("/api/health")
            .header("x-forwarded-for", "203.0.113.10")
            .body(Body::empty())
            .unwrap();
        let resp = strict_app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.headers()["strict-transport-security"], HSTS_VALUE);
        assert_eq!(resp.headers()["content-security-policy"], CSP_POLICY);
        if attempt <= 2 {
            assert_eq!(resp.status(), StatusCode::OK);
        } else {
            assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
            let retry_after: u64 = resp.headers()["retry-after"]
                .to_str()
                .unwrap()
                .parse()
                .unwrap();
            assert!(retry_after >= 1);
        }
    }

    // Outro IP via X-Forwarded-For continua permitido (200)
    let req_other_ip = Request::builder()
        .uri("/api/health")
        .header("x-forwarded-for", "203.0.113.11")
        .body(Body::empty())
        .unwrap();
    let resp_other = strict_app.clone().oneshot(req_other_ip).await.unwrap();
    assert_eq!(resp_other.status(), StatusCode::OK);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn phase7_omnibox_web_search_and_deepseek_assistant_api() {
    use axum::extract::Query;
    use axum::http::HeaderMap;
    use axum::routing::{get, post};
    use axum::{Json, Router};

    let tmp = std::env::temp_dir().join(format!("capiba_api_omnibox_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir tmp");
    let db_path = tmp.join("omnibox.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    let mut state = AppState::new(
        db_path,
        static_dir,
        web_dir,
        String::from("omnibox-salt"),
        "omnibox-pqc-seed",
    )
    .expect("state");

    let app_default = create_router(state.clone());

    // 1. Assistant config with no server key configured (does not leak secrets)
    let (st, cfg) = send_json(&app_default, Method::GET, "/api/assistant/config", None, None).await;
    assert_eq!(st, StatusCode::OK, "assistant config failed: {cfg}");
    assert_eq!(cfg["provider"], "deepseek");
    assert_eq!(cfg["server_key_configured"], false);
    assert_eq!(cfg["supports_session_key"], true);
    assert!(cfg.get("api_key").is_none());
    assert!(cfg.get("deepseek_api_key").is_none());

    // 2. Validation of empty / missing inputs (400)
    let (st, _) = send_json(&app_default, Method::GET, "/api/search/web?q=", None, None).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _) = send_json(
        &app_default,
        Method::POST,
        "/api/assistant/ask",
        None,
        Some(json!({ "prompt": "   " })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, missing_key_err) = send_json(
        &app_default,
        Method::POST,
        "/api/assistant/ask",
        None,
        Some(json!({ "prompt": "Como funciona o Piso de Leontief?" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(
        missing_key_err["detail"]
            .as_str()
            .unwrap_or("")
            .contains("DeepSeek")
    );

    // 3. Start local HTTP mock for DuckDuckGo Instant Answer and DeepSeek Chat Completions
    let mock_router = Router::new()
        .route(
            "/",
            get(|Query(params): Query<std::collections::HashMap<String, String>>| async move {
                let q = params.get("q").cloned().unwrap_or_default();
                Json(json!({
                    "Heading": format!("Resumo para {q}"),
                    "AbstractText": "Recife é a capital de Pernambuco e possui dados oficiais no IBGE.",
                    "AbstractSource": "Wikipedia",
                    "AbstractURL": "https://pt.wikipedia.org/wiki/Recife",
                    "Answer": "",
                    "Definition": "",
                    "DefinitionSource": "",
                    "DefinitionURL": "",
                    "RelatedTopics": [
                        {
                            "Text": "Região Metropolitana do Recife",
                            "FirstURL": "https://duckduckgo.com/Recife"
                        }
                    ]
                }))
            }),
        )
        .route(
            "/chat/completions",
            post(|headers: HeaderMap, Json(payload): Json<Value>| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth != "Bearer sk-test-session" {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({ "error": { "message": "invalid key" } })),
                    );
                }
                let user_msg = payload["messages"][1]["content"]
                    .as_str()
                    .unwrap_or("");
                let ans = format!("Resposta simulada DeepSeek para: {user_msg}");
                (
                    StatusCode::OK,
                    Json(json!({
                        "model": "deepseek-chat",
                        "choices": [
                            {
                                "message": {
                                    "role": "assistant",
                                    "content": json!({
                                        "answer": ans,
                                        "claims": [{
                                            "text": "Consulta ancorada ao marco metodológico do Capiba.",
                                            "evidentiality": "deduction",
                                            "source_refs": ["SYS:capiba-methodology"]
                                        }]
                                    }).to_string()
                                }
                            }
                        ],
                        "usage": {
                            "prompt_tokens": 18,
                            "completion_tokens": 12,
                            "total_tokens": 30
                        }
                    })),
                )
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock server");
    let addr = listener.local_addr().expect("local_addr");
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_router).await;
    });

    let mock_base = format!("http://{addr}");
    state.search.ddg_api_url = mock_base.clone();
    state.search.deepseek_base_url = mock_base;
    let app_mocked = create_router(state);

    // 4. GET /api/search/web?q=Recife -> DuckDuckGo preview + full search URL
    let (st, web_res) = send_json(
        &app_mocked,
        Method::GET,
        "/api/search/web?q=Recife",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "web search failed: {web_res}");
    assert_eq!(web_res["instant_available"], true);
    assert_eq!(web_res["heading"], "Resumo para Recife");
    assert_eq!(
        web_res["search_url"],
        "https://duckduckgo.com/?q=Recife"
    );
    assert_eq!(web_res["related_topics"].as_array().unwrap().len(), 1);

    // 5. POST /api/assistant/ask with session X-DeepSeek-Api-Key
    let req_ai = Request::builder()
        .method(Method::POST)
        .uri("/api/assistant/ask")
        .header("content-type", "application/json")
        .header("x-deepseek-api-key", "sk-test-session")
        .body(Body::from(
            json!({
                "prompt": "Qual o papel do Conselho Tutelar?",
                "city_name": "Recife",
                "uf": "PE",
                "signal_term": "Pregão"
            })
            .to_string(),
        ))
        .unwrap();
    let resp_ai = app_mocked.clone().oneshot(req_ai).await.unwrap();
    assert_eq!(resp_ai.status(), StatusCode::OK);
    let ai_bytes = axum::body::to_bytes(resp_ai.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let ai_val: Value = serde_json::from_slice(&ai_bytes).unwrap();
    assert_eq!(ai_val["provider"], "deepseek");
    assert_eq!(ai_val["model"], "deepseek-chat");
    assert_eq!(ai_val["total_tokens"], 30);
    assert!(
        ai_val["answer"]
            .as_str()
            .unwrap()
            .contains("Qual o papel do Conselho Tutelar?")
    );

    server_handle.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn phase7_dotenv_file_configures_deepseek_and_runtime_keys() {
    use axum::http::HeaderMap;
    use axum::routing::post;
    use axum::{Json, Router};

    let tmp = std::env::temp_dir().join(format!("capiba_api_dotenv_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir tmp");
    let db_path = tmp.join("dotenv.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");
    let env_path = tmp.join(".env");

    // Start local DeepSeek mock to validate that the .env key is sent as Bearer
    let mock_router = Router::new().route(
        "/chat/completions",
        post(|headers: HeaderMap, Json(payload): Json<Value>| async move {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if auth != "Bearer sk-from-dotenv-file" {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({ "error": { "message": "invalid key" } })),
                );
            }
            let model = payload["model"].as_str().unwrap_or("");
            (
                StatusCode::OK,
                Json(json!({
                    "model": model,
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": r#"{"answer":"Resposta autenticada via arquivo .env!","claims":[{"text":"Configuração metodológica consultada.","evidentiality":"deduction","source_refs":["SYS:capiba-methodology"]}]}"#
                            }
                        }
                    ],
                    "usage": {
                        "prompt_tokens": 10,
                        "completion_tokens": 8,
                        "total_tokens": 18
                    }
                })),
            )
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock deepseek");
    let addr = listener.local_addr().expect("local_addr");
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_router).await;
    });

    let env_contents = format!(
        "# Arquivo .env de teste\n\
         CAPIBA_DB_PATH={}\n\
         CAPIBA_STATIC_DATA_DIR={}\n\
         CAPIBA_WEB_DIR={}\n\
         CAPIBA_SALT=salt-from-dotenv\n\
         CAPIBA_SIGNING_SEED=seed-from-dotenv\n\
         CAPIBA_HSTS_ENABLED=true\n\
         DEEPSEEK_API_KEY=\"sk-from-dotenv-file\"\n\
         CAPIBA_DEEPSEEK_MODEL=deepseek-reasoner\n\
         CAPIBA_DEEPSEEK_BASE_URL=http://{addr}\n",
        db_path.display(),
        static_dir.display(),
        web_dir.display()
    );
    std::fs::write(&env_path, env_contents).expect("write .env");

    let state = AppState::from_env_file(&env_path).expect("AppState::from_env_file");
    assert!(state.security.hsts_enabled);
    assert_eq!(state.salt, "salt-from-dotenv");
    assert_eq!(state.search.deepseek_model, "deepseek-reasoner");

    let app = create_router(state);

    // 1. GET /api/assistant/config confirms server configured via .env without leaking the key
    let (st, cfg) = send_json(&app, Method::GET, "/api/assistant/config", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(cfg["server_key_configured"], true);
    assert_eq!(cfg["model"], "deepseek-reasoner");
    assert!(cfg.get("api_key").is_none());
    assert!(cfg.get("deepseek_api_key").is_none());

    // 2. Anonymous without BYOK cannot consume server key (401); works with citizen session
    let (st, anon_err) = send_json(
        &app,
        Method::POST,
        "/api/assistant/ask",
        None,
        Some(json!({ "prompt": "Teste anônimo sem BYOK" })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "expected 401: {anon_err}");

    let (st, reg_ai) = send_json(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        Some(json!({
            "cpf": "52998224725",
            "password": "senha-ai-123",
            "display_name": "Usuária IA",
            "housing_status": "unhoused_nomadic_choice",
            "territory_id": "br"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let ai_token = reg_ai["access_token"].as_str().unwrap().to_owned();

    // 3. Authenticated POST /api/assistant/ask works WITHOUT X-DeepSeek-Api-Key header
    let (st, ai_res) = send_json(
        &app,
        Method::POST,
        "/api/assistant/ask",
        Some(&ai_token),
        Some(json!({ "prompt": "Teste de configuração via .env" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "ask via .env failed: {ai_res}");
    assert_eq!(ai_res["model"], "deepseek-reasoner");
    assert_eq!(ai_res["answer"], "Resposta autenticada via arquivo .env!");
    assert_eq!(ai_res["total_tokens"], 18);

    server_handle.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn phase7_citizen_profile_update_and_configurable_monthly_quota() {
    let tmp = std::env::temp_dir().join(format!(
        "capiba_api_profile_quota_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir tmp");
    let db_path = tmp.join("quota.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    let report = run_offline_fixture(&db_path, &static_dir).expect("etl");
    assert!(report.territories_count > 0);

    let env_path = tmp.join(".env");
    let env_contents = format!(
        "CAPIBA_DB_PATH={}\n\
         CAPIBA_STATIC_DATA_DIR={}\n\
         CAPIBA_WEB_DIR={}\n\
         CAPIBA_SALT=quota-salt-brasil\n\
         CAPIBA_SIGNING_SEED=quota-pqc-seed-brasil\n\
         CAPIBA_PROFILE_UPDATES_MAX=2\n\
         CAPIBA_PROFILE_UPDATES_WINDOW_DAYS=30\n",
        db_path.display(),
        static_dir.display(),
        web_dir.display()
    );
    std::fs::write(&env_path, env_contents).expect("write .env");

    let state = AppState::from_env_file(&env_path).expect("AppState::from_env_file");
    assert_eq!(state.profile_update_policy.max_updates, 2);
    assert_eq!(state.profile_update_policy.window_days, 30);
    let app = create_router(state);

    // 1. Register citizen in fixed residence (RPA 4 - Várzea)
    let (st, reg) = send_json(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        Some(json!({
            "cpf": "52998224725",
            "password": "senha-inicial-123",
            "display_name": "Carlos da Várzea",
            "housing_status": "fixed_residence",
            "cep": "50740-000",
            "address_street": "Rua da Várzea, 200",
            "address_neighborhood": "Várzea",
            "territory_id": "br-pe-recife-varzea"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "register failed: {reg}");
    let token = reg["access_token"].as_str().expect("token").to_owned();
    assert_eq!(reg["citizen"]["profile_update_quota"]["max_updates"], 2);
    assert_eq!(reg["citizen"]["profile_update_quota"]["window_days"], 30);
    assert_eq!(reg["citizen"]["profile_update_quota"]["remaining"], 2);
    assert_eq!(reg["citizen"]["profile_update_quota"]["allowed_now"], true);

    // 2. GET /api/auth/me also reflects configured quota
    let (st, me0) = send_json(&app, Method::GET, "/api/auth/me", Some(&token), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(me0["profile_update_quota"]["used_in_window"], 0);
    assert_eq!(me0["profile_update_quota"]["remaining"], 2);

    // 3. No-op update returns 422 and does NOT consume quota
    let (st, noop) = send_json(
        &app,
        Method::PATCH,
        "/api/auth/me",
        Some(&token),
        Some(json!({ "display_name": "Carlos da Várzea" })),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "expected 422 noop: {noop}");

    // 4. 1st valid update (name + CEP) -> 1/2 remaining
    let (st, up1) = send_json(
        &app,
        Method::PATCH,
        "/api/auth/me",
        Some(&token),
        Some(json!({
            "display_name": "Carlos do Cordeiro",
            "cep": "50721-000"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "1st update failed: {up1}");
    assert_eq!(up1["display_name"], "Carlos do Cordeiro");
    assert_eq!(up1["cep"], "50721-000");
    assert_eq!(up1["profile_update_quota"]["used_in_window"], 1);
    assert_eq!(up1["profile_update_quota"]["remaining"], 1);
    assert_eq!(up1["profile_update_quota"]["allowed_now"], true);

    // 5. 2nd update (PUT also accepted): moves base territory to Boa Viagem (RPA 6) and changes password -> 0/2 remaining
    let (st, up2) = send_json(
        &app,
        Method::PUT,
        "/api/auth/me",
        Some(&token),
        Some(json!({
            "territory_id": "br-pe-recife-boa-viagem",
            "address_neighborhood": "Boa Viagem",
            "current_password": "senha-inicial-123",
            "new_password": "nova-senha-segura-456"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "2nd update failed: {up2}");
    assert_eq!(up2["home_rpa"]["id"], "br-pe-recife-rpa6");
    assert_eq!(up2["profile_update_quota"]["used_in_window"], 2);
    assert_eq!(up2["profile_update_quota"]["remaining"], 0);
    assert_eq!(up2["profile_update_quota"]["allowed_now"], false);
    assert!(up2["profile_update_quota"]["next_available_at"].is_string());

    // Confirm login with the new password
    let (st, login_new) = send_json(
        &app,
        Method::POST,
        "/api/auth/login",
        None,
        Some(json!({
            "cpf": "52998224725",
            "password": "nova-senha-segura-456"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "login with new password failed: {login_new}");

    // 6. 3rd attempt within 30-day window must be blocked with HTTP 429 Too Many Requests
    let (st, blocked) = send_json(
        &app,
        Method::PATCH,
        "/api/auth/me",
        Some(&token),
        Some(json!({ "display_name": "Excedendo Cota" })),
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "expected 429 quota lock: {blocked}");

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn phase8_stochology_harness_grounding_paraconsistent_and_guardrails() {
    use axum::http::HeaderMap;
    use axum::routing::post;
    use axum::{Json, Router};

    let tmp = std::env::temp_dir().join(format!("capiba_api_harness_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir tmp");
    let db_path = tmp.join("harness.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    let etl_report = run_offline_fixture(&db_path, &static_dir).expect("fixture");
    assert!(etl_report.territories_count > 0);

    let mock_router = Router::new().route(
        "/chat/completions",
        post(|_headers: HeaderMap, Json(payload): Json<Value>| async move {
            let sys_msg = payload["messages"][0]["content"].as_str().unwrap_or("");
            let user_msg = payload["messages"][1]["content"].as_str().unwrap_or("");
            assert!(
                sys_msg.contains("DOSSIER:br-pe-recife"),
                "system prompt should contain SQLite grounding: {sys_msg}"
            );

            let content = if user_msg.contains("fabricada") {
                json!({
                    "answer": "Resposta com referência fabricada.",
                    "claims": [
                        {
                            "text": "Contrato supostamente irregular.",
                            "evidentiality": "official_record",
                            "source_refs": ["CONTRACT:FAKE-999"]
                        }
                    ],
                    "three_question_filter": {
                        "falsifier": "Auditoria PNCP",
                        "downside_asymmetry": "Risco ao cidadão",
                        "archive_blind_spots": "Dados offline"
                    },
                    "reversible_options": ["Consultar portal"]
                })
                .to_string()
            } else {
                json!({
                    "answer": "Síntese territorial fundamentada para Recife.",
                    "claims": [
                        {
                            "text": "Dossiê municipal de Recife verificado no banco local.",
                            "evidentiality": "official_record",
                            "source_refs": ["DOSSIER:br-pe-recife"]
                        }
                    ],
                    "three_question_filter": {
                        "falsifier": "Vistoria comunitária em campo contradizendo o dossiê.",
                        "downside_asymmetry": "O erro atinge diretamente usuários do SUS e escolas locais.",
                        "archive_blind_spots": "Qualidade cotidiana do atendimento não aparece nos indicadores."
                    },
                    "reversible_options": ["Abrir pregão coletivo no território"]
                })
                .to_string()
            };

            Json(json!({
                "model": "deepseek-chat",
                "choices": [{ "message": { "role": "assistant", "content": content } }],
                "usage": { "prompt_tokens": 50, "completion_tokens": 40, "total_tokens": 90 }
            }))
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock deepseek");
    let addr = listener.local_addr().expect("local_addr");
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_router).await;
    });

    let mut state = AppState::new(
        db_path,
        static_dir,
        web_dir,
        String::from("harness-salt"),
        "harness-seed",
    )
    .expect("state");
    state.search.deepseek_base_url = format!("http://{addr}");
    state.search.deepseek_api_key = Some(String::from("sk-harness-server"));

    let app = create_router(state);

    let (st, reg_h) = send_json(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        Some(json!({
            "cpf": "52998224725",
            "password": "senha-harness-123",
            "display_name": "Cidadão Harness",
            "housing_status": "unhoused_nomadic_choice",
            "territory_id": "br-pe-recife"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let h_token = reg_h["access_token"].as_str().unwrap().to_owned();

    // 0. /api/assistant/config advertises stochology-v1 harness and 7 guard sites
    let (st, cfg) = send_json(&app, Method::GET, "/api/assistant/config", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(cfg["harness"], "stochology-v1");
    assert_eq!(cfg["guard_sites"].as_array().unwrap().len(), 7);

    // 1. T1 Gate blocks CPF before calling DeepSeek (422)
    let (st, pii_err) = send_json(
        &app,
        Method::POST,
        "/api/assistant/ask",
        Some(&h_token),
        Some(json!({
            "prompt": "Verifique meu CPF 123.456.789-00 no posto.",
            "territory_id": "br-pe-recife"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "expected 422: {pii_err}");

    // 2. ECA vital preemption (AlgedonicHalt) without calling DeepSeek
    let (st, eca_res) = send_json(
        &app,
        Method::POST,
        "/api/assistant/ask",
        Some(&h_token),
        Some(json!({
            "prompt": "Suspeita de maus-tratos contra criança na rua",
            "territory_id": "br-pe-recife"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "expected 200 algedonic redirect: {eca_res}");
    assert_eq!(eca_res["harness"]["regime"], "algedonic_halt");
    assert_eq!(eca_res["harness"]["requires_official_redirect"], true);
    assert!(
        eca_res["harness"]["official_redirect_message"]
            .as_str()
            .unwrap()
            .contains("Disque 100")
    );
    assert_eq!(eca_res["harness"]["receipt_sha256"].as_str().unwrap().len(), 64);

    // 3. Structured response with real citation verified in SQLite
    let (st, ok_res) = send_json(
        &app,
        Method::POST,
        "/api/assistant/ask",
        Some(&h_token),
        Some(json!({
            "prompt": "Como está a situação territorial do Recife?",
            "territory_id": "br-pe-recife",
            "city_name": "Recife",
            "uf": "PE",
            "signal_term": "Pregão"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "grounded ask failed: {ok_res}");
    assert_eq!(ok_res["harness"]["unverified_citations_blocked"], 0);
    assert!(!ok_res["harness"]["sources_consulted"].as_array().unwrap().is_empty());
    assert_eq!(ok_res["harness"]["evidential_claims"][0]["verified"], true);
    assert_eq!(ok_res["answer"], "Síntese territorial fundamentada para Recife.");
    assert_eq!(ok_res["harness"]["verdict"], "unparsable");
    assert_eq!(ok_res["harness"]["unparsable_reason"], "margin_missing");
    assert!(ok_res["harness"]["leontief_fold_pct"].is_null());
    // DEC-055 P1-3A3: LLM cannot overwrite deterministic downside_asymmetry / archive_blind_spots
    assert_ne!(
        ok_res["harness"]["three_question_filter"]["downside_asymmetry"],
        "O erro atinge diretamente usuários do SUS e escolas locais."
    );
    assert_ne!(
        ok_res["harness"]["three_question_filter"]["archive_blind_spots"],
        "Qualidade cotidiana do atendimento não aparece nos indicadores."
    );
    assert!(ok_res["harness"]["tts_seconds"].as_i64().unwrap() > 0);
    assert!(ok_res["harness"]["ttr_seconds"].as_i64().unwrap() > 0);
    assert_eq!(ok_res["harness"]["receipt_sha256"].as_str().unwrap().len(), 64);

    // 4. Fabricated citation is blocked by verifier -> Unparsable(unverified_citation)
    let (st, bad_res) = send_json(
        &app,
        Method::POST,
        "/api/assistant/ask",
        Some(&h_token),
        Some(json!({
            "prompt": "Mostre a citação fabricada sobre Recife",
            "territory_id": "br-pe-recife"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "fabricated cite ask failed: {bad_res}");
    assert_eq!(bad_res["harness"]["unverified_citations_blocked"], 1);
    assert_eq!(bad_res["harness"]["verdict"], "unparsable");
    assert_eq!(bad_res["harness"]["unparsable_reason"], "unverified_citation");
    assert_eq!(bad_res["harness"]["evidential_claims"][0]["verified"], false);

    server_handle.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn phase7_online_ai_blocking_and_multi_api_llm_compatibility() {
    use axum::http::HeaderMap;
    use axum::routing::post;
    use axum::{Json, Router};
    use capiba_store::env_file::EnvSource;

    let tmp = std::env::temp_dir().join(format!("capiba_api_multi_llm_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir tmp");
    let db_path = tmp.join("multi_llm.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    let mut state = AppState::new(
        db_path.clone(),
        static_dir.clone(),
        web_dir.clone(),
        String::from("multi-llm-salt"),
        "multi-llm-pqc-seed",
    )
    .expect("state");

    // 1. Online vs local server detection in /api/assistant/config and backend 503 block
    let app_default = create_router(state.clone());

    let (st, _, local_cfg) = send_json_with_headers(
        &app_default,
        Method::GET,
        "/api/assistant/config",
        None,
        &[("host", "127.0.0.1:8000")],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(local_cfg["online_server"], false);
    assert_eq!(local_cfg["ai_enabled"], true);
    assert_eq!(local_cfg["server_key_configured"], false);
    assert!(
        local_cfg["supported_providers"]
            .as_array()
            .unwrap()
            .len()
            >= 10
    );

    let (st, _, online_cfg) = send_json_with_headers(
        &app_default,
        Method::GET,
        "/api/assistant/config",
        None,
        &[("host", "capiba.exemplo.org.br")],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(online_cfg["online_server"], true);
    assert_eq!(online_cfg["ai_enabled"], false);
    assert_eq!(online_cfg["supports_session_key"], false);

    // Online server with no API configured blocks POST /api/assistant/ask with 503 even with BYOK
    let (st, _, blocked_res) = send_json_with_headers(
        &app_default,
        Method::POST,
        "/api/assistant/ask",
        None,
        &[
            ("host", "capiba.exemplo.org.br"),
            ("x-llm-provider", "openai"),
            ("x-llm-api-key", "sk-byok-should-be-blocked-online"),
        ],
        Some(json!({ "prompt": "Pergunta em servidor online sem API" })),
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "expected 503: {blocked_res}");
    assert!(
        blocked_res["detail"]
            .as_str()
            .unwrap_or("")
            .contains("macOS ou Linux")
    );

    // 2. Mock multi-protocolo (Anthropic Messages, Google Gemini, OpenAI Chat / o3-mini / Ollama)
    let mock_router = Router::new()
        .route(
            "/v1/messages",
            post(|headers: HeaderMap, Json(payload): Json<Value>| async move {
                let api_key = headers
                    .get("x-api-key")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let version = headers
                    .get("anthropic-version")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if api_key != "sk-ant-test" || version != "2023-06-01" {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({ "error": { "message": "invalid anthropic headers" } })),
                    );
                }
                let model = payload["model"].as_str().unwrap_or("");
                let has_system = payload["system"].as_str().is_some_and(|s| !s.is_empty());
                (
                    StatusCode::OK,
                    Json(json!({
                        "model": model,
                        "content": [
                            {
                                "type": "text",
                                "text": json!({
                                    "answer": format!("Anthropic OK (sys={has_system})"),
                                    "claims": [{
                                        "text": "Protocolo Anthropic validado.",
                                        "evidentiality": "deduction",
                                        "source_refs": ["SYS:capiba-methodology"]
                                    }]
                                }).to_string()
                            }
                        ],
                        "usage": { "input_tokens": 14, "output_tokens": 9 }
                    })),
                )
            }),
        )
        .route(
            "/v1beta/models/gemini-2.5-flash:generateContent",
            post(|headers: HeaderMap, Json(payload): Json<Value>| async move {
                let api_key = headers
                    .get("x-goog-api-key")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if api_key != "AIza-gemini-test" {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({ "error": { "message": "invalid gemini header" } })),
                    );
                }
                let has_sys = payload["system_instruction"]["parts"][0]["text"]
                    .as_str()
                    .is_some();
                (
                    StatusCode::OK,
                    Json(json!({
                        "modelVersion": "gemini-2.5-flash",
                        "candidates": [{
                            "content": {
                                "parts": [
                                    { "thought": true, "text": "raciocinio interno" },
                                    {
                                        "text": json!({
                                            "answer": format!("Gemini OK (sys={has_sys})"),
                                            "claims": [{
                                                "text": "Protocolo Gemini validado.",
                                                "evidentiality": "deduction",
                                                "source_refs": ["SYS:capiba-methodology"]
                                            }]
                                        }).to_string()
                                    }
                                ]
                            }
                        }],
                        "usageMetadata": {
                            "promptTokenCount": 20,
                            "candidatesTokenCount": 11,
                            "totalTokenCount": 31
                        }
                    })),
                )
            }),
        )
        .route(
            "/v1/chat/completions",
            post(|headers: HeaderMap, Json(payload): Json<Value>| async move {
                let model = payload["model"].as_str().unwrap_or("");
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if model.starts_with("o3") {
                    assert!(payload.get("max_completion_tokens").is_some());
                    assert!(payload.get("temperature").is_none());
                    assert_eq!(auth, "Bearer sk-openai-test");
                    return (
                        StatusCode::OK,
                        Json(json!({
                            "model": model,
                            "choices": [{
                                "message": {
                                    "role": "assistant",
                                    "content": [{
                                        "type": "text",
                                        "text": r#"{"answer":"OpenAI o3 OK","claims":[{"text":"Protocolo OpenAI o3 validado.","evidentiality":"deduction","source_refs":["SYS:capiba-methodology"]}]}"#
                                    }]
                                }
                            }],
                            "usage": { "prompt_tokens": 12, "completion_tokens": 6, "total_tokens": 18 }
                        })),
                    );
                }
                (
                    StatusCode::OK,
                    Json(json!({
                        "model": model,
                        "choices": [{
                            "message": {
                                "role": "assistant",
                                "content": json!({
                                    "answer": format!("Local/Chat OK (auth={auth})"),
                                    "claims": [{
                                        "text": "Protocolo local validado.",
                                        "evidentiality": "deduction",
                                        "source_refs": ["SYS:capiba-methodology"]
                                    }]
                                }).to_string()
                            }
                        }],
                        "usage": { "prompt_tokens": 7, "completion_tokens": 5, "total_tokens": 12 }
                    })),
                )
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind multi-llm mock");
    let addr = listener.local_addr().expect("addr");
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_router).await;
    });

    // Rejects local Ollama when CAPIBA_ALLOW_LOCAL_LLM=false
    let (st, _, err_local) = send_json_with_headers(
        &app_default,
        Method::POST,
        "/api/assistant/ask",
        None,
        &[
            ("x-llm-provider", "ollama"),
            ("x-llm-base-url", &format!("http://{addr}/v1")),
        ],
        Some(json!({ "prompt": "Teste ollama bloqueado" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400: {err_local}");

    // Enables allow_local_llm to test local BYOK pointing to mock 127.0.0.1
    state.search.allow_local_llm = true;
    let app_local = create_router(state.clone());

    // Anthropic Messages
    let (st, _, ant_res) = send_json_with_headers(
        &app_local,
        Method::POST,
        "/api/assistant/ask",
        None,
        &[
            ("x-llm-provider", "anthropic"),
            ("x-llm-api-key", "sk-ant-test"),
            ("x-llm-base-url", &format!("http://{addr}/v1")),
            ("x-llm-model", "claude-sonnet-4-5"),
        ],
        Some(json!({ "prompt": "Resumo metodológico do Capiba" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "anthropic failed: {ant_res}");
    assert_eq!(ant_res["provider"], "anthropic");
    assert_eq!(ant_res["total_tokens"], 23);
    assert!(ant_res["answer"].as_str().unwrap().contains("Anthropic OK (sys=true)"));

    // Google Gemini REST (x-goog-api-key header, no key in query string)
    let (st, _, gem_res) = send_json_with_headers(
        &app_local,
        Method::POST,
        "/api/assistant/ask",
        None,
        &[
            ("x-llm-provider", "gemini"),
            ("x-llm-api-key", "AIza-gemini-test"),
            ("x-llm-base-url", &format!("http://{addr}/v1beta")),
            ("x-llm-model", "gemini-2.5-flash"),
        ],
        Some(json!({ "prompt": "Como funciona a Matriz 3D?" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "gemini failed: {gem_res}");
    assert_eq!(gem_res["provider"], "gemini");
    assert_eq!(gem_res["total_tokens"], 31);
    let gem_ans = gem_res["answer"].as_str().unwrap();
    assert!(gem_ans.contains("Gemini OK (sys=true)"));
    assert!(!gem_ans.contains("raciocinio interno"));

    // Blocks path injection in x-llm-model for Gemini
    let (st, _, bad_model) = send_json_with_headers(
        &app_local,
        Method::POST,
        "/api/assistant/ask",
        None,
        &[
            ("x-llm-provider", "gemini"),
            ("x-llm-api-key", "AIza-gemini-test"),
            ("x-llm-base-url", &format!("http://{addr}/v1beta")),
            ("x-llm-model", "../evil"),
        ],
        Some(json!({ "prompt": "Teste path injection" })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400: {bad_model}");

    // OpenAI o3-mini (max_completion_tokens + content array)
    let (st, _, oai_res) = send_json_with_headers(
        &app_local,
        Method::POST,
        "/api/assistant/ask",
        None,
        &[
            ("x-llm-provider", "openai"),
            ("x-llm-api-key", "sk-openai-test"),
            ("x-llm-base-url", &format!("http://{addr}/v1")),
            ("x-llm-model", "o3-mini"),
        ],
        Some(json!({ "prompt": "Explique o Piso de Leontief" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "openai o3 failed: {oai_res}");
    assert_eq!(oai_res["provider"], "openai");
    assert!(oai_res["answer"].as_str().unwrap().contains("OpenAI o3 OK"));

    // Keyless Ollama on loopback with allow_local_llm=true
    let (st, _, oll_res) = send_json_with_headers(
        &app_local,
        Method::POST,
        "/api/assistant/ask",
        None,
        &[
            ("x-llm-provider", "ollama"),
            ("x-llm-base-url", &format!("http://{addr}/v1")),
            ("x-llm-model", "llama3.2"),
        ],
        Some(json!({ "prompt": "Teste ollama sem chave" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "ollama keyless failed: {oll_res}");
    assert_eq!(oll_res["provider"], "ollama");
    assert!(oll_res["answer"].as_str().unwrap().contains("Local/Chat OK (auth=)"));

    // 3. .env auto-detection for OpenAI, Anthropic, and Gemini
    let openai_env = EnvSource::parse("OPENAI_API_KEY=sk-auto-openai\n");
    let cfg_openai = capiba_api::state::SearchConfig::from_env_source(&openai_env);
    assert_eq!(cfg_openai.llm_provider, capiba_api::llm::LlmProvider::OpenAi);
    assert_eq!(cfg_openai.deepseek_model, "gpt-4o-mini");
    assert!(cfg_openai.is_server_ai_configured());

    let ant_env = EnvSource::parse("ANTHROPIC_API_KEY=sk-ant-auto\n");
    let cfg_ant = capiba_api::state::SearchConfig::from_env_source(&ant_env);
    assert_eq!(cfg_ant.llm_provider, capiba_api::llm::LlmProvider::Anthropic);
    assert_eq!(cfg_ant.deepseek_model, "claude-sonnet-4-5");

    let gem_env = EnvSource::parse("GEMINI_API_KEY=AIza-auto\n");
    let cfg_gem = capiba_api::state::SearchConfig::from_env_source(&gem_env);
    assert_eq!(cfg_gem.llm_provider, capiba_api::llm::LlmProvider::Gemini);
    assert_eq!(cfg_gem.deepseek_model, "gemini-2.5-flash");

    // 4. Online + chave configurada permite consulta autenticada
    let online_dir = tmp.join("online");
    std::fs::create_dir_all(&online_dir).expect("mkdir online_dir");
    let online_db_path = online_dir.join("multi_llm_online.db");
    let online_cfg_env = EnvSource::parse(&format!(
        "CAPIBA_DB_PATH={}\nCAPIBA_STATIC_DATA_DIR={}\nCAPIBA_WEB_DIR={}\nCAPIBA_ONLINE_SERVER=true\nGEMINI_API_KEY=AIza-gemini-test\nGEMINI_BASE_URL=http://{addr}/v1beta\n",
        online_db_path.display(),
        static_dir.display(),
        web_dir.display()
    ));
    let state_online_ok = AppState::from_env_source(&online_cfg_env).expect("online state");
    let app_online_ok = create_router(state_online_ok);
    let (st, online_ok_cfg) =
        send_json(&app_online_ok, Method::GET, "/api/assistant/config", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(online_ok_cfg["online_server"], true);
    assert_eq!(online_ok_cfg["server_key_configured"], true);
    assert_eq!(online_ok_cfg["ai_enabled"], true);
    assert_eq!(online_ok_cfg["provider"], "gemini");

    server_handle.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn phase7_permanent_algedonic_notifications_api_and_pwa_contract() {
    let tmp = std::env::temp_dir().join(format!("capiba_api_notif_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("notif.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    let _ = run_offline_fixture(&db_path, &static_dir).expect("etl");
    let state = AppState::new(
        db_path,
        static_dir,
        web_dir.clone(),
        String::from("notif-salt"),
        "notif-pqc-seed",
    )
    .expect("state");
    let app = create_router(state);

    // 1. Permanent feed automatically populated from real data
    let (st, feed) = send_json(
        &app,
        Method::GET,
        "/api/notifications/algedonic?territory_id=br-pe-recife&limit=2",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "notifications failed: {feed}");
    assert_eq!(feed["permanent"], true);
    assert!(feed["total_count"].as_i64().unwrap() >= 1);
    assert!(feed["pain_count"].as_i64().unwrap() >= 1);
    let items = feed["items"].as_array().unwrap();
    assert!(!items.is_empty());

    // 2. Pagination via before_id and polarity filter
    let first_id = items[0]["id"].as_i64().unwrap();
    let (st, page2) = send_json(
        &app,
        Method::GET,
        &format!("/api/notifications/algedonic?before_id={first_id}&limit=5"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    for item in page2["items"].as_array().unwrap() {
        assert!(item["id"].as_i64().unwrap() < first_id);
    }

    let (st, bad_pol) = send_json(
        &app,
        Method::GET,
        "/api/notifications/algedonic?polarity=invalid",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400: {bad_pol}");

    // 3. PWA contract (macOS/Linux modal, online disable, multi-API, and top-right bell)
    let index_html = std::fs::read_to_string(web_dir.join("index.html")).expect("read index.html");
    let mut omnibox_js =
        std::fs::read_to_string(web_dir.join("js/omnibox.js")).expect("read omnibox.js");
    omnibox_js.push_str(
        &std::fs::read_to_string(web_dir.join("js/omnibox-ai.js")).expect("read omnibox-ai.js"),
    );
    let notif_js =
        std::fs::read_to_string(web_dir.join("js/notifications.js")).expect("read notifications.js");
    let sw_js = std::fs::read_to_string(web_dir.join("sw.js")).expect("read sw.js");

    for needle in [
        "algedonic-dock",
        "algedonic-dock-toggle",
        "local-install-modal",
        "omnibox-ai-offline-notice",
        "omnibox-local-install-link",
        "omnibox-llm-provider",
        "macOS",
        "Linux",
        "Permanente",
    ] {
        assert!(index_html.contains(needle), "index.html missing {needle}");
    }
    assert!(omnibox_js.contains("isAiDisabledOnOnlineServer"));
    assert!(omnibox_js.contains("x-llm-provider"));
    assert!(notif_js.contains("/api/notifications/algedonic"));
    assert!(sw_js.contains("/js/notifications.js"));

    let _ = std::fs::remove_dir_all(&tmp);
}
