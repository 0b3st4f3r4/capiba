#![forbid(unsafe_code)]

use std::path::PathBuf;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use capiba_api::{AppState, create_router};
use capiba_core::sha256::sha256_hex;
use capiba_etl::run_offline_fixture;
use capiba_store::algedonia_repo::community_attestation_message;
use capiba_store::capital_repo::{s3star_action_scope, s3star_audit_message};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use tower::ServiceExt;

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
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
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("bytes");
    let val = serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null);
    (st, val)
}

#[tokio::test]
async fn pep_declaration_validation_zero_pii_and_anonymous_civic_indicators_e2e() {
    let tmp = std::env::temp_dir().join(format!("capiba_api_pep_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("public.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    run_offline_fixture(&db_path, &static_dir).expect("fixture");

    let state = AppState::new(
        db_path.clone(),
        static_dir,
        web_dir,
        String::from("pep-e2e-salt"),
        "pep-e2e-seed",
    )
    .expect("state");
    let app = create_router(state);

    // 1. Validation fails (422) when PEP status declared without mandatory org/role/relationship
    let (st, err_missing_details) = send(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        Some(json!({
            "cpf": "52998224725",
            "password": "SenhaForte#123",
            "display_name": "Agente Sem Detalhes",
            "housing_status": "fixed_residence",
            "cep": "51220-000",
            "address_street": "Rua Ibura, 10",
            "address_neighborhood": "Ibura",
            "territory_id": "br-pe-recife-ibura",
            "public_exposure_status": "politician_or_pep"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "expected 422: {err_missing_details}");

    let (st, err_missing_rel) = send(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        Some(json!({
            "cpf": "52998224725",
            "password": "SenhaForte#123",
            "display_name": "Parente Sem Vinculo",
            "housing_status": "fixed_residence",
            "cep": "51220-000",
            "address_street": "Rua Ibura, 10",
            "address_neighborhood": "Ibura",
            "territory_id": "br-pe-recife-ibura",
            "public_exposure_status": "related_to_pep",
            "public_exposure_org": "Assembleia Legislativa"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "expected 422: {err_missing_rel}");

    // 2. Register PEP citizen (politician_or_pep) with unique role/org markers for zero-PII scan
    let secret_role = "Secretario Adjunto SentinelPepRole";
    let secret_org = "Secretaria Municipal SentinelPepOrg";
    let (st, reg_pep) = send(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        Some(json!({
            "cpf": "52998224725",
            "password": "SenhaForte#123",
            "display_name": "Carlos PEP",
            "housing_status": "fixed_residence",
            "cep": "51220-000",
            "address_street": "Rua Ibura, 10",
            "address_neighborhood": "Ibura",
            "territory_id": "br-pe-recife-ibura",
            "public_exposure_status": "politician_or_pep",
            "public_exposure_role": secret_role,
            "public_exposure_org": secret_org
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "pep register failed: {reg_pep}");
    let pep_tok = reg_pep["access_token"].as_str().unwrap().to_owned();
    assert_eq!(reg_pep["citizen"]["public_exposure_status"], "politician_or_pep");
    assert_eq!(reg_pep["citizen"]["is_pep_or_public_agent"], true);
    assert_eq!(reg_pep["citizen"]["public_exposure_role"], secret_role);
    assert_eq!(reg_pep["citizen"]["public_exposure_org"], secret_org);

    // /api/auth/me returns full private PEP details
    let (st, me_pep) = send(&app, Method::GET, "/api/auth/me", Some(&pep_tok), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(me_pep["is_pep_or_public_agent"], true);
    assert_eq!(me_pep["public_exposure_role"], secret_role);

    // 3. Register second citizen (related_to_pep) and third legacy citizen (no PEP fields => none)
    let (st, reg_rel) = send(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        Some(json!({
            "cpf": "11144477735",
            "password": "SenhaForte#123",
            "display_name": "Maria Relacionada",
            "housing_status": "fixed_residence",
            "cep": "51220-000",
            "address_street": "Rua Ibura, 20",
            "address_neighborhood": "Ibura",
            "territory_id": "br-pe-recife-ibura",
            "public_exposure_status": "related_to_pep",
            "public_exposure_relationship": "spouse_partner",
            "public_exposure_org": "Camara Municipal SentinelRelOrg"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "related register failed: {reg_rel}");
    let rel_tok = reg_rel["access_token"].as_str().unwrap().to_owned();
    assert_eq!(reg_rel["citizen"]["is_pep_or_public_agent"], true);
    assert_eq!(reg_rel["citizen"]["public_exposure_relationship"], "spouse_partner");

    let (st, reg_plain) = send(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        Some(json!({
            "cpf": "39053344705",
            "password": "SenhaForte#123",
            "display_name": "Joao Sem Vinculo",
            "housing_status": "fixed_residence",
            "cep": "51220-000",
            "address_street": "Rua Ibura, 30",
            "address_neighborhood": "Ibura",
            "territory_id": "br-pe-recife-ibura"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "legacy register failed: {reg_plain}");
    assert_eq!(reg_plain["citizen"]["public_exposure_status"], "none");
    assert_eq!(reg_plain["citizen"]["is_pep_or_public_agent"], false);

    // 4. PEP citizen mints unlinkable eligibility pass, tampered stripping fails (401), valid succeeds (201)
    let sk1 = SigningKey::from_bytes(&[51u8; 32]);
    let pk1_hex = hex::encode(sk1.verifying_key().to_bytes());
    let (st, pass1_resp) = send(
        &app,
        Method::POST,
        "/api/auth/eligibility-pass",
        Some(&pep_tok),
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "ephemeral_pubkey_hex": pk1_hex
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pass1 = pass1_resp["pass"].clone();
    assert_eq!(pass1["actor_pep_declared"], true);

    let summary = "Falta de medicamentos essenciais na UBS Ibura nesta semana.";
    let nonce1 = "nonce-pep-sig-1";
    let sig_msg1 = format!(
        "capiba:signal:v1|br-pe-recife-ibura|{nonce1}|{}",
        sha256_hex(summary.as_bytes())
    );
    let sig1_hex = hex::encode(sk1.sign(sig_msg1.as_bytes()).to_bytes());

    // Tamper actor_pep_declared to false -> MUST fail 401
    let mut tampered_pass = pass1.clone();
    tampered_pass["actor_pep_declared"] = json!(false);
    let (st, tamper_err) = send(
        &app,
        Method::POST,
        "/api/signals",
        None,
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "facility_id": "fac-cmei-ibura",
            "severity": 4,
            "summary": summary,
            "eligibility_pass": tampered_pass,
            "nonce": nonce1,
            "signature_hex": sig1_hex
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "tampered pass must fail: {tamper_err}");

    // Submit with authentic PEP pass
    let (st, created) = send(
        &app,
        Method::POST,
        "/api/signals",
        None,
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "facility_id": "fac-cmei-ibura",
            "severity": 4,
            "summary": summary,
            "eligibility_pass": pass1,
            "nonce": nonce1,
            "signature_hex": sig1_hex
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "pep signal failed: {created}");
    assert_eq!(created["reporter_pep_declared"], true);
    let signal_id = created["signal_id"].as_str().unwrap().to_owned();

    // 5. Second PEP citizen (related_to_pep) corroborates via me-too
    let sk2 = SigningKey::from_bytes(&[52u8; 32]);
    let pk2_hex = hex::encode(sk2.verifying_key().to_bytes());
    let (st, pass2_resp) = send(
        &app,
        Method::POST,
        "/api/auth/eligibility-pass",
        Some(&rel_tok),
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "ephemeral_pubkey_hex": pk2_hex,
            "action_scope": format!("corroborate:{signal_id}")
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "pass2 failed: {pass2_resp}");
    let pass2 = pass2_resp["pass"].clone();
    assert_eq!(pass2["actor_pep_declared"], true);

    let corr_nonce = "nonce-pep-corr-2";
    let corr_msg = format!("capiba:corroborate:v1|{signal_id}|{corr_nonce}");
    let corr_sig = hex::encode(sk2.sign(corr_msg.as_bytes()).to_bytes());
    let (st, corr_res) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{signal_id}/me-too"),
        None,
        Some(json!({
            "eligibility_pass": pass2,
            "nonce": corr_nonce,
            "signature_hex": corr_sig
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "pep corroborate failed: {corr_res}");
    assert_eq!(corr_res["reporter_pep_declared"], true);

    // 6. Verify /api/signals and /api/signals/{id} expose anonymous counts only and ZERO PII
    let (st, sig_list) = send(
        &app,
        Method::GET,
        "/api/signals?territory_id=br-pe-recife-ibura",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let list_json_str = sig_list.to_string();
    assert!(!list_json_str.contains(secret_role));
    assert!(!list_json_str.contains(secret_org));
    assert!(!list_json_str.contains("SentinelRelOrg"));
    assert!(!list_json_str.contains("spouse_partner"));
    assert!(!list_json_str.contains("politician_or_pep"));

    let (st, sig_detail) = send(
        &app,
        Method::GET,
        &format!("/api/signals/{signal_id}"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // Sub-municipal neighborhood (br-pe-recife-ibura) fails closed: corroborations and PEP flags redacted publicly
    assert_eq!(sig_detail["reporter_pep_declared"], false);
    assert_eq!(sig_detail["corroborations"]["total"], 0);
    assert_eq!(sig_detail["territory_id"], "br-pe-recife");
    assert!(
        sig_detail["summary"]
            .as_str()
            .unwrap_or("")
            .contains("Relato protegido por sigilo local")
    );

    // Advance signal to response_under_review in public DB to test PEP community attestation
    {
        let pub_conn = capiba_store::db::open_connection(&db_path).expect("open pub db");
        pub_conn
            .execute(
                "UPDATE algedonic_signals SET trust_tier = 'response_under_review' WHERE id = ?1",
                [&signal_id],
            )
            .expect("set response_under_review");
    }

    let (st, att_pass_resp) = send(
        &app,
        Method::POST,
        "/api/auth/eligibility-pass",
        Some(&rel_tok),
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "ephemeral_pubkey_hex": pk2_hex,
            "action_scope": format!("attest:{signal_id}")
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let att_pass = att_pass_resp["pass"].clone();
    let att_sum = "Confirmado em visita local que o desabastecimento persiste.";
    let att_msg = community_attestation_message(
        &signal_id,
        "contest",
        None,
        &sha256_hex(att_sum.as_bytes()),
        None,
    );
    let att_sig = hex::encode(sk2.sign(att_msg.as_bytes()).to_bytes());
    let (st, att_res) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{signal_id}/contest"),
        None,
        Some(json!({
            "action_kind": "contest",
            "summary": att_sum,
            "actor_pubkey_hex": pk2_hex,
            "actor_signature_hex": att_sig,
            "eligibility_pass": att_pass,
            "nonce": "nonce-pep-attest-1"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "pep contest attest failed: {att_res}");
    assert_eq!(att_res["actor_pep_declared"], true);
    assert_eq!(att_res["pep_quorum_count"], 1);

    let (st, sig_detail_after) = send(
        &app,
        Method::GET,
        &format!("/api/signals/{signal_id}"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sig_detail_after["corroborations"]["total"], 0);

    // Promote municipal quorum in br-pe-recife (K >= 5, >= 5k pop) and verify unredacted PEP counts
    {
        let mut pub_conn = capiba_store::db::open_connection(&db_path).expect("open pub db");
        pub_conn
            .execute(
                "UPDATE algedonic_signals SET territory_id = 'br-pe-recife' WHERE id = ?1",
                [&signal_id],
            )
            .expect("move sig to municipal");
        for i in 0..4 {
            let s = capiba_store::algedonia_repo::submit_signal(
                &mut pub_conn,
                &capiba_store::algedonia_repo::SubmitSignalInput {
                    territory_id: String::from("br-pe-recife"),
                    summary: format!("Sinal municipal auxiliar {i} para atingir K >= 5."),
                    severity: 3,
                    reporter_pseudonym_hash: format!("pep-aux-k5-{i}"),
                    policy_domain_code: Some(String::from("saude")),
                    demand_nature: String::from("service_or_infrastructure_gap"),
                    federative_sphere: Some(String::from("municipal")),
                    location_verification_status: String::from("not_provided"),
                    ..Default::default()
                },
                None,
            )
            .expect("aux sig");
            pub_conn
                .execute(
                    "UPDATE algedonic_signals SET trust_tier = 'corroborated' WHERE id = ?1",
                    [&s.signal_id],
                )
                .expect("promote aux sig");
        }
    }
    let (st, recife_detail) = send(
        &app,
        Method::GET,
        &format!("/api/signals/{signal_id}"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(recife_detail["reporter_pep_declared"], true);
    assert_eq!(recife_detail["corroborations"]["citizens"], 1);
    assert_eq!(recife_detail["corroborations"]["pep_citizens"], 1);
    assert_eq!(recife_detail["pep_corroborations"], 1);
    assert_eq!(recife_detail["pep_attestations"], 1);
    assert_eq!(recife_detail["pep_contest_attestations"], 1);

    // 7. S3* field audit by PEP citizen propagates actor_pep_declared and pep_witness_count
    let s3_scope = s3star_action_scope(None, Some("fac-cmei-ibura"));
    let (st, s3_pass_resp) = send(
        &app,
        Method::POST,
        "/api/auth/eligibility-pass",
        Some(&rel_tok),
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "ephemeral_pubkey_hex": pk2_hex,
            "action_scope": s3_scope
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let s3_pass = s3_pass_resp["pass"].clone();
    let s3_sum = "Vistoria comunitaria S3* verificou equipamento fechado.";
    let s3_ev = sha256_hex(b"evidencia-s3-pep");
    let s3_msg = s3star_audit_message(
        "br-pe-recife-ibura",
        None,
        Some("fac-cmei-ibura"),
        "irregularity_found",
        &s3_ev,
        &sha256_hex(s3_sum.as_bytes()),
    );
    let s3_sig = hex::encode(sk2.sign(s3_msg.as_bytes()).to_bytes());
    let (st, s3_res) = send(
        &app,
        Method::POST,
        "/api/audit/field-audits",
        None,
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "facility_id": "fac-cmei-ibura",
            "finding_status": "irregularity_found",
            "summary": s3_sum,
            "evidence_hash": s3_ev,
            "actor_pubkey_hex": pk2_hex,
            "actor_signature_hex": s3_sig,
            "eligibility_pass": s3_pass,
            "nonce": "nonce-pep-s3-1"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "s3star pep witness failed: {s3_res}");
    assert_eq!(s3_res["actor_pep_declared"], true);
    assert_eq!(s3_res["pep_witness_count"], 1);

    // 8. Public SQLite DB bytes MUST contain zero PII from PEP fields
    let pub_bytes = std::fs::read(&db_path).expect("read public db");
    let pub_lossy = String::from_utf8_lossy(&pub_bytes);
    assert!(!pub_lossy.contains(secret_role));
    assert!(!pub_lossy.contains(secret_org));
    assert!(!pub_lossy.contains("SentinelRelOrg"));
    assert!(!pub_lossy.contains("spouse_partner"));

    // 9. Profile update clears PEP fields when reverting to none
    let (st, updated_me) = send(
        &app,
        Method::PATCH,
        "/api/auth/me",
        Some(&pep_tok),
        Some(json!({
            "public_exposure_status": "none",
            "public_exposure_role": "",
            "public_exposure_org": ""
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "profile update failed: {updated_me}");
    assert_eq!(updated_me["public_exposure_status"], "none");
    assert_eq!(updated_me["is_pep_or_public_agent"], false);
    assert!(updated_me["public_exposure_role"].is_null());
    assert!(updated_me["public_exposure_org"].is_null());

    // 10. PWA UI contract check for PEP controls
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");
    let index_html = std::fs::read_to_string(web_dir.join("index.html")).expect("read index.html");
    let auth_js = std::fs::read_to_string(web_dir.join("js/auth.js")).expect("read auth.js");
    for needle in [
        "reg-pep-status",
        "reg-pep-role",
        "reg-pep-org",
        "reg-pep-relationship",
        "govbr-complete-pep-status",
        "edit-pep-status",
    ] {
        assert!(index_html.contains(needle), "index.html missing {needle}");
    }
    assert!(auth_js.contains("public_exposure_status"));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn carcara_opt_in_boto_dtn_presigned_quorum_and_sumula_227_e2e() {
    let tmp = std::env::temp_dir().join(format!("capiba_api_carcara_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("public.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    run_offline_fixture(&db_path, &static_dir).expect("fixture");

    let state = AppState::new(
        db_path.clone(),
        static_dir,
        web_dir,
        String::from("carcara-e2e-salt"),
        "carcara-e2e-seed",
    )
    .expect("state");
    let app = create_router(state);

    // Helper to register citizens in Ibura (Recife)
    let cpfs = [
        ("52998224725", "Carcara Um"),
        ("11144477735", "Vizinha Dois"),
        ("12345678909", "Carcara Tres"),
        ("98765432100", "Morador Quatro"),
    ];
    let mut tokens = Vec::new();
    for (cpf, name) in cpfs {
        let (st, reg) = send(
            &app,
            Method::POST,
            "/api/auth/register",
            None,
            Some(json!({
                "cpf": cpf,
                "password": "SenhaForte#123",
                "display_name": name,
                "housing_status": "fixed_residence",
                "cep": "51220-000",
                "address_street": "Rua Ibura, 50",
                "address_neighborhood": "Ibura",
                "territory_id": "br-pe-recife-ibura"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "register {name} failed: {reg}");
        assert_eq!(reg["citizen"]["carcara_enabled"], false);
        tokens.push(reg["access_token"].as_str().unwrap().to_owned());
    }
    let carcara_tok = &tokens[0];
    let citizen2_tok = &tokens[1];
    let carcara3_tok = &tokens[2];
    let citizen4_tok = &tokens[3];

    // 1. Fail-closed: submitting carcara_collected BEFORE opt-in -> 403
    let (st, res) = send(
        &app,
        Method::POST,
        "/api/signals",
        Some(carcara_tok),
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "policy_domain_code": "saude",
            "severity": 2,
            "summary": "Posto sem curativos ha uma semana, afetando moradores da rua.",
            "carcara_collected": true,
            "carcara_verbal_consent": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "expected 403 before opt-in: {res}");

    // 2. Fail-closed: opt-in WITHOUT explicit Termo Carcara acceptance -> 422
    let (st, res) = send(
        &app,
        Method::PATCH,
        "/api/auth/me",
        Some(carcara_tok),
        Some(json!({
            "carcara_enabled": true,
            "carcara_term_version": "carcara-v1-2026"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "expected 422 without term accept: {res}");

    // 3. Valid Carcara opt-in for actor 0 and actor 2
    for tok in [carcara_tok, carcara3_tok] {
        let (st, me) = send(
            &app,
            Method::PATCH,
            "/api/auth/me",
            Some(tok),
            Some(json!({
                "carcara_enabled": true,
                "carcara_term_version": "carcara-v1-2026",
                "carcara_term_accepted": true
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "carcara opt-in failed: {me}");
        assert_eq!(me["carcara_enabled"], true);
        assert_eq!(me["carcara"]["enabled"], true);
        assert_eq!(me["carcara"]["term_version"], "carcara-v1-2026");
        assert!(me["carcara"]["accepted_at"].is_string());
    }

    // 4. Fail-closed: carcara_collected without verbal consent -> 400
    let (st, res) = send(
        &app,
        Method::POST,
        "/api/signals",
        Some(carcara_tok),
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "policy_domain_code": "saude",
            "severity": 2,
            "summary": "Falta de remedios basicos na UBS da comunidade.",
            "carcara_collected": true,
            "carcara_verbal_consent": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400 without verbal consent: {res}");

    // 5. Boto DTN flow: Carcara issues ephemeral pass (binds actor_carcara_enabled=true) and pre-signs;
    //    unauthenticated Boto submits without Bearer token!
    let sk = SigningKey::from_bytes(&[71u8; 32]);
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let (st, pass_resp) = send(
        &app,
        Method::POST,
        "/api/auth/eligibility-pass",
        Some(carcara_tok),
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "ephemeral_pubkey_hex": pk_hex
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "issue pass failed: {pass_resp}");
    let pass = pass_resp["pass"].clone();
    assert_eq!(pass["actor_carcara_enabled"], true);

    let summary = "Falta agua encanada na parte alta do Ibura ha quatro dias, afetando varias familias.";
    let nonce = "boto-dtn-carcara-nonce-001";
    let canonical = format!(
        "capiba:signal:v1|br-pe-recife-ibura|{nonce}|{}|carcara=1|consent=1",
        sha256_hex(summary.as_bytes())
    );
    let sig_hex = hex::encode(sk.sign(canonical.as_bytes()).to_bytes());

    // 5a. Tampering attack: Boto strips `carcara_collected: false` -> MUST fail with 401!
    let (st, tamper_res) = send(
        &app,
        Method::POST,
        "/api/signals",
        None,
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "policy_domain_code": "infraestrutura_saneamento_habitacao",
            "severity": 2,
            "summary": summary,
            "carcara_collected": false,
            "eligibility_pass": pass,
            "nonce": nonce,
            "signature_hex": sig_hex
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "tampered Boto packet must be 401: {tamper_res}");

    // 5b. Legitimate unauthenticated Boto delivers the pre-signed Carcara bundle -> 201 CREATED
    let (st, receipt) = send(
        &app,
        Method::POST,
        "/api/signals",
        None,
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "policy_domain_code": "infraestrutura_saneamento_habitacao",
            "severity": 2,
            "summary": summary,
            "carcara_collected": true,
            "carcara_verbal_consent": true,
            "eligibility_pass": pass,
            "nonce": nonce,
            "signature_hex": sig_hex
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "Boto pre-signed Carcara submit failed: {receipt}");
    assert_eq!(receipt["trust_tier"], "carcara_collected");
    assert_eq!(receipt["carcara_collected"], true);
    assert_eq!(receipt["carcara_verbal_consent"], true);
    assert!(receipt["protocol_code"].as_str().unwrap_or("").starts_with("CAP-"));
    let signal_id = receipt["signal_id"].as_str().unwrap().to_owned();

    // 6. Anti-Sybil: original Carcara CANNOT self-corroborate (409 Conflict)
    let (st, self_corr) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{signal_id}/me-too"),
        Some(carcara_tok),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "self-corroboration must fail: {self_corr}");

    // 7. Quorum progression: 1st and 2nd distinct actors keep `carcara_collected`; 3rd promotes to `corroborated`!
    let (st, corr1) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{signal_id}/me-too"),
        Some(citizen2_tok),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "corr1 failed: {corr1}");
    assert_eq!(corr1["trust_tier"], "carcara_collected");

    let (st, corr2) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{signal_id}/me-too"),
        Some(carcara3_tok),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "corr2 failed: {corr2}");
    assert_eq!(corr2["trust_tier"], "carcara_collected");

    let (st, corr3) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{signal_id}/me-too"),
        Some(citizen4_tok),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "corr3 failed: {corr3}");
    assert_eq!(corr3["trust_tier"], "corroborated");
    assert_eq!(corr3["carcara_collected"], true);

    // 8. Sumula 227 STJ: Carcara targeting a public_contract stays suppressed pre-quorum
    let (st, contract_sig) = send(
        &app,
        Method::POST,
        "/api/signals",
        Some(carcara_tok),
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "policy_domain_code": "orcamento_integridade_administracao",
            "severity": 3,
            "summary": "Obra contratada paralisada sem placa de execucao no bairro.",
            "target_subject_kind": "public_contract",
            "contractor_cnpj": "12345678000195",
            "carcara_collected": true,
            "carcara_verbal_consent": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "contract carcara submit failed: {contract_sig}");
    assert_eq!(contract_sig["trust_tier"], "carcara_collected");
    let contract_sig_id = contract_sig["signal_id"].as_str().unwrap();

    let (st, list_json) = send(
        &app,
        Method::GET,
        "/api/signals?territory_id=br-pe-recife-ibura&trust_tier=carcara_collected",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let list_arr = list_json.as_array().expect("signals array");
    assert!(
        list_arr.iter().all(|s| s["id"] != contract_sig_id),
        "Sumula 227 must completely suppress pre-quorum Carcara contract signal from public listing: {list_json}"
    );

    // 8b. Non-contract carcara_collected signal IS discoverable in /api/signals/similar for neighbor corroboration,
    //     while pre-quorum public_contract carcara_collected stays hidden there too!
    let (st, open_carcara_sig) = send(
        &app,
        Method::POST,
        "/api/signals",
        Some(carcara_tok),
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "policy_domain_code": "saude",
            "severity": 2,
            "summary": "Falta insulina na farmacia do posto de saude do Ibura.",
            "carcara_collected": true,
            "carcara_verbal_consent": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "open carcara submit failed: {open_carcara_sig}");
    let open_carcara_id = open_carcara_sig["signal_id"].as_str().unwrap();

    let (st, similar_json) = send(
        &app,
        Method::GET,
        "/api/signals/similar?territory_id=br-pe-recife-ibura",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "similar failed: {similar_json}");
    let sim_arr = similar_json.as_array().expect("similar array");
    assert!(
        sim_arr.iter().any(|s| s["id"] == open_carcara_id),
        "non-contract carcara_collected signal must be discoverable in /api/signals/similar: {similar_json}"
    );
    assert!(
        sim_arr.iter().all(|s| s["id"] != contract_sig_id),
        "pre-quorum contract carcara_collected signal must stay suppressed in /api/signals/similar: {similar_json}"
    );

    // 9. Revoking Carcara opt-in blocks subsequent Carcara submissions (403)
    //    AND rejects a non-Carcara pass without burning the nonce.
    let (st, revoked_me) = send(
        &app,
        Method::PATCH,
        "/api/auth/me",
        Some(carcara_tok),
        Some(json!({ "carcara_enabled": false })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "revoke failed: {revoked_me}");
    assert_eq!(revoked_me["carcara_enabled"], false);
    assert!(revoked_me["carcara"]["revoked_at"].is_string());

    let sk_rev = SigningKey::from_bytes(&[73u8; 32]);
    let pk_rev_hex = hex::encode(sk_rev.verifying_key().to_bytes());
    let (st, non_carcara_pass_resp) = send(
        &app,
        Method::POST,
        "/api/auth/eligibility-pass",
        Some(carcara_tok),
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "ephemeral_pubkey_hex": pk_rev_hex
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let non_carcara_pass = non_carcara_pass_resp["pass"].clone();
    assert_ne!(non_carcara_pass["actor_carcara_enabled"], true);

    let reused_nonce = "non-burned-nonce-001";
    let norm_summary = "Falta iluminacao publica na praca principal do bairro ha uma semana.";
    let carcara_msg = format!(
        "capiba:signal:v1|br-pe-recife-ibura|{reused_nonce}|{}|carcara=1|consent=1",
        sha256_hex(norm_summary.as_bytes())
    );
    let (st, rejected_pass_res) = send(
        &app,
        Method::POST,
        "/api/signals",
        None,
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "policy_domain_code": "infraestrutura_saneamento_habitacao",
            "severity": 2,
            "summary": norm_summary,
            "carcara_collected": true,
            "carcara_verbal_consent": true,
            "eligibility_pass": non_carcara_pass,
            "nonce": reused_nonce,
            "signature_hex": hex::encode(sk_rev.sign(carcara_msg.as_bytes()).to_bytes())
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "non-carcara pass must return 403 before consuming nonce: {rejected_pass_res}"
    );
    // Same nonce MUST still work for a valid non-Carcara submission!
    let normal_msg = format!(
        "capiba:signal:v1|br-pe-recife-ibura|{reused_nonce}|{}",
        sha256_hex(norm_summary.as_bytes())
    );
    let (st, valid_normal_res) = send(
        &app,
        Method::POST,
        "/api/signals",
        None,
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "policy_domain_code": "infraestrutura_saneamento_habitacao",
            "severity": 2,
            "summary": norm_summary,
            "eligibility_pass": non_carcara_pass,
            "nonce": reused_nonce,
            "signature_hex": hex::encode(sk_rev.sign(normal_msg.as_bytes()).to_bytes())
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CREATED,
        "nonce must not have been burned by rejected 403 Carcara request: {valid_normal_res}"
    );

    let (st, blocked_after_revoke) = send(
        &app,
        Method::POST,
        "/api/signals",
        Some(carcara_tok),
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "policy_domain_code": "saude",
            "severity": 2,
            "summary": "Tentativa apos revogacao do termo Carcara.",
            "carcara_collected": true,
            "carcara_verbal_consent": true
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "must block Carcara submit after opt-out: {blocked_after_revoke}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
