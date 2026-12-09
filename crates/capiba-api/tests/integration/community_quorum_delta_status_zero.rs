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
use capiba_store::db::open_connection;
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

async fn send_with_headers(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value) {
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
    let st = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("bytes");
    let val = serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null);
    (st, val)
}

fn valid_cpf(seed: u32) -> String {
    let base = 100_000_000 + (seed % 800_000_000);
    let s = format!("{base:09}");
    let digits: Vec<u32> = s.chars().map(|c| c.to_digit(10).unwrap()).collect();
    let s1: u32 = digits
        .iter()
        .enumerate()
        .map(|(i, d)| d * (10 - i as u32))
        .sum();
    let r1 = s1 % 11;
    let d9 = if r1 < 2 { 0 } else { 11 - r1 };
    let s2: u32 = digits
        .iter()
        .enumerate()
        .map(|(i, d)| d * (11 - i as u32))
        .sum::<u32>()
        + d9 * 2;
    let r2 = s2 % 11;
    let d10 = if r2 < 2 { 0 } else { 11 - r2 };
    format!("{s}{d9}{d10}")
}

async fn register_ibura_citizen(app: &Router, seed: u32, name: &str) -> String {
    let cpf = valid_cpf(seed);
    let (st, reg) = send(
        app,
        Method::POST,
        "/api/auth/register",
        None,
        Some(json!({
            "cpf": cpf,
            "password": "senha-quorum-123",
            "display_name": name,
            "housing_status": "fixed_residence",
            "cep": "51220-000",
            "address_street": format!("Rua Ibura, {seed}"),
            "address_neighborhood": "Ibura",
            "territory_id": "br-pe-recife-ibura"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "register failed for {name}: {reg}");
    reg["access_token"].as_str().unwrap().to_owned()
}

async fn mint_pass(
    app: &Router,
    token: &str,
    territory_id: &str,
    sk: &SigningKey,
) -> (String, Value) {
    mint_scoped_pass(app, token, territory_id, sk, None).await
}

async fn mint_scoped_pass(
    app: &Router,
    token: &str,
    territory_id: &str,
    sk: &SigningKey,
    action_scope: Option<&str>,
) -> (String, Value) {
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let mut payload = json!({
        "territory_id": territory_id,
        "ephemeral_pubkey_hex": pk_hex
    });
    if let Some(scope) = action_scope {
        payload
            .as_object_mut()
            .unwrap()
            .insert(String::from("action_scope"), json!(scope));
    }
    let (st, res) = send(
        app,
        Method::POST,
        "/api/auth/eligibility-pass",
        Some(token),
        Some(payload),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "mint pass failed: {res}");
    (pk_hex, res["pass"].clone())
}

#[tokio::test]
async fn citizen_quorum_contests_confirms_and_audits_s3star_without_synthetic_osc() {
    let tmp = std::env::temp_dir().join(format!("capiba_api_quorum_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("quorum.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    run_offline_fixture(&db_path, &static_dir).expect("fixture");

    let auth_sk = SigningKey::from_bytes(&[71u8; 32]);
    let auth_pk_hex = hex::encode(auth_sk.verifying_key().to_bytes());
    let org_rpa1_sk = SigningKey::from_bytes(&[72u8; 32]);
    let org_rpa1_pk_hex = hex::encode(org_rpa1_sk.verifying_key().to_bytes());
    let org_rpa2_sk = SigningKey::from_bytes(&[73u8; 32]);
    let org_rpa2_pk_hex = hex::encode(org_rpa2_sk.verifying_key().to_bytes());
    let org_rpa3_sk = SigningKey::from_bytes(&[74u8; 32]);
    let org_rpa3_pk_hex = hex::encode(org_rpa3_sk.verifying_key().to_bytes());
    let org_rpa6_sk = SigningKey::from_bytes(&[75u8; 32]);
    let org_rpa6_pk_hex = hex::encode(org_rpa6_sk.verifying_key().to_bytes());
    {
        let conn = open_connection(&db_path).expect("open db");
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
        .expect("set auth pubkey");
        for (oid, pk) in [
            ("org-rpa1-coque-cidadao", &org_rpa1_pk_hex),
            ("org-rpa2-norte-vivo", &org_rpa2_pk_hex),
            ("org-rpa3-morros-unidos", &org_rpa3_pk_hex),
            ("org-rpa6-ibura-em-rede", &org_rpa6_pk_hex),
        ] {
            let affected = conn
                .execute(
                    "UPDATE community_orgs SET public_key_pem = ?1 WHERE id = ?2",
                    [pk.as_str(), oid],
                )
                .expect("set org pubkey");
            assert_eq!(affected, 1, "expected community_org '{oid}' to exist");
        }
    }

    let mut state = AppState::new(
        db_path.clone(),
        static_dir,
        web_dir,
        String::from("quorum-salt"),
        "quorum-seed",
    )
    .expect("state");
    state.security.rate_limit_write_per_min = 300;
    let app = create_router(state);

    // 1. Register DISTINCT citizens in Ibura (1 CPF = 1 vote via action_nullifier, DEC-035)
    let tok_author = register_ibura_citizen(&app, 101, "Autora Ibura").await;
    let tok_w1 = register_ibura_citizen(&app, 102, "Testemunha W1").await;
    let tok_w2 = register_ibura_citizen(&app, 103, "Testemunha W2").await;
    let tok_w3 = register_ibura_citizen(&app, 104, "Testemunha W3").await;
    let tok_eq = register_ibura_citizen(&app, 105, "Equivocador").await;
    let tok_c1 = register_ibura_citizen(&app, 106, "Confirmadora C1").await;
    let tok_c2 = register_ibura_citizen(&app, 107, "Confirmadora C2").await;
    let tok_c3 = register_ibura_citizen(&app, 108, "Confirmadora C3").await;
    let tok_s3_1 = register_ibura_citizen(&app, 109, "Auditora S3 1").await;
    let tok_s3_2 = register_ibura_citizen(&app, 110, "Auditor S3 2").await;

    let author_sk = SigningKey::from_bytes(&[10u8; 32]);
    let w1_sk = SigningKey::from_bytes(&[11u8; 32]);
    let w1_sybil_sk = SigningKey::from_bytes(&[111u8; 32]);
    let w2_sk = SigningKey::from_bytes(&[12u8; 32]);
    let w3_sk = SigningKey::from_bytes(&[13u8; 32]);
    let equiv_sk = SigningKey::from_bytes(&[14u8; 32]);
    let c1_sk = SigningKey::from_bytes(&[15u8; 32]);
    let c2_sk = SigningKey::from_bytes(&[16u8; 32]);
    let c3_sk = SigningKey::from_bytes(&[17u8; 32]);
    let s3_w1_sk = SigningKey::from_bytes(&[18u8; 32]);
    let s3_w1_sybil_sk = SigningKey::from_bytes(&[118u8; 32]);
    let s3_w2_sk = SigningKey::from_bytes(&[19u8; 32]);
    let s3_w3_sk = SigningKey::from_bytes(&[20u8; 32]);

    let (_, author_pass) = mint_pass(&app, &tok_author, "br-pe-recife-ibura", &author_sk).await;

    // 2. Author submits signal with ephemeral pass, then 3 distinct witnesses corroborate with scoped me-too
    //    (achieving citizen corroboration quorum >= 3 -> alert_ready WITHOUT any OSC!)
    let sig_summary = "Telhado da cozinha do CMEI Ibura com goteiras graves.";
    let sig_nonce = "sig-q-1";
    let sig_msg = format!(
        "capiba:signal:v1|br-pe-recife-ibura|{sig_nonce}|{}",
        sha256_hex(sig_summary.as_bytes())
    );
    let sig_sig = hex::encode(author_sk.sign(sig_msg.as_bytes()).to_bytes());

    // Stripping or corrupting author_handle_sealed MUST fail 401 before accepting the signal
    let mut stripped_pass = author_pass.clone();
    stripped_pass["author_handle_sealed"] = Value::Null;
    let (st_strip, _) = send(
        &app,
        Method::POST,
        "/api/signals",
        None,
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "facility_id": "fac-cmei-ibura",
            "severity": 4,
            "summary": sig_summary,
            "eligibility_pass": stripped_pass,
            "nonce": "sig-q-strip",
            "signature_hex": hex::encode(
                author_sk
                    .sign(
                        format!(
                            "capiba:signal:v1|br-pe-recife-ibura|sig-q-strip|{}",
                            sha256_hex(sig_summary.as_bytes())
                        )
                        .as_bytes(),
                    )
                    .to_bytes()
            )
        })),
    )
    .await;
    assert_eq!(st_strip, StatusCode::UNAUTHORIZED);

    let mut tampered_pass = author_pass.clone();
    let orig_sealed = tampered_pass["author_handle_sealed"].as_str().unwrap().to_owned();
    let flipped = if orig_sealed.ends_with('a') {
        format!("{}b", &orig_sealed[..orig_sealed.len() - 1])
    } else {
        format!("{}a", &orig_sealed[..orig_sealed.len() - 1])
    };
    tampered_pass["author_handle_sealed"] = Value::String(flipped);
    let (st_tamp, _) = send(
        &app,
        Method::POST,
        "/api/signals",
        None,
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "facility_id": "fac-cmei-ibura",
            "severity": 4,
            "summary": sig_summary,
            "eligibility_pass": tampered_pass,
            "nonce": "sig-q-tamp",
            "signature_hex": hex::encode(
                author_sk
                    .sign(
                        format!(
                            "capiba:signal:v1|br-pe-recife-ibura|sig-q-tamp|{}",
                            sha256_hex(sig_summary.as_bytes())
                        )
                        .as_bytes(),
                    )
                    .to_bytes()
            )
        })),
    )
    .await;
    assert_eq!(st_tamp, StatusCode::UNAUTHORIZED);

    let (st, created) = send(
        &app,
        Method::POST,
        "/api/signals",
        None,
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "facility_id": "fac-cmei-ibura",
            "severity": 4,
            "summary": sig_summary,
            "eligibility_pass": author_pass,
            "nonce": sig_nonce,
            "signature_hex": sig_sig
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let sig_id = created["signal_id"].as_str().unwrap().to_owned();

    let corr_scope = format!("corroborate:{sig_id}");
    // Pass->Pass rotated-key author self-corroboration & Pass->Session cross-mode self-corroboration MUST fail 409
    let author_rot_sk = SigningKey::from_bytes(&[110u8; 32]);
    let (_, author_rot_corr_pass) = mint_scoped_pass(
        &app,
        &tok_author,
        "br-pe-recife-ibura",
        &author_rot_sk,
        Some(&corr_scope),
    )
    .await;
    let n_rot_corr = "mt-author-rot";
    let s_rot_corr = hex::encode(
        author_rot_sk
            .sign(format!("capiba:corroborate:v1|{sig_id}|{n_rot_corr}").as_bytes())
            .to_bytes(),
    );
    let (st_rot_self_c, res_rot_self_c) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/me-too"),
        None,
        Some(json!({
            "eligibility_pass": author_rot_corr_pass,
            "nonce": n_rot_corr,
            "signature_hex": s_rot_corr
        })),
    )
    .await;
    assert_eq!(
        st_rot_self_c,
        StatusCode::CONFLICT,
        "pass->pass rotated-key author self-corroboration must fail 409: {res_rot_self_c}"
    );
    let (st_xmode_auth_c, res_xmode_auth_c) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/me-too"),
        Some(&tok_author),
        Some(json!({ "note": "Autor tentando me-too cross-mode via sessão" })),
    )
    .await;
    assert_eq!(
        st_xmode_auth_c,
        StatusCode::CONFLICT,
        "pass->session author cross-mode self-corroboration must fail 409: {res_xmode_auth_c}"
    );
    let (_, w1_corr_pass) =
        mint_scoped_pass(&app, &tok_w1, "br-pe-recife-ibura", &w1_sk, Some(&corr_scope)).await;
    let (_, w1_sybil_corr_pass) = mint_scoped_pass(
        &app,
        &tok_w1,
        "br-pe-recife-ibura",
        &w1_sybil_sk,
        Some(&corr_scope),
    )
    .await;
    let (_, w2_corr_pass) =
        mint_scoped_pass(&app, &tok_w2, "br-pe-recife-ibura", &w2_sk, Some(&corr_scope)).await;
    let (_, w3_corr_pass) =
        mint_scoped_pass(&app, &tok_w3, "br-pe-recife-ibura", &w3_sk, Some(&corr_scope)).await;

    // Unscoped pass for corroboration MUST be rejected (401)
    let (_, w2_unscoped) = mint_pass(&app, &tok_w2, "br-pe-recife-ibura", &w2_sk).await;
    let n_unsc = "mt-unscoped";
    let s_unsc = hex::encode(
        w2_sk
            .sign(format!("capiba:corroborate:v1|{sig_id}|{n_unsc}").as_bytes())
            .to_bytes(),
    );
    let (st_unsc, _) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/me-too"),
        None,
        Some(json!({
            "eligibility_pass": w2_unscoped,
            "nonce": n_unsc,
            "signature_hex": s_unsc
        })),
    )
    .await;
    assert_eq!(st_unsc, StatusCode::UNAUTHORIZED);

    for (idx, (sk, pass)) in [
        (&w1_sk, &w1_corr_pass),
        (&w2_sk, &w2_corr_pass),
        (&w3_sk, &w3_corr_pass),
    ]
    .into_iter()
    .enumerate()
    {
        let n = format!("mt-{idx}");
        let m = format!("capiba:corroborate:v1|{sig_id}|{n}");
        let s = hex::encode(sk.sign(m.as_bytes()).to_bytes());
        let (st, mt_res) = send(
            &app,
            Method::POST,
            &format!("/api/signals/{sig_id}/me-too"),
            None,
            Some(json!({
                "eligibility_pass": pass,
                "nonce": n,
                "signature_hex": s
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "me-too {idx} failed: {mt_res}");
        if idx == 0 {
            // Sybil #1 (DEC-035): same CPF minting a 2nd ephemeral pass MUST be blocked (409)
            let n_syb = "mt-sybil-1";
            let s_syb = hex::encode(
                w1_sybil_sk
                    .sign(format!("capiba:corroborate:v1|{sig_id}|{n_syb}").as_bytes())
                    .to_bytes(),
            );
            let (st_syb, syb_res) = send(
                &app,
                Method::POST,
                &format!("/api/signals/{sig_id}/me-too"),
                None,
                Some(json!({
                    "eligibility_pass": w1_sybil_corr_pass,
                    "nonce": n_syb,
                    "signature_hex": s_syb
                })),
            )
            .await;
            assert_eq!(
                st_syb,
                StatusCode::CONFLICT,
                "same-CPF 2nd ephemeral me-too pass must fail 409: {syb_res}"
            );

            // Cross-mode Sybil (DEC-035): same CPF trying session me-too MUST also be blocked (409)
            let (st_xmode, xmode_res) = send(
                &app,
                Method::POST,
                &format!("/api/signals/{sig_id}/me-too"),
                Some(&tok_w1),
                Some(json!({ "note": "Tentativa dupla sessão + passe" })),
            )
            .await;
            assert_eq!(
                st_xmode,
                StatusCode::CONFLICT,
                "cross-mode session + pass me-too must fail 409: {xmode_res}"
            );
        }
        if idx == 2 {
            assert_eq!(mt_res["trust_tier"], "alert_ready");
        }
    }

    // 3a. DEC-036 Anti-boilerplate: response_kind = "protocol_only" does NOT advance trust_tier
    let (st, ack_res) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/respond"),
        Some(&tok_author),
        Some(json!({
            "authority_unit_id": "sec-educ-recife",
            "response_kind": "protocol_only",
            "summary": "Protocolo apenas registrado para triagem interna.",
            "official_protocol_ref": "FALABR-2026-ACK-1",
            "official_protocol_url": "https://falabr.cgu.gov.br/"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "protocol_only ack failed: {ack_res}");
    assert_eq!(ack_res["event_type"], "authority_protocol_ack_recorded");
    let (st, sig_after_ack) =
        send(&app, Method::GET, &format!("/api/signals/{sig_id}"), None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sig_after_ack["trust_tier"], "alert_ready");

    // Explicit response_kind mismatch MUST fail 400
    let (st_bad_sub, _) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/respond"),
        Some(&tok_author),
        Some(json!({
            "authority_unit_id": "sec-educ-recife",
            "response_kind": "substantive_response",
            "summary": "Tentativa substantiva sem evidência nem protocolo."
        })),
    )
    .await;
    assert!(
        matches!(st_bad_sub, StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN),
        "substantive_response without evidence rejected: {st_bad_sub}"
    );
    let (st_bad_proto, _) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/respond"),
        Some(&tok_author),
        Some(json!({
            "authority_unit_id": "sec-educ-recife",
            "response_kind": "protocol_only",
            "evidence_hash": "sha256-incompativel",
            "summary": "protocol_only com evidence_hash é contraditório.",
            "official_protocol_ref": "FALABR-2026-ACK-BAD",
            "official_protocol_url": "https://falabr.cgu.gov.br/"
        })),
    )
    .await;
    assert_eq!(st_bad_proto, StatusCode::BAD_REQUEST);

    // 3b. Wave 2B P1-B1: citizen protocol fallback CANNOT submit substantive_response or freeze SLA;
    //     only authority Ed25519 with valid 64-hex SHA-256 evidence_hash (not sha256(summary)) advances to response_under_review.
    let (st_cit_sub, _) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/respond"),
        Some(&tok_author),
        Some(json!({
            "authority_unit_id": "sec-educ-recife",
            "response_kind": "substantive_response",
            "summary": "Tentativa cidadã de travar SLA como substantiva.",
            "official_protocol_ref": "FALABR-2026-FORGE",
            "official_protocol_url": "https://falabr.cgu.gov.br/"
        })),
    )
    .await;
    assert_eq!(st_cit_sub, StatusCode::FORBIDDEN);

    let (st_cit_proto, cit_proto_res) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/respond"),
        Some(&tok_author),
        Some(json!({
            "authority_unit_id": "sec-educ-recife",
            "summary": "Protocolo Fala.BR transcrito por cidadã sem chave da secretaria.",
            "official_protocol_ref": "123",
            "official_protocol_url": "https://falabr.cgu.gov.br/"
        })),
    )
    .await;
    assert_eq!(st_cit_proto, StatusCode::OK, "citizen protocol_only failed: {cit_proto_res}");
    assert_eq!(cit_proto_res["event_type"], "authority_protocol_ack_recorded");
    let (st, sig_after_cit_proto) =
        send(&app, Method::GET, &format!("/api/signals/{sig_id}"), None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sig_after_cit_proto["trust_tier"], "alert_ready");
    {
        let conn = open_connection(&db_path).expect("open db");
        let responded_targets: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM signal_authority_targets WHERE signal_id = ?1 AND status = 'responded'",
                [&sig_id],
                |r| r.get(0),
            )
            .expect("count targets");
        assert_eq!(responded_targets, 0, "citizen protocol_only must not freeze SLA targets");
    }

    let auth_msg = |nonce: &str| format!("capiba:respond:v1|{sig_id}|sec-educ-recife|{nonce}");
    let bad_ev_nonce = "auth-bad-ev-1";
    let bad_ev_sig = hex::encode(auth_sk.sign(auth_msg(bad_ev_nonce).as_bytes()).to_bytes());
    let (st_bad_ev, _) = send_with_headers(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/respond"),
        None,
        &[
            ("x-capiba-pubkey", &auth_pk_hex),
            ("x-capiba-signature", &bad_ev_sig),
            ("x-capiba-nonce", bad_ev_nonce),
        ],
        Some(json!({
            "authority_unit_id": "sec-educ-recife",
            "summary": "Tentativa com evidence_hash curto inválido.",
            "evidence_hash": "ok"
        })),
    )
    .await;
    assert_eq!(st_bad_ev, StatusCode::BAD_REQUEST);

    let self_sum = "Manutenção programada com summary colado como hash.";
    let self_hash_nonce = "auth-self-hash-1";
    let self_hash_sig = hex::encode(auth_sk.sign(auth_msg(self_hash_nonce).as_bytes()).to_bytes());
    let (st_self_hash, _) = send_with_headers(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/respond"),
        None,
        &[
            ("x-capiba-pubkey", &auth_pk_hex),
            ("x-capiba-signature", &self_hash_sig),
            ("x-capiba-nonce", self_hash_nonce),
        ],
        Some(json!({
            "authority_unit_id": "sec-educ-recife",
            "summary": self_sum,
            "evidence_hash": sha256_hex(self_sum.as_bytes())
        })),
    )
    .await;
    assert_eq!(st_self_hash, StatusCode::BAD_REQUEST);

    let auth_ok_nonce = "auth-sub-ok-1";
    let auth_ok_sig = hex::encode(auth_sk.sign(auth_msg(auth_ok_nonce).as_bytes()).to_bytes());
    let valid_notice_ev = sha256_hex(b"oficio-educ-manutencao-2026-8801");
    let (st, sub_ok_res) = send_with_headers(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/respond"),
        None,
        &[
            ("x-capiba-pubkey", &auth_pk_hex),
            ("x-capiba-signature", &auth_ok_sig),
            ("x-capiba-nonce", auth_ok_nonce),
        ],
        Some(json!({
            "authority_unit_id": "sec-educ-recife",
            "summary": "Manutenção programada para esta semana.",
            "evidence_hash": valid_notice_ev
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "authority Ed25519 substantive failed: {sub_ok_res}");

    // 4a. Author self-attestation via scoped pass MUST be excluded (409)
    let attest_scope = format!("attest:{sig_id}");
    let (_, author_att_pass) = mint_scoped_pass(
        &app,
        &tok_author,
        "br-pe-recife-ibura",
        &author_sk,
        Some(&attest_scope),
    )
    .await;
    let contest_sum = "Equipe não apareceu e goteiras continuam.";
    let contest_sha = sha256_hex(contest_sum.as_bytes());
    let contest_msg = community_attestation_message(
        &sig_id,
        "contest",
        Some("sec-educ-recife"),
        &contest_sha,
        Some("ev-sha-001"),
    );

    // Pass->Pass rotated-key author self-attestation MUST fail 409 via author_attest_nullifier
    let author_rot_att_sk = SigningKey::from_bytes(&[112u8; 32]);
    let (author_rot_att_pk, author_rot_att_pass) = mint_scoped_pass(
        &app,
        &tok_author,
        "br-pe-recife-ibura",
        &author_rot_att_sk,
        Some(&attest_scope),
    )
    .await;
    let (st_rot_self_a, res_rot_self_a) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/contest"),
        None,
        Some(json!({
            "contested_authority_id": "sec-educ-recife",
            "summary": contest_sum,
            "evidence_hash": "ev-sha-001",
            "actor_pubkey_hex": author_rot_att_pk,
            "actor_signature_hex": hex::encode(author_rot_att_sk.sign(contest_msg.as_bytes()).to_bytes()),
            "eligibility_pass": author_rot_att_pass,
            "nonce": "auth-rot-att-1"
        })),
    )
    .await;
    assert_eq!(
        st_rot_self_a,
        StatusCode::CONFLICT,
        "pass->pass rotated-key author self-attestation must fail 409: {res_rot_self_a}"
    );
    let contest_msg = community_attestation_message(
        &sig_id,
        "contest",
        Some("sec-educ-recife"),
        &contest_sha,
        Some("ev-sha-001"),
    );
    let author_contest_sig = hex::encode(author_sk.sign(contest_msg.as_bytes()).to_bytes());
    let (st, self_err) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/contest"),
        None,
        Some(json!({
            "contested_authority_id": "sec-educ-recife",
            "summary": contest_sum,
            "evidence_hash": "ev-sha-001",
            "actor_pubkey_hex": hex::encode(author_sk.verifying_key().to_bytes()),
            "actor_signature_hex": author_contest_sig,
            "eligibility_pass": author_att_pass,
            "nonce": "self-contest-1"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "self-attestation must fail: {self_err}");

    // 4b. DEC-035: Session-submitted signal CANNOT be self-attested via session + fresh Ed25519 key (409)
    let (st_ss, sess_sig) = send(
        &app,
        Method::POST,
        "/api/signals",
        Some(&tok_author),
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "facility_id": "fac-cmei-ibura",
            "severity": 3,
            "summary": "Sinal autenticado via sessão para validar anti-auto-testemunho."
        })),
    )
    .await;
    assert_eq!(st_ss, StatusCode::CREATED, "session signal failed: {sess_sig}");
    let sig_sess_id = sess_sig["signal_id"].as_str().unwrap().to_owned();
    let sess_corr_nonce = "org-rpa6-sess-corr-1";
    let sess_corr_msg = format!(
        "capiba:corroborate-org:v1|{sig_sess_id}|org-rpa6-ibura-em-rede|{sess_corr_nonce}"
    );
    let sess_corr_sig = hex::encode(org_rpa6_sk.sign(sess_corr_msg.as_bytes()).to_bytes());
    let (st_sc, _) = send_with_headers(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_sess_id}/corroborate"),
        Some(&tok_w1),
        &[
            ("x-capiba-org-pubkey", &org_rpa6_pk_hex),
            ("x-capiba-org-signature", &sess_corr_sig),
            ("x-capiba-nonce", sess_corr_nonce),
        ],
        Some(json!({
            "corroborator_type": "community_org",
            "community_org_id": "org-rpa6-ibura-em-rede",
            "note": "Confirmado em visita."
        })),
    )
    .await;
    assert_eq!(st_sc, StatusCode::OK);
    let (st_sr, _) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_sess_id}/respond"),
        Some(&tok_w1),
        Some(json!({
            "authority_unit_id": "sec-educ-recife",
            "summary": "Protocolo de atendimento em andamento.",
            "official_protocol_ref": "FALABR-2026-SESS-1",
            "official_protocol_url": "https://falabr.cgu.gov.br/"
        })),
    )
    .await;
    assert_eq!(st_sr, StatusCode::OK);

    let sess_contest_msg = community_attestation_message(
        &sig_sess_id,
        "contest",
        Some("sec-educ-recife"),
        &contest_sha,
        Some("ev-sha-001"),
    );
    let author_fresh_sk = SigningKey::from_bytes(&[99u8; 32]);
    let author_fresh_pk = hex::encode(author_fresh_sk.verifying_key().to_bytes());
    let author_fresh_sig =
        hex::encode(author_fresh_sk.sign(sess_contest_msg.as_bytes()).to_bytes());
    let (st, sess_self_err) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_sess_id}/contest"),
        Some(&tok_author),
        Some(json!({
            "contested_authority_id": "sec-educ-recife",
            "summary": contest_sum,
            "evidence_hash": "ev-sha-001",
            "actor_pubkey_hex": author_fresh_pk,
            "actor_signature_hex": author_fresh_sig
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "session self-attestation with fresh key must fail 409: {sess_self_err}"
    );

    let (w1_pk, w1_att_pass) =
        mint_scoped_pass(&app, &tok_w1, "br-pe-recife-ibura", &w1_sk, Some(&attest_scope)).await;
    let (w1_syb_pk, w1_syb_att_pass) = mint_scoped_pass(
        &app,
        &tok_w1,
        "br-pe-recife-ibura",
        &w1_sybil_sk,
        Some(&attest_scope),
    )
    .await;
    let (w2_pk, w2_att_pass) =
        mint_scoped_pass(&app, &tok_w2, "br-pe-recife-ibura", &w2_sk, Some(&attest_scope)).await;
    let (w3_pk, w3_att_pass) =
        mint_scoped_pass(&app, &tok_w3, "br-pe-recife-ibura", &w3_sk, Some(&attest_scope)).await;
    let (eq_pk, eq_att_pass) = mint_scoped_pass(
        &app,
        &tok_eq,
        "br-pe-recife-ibura",
        &equiv_sk,
        Some(&attest_scope),
    )
    .await;
    let (c1_pk, c1_att_pass) =
        mint_scoped_pass(&app, &tok_c1, "br-pe-recife-ibura", &c1_sk, Some(&attest_scope)).await;
    let (c2_pk, c2_att_pass) =
        mint_scoped_pass(&app, &tok_c2, "br-pe-recife-ibura", &c2_sk, Some(&attest_scope)).await;
    let (c3_pk, c3_att_pass) =
        mint_scoped_pass(&app, &tok_c3, "br-pe-recife-ibura", &c3_sk, Some(&attest_scope)).await;

    // 5. Equivocating witness (confirms AND contests) gets excluded + generates EquivocationCertificate
    let conf_sum = "Tudo resolvido sim.";
    let conf_msg = community_attestation_message(
        &sig_id,
        "confirm_resolution",
        None,
        &sha256_hex(conf_sum.as_bytes()),
        None,
    );
    let eq_sig_1 = hex::encode(equiv_sk.sign(conf_msg.as_bytes()).to_bytes());
    let (st, eq_r1) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/confirm-resolution"),
        None,
        Some(json!({
            "summary": conf_sum,
            "actor_pubkey_hex": eq_pk,
            "actor_signature_hex": eq_sig_1,
            "eligibility_pass": eq_att_pass,
            "nonce": "eq-nonce-1"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "eq1 failed: {eq_r1}");
    assert_eq!(eq_r1["transitioned"], false);

    let equiv_rot_sk = SigningKey::from_bytes(&[114u8; 32]);
    let (eq_rot_pk, eq_rot_att_pass) = mint_scoped_pass(
        &app,
        &tok_eq,
        "br-pe-recife-ibura",
        &equiv_rot_sk,
        Some(&attest_scope),
    )
    .await;
    let eq_sig_2 = hex::encode(equiv_rot_sk.sign(contest_msg.as_bytes()).to_bytes());
    let (st, eq_r2) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/contest"),
        None,
        Some(json!({
            "contested_authority_id": "sec-educ-recife",
            "summary": contest_sum,
            "evidence_hash": "ev-sha-001",
            "actor_pubkey_hex": eq_rot_pk,
            "actor_signature_hex": eq_sig_2,
            "eligibility_pass": eq_rot_att_pass,
            "nonce": "eq-nonce-2"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "eq2 failed: {eq_r2}");
    assert_eq!(eq_r2["equivocation_detected"], true);
    assert_eq!(eq_r2["quorum_count"], 0);
    assert_eq!(eq_r2["transitioned"], false);

    // 6. 3 independent citizen witnesses contest -> 1st & 2nd wait, 3rd transitions with delta_status_zero=true
    for (idx, ((sk, pk), pass)) in [
        ((&w1_sk, &w1_pk), &w1_att_pass),
        ((&w2_sk, &w2_pk), &w2_att_pass),
        ((&w3_sk, &w3_pk), &w3_att_pass),
    ]
    .into_iter()
    .enumerate()
    {
        let s = hex::encode(sk.sign(contest_msg.as_bytes()).to_bytes());
        let (st, res) = send(
            &app,
            Method::POST,
            &format!("/api/signals/{sig_id}/contest"),
            None,
            Some(json!({
                "contested_authority_id": "sec-educ-recife",
                "summary": contest_sum,
                "evidence_hash": "ev-sha-001",
                "actor_pubkey_hex": pk,
                "actor_signature_hex": s,
                "eligibility_pass": pass,
                "nonce": format!("c-quorum-{idx}")
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "contest {idx} failed: {res}");
        assert_eq!(res["quorum_count"], (idx + 1) as i64);
        if idx == 0 {
            // Sybil #2 (DEC-035): same CPF w1 trying 2nd attestation pass on contest -> 409 Conflict
            let s_syb = hex::encode(w1_sybil_sk.sign(contest_msg.as_bytes()).to_bytes());
            let (st_syb, _) = send(
                &app,
                Method::POST,
                &format!("/api/signals/{sig_id}/contest"),
                None,
                Some(json!({
                    "contested_authority_id": "sec-educ-recife",
                    "summary": contest_sum,
                    "evidence_hash": "ev-sha-001",
                    "actor_pubkey_hex": w1_syb_pk,
                    "actor_signature_hex": s_syb,
                    "eligibility_pass": w1_syb_att_pass,
                    "nonce": "c-quorum-sybil"
                })),
            )
            .await;
            assert_eq!(st_syb, StatusCode::CONFLICT);
        }
        if idx < 2 {
            assert_eq!(res["transitioned"], false);
        } else {
            assert_eq!(res["transitioned"], true);
            assert_eq!(res["new_trust_tier"], "escalated");
            let payload_str = res["ledger_entry"]["payload_json"].as_str().unwrap();
            assert!(payload_str.contains("\"delta_status_zero\":true"));
        }
    }

    // 7. New authority-signed response -> 3 citizen witnesses confirm resolution -> resolved_confirmed with delta_status_zero=true
    let auth_ok_nonce_2 = "auth-sub-ok-2";
    let auth_ok_sig_2 = hex::encode(auth_sk.sign(auth_msg(auth_ok_nonce_2).as_bytes()).to_bytes());
    let valid_notice_ev_2 = sha256_hex(b"oficio-educ-manutencao-2026-8802");
    let (st, resp_2_ok) = send_with_headers(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/respond"),
        None,
        &[
            ("x-capiba-pubkey", &auth_pk_hex),
            ("x-capiba-signature", &auth_ok_sig_2),
            ("x-capiba-nonce", auth_ok_nonce_2),
        ],
        Some(json!({
            "authority_unit_id": "sec-educ-recife",
            "summary": "Telhado efetivamente reparado após contestação.",
            "evidence_hash": valid_notice_ev_2
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "authority respond 2 failed: {resp_2_ok}");

    let ok_sum = "Confirmado em campo: telhado consertado sem goteiras.";
    let ok_msg = community_attestation_message(
        &sig_id,
        "confirm_resolution",
        None,
        &sha256_hex(ok_sum.as_bytes()),
        Some("ev-sha-ok"),
    );
    for (idx, ((sk, pk), pass)) in [
        ((&c1_sk, &c1_pk), &c1_att_pass),
        ((&c2_sk, &c2_pk), &c2_att_pass),
        ((&c3_sk, &c3_pk), &c3_att_pass),
    ]
    .into_iter()
    .enumerate()
    {
        let s = hex::encode(sk.sign(ok_msg.as_bytes()).to_bytes());
        let (st, res) = send(
            &app,
            Method::POST,
            &format!("/api/signals/{sig_id}/confirm-resolution"),
            None,
            Some(json!({
                "summary": ok_sum,
                "evidence_hash": "ev-sha-ok",
                "actor_pubkey_hex": pk,
                "actor_signature_hex": s,
                "eligibility_pass": pass,
                "nonce": format!("conf-quorum-{idx}")
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "confirm {idx} failed: {res}");
        if idx == 2 {
            assert_eq!(res["transitioned"], true, "idx={idx} res={res}");
            assert_eq!(res["new_trust_tier"], "resolved_confirmed");
            let payload_str = res["ledger_entry"]["payload_json"].as_str().unwrap();
            assert!(payload_str.contains("\"delta_status_zero\":true"));
        }
    }

    // 8. Citizen-quorum S3* field audit:
    //    - Batch quorum_witnesses is blocked (400 BadRequest, DEC-035)
    //    - Same CPF cannot seal S3* with two ephemeral keys (409 Conflict)
    //    - 2 distinct citizens authenticate individually to reach quorum 2/2 -> sealed + EquivocationCertificate
    let s3_sum = "Vistoria presencial no CMEI Ibura constatou dispensa vazia apesar de 82% pago.";
    let s3_ev = "sha256-campo-merenda-01";
    let s3_msg = s3star_audit_message(
        "br-pe-recife-ibura",
        Some("ct-rec-edu-merenda-2025"),
        Some("fac-cmei-ibura"),
        "irregularity_found",
        s3_ev,
        &sha256_hex(s3_sum.as_bytes()),
    );
    let s3_scope = s3star_action_scope(Some("ct-rec-edu-merenda-2025"), Some("fac-cmei-ibura"));
    let (s3_w1_pk, s3_w1_pass) = mint_scoped_pass(
        &app,
        &tok_s3_1,
        "br-pe-recife-ibura",
        &s3_w1_sk,
        Some(&s3_scope),
    )
    .await;
    let (s3_w1_syb_pk, s3_w1_syb_pass) = mint_scoped_pass(
        &app,
        &tok_s3_1,
        "br-pe-recife-ibura",
        &s3_w1_sybil_sk,
        Some(&s3_scope),
    )
    .await;
    let (s3_w2_pk, s3_w2_pass) = mint_scoped_pass(
        &app,
        &tok_s3_2,
        "br-pe-recife-ibura",
        &s3_w2_sk,
        Some(&s3_scope),
    )
    .await;
    let _unused_w3 = &s3_w3_sk;

    let forged_batch = vec![
        json!({
            "actor_pubkey_hex": s3_w1_pk,
            "actor_signature_hex": hex::encode(s3_w1_sk.sign(s3_msg.as_bytes()).to_bytes())
        }),
        json!({
            "actor_pubkey_hex": s3_w2_pk,
            "actor_signature_hex": hex::encode(s3_w2_sk.sign(s3_msg.as_bytes()).to_bytes())
        }),
    ];
    let (st_batch, batch_err) = send(
        &app,
        Method::POST,
        "/api/audit/field-audits",
        None,
        Some(json!({
            "community_org_id": null,
            "territory_id": "br-pe-recife-ibura",
            "contract_id": "ct-rec-edu-merenda-2025",
            "facility_id": "fac-cmei-ibura",
            "finding_status": "irregularity_found",
            "summary": s3_sum,
            "evidence_hash": s3_ev,
            "actor_pubkey_hex": s3_w1_pk,
            "actor_signature_hex": forged_batch[0]["actor_signature_hex"],
            "quorum_witnesses": forged_batch,
            "eligibility_pass": s3_w1_pass,
            "nonce": "s3star-batch-blocked"
        })),
    )
    .await;
    assert_eq!(st_batch, StatusCode::BAD_REQUEST, "batch quorum_witnesses must fail: {batch_err}");

    let (st_s3_1, res_s3_1) = send(
        &app,
        Method::POST,
        "/api/audit/field-audits",
        None,
        Some(json!({
            "community_org_id": null,
            "territory_id": "br-pe-recife-ibura",
            "contract_id": "ct-rec-edu-merenda-2025",
            "facility_id": "fac-cmei-ibura",
            "finding_status": "irregularity_found",
            "summary": s3_sum,
            "evidence_hash": s3_ev,
            "actor_pubkey_hex": s3_w1_pk,
            "actor_signature_hex": hex::encode(s3_w1_sk.sign(s3_msg.as_bytes()).to_bytes()),
            "eligibility_pass": s3_w1_pass,
            "nonce": "s3star-indiv-1"
        })),
    )
    .await;
    assert_eq!(st_s3_1, StatusCode::ACCEPTED, "s3 1/2 failed: {res_s3_1}");

    let (st_s3_syb, _) = send(
        &app,
        Method::POST,
        "/api/audit/field-audits",
        None,
        Some(json!({
            "community_org_id": null,
            "territory_id": "br-pe-recife-ibura",
            "contract_id": "ct-rec-edu-merenda-2025",
            "facility_id": "fac-cmei-ibura",
            "finding_status": "irregularity_found",
            "summary": s3_sum,
            "evidence_hash": s3_ev,
            "actor_pubkey_hex": s3_w1_syb_pk,
            "actor_signature_hex": hex::encode(s3_w1_sybil_sk.sign(s3_msg.as_bytes()).to_bytes()),
            "eligibility_pass": s3_w1_syb_pass,
            "nonce": "s3star-indiv-sybil"
        })),
    )
    .await;
    assert_eq!(st_s3_syb, StatusCode::CONFLICT, "same-CPF S3* Sybil must fail 409");

    let (st, s3_res) = send(
        &app,
        Method::POST,
        "/api/audit/field-audits",
        None,
        Some(json!({
            "community_org_id": null,
            "territory_id": "br-pe-recife-ibura",
            "contract_id": "ct-rec-edu-merenda-2025",
            "facility_id": "fac-cmei-ibura",
            "finding_status": "irregularity_found",
            "summary": s3_sum,
            "evidence_hash": s3_ev,
            "actor_pubkey_hex": s3_w2_pk,
            "actor_signature_hex": hex::encode(s3_w2_sk.sign(s3_msg.as_bytes()).to_bytes()),
            "eligibility_pass": s3_w2_pass,
            "nonce": "s3star-indiv-2"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "citizen s3* failed: {s3_res}");
    assert_eq!(s3_res["payload"]["quorum_count"], 2);

    // 9. DEC-036 + Wave 2B P1-B2 OSC Quarantine & Rehab HTTP routes:
    //    anonymous rejected (401), citizen session impersonating OSC blocked (403), self-vote 400,
    //    wrong org pubkey blocked (403), nonce replay blocked (401), registered voter OSC Ed25519 signatures succeed
    let fraud_digest = hex::encode([0xabu8; 32]);
    let (st_q_anon, _) = send(
        &app,
        Method::POST,
        "/api/community-orgs/org-rpa5-afogados-ativo/quarantine-vote",
        None,
        Some(json!({ "voter_org_id": "org-rpa1-coque-cidadao", "fraud_digest_hex": fraud_digest })),
    )
    .await;
    assert_eq!(st_q_anon, StatusCode::UNAUTHORIZED);

    let (st_q_self, _) = send(
        &app,
        Method::POST,
        "/api/community-orgs/org-rpa5-afogados-ativo/quarantine-vote",
        Some(&tok_author),
        Some(json!({ "voter_org_id": "org-rpa5-afogados-ativo", "fraud_digest_hex": fraud_digest })),
    )
    .await;
    assert_eq!(st_q_self, StatusCode::BAD_REQUEST);

    let (st_q_cit_imp, cit_imp_res) = send(
        &app,
        Method::POST,
        "/api/community-orgs/org-rpa5-afogados-ativo/quarantine-vote",
        Some(&tok_author),
        Some(json!({ "voter_org_id": "org-rpa1-coque-cidadao", "fraud_digest_hex": fraud_digest })),
    )
    .await;
    assert_eq!(
        st_q_cit_imp,
        StatusCode::FORBIDDEN,
        "citizen session must NOT impersonate voter_org_id: {cit_imp_res}"
    );

    let osc_msg = |action: &str, voter: &str, nonce: &str| {
        format!("capiba:{action}:v1|org-rpa5-afogados-ativo|{voter}|{nonce}")
    };
    let n_wrong = "osc-q-wrong";
    let s_wrong = hex::encode(
        org_rpa2_sk
            .sign(osc_msg("osc-quarantine", "org-rpa1-coque-cidadao", n_wrong).as_bytes())
            .to_bytes(),
    );
    let (st_wrong_pk, _) = send_with_headers(
        &app,
        Method::POST,
        "/api/community-orgs/org-rpa5-afogados-ativo/quarantine-vote",
        None,
        &[
            ("x-capiba-pubkey", &org_rpa2_pk_hex),
            ("x-capiba-signature", &s_wrong),
            ("x-capiba-nonce", n_wrong),
        ],
        Some(json!({ "voter_org_id": "org-rpa1-coque-cidadao", "fraud_digest_hex": fraud_digest })),
    )
    .await;
    assert_eq!(st_wrong_pk, StatusCode::FORBIDDEN);

    let n_qv1 = "osc-q-1";
    let s_qv1 = hex::encode(
        org_rpa1_sk
            .sign(osc_msg("osc-quarantine", "org-rpa1-coque-cidadao", n_qv1).as_bytes())
            .to_bytes(),
    );
    let (st_qv1, qv1_res) = send_with_headers(
        &app,
        Method::POST,
        "/api/community-orgs/org-rpa5-afogados-ativo/quarantine-vote",
        None,
        &[
            ("x-capiba-pubkey", &org_rpa1_pk_hex),
            ("x-capiba-signature", &s_qv1),
            ("x-capiba-nonce", n_qv1),
        ],
        Some(json!({ "voter_org_id": "org-rpa1-coque-cidadao", "fraud_digest_hex": fraud_digest })),
    )
    .await;
    assert_eq!(st_qv1, StatusCode::OK, "quarantine vote 1 failed: {qv1_res}");

    // Replay of same nonce must fail 401
    let (st_replay, replay_res) = send_with_headers(
        &app,
        Method::POST,
        "/api/community-orgs/org-rpa5-afogados-ativo/quarantine-vote",
        None,
        &[
            ("x-capiba-pubkey", &org_rpa1_pk_hex),
            ("x-capiba-signature", &s_qv1),
            ("x-capiba-nonce", n_qv1),
        ],
        Some(json!({ "voter_org_id": "org-rpa1-coque-cidadao", "fraud_digest_hex": fraud_digest })),
    )
    .await;
    assert_eq!(
        st_replay,
        StatusCode::UNAUTHORIZED,
        "OSC vote nonce replay must fail 401: {replay_res}"
    );

    let n_qv2 = "osc-q-2";
    let s_qv2 = hex::encode(
        org_rpa2_sk
            .sign(osc_msg("osc-quarantine", "org-rpa2-norte-vivo", n_qv2).as_bytes())
            .to_bytes(),
    );
    let (st_qv2, qv2_res) = send_with_headers(
        &app,
        Method::POST,
        "/api/community-orgs/org-rpa5-afogados-ativo/quarantine-vote",
        None,
        &[
            ("x-capiba-pubkey", &org_rpa2_pk_hex),
            ("x-capiba-signature", &s_qv2),
            ("x-capiba-nonce", n_qv2),
        ],
        Some(json!({ "voter_org_id": "org-rpa2-norte-vivo", "fraud_digest_hex": fraud_digest })),
    )
    .await;
    assert_eq!(st_qv2, StatusCode::OK, "quarantine vote 2 failed: {qv2_res}");
    let (st_st, osc_st) = send(
        &app,
        Method::GET,
        "/api/community-orgs/org-rpa5-afogados-ativo/rehab",
        None,
        None,
    )
    .await;
    assert_eq!(st_st, StatusCode::OK);
    assert_eq!(osc_st["phase"], "quarantined");

    let n_rv = "osc-r-1";
    let s_rv = hex::encode(
        org_rpa3_sk
            .sign(osc_msg("osc-rehab", "org-rpa3-morros-unidos", n_rv).as_bytes())
            .to_bytes(),
    );
    let (st_rv, rv_res) = send_with_headers(
        &app,
        Method::POST,
        "/api/community-orgs/org-rpa5-afogados-ativo/rehab-vote",
        None,
        &[
            ("x-capiba-pubkey", &org_rpa3_pk_hex),
            ("x-capiba-signature", &s_rv),
            ("x-capiba-nonce", n_rv),
        ],
        Some(json!({ "voter_org_id": "org-rpa3-morros-unidos", "vigil_ticks": 1 })),
    )
    .await;
    assert_eq!(st_rv, StatusCode::OK, "rehab vote failed: {rv_res}");

    let (st, equivs) = send(
        &app,
        Method::GET,
        "/api/capital/equivocations?territory_id=br-pe-recife-ibura",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let eq_arr = equivs.as_array().unwrap();
    assert!(
        eq_arr.iter().any(|e| e["entity_id"] == "ct-rec-edu-merenda-2025"),
        "expected EquivocationCertificate for contract: {equivs}"
    );

    let (st, dossier) = send(
        &app,
        Method::GET,
        "/api/territories/br-pe-recife-ibura/dossier",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!dossier["equivocation_certificates"].as_array().unwrap().is_empty());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn incremental_citizen_s3star_quorum_seals_at_two_witnesses() {
    let tmp = std::env::temp_dir().join(format!("capiba_api_s3_inc_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("s3_inc.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    run_offline_fixture(&db_path, &static_dir).expect("fixture");

    let state = AppState::new(
        db_path.clone(),
        static_dir,
        web_dir,
        String::from("s3-inc-salt"),
        "s3-inc-seed",
    )
    .expect("state");
    let app = create_router(state);

    let tok1 = register_ibura_citizen(&app, 201, "Fiscalizadora Ibura 1").await;
    let tok2 = register_ibura_citizen(&app, 202, "Fiscalizadora Ibura 2").await;

    let w1_sk = SigningKey::from_bytes(&[21u8; 32]);
    let w2_sk = SigningKey::from_bytes(&[22u8; 32]);

    let territory_id = "br-pe-recife-ibura";
    let contract_id = "ct-rec-edu-merenda-2025";
    let finding_status = "irregularity_found";
    let s3_scope = s3star_action_scope(Some(contract_id), None);

    let (w1_pk, w1_pass) =
        mint_scoped_pass(&app, &tok1, "br-pe-recife-ibura", &w1_sk, Some(&s3_scope)).await;
    let (w2_pk, w2_pass) =
        mint_scoped_pass(&app, &tok2, "br-pe-recife-ibura", &w2_sk, Some(&s3_scope)).await;

    // Witness 1 (1/2) -> 202 Accepted, NOT sealed yet; NO duplicate signature_hex field
    let sum1 = "Primeira testemunha: geladeira e despensa da creche sem merenda.";
    let ev1 = "sha256-evidencia-w1";
    let msg1 = s3star_audit_message(
        territory_id,
        Some(contract_id),
        None,
        finding_status,
        ev1,
        &sha256_hex(sum1.as_bytes()),
    );
    let sig1 = hex::encode(w1_sk.sign(msg1.as_bytes()).to_bytes());
    let (st1, res1) = send(
        &app,
        Method::POST,
        "/api/audit/field-audits",
        None,
        Some(json!({
            "territory_id": territory_id,
            "contract_id": contract_id,
            "facility_id": null,
            "finding_status": finding_status,
            "summary": sum1,
            "evidence_hash": ev1,
            "actor_pubkey_hex": w1_pk,
            "actor_signature_hex": sig1,
            "eligibility_pass": w1_pass,
            "nonce": "inc-s3-1"
        })),
    )
    .await;
    assert_eq!(st1, StatusCode::ACCEPTED, "1/2 expected 202: {res1}");
    assert_eq!(res1["sealed"], false);
    assert_eq!(res1["quorum_count"], 1);
    assert_eq!(res1["quorum_required"], 2);
    assert!(res1["audit_id"].is_null());

    // Duplicate witness 1 key re-submitting must upsert without inflating quorum (still 1/2)
    let (st1_dup, res1_dup) = send(
        &app,
        Method::POST,
        "/api/audit/field-audits",
        None,
        Some(json!({
            "territory_id": territory_id,
            "contract_id": contract_id,
            "facility_id": null,
            "finding_status": finding_status,
            "summary": sum1,
            "evidence_hash": ev1,
            "actor_pubkey_hex": w1_pk,
            "actor_signature_hex": sig1,
            "eligibility_pass": w1_pass,
            "nonce": "inc-s3-1b"
        })),
    )
    .await;
    assert_eq!(st1_dup, StatusCode::ACCEPTED, "1/2 dup expected 202: {res1_dup}");
    assert_eq!(res1_dup["sealed"], false);
    assert_eq!(res1_dup["quorum_count"], 1);

    {
        let conn = open_connection(&db_path).expect("open db");
        let sealed_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM field_audits_s3star", [], |r| r.get(0))
            .expect("count s3star");
        assert_eq!(sealed_cnt, 0, "must not seal before 2/2");
    }

    // Witness 2 (2/2) -> 201 Created, sealed into field_audits_s3star + audit_ledger
    let sum2 = "Segunda testemunha: entrega de alimentos não ocorreu nesta semana.";
    let ev2 = "sha256-evidencia-w2";
    let msg2 = s3star_audit_message(
        territory_id,
        Some(contract_id),
        None,
        finding_status,
        ev2,
        &sha256_hex(sum2.as_bytes()),
    );
    let sig2 = hex::encode(w2_sk.sign(msg2.as_bytes()).to_bytes());
    let (st2, res2) = send(
        &app,
        Method::POST,
        "/api/audit/field-audits",
        None,
        Some(json!({
            "territory_id": territory_id,
            "contract_id": contract_id,
            "facility_id": null,
            "finding_status": finding_status,
            "summary": sum2,
            "evidence_hash": ev2,
            "actor_pubkey_hex": w2_pk,
            "actor_signature_hex": sig2,
            "eligibility_pass": w2_pass,
            "nonce": "inc-s3-2"
        })),
    )
    .await;
    assert_eq!(st2, StatusCode::CREATED, "2/2 expected 201: {res2}");
    assert_eq!(res2["sealed"], true);
    assert_eq!(res2["quorum_count"], 2);
    assert_eq!(res2["quorum_required"], 2);
    assert_eq!(res2["event_type"], "s3star_field_audit_recorded");
    assert_eq!(res2["payload"]["quorum_count"], 2);
    assert_eq!(res2["payload"]["delta_status_zero"], true);
    let audit_id = res2["audit_id"].as_str().expect("audit_id").to_owned();
    let entry_hash = res2["entry_hash"].as_str().expect("entry_hash").to_owned();

    {
        let conn = open_connection(&db_path).expect("open db");
        let (stored_quorum, stored_status): (i64, String) = conn
            .query_row(
                "SELECT quorum_count, finding_status FROM field_audits_s3star WHERE id = ?1",
                [&audit_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("sealed row");
        assert_eq!(stored_quorum, 2);
        assert_eq!(stored_status, finding_status);

        let att_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM s3star_witness_attestations WHERE subject_key = ?1 AND finding_status = ?2",
                [format!("contract:{contract_id}|facility:"), finding_status.to_owned()],
                |r| r.get(0),
            )
            .expect("attestation count");
        assert_eq!(att_count, 2);

        let ledger_payload: String = conn
            .query_row(
                "SELECT payload_json FROM audit_ledger WHERE entry_hash = ?1 AND event_type = 's3star_field_audit_recorded'",
                [&entry_hash],
                |r| r.get(0),
            )
            .expect("ledger row");
        assert!(ledger_payload.contains("\"delta_status_zero\":true"));
        assert!(ledger_payload.contains("\"quorum_count\":2"));
    }

    let (st_eq, equivs) = send(
        &app,
        Method::GET,
        "/api/capital/equivocations?territory_id=br-pe-recife-ibura",
        None,
        None,
    )
    .await;
    assert_eq!(st_eq, StatusCode::OK);
    assert!(
        equivs
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["entity_id"] == contract_id),
        "expected EquivocationCertificate for contract: {equivs}"
    );

    // Rotated-key opposite-side equivocation on S3* facility target (same CPF, two ephemeral keys, regular_verified + irregularity_found)
    let rot_scope = s3star_action_scope(None, Some("fac-cmei-ibura"));
    let rot_sk_a = SigningKey::from_bytes(&[121u8; 32]);
    let rot_sk_b = SigningKey::from_bytes(&[122u8; 32]);
    let (rot_pk_a, rot_pass_a) =
        mint_scoped_pass(&app, &tok1, "br-pe-recife-ibura", &rot_sk_a, Some(&rot_scope)).await;
    let (rot_pk_b, rot_pass_b) =
        mint_scoped_pass(&app, &tok1, "br-pe-recife-ibura", &rot_sk_b, Some(&rot_scope)).await;
    let rot_sum_a = "Creche vistoriada sem falhas.";
    let rot_ev_a = "ev-rot-s3-a";
    let rot_msg_a = s3star_audit_message(
        "br-pe-recife-ibura",
        None,
        Some("fac-cmei-ibura"),
        "regular_verified",
        rot_ev_a,
        &sha256_hex(rot_sum_a.as_bytes()),
    );
    let (st_ra, res_ra) = send(
        &app,
        Method::POST,
        "/api/audit/field-audits",
        None,
        Some(json!({
            "community_org_id": null,
            "territory_id": "br-pe-recife-ibura",
            "contract_id": null,
            "facility_id": "fac-cmei-ibura",
            "finding_status": "regular_verified",
            "summary": rot_sum_a,
            "evidence_hash": rot_ev_a,
            "actor_pubkey_hex": rot_pk_a,
            "actor_signature_hex": hex::encode(rot_sk_a.sign(rot_msg_a.as_bytes()).to_bytes()),
            "eligibility_pass": rot_pass_a,
            "nonce": "rot-s3-a"
        })),
    )
    .await;
    assert_eq!(st_ra, StatusCode::ACCEPTED, "rot s3 a: {res_ra}");

    let rot_sum_b = "Creche na verdade irregular.";
    let rot_ev_b = "ev-rot-s3-b";
    let rot_msg_b = s3star_audit_message(
        "br-pe-recife-ibura",
        None,
        Some("fac-cmei-ibura"),
        "irregularity_found",
        rot_ev_b,
        &sha256_hex(rot_sum_b.as_bytes()),
    );
    let (st_rb, res_rb) = send(
        &app,
        Method::POST,
        "/api/audit/field-audits",
        None,
        Some(json!({
            "community_org_id": null,
            "territory_id": "br-pe-recife-ibura",
            "contract_id": null,
            "facility_id": "fac-cmei-ibura",
            "finding_status": "irregularity_found",
            "summary": rot_sum_b,
            "evidence_hash": rot_ev_b,
            "actor_pubkey_hex": rot_pk_b,
            "actor_signature_hex": hex::encode(rot_sk_b.sign(rot_msg_b.as_bytes()).to_bytes()),
            "eligibility_pass": rot_pass_b,
            "nonce": "rot-s3-b"
        })),
    )
    .await;
    assert_eq!(st_rb, StatusCode::ACCEPTED, "rot s3 b: {res_rb}");
    assert_eq!(res_rb["sealed"], false);
    assert_eq!(res_rb["quorum_count"], 0);

    let (st_eq2, equivs2) = send(
        &app,
        Method::GET,
        "/api/capital/equivocations?territory_id=br-pe-recife-ibura",
        None,
        None,
    )
    .await;
    assert_eq!(st_eq2, StatusCode::OK);
    assert!(
        equivs2
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["entity_id"] == "contract:|facility:fac-cmei-ibura"),
        "expected rotated-key EquivocationCertificate for facility S3*: {equivs2}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
