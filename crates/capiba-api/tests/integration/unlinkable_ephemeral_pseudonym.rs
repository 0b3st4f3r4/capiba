#![forbid(unsafe_code)]

use std::path::PathBuf;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use capiba_api::{AppState, create_router};
use capiba_core::sha256::sha256_hex;
use capiba_etl::run_offline_fixture;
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
async fn dual_db_zero_pii_in_public_db_unlinkable_pass_and_nonce_replay_blocked() {
    let tmp = std::env::temp_dir().join(format!("capiba_api_unlinkable_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("public.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    run_offline_fixture(&db_path, &static_dir).expect("fixture");

    let state = AppState::new(
        db_path.clone(),
        static_dir,
        web_dir,
        String::from("unlinkable-salt"),
        "unlinkable-seed",
    )
    .expect("state");
    let id_db_path = state.identity_db_path.clone();
    assert_eq!(id_db_path, tmp.join("capiba_identity.db"));
    let app = create_router(state);

    // 1. Public DB MUST have zero citizen_* tables; identity DB MUST have 0o600 permissions
    {
        let pub_conn = capiba_store::db::open_connection(&db_path).expect("pub");
        let citizen_tbls: i64 = pub_conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name LIKE 'citizen_%'",
                [],
                |r| r.get(0),
            )
            .expect("count");
        assert_eq!(citizen_tbls, 0, "public DB must not contain citizen_* tables");

        let id_conn = capiba_store::db::open_identity_connection(&id_db_path).expect("id");
        let id_tbls: i64 = id_conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name LIKE 'citizen_%'",
                [],
                |r| r.get(0),
            )
            .expect("id count");
        assert_eq!(id_tbls, 5);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&id_db_path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "identity DB must be 0o600");
    }

    // 2. Register citizen and mint unlinkable ephemeral eligibility pass
    let (st, reg) = send(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        Some(json!({
            "cpf": "52998224725",
            "password": "senha-unlinkable-123",
            "display_name": "Cidadã Anon",
            "housing_status": "fixed_residence",
            "cep": "51220-000",
            "address_street": "Rua Ibura, 55",
            "address_neighborhood": "Ibura",
            "territory_id": "br-pe-recife-ibura"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let tok = reg["access_token"].as_str().unwrap().to_owned();

    let ephem_sk = SigningKey::from_bytes(&[42u8; 32]);
    let ephem_pk_hex = hex::encode(ephem_sk.verifying_key().to_bytes());

    let (st, pass_resp) = send(
        &app,
        Method::POST,
        "/api/auth/eligibility-pass",
        Some(&tok),
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "ephemeral_pubkey_hex": ephem_pk_hex
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "pass issue failed: {pass_resp}");
    let pass = pass_resp["pass"].clone();

    // Confirm ephemeral_pubkey_hex is NOT stored anywhere in identity DB
    {
        let id_conn = capiba_store::db::open_identity_connection(&id_db_path).expect("id");
        let counter_cnt: i64 = id_conn
            .query_row(
                "SELECT issued_count FROM territorial_pass_daily_counters LIMIT 1",
                [],
                |r| r.get(0),
            )
            .expect("counter");
        assert_eq!(counter_cnt, 1);
    }
    let id_bytes = std::fs::read(&id_db_path).expect("read id db");
    let id_lossy = String::from_utf8_lossy(&id_bytes);
    assert!(
        !id_lossy.contains(&ephem_pk_hex),
        "ephemeral pubkey must never be persisted in identity DB"
    );

    // 3. Submit signal using ONLY eligibility_pass + nonce + Ed25519 signature (NO session cookie/Bearer!)
    let summary = "Vazamento de esgoto em frente ao CMEI Ibura sem manutenção.";
    let nonce = "nonce-signal-001";
    let msg = format!(
        "capiba:signal:v1|br-pe-recife-ibura|{nonce}|{}",
        sha256_hex(summary.as_bytes())
    );
    let sig_hex = hex::encode(ephem_sk.sign(msg.as_bytes()).to_bytes());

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
            "eligibility_pass": pass,
            "nonce": nonce,
            "signature_hex": sig_hex
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "ephemeral signal failed: {created}");
    let sig_id = created["signal_id"].as_str().unwrap().to_owned();

    // Verify reporter_pseudonym_hash is derived from ephemeral key, NOT account_id
    let expected_pseudonym =
        sha256_hex(format!("{ephem_pk_hex}:br-pe-recife-ibura").as_bytes());
    {
        let pub_conn = capiba_store::db::open_connection(&db_path).expect("pub");
        let stored_hash: String = pub_conn
            .query_row(
                "SELECT reporter_pseudonym_hash FROM algedonic_signals WHERE id = ?1",
                [&sig_id],
                |r| r.get(0),
            )
            .expect("hash");
        assert_eq!(stored_hash, expected_pseudonym);
    }

    // 4. SpentCapabilities nonce replay MUST be blocked (401)
    let (st, replay_err) = send(
        &app,
        Method::POST,
        "/api/signals",
        None,
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "facility_id": "fac-cmei-ibura",
            "severity": 4,
            "summary": summary,
            "eligibility_pass": pass,
            "nonce": nonce,
            "signature_hex": sig_hex
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "replay should fail: {replay_err}");

    // 5. Same ephemeral key cannot self-corroborate its own signal (409)
    let corr_nonce = "nonce-corr-self";
    let corr_msg = format!("capiba:corroborate:v1|{sig_id}|{corr_nonce}");
    let corr_sig = hex::encode(ephem_sk.sign(corr_msg.as_bytes()).to_bytes());
    let (st, self_corr) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/me-too"),
        None,
        Some(json!({
            "eligibility_pass": pass,
            "nonce": corr_nonce,
            "signature_hex": corr_sig
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "self-corroboration must fail: {self_corr}");

    // 6. Wrong-territory pass rejected (403) & GPS bypass blocked (403)
    let (st, wrong_terr) = send(
        &app,
        Method::POST,
        "/api/signals",
        None,
        Some(json!({
            "territory_id": "br-pe-recife-rpa1",
            "severity": 3,
            "summary": "Tentativa em outro território com passe do Ibura.",
            "eligibility_pass": pass,
            "nonce": "nonce-wrong-terr",
            "signature_hex": sig_hex
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "wrong territory pass must fail: {wrong_terr}");

    let (st, gps_bypass) = send(
        &app,
        Method::POST,
        "/api/signals",
        Some(&tok),
        Some(json!({
            "territory_id": "br-pe-recife-rpa1",
            "severity": 3,
            "summary": "Tentativa de bypass por GPS spoofado na RPA 1.",
            "device_lat": -8.0631,
            "device_lon": -34.8811,
            "device_accuracy_m": 15.0
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "GPS bypass must be blocked: {gps_bypass}");

    let _ = std::fs::remove_dir_all(&tmp);
}
