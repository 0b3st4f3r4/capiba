#![forbid(unsafe_code)]

use std::path::PathBuf;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use capiba_api::{AppState, create_router};
use capiba_core::sha256::sha256_hex;
use capiba_etl::run_offline_fixture;
use capiba_store::ledger_repo::{append_event, create_signed_checkpoint};
use capiba_store::pqc::HybridKeypair;
use capiba_store::vault_repo::temporal_vault_sealing_message;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use tower::ServiceExt;

async fn send_with_auth(
    app: &Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = bearer {
        builder = builder.header("authorization", format!("Bearer {tok}"));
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

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    send_with_auth(app, method, uri, None, body).await
}

#[tokio::test]
async fn oltp_ports_incremental_ledger_merkle_proof_and_rehab_route_work() {
    let tmp = std::env::temp_dir().join(format!("capiba_api_oltp_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("oltp.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    run_offline_fixture(&db_path, &static_dir).expect("fixture");

    let cp_id = {
        let conn = capiba_store::db::open_connection(&db_path).expect("db");
        let kp = HybridKeypair::from_seed_material("oltp-seed").expect("kp");
        append_event(&conn, "test_before_cp", "e1", &json!({"step": 1}), None).expect("ev1");
        append_event(&conn, "test_before_cp", "e2", &json!({"step": 2}), None).expect("ev2");
        let cp = create_signed_checkpoint(&conn, Some("oltp-anchor"), Some(&kp), None).expect("cp");
        append_event(&conn, "test_after_cp", "e3", &json!({"step": 3}), None).expect("ev3");
        cp.id
    };

    let state = AppState::new(
        db_path.clone(),
        static_dir.clone(),
        web_dir.clone(),
        String::from("oltp-salt"),
        "oltp-seed",
    )
    .expect("state");
    assert!(state.identity_store.is_some());
    let app = create_router(state);

    // 1. Health via CivicOltpStore (incremental ledger check)
    let (st, health) = send(&app, Method::GET, "/api/health", None).await;
    assert_eq!(st, StatusCode::OK, "health failed: {health}");
    assert_eq!(health["oltp_backend"], "sqlite_wal");
    assert_eq!(health["ledger_valid"], true);
    assert_eq!(health["ledger_verify_mode"], "incremental");
    let total_entries = health["ledger_entries"].as_u64().unwrap();
    let delta_entries = health["ledger_delta_checked"].as_u64().unwrap();
    assert_eq!(delta_entries, 1);
    assert!(total_entries > delta_entries);

    // 2. Incremental verify vs ?full=true
    let (st, ver_inc) = send(&app, Method::GET, "/api/ledger/verify", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ver_inc["valid"], true);
    assert_eq!(ver_inc["checkpoint_signature_valid"], true);
    assert_eq!(ver_inc["verify_mode"], "incremental");
    assert_eq!(ver_inc["delta_checked_entries"], 1);
    assert_eq!(
        ver_inc["latest_checkpoint_proof_url"],
        format!("/api/ledger/proof/{cp_id}")
    );

    let wrong_state = AppState::new(
        db_path.clone(),
        static_dir,
        web_dir,
        String::from("oltp-salt"),
        "oltp-wrong-seed",
    )
    .expect("wrong state");
    let wrong_app = create_router(wrong_state);
    let (st_wrong, ver_wrong) = send(&wrong_app, Method::GET, "/api/ledger/verify", None).await;
    assert_eq!(st_wrong, StatusCode::OK);
    assert_eq!(ver_wrong["valid"], false);
    assert_eq!(ver_wrong["checkpoint_signature_valid"], false);
    assert_eq!(ver_wrong["verify_mode"], "incremental_checkpoint_rejected");

    let (st, ver_full) = send(&app, Method::GET, "/api/ledger/verify?full=true", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ver_full["valid"], true);
    assert_eq!(ver_full["verify_mode"], "full");
    assert_eq!(ver_full["delta_checked_entries"], total_entries);

    // 3. Checkpoint Merkle Proof (real leaf_hashes & entries for WASM verifier)
    let (st, proof) = send(&app, Method::GET, &format!("/api/ledger/proof/{cp_id}"), None).await;
    assert_eq!(st, StatusCode::OK, "proof failed: {proof}");
    assert_eq!(proof["merkle_root_matches"], true);
    assert_eq!(proof["chain_valid"], true);
    let leaves = proof["leaf_hashes"].as_array().expect("leaf_hashes");
    let entries = proof["entries"].as_array().expect("entries");
    assert!(!leaves.is_empty());
    assert_eq!(leaves.len(), entries.len());

    let (st, _) = send(&app, Method::GET, "/api/ledger/proof/999999", None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 4. RehabLattice state route via CivicOltpStore
    let (st, rehab) = send(
        &app,
        Method::GET,
        "/api/community-orgs/org-rpa6-ibura-em-rede/rehab",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "rehab failed: {rehab}");
    assert_eq!(rehab["phase"], "active");
    assert_eq!(rehab["has_witness_power"], true);

    // 5. Reputation rankings and profile via CivicOltpStore
    let (st, ranks) = send(
        &app,
        Method::GET,
        "/api/reputation/rankings?entity_type=territory&limit=10",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!ranks.as_array().unwrap().is_empty());

    let (st, rec_prof) = send(
        &app,
        Method::GET,
        "/api/reputation/territory/br-pe-recife",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(rec_prof["disclosure_level1"]["packed_byte"].is_u64());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn oltp_ports_decoupled_api_routes_work_end_to_end() {
    let tmp = std::env::temp_dir().join(format!("capiba_api_oltp_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("oltp_e2e.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    run_offline_fixture(&db_path, &static_dir).expect("fixture");

    let mut state = AppState::new(
        db_path,
        static_dir,
        web_dir,
        String::from("oltp-e2e-salt"),
        "oltp-e2e-seed",
    )
    .expect("state");
    let op_sk = SigningKey::from_bytes(&[92_u8; 32]);
    let op_pk_hex = hex::encode(op_sk.verifying_key().to_bytes());
    state.operator_public_keys_hex = vec![op_pk_hex.clone()];
    let app = create_router(state);

    // 1. Auth via IdentityVaultStore: register -> me -> pass -> stay -> cancel stay -> logout
    let (st, reg) = send(
        &app,
        Method::POST,
        "/api/auth/register",
        Some(json!({
            "cpf": "52998224725",
            "password": "CapibaApiOltp#2026",
            "display_name": "Cidadao Porta OLTP",
            "housing_status": "fixed_residence",
            "cep": "50030-230",
            "address_street": "Rua do Bom Jesus, 1",
            "address_neighborhood": "Recife",
            "address_city": "Recife",
            "address_state": "PE",
            "territory_id": "br-pe-recife"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "register failed: {reg}");
    let tok = reg["access_token"].as_str().expect("access_token").to_owned();

    let (st, me) = send_with_auth(&app, Method::GET, "/api/auth/me", Some(&tok), None).await;
    assert_eq!(st, StatusCode::OK, "auth/me failed: {me}");
    assert_eq!(me["home_territory"]["id"], "br-pe-recife");

    let (st, me_upd) = send_with_auth(
        &app,
        Method::PATCH,
        "/api/auth/me",
        Some(&tok),
        Some(json!({ "display_name": "Cidadao Atualizado API" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "PATCH /api/auth/me failed: {me_upd}");
    assert_eq!(me_upd["display_name"], "Cidadao Atualizado API");

    let ephem = SigningKey::from_bytes(&[17u8; 32]);
    let ephem_hex = hex::encode(ephem.verifying_key().to_bytes());
    let (st, pass_resp) = send_with_auth(
        &app,
        Method::POST,
        "/api/auth/eligibility-pass",
        Some(&tok),
        Some(json!({
            "territory_id": "br-pe-recife",
            "ephemeral_pubkey_hex": ephem_hex
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "eligibility-pass failed: {pass_resp}");
    let pass_val = pass_resp["pass"].clone();

    let (st, stay) = send_with_auth(
        &app,
        Method::POST,
        "/api/auth/temporary-stays",
        Some(&tok),
        Some(json!({
            "territory_id": "br-pe-recife",
            "stay_reason": "temporary_residence",
            "duration_days": 7
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "create stay failed: {stay}");
    let stay_id = stay["id"].as_str().expect("stay id");
    let (st, _) = send_with_auth(
        &app,
        Method::DELETE,
        &format!("/api/auth/temporary-stays/{stay_id}"),
        Some(&tok),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 2. Signals via CivicOltpStore: preview-routing, create with ephemeral pass + anti-replay, list, detail, dispatch-pack
    let (st, preview) = send(
        &app,
        Method::POST,
        "/api/signals/preview-routing",
        Some(json!({
            "territory_id": "br-pe-recife",
            "policy_domain_code": "saude",
            "demand_nature": "service_or_infrastructure_gap",
            "federative_sphere": "municipal"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "preview-routing failed: {preview}");
    assert!(!preview["targets"].as_array().unwrap().is_empty());

    let summary = "Posto de saude do bairro sem medicamentos basicos ha 5 dias seguidos.";
    let nonce = "api-oltp-signal-nonce-1";
    let sig_msg = format!(
        "capiba:signal:v1|br-pe-recife|{nonce}|{}",
        sha256_hex(summary.as_bytes())
    );
    let sig_hex = hex::encode(ephem.sign(sig_msg.as_bytes()).to_bytes());
    let signal_payload = json!({
        "territory_id": "br-pe-recife",
        "summary": summary,
        "severity": 4,
        "policy_domain_code": "saude",
        "demand_nature": "service_or_infrastructure_gap",
        "federative_sphere": "municipal",
        "eligibility_pass": pass_val,
        "nonce": nonce,
        "signature_hex": sig_hex
    });
    let (st, created_sig) =
        send(&app, Method::POST, "/api/signals", Some(signal_payload.clone())).await;
    assert_eq!(st, StatusCode::CREATED, "create signal failed: {created_sig}");
    let signal_id = created_sig["signal_id"].as_str().expect("signal_id").to_owned();

    // Replay with the same nonce must return 401
    let (st_replay, _) = send(&app, Method::POST, "/api/signals", Some(signal_payload)).await;
    assert_eq!(st_replay, StatusCode::UNAUTHORIZED);

    let (st, list) = send(&app, Method::GET, "/api/signals?territory_id=br-pe-recife", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(list.as_array().unwrap().iter().any(|s| s["id"] == signal_id));

    let (st, detail) =
        send(&app, Method::GET, &format!("/api/signals/{signal_id}"), None).await;
    assert_eq!(st, StatusCode::OK, "signal detail failed: {detail}");

    // Unauthenticated dispatch-pack on k < 5 cell returns 403; operator-signed succeeds (200)
    let (st_unauth, _) = send(
        &app,
        Method::GET,
        &format!("/api/signals/{signal_id}/dispatch-pack"),
        None,
    )
    .await;
    assert_eq!(st_unauth, StatusCode::FORBIDDEN);

    let dp_nonce = "oltp-dp-nonce-1";
    let dp_msg = format!("capiba:dispatch-pack:v1|{signal_id}|{dp_nonce}");
    let dp_sig = hex::encode(op_sk.sign(dp_msg.as_bytes()).to_bytes());
    let dp_req = Request::builder()
        .method(Method::GET)
        .uri(format!("/api/signals/{signal_id}/dispatch-pack"))
        .header("x-capiba-operator-pubkey", &op_pk_hex)
        .header("x-capiba-operator-sig", &dp_sig)
        .header("x-capiba-nonce", dp_nonce)
        .body(Body::empty())
        .expect("dp_req");
    let dp_resp = app.clone().oneshot(dp_req).await.expect("oneshot");
    let st = dp_resp.status();
    let dp_bytes = axum::body::to_bytes(dp_resp.into_body(), usize::MAX)
        .await
        .expect("bytes");
    let dispatch: Value = serde_json::from_slice(&dp_bytes).unwrap_or(Value::Null);
    assert_eq!(st, StatusCode::OK, "dispatch-pack failed: {dispatch}");
    assert_eq!(dispatch["signal_id"], signal_id);

    // 3. Territories, Capital, Notifications & Vault via CivicOltpStore
    let (st, dossier) = send(
        &app,
        Method::GET,
        "/api/territories/br-pe-recife/dossier",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "dossier failed: {dossier}");
    assert_eq!(dossier["territory"]["id"], "br-pe-recife");

    let (st, prov) = send(
        &app,
        Method::GET,
        "/api/territories/br-pe-recife/provenance",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "provenance failed: {prov}");

    let (st, contracts) = send(
        &app,
        Method::GET,
        "/api/capital/contracts?territory_id=br-pe-recife",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "contracts failed: {contracts}");

    let (st, notifs) = send(
        &app,
        Method::GET,
        "/api/notifications/algedonic?territory_id=br-pe-recife",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "notifications failed: {notifs}");

    let ev_sha = sha256_hex(b"evidencia-api-e2e-oltp");
    let v_msg = temporal_vault_sealing_message(
        &ev_sha,
        Some("br-pe-recife"),
        "saude",
        "api-vault-nonce-1",
    );
    let v_sig = hex::encode(ephem.sign(v_msg.as_bytes()).to_bytes());
    let (st, seal) = send(
        &app,
        Method::POST,
        "/api/vault/seal",
        Some(json!({
            "evidence_sha256": ev_sha,
            "territory_id": "br-pe-recife",
            "category": "saude",
            "sealing_pubkey_hex": ephem_hex,
            "sealing_signature_hex": v_sig,
            "nonce": "api-vault-nonce-1"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "vault seal failed: {seal}");
    let seal_id = seal["seal_id"].as_str().expect("seal_id");
    let (st, ver_seal) =
        send(&app, Method::GET, &format!("/api/vault/verify/{seal_id}"), None).await;
    assert_eq!(st, StatusCode::OK, "vault verify failed: {ver_seal}");
    assert_eq!(ver_seal["valid"], true);

    // 4. Logout revokes session
    let (st, _) = send_with_auth(&app, Method::POST, "/api/auth/logout", Some(&tok), None).await;
    assert_eq!(st, StatusCode::OK);
    let (st_after, _) = send_with_auth(&app, Method::GET, "/api/auth/me", Some(&tok), None).await;
    assert_eq!(st_after, StatusCode::UNAUTHORIZED);

    let _ = std::fs::remove_dir_all(&tmp);
}
