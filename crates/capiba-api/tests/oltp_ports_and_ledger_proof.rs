#![forbid(unsafe_code)]

use std::path::PathBuf;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use capiba_api::{AppState, create_router};
use capiba_etl::run_offline_fixture;
use capiba_store::ledger_repo::{append_event, create_signed_checkpoint};
use capiba_store::pqc::HybridKeypair;
use serde_json::{Value, json};
use tower::ServiceExt;

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let builder = Request::builder().method(method).uri(uri);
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
async fn oltp_ports_incremental_ledger_merkle_proof_and_rehab_route_work() {
    let tmp = std::env::temp_dir().join(format!("capiba_api_oltp_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("oltp.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    run_offline_fixture(&db_path, &static_dir).expect("fixture");

    let cp_id = {
        let conn = capiba_store::db::open_connection(&db_path).expect("db");
        let kp = HybridKeypair::from_seed_material("oltp-test-seed").expect("kp");
        append_event(&conn, "test_before_cp", "e1", &json!({"step": 1}), None).expect("ev1");
        append_event(&conn, "test_before_cp", "e2", &json!({"step": 2}), None).expect("ev2");
        let cp = create_signed_checkpoint(&conn, Some("oltp-anchor"), Some(&kp), None).expect("cp");
        append_event(&conn, "test_after_cp", "e3", &json!({"step": 3}), None).expect("ev3");
        cp.id
    };

    let state = AppState::new(
        db_path.clone(),
        static_dir,
        web_dir,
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
    assert_eq!(ver_inc["verify_mode"], "incremental");
    assert_eq!(ver_inc["delta_checked_entries"], 1);
    assert_eq!(
        ver_inc["latest_checkpoint_proof_url"],
        format!("/api/ledger/proof/{cp_id}")
    );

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
