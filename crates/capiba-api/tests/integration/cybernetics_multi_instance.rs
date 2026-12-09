#![forbid(unsafe_code)]

//! Multi-instance E2E suite for cybernetic flows P0, P1, P2, P3, and mTLS:
//! - P0/DR: `fork-manifest` auth, `backup_custody_and_anchors_once`, durable `CEREMONY_ATTEMPTS`,
//!   and `GET /api/federation/metrics` strictly lock-free even with `Mutex<FederationRuntime>` held.
//! - P1: role-aware boot (`ReadReplica`, `RegionalS1`, `FrostGuardian`) without `CAPIBA_IDENTITY_PEPPER`
//!   and without `capiba_identity.db`; verification of `TerritorialEligibilityPass` issued by external IdP.
//! - P2: live S2 synchronization between 2 `capiba-api` TCP nodes with paraconsistent conflict
//!   (`contest` vs `confirm_resolution` -> `EquivocationCertificate`, keeping signal `escalated`);
//!   S4 telemetry (`metrics`, `cue`, `audit-drilldown`) and first-party Pass-Broker.
//! - P3 + mTLS: multi-node 3-of-5 FROST + >= 3 ML-DSA-65 co-signatures (`SuperCheckpointEnvelope`),
//!   `EmergencyLease` (separation of powers), `AllostaticCareLedger`, `SolarWatchdogEngine` +
//!   `LocalEmergencyController`, `s3star/reconcile`, and mTLS rejection (`401`/`403`) + `build_federation_http_client`.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use capiba_api::mtls::{
    HEADER_MTLS_FINGERPRINT, HEADER_MTLS_SUBJECT, MtlsConfig, build_federation_http_client,
};
use capiba_api::scheduler::{backup_custody_and_anchors_once, run_merkle_anchor_once};
use capiba_api::security::validate_startup_secrets;
use capiba_api::state::NodeRole;
use capiba_api::sync::run_s2_sync_cycle;
use capiba_api::{AppState, create_router};
use capiba_core::sha256::{hmac_sha256, sha256, sha256_hex};
use capiba_etl::run_offline_fixture;
use capiba_federation::{
    CustodyLedger, EmergencyLease, FrostRound1Request, FrostRound1Response, FrostRound2Request,
    FrostRound2Response, GuardianNodeInfo, PeerAnnouncement, SignedEmergencyLease,
    SuperCheckpointEnvelope, build_frost_signing_package, verify_super_checkpoint,
};
use capiba_stoch::crdt::StoreCarryQueue;
use capiba_store::auth_repo::current_epoch_day;
use capiba_store::env_file::EnvSource;
use capiba_store::federation_sync_repo::FederationOutboxEvent;
use capiba_store::pqc::HybridKeypair;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tower::ServiceExt;

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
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

async fn send_text(app: &Router, method: Method, uri: &str) -> (StatusCode, HeaderMap, String) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::empty())
        .expect("req");
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let st = resp.status();
    let hdrs = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("bytes");
    (st, hdrs, String::from_utf8_lossy(&bytes).into_owned())
}

fn sign_op_headers(op_sk: &SigningKey, msg: &str) -> (String, String) {
    let pk_hex = hex::encode(op_sk.verifying_key().to_bytes());
    let sig_hex = hex::encode(op_sk.sign(msg.as_bytes()).to_bytes());
    (pk_hex, sig_hex)
}

fn make_env(entries: &[(&str, String)]) -> EnvSource {
    let mut lines = String::new();
    for (k, v) in entries {
        lines.push_str(k);
        lines.push('=');
        lines.push_str(v);
        lines.push('\n');
    }
    EnvSource::parse(&lines)
}

fn web_dir_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web")
}

#[tokio::test]
async fn p0_lock_free_metrics_durable_attempts_and_atomic_custody_backup() {
    let tmp = std::env::temp_dir().join(format!("capiba_p0_dr_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");

    let db_path = tmp.join("p0.db");
    let custody_path = tmp.join("p0_custody.redb");
    let anchor_path = tmp.join("merkle_anchors.jsonl");
    let backup_dir = tmp.join("backups");
    let static_dir = tmp.join("static");
    let op_sk = SigningKey::from_bytes(&[11_u8; 32]);
    let op_pk_hex = hex::encode(op_sk.verifying_key().to_bytes());
    let seed = "p0-dr-test-seed-strong-v1";

    let mut state = AppState::new_with_paths(
        db_path.clone(),
        tmp.join("p0_identity.db"),
        custody_path.clone(),
        static_dir.clone(),
        web_dir_path(),
        String::from("p0-salt"),
        String::from("p0-pepper"),
        seed,
    )
    .expect("state");
    state.operator_public_keys_hex = vec![op_pk_hex];
    state.metrics.anchors_active.store(3, Ordering::Relaxed);
    state.metrics.anchors_configured.store(5, Ordering::Relaxed);

    let federation_handle = Arc::clone(&state.federation);
    let app = create_router(state);

    // 1. Trigger FROST ceremony attempt=1
    let n1 = "p0-n1";
    let (pk_h, sig_h) = sign_op_headers(&op_sk, &format!("capiba:federation:frost:v1|BR||{n1}"));
    let (st, _, frost_res) = send(
        &app,
        Method::POST,
        "/api/federation/frost/ceremony",
        &[
            ("x-capiba-operator-pubkey", &pk_h),
            ("x-capiba-operator-sig", &sig_h),
            ("x-capiba-nonce", n1),
        ],
        Some(json!({
            "territory_scope": "BR",
            "checkpoint_id": "cp-p0-1",
            "assembly_id_hex": hex::encode([0x10_u8; 32]),
            "ucan_cid_hex": hex::encode([0x20_u8; 32]),
            "attempt": 1
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "ceremony 1 failed: {frost_res}");

    // 2. Lock-free telemetry check: hold Mutex<FederationRuntime> in another thread across GET /api/federation/metrics & /cue
    {
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let fed_clone = Arc::clone(&federation_handle);
        let holder = std::thread::spawn(move || {
            let _guard = fed_clone.lock().expect("lock federation");
            locked_tx.send(()).expect("signal locked");
            let _ = release_rx.recv();
        });
        locked_rx.recv().expect("wait for federation lock");

        let (st, hdrs, metrics_text) =
            send_text(&app, Method::GET, "/api/federation/metrics").await;
        assert_eq!(st, StatusCode::OK);
        let ct = hdrs
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ct.starts_with("text/plain"));
        assert!(metrics_text.contains("stoch_anchors_active 3"));
        assert!(metrics_text.contains("stoch_anchors_configured 5"));
        assert!(metrics_text.contains("stoch_redb_checkpoints_total 1"));

        let (st, _, cue_json) = send(&app, Method::GET, "/api/federation/cue", &[], None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(cue_json["cue"]["within_10bps_ceiling"], true);
        assert_eq!(cue_json["leontief_epoch_state"]["epoch"], 1);

        release_tx.send(()).expect("release lock");
        holder.join().expect("join holder thread");
    }

    // 3. Append an audit event, generate merkle anchor + atomic custody/anchor backup
    {
        let conn = capiba_store::db::open_connection(&db_path).expect("open db for audit");
        capiba_store::ledger_repo::append_event(
            &conn,
            "p0_backup_probe",
            "custody-probe-1",
            &json!({ "ok": true }),
            None,
        )
        .expect("append audit event");
    }
    let kp = HybridKeypair::from_seed_material(seed).expect("kp");
    let anchor_rec = run_merkle_anchor_once(&db_path, &anchor_path, &kp)
        .expect("anchor")
        .expect("anchor record written");
    assert!(anchor_rec.checkpoint_id >= 1);
    let receipt = backup_custody_and_anchors_once(
        &federation_handle,
        &custody_path,
        &anchor_path,
        &backup_dir,
    )
    .expect("backup");
    assert!(receipt.custody_backup_path.is_file());
    assert!(
        receipt
            .anchors_backup_path
            .as_ref()
            .is_some_and(|p| p.is_file())
    );
    assert_eq!(receipt.custody_sha256_hex.len(), 64);

    let custody_mac_key = hmac_sha256(seed.as_bytes(), b"capiba:custody-hmac:v1");
    let reopened_backup =
        CustodyLedger::open_with_key(&receipt.custody_backup_path, custody_mac_key)
            .expect("open backup custody");
    let backup_heads = reopened_backup.verify_full_chain().expect("verify backup");
    assert_eq!(backup_heads.control_active_seq, receipt.control_active_seq);
    drop(reopened_backup);

    // 4. Restart AppState/FederationRuntime and verify CEREMONY_ATTEMPTS survives restart
    drop(federation_handle);
    drop(app);
    let mut restarted = AppState::new_with_paths(
        db_path,
        tmp.join("p0_identity.db"),
        custody_path,
        static_dir,
        web_dir_path(),
        String::from("p0-salt"),
        String::from("p0-pepper"),
        seed,
    )
    .expect("restarted state");
    restarted.operator_public_keys_hex = vec![hex::encode(op_sk.verifying_key().to_bytes())];
    let app2 = create_router(restarted);

    let n2 = "p0-n2";
    let (pk_h, sig_h) = sign_op_headers(&op_sk, &format!("capiba:federation:frost:v1|BR||{n2}"));
    let (st, _, replay_res) = send(
        &app2,
        Method::POST,
        "/api/federation/frost/ceremony",
        &[
            ("x-capiba-operator-pubkey", &pk_h),
            ("x-capiba-operator-sig", &sig_h),
            ("x-capiba-nonce", n2),
        ],
        Some(json!({
            "territory_scope": "BR",
            "checkpoint_id": "cp-p0-replay",
            "assembly_id_hex": hex::encode([0x10_u8; 32]),
            "ucan_cid_hex": hex::encode([0x20_u8; 32]),
            "attempt": 1
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "CEREMONY_ATTEMPTS must reject attempt=1 after restart: {replay_res}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn p1_role_aware_boot_read_replica_and_cross_node_pass_broker_on_regional_s1() {
    let tmp = std::env::temp_dir().join(format!("capiba_p1_roles_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");

    // 1. validate_startup_secrets requires CAPIBA_IDENTITY_PEPPER ONLY for primary/idp
    let non_idp_env = make_env(&[
        ("CAPIBA_NODE_ROLE", String::from("read_replica")),
        ("CAPIBA_SALT", String::from("prod-strong-salt-123")),
        ("CAPIBA_SIGNING_SEED", String::from("prod-strong-seed-123")),
    ]);
    assert!(validate_startup_secrets("0.0.0.0:8000", &non_idp_env).is_ok());

    let regional_env = make_env(&[
        ("CAPIBA_NODE_ROLE", String::from("regional_s1")),
        ("CAPIBA_SALT", String::from("prod-strong-salt-123")),
        ("CAPIBA_SIGNING_SEED", String::from("prod-strong-seed-123")),
    ]);
    assert!(validate_startup_secrets("0.0.0.0:8000", &regional_env).is_ok());

    let primary_missing_pepper = make_env(&[
        ("CAPIBA_NODE_ROLE", String::from("primary")),
        ("CAPIBA_SALT", String::from("prod-strong-salt-123")),
        ("CAPIBA_SIGNING_SEED", String::from("prod-strong-seed-123")),
    ]);
    assert!(validate_startup_secrets("0.0.0.0:8000", &primary_missing_pepper).is_err());

    // 2. Boot IdP node (has capiba_identity.db) and register citizen
    let idp_dir = tmp.join("idp");
    std::fs::create_dir_all(&idp_dir).expect("mkdir idp");
    let idp_db = idp_dir.join("capiba_brasil.db");
    let idp_static = idp_dir.join("static");
    let _ = run_offline_fixture(&idp_db, &idp_static).expect("etl idp");

    let idp_env = make_env(&[
        ("CAPIBA_NODE_ROLE", String::from("idp")),
        ("CAPIBA_NODE_ID", String::from("idp-nacional-br")),
        ("CAPIBA_DB_PATH", idp_db.display().to_string()),
        ("CAPIBA_STATIC_DATA_DIR", idp_static.display().to_string()),
        ("CAPIBA_WEB_DIR", web_dir_path().display().to_string()),
        ("CAPIBA_SALT", String::from("idp-strong-salt-v1")),
        ("CAPIBA_IDENTITY_PEPPER", String::from("idp-strong-pepper-v1")),
        ("CAPIBA_SIGNING_SEED", String::from("idp-pqc-seed-v1")),
        (
            "CAPIBA_ALLOWED_ORIGINS",
            String::from("https://recife.capiba.org,https://idp.capiba.org"),
        ),
    ]);
    let idp_state = AppState::from_env_source(&idp_env).expect("idp state");
    assert_eq!(idp_state.role, NodeRole::Idp);
    assert!(idp_state.identity_db_path.is_file());
    let idp_pk_json = serde_json::to_string(&idp_state.keypair.public_key_info()).expect("pk json");
    let idp_app = create_router(idp_state);

    // Register citizen in Recife RPA 1
    let (st, reg_hdrs, reg_body) = send(
        &idp_app,
        Method::POST,
        "/api/auth/register",
        &[],
        Some(json!({
            "cpf": "52998224725",
            "password": "senha-cidada-forte",
            "display_name": "Maria do Recife",
            "housing_status": "unhoused_vulnerability",
            "address_neighborhood": "Santo Antônio",
            "reference_facility_id": "fac-cras-rpa1"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "register failed: {reg_body}");
    let cookie_val = reg_hdrs
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .expect("session cookie");
    assert!(cookie_val.contains("SameSite=Strict"));
    let session_cookie = cookie_val.split(';').next().unwrap();

    // Check Pass-Broker info & reject untrusted return_origin
    let (st, _, info_res) = send(&idp_app, Method::GET, "/api/auth/pass-broker/info", &[], None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(info_res["pass_issuer_enabled"], true);

    let ephem_sk_signal = SigningKey::from_bytes(&[71_u8; 32]);
    let ephem_pk_hex = hex::encode(ephem_sk_signal.verifying_key().to_bytes());
    let epoch_day = current_epoch_day();

    let (st, _, evil_res) = send(
        &idp_app,
        Method::POST,
        "/api/auth/pass-broker/issue",
        &[("cookie", session_cookie)],
        Some(json!({
            "territory_id": "br-pe-recife-rpa1",
            "ephemeral_pubkey_hex": ephem_pk_hex,
            "epoch_day": epoch_day,
            "return_origin": "https://evil.attacker.example"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "untrusted return_origin must fail: {evil_res}");

    let (st, _, broker_res) = send(
        &idp_app,
        Method::POST,
        "/api/auth/pass-broker/issue",
        &[("cookie", session_cookie)],
        Some(json!({
            "territory_id": "br-pe-recife-rpa1",
            "ephemeral_pubkey_hex": ephem_pk_hex,
            "epoch_day": epoch_day,
            "return_origin": "https://recife.capiba.org"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "pass-broker issue failed: {broker_res}");
    let pass_val = broker_res["pass"].clone();
    assert!(
        pass_val["issuer_key_fingerprint_sha256"]
            .as_str()
            .is_some_and(|s| s.len() == 64)
    );

    // 3. Boot RegionalS1 node WITHOUT CAPIBA_IDENTITY_PEPPER and WITHOUT capiba_identity.db
    let s1_dir = tmp.join("regional_s1");
    std::fs::create_dir_all(&s1_dir).expect("mkdir s1");
    let s1_db = s1_dir.join("capiba_brasil.db");
    let s1_static = s1_dir.join("static");
    let _ = run_offline_fixture(&s1_db, &s1_static).expect("etl s1");

    let s1_env = make_env(&[
        ("CAPIBA_NODE_ROLE", String::from("regional_s1")),
        ("CAPIBA_NODE_ID", String::from("regional-ne-pe")),
        ("CAPIBA_DB_PATH", s1_db.display().to_string()),
        ("CAPIBA_STATIC_DATA_DIR", s1_static.display().to_string()),
        ("CAPIBA_WEB_DIR", web_dir_path().display().to_string()),
        ("CAPIBA_SALT", String::from("s1-salt-v1")),
        ("CAPIBA_SIGNING_SEED", String::from("s1-distinct-seed-v1")),
        ("CAPIBA_TRUSTED_IDP_PUBKEYS", idp_pk_json),
    ]);
    let s1_state = AppState::from_env_source(&s1_env).expect("s1 state");
    let s1_identity_db = s1_state.identity_db_path.clone();
    assert!(!s1_identity_db.exists(), "RegionalS1 must NOT create capiba_identity.db");
    let s1_app = create_router(s1_state);

    // Verify pass-broker issue is disabled on RegionalS1
    let (st, _, s1_info) = send(&s1_app, Method::GET, "/api/auth/pass-broker/info", &[], None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(s1_info["pass_issuer_enabled"], false);

    // Submit signal on RegionalS1 using IdP-signed pass (NO capiba_identity.db touched!)
    let sig_summary = "Unidade de saúde do bairro sem abastecimento de água há 72h.";
    let nonce_sig = "s1-sig-nonce-1";
    let msg_sig = format!(
        "capiba:signal:v1|br-pe-recife-rpa1|{}|{}",
        nonce_sig,
        sha256_hex(sig_summary.as_bytes())
    );
    let sig_hex = hex::encode(ephem_sk_signal.sign(msg_sig.as_bytes()).to_bytes());
    let (st, _, created_sig) = send(
        &s1_app,
        Method::POST,
        "/api/signals",
        &[],
        Some(json!({
            "territory_id": "br-pe-recife-rpa1",
            "policy_domain_code": "educacao",
            "summary": sig_summary,
            "severity": 5,
            "eligibility_pass": pass_val,
            "nonce": nonce_sig,
            "signature_hex": sig_hex
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "RegionalS1 signal with cross-node pass failed: {created_sig}");
    let signal_id = created_sig["signal_id"].as_str().expect("signal_id");

    // Second ephemeral pass for corroboration / contestation & S3* field audit on RegionalS1
    let ephem_sk_wit = SigningKey::from_bytes(&[72_u8; 32]);
    let ephem_wit_pk = hex::encode(ephem_sk_wit.verifying_key().to_bytes());
    let (st, _, wit_pass_res) = send(
        &idp_app,
        Method::POST,
        "/api/auth/pass-broker/issue",
        &[("cookie", session_cookie)],
        Some(json!({
            "territory_id": "br-pe-recife-rpa1",
            "ephemeral_pubkey_hex": ephem_wit_pk,
            "epoch_day": epoch_day,
            "action_scope": format!("corroborate:{signal_id}")
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let wit_pass = wit_pass_res["pass"].clone();

    let nonce_mt = "s1-mt-1";
    let msg_mt = format!("capiba:corroborate:v1|{signal_id}|{nonce_mt}");
    let sig_mt = hex::encode(ephem_sk_wit.sign(msg_mt.as_bytes()).to_bytes());
    let (st, _, mt_res) = send(
        &s1_app,
        Method::POST,
        &format!("/api/signals/{signal_id}/me-too"),
        &[],
        Some(json!({
            "eligibility_pass": wit_pass,
            "nonce": nonce_mt,
            "signature_hex": sig_mt
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "me-too on RegionalS1 failed: {mt_res}");

    // S3* field audit on RegionalS1 using cross-node scoped pass (zero identity DB on S1)
    let ephem_sk_s3 = SigningKey::from_bytes(&[72u8; 32]);
    let ephem_s3_pk = hex::encode(ephem_sk_s3.verifying_key().to_bytes());
    let (st, _, s3_pass_res) = send(
        &idp_app,
        Method::POST,
        "/api/auth/pass-broker/issue",
        &[("cookie", session_cookie)],
        Some(json!({
            "territory_id": "br-pe-recife-rpa1",
            "ephemeral_pubkey_hex": ephem_s3_pk,
            "epoch_day": epoch_day,
            "action_scope": "s3star:contract:;facility:fac-cras-rpa1"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let s3_pass = s3_pass_res["pass"].clone();

    let s3_nonce = "s1-s3star-1";
    let s3_summary = "Vistoria comunitária confirmou falta de insumos na unidade.";
    let s3_evidence = sha256_hex(b"foto-vistoria-cras-rpa1");
    let s3_msg = capiba_store::capital_repo::s3star_audit_message(
        "br-pe-recife-rpa1",
        None,
        Some("fac-cras-rpa1"),
        "irregularity_found",
        &s3_evidence,
        &sha256_hex(s3_summary.as_bytes()),
    );
    let s3_sig = hex::encode(ephem_sk_s3.sign(s3_msg.as_bytes()).to_bytes());
    let (st, _, s3_res) = send(
        &s1_app,
        Method::POST,
        "/api/audit/field-audits",
        &[],
        Some(json!({
            "territory_id": "br-pe-recife-rpa1",
            "facility_id": "fac-cras-rpa1",
            "finding_status": "irregularity_found",
            "evidence_hash": s3_evidence,
            "summary": s3_summary,
            "eligibility_pass": s3_pass,
            "nonce": s3_nonce,
            "actor_pubkey_hex": ephem_s3_pk,
            "actor_signature_hex": s3_sig
        })),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "S3* on RegionalS1 failed: {s3_res}");
    assert!(
        !s1_identity_db.exists(),
        "RegionalS1 must NEVER create capiba_identity.db even after signal/me-too/S3*"
    );

    // 4. Boot ReadReplica against s1_db: read-only SQLite, rejects mutations, no capiba_identity.db
    let rr_env = make_env(&[
        ("CAPIBA_NODE_ROLE", String::from("read_replica")),
        ("CAPIBA_NODE_ID", String::from("replica-ne-1")),
        ("CAPIBA_DB_PATH", s1_db.display().to_string()),
        (
            "CAPIBA_CUSTODY_PATH",
            tmp.join("rr_custody.redb").display().to_string(),
        ),
        ("CAPIBA_STATIC_DATA_DIR", s1_static.display().to_string()),
        ("CAPIBA_WEB_DIR", web_dir_path().display().to_string()),
        ("CAPIBA_SALT", String::from("rr-salt-v1")),
        ("CAPIBA_SIGNING_SEED", String::from("rr-seed-v1")),
    ]);
    let rr_state = AppState::from_env_source(&rr_env).expect("read replica state");
    assert_eq!(rr_state.role, NodeRole::ReadReplica);
    assert!(!rr_state.identity_db_path.exists());
    let rr_app = create_router(rr_state);

    let (st, _, rr_health) = send(&rr_app, Method::GET, "/api/health", &[], None).await;
    assert_eq!(st, StatusCode::OK, "ReadReplica health failed: {rr_health}");
    let (st, _, rr_sigs) = send(&rr_app, Method::GET, "/api/signals", &[], None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(!rr_sigs.as_array().unwrap().is_empty());

    let (st, _, rr_write_err) = send(
        &rr_app,
        Method::POST,
        "/api/signals",
        &[],
        Some(json!({
            "territory_id": "br-pe-recife-rpa1",
            "summary": "Escrita proibida na réplica",
            "severity": 3
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "ReadReplica must reject writes: {rr_write_err}"
    );
    let (st, _, rr_refuse_err) = send(
        &rr_app,
        Method::POST,
        "/api/federation/fork-manifest",
        &[],
        Some(json!({ "apply_refusal": true })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "ReadReplica must reject custody refusal write: {rr_refuse_err}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn p2_two_live_nodes_s2_sync_paraconsistent_conflict_and_equivocation_certificate() {
    let tmp = std::env::temp_dir().join(format!("capiba_p2_s2_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");

    let op_sk = SigningKey::from_bytes(&[33_u8; 32]);
    let op_pk_hex = hex::encode(op_sk.verifying_key().to_bytes());

    let dir_a = tmp.join("node_a");
    let dir_b = tmp.join("node_b");
    std::fs::create_dir_all(&dir_a).expect("mkdir a");
    std::fs::create_dir_all(&dir_b).expect("mkdir b");
    let db_a = dir_a.join("capiba_brasil.db");
    let db_b = dir_b.join("capiba_brasil.db");
    let static_a = dir_a.join("static");
    let static_b = dir_b.join("static");
    let _ = run_offline_fixture(&db_a, &static_a).expect("etl a");
    let _ = run_offline_fixture(&db_b, &static_b).expect("etl b");

    let osc1_sk = SigningKey::from_bytes(&[34_u8; 32]);
    let osc1_pk_hex = hex::encode(osc1_sk.verifying_key().to_bytes());
    let osc2_sk = SigningKey::from_bytes(&[35_u8; 32]);
    let osc2_pk_hex = hex::encode(osc2_sk.verifying_key().to_bytes());
    for db_p in [&db_a, &db_b] {
        let conn = capiba_store::db::open_connection(db_p).expect("open node db");
        conn.execute(
            "UPDATE community_orgs SET public_key_pem = ?1 WHERE id = 'org-rpa1-coque-cidadao'",
            [osc1_pk_hex.as_str()],
        )
        .expect("set osc1 pk");
        conn.execute(
            "UPDATE community_orgs SET public_key_pem = ?1 WHERE id = 'org-rpa2-norte-vivo'",
            [osc2_pk_hex.as_str()],
        )
        .expect("set osc2 pk");
    }

    let seed_a = "s2-node-a-seed-v1";
    let seed_b = "s2-node-b-seed-v1";

    let mut state_a = AppState::from_env_source(&make_env(&[
        ("CAPIBA_NODE_ROLE", String::from("primary")),
        ("CAPIBA_NODE_ID", String::from("node-recife-a")),
        ("CAPIBA_DB_PATH", db_a.display().to_string()),
        ("CAPIBA_STATIC_DATA_DIR", static_a.display().to_string()),
        ("CAPIBA_WEB_DIR", web_dir_path().display().to_string()),
        ("CAPIBA_SALT", String::from("salt-a")),
        ("CAPIBA_IDENTITY_PEPPER", String::from("pepper-a")),
        ("CAPIBA_SIGNING_SEED", String::from(seed_a)),
        ("CAPIBA_OPERATOR_PUBKEYS", op_pk_hex.clone()),
    ]))
    .expect("state a");
    state_a.security.trust_proxy = true;

    let mut state_b = AppState::from_env_source(&make_env(&[
        ("CAPIBA_NODE_ROLE", String::from("regional_s1")),
        ("CAPIBA_NODE_ID", String::from("node-olinda-b")),
        ("CAPIBA_DB_PATH", db_b.display().to_string()),
        ("CAPIBA_STATIC_DATA_DIR", static_b.display().to_string()),
        ("CAPIBA_WEB_DIR", web_dir_path().display().to_string()),
        ("CAPIBA_SALT", String::from("salt-b")),
        ("CAPIBA_SIGNING_SEED", String::from(seed_b)),
        ("CAPIBA_OPERATOR_PUBKEYS", op_pk_hex.clone()),
    ]))
    .expect("state b");
    state_b.security.trust_proxy = true;

    let ed_sk_a = SigningKey::from_bytes(&state_a.ed_signing_seed_bytes);
    let ed_sk_b = SigningKey::from_bytes(&state_b.ed_signing_seed_bytes);
    let metrics_a = Arc::clone(&state_a.metrics);
    let metrics_b = Arc::clone(&state_b.metrics);
    let idp_pk_a = state_a.keypair.public_key_info();
    state_b.trusted_idp_pubkeys = vec![idp_pk_a];

    // Bind both Capiba HTTP servers on live loopback ports
    let listener_a = TcpListener::bind("127.0.0.1:0").await.expect("bind a");
    let addr_a = listener_a.local_addr().expect("addr a");
    let url_a = format!("http://{addr_a}");
    let app_a = create_router(state_a.clone());
    let srv_a = tokio::spawn(async move {
        axum::serve(listener_a, app_a)
            .await
            .expect("serve a");
    });

    let listener_b = TcpListener::bind("127.0.0.1:0").await.expect("bind b");
    let addr_b = listener_b.local_addr().expect("addr b");
    let url_b = format!("http://{addr_b}");
    let app_b = create_router(state_b.clone());
    let srv_b = tokio::spawn(async move {
        axum::serve(listener_b, app_b)
            .await
            .expect("serve b");
    });

    let client = build_federation_http_client(&MtlsConfig::default()).expect("http client");

    // 1. Announce Node B on Node A and Node A on Node B via /api/federation/peers/announce
    let peer_id_a = sha256(b"node-recife-a");
    let peer_id_b = sha256(b"node-olinda-b");
    let ann_b = PeerAnnouncement::sign(
        peer_id_b,
        &url_b,
        1,
        Some(GuardianNodeInfo {
            node_id: String::from("node-olinda-b"),
            frost_identifier: 2,
            endpoint_url: url_b.clone(),
            ed25519_public_key_hex: hex::encode(ed_sk_b.verifying_key().to_bytes()),
            ml_dsa_65_public_key_hex: None,
            region_uf: Some(String::from("PE")),
            active: true,
        }),
        &ed_sk_b,
    );
    let n_ann_a = "s2-ann-a";
    let (pk_h, sig_h) = sign_op_headers(
        &op_sk,
        &format!("capiba:federation:announce:v1|{}|1|{n_ann_a}", hex::encode(peer_id_b)),
    );
    let resp = client
        .post(format!("{url_a}/api/federation/peers/announce"))
        .header("x-capiba-operator-pubkey", &pk_h)
        .header("x-capiba-operator-sig", &sig_h)
        .header("x-capiba-nonce", n_ann_a)
        .json(&ann_b)
        .send()
        .await
        .expect("announce b on a");
    assert_eq!(resp.status(), StatusCode::CREATED);

    let ann_a = PeerAnnouncement::sign(
        peer_id_a,
        &url_a,
        1,
        Some(GuardianNodeInfo {
            node_id: String::from("node-recife-a"),
            frost_identifier: 1,
            endpoint_url: url_a.clone(),
            ed25519_public_key_hex: hex::encode(ed_sk_a.verifying_key().to_bytes()),
            ml_dsa_65_public_key_hex: None,
            region_uf: Some(String::from("PE")),
            active: true,
        }),
        &ed_sk_a,
    );
    let n_ann_b = "s2-ann-b";
    let (pk_h, sig_h) = sign_op_headers(
        &op_sk,
        &format!("capiba:federation:announce:v1|{}|1|{n_ann_b}", hex::encode(peer_id_a)),
    );
    let resp = client
        .post(format!("{url_b}/api/federation/peers/announce"))
        .header("x-capiba-operator-pubkey", &pk_h)
        .header("x-capiba-operator-sig", &sig_h)
        .header("x-capiba-nonce", n_ann_b)
        .json(&ann_a)
        .send()
        .await
        .expect("announce a on b");
    assert_eq!(resp.status(), StatusCode::CREATED);

    // 2. Register citizen on Node A, submit signal, and sync to Node B
    let reg_resp = client
        .post(format!("{url_a}/api/auth/register"))
        .json(&json!({
            "cpf": "52998224725",
            "password": "senha-s2-forte",
            "display_name": "Cidadão S2",
            "housing_status": "unhoused_vulnerability",
            "address_neighborhood": "Coque",
            "reference_facility_id": "fac-cras-rpa1"
        }))
        .send()
        .await
        .expect("register a");
    assert_eq!(reg_resp.status(), StatusCode::CREATED);
    let cookie_a = reg_resp
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    let sig_resp = client
        .post(format!("{url_a}/api/signals"))
        .header("cookie", &cookie_a)
        .json(&json!({
            "territory_id": "br-pe-recife-rpa1",
            "policy_domain_code": "educacao",
            "summary": "Escola municipal sem merenda e sem água potável.",
            "severity": 5
        }))
        .send()
        .await
        .expect("create signal a");
    assert_eq!(sig_resp.status(), StatusCode::CREATED);
    let sig_json: Value = sig_resp.json().await.expect("sig json");
    let signal_id = sig_json["signal_id"].as_str().expect("signal_id").to_owned();

    // Corroborate via OSC on Node A to reach corroborated/alert_ready, then record authority response
    let n_corr = "s2-corr-1";
    let (pk_h, sig_h) = sign_op_headers(
        &osc1_sk,
        &format!("capiba:corroborate-org:v1|{signal_id}|org-rpa1-coque-cidadao|{n_corr}"),
    );
    let resp = client
        .post(format!("{url_a}/api/signals/{signal_id}/corroborate"))
        .header("x-capiba-org-pubkey", &pk_h)
        .header("x-capiba-org-signature", &sig_h)
        .header("x-capiba-nonce", n_corr)
        .json(&json!({
            "corroborator_type": "community_org",
            "community_org_id": "org-rpa1-coque-cidadao",
            "note": "Confirmado pelo conselho escolar."
        }))
        .send()
        .await
        .expect("corroborate a");
    assert_eq!(resp.status(), StatusCode::OK);

    let n_resp = "s2-resp-1";
    let (pk_h, sig_h) = sign_op_headers(
        &op_sk,
        &format!("capiba:respond:v1|{signal_id}|sec-educ-recife|{n_resp}"),
    );
    let resp = client
        .post(format!("{url_a}/api/signals/{signal_id}/respond"))
        .header("x-capiba-operator-pubkey", &pk_h)
        .header("x-capiba-operator-sig", &sig_h)
        .header("x-capiba-nonce", n_resp)
        .json(&json!({
            "authority_unit_id": "sec-educ-recife",
            "summary": "Caminhão-pipa programado.",
            "evidence_hash": capiba_core::sha256::sha256_hex(b"s2-oficio-1"),
            "verified_by_authority": true
        }))
        .send()
        .await
        .expect("respond a");
    assert_eq!(resp.status(), StatusCode::OK);

    // Sync Node A -> Node B via live HTTP S2 cycle
    let mut q_b: StoreCarryQueue<FederationOutboxEvent> = StoreCarryQueue::new(64, 48).unwrap();
    let stats_b1 = run_s2_sync_cycle(
        &db_b,
        "node-olinda-b",
        state_b.ed_signing_seed_bytes,
        &MtlsConfig::default(),
        &metrics_b,
        &mut q_b,
    )
    .await
    .expect("s2 pull b");
    assert!(stats_b1.pulled_events >= 1);

    // Verify signal exists on Node B
    let detail_b: Value = client
        .get(format!("{url_b}/api/signals/{signal_id}"))
        .send()
        .await
        .expect("get b")
        .json()
        .await
        .expect("detail b");
    assert_eq!(detail_b["id"], signal_id);

    // 3. Concurrent partition conflict:
    //    - Node A contests -> escalated (stage 2)
    //    - Node B confirms resolution (quorum n>=2 + distinct evidence_hash) -> resolved_confirmed (stage 1)
    let n_contest = "s2-contest-1";
    let (pk_h, sig_h) = sign_op_headers(
        &osc1_sk,
        &format!("capiba:osc-contest:v1|{signal_id}|org-rpa1-coque-cidadao|{n_contest}"),
    );
    let resp = client
        .post(format!("{url_a}/api/signals/{signal_id}/contest"))
        .header("x-capiba-org-pubkey", &pk_h)
        .header("x-capiba-org-signature", &sig_h)
        .header("x-capiba-nonce", n_contest)
        .json(&json!({
            "community_org_id": "org-rpa1-coque-cidadao",
            "contested_authority_id": "sec-educ-recife",
            "summary": "Caminhão-pipa nunca chegou; escola segue sem água."
        }))
        .send()
        .await
        .expect("contest a");
    assert_eq!(resp.status(), StatusCode::OK);

    let n_confirm_1 = "s2-confirm-1";
    let (pk_h1, sig_h1) = sign_op_headers(
        &osc1_sk,
        &format!("capiba:osc-confirm_resolution:v1|{signal_id}|org-rpa1-coque-cidadao|{n_confirm_1}"),
    );
    let ev_conf_b1 = capiba_core::sha256::sha256_hex(b"s2-confirm-particao-b-1");
    let resp = client
        .post(format!("{url_b}/api/signals/{signal_id}/confirm-resolution"))
        .header("x-capiba-org-pubkey", &pk_h1)
        .header("x-capiba-org-signature", &sig_h1)
        .header("x-capiba-nonce", n_confirm_1)
        .json(&json!({
            "community_org_id": "org-rpa1-coque-cidadao",
            "summary": "Suposta confirmação paralela em partição (canal 1).",
            "evidence_hash": ev_conf_b1
        }))
        .send()
        .await
        .expect("confirm b 1");
    assert_eq!(resp.status(), StatusCode::OK);

    let n_confirm_2 = "s2-confirm-2";
    let (pk_h2, sig_h2) = sign_op_headers(
        &osc2_sk,
        &format!("capiba:osc-confirm_resolution:v1|{signal_id}|org-rpa2-norte-vivo|{n_confirm_2}"),
    );
    let ev_conf_b2 = capiba_core::sha256::sha256_hex(b"s2-confirm-particao-b-2");
    let resp = client
        .post(format!("{url_b}/api/signals/{signal_id}/confirm-resolution"))
        .header("x-capiba-org-pubkey", &pk_h2)
        .header("x-capiba-org-signature", &sig_h2)
        .header("x-capiba-nonce", n_confirm_2)
        .json(&json!({
            "community_org_id": "org-rpa2-norte-vivo",
            "summary": "Suposta confirmação paralela em partição (canal 2).",
            "evidence_hash": ev_conf_b2
        }))
        .send()
        .await
        .expect("confirm b 2");
    assert_eq!(resp.status(), StatusCode::OK);

    // Sync both directions via S2!
    let mut q_a: StoreCarryQueue<FederationOutboxEvent> = StoreCarryQueue::new(64, 48).unwrap();
    let stats_a = run_s2_sync_cycle(
        &db_a,
        "node-recife-a",
        state_a.ed_signing_seed_bytes,
        &MtlsConfig::default(),
        &metrics_a,
        &mut q_a,
    )
    .await
    .expect("sync a");
    let stats_b2 = run_s2_sync_cycle(
        &db_b,
        "node-olinda-b",
        state_b.ed_signing_seed_bytes,
        &MtlsConfig::default(),
        &metrics_b,
        &mut q_b,
    )
    .await
    .expect("sync b2");
    assert!(
        stats_a.equivocations_detected >= 1 || stats_b2.equivocations_detected >= 1,
        "expected paraconsistent equivocation detection: a={stats_a:?}, b={stats_b2:?}"
    );

    // BOTH nodes MUST preserve `escalated` and record an EquivocationCertificate!
    for base in [&url_a, &url_b] {
        let det: Value = client
            .get(format!("{base}/api/signals/{signal_id}"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            det["trust_tier"], "escalated",
            "resolved_confirmed must NOT suppress contestation on {base}: {det}"
        );
        let eqs: Value = client
            .get(format!("{base}/api/capital/equivocations?entity_id={signal_id}"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            !eqs.as_array().unwrap().is_empty(),
            "EquivocationCertificate must be recorded on {base}: {eqs}"
        );
    }

    // S4 audit drilldown check
    let drilldown: Value = client
        .get(format!("{url_a}/api/federation/audit-drilldown"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(drilldown["level2_audit_drilldown"]["custody_heads"].is_object());
    assert!(drilldown["allostatic_care_ledger"]["s_vital_care"].is_u64());

    srv_a.abort();
    srv_b.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn p3_mtls_networked_frost_3of5_super_checkpoint_and_constitutional_governance() {
    let tmp = std::env::temp_dir().join(format!("capiba_p3_mtls_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");

    let allowed_fp = "aa".repeat(32);
    let untrusted_fp = "bb".repeat(32);
    let mtls_hdrs = [
        (HEADER_MTLS_FINGERPRINT, allowed_fp.as_str()),
        (HEADER_MTLS_SUBJECT, "CN=capiba-coordinator"),
    ];

    // 1. Spawn 5 independent FrostGuardian nodes with mTLS required + trust_proxy=true
    let mut guardian_apps = Vec::new();
    let mut guardian_infos = Vec::new();
    for idx in 1..=5_u16 {
        let g_dir = tmp.join(format!("g{idx}"));
        std::fs::create_dir_all(&g_dir).expect("mkdir g");
        let db_path = g_dir.join("capiba_brasil.db");
        let seed = format!("guardian-p3-seed-{idx}");
        let kp = HybridKeypair::from_seed_material(&seed).expect("kp");
        let pk_info = kp.public_key_info();
        let env = make_env(&[
            ("CAPIBA_NODE_ROLE", String::from("frost_guardian")),
            ("CAPIBA_NODE_ID", format!("guardian-{idx}")),
            ("CAPIBA_DB_PATH", db_path.display().to_string()),
            ("CAPIBA_STATIC_DATA_DIR", g_dir.join("static").display().to_string()),
            ("CAPIBA_WEB_DIR", web_dir_path().display().to_string()),
            ("CAPIBA_SALT", format!("g-salt-{idx}")),
            ("CAPIBA_SIGNING_SEED", seed),
            ("CAPIBA_TRUST_PROXY", String::from("true")),
            ("CAPIBA_MTLS_REQUIRED", String::from("true")),
            ("CAPIBA_MTLS_ALLOWED_FINGERPRINTS", allowed_fp.clone()),
        ]);
        let g_state = AppState::from_env_source(&env).expect("guardian state");
        assert!(!g_state.identity_db_path.exists());
        guardian_infos.push(GuardianNodeInfo {
            node_id: format!("guardian-{idx}"),
            frost_identifier: idx,
            endpoint_url: format!("https://guardian-{idx}.capiba.org:8443"),
            ed25519_public_key_hex: pk_info.ed25519_public_key_hex,
            ml_dsa_65_public_key_hex: Some(pk_info.ml_dsa_65_public_key_hex),
            region_uf: Some(String::from("PE")),
            active: true,
        });
        guardian_apps.push(create_router(g_state));
    }

    // Verify mTLS rejections on Guardian 1
    let (st, _, _) = send(
        &guardian_apps[0],
        Method::POST,
        "/api/federation/solar/reading",
        &[],
        Some(json!({ "voltage_scaled": 900_000, "soc_scaled": 900_000, "bus_powered": true })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "missing mTLS headers must 401");

    let (st, _, _) = send(
        &guardian_apps[0],
        Method::POST,
        "/api/federation/solar/reading",
        &[
            (HEADER_MTLS_FINGERPRINT, untrusted_fp.as_str()),
            (HEADER_MTLS_SUBJECT, "CN=rogue"),
        ],
        Some(json!({ "voltage_scaled": 900_000, "soc_scaled": 900_000, "bus_powered": true })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "untrusted mTLS fingerprint must 403");

    // Verify build_federation_http_client rejects mismatched cert/key path cleanly
    let bad_client = build_federation_http_client(&MtlsConfig {
        mtls_required: true,
        ca_cert_path: None,
        client_cert_path: Some(tmp.join("missing.crt")),
        client_key_path: None,
        allowed_fingerprints: vec![],
    });
    assert!(bad_client.is_err());

    // 2. Run distributed DKG epoch=1 (3-of-5) and provision each guardian's sealed state
    let (st, _, dkg_res) = send(
        &guardian_apps[0],
        Method::POST,
        "/api/federation/frost/dkg/init",
        &mtls_hdrs,
        Some(json!({
            "epoch": 1,
            "threshold": 3,
            "guardians": guardian_infos,
            "local_guardian_id": 1,
            "deterministic_seed_hex": hex::encode([0x55_u8; 32]),
            "include_per_guardian_states": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "dkg init failed: {dkg_res}");
    let per_guardian = dkg_res["per_guardian_states"].as_object().expect("per_guardian_states");
    for idx in 2..=5_u16 {
        let g_state_val = per_guardian.get(&idx.to_string()).expect("guardian state");
        let (st, _, prov_res) = send(
            &guardian_apps[usize::from(idx - 1)],
            Method::POST,
            "/api/federation/frost/dkg/init",
            &mtls_hdrs,
            Some(json!({ "epoch_state": g_state_val })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "provision g{idx} failed: {prov_res}");
    }

    // 3. Prepare SuperCheckpoint draft on Guardian 1
    let ceremony_id_hex = hex::encode([0x31_u8; 32]);
    let assembly_id_hex = hex::encode([0x32_u8; 32]);
    let ucan_cid_hex = hex::encode([0x33_u8; 32]);
    let (st, _, draft_res) = send(
        &guardian_apps[0],
        Method::POST,
        "/api/federation/frost/super-checkpoint",
        &mtls_hdrs,
        Some(json!({
            "checkpoint_id": "super-cp-e2e-1",
            "epoch": 1,
            "territory_scope": "BR-PE",
            "merkle_root_hex": hex::encode([0x44_u8; 32]),
            "ledger_seq": 10,
            "valid_ts": 1_700_000_000,
            "tx_ts": 1_700_000_005,
            "ceremony_id_hex": ceremony_id_hex,
            "assembly_id_hex": assembly_id_hex,
            "ucan_cid_hex": ucan_cid_hex,
            "attempt": 1
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "prepare draft failed: {draft_res}");
    let draft: SuperCheckpointEnvelope =
        serde_json::from_value(draft_res["draft"].clone()).expect("draft");
    let canonical_msg = draft.canonical_message();
    let canonical_msg_hex = hex::encode(&canonical_msg);

    // 4. Round-1 across guardians 1, 3, 5 (3-of-5)
    let signers = [1_u16, 3, 5];
    let mut r1_resps = Vec::new();
    for &gid in &signers {
        let (st, _, r1_val) = send(
            &guardian_apps[usize::from(gid - 1)],
            Method::POST,
            "/api/federation/frost/round1",
            &mtls_hdrs,
            Some(serde_json::to_value(FrostRound1Request {
                epoch: 1,
                ceremony_id_hex: ceremony_id_hex.clone(),
                assembly_id_hex: assembly_id_hex.clone(),
                ucan_cid_hex: ucan_cid_hex.clone(),
                attempt: 1,
                guardian_id: gid,
            })
            .unwrap()),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "round1 g{gid} failed: {r1_val}");
        r1_resps.push(serde_json::from_value::<FrostRound1Response>(r1_val).unwrap());
    }

    let (_, signing_package_hex) =
        build_frost_signing_package(&r1_resps, &canonical_msg).expect("signing package");

    // 5. Round-2 across guardians 1, 3, 5 (burns SPENT_UCANS + emits ML-DSA-65 cosig)
    let mut r2_resps = Vec::new();
    for &gid in &signers {
        let r2_req = FrostRound2Request {
            epoch: 1,
            ceremony_id_hex: ceremony_id_hex.clone(),
            assembly_id_hex: assembly_id_hex.clone(),
            ucan_cid_hex: ucan_cid_hex.clone(),
            attempt: 1,
            guardian_id: gid,
            message_hex: canonical_msg_hex.clone(),
            signing_package_hex: signing_package_hex.clone(),
        };
        let (st, _, r2_val) = send(
            &guardian_apps[usize::from(gid - 1)],
            Method::POST,
            "/api/federation/frost/round2",
            &mtls_hdrs,
            Some(serde_json::to_value(&r2_req).unwrap()),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "round2 g{gid} failed: {r2_val}");
        r2_resps.push(serde_json::from_value::<FrostRound2Response>(r2_val).unwrap());

        // UCAN double-spend replay MUST be rejected!
        let (st_rep, _, rep_val) = send(
            &guardian_apps[usize::from(gid - 1)],
            Method::POST,
            "/api/federation/frost/round2",
            &mtls_hdrs,
            Some(serde_json::to_value(&r2_req).unwrap()),
        )
        .await;
        assert_eq!(
            st_rep,
            StatusCode::CONFLICT,
            "Round-2 UCAN double spend must be rejected on g{gid}: {rep_val}"
        );
    }

    // 6. Aggregate & verify SuperCheckpointEnvelope (>= 3 ML-DSA-65 cosigs + FROST 3-of-5)
    let (st, _, super_res) = send(
        &guardian_apps[0],
        Method::POST,
        "/api/federation/frost/super-checkpoint",
        &mtls_hdrs,
        Some(json!({
            "draft": draft,
            "round1_responses": r1_resps,
            "round2_responses": r2_resps
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "super-checkpoint failed: {super_res}");
    assert_eq!(super_res["verified"], true);
    let mut env: SuperCheckpointEnvelope =
        serde_json::from_value(super_res["envelope"].clone()).expect("env");
    assert_eq!(env.guardian_cosignatures.len(), 3);
    let epoch_state_1 = serde_json::from_value(per_guardian["1"].clone()).unwrap();
    verify_super_checkpoint(&env, &epoch_state_1).expect("standalone super checkpoint verify");

    // Dropping one ML-DSA-65 cosig (< 3) MUST fail verification!
    env.guardian_cosignatures.pop();
    let (st_insuff, _, _) = send(
        &guardian_apps[0],
        Method::POST,
        "/api/federation/frost/super-checkpoint",
        &mtls_hdrs,
        Some(json!({ "envelope": env })),
    )
    .await;
    assert_ne!(st_insuff, StatusCode::OK, "< 3 ML-DSA-65 cosigs must fail");

    // 7. Constitutional governance: EmergencyLease separation of powers + Brake 3 (`CAP-50-2`)
    let server_now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_800_000_000);
    let issued_epoch = server_now.saturating_sub(10);
    let sunset_epoch = server_now + 300;
    let new_sunset = server_now + 600;
    let cust_sk = SigningKey::from_bytes(&[81_u8; 32]);
    let forum_sk = SigningKey::from_bytes(&[82_u8; 32]);
    let lease = EmergencyLease::new(
        [0x77_u8; 32],
        issued_epoch,
        sunset_epoch,
        1,
        cust_sk.verifying_key().to_bytes(),
        forum_sk.verifying_key().to_bytes(),
    )
    .expect("lease");
    let signed_lease = SignedEmergencyLease::sign(lease, &cust_sk, &forum_sk).expect("signed");

    // Server clock floor blocks forged past `now_epoch` on an already-expired lease
    let backdated_lease = EmergencyLease::new(
        [0x78_u8; 32],
        100,
        200,
        1,
        cust_sk.verifying_key().to_bytes(),
        forum_sk.verifying_key().to_bytes(),
    )
    .expect("backdated lease");
    let signed_backdated =
        SignedEmergencyLease::sign(backdated_lease, &cust_sk, &forum_sk).expect("signed backdated");
    let (st, _, _) = send(
        &guardian_apps[0],
        Method::POST,
        "/api/federation/emergency-lease",
        &mtls_hdrs,
        Some(json!({
            "action": "issue",
            "now_epoch": 120,
            "signed_lease": signed_backdated
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "forged past now_epoch must not validate expired lease");

    // Reject self-issued lease (external_forum_pk == custodian_pk)
    let mut bad_lease = signed_lease.clone();
    bad_lease.lease.external_forum_pk = bad_lease.lease.custodian_pk;
    let (st, _, _) = send(
        &guardian_apps[0],
        Method::POST,
        "/api/federation/emergency-lease",
        &mtls_hdrs,
        Some(json!({
            "action": "issue",
            "now_epoch": server_now,
            "signed_lease": bad_lease
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _, lease_res) = send(
        &guardian_apps[0],
        Method::POST,
        "/api/federation/emergency-lease",
        &mtls_hdrs,
        Some(json!({
            "action": "issue",
            "now_epoch": server_now,
            "signed_lease": signed_lease
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "lease issue failed: {lease_res}");

    // Custodian self-renewal rejected; active external forum renewal accepted
    let renew_msg = lease.renewal_message(new_sunset);
    let self_sig = hex::encode(cust_sk.sign(&renew_msg).to_bytes());
    let (st, _, _) = send(
        &guardian_apps[0],
        Method::POST,
        "/api/federation/emergency-lease",
        &mtls_hdrs,
        Some(json!({
            "action": "renew",
            "lease_id_hex": hex::encode([0x77_u8; 32]),
            "new_sunset_epoch": new_sunset,
            "external_counter_sig_hex": self_sig,
            "now_epoch": server_now
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let forum_sig = hex::encode(forum_sk.sign(&renew_msg).to_bytes());
    let (st, _, renew_ok) = send(
        &guardian_apps[0],
        Method::POST,
        "/api/federation/emergency-lease",
        &mtls_hdrs,
        Some(json!({
            "action": "renew",
            "lease_id_hex": hex::encode([0x77_u8; 32]),
            "new_sunset_epoch": new_sunset,
            "external_counter_sig_hex": forum_sig,
            "now_epoch": server_now
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "forum renew failed: {renew_ok}");
    assert_eq!(renew_ok["is_active"], true);

    // Expired lease cannot be renewed past sunset (Constitutional Brake 3)
    let expired_target = new_sunset + 300;
    let lease_after_first_renew = serde_json::from_value::<EmergencyLease>(renew_ok["lease"].clone())
        .expect("lease from response");
    let expired_msg = lease_after_first_renew.renewal_message(expired_target);
    let expired_sig = hex::encode(forum_sk.sign(&expired_msg).to_bytes());
    let (st, _, _) = send(
        &guardian_apps[0],
        Method::POST,
        "/api/federation/emergency-lease",
        &mtls_hdrs,
        Some(json!({
            "action": "renew",
            "lease_id_hex": hex::encode([0x77_u8; 32]),
            "new_sunset_epoch": expired_target,
            "external_counter_sig_hex": expired_sig,
            "now_epoch": new_sunset + 10
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "expired emergency lease must escalate instead of renewing");

    // 8. AllostaticCareLedger + SolarWatchdogEngine + LocalEmergencyController under 75% brownout
    let (st, _, care_res) = send(
        &guardian_apps[0],
        Method::POST,
        "/api/federation/care-ledger",
        &mtls_hdrs,
        Some(json!({
            "r0_care": 1_000_000,
            "psi_t": 850_000,
            "floor_threshold": 200_000
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(care_res["evaluation"]["vital_floor_breached"], true);

    let solar_payload = json!({
        "voltage_scaled": 0,
        "soc_scaled": 100_000,
        "bus_powered": false,
        "fleet_brownout_ratio_millionths": 750_000
    });
    let (st, _, solar_res_1) = send(
        &guardian_apps[0],
        Method::POST,
        "/api/federation/solar/reading",
        &mtls_hdrs,
        Some(solar_payload.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "first solar reading failed: {solar_res_1}");
    assert_eq!(solar_res_1["watchdog"]["state"], "conserve");
    assert_eq!(solar_res_1["watchdog"]["checkpoint_written"], false);

    let (st, _, solar_res) = send(
        &guardian_apps[0],
        Method::POST,
        "/api/federation/solar/reading",
        &mtls_hdrs,
        Some(solar_payload),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "second solar reading failed: {solar_res}");
    assert_eq!(solar_res["watchdog"]["state"], "pre_lvd_shutdown");
    assert_eq!(solar_res["watchdog"]["checkpoint_written"], true);
    assert_eq!(solar_res["local_emergency"]["algedonic_halt"], true);

    // 9. S3* RehabLattice + LeontiefEpochState reconciliation
    let (st, _, rec_res) = send(
        &guardian_apps[0],
        Method::POST,
        "/api/federation/s3star/reconcile",
        &mtls_hdrs,
        Some(json!({
            "subject_id_hex": hex::encode([0x88_u8; 32]),
            "q_fraud": 2,
            "q_rehab": 3,
            "t_base_ticks": 10,
            "rehab_snapshots": [
                { "generation": 0, "phase": "active" },
                {
                    "generation": 1,
                    "phase": "quarantined",
                    "quarantine_votes": [
                        { "voter_hex": hex::encode([0x11_u8; 32]), "fraud_digest_hex": hex::encode([0xf1_u8; 32]) },
                        { "voter_hex": hex::encode([0x22_u8; 32]), "fraud_digest_hex": hex::encode([0xf1_u8; 32]) }
                    ]
                }
            ],
            "leontief_snapshots": [
                { "epoch": 4, "min_s_epi": 900_000, "min_s_vital": 600_000, "min_s_gov": 800_000 },
                { "epoch": 4, "min_s_epi": 700_000, "min_s_vital": 850_000, "min_s_gov": 750_000 }
            ]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "reconcile failed: {rec_res}");
    assert_eq!(rec_res["rehab_lattice"]["phase"], "quarantined");
    assert_eq!(rec_res["rehab_lattice"]["witness_weight"], 0);
    assert_eq!(rec_res["leontief_epoch_state"]["leontief_floor"], 600_000);

    let _ = std::fs::remove_dir_all(&tmp);
}
