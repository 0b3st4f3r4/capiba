#![forbid(unsafe_code)]

use std::path::PathBuf;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use capiba_api::{AppState, create_router};
use capiba_core::ledger::GENESIS_HASH;
use capiba_core::sha256::hmac_sha256;
use capiba_federation::{
    CustodyLedger, FederatedCheckpointEnvelope, ForkManifest, GuardianNodeInfo, PeerAnnouncement,
    verify_federated_checkpoint,
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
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

fn sign_op_headers(op_sk: &SigningKey, msg: &str) -> (String, String) {
    let pk_hex = hex::encode(op_sk.verifying_key().to_bytes());
    let sig_hex = hex::encode(op_sk.sign(msg.as_bytes()).to_bytes());
    (pk_hex, sig_hex)
}

#[tokio::test]
async fn federation_status_hyparview_2pc_frost_3of5_custody_and_peaceful_fork_manifest() {
    let tmp = std::env::temp_dir().join(format!("capiba_api_fed_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("fed.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");
    let signing_seed = "fed-test-signing-seed-v1";

    let op_sk = SigningKey::from_bytes(&[42_u8; 32]);
    let op_pk_hex = hex::encode(op_sk.verifying_key().to_bytes());

    let mut state = AppState::new(
        db_path.clone(),
        static_dir,
        web_dir,
        String::from("fed-test-salt"),
        signing_seed,
    )
    .expect("state");
    state.operator_public_keys_hex = vec![op_pk_hex.clone()];
    let custody_path = state.custody_path.clone();
    assert_eq!(custody_path, db_path.with_file_name("capiba_custody.redb"));

    let app = create_router(state);

    // 1. GET /api/federation/status + WASM CSP ('wasm-unsafe-eval')
    let (st, hdrs, status) = send(&app, Method::GET, "/api/federation/status", &[], None).await;
    assert_eq!(st, StatusCode::OK, "status failed: {status}");
    let csp = hdrs
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .expect("CSP header present");
    assert!(
        csp.contains("script-src 'self' 'wasm-unsafe-eval'"),
        "expected 'wasm-unsafe-eval' in CSP, got: {csp}"
    );
    assert_eq!(status["hyparview"]["active_count"], 0);
    assert_eq!(status["hyparview"]["passive_count"], 0);
    assert_eq!(status["custody"]["head_seq"], 0);
    assert_eq!(status["custody"]["tip_hash"], hex::encode([0_u8; 32]));
    assert_eq!(status["solar_watchdog"]["mode"], "nominal");
    assert_eq!(status["frost"]["threshold"], 3);
    assert_eq!(status["frost"]["total_signers"], 5);
    assert_eq!(status["fork_lineage"]["peaceful_fork_supported"], true);
    assert_eq!(status["fork_lineage"]["delta_status_zero"], true);

    // 2. Peer announce: unauthenticated rejected (401), tampered PeerAnnouncement rejected (401), valid 2PC accepted (201)
    let peer_sk = SigningKey::from_bytes(&[99_u8; 32]);
    let peer_id = [0x11_u8; 32];
    let peer_id_hex = hex::encode(peer_id);
    let announcement = PeerAnnouncement::sign(
        peer_id,
        "https://guardian-pe.capiba.org.br:8443",
        1,
        Some(GuardianNodeInfo {
            node_id: String::from("guardian-pe-01"),
            frost_identifier: 1,
            endpoint_url: String::from("https://guardian-pe.capiba.org.br:8443"),
            ed25519_public_key_hex: hex::encode(peer_sk.verifying_key().to_bytes()),
            ml_dsa_65_public_key_hex: None,
            region_uf: Some(String::from("PE")),
            active: true,
        }),
        &peer_sk,
    );
    let ann_json = serde_json::to_value(&announcement).expect("ann json");

    let (st, _, _) = send(
        &app,
        Method::POST,
        "/api/federation/peers/announce",
        &[],
        Some(ann_json.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let mut tampered = announcement.clone();
    tampered.signature_hex = hex::encode([0xff_u8; 64]);
    let n_bad = "ann-bad-1";
    let msg_bad = format!("capiba:federation:announce:v1|{peer_id_hex}|1|{n_bad}");
    let (pk_h, sig_h) = sign_op_headers(&op_sk, &msg_bad);
    let (st, _, err_bad) = send(
        &app,
        Method::POST,
        "/api/federation/peers/announce",
        &[
            ("x-capiba-operator-pubkey", &pk_h),
            ("x-capiba-operator-sig", &sig_h),
            ("x-capiba-nonce", n_bad),
        ],
        Some(serde_json::to_value(&tampered).expect("tampered json")),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "tampered PeerAnnouncement must fail verify_strict: {err_bad}"
    );

    let n_ok = "ann-ok-1";
    let msg_ok = format!("capiba:federation:announce:v1|{peer_id_hex}|1|{n_ok}");
    let (pk_h, sig_h) = sign_op_headers(&op_sk, &msg_ok);
    let (st, _, ann_ok) = send(
        &app,
        Method::POST,
        "/api/federation/peers/announce",
        &[
            ("x-capiba-operator-pubkey", &pk_h),
            ("x-capiba-operator-sig", &sig_h),
            ("x-capiba-nonce", n_ok),
        ],
        Some(ann_json),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "peer announce failed: {ann_ok}");
    assert_eq!(ann_ok["committed"], true);
    assert_eq!(ann_ok["active_count"], 1);
    assert_eq!(ann_ok["pending_stubs_count"], 0);
    assert_eq!(ann_ok["active_locks_count"], 0);

    // 3. FROST 3-of-5 ceremony + CustodyLedger 2PC + ledger_checkpoints + replay rejection
    let assembly_hex = hex::encode([0xaa_u8; 32]);
    let ucan_hex = hex::encode([0xbb_u8; 32]);
    let frost_body = json!({
        "territory_scope": "BR-PE",
        "checkpoint_id": "cp-frost-test-1",
        "external_anchor_ref": "ipfs://bafy-capiba-test",
        "threshold": 3,
        "total_signers": 5,
        "assembly_id_hex": assembly_hex,
        "ucan_cid_hex": ucan_hex,
        "attempt": 1
    });

    let (st, _, _) = send(
        &app,
        Method::POST,
        "/api/federation/frost/ceremony",
        &[],
        Some(frost_body.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let n_frost1 = "frost-op-1";
    let msg_frost1 =
        format!("capiba:federation:frost:v1|BR-PE|ipfs://bafy-capiba-test|{n_frost1}");
    let (pk_h, sig_h) = sign_op_headers(&op_sk, &msg_frost1);
    let (st, _, frost_res) = send(
        &app,
        Method::POST,
        "/api/federation/frost/ceremony",
        &[
            ("x-capiba-operator-pubkey", &pk_h),
            ("x-capiba-operator-sig", &sig_h),
            ("x-capiba-nonce", n_frost1),
        ],
        Some(frost_body.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "FROST ceremony failed: {frost_res}");
    assert_eq!(frost_res["envelope_verified"], true);
    assert_eq!(frost_res["ledger_verification"]["valid"], true);
    assert!(frost_res["custody"]["head_seq"].as_u64().unwrap() >= 2);

    let envelope: FederatedCheckpointEnvelope =
        serde_json::from_value(frost_res["envelope"].clone()).expect("envelope dto");
    verify_federated_checkpoint(&envelope).expect("standalone checkpoint verification");
    assert_eq!(envelope.threshold, 3);
    assert_eq!(envelope.total_signers, 5);
    assert!(envelope.ml_dsa_65_public_key_hex.is_some());
    assert_eq!(
        frost_res["checkpoint"]["merkle_root"].as_str().unwrap(),
        envelope.merkle_root_hex
    );

    // Replay with same (assembly_id_hex, ucan_cid_hex, attempt=1) MUST be rejected
    let n_frost2 = "frost-op-2";
    let msg_frost2 =
        format!("capiba:federation:frost:v1|BR-PE|ipfs://bafy-capiba-test|{n_frost2}");
    let (pk_h, sig_h) = sign_op_headers(&op_sk, &msg_frost2);
    let (st, _, replay_res) = send(
        &app,
        Method::POST,
        "/api/federation/frost/ceremony",
        &[
            ("x-capiba-operator-pubkey", &pk_h),
            ("x-capiba-operator-sig", &sig_h),
            ("x-capiba-nonce", n_frost2),
        ],
        Some(frost_body),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "FROST ceremony replay must be rejected: {replay_res}"
    );

    // 3b. Missing assembly_id_hex or S3* fraud_digest_hex MUST be rejected (400 Bad Request, no fixed fallback)
    let n_frost_missing = "frost-op-missing-aid";
    let msg_frost_missing =
        format!("capiba:federation:frost:v1|BR-PE|ipfs://bafy-capiba-test|{n_frost_missing}");
    let (pk_h, sig_h) = sign_op_headers(&op_sk, &msg_frost_missing);
    let (st, _, missing_aid_res) = send(
        &app,
        Method::POST,
        "/api/federation/frost/ceremony",
        &[
            ("x-capiba-operator-pubkey", &pk_h),
            ("x-capiba-operator-sig", &sig_h),
            ("x-capiba-nonce", n_frost_missing),
        ],
        Some(json!({
            "territory_scope": "BR-PE",
            "checkpoint_id": "cp-frost-missing-aid",
            "external_anchor_ref": "ipfs://bafy-capiba-test",
            "threshold": 3,
            "total_signers": 5,
            "ucan_cid_hex": ucan_hex,
            "attempt": 1
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "missing assembly_id_hex must be rejected: {missing_aid_res}"
    );

    let (st, _, missing_digest_res) = send(
        &app,
        Method::POST,
        "/api/federation/s3star/reconcile",
        &[],
        Some(json!({
            "subject_id_hex": hex::encode([0x44_u8; 32]),
            "rehab_snapshots": [{
                "generation": 0,
                "phase": "active",
                "quarantine_votes": [{ "voter_hex": hex::encode([0x11_u8; 32]) }]
            }]
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "missing fraud_digest_hex must be rejected: {missing_digest_res}"
    );

    // 4. Peaceful ForkManifest export:
    // 4a. Read/export (apply_refusal: false) stays open per Entrenched Clause IV
    let fork_id = "capiba-recife-community-fork";
    let fork_reason = "Auditoria popular independente sem aprisionamento (Cláusula Pétrea 4)";
    let (st, _, fork_read_res) = send(
        &app,
        Method::POST,
        "/api/federation/fork-manifest",
        &[],
        Some(json!({
            "fork_id": fork_id,
            "reason": fork_reason,
            "apply_refusal": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "fork manifest read/export failed: {fork_read_res}");
    assert_eq!(fork_read_res["verified"], true);

    // 4b. Anonymous refusal (apply_refusal: true) MUST be rejected (401/403)
    let (st, _, anon_refuse_res) = send(
        &app,
        Method::POST,
        "/api/federation/fork-manifest",
        &[],
        Some(json!({
            "fork_id": fork_id,
            "reason": fork_reason,
            "apply_refusal": true
        })),
    )
    .await;
    assert!(
        st == StatusCode::UNAUTHORIZED || st == StatusCode::FORBIDDEN,
        "anonymous fork refusal must be rejected, got {st}: {anon_refuse_res}"
    );

    // 4c. Operator-signed refusal (apply_refusal: true) succeeds
    let target_id_hex = hex::encode(capiba_core::sha256::sha256(fork_id.as_bytes()));
    let n_fork = "fork-op-1";
    let msg_fork = format!("capiba:federation:fork-refusal:v1|{fork_id}|{target_id_hex}|{n_fork}");
    let (pk_h, sig_h) = sign_op_headers(&op_sk, &msg_fork);
    let (st, _, fork_res) = send(
        &app,
        Method::POST,
        "/api/federation/fork-manifest",
        &[
            ("x-capiba-operator-pubkey", &pk_h),
            ("x-capiba-operator-sig", &sig_h),
            ("x-capiba-nonce", n_fork),
        ],
        Some(json!({
            "fork_id": fork_id,
            "reason": fork_reason,
            "apply_refusal": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "fork manifest failed: {fork_res}");
    assert_eq!(fork_res["verified"], true);
    assert_eq!(fork_res["genesis_hash"], GENESIS_HASH);
    assert_eq!(
        fork_res["checkpoint_merkle_root"],
        envelope.merkle_root_hex
    );
    assert!(fork_res["custody_head"]["head_seq"].as_u64().unwrap() >= 2);
    assert!(
        fork_res["public_keys"]["ml_dsa_65_public_key_hex"]
            .as_str()
            .is_some()
    );

    let manifest: ForkManifest =
        serde_json::from_value(fork_res["manifest"].clone()).expect("fork manifest dto");
    let target_id = manifest.verify().expect("fork manifest signature valid");
    assert!(manifest.delta_status_zero);
    assert!(manifest.ml_dsa_65_signature_hex.is_some());

    // 5. Drop router/AppState so redb file lock is released, then reopen CustodyLedger to prove durable persistence
    drop(app);
    let custody_mac_key = hmac_sha256(signing_seed.as_bytes(), b"capiba:custody-hmac:v1");
    let reopened = CustodyLedger::open_with_key(&custody_path, custody_mac_key)
        .expect("reopen CustodyLedger");
    let heads = reopened.heads().expect("custody heads");
    assert!(heads.control_active_seq >= 2);
    assert_eq!(heads.control_total_sealed, heads.control_active_seq);
    let tip = reopened
        .read_control(heads.control_active_seq)
        .expect("read control tip");
    assert_eq!(hex::encode(tip.seal_hash), fork_res["custody_head"]["tip_hash"]);
    assert!(
        reopened
            .is_r2_refused(&target_id)
            .expect("r2 refusal persisted")
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn evo_c04_peaceful_fork_reproducible_boot_without_origin_identity_vault() {
    use capiba_etl::corpus_bundle::{apply_corpus_bundle, export_corpus_bundle};
    use capiba_store::db::{init_schema, open_connection, open_identity_connection};
    use capiba_store::pqc::HybridKeypair;

    let tmp = std::env::temp_dir().join(format!(
        "capiba_evo_c04_fork_{}_{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    let node_a_dir = tmp.join("node_a");
    let node_b_dir = tmp.join("node_b");
    let bundle_dir = tmp.join("corpus_bundle");
    std::fs::create_dir_all(&node_a_dir).expect("mkdir a");
    std::fs::create_dir_all(&node_b_dir).expect("mkdir b");

    let db_a = node_a_dir.join("civic_a.db");
    let id_a = node_a_dir.join("identity_a.db");
    let custody_a = node_a_dir.join("custody_a.redb");
    let static_a = node_a_dir.join("static_a");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");
    let seed_a = "evo-c04-node-a-origin-seed";

    capiba_etl::run_offline_fixture(&db_a, &static_a).expect("fixture a");

    let state_a = AppState::new_with_paths(
        db_a.clone(),
        id_a.clone(),
        custody_a,
        static_a.clone(),
        web_dir.clone(),
        String::from("evo-c04-salt-a-0123456"),
        String::from("evo-c04-pepper-a-012345"),
        seed_a,
    )
    .expect("state a");

    // Seed a citizen record only inside Node A's isolated IdentityVaultStore
    {
        let id_conn_a = open_identity_connection(&id_a).expect("id conn a");
        id_conn_a
            .execute(
                "INSERT INTO citizen_accounts (
                    id, cpf_hash, cpf_masked, display_name, password_hash,
                    address_neighborhood, home_territory_id, created_at, updated_at
                 ) VALUES (
                    'cit-origin-only', 'hash-origin-only', '***0000**', 'Cidadao Origem',
                    '$argon2id$dummy', 'Santo Amaro', 'br-pe-recife',
                    '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'
                 )",
                [],
            )
            .expect("seed origin citizen");
    }

    let app_a = create_router(state_a.clone());

    // 1. Origin exposes signed PQC ForkManifest + lakehouse manifest_sha256_hex
    let (st_fm, _, fork_res) = send(
        &app_a,
        Method::POST,
        "/api/federation/fork-manifest",
        &[],
        Some(json!({
            "fork_id": "fork-coletivo-sertao-v1",
            "reason": "Operação autônoma comunitária (Cláusula Pétrea IV)",
            "apply_refusal": false
        })),
    )
    .await;
    assert_eq!(st_fm, StatusCode::OK, "fork manifest a: {fork_res}");
    assert_eq!(fork_res["verified"], true);
    let manifest_a: ForkManifest =
        serde_json::from_value(fork_res["manifest"].clone()).expect("manifest dto");
    let _target_id = manifest_a.verify().expect("PQC ForkManifest valid");

    let (st_lm, _, lh_manifest) =
        send(&app_a, Method::GET, "/api/lakehouse/manifest", &[], None).await;
    assert_eq!(st_lm, StatusCode::OK, "lakehouse manifest: {lh_manifest}");
    let lh_hash = lh_manifest["manifest_sha256_hex"]
        .as_str()
        .expect("manifest_sha256_hex");
    assert_eq!(lh_hash.len(), 64);

    // 2. Export zero-PII corpus_bundle signed with Node A PQC keypair
    let export = export_corpus_bundle(&db_a, &static_a, &bundle_dir, Some(seed_a))
        .expect("export corpus bundle");
    assert!(export.signed_pqc);
    assert_eq!(export.bundle_sha256.len(), 64);

    // 3. Boot completely isolated Fork Node B without access to Node A's IdentityVaultStore
    let db_b = node_b_dir.join("civic_b.db");
    let id_b = node_b_dir.join("identity_b.db");
    let custody_b = node_b_dir.join("custody_b.redb");
    let static_b = node_b_dir.join("static_b");
    std::fs::create_dir_all(&static_b).expect("mkdir static_b");
    {
        let conn_b = open_connection(&db_b).expect("open db b");
        init_schema(&conn_b).expect("init schema b");
    }

    let kp_a = HybridKeypair::from_seed_material(seed_a).expect("kp a");
    let applied = apply_corpus_bundle(&db_b, &static_b, &bundle_dir, &[kp_a.public_key_info()])
        .expect("apply signed corpus bundle on fork");
    assert!(applied.signature_verified);
    assert!(!applied.tables_merged.is_empty());
    assert!(applied.tables_merged.iter().all(|t| t != "citizen_accounts"));

    let state_b = AppState::new_with_paths(
        db_b,
        id_b.clone(),
        custody_b,
        static_b,
        web_dir,
        String::from("evo-c04-salt-b-different"),
        String::from("evo-c04-pepper-b-diff"),
        "evo-c04-node-b-independent-seed",
    )
    .expect("state b");
    let app_b = create_router(state_b);

    let (st_hb, _, hb) = send(&app_b, Method::GET, "/api/health", &[], None).await;
    assert_eq!(st_hb, StatusCode::OK, "fork health: {hb}");
    assert!(hb["municipalities_catalog_count"].as_u64().unwrap_or(0) > 0);
    assert_eq!(hb["ledger_valid"], true);

    let (st_lb, _, lb) =
        send(&app_b, Method::GET, "/api/ledger/verify?full=true", &[], None).await;
    assert_eq!(st_lb, StatusCode::OK, "fork ledger verify: {lb}");
    assert_eq!(lb["valid"], true);

    // 4. Confirm Fork Node B's IdentityVaultStore has ZERO citizens from Node A
    let id_conn_b = open_identity_connection(&id_b).expect("id conn b");
    let count_b: i64 = id_conn_b
        .query_row("SELECT COUNT(*) FROM citizen_accounts", [], |r| r.get(0))
        .expect("count b");
    assert_eq!(count_b, 0, "Fork node must never inherit origin PII vault");

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn phase2_frost_12_of_20_quotas_dkg_ceremony_and_super_checkpoint_http() {
    use capiba_federation::{
        AntiSybilDossier, CheckpointGovernanceKind, FrostRound1Request, FrostRound2Request,
        GuardianClass, MacroRegion, QuotaCommitteeRoster, QuotaGuardianSeat, RegionalAttestation,
        SeatGeography, SeatRole, SingleUseNonceStore, SuperCheckpointEnvelope,
        SybilAffiliationRecord, build_frost_signing_package, guardian_frost_round1,
        guardian_frost_round2,
    };
    use capiba_store::pqc::HybridKeypair;

    let tmp = std::env::temp_dir().join(format!("capiba_api_p2_frost20_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let db_path = tmp.join("fed20.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    let op_sk = SigningKey::from_bytes(&[88_u8; 32]);
    let op_pk_hex = hex::encode(op_sk.verifying_key().to_bytes());
    let mut state = AppState::new(
        db_path,
        static_dir,
        web_dir,
        String::from("p2-frost20-salt"),
        "p2-frost20-seed",
    )
    .expect("state");
    state.operator_public_keys_hex = vec![op_pk_hex];
    let app = create_router(state);

    let epoch = 12_u64;
    let published_ts = 1_700_000_000_u64;
    let activation_ts = published_ts + 15 * 86_400 + 1;
    let att_sk1 = SigningKey::from_bytes(&[91_u8; 32]);
    let att_sk2 = SigningKey::from_bytes(&[92_u8; 32]);
    let mut seats = Vec::with_capacity(20);
    let mut pqc_seeds = std::collections::HashMap::new();

    for r_idx in 0..5_usize {
        let region = MacroRegion::ALL[r_idx];
        let uf = match region {
            MacroRegion::N => "PA",
            MacroRegion::NE => "PE",
            MacroRegion::CO => "GO",
            MacroRegion::SE => "MG",
            MacroRegion::S => "RS",
        };
        for slot in 0..4_usize {
            let id = (r_idx * 4 + slot + 1) as u16;
            let role = if slot < 3 {
                SeatRole::Primary
            } else {
                SeatRole::Alternate
            };
            let geo = if slot == 0 {
                SeatGeography::CapitalOrMetro {
                    metropolitan_region_id: format!("RM-{uf}"),
                }
            } else {
                SeatGeography::Interior {
                    municipality_code: format!("26000{id:02}"),
                }
            };
            let class = match slot {
                0 if r_idx == 4 => GuardianClass::TraditionalPeople,
                0 => GuardianClass::OversightOrUnion,
                1 => GuardianClass::TraditionalPeople,
                2 => GuardianClass::TerritorialMovement,
                _ => GuardianClass::InteriorUniversity,
            };
            let node_id = format!("guardian-{id:02}");
            let ed_sk = SigningKey::from_bytes(&[(100 + id) as u8; 32]);
            let ed_pk_hex = hex::encode(ed_sk.verifying_key().to_bytes());
            let seat_seed = format!("p2-seat-{id}");
            let hybrid = HybridKeypair::from_seed_material(&seat_seed).expect("hybrid keypair");
            let ml_pk_hex = hybrid.public_key_info().ml_dsa_65_public_key_hex;
            let pqc_seed = hmac_sha256(seat_seed.as_bytes(), b"capiba:ml-dsa-65:v1");
            pqc_seeds.insert(id, pqc_seed);

            let cnpj_root = format!("{:08}", 10_000_000 + u32::from(id));
            let cnpj = format!("{cnpj_root}000199");
            let att1 = RegionalAttestation::sign(
                epoch,
                id,
                &node_id,
                region,
                &cnpj,
                "org-att-1",
                &att_sk1,
            );
            let att2 = RegionalAttestation::sign(
                epoch,
                id,
                &node_id,
                region,
                &cnpj,
                "org-att-2",
                &att_sk2,
            );

            seats.push(QuotaGuardianSeat {
                guardian: GuardianNodeInfo {
                    node_id,
                    frost_identifier: id,
                    endpoint_url: format!("https://guardian-{id:02}.capiba.example"),
                    ed25519_public_key_hex: ed_pk_hex,
                    ml_dsa_65_public_key_hex: Some(ml_pk_hex),
                    region_uf: Some(uf.to_owned()),
                    active: true,
                },
                macro_region: region,
                seat_role: role,
                geography: geo,
                guardian_class: class,
                anti_sybil: AntiSybilDossier {
                    entity_cnpj: cnpj,
                    continuous_activity_months: 36,
                    dormant_cnpj: false,
                    officers: vec![SybilAffiliationRecord::current(format!("off-{id}"))],
                    accountants: vec![SybilAffiliationRecord::current(format!("acc-{id}"))],
                    addresses: vec![SybilAffiliationRecord::current(format!("addr-{id}"))],
                    asns: vec![SybilAffiliationRecord::current(format!("AS645{id:02}"))],
                    regional_attestations: vec![att1, att2],
                },
            });
        }
    }

    let committee = QuotaCommitteeRoster {
        epoch,
        threshold: 12,
        total_signers: 20,
        published_ts,
        activation_ts,
        challenges: Vec::new(),
        seats,
    };

    // 1. DKG init with 12-of-20 quota committee
    let (st_dkg, _, dkg_res) = send(
        &app,
        Method::POST,
        "/api/federation/frost/dkg/init",
        &[],
        Some(json!({
            "epoch": epoch,
            "threshold": 12,
            "local_guardian_id": 1,
            "deterministic_seed_hex": hex::encode([7_u8; 32]),
            "include_per_guardian_states": true,
            "quota_committee": committee,
        })),
    )
    .await;
    assert_eq!(st_dkg, StatusCode::CREATED, "dkg init 12-of-20 failed: {dkg_res}");
    assert_eq!(dkg_res["threshold"], 12);
    assert_eq!(dkg_res["total_signers"], 20);
    let dkg_root = dkg_res["dkg_committee_root_sha256"]
        .as_str()
        .expect("dkg_committee_root_sha256")
        .to_owned();
    let quota_sha = dkg_res["committee_quota_sha256"]
        .as_str()
        .expect("committee_quota_sha256")
        .to_owned();

    // 2. FROST ceremony with QuotaCommitteeRoster (intra-macroregion substitution: seat 1 replaced by alternate 4)
    let n_cer = "frost-quota-1";
    let msg_cer = format!("capiba:federation:frost:v1|BR|ipfs://quota-anchor|{n_cer}");
    let (pk_h, sig_h) = sign_op_headers(&op_sk, &msg_cer);
    let (st_cer, _, cer_res) = send(
        &app,
        Method::POST,
        "/api/federation/frost/ceremony",
        &[
            ("x-capiba-operator-pubkey", &pk_h),
            ("x-capiba-operator-sig", &sig_h),
            ("x-capiba-nonce", n_cer),
        ],
        Some(json!({
            "territory_scope": "BR",
            "checkpoint_id": "cp-frost-12of20-1",
            "external_anchor_ref": "ipfs://quota-anchor",
            "threshold": 12,
            "total_signers": 20,
            "assembly_id_hex": hex::encode([0x11_u8; 32]),
            "ucan_cid_hex": hex::encode([0x22_u8; 32]),
            "attempt": 1,
            "quota_committee": committee,
            "intra_macroregion_substitutions": [[1, 4]],
            "checkpoint_kind": "Routine",
        })),
    )
    .await;
    assert_eq!(st_cer, StatusCode::CREATED, "ceremony 12-of-20 failed: {cer_res}");
    assert_eq!(cer_res["quota_validated"], true);
    let cer_gvk = cer_res["envelope"]["frost_group_verifying_key_hex"]
        .as_str()
        .expect("ceremony frost_group_verifying_key_hex");
    assert_eq!(
        cer_res["dkg_committee_root_sha256"],
        committee
            .dkg_committee_root_sha256(cer_gvk)
            .expect("ceremony dkg root")
    );
    assert_eq!(cer_res["committee_quota_sha256"], quota_sha);
    assert_eq!(cer_res["envelope"]["threshold"], 12);
    assert_eq!(cer_res["envelope"]["total_signers"], 20);

    // 3. SuperCheckpoint prepare -> round1/round2 -> aggregate -> verify_super_checkpoint_with_quotas
    let sc_asm_hex = hex::encode([0x33_u8; 32]);
    let sc_ucan_hex = hex::encode([0x44_u8; 32]);
    let (st_prep, _, prep_res) = send(
        &app,
        Method::POST,
        "/api/federation/frost/super-checkpoint",
        &[],
        Some(json!({
            "checkpoint_id": "sc-12of20-1",
            "epoch": epoch,
            "territory_scope": "BR",
            "ledger_seq": 5,
            "valid_ts": 1_700_000_500_u64,
            "tx_ts": 1_700_000_500_u64,
            "assembly_id_hex": sc_asm_hex,
            "ucan_cid_hex": sc_ucan_hex,
            "attempt": 1,
        })),
    )
    .await;
    assert_eq!(st_prep, StatusCode::OK, "prepare super-checkpoint failed: {prep_res}");
    let draft: SuperCheckpointEnvelope =
        serde_json::from_value(prep_res["draft"].clone()).expect("draft envelope");

    let guardian_states: std::collections::BTreeMap<u16, capiba_federation::GuardianEpochState> =
        serde_json::from_value(dkg_res["per_guardian_states"].clone()).expect("per_guardian_states");
    let effective_signers = committee
        .resolve_effective_signers(
            &[1, 2, 3, 5, 6, 7, 9, 10, 11, 13, 14, 15, 17, 18, 19],
            &[(1, 4)],
        )
        .expect("resolve signers with intra-macroregion substitution");
    assert!(effective_signers.contains(&4));
    assert!(!effective_signers.contains(&1));

    let msg_bytes = draft.canonical_message();
    let msg_hex = hex::encode(&msg_bytes);
    let mut g_stores = Vec::new();
    let mut r1_resps = Vec::new();
    for &sid in &effective_signers {
        let gs = guardian_states.get(&sid).expect("guardian state");
        let g_custody = CustodyLedger::open_with_key(
            tmp.join(format!("g_{sid}.redb")),
            [sid as u8; 32],
        )
        .expect("custody");
        gs.save_to_custody(&g_custody).expect("save guardian epoch");
        let mut g_nonces = SingleUseNonceStore::new();
        let r1 = guardian_frost_round1(
            &FrostRound1Request {
                epoch,
                ceremony_id_hex: draft.ceremony_id_hex.clone(),
                assembly_id_hex: sc_asm_hex.clone(),
                ucan_cid_hex: sc_ucan_hex.clone(),
                attempt: 1,
                guardian_id: sid,
            },
            &g_custody,
            &mut g_nonces,
        )
        .expect("frost round1");
        g_stores.push((sid, g_custody, g_nonces));
        r1_resps.push(r1);
    }

    let (_, pkg_hex) = build_frost_signing_package(&r1_resps, &msg_bytes).expect("signing pkg");
    let mut r2_resps = Vec::new();
    for (sid, g_custody, mut g_nonces) in g_stores {
        let pqc_seed = pqc_seeds.get(&sid).expect("pqc_seed");
        let r2 = guardian_frost_round2(
            &FrostRound2Request {
                epoch,
                ceremony_id_hex: draft.ceremony_id_hex.clone(),
                assembly_id_hex: sc_asm_hex.clone(),
                ucan_cid_hex: sc_ucan_hex.clone(),
                attempt: 1,
                guardian_id: sid,
                message_hex: msg_hex.clone(),
                signing_package_hex: pkg_hex.clone(),
            },
            &g_custody,
            &mut g_nonces,
            pqc_seed,
        )
        .expect("frost round2");
        r2_resps.push(r2);
    }

    let (st_agg, _, agg_res) = send(
        &app,
        Method::POST,
        "/api/federation/frost/super-checkpoint",
        &[],
        Some(json!({
            "draft": draft,
            "round1_responses": r1_resps,
            "round2_responses": r2_resps,
            "quota_committee": committee,
            "dkg_committee_root_sha256": dkg_root,
            "committee_quota_sha256": quota_sha,
            "intra_macroregion_substitutions": [[1, 4]],
            "checkpoint_kind": CheckpointGovernanceKind::Routine,
        })),
    )
    .await;
    assert_eq!(st_agg, StatusCode::CREATED, "aggregate super-checkpoint failed: {agg_res}");
    assert_eq!(agg_res["quota_verified"], true);
    assert_eq!(agg_res["quota_summary"]["macroregion_count"], 5);
    let sealed_env = agg_res["envelope"].clone();

    // 4. Verify super-checkpoint succeeds with matching hashes and fails on tampered committee_quota_sha256
    let (st_ver, _, ver_res) = send(
        &app,
        Method::POST,
        "/api/federation/frost/super-checkpoint",
        &[],
        Some(json!({
            "envelope": sealed_env,
            "quota_committee": committee,
            "dkg_committee_root_sha256": dkg_root,
            "committee_quota_sha256": quota_sha,
            "intra_macroregion_substitutions": [[1, 4]],
            "checkpoint_kind": "Routine",
        })),
    )
    .await;
    assert_eq!(st_ver, StatusCode::OK, "verify super-checkpoint failed: {ver_res}");
    assert_eq!(ver_res["verified"], true);
    assert_eq!(ver_res["quota_verified"], true);

    let (st_bad, _, _) = send(
        &app,
        Method::POST,
        "/api/federation/frost/super-checkpoint",
        &[],
        Some(json!({
            "envelope": agg_res["envelope"],
            "quota_committee": committee,
            "dkg_committee_root_sha256": dkg_root,
            "committee_quota_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
            "intra_macroregion_substitutions": [[1, 4]],
        })),
    )
    .await;
    assert!(st_bad.is_client_error(), "tampered quota digest must be rejected: {st_bad}");

    let _ = std::fs::remove_dir_all(&tmp);
}

