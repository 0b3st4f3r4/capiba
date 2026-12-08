#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use capiba_api::{AppState, create_router};
use capiba_core::sha256::sha256_hex;
use capiba_store::algedonia_repo::{SubmitSignalInput, corroborate_signal, submit_signal};
use capiba_store::vault_repo::{
    temporal_vault_sealing_message, temporal_vault_sealing_message_v2,
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use tower::ServiceExt;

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

async fn send(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    send_with_headers(app, method, uri, token, &[], body).await
}

fn seed_territory_and_mandates(db_path: &Path) -> (String, String) {
    let mut conn = capiba_store::db::open_connection(db_path).expect("open db");
    conn.execute_batch(
        "INSERT OR IGNORE INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
            ('br-uf-pe', 'br', 'state', 'Pernambuco', '26', '2026-12-04T00:00:00Z'),
            ('br-uf-ba', 'br', 'state', 'Bahia', '29', '2026-12-04T00:00:00Z'),
            ('br-pe-recife', 'br-uf-pe', 'municipality', 'Recife', '2611606', '2026-12-04T00:00:00Z'),
            ('br-pe-recife-ibura', 'br-pe-recife', 'neighborhood', 'Ibura', NULL, '2026-12-04T00:00:00Z'),
            ('br-ba-salvador', 'br-uf-ba', 'municipality', 'Salvador', '2927408', '2026-12-04T00:00:00Z');

         INSERT OR IGNORE INTO authority_units (
            id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch,
            sla_days, policy_domain_code, official_channels_json, active, created_at
         ) VALUES (
            'sec-educ-recife', 'Secretaria de Educação do Recife', 'executive',
            'secretariat_or_ministry', 'municipal', 1, 15, 'educacao',
            '{\"ouvidoria\": \"https://ouvidoria.recife.pe.gov.br/\"}', 1, '2026-12-04T00:00:00Z'
         ), (
            'camara-recife', 'Câmara Municipal do Recife', 'legislative',
            'legislative_house', 'municipal', 1, 30, NULL,
            '{\"portal\": \"https://www.recife.pe.leg.br/\"}', 1, '2026-12-04T00:00:00Z'
         ), (
            'sec-educ-salvador', 'Secretaria de Educação de Salvador', 'executive',
            'secretariat_or_ministry', 'municipal', 1, 15, 'educacao',
            '{\"ouvidoria\": \"https://ouvidoria.salvador.ba.gov.br/\"}', 1, '2026-12-04T00:00:00Z'
         );

         INSERT OR IGNORE INTO authority_territories (authority_unit_id, territory_id, coverage_role) VALUES
            ('sec-educ-recife', 'br-pe-recife', 'primary'),
            ('camara-recife', 'br-pe-recife', 'primary'),
            ('sec-educ-salvador', 'br-ba-salvador', 'primary');

         INSERT OR IGNORE INTO community_orgs (
            id, name, territory_id, org_type, verification_status, contact_public_json, created_at
         ) VALUES (
            'org-ibura-rede', 'Coletivo Ibura em Rede', 'br-pe-recife-ibura',
            'forum_comunitario', 'verified', '{}', '2026-12-04T00:00:00Z'
         );

         INSERT OR IGNORE INTO territory_indicators (
            territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at
         ) VALUES
            ('br-pe-recife', 'habitantes_por_ct', 2400000000, 'hab/CT', 2024, 'CONANDA/SIPIA', '2026-12-04T00:00:00Z'),
            ('br-pe-recife', 'taxa_mortalidade_infantil', 300000, 'obitos/1000', 2025, 'SIM/DataSUS', '2026-12-04T00:00:00Z'),
            ('br-pe-recife', 'populacao_total', 14889200000, 'hab', 2022, 'IBGE', '2026-12-04T00:00:00Z');

         INSERT OR IGNORE INTO budget_execution_loa (
            territory_id, authority_unit_id, policy_domain_code, fiscal_year, loa_function_code,
            authorized_cents, committed_cents, liquidated_cents, paid_cents, source_name, updated_at
         ) VALUES (
            'br-pe-recife', 'sec-educ-recife', 'educacao', 2025, '12',
            100000000, 90000000, 85000000, 80000000, 'SICONFI', '2026-12-04T00:00:00Z'
         );

         INSERT OR IGNORE INTO mandates (
            id, authority_unit_id, legislative_house_id, holder_name, role_title, party_acronym,
            term_start, status, election_year, term_status, created_at
         ) VALUES
            ('mand-1', 'camara-recife', 'camara-recife', 'Ana Silva', 'Vereadora', 'PSOL', '2025-01-01', 'active', 2024, 'in_office', '2026-12-04T00:00:00Z'),
            ('mand-2', 'camara-recife', 'camara-recife', 'Bruno Costa', 'Vereador', 'PT', '2025-01-01', 'active', 2024, 'in_office', '2026-12-04T00:00:00Z'),
            ('mand-3', 'camara-recife', 'camara-recife', 'Carla Lima', 'Vereadora', 'PDT', '2025-01-01', 'active', 2024, 'in_office', '2026-12-04T00:00:00Z'),
            ('mand-4', 'camara-recife', 'camara-recife', 'Daniel Souza', 'Vereador', 'PSB', '2025-01-01', 'active', 2024, 'in_office', '2026-12-04T00:00:00Z');

         INSERT OR IGNORE INTO mandate_territory_votes (
            mandate_id, territory_id, election_year, nominal_votes, vote_share_ppm, source_name
         ) VALUES
            ('mand-1', 'br-pe-recife', 2024, 15420, 32100, 'TSE Dados Abertos'),
            ('mand-2', 'br-pe-recife', 2024, 12800, 26600, 'TSE Dados Abertos'),
            ('mand-3', 'br-pe-recife', 2024, 9300, 19300, 'TSE Dados Abertos'),
            ('mand-4', 'br-pe-recife', 2024, 4100, 8500, 'TSE Dados Abertos');",
    )
    .expect("seed sql");

    let sig_rec = submit_signal(
        &mut conn,
        &SubmitSignalInput {
            territory_id: String::from("br-pe-recife-ibura"),
            summary: String::from("Falta de merenda e água potável na escola municipal do Ibura."),
            severity: 5,
            reporter_pseudonym_hash: String::from("vault-pack-reporter-1"),
            policy_domain_code: Some(String::from("educacao")),
            demand_nature: String::from("service_or_infrastructure_gap"),
            federative_sphere: Some(String::from("municipal")),
            facility_id: None,
            external_protocol_channel: None,
            external_protocol_code: None,
            location_verification_status: String::from("not_provided"),
            ..Default::default()
        },
        None,
    )
    .expect("submit rec signal");
    corroborate_signal(
        &mut conn,
        &sig_rec.signal_id,
        "community_org",
        "org-corr-1",
        Some("org-ibura-rede"),
        None,
        None,
    )
    .expect("corroborate rec signal");

    let sig_ssa = submit_signal(
        &mut conn,
        &SubmitSignalInput {
            territory_id: String::from("br-ba-salvador"),
            summary: String::from("Demanda educacional em Salvador sem dados TSE ingeridos."),
            severity: 3,
            reporter_pseudonym_hash: String::from("vault-pack-reporter-2"),
            policy_domain_code: Some(String::from("educacao")),
            demand_nature: String::from("service_or_infrastructure_gap"),
            federative_sphere: Some(String::from("municipal")),
            facility_id: None,
            external_protocol_channel: None,
            external_protocol_code: None,
            location_verification_status: String::from("not_provided"),
            ..Default::default()
        },
        None,
    )
    .expect("submit ssa signal");

    (sig_rec.signal_id, sig_ssa.signal_id)
}

#[tokio::test]
async fn temporal_vault_seal_verify_dispatch_legal_packs_and_level1_disclosure() {
    let tmp = std::env::temp_dir().join(format!("capiba_api_vault_packs_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("vault_packs.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    let mut state = AppState::new(
        db_path.clone(),
        static_dir,
        web_dir,
        String::from("vault-packs-salt"),
        "vault-packs-seed",
    )
    .expect("state");
    let op_sk = SigningKey::from_bytes(&[99_u8; 32]);
    let op_pk_hex = hex::encode(op_sk.verifying_key().to_bytes());
    state.operator_public_keys_hex = vec![op_pk_hex.clone()];
    let (sig_rec_id, sig_ssa_id) = seed_territory_and_mandates(&db_path);
    let app = create_router(state);

    // 1. POST /api/vault/seal (ZERO login, strict Ed25519, ZERO PII, CustodyLedger mirror)
    let author_sk = SigningKey::from_bytes(&[33_u8; 32]);
    let author_pk_hex = hex::encode(author_sk.verifying_key().to_bytes());
    let evidence_sha = sha256_hex(b"evidencia-foto-sanitizada-sem-pii-ibura");
    let category = "retaliation_threat_evidence";
    let nonce = "vault-nonce-001";
    let sealing_msg = temporal_vault_sealing_message(
        &evidence_sha,
        Some("br-pe-recife-ibura"),
        category,
        nonce,
    );
    let sig_hex = hex::encode(author_sk.sign(sealing_msg.as_bytes()).to_bytes());

    // Bad signature rejected (401)
    let (st, bad_vault) = send(
        &app,
        Method::POST,
        "/api/vault/seal",
        None,
        Some(json!({
            "evidence_sha256": evidence_sha,
            "territory_id": "br-pe-recife-ibura",
            "category": category,
            "sealing_pubkey_hex": author_pk_hex,
            "sealing_signature_hex": hex::encode([0_u8; 64]),
            "nonce": "vault-nonce-bad"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "bad sig should 401: {bad_vault}");

    // CAP-49-4: future valid_ts (> tx_ts) is rejected with 400 BEFORE consuming nonce
    let future_payload = json!({
        "evidence_sha256": evidence_sha,
        "territory_id": "br-pe-recife-ibura",
        "category": category,
        "sealing_pubkey_hex": author_pk_hex,
        "sealing_signature_hex": sig_hex,
        "nonce": nonce,
        "valid_ts": 4_102_444_800_u64
    });
    let (st, future_res) = send(&app, Method::POST, "/api/vault/seal", None, Some(future_payload)).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "future valid_ts must 400 without consuming nonce: {future_res}");

    // Valid anonymous seal (NO Authorization header!) -> 201 Created
    let valid_payload = json!({
        "evidence_sha256": evidence_sha,
        "territory_id": "br-pe-recife-ibura",
        "category": category,
        "sealing_pubkey_hex": author_pk_hex,
        "sealing_signature_hex": sig_hex,
        "nonce": nonce,
        "valid_ts": 1_700_000_000_u64
    });
    let (st, seal_res) = send(&app, Method::POST, "/api/vault/seal", None, Some(valid_payload.clone())).await;
    assert_eq!(st, StatusCode::CREATED, "vault seal failed: {seal_res}");
    let seal_id = seal_res["seal_id"].as_str().expect("seal_id").to_owned();
    assert_eq!(seal_res["evidence_sha256"], evidence_sha);
    assert!(seal_res["ledger_seq"].as_i64().unwrap() >= 1);
    assert!(seal_res["custody_seq"].as_u64().unwrap() >= 1);
    assert_eq!(seal_res["valid_ts"].as_u64(), Some(1_700_000_000));
    assert!(seal_res["tx_ts"].as_u64().unwrap() >= 1_700_000_000);
    assert!(seal_res["pqc_signature"]["ml_dsa_65_signature_hex"].is_string());

    // Confirm zero PII in receipt JSON
    let receipt_str = seal_res["receipt_json"].as_str().unwrap();
    assert!(!receipt_str.contains("cpf"));
    assert!(!receipt_str.contains("account_id"));

    // Confirm CustodyLedger mirrored receipt digest
    let (st, fed_status) = send(&app, Method::GET, "/api/federation/status", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        fed_status["custody"]["head_seq"].as_u64().unwrap() >= 1,
        "CustodyLedger must mirror vault seal"
    );

    // Nonce replay blocked (401)
    let (st, replay_res) = send(&app, Method::POST, "/api/vault/seal", None, Some(valid_payload)).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "nonce replay must fail: {replay_res}");

    // GET /api/vault/verify/{seal_id}
    let (st, ver_res) = send(&app, Method::GET, &format!("/api/vault/verify/{seal_id}"), None, None).await;
    assert_eq!(st, StatusCode::OK, "vault verify failed: {ver_res}");
    assert_eq!(ver_res["valid"], true);
    assert_eq!(ver_res["receipt_hash_valid"], true);
    assert_eq!(ver_res["pqc_signature_valid"], true);
    assert_eq!(ver_res["ledger_present"], true);
    assert_eq!(ver_res["fields_consistent"], true);
    assert_eq!(ver_res["custody_mirrored"], true);
    assert!(ver_res["externally_anchored"].is_boolean());

    // 2. GET /api/signals/{id}/dispatch-pack: public unauthorized read blocked (403) on suppressed cell;
    //    authorized operator receives full pack (Top-3 legislators + v_struct vs v_op + legal_packs)
    let (st_unauth, _) = send(
        &app,
        Method::GET,
        &format!("/api/signals/{sig_rec_id}/dispatch-pack"),
        None,
        None,
    )
    .await;
    assert_eq!(st_unauth, StatusCode::FORBIDDEN);

    let dp_nonce_1 = "dp-nonce-rec-1";
    let dp_msg_1 = format!("capiba:dispatch-pack:v1|{sig_rec_id}|{dp_nonce_1}");
    let dp_sig_1 = hex::encode(op_sk.sign(dp_msg_1.as_bytes()).to_bytes());
    let (st, pack) = send_with_headers(
        &app,
        Method::GET,
        &format!("/api/signals/{sig_rec_id}/dispatch-pack"),
        None,
        &[
            ("x-capiba-operator-pubkey", &op_pk_hex),
            ("x-capiba-operator-sig", &dp_sig_1),
            ("x-capiba-nonce", dp_nonce_1),
        ],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "dispatch-pack failed: {pack}");
    // Existing keys preserved
    assert_eq!(pack["signal_id"], sig_rec_id);
    assert_eq!(pack["falabr_url"], "https://falabr.cgu.gov.br/");
    assert!(pack["oficio_markdown"].as_str().is_some());
    assert!(pack["payload_sha256"].as_str().is_some());
    assert!(pack["signature_hex"].as_str().is_some());
    // New keys
    assert_eq!(pack["structural_load"]["framing"], "structural_scarcity");
    assert!(pack["structural_load"]["v_struct_ppm"].as_i64().unwrap() > 0);
    assert!(pack["structural_load"]["v_op_ppm"].is_i64());
    let top = pack["top_legislators"].as_array().expect("top_legislators array");
    assert_eq!(top.len(), 3, "should return Top-3 legislators");
    assert_eq!(top[0]["holder_name"], "Ana Silva");
    assert_eq!(top[1]["holder_name"], "Bruno Costa");
    assert_eq!(top[2]["holder_name"], "Carla Lima");

    let lp = &pack["legal_packs"];
    let falabr_md = lp["falabr_lai_markdown"].as_str().expect("falabr_lai_markdown");
    let mp_md = lp["mp_tce_defensoria_markdown"]
        .as_str()
        .expect("mp_tce_defensoria_markdown");
    let acao_md = lp["acao_popular_minuta_markdown"]
        .as_str()
        .expect("acao_popular_minuta_markdown");
    let leg_md = lp["top_legislators_notice_markdown"]
        .as_str()
        .expect("top_legislators_notice_markdown");
    for md in [falabr_md, mp_md, acao_md, leg_md] {
        assert!(md.contains("v_struct"));
        assert!(md.contains("v_op"));
        assert!(md.contains("ed25519+ml-dsa-65"));
        assert!(md.contains("entry_hash"));
    }
    assert!(leg_md.contains("Ana Silva"));
    assert!(leg_md.contains("15420 votos"));

    // Territory with NO TSE votes -> honest pending TSE note (operator authorized for k=1 cell)
    let dp_nonce_2 = "dp-nonce-ssa-2";
    let dp_msg_2 = format!("capiba:dispatch-pack:v1|{sig_ssa_id}|{dp_nonce_2}");
    let dp_sig_2 = hex::encode(op_sk.sign(dp_msg_2.as_bytes()).to_bytes());
    let (st, pack_ssa) = send_with_headers(
        &app,
        Method::GET,
        &format!("/api/signals/{sig_ssa_id}/dispatch-pack"),
        None,
        &[
            ("x-capiba-operator-pubkey", &op_pk_hex),
            ("x-capiba-operator-sig", &dp_sig_2),
            ("x-capiba-nonce", dp_nonce_2),
        ],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "ssa dispatch-pack failed: {pack_ssa}");
    assert_eq!(pack_ssa["top_legislators"].as_array().unwrap().len(), 0);
    assert!(
        pack_ssa["legal_packs"]["top_legislators_notice_markdown"]
            .as_str()
            .unwrap()
            .contains("Dados TSE Pendentes")
    );

    // 3. GET /api/reputation/{entity_type}/{entity_id} -> disclosure_level1 attached
    let (st, rep_rec) = send(
        &app,
        Method::GET,
        "/api/reputation/territory/br-pe-recife",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "reputation failed: {rep_rec}");
    let d1 = &rep_rec["disclosure_level1"];
    // DEC-040(a) / P1-3B1: retrospective census critical_vital_alert triggers InwardAction (non-algedonic), not AlgedonicHalt
    assert_eq!(d1["regime"], "inward_action");
    let cue_unpacked = capiba_stoch::disclosure::Level1Cue::unpack(
        u8::try_from(d1["packed_byte"].as_u64().unwrap()).unwrap(),
    )
    .expect("valid packed_byte");
    assert!(!cue_unpacked.algedonic);
    assert!(d1["regime_label"].as_str().is_some());
    assert_eq!(d1["binding_axis"], "vital");
    assert_eq!(d1["vital_alert"], true);
    assert!(d1["opacity_alert"].is_boolean());
    assert!(d1["codd_coverage_label"].as_str().is_some());
    assert_eq!(d1["structural_framing"], "structural_scarcity");
    assert!(d1["blind_spot_warning"].is_boolean());
    assert_eq!(d1["bits_per_cue"], 8);
    assert_eq!(d1["within_10bps_ceiling"], true);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn evo_b13_pqc_key_rotation_verifies_historical_and_current_checkpoints_and_vault_seals() {
    use capiba_store::pqc::HybridKeypair;
    use std::sync::Arc;

    let tmp = std::env::temp_dir().join(format!(
        "capiba_evo_b13_pqc_rot_{}_{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let db_path = tmp.join("public.db");
    let id_path = tmp.join("identity.db");
    let custody_path = tmp.join("custody.redb");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    capiba_etl::run_offline_fixture(&db_path, &static_dir).expect("offline fixture");

    let mut state = AppState::new_with_paths(
        db_path,
        id_path,
        custody_path,
        static_dir,
        web_dir,
        String::from("evo-b13-salt-0123456789"),
        String::from("evo-b13-pepper-0123456789"),
        "evo-b13-signing-seed-epoch-1",
    )
    .expect("AppState");
    let kp1 = Arc::clone(&state.keypair);
    let fp1 = kp1.public_key_info().key_fingerprint_sha256;

    // 1. Record event + seal_1 under kp1, then close epoch 1 with cp1
    let author_sk = SigningKey::from_bytes(&[0x33; 32]);
    let author_pk_hex = hex::encode(author_sk.verifying_key().to_bytes());
    let ev1_hash = sha256_hex(b"evidence-epoch-1-doc");
    let nonce1 = "nonce-b13-epoch-1";
    let msg1 = temporal_vault_sealing_message(&ev1_hash, Some("br-pe-recife"), "orcamento", nonce1);
    let sig1_hex = hex::encode(author_sk.sign(msg1.as_bytes()).to_bytes());

    let app_v1 = create_router(state.clone());
    let (st1, seal1) = send(
        &app_v1,
        Method::POST,
        "/api/vault/seal",
        None,
        Some(json!({
            "evidence_sha256": ev1_hash,
            "territory_id": "br-pe-recife",
            "category": "orcamento",
            "sealing_pubkey_hex": author_pk_hex,
            "sealing_signature_hex": sig1_hex,
            "nonce": nonce1
        })),
    )
    .await;
    assert_eq!(st1, StatusCode::CREATED, "seal_1 failed: {seal1}");
    let seal1_id = seal1["seal_id"].as_str().expect("seal1_id").to_owned();
    let seal1_seq = seal1["ledger_seq"].as_i64().expect("seal1_seq");

    let cp1 = state
        .oltp
        .create_signed_checkpoint(None, Some(Arc::clone(&kp1)), None)
        .await
        .expect("cp1");
    assert!(seal1_seq <= cp1.seq_end);
    let _ep1 = state
        .oltp
        .register_pqc_key_epoch(
            Arc::clone(&kp1),
            cp1.seq_start,
            Some(cp1.seq_end),
            None,
            Some("Época 1 pré-rotação"),
        )
        .await
        .expect("register epoch 1");

    // 2. Rotate active keypair to kp2 and record epoch 2 -> seal_2 -> cp2
    let kp2 = Arc::new(
        HybridKeypair::from_seed_material("evo-b13-signing-seed-epoch-2").expect("kp2"),
    );
    let rotated_from_seq = cp1.seq_end + 1;
    let _ep2 = state
        .oltp
        .register_pqc_key_epoch(
            Arc::clone(&kp2),
            rotated_from_seq,
            None,
            Some(&fp1),
            Some("Rotação planejada Época 2"),
        )
        .await
        .expect("register epoch 2");
    state.keypair = Arc::clone(&kp2);

    let app_v2 = create_router(state.clone());
    let ev2_hash = sha256_hex(b"evidence-epoch-2-doc");
    let nonce2 = "nonce-b13-epoch-2";
    let msg2 = temporal_vault_sealing_message(&ev2_hash, Some("br-pe-recife"), "saude", nonce2);
    let sig2_hex = hex::encode(author_sk.sign(msg2.as_bytes()).to_bytes());
    let (st2, seal2) = send(
        &app_v2,
        Method::POST,
        "/api/vault/seal",
        None,
        Some(json!({
            "evidence_sha256": ev2_hash,
            "territory_id": "br-pe-recife",
            "category": "saude",
            "sealing_pubkey_hex": author_pk_hex,
            "sealing_signature_hex": sig2_hex,
            "nonce": nonce2
        })),
    )
    .await;
    assert_eq!(st2, StatusCode::CREATED, "seal_2 failed: {seal2}");
    let seal2_id = seal2["seal_id"].as_str().expect("seal2_id").to_owned();

    let _cp2 = state
        .oltp
        .create_signed_checkpoint(None, Some(Arc::clone(&kp2)), None)
        .await
        .expect("cp2");

    // 3. Under kp2, verify BOTH checkpoints via /api/ledger/verify?full=true
    let (st_lv, lv) = send(&app_v2, Method::GET, "/api/ledger/verify?full=true", None, None).await;
    assert_eq!(st_lv, StatusCode::OK, "ledger verify: {lv}");
    assert_eq!(lv["valid"], true, "ledger must be valid across epochs: {lv}");
    assert_eq!(lv["all_checkpoints_valid"], true);
    assert!(lv["checkpoints_verified"].as_u64().unwrap_or(0) >= 2);
    assert!(lv["pqc_key_epochs_count"].as_u64().unwrap_or(0) >= 2);

    // 4. Verify BOTH historical seal_1 (kp1) and current seal_2 (kp2) under active kp2
    let (st_v1, v1) = send(&app_v2, Method::GET, &format!("/api/vault/verify/{seal1_id}"), None, None).await;
    assert_eq!(st_v1, StatusCode::OK, "verify seal_1: {v1}");
    assert_eq!(v1["valid"], true, "historical seal_1 must verify: {v1}");
    assert_eq!(v1["pqc_signature_valid"], true);

    let (st_v2, v2) = send(&app_v2, Method::GET, &format!("/api/vault/verify/{seal2_id}"), None, None).await;
    assert_eq!(st_v2, StatusCode::OK, "verify seal_2: {v2}");
    assert_eq!(v2["valid"], true, "current seal_2 must verify: {v2}");
    assert_eq!(v2["pqc_signature_valid"], true);

    // 5. Seal signed by an unregistered rogue keypair must STILL fail verification
    let rogue_kp = Arc::new(
        HybridKeypair::from_seed_material("evo-b13-rogue-unregistered-seed").expect("rogue"),
    );
    let mut rogue_state = state.clone();
    rogue_state.keypair = rogue_kp;
    let rogue_app = create_router(rogue_state);
    let ev3_hash = sha256_hex(b"evidence-rogue-key");
    let nonce3 = "nonce-b13-rogue";
    let msg3 = temporal_vault_sealing_message(&ev3_hash, Some("br-pe-recife"), "educacao", nonce3);
    let sig3_hex = hex::encode(author_sk.sign(msg3.as_bytes()).to_bytes());
    let (st3, seal3) = send(
        &rogue_app,
        Method::POST,
        "/api/vault/seal",
        None,
        Some(json!({
            "evidence_sha256": ev3_hash,
            "territory_id": "br-pe-recife",
            "category": "educacao",
            "sealing_pubkey_hex": author_pk_hex,
            "sealing_signature_hex": sig3_hex,
            "nonce": nonce3
        })),
    )
    .await;
    assert_eq!(st3, StatusCode::CREATED);
    let seal3_id = seal3["seal_id"].as_str().expect("seal3_id").to_owned();

    let (st_v3, v3) = send(&app_v2, Method::GET, &format!("/api/vault/verify/{seal3_id}"), None, None).await;
    assert_eq!(st_v3, StatusCode::OK);
    assert_eq!(v3["valid"], false, "unregistered key must fail: {v3}");
    assert_eq!(v3["pqc_signature_valid"], false);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn phase1_regions_safe_channel_and_protective_vault_routes() {
    use tower::ServiceExt as _;

    let tmp = std::env::temp_dir().join(format!("capiba_phase1_routes_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let db_path = tmp.join("capiba.db");
    let id_path = tmp.join("identity.db");
    let custody_path = tmp.join("custody.redb");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    capiba_etl::run_offline_fixture(&db_path, &static_dir).expect("offline fixture");

    let state = AppState::new_with_paths(
        db_path,
        id_path,
        custody_path,
        static_dir,
        web_dir,
        String::from("phase1-salt-0123456789"),
        String::from("phase1-pepper-0123456789"),
        "phase1-routes-seed",
    )
    .expect("AppState");

    let sql_db = state.civic_sql_db().expect("civic_sql_db");
    capiba_etl::connectors::ibge::sync_ibge_regional_meshes_db(&sql_db, None, 2025)
        .expect("sync offline ibge_macro_5");

    let app = create_router(state.clone());

    let (st_reg, regions) = send(&app, Method::GET, "/api/regions?mesh_id=ibge_macro_5", None, None).await;
    assert_eq!(st_reg, StatusCode::OK, "GET /api/regions: {regions}");
    let reg_arr = regions.as_array().expect("regions array");
    assert!(reg_arr.iter().any(|r| r["id"] == "ter_reg_macro_ne"));

    // Default metric is saneamento_adequado_pct with automatic year resolution (read-only)
    let (st_def, def_rollup) = send(
        &app,
        Method::GET,
        "/api/regions/ter_reg_macro_ne/rollup?mesh_id=ibge_macro_5",
        None,
        None,
    )
    .await;
    assert_eq!(st_def, StatusCode::OK, "GET default rollup: {def_rollup}");
    assert_eq!(def_rollup["metric_code"], "saneamento_adequado_pct");

    // GET ?recompute=true MUST be strictly read-only: cache-miss returns 404 without writing!
    let (st_recomp_miss, _) = send(
        &app,
        Method::GET,
        "/api/regions/ter_reg_macro_ne/rollup?mesh_id=ibge_macro_5&year=2025&metric=populacao_total&recompute=true",
        None,
        None,
    )
    .await;
    assert_eq!(st_recomp_miss, StatusCode::NOT_FOUND, "GET must never recompute on cache-miss");
    let pop_snaps_count: i64 = sql_db
        .query_opt(
            "SELECT COUNT(*) FROM territory_rollup_snapshots WHERE metric_code = 'populacao_total'",
            &[],
        )
        .unwrap()
        .unwrap()
        .get_i64(0)
        .unwrap();
    assert_eq!(pop_snaps_count, 0, "GET ?recompute=true must write zero rows");

    // Explicitly precompute populacao_total via store job, then read via GET
    capiba_store::regional_repo::recompute_regional_rollups_from_leaves_db(
        &sql_db,
        "ibge_macro_5",
        2025,
        "populacao_total",
        true,
        None,
        Some(0),
    )
    .expect("precompute populacao_total");

    let (st_roll, rollup) = send(
        &app,
        Method::GET,
        "/api/regions/ter_reg_macro_ne/rollup?mesh_id=ibge_macro_5&year=2025&metric=populacao_total",
        None,
        None,
    )
    .await;
    assert_eq!(st_roll, StatusCode::OK, "GET rollup: {rollup}");
    assert_eq!(rollup["territory_id"], "ter_reg_macro_ne");
    assert_eq!(rollup["is_provisional"], true);

    let (st_drill, drill) = send(
        &app,
        Method::GET,
        "/api/regions/ter_reg_macro_ne/drilldown?mesh_id=ibge_macro_5&year=2025&metric=populacao_total",
        None,
        None,
    )
    .await;
    assert_eq!(st_drill, StatusCode::OK, "GET drilldown: {drill}");
    assert!(
        drill["children"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["municipality_id"] == "br-pe-recife")
    );

    // Safe Channel POST + GET with Cache-Control: no-store
    let post_req = Request::builder()
        .method(Method::POST)
        .uri("/api/safe-channel/messages")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({
                "super_bucket": 3,
                "day_epoch": 20_790,
                "box_id": "box_phase1_01",
                "payload_b64": "Y2lwaGVydGV4dF9wYWRkZWRfMTI4X2J5dGVzX3NhZmVfY2hhbm5lbA==",
                "padded_len": 128
            })
            .to_string(),
        ))
        .unwrap();
    let post_resp = app.clone().oneshot(post_req).await.unwrap();
    assert_eq!(post_resp.status(), StatusCode::OK);
    let post_cc = post_resp
        .headers()
        .get(axum::http::header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(post_cc.contains("no-store"));

    let feed_req = Request::builder()
        .method(Method::GET)
        .uri("/api/safe-channel/feed?bucket=3&since_seq=0&limit=16")
        .body(Body::empty())
        .unwrap();
    let feed_resp = app.clone().oneshot(feed_req).await.unwrap();
    assert_eq!(feed_resp.status(), StatusCode::OK);
    let feed_cc = feed_resp
        .headers()
        .get(axum::http::header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(feed_cc.contains("no-store"));
    let feed_pragma = feed_resp
        .headers()
        .get(axum::http::header::PRAGMA)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert_eq!(feed_pragma, "no-cache");
    let feed_bytes = axum::body::to_bytes(feed_resp.into_body(), 1024 * 64)
        .await
        .unwrap();
    let feed_json: Value = serde_json::from_slice(&feed_bytes).unwrap();
    assert_eq!(feed_json["entries"].as_array().unwrap().len(), 1);
    assert!(feed_json["entries"][0].get("box_id").is_none(), "box_id must never be exposed in GET");
    assert!(feed_json["entries"][0].get("created_at").is_none(), "second-precision created_at must not be exposed");
    assert_eq!(feed_json["entries"][0]["bucket_seq"], 1);

    // Protective mode vault seal requires v2 signature, blinds territory_id, and returns seal_salt_hex
    let author_sk = SigningKey::from_bytes(&[0x44; 32]);
    let author_pk_hex = hex::encode(author_sk.verifying_key().to_bytes());
    let ev_hash = sha256_hex(b"evidence-protective-mode");
    let nonce = "nonce-prot-1";
    let v1_msg = temporal_vault_sealing_message(&ev_hash, Some("br-pe-recife"), "retaliacao_ameaca", nonce);
    let v1_sig_hex = hex::encode(author_sk.sign(v1_msg.as_bytes()).to_bytes());
    let (st_v_bad, _) = send(
        &app,
        Method::POST,
        "/api/vault/seal",
        None,
        Some(json!({
            "evidence_sha256": ev_hash,
            "territory_id": "br-pe-recife",
            "category": "retaliacao_ameaca",
            "sealing_pubkey_hex": author_pk_hex,
            "sealing_signature_hex": v1_sig_hex,
            "nonce": nonce,
            "protective_mode": true
        })),
    )
    .await;
    assert_eq!(st_v_bad, StatusCode::UNAUTHORIZED, "v1 signature must be rejected in protective_mode");

    let msg_v2 = temporal_vault_sealing_message_v2(&ev_hash, Some("br-pe-recife"), "retaliacao_ameaca", nonce, true);
    let sig_hex = hex::encode(author_sk.sign(msg_v2.as_bytes()).to_bytes());
    let (st_v, v_resp) = send(
        &app,
        Method::POST,
        "/api/vault/seal",
        None,
        Some(json!({
            "evidence_sha256": ev_hash,
            "territory_id": "br-pe-recife",
            "category": "retaliacao_ameaca",
            "sealing_pubkey_hex": author_pk_hex,
            "sealing_signature_hex": sig_hex,
            "nonce": nonce,
            "protective_mode": true
        })),
    )
    .await;
    assert_eq!(st_v, StatusCode::CREATED, "protective vault seal: {v_resp}");
    assert_eq!(v_resp["blinded"], true);
    assert!(v_resp["territory_id"].is_null());
    assert!(v_resp["territory_commitment"].as_str().is_some());
    assert_eq!(v_resp["seal_salt_hex"].as_str().map(str::len), Some(64));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn p0_sybil_include_anomalies_suppression_and_anatel_mte_coercion_shadow() {
    let tmp = std::env::temp_dir().join(format!(
        "capiba_p0_privacy_coercion_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let db_path = tmp.join("capiba.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    capiba_etl::run_offline_fixture(&db_path, &static_dir).expect("offline fixture");

    let state = AppState::new(
        db_path.clone(),
        static_dir,
        web_dir,
        String::from("p0-privacy-salt"),
        "p0-privacy-seed",
    )
    .expect("AppState");
    let app = create_router(state);

    // 1. Empty connected capital (Recife, >= 5k, anatel=0, mte=0) -> digital_coercion_shadow_flag == false
    let (st_empty, empty_dossier) = send(
        &app,
        Method::GET,
        "/api/territories/br-pe-recife/dossier",
        None,
        None,
    )
    .await;
    assert_eq!(st_empty, StatusCode::OK);
    assert_eq!(
        empty_dossier["digital_coercion_shadow_flag"], false,
        "empty connected capital must NEVER trigger digital_coercion_shadow_flag"
    );

    // 2. Sybil attack with ?include_anomalies=true: 1 corroborated signal + 4 flagged_anomaly -> still k_eligible = 1 < 5
    {
        let mut conn = capiba_store::db::open_connection(&db_path).expect("open db");
        let real_sig = submit_signal(
            &mut conn,
            &SubmitSignalInput {
                territory_id: String::from("br-pe-recife"),
                summary: String::from("Relato real confidencial sobre unidade municipal."),
                severity: 4,
                reporter_pseudonym_hash: String::from("sybil-real-1"),
                policy_domain_code: Some(String::from("saude")),
                demand_nature: String::from("service_or_infrastructure_gap"),
                federative_sphere: Some(String::from("municipal")),
                location_verification_status: String::from("not_provided"),
                ..Default::default()
            },
            None,
        )
        .expect("submit real");
        corroborate_signal(
            &mut conn,
            &real_sig.signal_id,
            "community_org",
            "org-sybil-1",
            Some("org-rpa6-ibura-em-rede"),
            None,
            None,
        )
        .expect("corroborate real");

        for i in 0..4 {
            let bot_sig = submit_signal(
                &mut conn,
                &SubmitSignalInput {
                    territory_id: String::from("br-pe-recife"),
                    summary: format!("Relato bot sybil {i}"),
                    severity: 3,
                    reporter_pseudonym_hash: format!("sybil-bot-{i}"),
                    policy_domain_code: Some(String::from("saude")),
                    demand_nature: String::from("service_or_infrastructure_gap"),
                    federative_sphere: Some(String::from("municipal")),
                    location_verification_status: String::from("not_provided"),
                    ..Default::default()
                },
                None,
            )
            .expect("submit bot");
            conn.execute(
                "UPDATE algedonic_signals SET trust_tier = 'flagged_anomaly' WHERE id = ?1",
                [&bot_sig.signal_id],
            )
            .expect("mark anomaly");
        }
    }

    let (st_sybil, sybil_dossier) = send(
        &app,
        Method::GET,
        "/api/territories/br-pe-recife/dossier?include_anomalies=true",
        None,
        None,
    )
    .await;
    assert_eq!(st_sybil, StatusCode::OK);
    assert_eq!(
        sybil_dossier["small_cell_suppressed"], true,
        "4 flagged_anomaly + 1 corroborated MUST still suppress (k_eligible = 1 < 5)"
    );
    let sybil_str = sybil_dossier["signals"].to_string();
    assert!(!sybil_str.contains("Relato real confidencial"));
    assert!(sybil_str.contains("Relato protegido por sigilo local"));

    // 3. Connect MTE dirty list > 0 on >= 5k city AND reach K >= 5 eligible public signals:
    //    digital_coercion_shadow_flag == true, WITHOUT censoring public K >= 5 signals!
    {
        let mut conn = capiba_store::db::open_connection(&db_path).expect("open db");
        conn.execute(
            "INSERT OR REPLACE INTO territory_indicators (
                territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at
             ) VALUES ('br-pe-recife', 'mte_lista_suja_empregadores_total', 30000, 'empregadores', 2024, 'MTE', '2026-12-08T00:00:00Z')",
            [],
        )
        .expect("insert mte");

        for i in 0..4 {
            let pub_sig = submit_signal(
                &mut conn,
                &SubmitSignalInput {
                    territory_id: String::from("br-pe-recife"),
                    summary: format!("Relato publico consolidado {i} em cidade grande."),
                    severity: 4,
                    reporter_pseudonym_hash: format!("pub-k5-{i}"),
                    policy_domain_code: Some(String::from("saude")),
                    demand_nature: String::from("service_or_infrastructure_gap"),
                    federative_sphere: Some(String::from("municipal")),
                    location_verification_status: String::from("not_provided"),
                    ..Default::default()
                },
                None,
            )
            .expect("submit pub");
            conn.execute(
                "UPDATE algedonic_signals SET trust_tier = 'corroborated' WHERE id = ?1",
                [&pub_sig.signal_id],
            )
            .expect("promote corroborated");
        }
    }

    let (st_k5, k5_dossier) = send(
        &app,
        Method::GET,
        "/api/territories/br-pe-recife/dossier",
        None,
        None,
    )
    .await;
    assert_eq!(st_k5, StatusCode::OK);
    assert_eq!(k5_dossier["digital_coercion_shadow_flag"], true);
    assert_eq!(
        k5_dossier["small_cell_suppressed"], false,
        "mte_lista_suja > 0 must NOT censor public K >= 5 signals in >= 5k city"
    );
    assert!(
        k5_dossier["signals"]
            .to_string()
            .contains("Relato real confidencial"),
        "K >= 5 public signals remain visible when not in protective_mode"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
