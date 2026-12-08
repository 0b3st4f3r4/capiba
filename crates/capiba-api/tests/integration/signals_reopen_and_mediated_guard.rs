#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use capiba_api::harness::build_territory_evidence_bundle;
use capiba_api::{AppState, create_router};
use capiba_core::algedonia::MEDIATED_RATE_LIMIT_MAX_SIGNALS;
use capiba_core::sha256::sha256_hex;
use capiba_etl::run_offline_fixture;
use capiba_store::algedonia_repo::{
    SubmitSignalInput, community_attestation_message, corroborate_signal,
    record_authority_response, submit_signal,
};
use capiba_store::db::open_connection;
use chrono::{Duration, Utc};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use tower::ServiceExt;

async fn send(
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
    let base = 200_000_000 + (seed % 700_000_000);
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
        &[],
        Some(json!({
            "cpf": cpf,
            "password": "senha-signals-guard-123",
            "display_name": name,
            "housing_status": "fixed_residence",
            "cep": "51220-000",
            "address_street": format!("Rua Ibura, {seed}"),
            "address_neighborhood": "Ibura",
            "territory_id": "br-pe-recife-ibura"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "register failed: {reg}");
    reg["access_token"].as_str().unwrap().to_owned()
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
        &[],
        Some(payload),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "mint pass failed: {res}");
    (pk_hex, res["pass"].clone())
}

#[tokio::test]
async fn dec025_dec096_reopen_resolved_writes_reopen_log_and_enforces_cooldown_evidence_quorum() {
    let tmp = std::env::temp_dir().join(format!("capiba_reopen_guard_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("reopen.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    run_offline_fixture(&db_path, &static_dir).expect("fixture");

    let auth_sk = SigningKey::from_bytes(&[31u8; 32]);
    let auth_pk_hex = hex::encode(auth_sk.verifying_key().to_bytes());
    let osc_sk = SigningKey::from_bytes(&[32u8; 32]);
    let osc_pk_hex = hex::encode(osc_sk.verifying_key().to_bytes());
    {
        let conn = open_connection(&db_path).expect("db");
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
        .expect("auth key");
        conn.execute(
            "UPDATE community_orgs SET public_key_pem = ?1 WHERE id = 'org-rpa6-ibura-em-rede'",
            [osc_pk_hex.as_str()],
        )
        .expect("osc key");
    }

    let mut state = AppState::new(
        db_path.clone(),
        static_dir,
        web_dir,
        String::from("reopen-salt"),
        "reopen-seed",
    )
    .expect("state");
    state.security.rate_limit_write_per_min = 400;
    let custody = Arc::clone(&state.custody_ledger);
    let app = create_router(state);

    assert_eq!(
        custody.heads().expect("heads").reopen_total,
        0,
        "REOPEN_LOG must start empty"
    );

    let tok_author = register_ibura_citizen(&app, 10, "Autora Reopen").await;
    let tok_w1 = register_ibura_citizen(&app, 11, "Witness 1").await;
    let tok_w2 = register_ibura_citizen(&app, 12, "Witness 2").await;
    let tok_w3 = register_ibura_citizen(&app, 13, "Witness 3").await;
    let tok_w4 = register_ibura_citizen(&app, 14, "Witness 4").await;

    // 1. Create signal and corroborate via OSC
    let (st, sig) = send(
        &app,
        Method::POST,
        "/api/signals",
        Some(&tok_author),
        &[],
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "facility_id": "fac-cmei-ibura",
            "severity": 4,
            "summary": "Telhado da creche com infiltração severa na sala infantil."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let sig_id = sig["signal_id"].as_str().unwrap().to_owned();

    let (st, _) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/corroborate"),
        Some(&tok_w1),
        &[],
        Some(json!({
            "corroborator_type": "community_org",
            "community_org_id": "org-rpa6-ibura-em-rede"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 2. Authority responds substantively -> response_under_review
    let resp_ev_hash = sha256_hex(b"nota-tecnica-reparo-telhado-1");
    let resp_nonce = "resp-reopen-1";
    let resp_msg = format!("capiba:respond:v1|{sig_id}|sec-educ-recife|{resp_nonce}");
    let resp_sig = hex::encode(auth_sk.sign(resp_msg.as_bytes()).to_bytes());
    let (st, resp_val) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/respond"),
        None,
        &[
            ("x-capiba-pubkey", &auth_pk_hex),
            ("x-capiba-signature", &resp_sig),
            ("x-capiba-nonce", resp_nonce),
        ],
        Some(json!({
            "authority_unit_id": "sec-educ-recife",
            "summary": "Obra de recuperação do telhado concluída com vistoria.",
            "evidence_hash": resp_ev_hash,
            "response_kind": "substantive_response"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "respond failed: {resp_val}");

    // 3. Community confirms resolution -> resolved_confirmed
    let confirm_ev_hash = sha256_hex(b"termo-recebimento-comunitario-1");
    let confirm_sum = "Comunidade confirmou entrega provisória do telhado sem goteiras.";
    let confirm_sha = sha256_hex(confirm_sum.as_bytes());
    let confirm_msg = community_attestation_message(
        &sig_id,
        "confirm_resolution",
        None,
        &confirm_sha,
        Some(&confirm_ev_hash),
    );
    for (idx, tok) in [&tok_w1, &tok_w2, &tok_w3].iter().enumerate() {
        let sk = SigningKey::from_bytes(&[40u8 + idx as u8; 32]);
        let (pk_hex, pass) = mint_scoped_pass(
            &app,
            tok,
            "br-pe-recife-ibura",
            &sk,
            Some(&format!("attest:{sig_id}")),
        )
        .await;
        let att_sig = hex::encode(sk.sign(confirm_msg.as_bytes()).to_bytes());
        let (st, res) = send(
            &app,
            Method::POST,
            &format!("/api/signals/{sig_id}/confirm-resolution"),
            None,
            &[],
            Some(json!({
                "summary": confirm_sum,
                "evidence_hash": confirm_ev_hash,
                "actor_pubkey_hex": pk_hex,
                "actor_signature_hex": att_sig,
                "eligibility_pass": pass,
                "nonce": format!("conf-n-{idx}")
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "confirm {idx} failed: {res}");
    }

    // 4. Guards BEFORE cooldown / with invalid evidence MUST fail and keep REOPEN_LOG at 0
    let reopen_sum = "Chuva revelou nova falha estrutural no telhado após entrega provisória.";
    let reopen_sha = sha256_hex(reopen_sum.as_bytes());
    let reopen_ev_hash = sha256_hex(b"laudo-fotografico-infiltracao-reincidente");

    // 4a. Cooldown active -> 409 Conflict
    let osc_nonce_early = "osc-reopen-early";
    let osc_msg_early = format!(
        "capiba:osc-reopen:v1|{sig_id}|org-rpa6-ibura-em-rede|{osc_nonce_early}"
    );
    let osc_sig_early = hex::encode(osc_sk.sign(osc_msg_early.as_bytes()).to_bytes());
    let (st, early_res) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/reopen"),
        None,
        &[
            ("x-capiba-org-pubkey", &osc_pk_hex),
            ("x-capiba-org-signature", &osc_sig_early),
            ("x-capiba-nonce", osc_nonce_early),
        ],
        Some(json!({
            "community_org_id": "org-rpa6-ibura-em-rede",
            "summary": reopen_sum,
            "evidence_hash": reopen_ev_hash
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "cooldown must reject early reopen: {early_res}");
    assert_eq!(custody.heads().expect("heads").reopen_total, 0);

    // Age confirmation event by 8 days so 7-day cooldown has elapsed
    {
        let conn = open_connection(&db_path).expect("db");
        let past = (Utc::now() - Duration::days(8))
            .format("%Y-%m-%dT%H:%M:%S+00:00")
            .to_string();
        conn.execute(
            "UPDATE authority_events SET created_at = ?1 WHERE signal_id = ?2 AND event_kind = 'community_resolution_confirmed'",
            rusqlite::params![past, sig_id],
        )
        .expect("age confirm event");
        conn.execute(
            "UPDATE algedonic_signals SET updated_at = ?1 WHERE id = ?2",
            rusqlite::params![past, sig_id],
        )
        .expect("age signal");
    }

    // 4b. Reusing previous confirm evidence_hash must fail -> 400 BadRequest
    let osc_nonce_reuse = "osc-reopen-reuse";
    let osc_msg_reuse = format!(
        "capiba:osc-reopen:v1|{sig_id}|org-rpa6-ibura-em-rede|{osc_nonce_reuse}"
    );
    let osc_sig_reuse = hex::encode(osc_sk.sign(osc_msg_reuse.as_bytes()).to_bytes());
    let (st, reuse_res) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/reopen"),
        None,
        &[
            ("x-capiba-org-pubkey", &osc_pk_hex),
            ("x-capiba-org-signature", &osc_sig_reuse),
            ("x-capiba-nonce", osc_nonce_reuse),
        ],
        Some(json!({
            "community_org_id": "org-rpa6-ibura-em-rede",
            "summary": reopen_sum,
            "evidence_hash": confirm_ev_hash
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "reused evidence_hash must fail: {reuse_res}");
    assert_eq!(custody.heads().expect("heads").reopen_total, 0);

    // 4c. Plain citizen impersonating OSC must fail -> 403 Forbidden
    let (st, _) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/reopen"),
        Some(&tok_w1),
        &[],
        Some(json!({
            "community_org_id": "org-rpa6-ibura-em-rede",
            "summary": reopen_sum,
            "evidence_hash": reopen_ev_hash
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(custody.heads().expect("heads").reopen_total, 0);

    // 5. Citizen quorum reopen (witnesses 1 & 2 keep REOPEN_LOG at 0; witness 3 transitions + writes REOPEN_LOG!)
    let reopen_msg = community_attestation_message(
        &sig_id,
        "reopen",
        None,
        &reopen_sha,
        Some(&reopen_ev_hash),
    );
    for (idx, tok) in [&tok_w1, &tok_w2].iter().enumerate() {
        let sk = SigningKey::from_bytes(&[50u8 + idx as u8; 32]);
        let (pk_hex, pass) = mint_scoped_pass(
            &app,
            tok,
            "br-pe-recife-ibura",
            &sk,
            Some(&format!("attest:{sig_id}")),
        )
        .await;
        let att_sig = hex::encode(sk.sign(reopen_msg.as_bytes()).to_bytes());
        let (st, res) = send(
            &app,
            Method::POST,
            &format!("/api/signals/{sig_id}/reopen"),
            None,
            &[],
            Some(json!({
                "summary": reopen_sum,
                "evidence_hash": reopen_ev_hash,
                "actor_pubkey_hex": pk_hex,
                "actor_signature_hex": att_sig,
                "eligibility_pass": pass,
                "nonce": format!("reopen-cit-{idx}")
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "reopen witness {idx} failed: {res}");
        assert_eq!(res["transitioned"], false);
        assert_eq!(custody.heads().expect("heads").reopen_total, 0);
    }

    // 3rd witness with zero escrow MUST fail -> 400 BadRequest and keep REOPEN_LOG at 0
    let w3_sk = SigningKey::from_bytes(&[52u8; 32]);
    let (w3_pk, w3_pass) = mint_scoped_pass(
        &app,
        &tok_w3,
        "br-pe-recife-ibura",
        &w3_sk,
        Some(&format!("attest:{sig_id}")),
    )
    .await;
    let w3_sig = hex::encode(w3_sk.sign(reopen_msg.as_bytes()).to_bytes());
    let (st, zero_esc_res) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/reopen"),
        None,
        &[],
        Some(json!({
            "summary": reopen_sum,
            "evidence_hash": reopen_ev_hash,
            "escrow_deposit": 0,
            "actor_pubkey_hex": w3_pk,
            "actor_signature_hex": w3_sig,
            "eligibility_pass": w3_pass,
            "nonce": "reopen-cit-zero-escrow"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "zero escrow must fail: {zero_esc_res}");
    assert_eq!(custody.heads().expect("heads").reopen_total, 0);

    // 3rd witness (different citizen w4) with valid escrow completes quorum & writes REOPEN_LOG
    let w4_sk = SigningKey::from_bytes(&[53u8; 32]);
    let (w4_pk, w4_pass) = mint_scoped_pass(
        &app,
        &tok_w4,
        "br-pe-recife-ibura",
        &w4_sk,
        Some(&format!("attest:{sig_id}")),
    )
    .await;
    let w4_sig = hex::encode(w4_sk.sign(reopen_msg.as_bytes()).to_bytes());
    let (st, reopen_ok) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/reopen"),
        None,
        &[],
        Some(json!({
            "summary": reopen_sum,
            "evidence_hash": reopen_ev_hash,
            "actor_pubkey_hex": w4_pk,
            "actor_signature_hex": w4_sig,
            "eligibility_pass": w4_pass,
            "nonce": "reopen-cit-final"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "final reopen failed: {reopen_ok}");
    assert_eq!(reopen_ok["transitioned"], true);
    assert_eq!(reopen_ok["new_trust_tier"], "reopened");
    assert!(
        reopen_ok["reopen_log_seq"].as_u64().unwrap_or(0) >= 1,
        "reopen response must report REOPEN_LOG seq >= 1: {reopen_ok}"
    );

    // OBJECTIVE ACCEPTANCE CRITERION (DEC-096): FAILS if REOPEN_LOG stays at 0 after reopening
    let heads_after = custody.heads().expect("heads after reopen");
    assert!(
        heads_after.reopen_total >= 1,
        "REOPEN_LOG must NOT stay at 0 after attested reopening"
    );
    let log_rec = custody
        .read_reopen(heads_after.reopen_total)
        .expect("HMAC-verified REOPEN_LOG record");
    assert!(String::from_utf8_lossy(&log_rec.rationale).contains(&sig_id));

    let (st, det) = send(
        &app,
        Method::GET,
        &format!("/api/signals/{sig_id}"),
        None,
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(det["trust_tier"], "reopened");
    assert!(
        det["events"].as_array().unwrap().is_empty(),
        "sub-municipal neighborhood detail events must be redacted publicly"
    );
    let pub_conn = open_connection(&db_path).expect("reopen pub db");
    let reopen_evt_count: i64 = pub_conn
        .query_row(
            "SELECT COUNT(*) FROM authority_events WHERE signal_id = ?1 AND event_kind = 'signal_reopened'",
            [&sig_id],
            |r| r.get(0),
        )
        .expect("query signal_reopened");
    assert!(reopen_evt_count >= 1, "authority_events must record signal_reopened");

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn dec033_dec096_mediated_institutional_anti_collusion_rate_limit_and_eca_guard() {
    let tmp = std::env::temp_dir().join(format!("capiba_mediated_guard_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("mediated.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    run_offline_fixture(&db_path, &static_dir).expect("fixture");

    let suas_sk = SigningKey::from_bytes(&[61u8; 32]);
    let suas_pk_hex = hex::encode(suas_sk.verifying_key().to_bytes());
    let ct_sk = SigningKey::from_bytes(&[62u8; 32]);
    let ct_pk_hex = hex::encode(ct_sk.verifying_key().to_bytes());
    let osc_sk = SigningKey::from_bytes(&[63u8; 32]);
    let osc_pk_hex = hex::encode(osc_sk.verifying_key().to_bytes());
    let olinda_ct_sk = SigningKey::from_bytes(&[64u8; 32]);
    let olinda_ct_pk_hex = hex::encode(olinda_ct_sk.verifying_key().to_bytes());

    {
        let conn = open_connection(&db_path).expect("db");
        conn.execute(
            "INSERT INTO community_orgs (id, name, territory_id, org_type, verification_status, public_key_pem, contact_public_json, created_at)
             VALUES ('suas-recife-cras', 'CRAS / SUAS Recife Central', 'br-pe-recife', 'suas', 'verified', ?1, '{}', '2026-01-01T00:00:00+00:00')",
            [suas_pk_hex.as_str()],
        )
        .expect("insert suas org");
        conn.execute(
            "INSERT INTO authority_units (id, parent_unit_id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, sla_days, official_channels_json, active, created_at)
             VALUES ('ct-recife-conselho', NULL, 'Conselho Tutelar Recife', 'participatory_council', 'tutelary_council', 'municipal', 1, 5, ?1, 1, '2026-01-01T00:00:00+00:00')",
            [json!({ "ed25519_pubkey_hex": ct_pk_hex }).to_string()],
        )
        .expect("insert ct unit");
        conn.execute(
            "INSERT INTO authority_territories (authority_unit_id, territory_id) VALUES ('ct-recife-conselho', 'br-pe-recife')",
            [],
        )
        .expect("link ct territory");
        conn.execute(
            "INSERT OR IGNORE INTO territories (id, parent_id, level, name, ibge_code, metadata_json, created_at)
             VALUES ('br-pe-olinda', NULL, 'municipality', 'Olinda', '2609600', '{\"uf\":\"PE\"}', '2026-01-01T00:00:00+00:00')",
            [],
        )
        .expect("insert olinda territory");
        conn.execute(
            "INSERT INTO community_orgs (id, name, territory_id, org_type, verification_status, public_key_pem, contact_public_json, created_at)
             VALUES ('ct-olinda-conselho', 'Conselho Tutelar Olinda', 'br-pe-olinda', 'conselho_tutelar', 'verified', ?1, '{}', '2026-01-01T00:00:00+00:00')",
            [olinda_ct_pk_hex.as_str()],
        )
        .expect("insert olinda ct");
        conn.execute(
            "UPDATE community_orgs SET public_key_pem = ?1 WHERE id = 'org-rpa6-ibura-em-rede'",
            [osc_pk_hex.as_str()],
        )
        .expect("set osc key");
    }

    let mut state = AppState::new(
        db_path.clone(),
        static_dir,
        web_dir,
        String::from("mediated-salt"),
        "mediated-seed",
    )
    .expect("state");
    state.security.rate_limit_write_per_min = 400;
    let oltp = Arc::clone(&state.oltp);
    let custody = Arc::clone(&state.custody_ledger);
    let app = create_router(state);

    let tok_cit = register_ibura_citizen(&app, 20, "Cidadão Corroborador").await;

    // 1. ECA/LGPD guard blocks individual child-abuse / PII text even via mediated institutional channel
    let eca_sum = "Relato de abuso infantil e trabalho infantil contra menor na rua.";
    let eca_nonce = "med-eca-1";
    let eca_msg = format!(
        "capiba:mediated-signal:v1|br-pe-recife-ibura|suas-recife-cras|{eca_nonce}|{}",
        sha256_hex(eca_sum.as_bytes())
    );
    let eca_sig = hex::encode(suas_sk.sign(eca_msg.as_bytes()).to_bytes());
    let (st, eca_res) = send(
        &app,
        Method::POST,
        "/api/signals",
        None,
        &[
            ("x-capiba-org-pubkey", &suas_pk_hex),
            ("x-capiba-org-signature", &eca_sig),
            ("x-capiba-nonce", eca_nonce),
        ],
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "policy_domain_code": "infancia_juventude",
            "severity": 5,
            "summary": eca_sum,
            "mediated_entity_id": "suas-recife-cras"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "ECA must block: {eca_res}");
    assert_eq!(eca_res["requires_official_redirect"], true);

    // 2. Spoofing mediated_entity_kind ("osc" for a "suas" entity) is forbidden
    let valid_sum = "Unidade de acolhimento infantil sem água potável e sem equipe técnica há 48h.";
    let spoof_nonce = "med-spoof-1";
    let spoof_msg = format!(
        "capiba:mediated-signal:v1|br-pe-recife-ibura|suas-recife-cras|{spoof_nonce}|{}",
        sha256_hex(valid_sum.as_bytes())
    );
    let spoof_sig = hex::encode(suas_sk.sign(spoof_msg.as_bytes()).to_bytes());
    let (st, _) = send(
        &app,
        Method::POST,
        "/api/signals",
        None,
        &[
            ("x-capiba-org-pubkey", &suas_pk_hex),
            ("x-capiba-org-signature", &spoof_sig),
            ("x-capiba-nonce", spoof_nonce),
        ],
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "policy_domain_code": "infancia_juventude",
            "severity": 5,
            "summary": valid_sum,
            "mediated_entity_id": "suas-recife-cras",
            "mediated_entity_kind": "osc"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 3. Valid mediated_institutional intake by SUAS Recife -> trust_tier == "mediated_institutional"
    let med_nonce = "med-ok-1";
    let med_msg = format!(
        "capiba:mediated-signal:v1|br-pe-recife-ibura|suas-recife-cras|{med_nonce}|{}",
        sha256_hex(valid_sum.as_bytes())
    );
    let med_sig = hex::encode(suas_sk.sign(med_msg.as_bytes()).to_bytes());
    let (st, med_res) = send(
        &app,
        Method::POST,
        "/api/signals",
        None,
        &[
            ("x-capiba-org-pubkey", &suas_pk_hex),
            ("x-capiba-org-signature", &med_sig),
            ("x-capiba-nonce", med_nonce),
        ],
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "policy_domain_code": "infancia_juventude",
            "severity": 5,
            "summary": valid_sum,
            "mediated_entity_id": "suas-recife-cras",
            "mediated_entity_kind": "suas"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "mediated intake failed: {med_res}");
    assert_eq!(med_res["trust_tier"], "mediated_institutional");
    let med_sig_id = med_res["signal_id"].as_str().unwrap().to_owned();
    assert!(
        custody.heads().expect("custody heads").control_active_seq >= 1,
        "mediated intake must mirror immutable digest to CustodyLedger"
    );

    // Replay of same nonce must fail -> 401
    let (st, _) = send(
        &app,
        Method::POST,
        "/api/signals",
        None,
        &[
            ("x-capiba-org-pubkey", &suas_pk_hex),
            ("x-capiba-org-signature", &med_sig),
            ("x-capiba-nonce", med_nonce),
        ],
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "policy_domain_code": "infancia_juventude",
            "severity": 5,
            "summary": valid_sum,
            "mediated_entity_id": "suas-recife-cras"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Cross-municipality Conselho Tutelar (Olinda) cannot corroborate Recife signal -> 403
    let olinda_nonce = "olinda-corr-1";
    let olinda_msg = format!(
        "capiba:corroborate-mediated:v1|{med_sig_id}|ct-olinda-conselho|{olinda_nonce}"
    );
    let olinda_sig = hex::encode(olinda_ct_sk.sign(olinda_msg.as_bytes()).to_bytes());
    let (st, _) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{med_sig_id}/corroborate"),
        None,
        &[
            ("x-capiba-org-pubkey", &olinda_ct_pk_hex),
            ("x-capiba-org-signature", &olinda_sig),
            ("x-capiba-nonce", olinda_nonce),
        ],
        Some(json!({
            "corroborator_type": "mediated_institutional",
            "mediated_entity_id": "ct-olinda-conselho"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 4. ANTI-COLLUSION TEST (DEC-033 + DEC-096):
    //    Conselho Tutelar of the SAME municipality (Recife) corroborates the SUAS Recife signal.
    //    They MUST NOT count as 2 independent sources and MUST NOT trigger AlgedonicHalt!
    let ct_nonce = "ct-recife-corr-1";
    let ct_msg = format!(
        "capiba:corroborate-mediated:v1|{med_sig_id}|ct-recife-conselho|{ct_nonce}"
    );
    let ct_sig = hex::encode(ct_sk.sign(ct_msg.as_bytes()).to_bytes());
    let (st, ct_corr_res) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{med_sig_id}/corroborate"),
        None,
        &[
            ("x-capiba-org-pubkey", &ct_pk_hex),
            ("x-capiba-org-signature", &ct_sig),
            ("x-capiba-nonce", ct_nonce),
        ],
        Some(json!({
            "corroborator_type": "mediated_institutional",
            "mediated_entity_id": "ct-recife-conselho"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "CT corroborate failed: {ct_corr_res}");
    assert_eq!(
        ct_corr_res["trust_tier"], "mediated_institutional",
        "same-municipality SUAS + Conselho Tutelar must NOT promote beyond mediated_institutional without citizen/external corroboration: {ct_corr_res}"
    );

    // Escalate / AlgedonicHalt MUST be blocked (409) without citizen/external corroboration
    let (st, halt_blocked) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{med_sig_id}/escalate"),
        Some(&tok_cit),
        &[],
        Some(json!({ "summary": "Tentativa de AlgedonicHalt apenas com SUAS + Conselho Tutelar locais." })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "same-municipality SUAS + CT must NOT trigger AlgedonicHalt: {halt_blocked}"
    );

    // Survival clock & EvidenceBundle MUST NOT fire AlgedonicHalt from uncorroborated SUAS+CT collusion
    let sc_inputs_before = oltp
        .get_survival_clock_inputs(Some("br-pe-recife"))
        .await
        .expect("survival inputs");
    assert!(
        sc_inputs_before.open_signals.is_empty(),
        "uncorroborated SUAS+CT mediated signal must NOT enter survival_clock open_signals: {:?}",
        sc_inputs_before.open_signals
    );
    let bundle_before = build_territory_evidence_bundle(
        oltp.as_ref(),
        Some("br-pe-recife"),
        None,
        None,
        None,
    )
    .await
    .expect("bundle before");
    assert!(
        !bundle_before.vital_halt_triggered && !bundle_before.survival_clock.halt_triggered,
        "uncorroborated SUAS+CT collusion must NOT trigger AlgedonicHalt in survival clock"
    );

    // 5. Independent citizen corroboration (/me-too) unblocks promotion -> alert_ready + AlgedonicHalt!
    let (st, cit_corr_res) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{med_sig_id}/me-too"),
        Some(&tok_cit),
        &[],
        Some(json!({ "note": "Moradores confirmam falta de água na unidade infantil." })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "citizen me-too failed: {cit_corr_res}");
    assert_eq!(cit_corr_res["trust_tier"], "alert_ready");

    let (st, esc_ok) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{med_sig_id}/escalate"),
        Some(&tok_cit),
        &[],
        Some(json!({ "summary": "Parada vital após corroboração cidadã independente." })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "escalate after citizen corroboration failed: {esc_ok}");
    assert_eq!(esc_ok["payload"]["vital_halt"], true);

    // 6. Per-entity rate limit on mediated_institutional intake (max 5 in 60 min -> 6th returns 429)
    //    (We already created 1 valid signal above; create 4 more to hit 5, then 6th fails with 429.)
    for idx in 2..=MEDIATED_RATE_LIMIT_MAX_SIGNALS {
        let n = format!("med-rl-{idx}");
        let s = format!("Falta de insumos básicos de atendimento comunitário lote #{idx}.");
        let m = format!(
            "capiba:mediated-signal:v1|br-pe-recife-ibura|suas-recife-cras|{n}|{}",
            sha256_hex(s.as_bytes())
        );
        let sg = hex::encode(suas_sk.sign(m.as_bytes()).to_bytes());
        let (st_i, res_i) = send(
            &app,
            Method::POST,
            "/api/signals",
            None,
            &[
                ("x-capiba-org-pubkey", &suas_pk_hex),
                ("x-capiba-org-signature", &sg),
                ("x-capiba-nonce", &n),
            ],
            Some(json!({
                "territory_id": "br-pe-recife-ibura",
                "policy_domain_code": "assistencia_social",
                "severity": 3,
                "summary": s,
                "mediated_entity_id": "suas-recife-cras"
            })),
        )
        .await;
        assert_eq!(st_i, StatusCode::CREATED, "rate limit slot {idx} failed: {res_i}");
    }

    let n_over = "med-rl-over";
    let s_over = "Sexto relato na mesma hora deve atingir rate-limit por entidade.";
    let m_over = format!(
        "capiba:mediated-signal:v1|br-pe-recife-ibura|suas-recife-cras|{n_over}|{}",
        sha256_hex(s_over.as_bytes())
    );
    let sg_over = hex::encode(suas_sk.sign(m_over.as_bytes()).to_bytes());
    let (st_over, res_over) = send(
        &app,
        Method::POST,
        "/api/signals",
        None,
        &[
            ("x-capiba-org-pubkey", &suas_pk_hex),
            ("x-capiba-org-signature", &sg_over),
            ("x-capiba-nonce", n_over),
        ],
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "policy_domain_code": "assistencia_social",
            "severity": 3,
            "summary": s_over,
            "mediated_entity_id": "suas-recife-cras"
        })),
    )
    .await;
    assert_eq!(
        st_over,
        StatusCode::TOO_MANY_REQUESTS,
        "6th mediated signal must hit 429 rate limit: {res_over}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn dec048_retraction_response_review_sla_exit_and_verified_by_authority_repo_guard() {
    let tmp = std::env::temp_dir().join(format!("capiba_dec048_sig_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("dec048.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    run_offline_fixture(&db_path, &static_dir).expect("fixture");

    let auth_sk = SigningKey::from_bytes(&[81u8; 32]);
    let auth_pk_hex = hex::encode(auth_sk.verifying_key().to_bytes());
    {
        let conn = open_connection(&db_path).expect("db");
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
        .expect("auth key");
    }

    let mut state = AppState::new(
        db_path.clone(),
        static_dir,
        web_dir,
        String::from("dec048-salt"),
        "dec048-seed",
    )
    .expect("state");
    state.security.rate_limit_write_per_min = 400;
    let oltp = Arc::clone(&state.oltp);
    let app = create_router(state);

    let tok_a = register_ibura_citizen(&app, 30, "Autor Retract").await;
    let tok_b = register_ibura_citizen(&app, 31, "Outro Cidadão").await;

    // 1. Author retracts an uncorroborated signal -> terminal "retracted" + append-only event
    let (st, s1) = send(
        &app,
        Method::POST,
        "/api/signals",
        Some(&tok_a),
        &[],
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "facility_id": "fac-cmei-ibura",
            "severity": 3,
            "summary": "Portão da creche estava aberto mas equipe informou que era manutenção."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let s1_id = s1["signal_id"].as_str().unwrap().to_owned();

    // Non-author cannot retract -> 403
    let (st, _) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{s1_id}/retract"),
        Some(&tok_b),
        &[],
        Some(json!({ "summary": "Terceiro tentando retratar sinal alheio." })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, ret1) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{s1_id}/retract"),
        Some(&tok_a),
        &[],
        Some(json!({ "summary": "Retratação voluntária: portão já estava em manutenção agendada." })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "author retract failed: {ret1}");
    assert_eq!(ret1["new_trust_tier"], "retracted");
    assert_eq!(ret1["retracted_to_terminal"], true);

    // Corroborating a retracted signal fails -> 409
    let (st, _) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{s1_id}/me-too"),
        Some(&tok_b),
        &[],
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // 2. Author retraction on a community-corroborated signal appends event WITHOUT silencing community signal
    let (st, s2) = send(
        &app,
        Method::POST,
        "/api/signals",
        Some(&tok_a),
        &[],
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "facility_id": "fac-cmei-ibura",
            "severity": 3,
            "summary": "Falta merenda escolar e ventilação adequada no CMEI Ibura."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let s2_id = s2["signal_id"].as_str().unwrap().to_owned();

    let (st, _) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{s2_id}/corroborate"),
        Some(&tok_b),
        &[],
        Some(json!({
            "corroborator_type": "community_org",
            "community_org_id": "org-rpa6-ibura-em-rede"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, ret2) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{s2_id}/retract"),
        Some(&tok_a),
        &[],
        Some(json!({ "summary": "Autor individual pediu retirada do relato após pressão." })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ret2["retracted_to_terminal"], false);
    assert_eq!(ret2["new_trust_tier"], "alert_ready");

    // 3. response_under_review SLA exit + sweep
    let ev_h = sha256_hex(b"oficio-educacao-review-sla");
    let r_nonce = "resp-sla-1";
    let r_msg = format!("capiba:respond:v1|{s2_id}|sec-educ-recife|{r_nonce}");
    let r_sig = hex::encode(auth_sk.sign(r_msg.as_bytes()).to_bytes());
    let (st, _) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{s2_id}/respond"),
        None,
        &[
            ("x-capiba-pubkey", &auth_pk_hex),
            ("x-capiba-signature", &r_sig),
            ("x-capiba-nonce", r_nonce),
        ],
        Some(json!({
            "authority_unit_id": "sec-educ-recife",
            "summary": "Fornecimento de merenda normalizado conforme guia.",
            "evidence_hash": ev_h
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let sweep_before = oltp
        .sweep_overdue_response_reviews(Some("br-pe-recife"), 50, None)
        .await
        .expect("sweep before");
    assert_eq!(sweep_before.swept_count, 0);

    // Expire review SLA
    {
        let conn = open_connection(&db_path).expect("db");
        let expired = (Utc::now() - Duration::days(2))
            .format("%Y-%m-%dT%H:%M:%S+00:00")
            .to_string();
        conn.execute(
            "UPDATE algedonic_signals SET sla_due_at = ?1 WHERE id = ?2",
            rusqlite::params![expired, s2_id],
        )
        .expect("expire review sla");
    }

    let sweep_after = oltp
        .sweep_overdue_response_reviews(Some("br-pe-recife"), 50, None)
        .await
        .expect("sweep after");
    assert_eq!(sweep_after.swept_count, 1);
    assert_eq!(sweep_after.escalated_signal_ids, vec![s2_id.clone()]);

    // 4. Repository guard for verified_by_authority: unlinked authority cannot forge verified_by_authority = true
    {
        let mut conn = open_connection(&db_path).expect("db");
        let sig_guard = submit_signal(
            &mut conn,
            &SubmitSignalInput {
                territory_id: String::from("br-pe-recife-ibura"),
                summary: String::from("Falta de material escolar básico na escola do Ibura."),
                severity: 3,
                reporter_pseudonym_hash: String::from("repo-guard-reporter"),
                policy_domain_code: Some(String::from("educacao")),
                demand_nature: String::from("service_or_infrastructure_gap"),
                federative_sphere: Some(String::from("municipal")),
                location_verification_status: String::from("not_provided"),
                ..Default::default()
            },
            None,
        )
        .expect("submit guard signal");
        corroborate_signal(
            &mut conn,
            &sig_guard.signal_id,
            "community_org",
            "repo-guard-org-hash",
            Some("org-rpa6-ibura-em-rede"),
            None,
            None,
        )
        .expect("corroborate guard signal");

        conn.execute(
            "INSERT INTO authority_units (id, parent_unit_id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, sla_days, official_channels_json, active, created_at)
             VALUES ('auth-unlinked-guard', NULL, 'Órgão Sem Vínculo', 'executive', 'secretariat_or_ministry', 'municipal', 1, 7, '{}', 1, '2026-01-01T00:00:00+00:00')",
            [],
        )
        .expect("insert unlinked authority");

        // Unlinked authority MUST fail when verified_by_authority = true
        let err = record_authority_response(
            &mut conn,
            &sig_guard.signal_id,
            "auth-unlinked-guard",
            "Autoridade não vinculada tentando responder como verificada.",
            None,
            true,
        )
        .expect_err("unlinked authority verified_by_authority=true must be rejected");
        assert!(
            err.to_string().contains("não está vinculada"),
            "unexpected error: {err}"
        );
    }

    let _ = std::fs::remove_dir_all(&tmp);
}
