#![forbid(unsafe_code)]

use std::path::PathBuf;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use capiba_api::{AppState, create_router};
use capiba_core::sha256::sha256_hex;
use capiba_etl::run_offline_fixture;
use capiba_store::algedonia_repo::community_attestation_message;
use capiba_store::capital_repo::s3star_audit_message;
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

async fn mint_pass(
    app: &Router,
    token: &str,
    territory_id: &str,
    sk: &SigningKey,
) -> (String, Value) {
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let (st, res) = send(
        app,
        Method::POST,
        "/api/auth/eligibility-pass",
        Some(token),
        Some(json!({
            "territory_id": territory_id,
            "ephemeral_pubkey_hex": pk_hex
        })),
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

    let state = AppState::new(
        db_path.clone(),
        static_dir,
        web_dir,
        String::from("quorum-salt"),
        "quorum-seed",
    )
    .expect("state");
    let app = create_router(state);

    // 1. Register citizen in Ibura and mint 5 independent ephemeral witness keys
    let (st, reg) = send(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        Some(json!({
            "cpf": "52998224725",
            "password": "senha-quorum-123",
            "display_name": "Moradora Ibura",
            "housing_status": "fixed_residence",
            "cep": "51220-000",
            "address_street": "Rua Ibura, 99",
            "address_neighborhood": "Ibura",
            "territory_id": "br-pe-recife-ibura"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let tok = reg["access_token"].as_str().unwrap().to_owned();

    let author_sk = SigningKey::from_bytes(&[10u8; 32]);
    let w1_sk = SigningKey::from_bytes(&[11u8; 32]);
    let w2_sk = SigningKey::from_bytes(&[12u8; 32]);
    let w3_sk = SigningKey::from_bytes(&[13u8; 32]);
    let equiv_sk = SigningKey::from_bytes(&[14u8; 32]);
    let c1_sk = SigningKey::from_bytes(&[15u8; 32]);
    let c2_sk = SigningKey::from_bytes(&[16u8; 32]);
    let c3_sk = SigningKey::from_bytes(&[17u8; 32]);

    let (_, author_pass) = mint_pass(&app, &tok, "br-pe-recife-ibura", &author_sk).await;
    let (w1_pk, w1_pass) = mint_pass(&app, &tok, "br-pe-recife-ibura", &w1_sk).await;
    let (w2_pk, w2_pass) = mint_pass(&app, &tok, "br-pe-recife-ibura", &w2_sk).await;
    let (w3_pk, w3_pass) = mint_pass(&app, &tok, "br-pe-recife-ibura", &w3_sk).await;
    let (eq_pk, eq_pass) = mint_pass(&app, &tok, "br-pe-recife-ibura", &equiv_sk).await;
    let (c1_pk, c1_pass) = mint_pass(&app, &tok, "br-pe-recife-ibura", &c1_sk).await;
    let (c2_pk, c2_pass) = mint_pass(&app, &tok, "br-pe-recife-ibura", &c2_sk).await;
    let (c3_pk, c3_pass) = mint_pass(&app, &tok, "br-pe-recife-ibura", &c3_sk).await;

    // 2. Author submits signal with ephemeral pass, then 3 witnesses corroborate with me-too
    //    (achieving citizen corroboration quorum >= 3 -> alert_ready WITHOUT any OSC!)
    let sig_summary = "Telhado da cozinha do CMEI Ibura com goteiras graves.";
    let sig_nonce = "sig-q-1";
    let sig_msg = format!(
        "capiba:signal:v1|br-pe-recife-ibura|{sig_nonce}|{}",
        sha256_hex(sig_summary.as_bytes())
    );
    let sig_sig = hex::encode(author_sk.sign(sig_msg.as_bytes()).to_bytes());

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

    for (idx, (sk, pass)) in [(&w1_sk, &w1_pass), (&w2_sk, &w2_pass), (&w3_sk, &w3_pass)]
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
        if idx == 2 {
            assert_eq!(mt_res["trust_tier"], "alert_ready");
        }
    }

    // 3. Authority responds (via citizen transcription with verified .gov.br protocol)
    let (st, _) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/respond"),
        Some(&tok),
        Some(json!({
            "authority_unit_id": "sec-educ-recife",
            "summary": "Manutenção programada para esta semana.",
            "official_protocol_ref": "FALABR-2026-8801",
            "official_protocol_url": "https://falabr.cgu.gov.br/"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 4. Author self-attestation on contest MUST be excluded (409)
    let contest_sum = "Equipe não apareceu e goteiras continuam.";
    let contest_sha = sha256_hex(contest_sum.as_bytes());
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
            "eligibility_pass": author_pass,
            "nonce": "self-contest-1"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "self-attestation must fail: {self_err}");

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
            "eligibility_pass": eq_pass,
            "nonce": "eq-nonce-1"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "eq1 failed: {eq_r1}");
    assert_eq!(eq_r1["transitioned"], false);

    let eq_sig_2 = hex::encode(equiv_sk.sign(contest_msg.as_bytes()).to_bytes());
    let (st, eq_r2) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/contest"),
        None,
        Some(json!({
            "contested_authority_id": "sec-educ-recife",
            "summary": contest_sum,
            "evidence_hash": "ev-sha-001",
            "actor_pubkey_hex": eq_pk,
            "actor_signature_hex": eq_sig_2,
            "eligibility_pass": eq_pass,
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
        ((&w1_sk, &w1_pk), &w1_pass),
        ((&w2_sk, &w2_pk), &w2_pass),
        ((&w3_sk, &w3_pk), &w3_pass),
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
        if idx < 2 {
            assert_eq!(res["transitioned"], false);
        } else {
            assert_eq!(res["transitioned"], true);
            assert_eq!(res["new_trust_tier"], "escalated");
            let payload_str = res["ledger_entry"]["payload_json"].as_str().unwrap();
            assert!(payload_str.contains("\"delta_status_zero\":true"));
        }
    }

    // 7. New response -> 3 citizen witnesses confirm resolution -> resolved_confirmed with delta_status_zero=true
    let (st, _) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/respond"),
        Some(&tok),
        Some(json!({
            "authority_unit_id": "sec-educ-recife",
            "summary": "Telhado efetivamente reparado após contestação.",
            "official_protocol_ref": "FALABR-2026-8802",
            "official_protocol_url": "https://falabr.cgu.gov.br/"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let ok_sum = "Confirmado em campo: telhado consertado sem goteiras.";
    let ok_msg = community_attestation_message(
        &sig_id,
        "confirm_resolution",
        None,
        &sha256_hex(ok_sum.as_bytes()),
        Some("ev-sha-ok"),
    );
    for (idx, ((sk, pk), pass)) in [
        ((&c1_sk, &c1_pk), &c1_pass),
        ((&c2_sk, &c2_pk), &c2_pass),
        ((&c3_sk, &c3_pk), &c3_pass),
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

    // 8. Citizen-quorum S3* field audit (community_org_id: null) with 3 signed witnesses
    //    on >=80%-paid contract creates EquivocationCertificate exposed in /api/capital/equivocations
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
    let witnesses: Vec<Value> = [&w1_sk, &w2_sk, &w3_sk]
        .iter()
        .map(|sk| {
            json!({
                "actor_pubkey_hex": hex::encode(sk.verifying_key().to_bytes()),
                "actor_signature_hex": hex::encode(sk.sign(s3_msg.as_bytes()).to_bytes())
            })
        })
        .collect();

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
            "actor_pubkey_hex": w1_pk,
            "actor_signature_hex": witnesses[0]["actor_signature_hex"],
            "quorum_witnesses": witnesses,
            "eligibility_pass": w1_pass,
            "nonce": "s3star-quorum-1"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "citizen s3* failed: {s3_res}");
    assert_eq!(s3_res["payload"]["quorum_count"], 3);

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
async fn incremental_citizen_s3star_quorum_seals_at_three_witnesses() {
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

    let (st, reg) = send(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        Some(json!({
            "cpf": "52998224725",
            "password": "senha-s3star-123",
            "display_name": "Fiscalizadora Ibura",
            "housing_status": "fixed_residence",
            "cep": "51220-000",
            "address_street": "Rua Ibura, 101",
            "address_neighborhood": "Ibura",
            "territory_id": "br-pe-recife-ibura"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "register failed: {reg}");
    let tok = reg["access_token"].as_str().unwrap().to_owned();

    let w1_sk = SigningKey::from_bytes(&[21u8; 32]);
    let w2_sk = SigningKey::from_bytes(&[22u8; 32]);
    let w3_sk = SigningKey::from_bytes(&[23u8; 32]);

    let (w1_pk, w1_pass) = mint_pass(&app, &tok, "br-pe-recife-ibura", &w1_sk).await;
    let (w2_pk, w2_pass) = mint_pass(&app, &tok, "br-pe-recife-ibura", &w2_sk).await;
    let (w3_pk, w3_pass) = mint_pass(&app, &tok, "br-pe-recife-ibura", &w3_sk).await;

    let territory_id = "br-pe-recife-ibura";
    let contract_id = "ct-rec-edu-merenda-2025";
    let finding_status = "irregularity_found";

    // Witness 1 (1/3) -> 202 Accepted, NOT sealed yet; NO duplicate signature_hex field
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
    assert_eq!(st1, StatusCode::ACCEPTED, "1/3 expected 202: {res1}");
    assert_eq!(res1["sealed"], false);
    assert_eq!(res1["quorum_count"], 1);
    assert_eq!(res1["quorum_required"], 3);
    assert!(res1["audit_id"].is_null());

    // Duplicate witness 1 key re-submitting must upsert without inflating quorum (still 1/3)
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
    assert_eq!(st1_dup, StatusCode::ACCEPTED, "1/3 dup expected 202: {res1_dup}");
    assert_eq!(res1_dup["sealed"], false);
    assert_eq!(res1_dup["quorum_count"], 1);

    // Witness 2 (2/3) -> 202 Accepted, NOT sealed yet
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
    assert_eq!(st2, StatusCode::ACCEPTED, "2/3 expected 202: {res2}");
    assert_eq!(res2["sealed"], false);
    assert_eq!(res2["quorum_count"], 2);
    assert_eq!(res2["quorum_required"], 3);
    assert!(res2["audit_id"].is_null());

    {
        let conn = open_connection(&db_path).expect("open db");
        let sealed_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM field_audits_s3star", [], |r| r.get(0))
            .expect("count s3star");
        assert_eq!(sealed_cnt, 0, "must not seal before 3/3");
    }

    // Witness 3 (3/3) -> 201 Created, sealed into field_audits_s3star + audit_ledger
    let sum3 = "Terceira testemunha: estoque zerado confirmado em inspeção presencial.";
    let ev3 = "sha256-evidencia-w3";
    let msg3 = s3star_audit_message(
        territory_id,
        Some(contract_id),
        None,
        finding_status,
        ev3,
        &sha256_hex(sum3.as_bytes()),
    );
    let sig3 = hex::encode(w3_sk.sign(msg3.as_bytes()).to_bytes());
    let (st3, res3) = send(
        &app,
        Method::POST,
        "/api/audit/field-audits",
        None,
        Some(json!({
            "territory_id": territory_id,
            "contract_id": contract_id,
            "facility_id": null,
            "finding_status": finding_status,
            "summary": sum3,
            "evidence_hash": ev3,
            "actor_pubkey_hex": w3_pk,
            "actor_signature_hex": sig3,
            "eligibility_pass": w3_pass,
            "nonce": "inc-s3-3"
        })),
    )
    .await;
    assert_eq!(st3, StatusCode::CREATED, "3/3 expected 201: {res3}");
    assert_eq!(res3["sealed"], true);
    assert_eq!(res3["quorum_count"], 3);
    assert_eq!(res3["quorum_required"], 3);
    assert_eq!(res3["event_type"], "s3star_field_audit_recorded");
    assert_eq!(res3["payload"]["quorum_count"], 3);
    assert_eq!(res3["payload"]["delta_status_zero"], true);
    let audit_id = res3["audit_id"].as_str().expect("audit_id").to_owned();
    let entry_hash = res3["entry_hash"].as_str().expect("entry_hash").to_owned();

    {
        let conn = open_connection(&db_path).expect("open db");
        let (stored_quorum, stored_status): (i64, String) = conn
            .query_row(
                "SELECT quorum_count, finding_status FROM field_audits_s3star WHERE id = ?1",
                [&audit_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("sealed row");
        assert_eq!(stored_quorum, 3);
        assert_eq!(stored_status, finding_status);

        let att_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM s3star_witness_attestations WHERE subject_key = ?1 AND finding_status = ?2",
                [format!("contract:{contract_id}|facility:"), finding_status.to_owned()],
                |r| r.get(0),
            )
            .expect("attestation count");
        assert_eq!(att_count, 3);

        let ledger_payload: String = conn
            .query_row(
                "SELECT payload_json FROM audit_ledger WHERE entry_hash = ?1 AND event_type = 's3star_field_audit_recorded'",
                [&entry_hash],
                |r| r.get(0),
            )
            .expect("ledger row");
        assert!(ledger_payload.contains("\"delta_status_zero\":true"));
        assert!(ledger_payload.contains("\"quorum_count\":3"));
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

    let _ = std::fs::remove_dir_all(&tmp);
}
