#![forbid(unsafe_code)]

use std::path::PathBuf;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use capiba_api::{AppState, create_router};
use capiba_core::sha256::sha256_hex;
use capiba_etl::run_offline_fixture;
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
            "password": "senha-capital-123",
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

async fn mint_scoped_pass(
    app: &Router,
    token: &str,
    territory_id: &str,
    sk: &SigningKey,
    action_scope: &str,
) -> (String, Value) {
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let (st, res) = send(
        app,
        Method::POST,
        "/api/auth/eligibility-pass",
        Some(token),
        Some(json!({
            "territory_id": territory_id,
            "ephemeral_pubkey_hex": pk_hex,
            "action_scope": action_scope,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "mint pass failed: {res}");
    (pk_hex, res["pass"].clone())
}

#[allow(clippy::too_many_arguments)]
async fn submit_citizen_audit(
    app: &Router,
    token: &str,
    territory_id: &str,
    contract_id: &str,
    finding_status: &str,
    summary: &str,
    evidence_hash: &str,
    sk: &SigningKey,
    nonce: &str,
) -> (StatusCode, Value) {
    let scope = s3star_action_scope(Some(contract_id), None);
    let (pk_hex, pass) = mint_scoped_pass(app, token, territory_id, sk, &scope).await;
    let msg = s3star_audit_message(
        territory_id,
        Some(contract_id),
        None,
        finding_status,
        evidence_hash,
        &sha256_hex(summary.as_bytes()),
    );
    let sig_hex = hex::encode(sk.sign(msg.as_bytes()).to_bytes());
    send(
        app,
        Method::POST,
        "/api/audit/field-audits",
        None,
        Some(json!({
            "territory_id": territory_id,
            "contract_id": contract_id,
            "facility_id": null,
            "finding_status": finding_status,
            "summary": summary,
            "evidence_hash": evidence_hash,
            "actor_pubkey_hex": pk_hex,
            "actor_signature_hex": sig_hex,
            "eligibility_pass": pass,
            "nonce": nonce,
        })),
    )
    .await
}

#[tokio::test]
async fn capital_quantiles_linkage_mixed_basis_and_s3_reopen_e2e() {
    let tmp = std::env::temp_dir().join(format!("capiba_api_cap_q_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("public.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    run_offline_fixture(&db_path, &static_dir).expect("fixture");

    // Seed: provisional 2026 LOA vs closed 2025 with mixed_basis, extra unlinked contract,
    // and tail quantiles in territory_indicators (outside official_index.rs).
    {
        let conn = open_connection(&db_path).expect("open db");
        conn.execute_batch(
            "DELETE FROM budget_execution_loa WHERE territory_id = 'br-pe-recife';
             INSERT INTO budget_execution_loa (
                territory_id, policy_domain_code, fiscal_year, loa_function_code,
                authorized_cents, paid_cents, source_name, is_provisional, budget_basis, updated_at
             ) VALUES
                ('br-pe-recife', 'saude', 2026, '10', 40_000_000_000, 1_000_000_000, 'RREO-B1-2026', 1, 'loa_authorized', '2026-04-01T00:00:00Z'),
                ('br-pe-recife', 'saude', 2025, '10', 2_000_000_000, 1_500_000_000, 'RREO-2025', 0, 'loa_authorized', '2026-01-15T00:00:00Z'),
                ('br-pe-recife', 'educacao', 2025, '12', 2_000_000_000, 1_500_000_000, 'DCA-2025', 0, 'dca_committed', '2026-01-15T00:00:00Z');

             INSERT INTO public_contracts (
                id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code,
                object_summary, initial_value_cents, amendments_value_cents, paid_value_cents,
                start_date, status, source_name, updated_at
             ) VALUES (
                'ct-unlinked-silent', '777/2025', 'contr-merenda-nordeste', 'sec-educ-recife', 'br-pe-recife-ibura', 'educacao',
                'Fornecimento de equipamentos escolares sem vínculo de unidade.', 45_000_000, 0, 0,
                '2025-02-10', 'active', 'PNCP', '2025-02-10T00:00:00Z'
             );

             INSERT INTO territory_indicators (
                territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, is_provisional, reference_period, updated_at
             ) VALUES
                ('br-pe-recife', 'contracts_value_median_brl', 4_500_000_000, 'BRL', 2025, 'Capiba — Auditoria de Cauda Pesada de Contratos (PNCP/TCE)', 0, '2025', '2026-02-01T00:00:00Z'),
                ('br-pe-recife', 'contracts_value_p90_brl', 12_500_000_000, 'BRL', 2025, 'Capiba — Auditoria de Cauda Pesada de Contratos (PNCP/TCE)', 0, '2025', '2026-02-01T00:00:00Z'),
                ('br-pe-recife', 'contracts_value_p99_brl', 25_000_000_000, 'BRL', 2025, 'Capiba — Auditoria de Cauda Pesada de Contratos (PNCP/TCE)', 0, '2025', '2026-02-01T00:00:00Z'),
                ('br-pe-recife', 'contracts_max_share_pct', 425_000, 'pct', 2025, 'Capiba — Auditoria de Cauda Pesada de Contratos (PNCP/TCE)', 0, '2025', '2026-02-01T00:00:00Z'),
                ('br-pe-recife', 'contracts_value_median_brl', 5_000_000_000, 'BRL', 2026, 'Capiba — Auditoria de Cauda Pesada de Contratos (PNCP/TCE)', 1, '2026', '2026-04-01T00:00:00Z');",
        )
        .expect("seed");
    }

    let state = AppState::new(
        db_path.clone(),
        static_dir,
        web_dir,
        String::from("cap-q-salt"),
        "cap-q-seed",
    )
    .expect("state");
    let app = create_router(state.clone());

    // 1. GET /api/capital/contracts (default array) preserves compatibility and exposes CAP-44-3, CAP-44-5, CAP-44-1
    let (st, arr_val) = send(
        &app,
        Method::GET,
        "/api/capital/contracts?territory_id=br-pe-recife-ibura",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "contracts array failed: {arr_val}");
    let arr = arr_val.as_array().expect("default response must be array");
    let unlinked = arr
        .iter()
        .find(|c| c["id"] == "ct-unlinked-silent")
        .expect("ct-unlinked-silent");
    assert_eq!(unlinked["facility_linkage_status"], "unlinked_no_match");
    assert_eq!(unlinked["paid_disbursement_state"], "unknown_source_omitted");
    assert_eq!(unlinked["budget_basis"], "mixed_basis");
    assert_eq!(unlinked["applied_silence_threshold_cents"], 20_000_000);
    assert_eq!(unlinked["threshold_basis"], "loa_0_5pct_clamped");
    assert!(unlinked["tail_quantiles"].is_object());

    let (st_mun, arr_mun_val) = send(
        &app,
        Method::GET,
        "/api/capital/contracts?territory_id=br-pe-recife",
        None,
        None,
    )
    .await;
    assert_eq!(st_mun, StatusCode::OK, "contracts mun array failed: {arr_mun_val}");
    let arr_mun = arr_mun_val.as_array().expect("mun response must be array");
    let linked = arr_mun
        .iter()
        .find(|c| c["id"] == "ct-rec-edu-merenda-2025")
        .expect("ct-rec-edu-merenda-2025");
    assert_eq!(linked["facility_linkage_status"], "linked");

    // 2. GET /api/capital/contracts?include_quantiles=true exposes the 4 quantiles + by_year outside official_index.rs
    let (st, env_val) = send(
        &app,
        Method::GET,
        "/api/capital/contracts?territory_id=br-pe-recife-ibura&include_quantiles=true",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "contracts envelope failed: {env_val}");
    assert!(env_val["contracts"].is_array());
    let tq = &env_val["tail_quantiles"];
    assert_eq!(tq["territory_id"], "br-pe-recife");
    assert_eq!(tq["reference_year"], 2025);
    assert_eq!(tq["is_provisional"], false);
    assert_eq!(tq["contracts_value_median_brl"], 450_000.0);
    assert_eq!(tq["contracts_value_p90_brl"], 1_250_000.0);
    assert_eq!(tq["contracts_value_p99_brl"], 2_500_000.0);
    assert_eq!(tq["contracts_max_share_pct"], 42.5);
    let by_year = env_val["tail_quantiles_by_year"].as_array().expect("by_year");
    assert_eq!(by_year.len(), 2);
    assert_eq!(by_year[0]["reference_year"], 2026);
    assert_eq!(by_year[0]["is_provisional"], true);

    // DEC-084: official_outcome_index must not be contaminated with contract quantiles
    let (st_rep, rep) = send(
        &app,
        Method::GET,
        "/api/reputation/territory/br-pe-recife",
        None,
        None,
    )
    .await;
    assert_eq!(st_rep, StatusCode::OK, "reputation failed: {rep}");
    let oi_str = rep["official_outcome_index"].to_string();
    assert!(!oi_str.contains("contracts_value_median_brl"));
    assert!(!oi_str.contains("contracts_value_p90_brl"));
    assert!(!oi_str.contains("contracts_value_p99_brl"));
    assert!(!oi_str.contains("contracts_max_share_pct"));

    // 3. Anti-SLAPP: raw .gov.br URL instead of evidence_hash is rejected
    let tok1 = register_ibura_citizen(&app, 1001, "Cidadã Um").await;
    let tok2 = register_ibura_citizen(&app, 1002, "Cidadão Dois").await;
    let tok3 = register_ibura_citizen(&app, 1003, "Cidadã Três").await;
    let tok4 = register_ibura_citizen(&app, 1004, "Cidadão Quatro").await;

    let w1_sk = SigningKey::from_bytes(&[31u8; 32]);
    let w2_sk = SigningKey::from_bytes(&[32u8; 32]);
    let w3_sk = SigningKey::from_bytes(&[33u8; 32]);
    let w4_sk = SigningKey::from_bytes(&[34u8; 32]);

    let (st_slapp, res_slapp) = submit_citizen_audit(
        &app,
        &tok1,
        "br-pe-recife-ibura",
        "ct-unlinked-silent",
        "regular_verified",
        "Equipamentos entregues conforme termo contratual verificado.",
        "https://empresa.gov.br/certidao.pdf",
        &w1_sk,
        "slapp-1",
    )
    .await;
    assert_eq!(st_slapp, StatusCode::BAD_REQUEST, "expected 400: {res_slapp}");

    // 4. DEC-048: S3* regular_verified (2/2 quorum) removes contract from S3* queue
    let sum1 = "Vistoria inicial confirmou entrega regular dos equipamentos.";
    let ev1 = sha256_hex(b"evidencia-s3-reopen-1");
    let (st1, res1) = submit_citizen_audit(
        &app,
        &tok1,
        "br-pe-recife-ibura",
        "ct-unlinked-silent",
        "regular_verified",
        sum1,
        &ev1,
        &w1_sk,
        "reopen-n1",
    )
    .await;
    assert_eq!(st1, StatusCode::ACCEPTED, "1/2 failed: {res1}");
    let (st2, res2) = submit_citizen_audit(
        &app,
        &tok2,
        "br-pe-recife-ibura",
        "ct-unlinked-silent",
        "regular_verified",
        sum1,
        &ev1,
        &w2_sk,
        "reopen-n2",
    )
    .await;
    assert_eq!(st2, StatusCode::CREATED, "2/2 failed: {res2}");
    assert_eq!(res2["sealed"], true);

    let (st_q1, q1) = send(
        &app,
        Method::GET,
        "/api/audit/silent-high-value?territory_id=br-pe-recife-ibura",
        None,
        None,
    )
    .await;
    assert_eq!(st_q1, StatusCode::OK);
    assert!(
        !q1.as_array()
            .unwrap()
            .iter()
            .any(|c| c["id"] == "ct-unlinked-silent"),
        "ct-unlinked-silent deve sair da fila após regular_verified: {q1}"
    );

    // 5. New contract amendment reopens S3* and returns contract to queue!
    {
        let conn = open_connection(&db_path).expect("open db");
        conn.execute(
            "UPDATE public_contracts SET amendments_value_cents = 9_000_000 WHERE id = 'ct-unlinked-silent'",
            [],
        )
        .expect("update amendment");
    }

    let (st_q2, q2) = send(
        &app,
        Method::GET,
        "/api/audit/silent-high-value?territory_id=br-pe-recife-ibura",
        None,
        None,
    )
    .await;
    assert_eq!(st_q2, StatusCode::OK);
    let reopened_item = q2
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "ct-unlinked-silent")
        .expect("ct-unlinked-silent deve voltar para a fila após novo aditivo");
    assert_eq!(reopened_item["s3star_reopened"], true);
    assert_eq!(
        reopened_item["observability_status"],
        "unverified_high_value_silence"
    );

    // 6. Only 1 new post-reopen witness does NOT auto-seal (pre-reopen attestations are not reused)
    let sum2 = "Nova vistoria pós-aditivo confirmou entrega adicional.";
    let ev2 = sha256_hex(b"evidencia-s3-reopen-2");
    let (st3, res3) = submit_citizen_audit(
        &app,
        &tok3,
        "br-pe-recife-ibura",
        "ct-unlinked-silent",
        "regular_verified",
        sum2,
        &ev2,
        &w3_sk,
        "reopen-n3",
    )
    .await;
    assert_eq!(st3, StatusCode::ACCEPTED, "3rd witness should be 202: {res3}");
    assert_eq!(res3["sealed"], false);
    assert_eq!(res3["quorum_count"], 1);

    let (st4, res4) = submit_citizen_audit(
        &app,
        &tok4,
        "br-pe-recife-ibura",
        "ct-unlinked-silent",
        "regular_verified",
        sum2,
        &ev2,
        &w4_sk,
        "reopen-n4",
    )
    .await;
    assert_eq!(st4, StatusCode::CREATED, "4th witness should seal: {res4}");
    assert_eq!(res4["sealed"], true);

    // 7. Subsequent new disbursement also reopens S3*
    {
        let conn = open_connection(&db_path).expect("open db");
        conn.execute(
            "UPDATE public_contracts SET paid_value_cents = 25_000_000 WHERE id = 'ct-unlinked-silent'",
            [],
        )
        .expect("update paid");
    }
    let (st_q3, q3) = send(
        &app,
        Method::GET,
        "/api/audit/silent-high-value?territory_id=br-pe-recife-ibura",
        None,
        None,
    )
    .await;
    assert_eq!(st_q3, StatusCode::OK);
    let reopened_disb = q3
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "ct-unlinked-silent")
        .expect("ct-unlinked-silent deve reabrir após novo desembolso");
    assert_eq!(reopened_disb["s3star_reopened"], true);

    // 8. EVO-A05: B2Counterpower PQC Forensic Pack verification
    let (st_pk, pk_val) = send(&app, Method::GET, "/api/crypto/public-key", None, None).await;
    assert_eq!(st_pk, StatusCode::OK, "public-key failed: {pk_val}");
    let pk_info: capiba_store::pqc::HybridPublicKeyInfo =
        serde_json::from_value(pk_val).expect("HybridPublicKeyInfo");

    let (st_pack, pack) = send(
        &app,
        Method::GET,
        "/api/capital/forensic-pack/br-pe-recife",
        None,
        None,
    )
    .await;
    assert_eq!(st_pack, StatusCode::OK, "forensic pack failed: {pack}");
    assert_eq!(pack["schema"], "capiba:b2-forensic-pack:v1");
    assert_eq!(pack["territory_id"], "br-pe-recife");
    assert_eq!(pack["zero_pii_attestation"], true);
    assert_eq!(pack["evidence"]["ledger_verification"]["valid"], true);
    let canon_json = pack["canonical_evidence_json"].as_str().expect("canon json");
    let expected_pack_hash = sha256_hex(canon_json.as_bytes());
    assert_eq!(pack["pack_sha256_hex"], expected_pack_hash);
    let sig_msg = pack["signing_message"].as_str().expect("signing message");
    assert_eq!(
        sig_msg,
        format!("capiba:forensic-pack:v1|br-pe-recife|{expected_pack_hash}")
    );
    let sig_env: capiba_store::pqc::HybridSignatureEnvelope =
        serde_json::from_value(pack["signature_envelope"].clone()).expect("sig envelope");
    assert!(
        capiba_store::pqc::verify_with_public_key(&pk_info, sig_msg.as_bytes(), &sig_env),
        "forensic pack PQC hybrid signature must verify"
    );

    // 9. EVO-A05: Stewardship accounting enforces <= 5% single-funder cap (Clausula Petrea I),
    //    strict operator Ed25519 auth (no citizen fallback), and audit_ledger-anchored annual budget
    let funder_hash = sha256_hex(b"funder-associacao-recife-01");
    let (st_anon, _) = send(
        &app,
        Method::POST,
        "/api/stewardship/accounting",
        None,
        Some(json!({
            "funder_hash_hex": funder_hash,
            "funder_label": "Fundo Civico Comunitario A",
            "fiscal_year": 2026,
            "contribution_cents": 50_000_000,
            "cumulative_funder_cents": 50_000_000,
            "annual_budget_cents": 1_000_000_000,
            "purpose": "Custeio de auditoria independente"
        })),
    )
    .await;
    assert_eq!(st_anon, StatusCode::UNAUTHORIZED, "anonymous stewardship write must fail 401");

    let (st_cit, _) = send(
        &app,
        Method::POST,
        "/api/stewardship/accounting",
        Some(&tok1),
        Some(json!({
            "funder_hash_hex": funder_hash,
            "funder_label": "Fundo Civico Comunitario A",
            "fiscal_year": 2026,
            "contribution_cents": 50_000_000,
            "cumulative_funder_cents": 50_000_000,
            "annual_budget_cents": 1_000_000_000,
            "purpose": "Tentativa cidadao sem assinatura de operador"
        })),
    )
    .await;
    assert_eq!(st_cit, StatusCode::FORBIDDEN, "citizen fallback must fail 403 even with empty operator keys");

    let op_sk = SigningKey::from_bytes(&[73u8; 32]);
    let op_pk_hex = hex::encode(op_sk.verifying_key().to_bytes());
    let mut op_state = state.clone();
    op_state.operator_public_keys_hex = vec![op_pk_hex.clone()];
    let op_app = create_router(op_state);

    let post_op_steward = |payload: Value, nonce: &str| {
        let op_app = op_app.clone();
        let op_sk = op_sk.clone();
        let op_pk_hex = op_pk_hex.clone();
        let nonce = nonce.to_owned();
        async move {
            let auth_msg = format!(
                "capiba:stewardship-accounting:v1|{}|{}|{}|{}|{}",
                payload["funder_hash_hex"].as_str().unwrap_or(""),
                payload["fiscal_year"].as_i64().unwrap_or(0),
                payload["contribution_cents"].as_i64().unwrap_or(0),
                payload["cumulative_funder_cents"].as_i64().unwrap_or(0),
                payload["annual_budget_cents"].as_i64().unwrap_or(0),
            );
            let sig = hex::encode(op_sk.sign(auth_msg.as_bytes()).to_bytes());
            let req = Request::builder()
                .method(Method::POST)
                .uri("/api/stewardship/accounting")
                .header("content-type", "application/json")
                .header("x-capiba-operator-pubkey", &op_pk_hex)
                .header("x-capiba-operator-sig", &sig)
                .header("x-capiba-nonce", &nonce)
                .body(Body::from(payload.to_string()))
                .expect("req");
            let resp = op_app.oneshot(req).await.expect("oneshot");
            let st = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .expect("bytes");
            let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            (st, val)
        }
    };

    // Without prior `stewardship_budget_approved` in audit_ledger, self-declaring annual_budget_cents MUST fail 400!
    let (st_unanchored, _) = post_op_steward(
        json!({
            "funder_hash_hex": funder_hash,
            "funder_label": "Fundo Civico Comunitario A",
            "fiscal_year": 2026,
            "contribution_cents": 50_000_000,
            "cumulative_funder_cents": 50_000_000,
            "annual_budget_cents": 1_000_000_000,
            "purpose": "Sem evento stewardship_budget_approved"
        }),
        "steward-unanchored-1",
    )
    .await;
    assert_eq!(st_unanchored, StatusCode::BAD_REQUEST);

    state
        .oltp
        .append_event(
            "stewardship_budget_approved",
            "stewardship:2026:budget",
            &json!({
                "fiscal_year": 2026,
                "annual_budget_cents": 1_000_000_000_i64,
            }),
            None,
        )
        .await
        .expect("seed stewardship_budget_approved");

    let (st_exact, res_exact) = post_op_steward(
        json!({
            "funder_hash_hex": funder_hash,
            "funder_label": "Fundo Civico Comunitario A",
            "fiscal_year": 2026,
            "contribution_cents": 50_000_000,
            "cumulative_funder_cents": 50_000_000,
            "annual_budget_cents": 1_000_000_000,
            "purpose": "Custeio de auditoria independente dentro do limite de 5%"
        }),
        "steward-exact-1",
    )
    .await;
    assert_eq!(st_exact, StatusCode::CREATED, "exact 5% cap failed: {res_exact}");
    assert_eq!(res_exact["clausula_petrea_compliant"], true);
    assert_eq!(res_exact["funder_share_ppm"], 50_000);
    assert_eq!(res_exact["ledger_entry"]["event_type"], "stewardship_accounting_entry");

    let ledger_count_before: i64 = {
        let conn = open_connection(&db_path).expect("open db");
        conn.query_row("SELECT COUNT(*) FROM audit_ledger", [], |r| r.get(0))
            .expect("count audit_ledger")
    };

    let (st_over, res_over) = post_op_steward(
        json!({
            "funder_hash_hex": funder_hash,
            "funder_label": "Fundo Civico Comunitario A",
            "fiscal_year": 2026,
            "contribution_cents": 1,
            "cumulative_funder_cents": 50_000_001,
            "annual_budget_cents": 1_000_000_000,
            "purpose": "Excedente de 1 centavo acima da Clausula Petrea I"
        }),
        "steward-over-1",
    )
    .await;
    assert_eq!(st_over, StatusCode::BAD_REQUEST, "over 5% cap must return 400: {res_over}");

    let ledger_count_after: i64 = {
        let conn = open_connection(&db_path).expect("open db");
        conn.query_row("SELECT COUNT(*) FROM audit_ledger", [], |r| r.get(0))
            .expect("count audit_ledger")
    };
    assert_eq!(
        ledger_count_after,
        ledger_count_before,
        "rejected stewardship entry must not mutate audit_ledger"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn phase2_fiscal_flows_and_clientelism_risk_alert_http() {
    let tmp = std::env::temp_dir().join(format!("capiba_p2_cap_flow_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("cap_flow.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    run_offline_fixture(&db_path, &static_dir).expect("offline fixture");

    {
        let conn = open_connection(&db_path).expect("open db");
        conn.execute_batch(
            "INSERT OR IGNORE INTO mandates (id, authority_unit_id, holder_name, role_title, party_acronym, term_start, status, election_year, term_status, created_at) VALUES
                ('m-cli-1', 'sec-educ-recife', 'Parlamentar Concentrado', 'Deputado Federal', 'PART', '2023-02-01', 'active', 2022, 'in_office', '2026-12-08T00:00:00Z');
             INSERT OR REPLACE INTO mandate_territory_votes (mandate_id, territory_id, election_year, nominal_votes, vote_share_ppm, source_name) VALUES
                ('m-cli-1', 'br-pe-recife', 2022, 80000, 800000, 'TSE');
             INSERT OR REPLACE INTO territory_indicators (
                territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at
             ) VALUES (
                'br-pe-recife', 'capag_rcl_brl', 10000000000, 'BRL', 2025, 'STN', '2026-12-08T00:00:00Z'
             );
             INSERT OR IGNORE INTO parliamentary_amendments (
                id, mandate_id, territory_id, policy_domain_code, fiscal_year, allocated_cents, paid_cents, purpose, source_name, updated_at
             ) VALUES (
                'am-cli-1', 'm-cli-1', 'br-pe-recife', 'saude', 2025, 10000000, 10000000, 'Emenda individual', 'Transferegov', '2026-12-08T00:00:00Z'
             );
             INSERT OR REPLACE INTO fiscal_flow_edges (
                id, source_node_type, source_node_id, target_node_type, target_node_id,
                edge_kind, weight_cents, fiscal_year, territory_id, policy_domain_code,
                cnpj_root_8, source_name, metadata_json, created_at
             ) VALUES
                ('fe-det-1', 'authority_unit', 'sec-educ-recife', 'hub_municipality', 'br-pe-recife', 'DeterministicKey', 60000000, 2025, 'br-pe-recife', 'educacao', '11223344', 'PNCP', '{\"is_hub\":true}', '2026-12-08T00:00:00Z'),
                ('fe-det-2', 'authority_unit', 'sec-educ-recife', 'contractor', 'ctr-2', 'DeterministicKey', 40000000, 2025, 'br-pe-recife', 'educacao', '99887766', 'PNCP', '{}', '2026-12-08T00:00:00Z'),
                ('fe-pool-1', 'loa', 'fpm-2025', 'territory', 'br-pe-recife', 'FungiblePool', 900000000, 2025, 'br-pe-recife', 'saude', NULL, 'STN', '{}', '2026-12-08T00:00:00Z'),
                ('fe-op-1', 'mandate', 'm-cli-1', 'territory', 'br-pe-recife', 'OpaqueGap', 10000000, 2025, 'br-pe-recife', 'saude', NULL, 'Transferegov', '{}', '2026-12-08T00:00:00Z');",
        )
        .expect("seed fiscal flows and clientelism");
    }

    let state = AppState::new(
        db_path.clone(),
        static_dir,
        web_dir,
        String::from("p2-cap-salt"),
        "p2-cap-seed",
    )
    .expect("state");
    let app = create_router(state);

    // 1. GET /api/capital/fiscal-flows sums ONLY DeterministicKey
    let (st_ff, ff) = send(
        &app,
        Method::GET,
        "/api/capital/fiscal-flows?territory_id=br-pe-recife&fiscal_year=2025",
        None,
        None,
    )
    .await;
    assert_eq!(st_ff, StatusCode::OK, "fiscal-flows failed: {ff}");
    assert_eq!(ff["summary"]["deterministic_weight_cents"], 100_000_000);
    assert_eq!(ff["summary"]["hub_weight_cents"], 60_000_000);
    assert_eq!(ff["summary"]["hub_capture_ratio_ppm"], 600_000);
    assert_eq!(ff["summary"]["fungible_pool_edges"], 1);
    assert_eq!(ff["summary"]["opaque_gap_edges"], 1);
    assert_eq!(ff["edges"].as_array().unwrap().len(), 4);

    // 2. GET /api/capital/clientelism-risk co-occurs HHI + discretionary/RCL + OpaqueGap => true
    let (st_cl, cl) = send(
        &app,
        Method::GET,
        "/api/capital/clientelism-risk?territory_id=br-pe-recife&fiscal_year=2025",
        None,
        None,
    )
    .await;
    assert_eq!(st_cl, StatusCode::OK, "clientelism-risk failed: {cl}");
    assert_eq!(cl["clientelism_risk_alert"], true);
    assert_eq!(cl["high_electoral_hhi"], true);
    assert_eq!(cl["high_discretionary_rcl_ratio"], true);
    assert_eq!(cl["has_opaque_gap_or_s3star"], true);

    // Removing OpaqueGap without S3* divergence drops clientelism_risk_alert to false
    {
        let conn = open_connection(&db_path).expect("open db");
        conn.execute("DELETE FROM fiscal_flow_edges WHERE id = 'fe-op-1'", [])
            .expect("delete opaque gap");
    }
    let (st_cl2, cl2) = send(
        &app,
        Method::GET,
        "/api/capital/clientelism-risk?territory_id=br-pe-recife&fiscal_year=2025",
        None,
        None,
    )
    .await;
    assert_eq!(st_cl2, StatusCode::OK);
    assert_eq!(cl2["clientelism_risk_alert"], false);

    let _ = std::fs::remove_dir_all(&tmp);
}
