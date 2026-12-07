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

    // Seed: LOA 2026 provisório vs 2025 fechado com mixed_basis, contrato extra sem vínculo,
    // e quantis de cauda em territory_indicators (fora de official_index.rs).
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
    let app = create_router(state);

    // 1. GET /api/capital/contracts (array default) preserva compatibilidade e expõe CAP-44-3, CAP-44-5, CAP-44-1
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

    // 2. GET /api/capital/contracts?include_quantiles=true expõe os 4 quantis + by_year fora de official_index.rs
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

    // DEC-084: official_outcome_index não pode ser contaminado com quantis de contratos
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

    // 3. Anti-SLAPP: URL .gov.br bruta no lugar de evidence_hash é rejeitada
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

    // 4. DEC-048: S3* regular_verified (quórum 2/2) tira contrato da fila S3*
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

    // 5. Novo aditivo contratual reabre S3* e devolve o contrato para a fila!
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

    // 6. Apenas 1 nova testemunha pós-reabertura NÃO auto-sela (atestados pré-reabertura não são reutilizados)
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

    // 7. Novo desembolso posterior também reabre S3*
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

    let _ = std::fs::remove_dir_all(&tmp);
}
