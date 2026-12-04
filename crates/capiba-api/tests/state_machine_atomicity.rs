#![forbid(unsafe_code)]

use std::path::PathBuf;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use capiba_api::{AppState, create_router};
use capiba_etl::run_offline_fixture;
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
async fn strict_state_machine_rejects_early_escalate_flagged_respond_and_preserves_atomicity() {
    let tmp = std::env::temp_dir().join(format!("capiba_api_fsm_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("fsm.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    run_offline_fixture(&db_path, &static_dir).expect("fixture");

    let state = AppState::new(
        db_path.clone(),
        static_dir,
        web_dir,
        String::from("fsm-salt"),
        "fsm-seed",
    )
    .expect("state");
    let app = create_router(state);

    // Register citizen in Ibura
    let (st, reg) = send(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        Some(json!({
            "cpf": "52998224725",
            "password": "senha-fsm-123",
            "display_name": "Cidadã FSM",
            "housing_status": "fixed_residence",
            "cep": "51220-000",
            "address_street": "Rua Ibura, 10",
            "address_neighborhood": "Ibura",
            "territory_id": "br-pe-recife-ibura"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let tok = reg["access_token"].as_str().unwrap().to_owned();

    // 1. Create non-vital signal (educacao, severity 3) -> trust_tier = "logged"
    let (st, sig) = send(
        &app,
        Method::POST,
        "/api/signals",
        Some(&tok),
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "facility_id": "fac-cmei-ibura",
            "severity": 3,
            "summary": "Falta de cadeiras na sala do CMEI Ibura."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let sig_id = sig["signal_id"].as_str().unwrap().to_owned();

    // Cannot respond on "logged" (409)
    let (st, _) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/respond"),
        Some(&tok),
        Some(json!({
            "authority_unit_id": "sec-educ-recife",
            "summary": "Resposta prematura em sinal logged.",
            "official_protocol_ref": "FALABR-1",
            "official_protocol_url": "https://falabr.cgu.gov.br/"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Cannot escalate on "logged" (409)
    let (st, _) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/escalate"),
        Some(&tok),
        Some(json!({ "summary": "Escalonar prematuramente" })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Corroborate via real OSC -> "corroborated"
    let (st, _) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/corroborate"),
        Some(&tok),
        Some(json!({
            "corroborator_type": "community_org",
            "community_org_id": "org-rpa6-ibura-em-rede"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Early escalate BEFORE sla_due_at on non-vital signal MUST fail (409) and NOT mutate stage or ledger
    let ledger_before: i64 = {
        let conn = capiba_store::db::open_connection(&db_path).expect("db");
        conn.query_row("SELECT COUNT(*) FROM audit_ledger", [], |r| r.get(0))
            .expect("count")
    };
    let (st, _) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/escalate"),
        Some(&tok),
        Some(json!({ "summary": "Escalonamento antes do prazo SLA" })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    let (ledger_after, stage_after): (i64, i64) = {
        let conn = capiba_store::db::open_connection(&db_path).expect("db");
        let lc: i64 = conn
            .query_row("SELECT COUNT(*) FROM audit_ledger", [], |r| r.get(0))
            .expect("count");
        let stg: i64 = conn
            .query_row(
                "SELECT current_escalation_stage FROM algedonic_signals WHERE id = ?1",
                [&sig_id],
                |r| r.get(0),
            )
            .expect("stage");
        (lc, stg)
    };
    assert_eq!(ledger_before, ledger_after);
    assert_eq!(stage_after, 1);

    // Contest BEFORE response_under_review MUST fail (409)
    let (st, _) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/contest"),
        Some(&tok),
        Some(json!({
            "community_org_id": "org-rpa6-ibura-em-rede",
            "contested_authority_id": "sec-educ-recife",
            "summary": "Contestação sem resposta prévia"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // 2. Burst anomaly -> flagged_anomaly CANNOT be promoted via /respond
    for idx in 0..5 {
        let (st, _) = send(
            &app,
            Method::POST,
            "/api/signals",
            Some(&tok),
            Some(json!({
                "territory_id": "br-pe-recife-ibura",
                "facility_id": "fac-cmei-ibura",
                "severity": 3,
                "summary": format!("Relato sequencial #{idx} de falta de água no refeitório.")
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
    }
    let (st, flagged_sig) = send(
        &app,
        Method::POST,
        "/api/signals",
        Some(&tok),
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "facility_id": "fac-cmei-ibura",
            "severity": 3,
            "summary": "Relato excedendo burst threshold deve ficar flagged_anomaly."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(flagged_sig["trust_tier"], "flagged_anomaly");
    let flagged_id = flagged_sig["signal_id"].as_str().unwrap();

    let (st, _) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{flagged_id}/respond"),
        Some(&tok),
        Some(json!({
            "authority_unit_id": "sec-educ-recife",
            "summary": "Tentativa de maquiar flagged_anomaly.",
            "official_protocol_ref": "FALABR-999",
            "official_protocol_url": "https://falabr.cgu.gov.br/"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // 3. Vital halt (saude, severity 5) allows immediate escalation before sla_due_at once corroborated
    let (st, vital_sig) = send(
        &app,
        Method::POST,
        "/api/signals",
        Some(&tok),
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "policy_domain_code": "saude",
            "severity": 5,
            "summary": "Falta crítica de insulina e oxigênio na unidade de saúde."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let vital_id = vital_sig["signal_id"].as_str().unwrap().to_owned();

    let (st, _) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{vital_id}/corroborate"),
        Some(&tok),
        Some(json!({
            "corroborator_type": "community_org",
            "community_org_id": "org-rpa6-ibura-em-rede"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, esc_ok) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{vital_id}/escalate"),
        Some(&tok),
        Some(json!({ "summary": "Parada algedônica vital: risco imediato à vida." })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "vital halt escalate failed: {esc_ok}");
    assert_eq!(esc_ok["payload"]["vital_halt"], true);

    let _ = std::fs::remove_dir_all(&tmp);
}
