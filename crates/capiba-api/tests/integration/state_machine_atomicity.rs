#![forbid(unsafe_code)]

use std::path::PathBuf;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use capiba_api::{AppState, create_router};
use capiba_etl::run_offline_fixture;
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

#[tokio::test]
async fn strict_state_machine_rejects_early_escalate_flagged_respond_and_preserves_atomicity() {
    let tmp = std::env::temp_dir().join(format!("capiba_api_fsm_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("fsm.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    run_offline_fixture(&db_path, &static_dir).expect("fixture");

    let osc_sk = SigningKey::from_bytes(&[92u8; 32]);
    let osc_pk_hex = hex::encode(osc_sk.verifying_key().to_bytes());
    {
        let conn = capiba_store::db::open_connection(&db_path).expect("db");
        conn.execute(
            "UPDATE community_orgs SET public_key_pem = ?1 WHERE id = 'org-rpa6-ibura-em-rede'",
            [osc_pk_hex.as_str()],
        )
        .expect("osc key");
    }

    let state = AppState::new(
        db_path.clone(),
        static_dir,
        web_dir,
        String::from("fsm-salt"),
        "fsm-seed",
    )
    .expect("state");
    let app = create_router(state);

    let corroborate_osc = |sig_id: &str, nonce: &str| {
        let app = app.clone();
        let sig_id = sig_id.to_owned();
        let nonce = nonce.to_owned();
        let msg = format!(
            "capiba:corroborate-org:v1|{sig_id}|org-rpa6-ibura-em-rede|{nonce}"
        );
        let sig = hex::encode(osc_sk.sign(msg.as_bytes()).to_bytes());
        let pk = osc_pk_hex.clone();
        async move {
            send_with_headers(
                &app,
                Method::POST,
                &format!("/api/signals/{sig_id}/corroborate"),
                None,
                &[
                    ("x-capiba-org-pubkey", &pk),
                    ("x-capiba-org-signature", &sig),
                    ("x-capiba-nonce", &nonce),
                ],
                Some(json!({
                    "corroborator_type": "community_org",
                    "community_org_id": "org-rpa6-ibura-em-rede"
                })),
            )
            .await
        }
    };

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
    let (st, _) = corroborate_osc(&sig_id, "fsm-corr-1").await;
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
    let fsm_cnt_n = "fsm-cnt-1";
    let fsm_cnt_m = format!("capiba:osc-contest:v1|{sig_id}|org-rpa6-ibura-em-rede|{fsm_cnt_n}");
    let fsm_cnt_s = hex::encode(osc_sk.sign(fsm_cnt_m.as_bytes()).to_bytes());
    let (st, _) = send_with_headers(
        &app,
        Method::POST,
        &format!("/api/signals/{sig_id}/contest"),
        Some(&tok),
        &[
            ("x-capiba-org-pubkey", &osc_pk_hex),
            ("x-capiba-org-signature", &fsm_cnt_s),
            ("x-capiba-nonce", fsm_cnt_n),
        ],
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

    let (st, _) = corroborate_osc(&vital_id, "fsm-corr-2").await;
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

    // 4. Wave 2C P1-C1: vital (saude) severity 4 with default multi-day SLA escalates immediately,
    //    cannot be suppressed by extending sla_due_at far into the future, whereas a genuinely fast
    //    SLA (< 6h domain TTS) stays buffered, and non-vital (educacao) severity 4 with active SLA
    //    is still blocked (409).
    let (st, vital4_sig) = send(
        &app,
        Method::POST,
        "/api/signals",
        Some(&tok),
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "policy_domain_code": "saude",
            "severity": 4,
            "summary": "Desabastecimento grave de antibióticos essenciais na policlínica."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let vital4_id = vital4_sig["signal_id"].as_str().unwrap().to_owned();

    let (st, _) = corroborate_osc(&vital4_id, "fsm-corr-3").await;
    assert_eq!(st, StatusCode::OK);

    {
        let conn = capiba_store::db::open_connection(&db_path).expect("sqlite");
        let far_future = (chrono::Utc::now() + chrono::Duration::days(30))
            .format("%Y-%m-%dT%H:%M:%S+00:00")
            .to_string();
        conn.execute(
            "UPDATE algedonic_signals SET sla_due_at = ?1 WHERE id = ?2",
            rusqlite::params![far_future, vital4_id],
        )
        .expect("extend sla_due_at");
    }

    let (st, esc4_ok) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{vital4_id}/escalate"),
        Some(&tok),
        Some(json!({ "summary": "Parada vital grau 4: SLA estendido não pode suprimir." })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "vital sev-4 must escalate immediately: {esc4_ok}");
    assert_eq!(esc4_ok["payload"]["vital_halt"], true);

    // DEC-144: vital (saude) severity 4 cannot be suppressed even by a shorter bureaucratic SLA (1h)
    // and triggers vital_halt immediately (200 OK).
    let (st, fast_vital4_sig) = send(
        &app,
        Method::POST,
        "/api/signals",
        Some(&tok),
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "policy_domain_code": "saude",
            "severity": 4,
            "summary": "Pane elétrica parcial com janela curta de manutenção na UBS."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let fast_vital4_id = fast_vital4_sig["signal_id"].as_str().unwrap().to_owned();

    let (st, _) = corroborate_osc(&fast_vital4_id, "fsm-corr-4").await;
    assert_eq!(st, StatusCode::OK);

    {
        let conn = capiba_store::db::open_connection(&db_path).expect("sqlite");
        let within_1h = (chrono::Utc::now() + chrono::Duration::hours(1))
            .format("%Y-%m-%dT%H:%M:%S+00:00")
            .to_string();
        conn.execute(
            "UPDATE algedonic_signals SET sla_due_at = ?1 WHERE id = ?2",
            rusqlite::params![within_1h, fast_vital4_id],
        )
        .expect("set fast sla_due_at");
    }

    let (st, esc_fast4) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{fast_vital4_id}/escalate"),
        Some(&tok),
        Some(json!({ "summary": "Escalonamento vital grau 4 mesmo com SLA curto (DEC-144)" })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "DEC-144 vital sev-4 must escalate ahead of 1h SLA: {esc_fast4}"
    );
    assert_eq!(esc_fast4["payload"]["vital_halt"], true);

    // Non-vital (educacao) severity 4 with active SLA must still reject early escalate (409)
    let (st, nonvital4_sig) = send(
        &app,
        Method::POST,
        "/api/signals",
        Some(&tok),
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "policy_domain_code": "educacao",
            "severity": 4,
            "summary": "Atraso crônico de livros didáticos na escola municipal."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let nonvital4_id = nonvital4_sig["signal_id"].as_str().unwrap().to_owned();

    let (st, _) = corroborate_osc(&nonvital4_id, "fsm-corr-5").await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{nonvital4_id}/escalate"),
        Some(&tok),
        Some(json!({ "summary": "Não vital com SLA vigente" })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Default API SLA (without SQL mutation) on vital (saude) severity 4 escalates immediately
    let (st, default_vital4_sig) = send(
        &app,
        Method::POST,
        "/api/signals",
        Some(&tok),
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "policy_domain_code": "saude",
            "severity": 4,
            "summary": "Falta grave de soro antitetânico sem ajuste manual de SLA."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let default_vital4_id = default_vital4_sig["signal_id"].as_str().unwrap().to_owned();

    let (st, _) = corroborate_osc(&default_vital4_id, "fsm-corr-6").await;
    assert_eq!(st, StatusCode::OK);

    let (st, default_esc_ok) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{default_vital4_id}/escalate"),
        Some(&tok),
        Some(json!({ "summary": "Parada vital grau 4 com SLA padrão de API." })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "default API SLA vital sev-4 must escalate: {default_esc_ok}");
    assert_eq!(default_esc_ok["payload"]["vital_halt"], true);

    // `sla_due_at IS NULL` (`None` fail-safe branch -> 172_800 > domain_tts) also triggers vital halt
    let (st, null_vital4_sig) = send(
        &app,
        Method::POST,
        "/api/signals",
        Some(&tok),
        Some(json!({
            "territory_id": "br-pe-recife-ibura",
            "policy_domain_code": "assistencia_social",
            "severity": 4,
            "summary": "Abrigo de emergência sem prazo SLA cadastrado."
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let null_vital4_id = null_vital4_sig["signal_id"].as_str().unwrap().to_owned();

    let (st, _) = corroborate_osc(&null_vital4_id, "fsm-corr-7").await;
    assert_eq!(st, StatusCode::OK);

    {
        let conn = capiba_store::db::open_connection(&db_path).expect("sqlite");
        conn.execute(
            "UPDATE algedonic_signals SET sla_due_at = NULL WHERE id = ?1",
            rusqlite::params![null_vital4_id],
        )
        .expect("clear sla_due_at");
    }

    let (st, null_esc_ok) = send(
        &app,
        Method::POST,
        &format!("/api/signals/{null_vital4_id}/escalate"),
        Some(&tok),
        Some(json!({ "summary": "Parada vital grau 4 sem sla_due_at cadastrado." })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "null sla_due_at vital sev-4 must escalate: {null_esc_ok}");
    assert_eq!(null_esc_ok["payload"]["vital_halt"], true);

    let _ = std::fs::remove_dir_all(&tmp);
}
