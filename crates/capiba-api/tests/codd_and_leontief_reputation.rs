#![forbid(unsafe_code)]

use std::path::PathBuf;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use capiba_api::{AppState, create_router};
use capiba_etl::run_offline_fixture;
use capiba_store::algedonia_repo::{
    SubmitSignalInput, corroborate_signal, record_authority_response, submit_signal,
};
use capiba_store::territory_repo::upsert_data_provenance;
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
async fn codd_zero_penalty_null_integrity_non_collapsible_critical_no_cross_contamination_and_blind_spot()
 {
    let tmp = std::env::temp_dir().join(format!("capiba_api_codd_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("codd.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    run_offline_fixture(&db_path, &static_dir).expect("fixture");

    let state = AppState::new(
        db_path.clone(),
        static_dir,
        web_dir,
        String::from("codd-salt"),
        "codd-seed",
    )
    .expect("state");
    let app = create_router(state);

    // 1. Register citizen to activate Salvador/BA for national structural load test
    let (st, reg) = send(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        Some(json!({
            "cpf": "52998224725",
            "password": "senha-codd-123",
            "display_name": "Cidadã Codd",
            "housing_status": "unhoused_nomadic_choice",
            "territory_id": "br-pe-recife"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let tok = reg["access_token"].as_str().unwrap().to_owned();

    let (st, _) = send(
        &app,
        Method::POST,
        "/api/municipalities/activate",
        Some(&tok),
        Some(json!({ "ibge_code": "2927408", "online": false })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // 2. measured_zero and inapplicable provenance incur ZERO opacity penalty;
    //    high infant mortality (critical vital) + opacity_alert MUST keep verdict_code == "critical_outcomes"
    {
        let mut conn = capiba_store::db::open_connection(&db_path).expect("db");

        // Upsert measured_zero & inapplicable on Recife
        upsert_data_provenance(
            &conn,
            "br-pe-recife",
            "D",
            "transferegov_emendas",
            "Emendas PIX",
            "measured_zero",
            Some(2025),
            0,
            None,
            None,
            "Zero emendas no período",
            "2026-12-04T00:00:00Z",
        )
        .expect("measured_zero");
        upsert_data_provenance(
            &conn,
            "br-pe-recife",
            "E",
            "rfb_qsa",
            "QSA S.A.",
            "inapplicable",
            Some(2025),
            0,
            None,
            None,
            "Estruturalmente inaplicável",
            "2026-12-04T00:00:00Z",
        )
        .expect("inapplicable");

        // Verify zero penalty before any entity_omission_verified
        let prof_zero_only = capiba_store::reputation_repo::get_entity_reputation_profile(
            &conn,
            "territory",
            "br-pe-recife",
            None,
        )
        .expect("profile");
        let oi_zero = prof_zero_only.official_outcome_index.expect("oi");
        assert_eq!(oi_zero.opacity_penalty_ppm, 0);
        assert!(!oi_zero.opacity_alert);
        assert_eq!(oi_zero.measured_zero_sources, 1);
        assert_eq!(oi_zero.inapplicable_sources, 1);

        // Now inject critical infant mortality (30.0 / 1000 -> 300_000 x10000 -> 250_000 ppm < 500_000) AND verified opacity
        conn.execute(
            "INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at)
             VALUES ('br-pe-recife', 'taxa_mortalidade_infantil', 300000, 'obitos/1000', 2026, 'SIM/DataSUS', '2026-12-04T00:00:00Z')",
            [],
        )
        .expect("insert crit mort");
        upsert_data_provenance(
            &conn,
            "br-pe-recife",
            "C",
            "pncp_contracts",
            "PNCP",
            "entity_omission_verified",
            Some(2026),
            0,
            None,
            None,
            "Omissão verificada",
            "2026-12-04T00:00:00Z",
        )
        .expect("omission");

        // Create a signal and respond ONLY for sec-educ-recife (NOT sec-saude-recife!)
        // and contest sec-educ-recife so we test no cross-authority contamination!
        let sig = submit_signal(
            &mut conn,
            &SubmitSignalInput {
                territory_id: String::from("br-pe-recife-ibura"),
                summary: String::from("Falta grave de insumos no posto e escola do Ibura."),
                severity: 4,
                reporter_pseudonym_hash: String::from("codd-reporter-1"),
                policy_domain_code: Some(String::from("educacao")),
                demand_nature: String::from("service_or_infrastructure_gap"),
                federative_sphere: Some(String::from("municipal")),
                facility_id: Some(String::from("fac-cmei-ibura")),
                external_protocol_channel: None,
                external_protocol_code: None,
                location_verification_status: String::from("not_provided"),
            },
            None,
        )
        .expect("submit");
        corroborate_signal(
            &mut conn,
            &sig.signal_id,
            "community_org",
            "codd-org-corr",
            Some("org-rpa6-ibura-em-rede"),
            None,
            None,
        )
        .expect("corr");
        record_authority_response(
            &mut conn,
            &sig.signal_id,
            "sec-educ-recife",
            "Resposta apenas da educação.",
            None,
            true,
        )
        .expect("resp");
        capiba_store::algedonia_repo::contest_authority_response(
            &mut conn,
            &sig.signal_id,
            "org-rpa6-ibura-em-rede",
            "sec-educ-recife",
            "Contestada apenas a educação.",
            None,
        )
        .expect("contest");
    }

    // 3. Check Recife territory profile via API:
    //    critical_outcomes NEVER masked by opacity_alert; 3-axis Leontief exposed
    let (st, rec_prof) = send(
        &app,
        Method::GET,
        "/api/reputation/territory/br-pe-recife",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "recife prof failed: {rec_prof}");
    let oi = &rec_prof["official_outcome_index"];
    assert_eq!(oi["opacity_alert"], true);
    assert_eq!(oi["critical_vital_alert"], true);
    assert_eq!(oi["verdict_code"], "critical_outcomes");
    assert_eq!(oi["binding_axis"], "vital");
    assert!(oi["s_vital_ppm"].as_i64().unwrap() < 500_000);
    assert!(oi["s_epi_ppm"].is_i64() || oi["s_epi_ppm"].is_null());
    assert!(oi["s_gov_ppm"].is_i64() || oi["s_gov_ppm"].is_null());

    // 4. Check no cross-authority contamination & responses_total == 0 -> response_integrity_ppm == null:
    //    sec-educ-recife has 1 response + 1 contested -> response_integrity_ppm == 0
    let (st, educ_prof) = send(
        &app,
        Method::GET,
        "/api/reputation/authority/sec-educ-recife",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(educ_prof["reputation"]["responses_total"], 1);
    assert_eq!(educ_prof["reputation"]["contested_responses"], 1);
    assert_eq!(educ_prof["reputation"]["response_integrity_ppm"], 0);

    //    tce-pe (stage 2/3 co-target on the same signal) has 0 responses of its own -> response_integrity_ppm == null (NEVER 100% and NOT contaminated!)
    let (st, tce_prof) = send(
        &app,
        Method::GET,
        "/api/reputation/authority/tce-pe",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(tce_prof["reputation"]["responses_total"], 0);
    assert_eq!(tce_prof["reputation"]["contested_responses"], 0);
    assert!(
        tce_prof["reputation"]["response_integrity_ppm"].is_null(),
        "zero responses must yield null integrity, got: {}",
        tce_prof["reputation"]["response_integrity_ppm"]
    );

    // 5. National structural load for Salvador/BA (non-pilot municipality) + Meng/Chao2 blind spot
    {
        let conn = capiba_store::db::open_connection(&db_path).expect("db");
        conn.execute_batch(
            "INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at) VALUES
                ('br-ba-salvador', 'populacao_total', 24180050000, 'hab', 2022, 'IBGE', '2026-12-04T00:00:00Z'),
                ('br-ba-salvador', 'taxa_mortalidade_infantil', 280000, 'obitos/1000', 2024, 'SIM', '2026-12-04T00:00:00Z');",
        )
        .expect("seed ssa indicators");
    }

    let (st, ssa_prof) = send(
        &app,
        Method::GET,
        "/api/reputation/territory/br-ba-salvador",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "ssa prof failed: {ssa_prof}");
    assert_ne!(ssa_prof["structural_load"]["level"], "unknown");
    assert!(ssa_prof["structural_load"]["v_struct_ppm"].is_i64());
    assert!(ssa_prof["structural_load"]["framing"].is_string());

    // Salvador has high infant mortality (critical_vital_alert) and 0 signals -> Meng/Chao2 blind-spot warning!
    let (st, ssa_dossier) = send(
        &app,
        Method::GET,
        "/api/territories/br-ba-salvador/dossier",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ssa_dossier["epistemic_blind_spot"]["warning"], true);
    assert_eq!(
        ssa_dossier["epistemic_blind_spot"]["reason_code"],
        "high_vulnerability_zero_signals_blind_spot"
    );
    assert!(
        ssa_dossier["epistemic_blind_spot"]["chao2_total_lower_bound"]
            .as_i64()
            .unwrap()
            >= 2
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
