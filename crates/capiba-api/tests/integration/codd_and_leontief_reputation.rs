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
                ..Default::default()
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
        let ev_codd_1 = capiba_core::sha256::sha256_hex(b"oficio-codd-1");
        record_authority_response(
            &mut conn,
            &sig.signal_id,
            "sec-educ-recife",
            "Resposta apenas da educação.",
            Some(&ev_codd_1),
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

    // 5. National structural load for Salvador/BA (Codd P0-4 / P0-7) + Meng/Chao2 blind spot (P0-1 / P0-2)
    {
        let conn = capiba_store::db::open_connection(&db_path).expect("db");
        conn.execute_batch(
            "INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at) VALUES
                ('br-ba-salvador', 'populacao_total', 24180050000, 'hab', 2022, 'IBGE', '2026-12-04T00:00:00Z'),
                ('br-ba-salvador', 'taxa_mortalidade_infantil', 280000, 'obitos/1000', 2024, 'SIM', '2026-12-04T00:00:00Z');",
        )
        .expect("seed ssa indicators");
    }

    // Without ingested Axis B and without LOA -> strict Codd: unknown / null (never v_struct=100% or v_op=0)
    let (st, ssa_prof_before) = send(
        &app,
        Method::GET,
        "/api/reputation/territory/br-ba-salvador",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "ssa prof before failed: {ssa_prof_before}");
    assert_eq!(ssa_prof_before["structural_load"]["level"], "unknown");
    assert!(ssa_prof_before["structural_load"]["v_struct_ppm"].is_null());
    assert!(ssa_prof_before["structural_load"]["v_op_ppm"].is_null());

    // After official Axis B stamp (`ingested`), 0 facilities yields v_struct, while v_op (without LOA) stays null
    {
        let conn = capiba_store::db::open_connection(&db_path).expect("db");
        upsert_data_provenance(
            &conn,
            "br-ba-salvador",
            "B",
            "cnes_datasus",
            "CNES DataSUS",
            "ingested",
            Some(2025),
            0,
            None,
            None,
            "Eixo B auditado",
            "2026-12-04T00:00:00Z",
        )
        .expect("ssa axis B provenance");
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
    assert!(ssa_prof["structural_load"]["v_op_ppm"].is_null());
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
    let chao2_lb = ssa_dossier["epistemic_blind_spot"]["chao2_total_lower_bound"]
        .as_i64()
        .unwrap();
    let struct_lb = ssa_dossier["epistemic_blind_spot"]["structural_vulnerability_lower_bound"]
        .as_i64()
        .unwrap();
    assert_eq!(struct_lb, chao2_lb);
    assert_eq!(
        ssa_dossier["epistemic_blind_spot"]["estimator_kind"],
        "official_vulnerability_markers_not_chao2"
    );
    assert!(
        (2..1_000).contains(&chao2_lb),
        "Structural vulnerability lower bound must be in real unit scale (not 1_000_000x), got {chao2_lb}"
    );
    assert!(
        ssa_dossier["epistemic_blind_spot"]["meng_abs_bias_ppm"].is_null(),
        "Zero signals must report null (non-estimable) Meng bias instead of synthetic 0 or fabricated params, got {}",
        ssa_dossier["epistemic_blind_spot"]["meng_abs_bias_ppm"]
    );
    let debiased = ssa_dossier["epistemic_blind_spot"]["debiased_level_ppm"]
        .as_i64()
        .unwrap();
    let observed = ssa_prof["official_outcome_index"]["final_score_ppm"]
        .as_i64()
        .unwrap();
    assert_eq!(
        debiased, observed,
        "Zero signals must preserve observed official score without synthetic debiasing ({debiased} == {observed})"
    );

    // 6. Normative Decision 2-A: co-target with >= 3 confirmed signals (>= 75% on both axes) and 0 own responses -> capped at "boundary"
    let co_target_id: String = {
        let mut conn = capiba_store::db::open_connection(&db_path).expect("db");
        let mut chosen_co_target: Option<String> = None;
        for i in 1..=3 {
            let s = submit_signal(
                &mut conn,
                &SubmitSignalInput {
                    territory_id: String::from("br-pe-recife-ibura"),
                    summary: format!("Falta crônica de medicamento básico na unidade ({i})."),
                    severity: 3,
                    reporter_pseudonym_hash: format!("codd-2a-rep-{i}"),
                    policy_domain_code: Some(String::from("saude")),
                    demand_nature: String::from("service_or_infrastructure_gap"),
                    federative_sphere: Some(String::from("municipal")),
                    facility_id: Some(String::from("fac-ubs-ibura")),
                    external_protocol_channel: None,
                    external_protocol_code: None,
                    location_verification_status: String::from("not_provided"),
                    ..Default::default()
                },
                None,
            )
            .expect("submit saude");
            if chosen_co_target.is_none() {
                chosen_co_target = s
                    .resolved_targets
                    .iter()
                    .find(|t| t.authority_unit_id != s.primary_authority_unit_id)
                    .map(|t| t.authority_unit_id.clone());
            }
            corroborate_signal(
                &mut conn,
                &s.signal_id,
                "community_org",
                &format!("codd-2a-org-{i}"),
                Some("org-rpa6-ibura-em-rede"),
                None,
                None,
            )
            .expect("corr saude");
            let ev_codd_2 = capiba_core::sha256::sha256_hex(format!("oficio-codd-2-{i}").as_bytes());
            record_authority_response(
                &mut conn,
                &s.signal_id,
                &s.primary_authority_unit_id,
                &format!("Abastecimento regularizado na unidade ({i})."),
                Some(&ev_codd_2),
                true,
            )
            .expect("resp saude");
            let ev_conf_1 = capiba_core::sha256::sha256_hex(format!("confirm-codd-1-{i}").as_bytes());
            let ev_conf_2 = capiba_core::sha256::sha256_hex(format!("confirm-codd-2-{i}").as_bytes());
            capiba_store::algedonia_repo::confirm_community_resolution(
                &mut conn,
                &s.signal_id,
                "org-rpa6-ibura-em-rede",
                &format!("Comunidade confirmou entrega na unidade ({i}) - canal 1."),
                Some(&ev_conf_1),
            )
            .expect("confirm saude 1");
            capiba_store::algedonia_repo::confirm_community_resolution(
                &mut conn,
                &s.signal_id,
                "org-rpa1-coque-cidadao",
                &format!("Segunda OSC confirmou regularização ({i}) - canal 2."),
                Some(&ev_conf_2),
            )
            .expect("confirm saude 2");
        }
        // Materialize Salvador snapshot to validate untruncated ranking
        capiba_store::reputation_repo::refresh_territory_stoch_snapshot(&conn, "br-ba-salvador")
            .expect("refresh salvador snapshot");
        chosen_co_target.expect("at least one co-target on saude signal")
    };
    let (st, co_prof) = send(
        &app,
        Method::GET,
        &format!("/api/reputation/authority/{co_target_id}"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "co-target prof failed: {co_prof}");
    assert_eq!(co_prof["reputation"]["responses_total"], 0);
    assert!(co_prof["reputation"]["response_integrity_ppm"].is_null());
    assert!(
        co_prof["reputation"]["leontief_floor_ppm"].as_i64().unwrap() >= 750_000,
        "expected >= 75% on present axes, got: {}",
        co_prof["reputation"]
    );
    assert_eq!(co_prof["reputation"]["verdict"], "boundary");

    // 7. Materialized snapshot in territorial ranking + valid Level-1 packed_byte
    let (st, ssa_rank) = send(
        &app,
        Method::GET,
        "/api/reputation/rankings?entity_type=territory&q=Salvador",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let arr = ssa_rank.as_array().expect("rankings array");
    let ssa_item = arr
        .iter()
        .find(|item| item["entity_id"] == "br-ba-salvador")
        .expect("Salvador present in materialized ranking");
    let packed = u8::try_from(ssa_item["disclosure_level1_packed_byte"].as_u64().unwrap()).unwrap();
    let cue = capiba_stoch::disclosure::Level1Cue::unpack(packed).expect("valid Level1Cue byte");
    assert_eq!(cue.binding_axis, capiba_stoch::disclosure::BindingAxisTag::Vital);

    // 8. DEC-003: Non-comparative diagnostic ordering in /api/reputation/rankings
    //    and preservation of peer-to-peer comparison in /api/municipalities/compare
    {
        let conn = capiba_store::db::open_connection(&db_path).expect("db");
        capiba_store::reputation_repo::refresh_territory_stoch_snapshot(&conn, "br-pe-recife")
            .expect("refresh recife snapshot");
    }
    let (st, terr_diag) = send(
        &app,
        Method::GET,
        "/api/reputation/rankings?entity_type=territory&limit=20",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let terr_arr = terr_diag.as_array().expect("terr diag array");
    let rec_pos = terr_arr
        .iter()
        .position(|x| x["entity_id"] == "br-pe-recife")
        .expect("recife present");
    let ssa_pos = terr_arr
        .iter()
        .position(|x| x["entity_id"] == "br-ba-salvador")
        .expect("salvador present");
    // Recife (vital + opacity) and Salvador (vital + blind spot) must precede territories without alerts
    assert!(
        rec_pos < ssa_pos,
        "Recife (vital+opacity) should precede Salvador (vital+blind_spot) in diagnostic priority"
    );
    if let Some(other_pos) = terr_arr.iter().position(|x| {
        x["entity_id"] != "br-pe-recife"
            && x["entity_id"] != "br-ba-salvador"
            && x["official_outcome_index"]["critical_vital_alert"] != true
    }) {
        assert!(ssa_pos < other_pos, "vital alert territories must precede non-alert territories");
    }

    let (st, auth_diag) = send(
        &app,
        Method::GET,
        "/api/reputation/rankings?entity_type=authority&limit=100",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let auth_arr = auth_diag.as_array().expect("auth diag array");
    let educ_pos = auth_arr
        .iter()
        .position(|x| x["entity_id"] == "sec-educ-recife")
        .expect("sec-educ-recife present");
    let co_pos = auth_arr
        .iter()
        .position(|x| x["entity_id"] == co_target_id)
        .expect("co_target present");
    // sec-educ-recife and co_target (Boundary / Decision 2-A A-mark) must precede entities without signals
    if let Some(zero_pos) = auth_arr
        .iter()
        .position(|x| x["reputation"]["total_signals"] == 0)
    {
        assert!(educ_pos < zero_pos, "educ_pos={educ_pos}, zero_pos={zero_pos}");
        assert!(co_pos < zero_pos, "co_pos={co_pos}, zero_pos={zero_pos}");
    }

    let (st, cmp) = send(
        &app,
        Method::GET,
        "/api/municipalities/compare?ids=br-pe-recife,br-ba-salvador",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "compare failed: {cmp}");
    assert_eq!(cmp.as_array().unwrap().len(), 2);

    // 7. DEC-032(c) pagination of /api/signals and DEC-037(b) public k-anonymity (without leaking reporter_pseudonym_hash)
    use tower::ServiceExt;
    let pg_req = axum::http::Request::builder()
        .method(Method::GET)
        .uri("/api/signals?territory_id=br-pe-recife&limit=2&cursor=0")
        .body(axum::body::Body::empty())
        .unwrap();
    let pg_resp = app.clone().oneshot(pg_req).await.expect("signals page resp");
    assert_eq!(pg_resp.status(), StatusCode::OK);
    let total_hdr: usize = pg_resp
        .headers()
        .get("x-capiba-total-count")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
        .expect("x-capiba-total-count");
    let next_cursor_hdr = pg_resp
        .headers()
        .get("x-capiba-next-cursor")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    assert!(total_hdr >= 3);
    assert_eq!(next_cursor_hdr.as_deref(), Some("2"));

    let (st_bad_cur, _) = send(&app, Method::GET, "/api/signals?cursor=not_an_int", None, None).await;
    assert_eq!(st_bad_cur, StatusCode::BAD_REQUEST);

    // k-anonymity (DEC-037(b)): public routes do not leak reporter_pseudonym_hash or raw pseudonyms
    let (_, sigs_pub) = send(&app, Method::GET, "/api/signals?territory_id=br-pe-recife", None, None).await;
    let sigs_str = serde_json::to_string(&sigs_pub).unwrap();
    assert!(!sigs_str.contains("reporter_pseudonym_hash"));
    assert!(!sigs_str.contains("codd-2a-rep-"));

    let (_, led_ver) = send(&app, Method::GET, "/api/ledger/verify", None, None).await;
    let led_str = serde_json::to_string(&led_ver).unwrap();
    assert!(!led_str.contains("reporter_pseudonym_hash"));
    assert!(!led_str.contains("codd-2a-rep-"));

    // 8. DEC-023 mandate_status filter + 400 rejection
    let (st_bad_ms, _) = send(
        &app,
        Method::GET,
        "/api/reputation/rankings?entity_type=mandate&mandate_status=bogus",
        None,
        None,
    )
    .await;
    assert_eq!(st_bad_ms, StatusCode::BAD_REQUEST);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn phase2_regulatory_inertia_parallel_gate_and_profile_enrichment() {
    use capiba_store::db::open_connection;
    use chrono::{Duration, Utc};

    let tmp = std::env::temp_dir().join(format!("capiba_p2_reg_inertia_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("reg_inertia.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    run_offline_fixture(&db_path, &static_dir).expect("offline fixture");

    {
        let conn = open_connection(&db_path).expect("open db");
        let old_ts = (Utc::now() - Duration::days(45)).to_rfc3339();
        conn.execute_batch(
            "INSERT OR IGNORE INTO authority_units (
                id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, sla_days, official_channels_json, active, created_at
             ) VALUES (
                'reg-p2-arpe', 'ARPE Reguladora Teste', 'executive', 'regulatory_agency', 'state', 1, 15, '{}', 1, '2026-12-08T00:00:00Z'
             );
             INSERT OR IGNORE INTO authority_territories (authority_unit_id, territory_id, coverage_role) VALUES
                ('reg-p2-arpe', 'br-pe-recife', 'primary');
             INSERT OR IGNORE INTO policy_domains (code, popular_label, loa_function_code, loa_subfunction_codes, pilot_priority, description) VALUES
                ('saneamento', 'Saneamento', '17', '512', 1, 'Saneamento');
             INSERT OR IGNORE INTO contractors (id, cnpj, legal_name, entity_kind, source_name, cnpj_root_8, created_at) VALUES
                ('ctr-reg-p2', '66778899000105', 'Concessionária Água Teste SA', 'empresa_privada', 'PNCP', '66778899', '2026-12-08T00:00:00Z');
             INSERT OR IGNORE INTO regulated_concessions (
                id, concession_code, concession_name, service_sector, policy_domain_code, contractor_id,
                operator_cnpj, cnpj_root_8, operator_name, granting_authority_id, regulator_authority_id,
                federative_sphere, status, source_name, metadata_json, updated_at
             ) VALUES (
                'conc-reg-p2', 'CONC-REG-01', 'Concessão Estadual Teste', 'saneamento', 'saneamento', 'ctr-reg-p2',
                '66778899000105', '66778899', 'Concessionária Água Teste SA', 'sec-educ-recife', 'reg-p2-arpe',
                'state', 'active', 'SNIS',
                '{\"tariff_hike_under_stress\":true,\"fines_imposed_cents\":10000000,\"fines_collected_cents\":1000000}',
                '2026-12-08T00:00:00Z'
             );
             INSERT OR IGNORE INTO field_audits_s3star (
                id, territory_id, quorum_count, pep_witness_count, finding_status, summary, created_at
             ) VALUES
                ('s3-reg-1', 'br-pe-recife', 2, 0, 'irregularity_found', 'Irregularidade 1', '2026-12-08T00:00:00Z'),
                ('s3-reg-2', 'br-pe-recife', 2, 0, 'access_denied', 'Recusa vistoria', '2026-12-08T00:00:00Z');",
        )
        .expect("seed regulatory inertia fixture");

        conn.execute(
            "INSERT INTO algedonic_signals (
                id, protocol_code, territory_id, policy_domain_code, demand_nature, federative_sphere,
                severity, summary, reporter_pseudonym_hash, primary_authority_unit_id, trust_tier,
                current_escalation_stage, created_at, updated_at, author_corroborate_nullifier,
                target_subject_kind, concession_id
             ) VALUES (
                'sig-reg-p2-1', 'CAP-2026-REG-P2-1', 'br-pe-recife', 'saneamento', 'service_or_infrastructure_gap', 'state',
                4, 'Falha contínua no serviço regulado.', 'rep-reg-p2', 'reg-p2-arpe', 'corroborated',
                1, ?1, ?1, 'null-reg-p2-1', 'concession_operator', 'conc-reg-p2'
             )",
            rusqlite::params![old_ts],
        )
        .expect("insert open signal for regulator");

        conn.execute_batch(
            "INSERT INTO authority_events (id, signal_id, authority_unit_id, event_kind, stage, summary, verified_by_authority, created_at) VALUES
                ('ev-reg-1', 'sig-reg-p2-1', 'reg-p2-arpe', 'authority_response', 1, 'Protocolo recebido sem ação.', 0, '2026-12-08T00:00:00Z'),
                ('ev-reg-2', 'sig-reg-p2-1', 'reg-p2-arpe', 'authority_response', 1, 'Aguardando parecer interno.', 0, '2026-12-08T00:01:00Z'),
                ('ev-reg-3', 'sig-reg-p2-1', 'reg-p2-arpe', 'response_contested_by_community', 1, 'Comunidade contestou resposta protelatória.', 0, '2026-12-08T00:02:00Z');",
        )
        .expect("insert protelatory responses");
    }

    let state = AppState::new(
        db_path,
        static_dir,
        web_dir,
        String::from("p2-reg-salt"),
        "p2-reg-seed",
    )
    .expect("state");
    let app = create_router(state);

    // 1. Direct regulatory-inertia endpoint
    let (st, reg_in) = send(
        &app,
        Method::GET,
        "/api/reputation/regulatory-inertia?authority_id=reg-p2-arpe",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "regulatory-inertia failed: {reg_in}");
    assert_eq!(reg_in["parallel_gate_triggered"], true);
    assert_eq!(reg_in["parallel_gate_s1_to_s2_s3"]["triggered"], true);
    assert_eq!(reg_in["tariff_hike_under_stress_flag"], true);
    assert_eq!(reg_in["fines_imposed_cents"], 10_000_000);
    assert_eq!(reg_in["fines_collected_cents"], 1_000_000);
    assert!(reg_in["protelatory_response_ppm"].as_i64().unwrap() > 0);
    assert!(reg_in["max_response_sla_days"].as_i64().unwrap() >= 44);

    // 2. Authority profile enriches with regulatory_inertia
    let (st_a, prof_a) = send(
        &app,
        Method::GET,
        "/api/reputation/authority/reg-p2-arpe",
        None,
        None,
    )
    .await;
    assert_eq!(st_a, StatusCode::OK, "authority profile failed: {prof_a}");
    assert_eq!(
        prof_a["regulatory_inertia"]["parallel_gate_triggered"],
        true
    );

    // 3. Territory profile enriches with both regulatory_inertia and intersectional_equity
    let (st_t, prof_t) = send(
        &app,
        Method::GET,
        "/api/reputation/territory/br-pe-recife",
        None,
        None,
    )
    .await;
    assert_eq!(st_t, StatusCode::OK, "territory profile failed: {prof_t}");
    assert_eq!(
        prof_t["regulatory_inertia"]["parallel_gate_triggered"],
        true
    );
    assert!(prof_t["intersectional_equity"].is_object());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn phase3_participatory_validation_evaluate_enforces_stop_the_line_safety_and_voice_fallback() {
    let tmp = std::env::temp_dir().join(format!("capiba_p3_part_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let db_path = tmp.join("part.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    run_offline_fixture(&db_path, &static_dir).expect("offline fixture");

    let state = AppState::new(
        db_path,
        static_dir,
        web_dir,
        String::from("p3-part-salt"),
        "p3-part-seed",
    )
    .expect("state");
    let app = create_router(state);

    let slots = [
        ("N", "AM", "amazonia"),
        ("NE", "PE", "caatinga"),
        ("CO", "GO", "cerrado"),
        ("SE", "MG", "mata-atlantica"),
        ("S", "RS", "pampa"),
    ];
    let make_sessions = || -> Vec<Value> {
        (0..60_usize)
            .map(|i| {
                let (reg, uf, biome) = slots[i % slots.len()];
                json!({
                    "session_id": format!("sess-{i:03}"),
                    "macro_region": reg,
                    "uf": uf,
                    "biome_key": biome,
                    "has_associative_or_council_link": i % 2 == 1,
                    "low_education": i < 30,
                    "plain_guide_active": true,
                    "task1_completed": true,
                    "task2_completed": true,
                    "task3_completed": true,
                    "task4_completed": true,
                    "technical_jargon_leaks": 0,
                    "regional_voice_comprehension_ppm": 900_000,
                    "expression_confusion_count": 0,
                    "safety_audit": {
                        "pwa_installed_in_coercion_area": false,
                        "real_cpf_used": false,
                        "local_storage_wiped": true
                    }
                })
            })
            .collect()
    };

    // 1. Unauthenticated request -> 401
    let (st_unauth, _) = send(
        &app,
        Method::POST,
        "/api/curation/participatory-validation/evaluate",
        None,
        Some(json!({ "wave": "wave2_continuous", "sessions": [] })),
    )
    .await;
    assert_eq!(st_unauth, StatusCode::UNAUTHORIZED);

    // Register citizen session
    let (st_reg, reg) = send(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        Some(json!({
            "cpf": "52998224725",
            "password": "senha-part-123",
            "display_name": "Curadora Onda 2",
            "housing_status": "unhoused_nomadic_choice",
            "territory_id": "br-pe-recife"
        })),
    )
    .await;
    assert_eq!(st_reg, StatusCode::CREATED);
    let tok = reg["access_token"].as_str().unwrap().to_owned();

    // 2. Passing national sample with localized voice fallback directive (PE/caatinga < 750k)
    let mut passing_sessions = make_sessions();
    for s in &mut passing_sessions {
        if s["uf"] == "PE" && s["biome_key"] == "caatinga" {
            s["regional_voice_comprehension_ppm"] = json!(650_000);
        }
    }
    let (st_ok, rep_ok) = send(
        &app,
        Method::POST,
        "/api/curation/participatory-validation/evaluate",
        Some(&tok),
        Some(json!({
            "wave": "wave2_continuous",
            "sessions": passing_sessions
        })),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK, "evaluate failed: {rep_ok}");
    assert_eq!(rep_ok["wave"], "wave2_continuous");
    assert_eq!(rep_ok["sample_valid"], true);
    assert_eq!(rep_ok["safety_audit_passed"], true);
    assert_eq!(rep_ok["stop_the_line_triggered"], false);
    assert_eq!(rep_ok["release_approved"], true);
    assert_eq!(rep_ok["release_blocked"], false);
    let fallbacks = rep_ok["localized_voice_fallbacks"].as_array().unwrap();
    assert_eq!(fallbacks.len(), 1);
    assert_eq!(fallbacks[0]["uf"], "PE");
    assert_eq!(fallbacks[0]["biome_key"], "caatinga");
    assert_eq!(fallbacks[0]["fallback_to_neutral_plain_language"], true);

    // 3. Stop-the-Line: Task 1 < 80% and plainGuide jargon leaks
    let mut stop_sessions = make_sessions();
    for s in stop_sessions.iter_mut().take(15) {
        s["task1_completed"] = json!(false);
    }
    stop_sessions[0]["technical_jargon_leaks"] = json!(2);
    let (st_stop, rep_stop) = send(
        &app,
        Method::POST,
        "/api/curation/participatory-validation/evaluate",
        Some(&tok),
        Some(json!({
            "wave": "wave1_pre_beta",
            "sessions": stop_sessions
        })),
    )
    .await;
    assert_eq!(st_stop, StatusCode::OK);
    assert_eq!(rep_stop["stop_the_line_triggered"], true);
    assert_eq!(rep_stop["release_blocked"], true);
    assert_eq!(rep_stop["release_approved"], false);
    let reasons = rep_stop["stop_the_line_reasons"].as_array().unwrap();
    assert!(reasons.iter().any(|r| r["reason"] == "task1_below_threshold"));
    assert!(reasons.iter().any(|r| r["reason"] == "technical_jargon_leak_in_plain_guide"));

    // 4. Ethical FieldProtocolSafetyAudit violation rejects sessions & blocks release
    let mut unsafe_sessions = make_sessions();
    unsafe_sessions[0]["safety_audit"] = json!({
        "pwa_installed_in_coercion_area": true,
        "real_cpf_used": false,
        "local_storage_wiped": true
    });
    unsafe_sessions[1]["safety_audit"] = json!({
        "pwa_installed_in_coercion_area": false,
        "real_cpf_used": true,
        "local_storage_wiped": false
    });
    let (st_unsafe, rep_unsafe) = send(
        &app,
        Method::POST,
        "/api/curation/participatory-validation/evaluate",
        Some(&tok),
        Some(json!({
            "wave": "wave2_continuous",
            "sessions": unsafe_sessions
        })),
    )
    .await;
    assert_eq!(st_unsafe, StatusCode::OK);
    assert_eq!(rep_unsafe["safety_audit_passed"], false);
    assert_eq!(rep_unsafe["rejected_sessions_count"], 2);
    assert_eq!(rep_unsafe["coercion_area_violations"], 1);
    assert_eq!(rep_unsafe["real_cpf_violations"], 1);
    assert_eq!(rep_unsafe["unwiped_storage_violations"], 1);
    assert_eq!(rep_unsafe["release_blocked"], true);

    let _ = std::fs::remove_dir_all(&tmp);
}

