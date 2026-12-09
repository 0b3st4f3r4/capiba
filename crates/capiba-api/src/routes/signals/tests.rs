#![forbid(unsafe_code)]

//! Unit tests for signal routing and dispatch-pack helpers.

use serde_json::json;

use super::queries::{format_ppm_pct, format_top_legislators_section};
use super::workflow::extract_authority_pubkeys;

#[test]
fn format_ppm_pct_handles_some_and_none() {
    assert_eq!(format_ppm_pct(Some(125_000)), "12.5% (125000 ppm)");
    assert_eq!(format_ppm_pct(None), "N/D");
}

#[test]
fn format_top_legislators_section_reports_empty_state() {
    let rendered = format_top_legislators_section(&[]);
    assert!(rendered.contains("top_legislators = []"));
    assert!(rendered.contains("sync-tse-dump"));
}

#[test]
fn extract_authority_pubkeys_filters_valid_hex_keys() {
    let valid_hex = "ab".repeat(32);
    let channels = json!({
        "public_key_hex": valid_hex.to_uppercase(),
        "ed25519_pubkey_hex": "not-a-hex-key",
        "public_key_pem": "-----BEGIN PUBLIC KEY-----"
    });
    assert_eq!(extract_authority_pubkeys(&channels), vec![valid_hex]);
}

#[test]
fn contract_subject_nullifier_scope_deduplicates_across_signals() {
    use super::submit::contract_subject_nullifier_scope;
    assert_eq!(
        contract_subject_nullifier_scope(
            Some("public_contract"),
            None,
            Some(" ct-01 "),
            Some("ctr-1"),
            None,
            None,
            Some("fac-1"),
        )
        .as_deref(),
        Some("sumula227:contract:ct-01")
    );
    assert_eq!(
        contract_subject_nullifier_scope(
            Some("concession_operator"),
            Some("conc-9"),
            Some("ct-01"),
            None,
            None,
            None,
            None,
        )
        .as_deref(),
        Some("sumula227:concession:conc-9")
    );
    assert_eq!(
        contract_subject_nullifier_scope(
            Some("public_service"),
            None,
            None,
            None,
            None,
            None,
            Some("fac-1"),
        ),
        None
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn fase0_osc_ed25519_retract_3rd_party_dossier_sumula227_and_safe_channel_quota() {
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use capiba_core::sha256::sha256_hex;
    use capiba_store::db::{init_schema, open_connection};
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::{Value, json};
    use tower::ServiceExt;

    let tmp = std::env::temp_dir().join(format!(
        "capiba_f0_unit_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .subsec_nanos()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let db_path = tmp.join("civic.db");
    let static_dir = tmp.join("static");
    let web_dir = tmp.join("web");
    std::fs::create_dir_all(&static_dir).expect("static");
    std::fs::create_dir_all(&web_dir).expect("web");

    let osc1_sk = SigningKey::from_bytes(&[11u8; 32]);
    let osc1_pk = hex::encode(osc1_sk.verifying_key().to_bytes());
    let osc3_sk = SigningKey::from_bytes(&[33u8; 32]);
    let osc3_pk = hex::encode(osc3_sk.verifying_key().to_bytes());
    let op_sk = SigningKey::from_bytes(&[55u8; 32]);
    let op_pk = hex::encode(op_sk.verifying_key().to_bytes());

    {
        let conn = open_connection(&db_path).expect("open");
        init_schema(&conn).expect("init");
        conn.execute_batch(&format!(
            "INSERT OR IGNORE INTO policy_domains (code, popular_label, loa_function_code, loa_subfunction_codes, pilot_priority, description) VALUES
                ('educacao', 'Educação', '12', '361', 1, 'Educação');
             INSERT INTO territories (id, parent_id, level, name, created_at) VALUES
                ('br', NULL, 'country', 'Brasil', '2026-01-01T00:00:00Z'),
                ('br-pe', 'br', 'state', 'Pernambuco', '2026-01-01T00:00:00Z'),
                ('br-pe-rec', 'br-pe', 'municipality', 'Recife', '2026-01-01T00:00:00Z');
             INSERT INTO territory_indicators (territory_id, metric_key, metric_value_x10000, unit, reference_year, source_name, updated_at) VALUES
                ('br-pe-rec', 'populacao_total', 15000000000, 'hab', 2024, 'IBGE', '2026-01-01T00:00:00Z');
             INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, active, can_receive_direct_dispatch, sla_days, created_at) VALUES
                ('au-pref', 'Prefeitura Recife', 'executive', 'executive_head', 'municipal', 1, 1, 15, '2026-01-01T00:00:00Z'),
                ('au-tce', 'TCE-PE', 'audit_and_control', 'audit_court', 'state', 1, 1, 15, '2026-01-01T00:00:00Z');
             INSERT INTO authority_territories (authority_unit_id, territory_id) VALUES ('au-pref', 'br-pe-rec'), ('au-tce', 'br-pe');
             INSERT INTO competence_routing_rules (id, policy_domain_code, demand_nature, federative_sphere, target_unit_kind, target_scope_level, authority_unit_id, raci_role, activation_stage, include_top_k_legislators, notes) VALUES
                ('r1', 'educacao', 'service_or_infrastructure_gap', 'municipal', 'executive_head', 'municipal', 'au-pref', 'primary_executor', 1, 0, 'Exec');
             INSERT INTO community_orgs (id, name, territory_id, org_type, verification_status, public_key_pem, created_at) VALUES
                ('osc-1', 'OSC Um', 'br-pe-rec', 'osc', 'verified', '{osc1_pk}', '2026-01-01T00:00:00Z'),
                ('osc-3', 'OSC Terceira', 'br-pe-rec', 'osc', 'verified', '{osc3_pk}', '2026-01-01T00:00:00Z');
             INSERT INTO contractors (id, cnpj, legal_name, entity_kind, source_name, cnpj_root_8, created_at) VALUES
                ('ctr-u1', '12345678000199', 'Empresa F0 LTDA', 'empresa_privada', 'PNCP', '12345678', '2026-01-01T00:00:00Z');
             INSERT INTO public_contracts (id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code, object_summary, initial_value_cents, start_date, status, source_name, updated_at) VALUES
                ('ct-u1', 'CT-U1', 'ctr-u1', 'au-pref', 'br-pe-rec', 'educacao', 'Merenda', 50000000, '2026-01-01', 'active', 'PNCP', '2026-01-01T00:00:00Z');"
        ))
        .expect("seed");
    }

    let mut state = crate::state::AppState::new(
        db_path.clone(),
        static_dir,
        web_dir,
        String::from("unit-salt"),
        "unit-seed",
    )
    .expect("state");
    state.operator_public_keys_hex = vec![op_pk.clone()];
    let app = crate::create_router(state);

    let call = |method: Method, uri: &str, tok: Option<&str>, hdrs: &[(&str, &str)], body: Option<Value>| {
        let app = app.clone();
        let tok_o = tok.map(str::to_owned);
        let hdrs_o: Vec<(String, String)> = hdrs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let uri_o = uri.to_owned();
        async move {
            let mut b = Request::builder().method(method).uri(uri_o);
            if let Some(t) = tok_o {
                b = b.header("authorization", format!("Bearer {t}"));
            }
            for (k, v) in hdrs_o {
                b = b.header(k, v);
            }
            let req = if let Some(v) = body {
                b.header("content-type", "application/json")
                    .body(Body::from(v.to_string()))
                    .unwrap()
            } else {
                b.body(Body::empty()).unwrap()
            };
            let resp = app.oneshot(req).await.unwrap();
            let st = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 64).await.unwrap();
            let json_v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            (st, json_v)
        }
    };

    let (st_reg, reg) = call(
        Method::POST,
        "/api/auth/register",
        None,
        &[],
        Some(json!({
            "cpf": "52998224725",
            "password": "senha-unit-123",
            "display_name": "Cidada Unit",
            "housing_status": "unhoused_nomadic_choice",
            "territory_id": "br-pe-rec"
        })),
    )
    .await;
    assert_eq!(st_reg, StatusCode::CREATED, "reg failed: {reg}");
    let tok = reg["access_token"].as_str().unwrap().to_owned();

    // 1. Citizen creates contract signal; 5 signals by SAME citizen still fail K=5
    let mut sid_first = String::new();
    for i in 0..5 {
        let (st_s, s_res) = call(
            Method::POST,
            "/api/signals",
            Some(&tok),
            &[],
            Some(json!({
                "territory_id": "br-pe-rec",
                "policy_domain_code": "educacao",
                "severity": 4,
                "summary": format!("Atraso #{i} na entrega de merenda contratada."),
                "target_subject_kind": "public_contract",
                "contract_id": "ct-u1"
            })),
        )
        .await;
        assert_eq!(st_s, StatusCode::CREATED, "create failed: {s_res}");
        if i == 0 {
            sid_first = s_res["signal_id"].as_str().unwrap().to_owned();
        }
    }

    // 2. Citizen token WITHOUT OSC Ed25519 cannot corroborate as community_org or add_authority -> 401
    let (st_spoof_corr, _) = call(
        Method::POST,
        &format!("/api/signals/{sid_first}/corroborate"),
        Some(&tok),
        &[],
        Some(json!({
            "corroborator_type": "community_org",
            "community_org_id": "osc-1"
        })),
    )
    .await;
    assert_eq!(st_spoof_corr, StatusCode::UNAUTHORIZED);

    let (st_spoof_auth, _) = call(
        Method::POST,
        &format!("/api/signals/{sid_first}/authorities"),
        Some(&tok),
        &[],
        Some(json!({
            "authority_unit_id": "au-tce",
            "raci_role": "audit_control",
            "activation_stage": 1,
            "added_by_org_id": "osc-1",
            "justification": "Tentativa sem chave OSC"
        })),
    )
    .await;
    assert_eq!(st_spoof_auth, StatusCode::UNAUTHORIZED);

    // Valid Ed25519 corroboration by osc-1 succeeds
    let corr_n = "osc1-corr-1";
    let corr_msg = format!("capiba:corroborate-org:v1|{sid_first}|osc-1|{corr_n}");
    let corr_sig = hex::encode(osc1_sk.sign(corr_msg.as_bytes()).to_bytes());
    let (st_osc_corr, _) = call(
        Method::POST,
        &format!("/api/signals/{sid_first}/corroborate"),
        None,
        &[
            ("x-capiba-org-pubkey", &osc1_pk),
            ("x-capiba-org-signature", &corr_sig),
            ("x-capiba-nonce", corr_n),
        ],
        Some(json!({
            "corroborator_type": "community_org",
            "community_org_id": "osc-1"
        })),
    )
    .await;
    assert_eq!(st_osc_corr, StatusCode::OK);

    // 3. issue_dossier_handler blocks citizen (403) on pre-quorum Súmula 227 contract signal,
    //    even after osc-1 promoted it to alert_ready! Operator succeeds (200).
    let (st_dos_cit, _) = call(
        Method::POST,
        &format!("/api/signals/{sid_first}/dossier"),
        Some(&tok),
        &[],
        None,
    )
    .await;
    assert_eq!(st_dos_cit, StatusCode::FORBIDDEN);

    let op_n = "op-dos-1";
    let op_msg = format!("capiba:dossier:v1|{sid_first}|{op_n}");
    let op_sig = hex::encode(op_sk.sign(op_msg.as_bytes()).to_bytes());
    let (st_dos_op, _) = call(
        Method::POST,
        &format!("/api/signals/{sid_first}/dossier"),
        None,
        &[
            ("x-capiba-operator-pubkey", &op_pk),
            ("x-capiba-operator-sig", &op_sig),
            ("x-capiba-nonce", op_n),
        ],
        None,
    )
    .await;
    assert_eq!(st_dos_op, StatusCode::OK);

    // 4. Third-party OSC (osc-3) with valid own Ed25519 key CANNOT retract signal it didn't originate/corroborate -> 403!
    let ret_n = "osc3-retract-1";
    let ret_msg = format!("capiba:osc-retract:v1|{sid_first}|osc-3|{ret_n}");
    let ret_sig = hex::encode(osc3_sk.sign(ret_msg.as_bytes()).to_bytes());
    let (st_ret_3rd, _) = call(
        Method::POST,
        &format!("/api/signals/{sid_first}/retract"),
        None,
        &[
            ("x-capiba-org-pubkey", &osc3_pk),
            ("x-capiba-org-signature", &ret_sig),
            ("x-capiba-nonce", ret_n),
        ],
        Some(json!({
            "community_org_id": "osc-3",
            "summary": "OSC terceira tentando retratar sinal alheio."
        })),
    )
    .await;
    assert_eq!(st_ret_3rd, StatusCode::FORBIDDEN);

    // 5. Safe-channel HTTP endpoint enforces server-salted box_quota_hmac against flood (9th -> 429)
    for idx in 0..8 {
        let (st_sc, _) = call(
            Method::POST,
            "/api/safe-channel/messages",
            None,
            &[],
            Some(json!({
                "super_bucket": 1,
                "day_epoch": 20800,
                "box_quota_hmac": sha256_hex(b"attacker-client-hmac"),
                "payload_b64": format!("cGFja2V0X3t9_{idx}"),
                "padded_len": 128
            })),
        )
        .await;
        assert_eq!(st_sc, StatusCode::OK);
    }
    let (st_sc_flood, _) = call(
        Method::POST,
        "/api/safe-channel/messages",
        None,
        &[],
        Some(json!({
            "super_bucket": 1,
            "day_epoch": 20800,
            "box_quota_hmac": sha256_hex(b"attacker-client-hmac"),
            "payload_b64": "Zmxvb2RfOV9ibG9ja2Vk",
            "padded_len": 128
        })),
    )
    .await;
    assert_eq!(st_sc_flood, StatusCode::TOO_MANY_REQUESTS);

    let _ = std::fs::remove_dir_all(&tmp);
}
