#![forbid(unsafe_code)]
#![cfg(feature = "postgres")]

//! Teste E2E real contra PostgreSQL 16 (`CAPIBA_REQUIRE_PG_TESTS=1`) validando:
//! - `AppState::civic_sql_db()` em modo `CAPIBA_OLTP_BACKEND=postgres`;
//! - `GET /api/lakehouse/graph/{kind}/{id}` usando `CsrCivicGraph::rebuild_from_sql` sem `run_db`;
//! - `scheduler.rs`: `run_merkle_anchor_once_store`, `run_merkle_anchor_once_db`,
//!   `run_distributed_frost_ceremony_once_db` (lendo ledger do Postgres) e `checkpoint_wal_on_shutdown_db`;
//! - `sync.rs`: `emit_outbox_event_db` + `run_s2_sync_cycle_with_store` sincronizando eventos
//!   de um nó HTTP TCP real para dentro do PostgreSQL.

use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use capiba_api::federation_client::{
    FederationClientConfig, FederationHttpClient, FederationPeerEndpoint,
};
use capiba_api::mtls::MtlsConfig;
use capiba_api::scheduler::{
    checkpoint_wal_on_shutdown_db, read_merkle_anchors, run_distributed_frost_ceremony_once_db,
    run_merkle_anchor_once_db, run_merkle_anchor_once_store,
};
use capiba_api::sync::{emit_outbox_event_db, run_s2_sync_cycle_with_store};
use capiba_api::{AppState, create_router};
use capiba_federation::{GuardianNodeInfo, LockFreeMetrics};
use capiba_stoch::crdt::StoreCarryQueue;
use capiba_store::env_file::EnvSource;
use capiba_store::federation_sync_repo::{FederationOutboxEvent, FederationPeerRow};
use capiba_store::pqc::HybridKeypair;
use capiba_store::sql_db::SqlParam;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tower::ServiceExt;

fn make_env(entries: &[(&str, String)]) -> EnvSource {
    let mut lines = String::new();
    for (k, v) in entries {
        lines.push_str(k);
        lines.push('=');
        lines.push_str(v);
        lines.push('\n');
    }
    EnvSource::parse(&lines)
}

fn web_dir_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn postgres_state_graph_scheduler_and_s2_sync_e2e() {
    let require_pg = std::env::var("CAPIBA_REQUIRE_PG_TESTS").as_deref() == Ok("1");
    let pg_url = match std::env::var("CAPIBA_TEST_POSTGRES_URL") {
        Ok(v) if !v.trim().is_empty() => v,
        _ if require_pg => {
            panic!("CAPIBA_REQUIRE_PG_TESTS=1 exige CAPIBA_TEST_POSTGRES_URL definida");
        }
        _ => return,
    };

    let tmp = std::env::temp_dir().join(format!("capiba_pg_api_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir tmp");

    let env_pg = make_env(&[
        ("CAPIBA_NODE_ROLE", String::from("regional_s1")),
        ("CAPIBA_NODE_ID", String::from("node-pg-e2e")),
        ("CAPIBA_OLTP_BACKEND", String::from("postgres")),
        ("CAPIBA_DATABASE_URL", pg_url.clone()),
        ("CAPIBA_DB_PATH", tmp.join("unused_sqlite.db").display().to_string()),
        ("CAPIBA_CUSTODY_PATH", tmp.join("pg_custody.redb").display().to_string()),
        ("CAPIBA_STATIC_DATA_DIR", tmp.join("static").display().to_string()),
        ("CAPIBA_WEB_DIR", web_dir_path().display().to_string()),
        ("CAPIBA_SALT", String::from("pg-api-e2e-salt")),
        ("CAPIBA_SIGNING_SEED", String::from("pg-api-e2e-signing-seed-v1")),
    ]);

    let state = AppState::from_env_source(&env_pg).expect("AppState postgres");
    state.ensure_oltp_schema().await.expect("ensure_oltp_schema");

    let db = state.civic_sql_db().expect("civic_sql_db");
    assert!(db.is_postgres());

    // Limpa e semeia base mínima no PostgreSQL real
    let pool = db.pg_pool().expect("pg pool");
    let client = pool.get().await.expect("pg client");
    client
        .batch_execute(
            "TRUNCATE TABLE federation_applied_events, federation_peer_cursors, federation_outbox_events,
             federation_peers, algedonic_notifications, temporal_vault_seals,
             s3star_witness_attestations, field_audits_s3star, contract_facilities,
             public_contracts, contractor_partners_qsa, contractors, parliamentary_amendments,
             mandates, community_org_rehab_states, equivocation_certificates, signal_community_attestations,
             consumed_capabilities, authority_events, signal_corroborations,
             signal_authority_targets, algedonic_signals, community_orgs,
             territory_stoch_snapshots, territory_data_provenance, territory_indicators,
             budget_execution_loa, authority_territories, authority_units, public_facilities,
             competence_routing_rules, ledger_checkpoints, audit_ledger, territories
             RESTART IDENTITY CASCADE;",
        )
        .await
        .expect("truncate pg");
    drop(client);

    db.in_transaction(|tx| {
        tx.execute(
            "INSERT INTO territories (id, parent_id, level, name, created_at)
             VALUES ('br-pe-recife', NULL, 'municipality', 'Recife', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, sla_days, active, created_at)
             VALUES ('sec-educ-recife', 'Secretaria de Educação do Recife', 'executive', 'secretariat_or_ministry', 'municipal', 1, 15, 1, '2026-01-01T00:00:00Z')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role)
             VALUES ('sec-educ-recife', 'br-pe-recife', 'primary')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO competence_routing_rules (id, policy_domain_code, demand_nature, federative_sphere, target_unit_kind, target_scope_level, authority_unit_id, raci_role, activation_stage, include_top_k_legislators, notes)
             VALUES ('r-pg-edu', 'educacao', 'service_or_infrastructure_gap', 'municipal', 'secretariat_or_ministry', 'municipal', 'sec-educ-recife', 'primary_executor', 1, 0, 'PG E2E')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO contractors (id, cnpj, legal_name, trade_name, entity_kind, source_name, created_at)
             VALUES ('ctr-pg-api-1', '11.222.333/0001-81', 'Construtora PG Um', 'PG Um', 'empresa_privada', 'PNCP', '2026-01-01T00:00:00Z'),
                    ('ctr-pg-api-2', '22.333.444/0001-92', 'Construtora PG Dois', 'PG Dois', 'empresa_privada', 'PNCP', '2026-01-01T00:00:00Z')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO mandates (id, authority_unit_id, holder_name, role_title, term_start, status, created_at)
             VALUES ('mand-pg-1', 'sec-educ-recife', 'Joao Sócio Parlamentar', 'Vereador', '2025-01-01', 'active', '2025-01-01T00:00:00Z')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO contractor_partners_qsa (contractor_id, partner_name, partner_doc_hash, role_description, reference_year, source_name)
             VALUES ('ctr-pg-api-1', 'Joao Sócio Parlamentar', 'doc-joao-pg', 'Sócio', 2025, 'RFB'),
                    ('ctr-pg-api-2', 'Joao Sócio Parlamentar', 'doc-joao-pg', 'Sócio', 2025, 'RFB')",
            &[],
        )?;
        tx.execute(
            "INSERT INTO public_contracts (id, contract_number, contractor_id, authority_unit_id, territory_id, policy_domain_code, object_summary, initial_value_cents, amendments_value_cents, paid_value_cents, start_date, status, source_name, updated_at)
             VALUES ('pc-pg-api-1', 'CT-PG-API-1', 'ctr-pg-api-1', 'sec-educ-recife', 'br-pe-recife', 'educacao', 'Manutenção escolar PG', 750000, 0, 250000, '2026-01-05', 'active', 'PNCP', '2026-01-05T00:00:00Z')",
            &[],
        )?;
        Ok(())
    })
    .expect("seed pg api");

    // 1. Rota /api/lakehouse/graph/* reconstrói CSR via CivicSqlDb (Postgres) sem run_db
    let app = create_router(state.clone());
    let req = Request::builder()
        .method(Method::GET)
        .uri("/api/lakehouse/graph/contractor/ctr-pg-api-1?max_hops=3")
        .body(Body::empty())
        .expect("req");
    let resp = app.clone().oneshot(req).await.expect("oneshot graph");
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("bytes");
    let graph_json: Value = serde_json::from_slice(&body_bytes).expect("json");
    assert_eq!(graph_json["homonymy_verification_required"], true);
    assert!(!graph_json["shared_partner_rings"].as_array().unwrap().is_empty());

    // 2. Scheduler: Merkle Anchor PQC (store + db) + WAL checkpoint no-op em Postgres
    let anchor_path = tmp.join("pg_merkle_anchors.jsonl");
    state
        .oltp
        .append_event("pg_anchor_probe_1", "br-pe-recife", &json!({"n": 1}), None)
        .await
        .expect("append ev1");
    let rec1 = run_merkle_anchor_once_store(
        state.oltp.as_ref(),
        &anchor_path,
        Arc::clone(&state.keypair),
    )
    .await
    .expect("anchor store")
    .expect("anchor rec1");
    assert_eq!(rec1.seq_end, 1);

    state
        .oltp
        .append_event("pg_anchor_probe_2", "br-pe-recife", &json!({"n": 2}), None)
        .await
        .expect("append ev2");
    let rec2 = run_merkle_anchor_once_db(&db, &anchor_path, state.keypair.as_ref())
        .expect("anchor db")
        .expect("anchor rec2");
    assert_eq!(rec2.seq_end, 2);
    assert_eq!(read_merkle_anchors(&anchor_path, 10).len(), 2);
    checkpoint_wal_on_shutdown_db(&db, None);

    // 3. Scheduler: run_distributed_frost_ceremony_once_db lendo ledger do Postgres e executando FROST 3-de-5
    let mut guardian_infos = Vec::new();
    let mut peer_endpoints = Vec::new();
    let mut server_handles = Vec::new();
    for idx in 1..=5_u16 {
        let g_dir = tmp.join(format!("pg_guardian_{idx}"));
        std::fs::create_dir_all(&g_dir).expect("mkdir g");
        let seed = format!("pg-frost-guardian-{idx}");
        let kp = HybridKeypair::from_seed_material(&seed).expect("kp");
        let pk_info = kp.public_key_info();
        let g_env = make_env(&[
            ("CAPIBA_NODE_ROLE", String::from("frost_guardian")),
            ("CAPIBA_NODE_ID", format!("pg-guardian-{idx}")),
            ("CAPIBA_DB_PATH", g_dir.join("g.db").display().to_string()),
            ("CAPIBA_STATIC_DATA_DIR", g_dir.join("static").display().to_string()),
            ("CAPIBA_WEB_DIR", web_dir_path().display().to_string()),
            ("CAPIBA_SALT", format!("salt-g-{idx}")),
            ("CAPIBA_SIGNING_SEED", seed),
        ]);
        let g_state = AppState::from_env_source(&g_env).expect("g state");
        let g_app = create_router(g_state);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let base_url = format!("http://{addr}");
        server_handles.push(tokio::spawn(async move {
            let _ = axum::serve(listener, g_app).await;
        }));
        guardian_infos.push(GuardianNodeInfo {
            node_id: format!("pg-guardian-{idx}"),
            frost_identifier: idx,
            endpoint_url: base_url.clone(),
            ed25519_public_key_hex: pk_info.ed25519_public_key_hex,
            ml_dsa_65_public_key_hex: Some(pk_info.ml_dsa_65_public_key_hex),
            region_uf: Some(String::from("PE")),
            active: true,
        });
        peer_endpoints.push(FederationPeerEndpoint {
            guardian_id: idx,
            base_url,
            node_id: Some(format!("pg-guardian-{idx}")),
        });
    }
    let fed_client = FederationHttpClient::new(&MtlsConfig::default()).expect("fed client");
    fed_client
        .init_and_provision_dkg(
            &peer_endpoints[0].base_url,
            1,
            3,
            &guardian_infos,
            &peer_endpoints,
            None,
        )
        .await
        .expect("dkg");
    let client_cfg = FederationClientConfig {
        peers: peer_endpoints.clone(),
        coordinator_url: Some(peer_endpoints[0].base_url.clone()),
        frost_epoch: 1,
        frost_threshold: Some(3),
        territory_scope: String::from("BR"),
        ceremony_interval_secs: 0,
        solar_poll_interval_secs: 0,
        solar_telemetry_source: None,
        solar_target_urls: vec![],
    };
    let frost_outcome = run_distributed_frost_ceremony_once_db(
        &fed_client,
        &db,
        &peer_endpoints[0].base_url,
        &client_cfg,
        3,
    )
    .await
    .expect("frost from pg ledger");
    assert_eq!(frost_outcome.finalized_envelope.merkle_root_hex, rec2.merkle_root);
    assert_eq!(frost_outcome.finalized_envelope.ledger_seq, 2);
    for h in server_handles {
        h.abort();
    }

    // 4. Sync S2: emit_outbox_event_db em Postgres + run_s2_sync_cycle_with_store puxando de par HTTP real para Postgres
    let peer_dir = tmp.join("peer_sqlite_a");
    std::fs::create_dir_all(&peer_dir).expect("mkdir peer");
    let peer_db_path = peer_dir.join("peer_a.db");
    let peer_seed = "peer-sqlite-a-seed-v1";
    let peer_env = make_env(&[
        ("CAPIBA_NODE_ROLE", String::from("regional_s1")),
        ("CAPIBA_NODE_ID", String::from("node-sqlite-peer-a")),
        ("CAPIBA_DB_PATH", peer_db_path.display().to_string()),
        ("CAPIBA_STATIC_DATA_DIR", peer_dir.join("static").display().to_string()),
        ("CAPIBA_WEB_DIR", web_dir_path().display().to_string()),
        ("CAPIBA_SALT", String::from("peer-salt")),
        ("CAPIBA_SIGNING_SEED", String::from(peer_seed)),
    ]);
    let peer_state = AppState::from_env_source(&peer_env).expect("peer state");
    {
        let conn = capiba_store::db::open_connection(&peer_db_path).expect("open peer db");
        conn.execute_batch(
            "INSERT INTO territories (id, parent_id, level, name, created_at)
             VALUES ('br-pe-recife', NULL, 'municipality', 'Recife', '2026-01-01T00:00:00Z')
             ON CONFLICT(id) DO NOTHING;
             INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, can_receive_direct_dispatch, sla_days, active, created_at)
             VALUES ('sec-educ-recife', 'Secretaria de Educação do Recife', 'executive', 'secretariat_or_ministry', 'municipal', 1, 15, 1, '2026-01-01T00:00:00Z')
             ON CONFLICT(id) DO NOTHING;
             INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role)
             VALUES ('sec-educ-recife', 'br-pe-recife', 'primary')
             ON CONFLICT(authority_unit_id, territory_id) DO NOTHING;
             INSERT INTO competence_routing_rules (id, policy_domain_code, demand_nature, federative_sphere, target_unit_kind, target_scope_level, authority_unit_id, raci_role, activation_stage, include_top_k_legislators, notes)
             VALUES ('r-pg-edu', 'educacao', 'service_or_infrastructure_gap', 'municipal', 'secretariat_or_ministry', 'municipal', 'sec-educ-recife', 'primary_executor', 1, 0, 'Peer')
             ON CONFLICT(id) DO NOTHING;",
        )
        .expect("seed peer");
    }
    let peer_outbox_ctx = peer_state.outbox_ctx();
    let submitted = peer_state
        .oltp
        .submit_signal(
            &capiba_store::algedonia_repo::SubmitSignalInput {
                territory_id: String::from("br-pe-recife"),
                facility_id: None,
                policy_domain_code: Some(String::from("educacao")),
                demand_nature: String::from("service_or_infrastructure_gap"),
                federative_sphere: Some(String::from("municipal")),
                severity: 4,
                summary: String::from("Escola estadual sem merenda e sem água há 3 dias"),
                reporter_pseudonym_hash: String::from("rep-s2-pg-1"),
                location_verification_status: String::from("not_provided"),
                external_protocol_channel: None,
                external_protocol_code: None,
            },
            Some(&peer_outbox_ctx),
        )
        .await
        .expect("peer submit signal");

    let peer_ed_pk_hex = hex::encode(
        ed25519_dalek::SigningKey::from_bytes(&peer_state.ed_signing_seed_bytes)
            .verifying_key()
            .to_bytes(),
    );
    let peer_app = create_router(peer_state);
    let peer_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind peer");
    let peer_addr = peer_listener.local_addr().expect("peer addr");
    let peer_url = format!("http://{peer_addr}");
    let peer_srv = tokio::spawn(async move {
        let _ = axum::serve(peer_listener, peer_app).await;
    });

    state
        .oltp
        .upsert_federation_peer(&FederationPeerRow {
            node_id: String::from("node-sqlite-peer-a"),
            base_url: peer_url,
            role: String::from("regional_s1"),
            ed25519_pubkey_hex: peer_ed_pk_hex,
            mtls_fingerprint: None,
            status: String::from("active"),
            last_seen_at: String::from("2026-01-01T00:00:00Z"),
        })
        .await
        .expect("register peer in pg");

    let outbox_ev = emit_outbox_event_db(
        &db,
        &state.node_id,
        &state.ed_signing_seed_bytes,
        "consumed_capabilities",
        "cap-pg-test-1",
        "cap-pg-test-1",
        &json!({"capability_id": "cap-pg-test-1", "expires_at": "2099-01-01T00:00:00Z"}),
        false,
    )
    .expect("emit_outbox_event_db pg");
    assert_eq!(outbox_ev.entity_id, "cap-pg-test-1");

    let sync_metrics = Arc::new(LockFreeMetrics::new());
    let mut dtn_queue: StoreCarryQueue<FederationOutboxEvent> =
        StoreCarryQueue::new(64, 48).expect("queue");
    let sync_stats = run_s2_sync_cycle_with_store(
        &db,
        Some(state.oltp.as_ref()),
        &state.node_id,
        state.ed_signing_seed_bytes,
        &MtlsConfig::default(),
        &sync_metrics,
        &mut dtn_queue,
    )
    .await
    .expect("s2 sync into pg");
    assert!(sync_stats.pulled_events >= 1);

    let synced_row = db
        .query_opt_async(
            "SELECT id, summary FROM algedonic_signals WHERE id = ?1",
            &[SqlParam::from(submitted.signal_id.as_str())],
        )
        .await
        .expect("query synced signal in pg")
        .expect("synced signal present in pg");
    assert!(synced_row.get_string(1).expect("summary").contains("merenda"));

    let cursor_row = db
        .query_opt_async(
            "SELECT last_applied_seq FROM federation_peer_cursors WHERE peer_node_id = ?1",
            &[SqlParam::from("node-sqlite-peer-a")],
        )
        .await
        .expect("query cursor in pg")
        .expect("cursor present in pg");
    assert!(cursor_row.get_i64(0).expect("seq") >= 1);

    peer_srv.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}
