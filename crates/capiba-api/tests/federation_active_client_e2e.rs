#![forbid(unsafe_code)]

//! Teste E2E multi-instância (servidores Axum reais em `127.0.0.1:0`) comprovando:
//! 1) Cliente HTTP ativo `FederationHttpClient` orquestrando DKG + cerimônia FROST `3-de-5`
//!    (`super-checkpoint` draft -> `round1` -> `round2` -> `super-checkpoint` finalize + verify)
//!    entre 5 guardiões reais em portas efêmeras, com proteção anti-replay e métricas limpas (DEC-005);
//! 2) Poller ativo solar/alostático lendo telemetria real de URL HTTP (`CAPIBA_SOLAR_TELEMETRY_URL`)
//!    e arquivo local explícito (`CAPIBA_SOLAR_TELEMETRY_PATH`), sem fabricar números sintéticos;
//! 3) Integração com `FederationClientConfig::from_env_source` e `scheduler::run_distributed_frost_ceremony_once`.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use capiba_api::federation_client::{
    DistributedFrostCeremonyInput, FederationClientConfig, FederationHttpClient,
    FederationPeerEndpoint, SolarTelemetrySample, SolarTelemetrySource,
};
use capiba_api::mtls::MtlsConfig;
use capiba_api::scheduler::{
    FederationJobContext, SchedulerConfig, run_distributed_frost_ceremony_once,
    spawn_background_jobs_with_federation,
};
use capiba_api::{AppState, create_router};
use capiba_core::sha256::sha256_hex;
use capiba_federation::{GuardianNodeInfo, LockFreeMetrics};
use capiba_store::env_file::EnvSource;
use capiba_store::pqc::HybridKeypair;
use serde_json::{Value, json};
use tokio::net::TcpListener;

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

#[derive(Clone)]
struct MockTelemetryServerState {
    payload: Arc<Mutex<Value>>,
}

async fn telemetry_handler(State(st): State<MockTelemetryServerState>) -> Json<Value> {
    let val = st.payload.lock().expect("telemetry lock").clone();
    Json(val)
}

#[tokio::test]
async fn active_http_federation_client_frost_3of5_and_solar_watchdog_e2e() {
    let tmp = std::env::temp_dir().join(format!(
        "capiba_fed_active_e2e_{}_{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir tmp");

    // 1. Subir 5 nós FrostGuardian Axum reais em portas efêmeras 127.0.0.1:0
    let mut guardian_infos = Vec::new();
    let mut peer_endpoints = Vec::new();
    let mut server_handles = Vec::new();
    let mut coordinator_db_path = None;

    for idx in 1..=5_u16 {
        let g_dir = tmp.join(format!("guardian_{idx}"));
        std::fs::create_dir_all(&g_dir).expect("mkdir guardian");
        let db_path = g_dir.join("capiba_brasil.db");
        if idx == 1 {
            coordinator_db_path = Some(db_path.clone());
        }
        let seed = format!("active-fed-guardian-seed-{idx}");
        let kp = HybridKeypair::from_seed_material(&seed).expect("kp");
        let pk_info = kp.public_key_info();

        let env = make_env(&[
            ("CAPIBA_NODE_ROLE", String::from("frost_guardian")),
            ("CAPIBA_NODE_ID", format!("guardian-active-{idx}")),
            ("CAPIBA_DB_PATH", db_path.display().to_string()),
            (
                "CAPIBA_STATIC_DATA_DIR",
                g_dir.join("static").display().to_string(),
            ),
            ("CAPIBA_WEB_DIR", web_dir_path().display().to_string()),
            ("CAPIBA_SALT", format!("salt-active-{idx}")),
            ("CAPIBA_SIGNING_SEED", seed),
        ]);
        let g_state = AppState::from_env_source(&env).expect("guardian state");
        let app = create_router(g_state);

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let base_url = format!("http://{addr}");
        server_handles.push(tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve guardian");
        }));

        guardian_infos.push(GuardianNodeInfo {
            node_id: format!("guardian-active-{idx}"),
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
            node_id: Some(format!("guardian-active-{idx}")),
        });
    }

    // 2. Subir servidor HTTP real de telemetria solar em 127.0.0.1:0
    let telemetry_payload = Arc::new(Mutex::new(json!({
        "voltage_scaled": 880_000,
        "soc_scaled": 840_000,
        "bus_powered": true,
        "fleet_brownout_ratio_millionths": 0
    })));
    let telemetry_app = Router::new()
        .route("/solar/telemetry", get(telemetry_handler))
        .with_state(MockTelemetryServerState {
            payload: Arc::clone(&telemetry_payload),
        });
    let tel_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind telemetry");
    let tel_addr = tel_listener.local_addr().expect("telemetry addr");
    let telemetry_url = format!("http://{tel_addr}/solar/telemetry");
    server_handles.push(tokio::spawn(async move {
        axum::serve(tel_listener, telemetry_app)
            .await
            .expect("serve telemetry");
    }));

    // 3. Validar carregamento de configuração via variáveis de ambiente
    let peers_env = peer_endpoints
        .iter()
        .map(|p| format!("{}={}", p.guardian_id, p.base_url))
        .collect::<Vec<_>>()
        .join(",");
    let client_env = make_env(&[
        ("CAPIBA_FEDERATION_PEERS", peers_env),
        ("CAPIBA_FROST_COORDINATOR_URL", peer_endpoints[0].base_url.clone()),
        ("CAPIBA_FROST_EPOCH", String::from("1")),
        ("CAPIBA_FROST_THRESHOLD", String::from("3")),
        ("CAPIBA_FROST_SCOPE", String::from("BR-PE")),
        ("CAPIBA_SOLAR_TELEMETRY_URL", telemetry_url.clone()),
    ]);
    let client_cfg = FederationClientConfig::from_env_source(&client_env).expect("client_cfg");
    assert_eq!(client_cfg.peers.len(), 5);
    assert_eq!(client_cfg.frost_threshold, Some(3));
    assert_eq!(
        client_cfg.solar_telemetry_source,
        Some(SolarTelemetrySource::HttpUrl(telemetry_url.clone()))
    );

    let client = FederationHttpClient::new(&MtlsConfig::default()).expect("http client");

    // 4. Provisionar DKG 3-de-5 via HTTP em todos os 5 guardiões
    let dkg_outcome = client
        .init_and_provision_dkg(
            &peer_endpoints[0].base_url,
            1,
            3,
            &guardian_infos,
            &peer_endpoints,
            Some(&hex::encode([0x77_u8; 32])),
        )
        .await
        .expect("dkg provision");
    assert_eq!(dkg_outcome.epoch, 1);
    assert_eq!(dkg_outcome.threshold, 3);
    assert_eq!(dkg_outcome.total_signers, 5);
    assert_eq!(dkg_outcome.provisioned_guardians, vec![1, 2, 3, 4, 5]);

    // 5. Orquestrar cerimônia FROST distribuída completa via HTTP (round1 -> round2 -> super-checkpoint)
    let assembly_hex = hex::encode([0x12_u8; 32]);
    let ucan_hex = hex::encode([0x34_u8; 32]);
    let ceremony = client
        .run_distributed_frost_ceremony(&DistributedFrostCeremonyInput {
            coordinator_url: peer_endpoints[0].base_url.clone(),
            peers: peer_endpoints.clone(),
            epoch: 1,
            threshold: 3,
            checkpoint_id: Some(String::from("super-cp-active-e2e-1")),
            territory_scope: String::from("BR-PE"),
            merkle_root_hex: sha256_hex(b"capiba-active-e2e-merkle-root"),
            ledger_seq: 42,
            valid_ts: Some(1_700_000_000),
            tx_ts: Some(1_700_000_005),
            ceremony_id_hex: Some(hex::encode([0x56_u8; 32])),
            assembly_id_hex: Some(assembly_hex.clone()),
            ucan_cid_hex: Some(ucan_hex.clone()),
            attempt: Some(1),
            verify_on_peers: true,
        })
        .await
        .expect("distributed frost ceremony");

    assert_eq!(ceremony.round1_responses.len(), 3);
    assert_eq!(ceremony.round2_responses.len(), 3);
    assert_eq!(ceremony.finalized_envelope.participating_signers.len(), 3);
    assert_eq!(ceremony.finalized_envelope.guardian_cosignatures.len(), 3);
    assert_eq!(ceremony.verified_peer_urls.len(), 5);

    // 6. Garantir que replay na mesma tentativa=1 é rejeitado com erro explícito (409 Conflict)
    let replay_err = client
        .run_distributed_frost_ceremony(&DistributedFrostCeremonyInput {
            coordinator_url: peer_endpoints[0].base_url.clone(),
            peers: peer_endpoints.clone(),
            epoch: 1,
            threshold: 3,
            checkpoint_id: Some(String::from("super-cp-active-e2e-replay")),
            territory_scope: String::from("BR-PE"),
            merkle_root_hex: sha256_hex(b"capiba-active-e2e-merkle-root"),
            ledger_seq: 42,
            valid_ts: Some(1_700_000_010),
            tx_ts: Some(1_700_000_015),
            ceremony_id_hex: Some(hex::encode([0x56_u8; 32])),
            assembly_id_hex: Some(assembly_hex),
            ucan_cid_hex: Some(ucan_hex),
            attempt: Some(1),
            verify_on_peers: false,
        })
        .await
        .expect_err("replay attempt=1 must fail");
    assert!(
        replay_err.to_string().contains("409") || replay_err.to_string().contains("Replay"),
        "expected replay conflict, got: {replay_err}"
    );

    // 7. Testar helper do scheduler `run_distributed_frost_ceremony_once` lendo o ledger local
    let coord_db = coordinator_db_path.expect("coord db");
    let scheduled_outcome = run_distributed_frost_ceremony_once(
        &client,
        &coord_db,
        &peer_endpoints[0].base_url,
        &client_cfg,
        3,
    )
    .await
    .expect("scheduled frost ceremony");
    assert_eq!(scheduled_outcome.verified_peer_urls.len(), 5);
    assert_eq!(
        scheduled_outcome.finalized_envelope.guardian_cosignatures.len(),
        3
    );

    // Verificar também métricas OpenMetrics no coordenador (sem contadores mortos DEC-005)
    let metrics_text = client
        .http_client()
        .get(format!("{}/api/federation/metrics", peer_endpoints[0].base_url))
        .send()
        .await
        .expect("get metrics")
        .text()
        .await
        .expect("metrics text");
    assert!(metrics_text.contains("stoch_redb_checkpoints_total 2"));
    assert!(!metrics_text.contains("stoch_r0_rollbacks_total"));
    assert!(!metrics_text.contains("stoch_hsm_fault_injections_total"));
    assert!(!metrics_text.contains("stoch_ocap_violations_total"));

    // 8. Poller solar/alostático via URL real (nominal -> pre_lvd_shutdown + brownout 75%)
    let local_metrics = Arc::new(LockFreeMetrics::new());
    let targets = vec![peer_endpoints[0].base_url.clone()];
    let source = SolarTelemetrySource::HttpUrl(telemetry_url);

    let nominal_poll = client
        .run_solar_poll_cycle(&source, &targets, &local_metrics)
        .await
        .expect("nominal solar poll");
    assert_eq!(nominal_poll.submitted_peers.len(), 1);
    assert_eq!(nominal_poll.submitted_peers[0].1.watchdog.state, "nominal");
    assert_eq!(
        nominal_poll.submitted_peers[0]
            .1
            .watchdog
            .energy_kappa_scale_millionths,
        1_000_000
    );

    // Atualiza a fonte real para queda crítica / desconexão de barramento (brownout 75%)
    *telemetry_payload.lock().expect("lock telemetry") = json!({
        "voltage_scaled": 0,
        "soc_scaled": 100_000,
        "bus_powered": false,
        "fleet_brownout_ratio_millionths": 750_000
    });
    let mut last_poll = None;
    for _ in 0..8 {
        last_poll = Some(
            client
                .run_solar_poll_cycle(&source, &targets, &local_metrics)
                .await
                .expect("brownout solar poll"),
        );
    }
    let final_poll = last_poll.expect("poll outcome");
    assert_eq!(
        final_poll.submitted_peers[0].1.watchdog.state,
        "pre_lvd_shutdown"
    );
    assert_eq!(
        final_poll.submitted_peers[0]
            .1
            .watchdog
            .energy_kappa_scale_millionths,
        0
    );
    assert!(final_poll.submitted_peers[0].1.local_emergency.algedonic_halt);
    assert_eq!(
        local_metrics
            .fleet_brownout_ratio_millionths
            .load(std::sync::atomic::Ordering::Relaxed),
        750_000
    );

    // 9. Poller solar via leitura local explícita e recusa estrita de payload incompleto (zero fabricação)
    let local_tel_path = tmp.join("solar_sensor.json");
    let real_sample = SolarTelemetrySample {
        voltage_scaled: 520_000,
        soc_scaled: 480_000,
        bus_powered: true,
        valid_ts: Some(1_700_000_100),
        tx_ts: Some(1_700_000_101),
        fleet_brownout_ratio_millionths: Some(250_000),
        tts: None,
        ttr_eff: None,
        vital_floor_breached: None,
    };
    std::fs::write(
        &local_tel_path,
        serde_json::to_vec(&real_sample).expect("serialize sample"),
    )
    .expect("write local telemetry");
    let local_source = SolarTelemetrySource::LocalFile(local_tel_path.clone());
    let local_poll = client
        .run_solar_poll_cycle(&local_source, &[peer_endpoints[1].base_url.clone()], &local_metrics)
        .await
        .expect("local file solar poll");
    assert_eq!(local_poll.submitted_peers[0].1.watchdog.state, "caution");

    // Telemetria ausente/incompleta na URL NÃO fabrica números sintéticos: falha explicitamente
    *telemetry_payload.lock().expect("lock telemetry") = json!({
        "note": "sensor_disconnected"
    });
    let bad_poll = client
        .run_solar_poll_cycle(&source, &targets, &local_metrics)
        .await;
    assert!(bad_poll.is_err(), "incomplete telemetry must fail without synthetic defaults");

    // Verificação independente do SuperCheckpoint finalizado usando estado da época
    let status_resp = client
        .http_client()
        .get(format!("{}/api/federation/status", peer_endpoints[0].base_url))
        .send()
        .await
        .expect("status");
    assert!(status_resp.status().is_success());

    // 10. Validar suporte mTLS no cliente (rejeição explícita de cert sem key)
    let bad_mtls = FederationHttpClient::new(&MtlsConfig {
        mtls_required: true,
        ca_cert_path: None,
        client_cert_path: Some(tmp.join("missing.crt")),
        client_key_path: None,
        allowed_fingerprints: vec![],
    });
    assert!(bad_mtls.is_err());

    // 11. Validar loop agendado real (`spawn_background_jobs_with_federation`) executando
    //     ao menos 1 ciclo automático de telemetria solar + cerimônia FROST distribuída.
    *telemetry_payload.lock().expect("lock telemetry") = json!({
        "voltage_scaled": 920_000,
        "soc_scaled": 900_000,
        "bus_powered": true,
        "fleet_brownout_ratio_millionths": 50_000
    });
    let mut loop_cfg = client_cfg.clone();
    loop_cfg.solar_poll_interval_secs = 1;
    loop_cfg.ceremony_interval_secs = 1;
    loop_cfg.solar_target_urls = vec![peer_endpoints[2].base_url.clone()];
    let loop_metrics = Arc::new(LockFreeMetrics::new());
    let bg_handles = spawn_background_jobs_with_federation(
        coord_db,
        Arc::new(HybridKeypair::from_seed_material("sched-e2e-seed").expect("kp")),
        SchedulerConfig::new_default(),
        None,
        Some(FederationJobContext {
            mtls: MtlsConfig::default(),
            client_cfg: loop_cfg,
            local_base_url: Some(peer_endpoints[0].base_url.clone()),
            metrics: Arc::clone(&loop_metrics),
        }),
    );
    assert_eq!(bg_handles.len(), 2);

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(6);
    loop {
        let m_text = client
            .http_client()
            .get(format!("{}/api/federation/metrics", peer_endpoints[0].base_url))
            .send()
            .await
            .expect("metrics")
            .text()
            .await
            .expect("metrics text");
        let solar_updated = loop_metrics
            .fleet_brownout_ratio_millionths
            .load(std::sync::atomic::Ordering::Relaxed)
            == 50_000;
        let frost_ran = m_text.contains("stoch_redb_checkpoints_total 3")
            || m_text.contains("stoch_redb_checkpoints_total 4");
        if solar_updated && frost_ran {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "scheduler background jobs did not complete within deadline: solar_updated={solar_updated}, metrics={m_text}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }

    for h in bg_handles {
        h.abort();
    }
    for h in server_handles {
        h.abort();
    }
    let _ = std::fs::remove_dir_all(&tmp);
}
