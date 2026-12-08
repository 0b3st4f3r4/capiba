use std::path::PathBuf;
use std::sync::atomic::Ordering;

use axum::Json;
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use capiba_core::sha256::sha256;
use capiba_federation::{ContestationRecord, EmergencyLease, ForkManifest, SignedEmergencyLease};
use capiba_store::error::StoreError;
use capiba_store::ledger_repo::utc_now_iso;
use std::net::{IpAddr, SocketAddr};
use tower::ServiceExt;

use crate::create_router;
use crate::mtls::{HEADER_MTLS_FINGERPRINT, HEADER_MTLS_SUBJECT};
use crate::security::OptionalPeerIp;

use super::*;

fn make_test_state(tag: &str) -> (AppState, PathBuf) {
    let tmp = std::env::temp_dir().join(format!(
        "capiba_fed_route_test_{tag}_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");
    let state = AppState::new_with_paths(
        tmp.join("pub.db"),
        tmp.join("id.db"),
        tmp.join("custody.redb"),
        tmp.join("static"),
        web_dir,
        String::from("test-salt"),
        String::from("test-pepper"),
        "test-seed-for-federation-unit",
    )
    .expect("AppState");
    (state, tmp)
}

#[tokio::test]
async fn federation_cue_uses_core_step_and_quarantines_unconfigured_anchors() {
    let (state, tmp) = make_test_state("cue");

    // No anchors configured -> ApplicableUnknown -> Quarantine (not BufferedAction)
    let Json(cue_unconf) = federation_cue_handler(State(state.clone())).await;
    assert_eq!(cue_unconf["cue"]["codd_status"], "ApplicableUnknown");
    assert_eq!(cue_unconf["cue"]["regime"], "Quarantine");

    // With configured anchors and nominal metrics -> BufferedAction via core::step()
    state.metrics.anchors_configured.store(5, Ordering::Relaxed);
    state.metrics.anchors_active.store(5, Ordering::Relaxed);
    let Json(cue_nom) = federation_cue_handler(State(state.clone())).await;
    assert_eq!(cue_nom["cue"]["codd_status"], "Known");
    assert_eq!(cue_nom["cue"]["regime"], "BufferedAction");

    // With 2/5 anchors (400_000 < 500_000) -> ReversibleFractionalProbe
    state.metrics.anchors_active.store(2, Ordering::Relaxed);
    let Json(cue_probe) = federation_cue_handler(State(state.clone())).await;
    assert_eq!(cue_probe["cue"]["regime"], "ReversibleFractionalProbe");
    assert_eq!(cue_probe["cue"]["binding_axis"], "Epistemic");

    // With local halt active -> AlgedonicHalt
    state.metrics.local_halt_active.store(true, Ordering::Relaxed);
    state.metrics.local_halt_triggers_total.store(1, Ordering::Relaxed);
    let Json(cue_halt) = federation_cue_handler(State(state.clone())).await;
    assert_eq!(cue_halt["cue"]["regime"], "AlgedonicHalt");
    assert_eq!(cue_halt["cue"]["algedonic"], true);

    // After homeostatic recovery (active = false, 5/5 anchors), monotonic counter > 0 must NOT stay stuck in Halt!
    state.metrics.local_halt_active.store(false, Ordering::Relaxed);
    state.metrics.anchors_active.store(5, Ordering::Relaxed);
    let Json(cue_recovered) = federation_cue_handler(State(state.clone())).await;
    assert_eq!(cue_recovered["cue"]["regime"], "BufferedAction");
    assert_eq!(cue_recovered["cue"]["algedonic"], false);
    assert_eq!(cue_recovered["metrics"]["local_halt_triggers_total"], 1);
    assert_eq!(cue_recovered["metrics"]["local_halt_active"], false);

    // Second trigger re-engages Halt normally
    state.metrics.local_halt_active.store(true, Ordering::Relaxed);
    state.metrics.local_halt_triggers_total.store(2, Ordering::Relaxed);
    let Json(cue_second_halt) = federation_cue_handler(State(state)).await;
    assert_eq!(cue_second_halt["cue"]["regime"], "AlgedonicHalt");
    assert_eq!(cue_second_halt["cue"]["algedonic"], true);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn solar_reading_unlatches_cue_across_schmitt_recovery_and_retrigger() {
    let (mut state, tmp) = make_test_state("solar_unlatch");
    state.mtls.mtls_required = false;
    state.metrics.anchors_configured.store(5, Ordering::Relaxed);
    state.metrics.anchors_active.store(5, Ordering::Relaxed);

    let headers = HeaderMap::new();
    let low = SolarReadingApiReq {
        voltage_scaled: 0,
        soc_scaled: 100_000,
        bus_powered: false,
        valid_ts: None,
        tx_ts: None,
        fleet_brownout_ratio_millionths: Some(0),
        tts: None,
        ttr_eff: None,
        vital_floor_breached: Some(false),
        gov_corrupt: None,
    };
    let high = SolarReadingApiReq {
        voltage_scaled: 950_000,
        soc_scaled: 950_000,
        bus_powered: true,
        valid_ts: None,
        tx_ts: None,
        fleet_brownout_ratio_millionths: Some(0),
        tts: Some(100),
        ttr_eff: Some(10),
        vital_floor_breached: Some(false),
        gov_corrupt: None,
    };
    let mid_hold = SolarReadingApiReq {
        voltage_scaled: 180_000,
        soc_scaled: 180_000,
        bus_powered: true,
        valid_ts: None,
        tx_ts: None,
        fleet_brownout_ratio_millionths: Some(0),
        tts: None,
        ttr_eff: None,
        vital_floor_breached: Some(false),
        gov_corrupt: None,
    };

    // 1. Nominal
    let Json(c0) = federation_cue_handler(State(state.clone())).await;
    assert_eq!(c0["cue"]["regime"], "BufferedAction");

    // 2. Two low readings -> PreLvdShutdown -> Halt active (triggers = 1)
    let _ = solar_reading_handler(
        State(state.clone()),
        OptionalPeerIp(None),
        headers.clone(),
        Json(low.clone()),
    )
    .await
    .map_err(|e| e.0)
    .expect("debounce low");
    let _ = solar_reading_handler(
        State(state.clone()),
        OptionalPeerIp(None),
        headers.clone(),
        Json(low.clone()),
    )
    .await
    .map_err(|e| e.0)
    .expect("enter pre_lvd_shutdown");
    let Json(c1) = federation_cue_handler(State(state.clone())).await;
    assert_eq!(c1["cue"]["regime"], "AlgedonicHalt");
    assert_eq!(c1["metrics"]["local_halt_active"], true);
    assert_eq!(c1["metrics"]["local_halt_triggers_total"], 1);

    // 3. Schmitt hysteresis hold below lvd_recover keeps PreLvdShutdown -> Halt stays active
    let _ = solar_reading_handler(
        State(state.clone()),
        OptionalPeerIp(None),
        headers.clone(),
        Json(mid_hold),
    )
    .await
    .map_err(|e| e.0)
    .expect("schmitt hold");
    let Json(c2) = federation_cue_handler(State(state.clone())).await;
    assert_eq!(c2["cue"]["regime"], "AlgedonicHalt");

    // 4. Recovery readings above lvd_recover -> exits PreLvdShutdown -> cue unlatches (triggers STILL >= 1)
    for _ in 0..8 {
        let _ = solar_reading_handler(
            State(state.clone()),
            OptionalPeerIp(None),
            headers.clone(),
            Json(high.clone()),
        )
        .await
        .map_err(|e| e.0)
        .expect("recover solar");
    }
    let Json(c3) = federation_cue_handler(State(state.clone())).await;
    assert_ne!(
        c3["cue"]["regime"], "AlgedonicHalt",
        "cue must unlatch after solar watchdog recovery: {c3}"
    );
    assert_eq!(c3["metrics"]["local_halt_active"], false);
    assert!(c3["metrics"]["local_halt_triggers_total"].as_u64().unwrap() >= 1);

    // 5. Second brownout triggers Halt again
    let _ = solar_reading_handler(
        State(state.clone()),
        OptionalPeerIp(None),
        headers.clone(),
        Json(low.clone()),
    )
    .await
    .map_err(|e| e.0)
    .expect("second debounce low");
    let _ = solar_reading_handler(
        State(state.clone()),
        OptionalPeerIp(None),
        headers,
        Json(low),
    )
    .await
    .map_err(|e| e.0)
    .expect("re-enter pre_lvd_shutdown");
    let Json(c4) = federation_cue_handler(State(state)).await;
    assert_eq!(c4["cue"]["regime"], "AlgedonicHalt");
    assert_eq!(c4["metrics"]["local_halt_active"], true);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn solar_reading_reports_partial_regime_without_fabricating_six_sites() {
    let (mut state, tmp) = make_test_state("solar");
    state.mtls.mtls_required = false;

    let headers = HeaderMap::new();
    let req_nominal = SolarReadingApiReq {
        voltage_scaled: 950_000,
        soc_scaled: 950_000,
        bus_powered: true,
        valid_ts: None,
        tx_ts: None,
        fleet_brownout_ratio_millionths: Some(0),
        tts: Some(100),
        ttr_eff: Some(10),
        vital_floor_breached: Some(false),
        gov_corrupt: None,
    };
    let Json(nom_res) = solar_reading_handler(
        State(state.clone()),
        OptionalPeerIp(None),
        headers.clone(),
        Json(req_nominal),
    )
    .await
    .map_err(|e| e.0)
    .expect("nominal solar reading");
    assert_eq!(nom_res["local_emergency"]["partial_instrument"], true);
    assert_eq!(nom_res["local_emergency"]["algedonic_halt"], false);
    assert!(
        nom_res["local_emergency"]["regime"]
            .as_str()
            .unwrap_or("")
            .starts_with("Quarantine"),
        "partial solar-only instrument must quarantine instead of fabricating 6 sites: {nom_res}"
    );

    let _ = std::fs::remove_dir_all(&tmp);

    let (mut lvd_state, lvd_tmp) = make_test_state("solar_lvd");
    lvd_state.mtls.mtls_required = false;
    let req_lvd = SolarReadingApiReq {
        voltage_scaled: 0,
        soc_scaled: 100_000,
        bus_powered: false,
        valid_ts: None,
        tx_ts: None,
        fleet_brownout_ratio_millionths: Some(750_000),
        tts: None,
        ttr_eff: None,
        vital_floor_breached: None,
        gov_corrupt: None,
    };
    let mut h2 = HeaderMap::new();
    h2.insert("x-test", HeaderValue::from_static("1"));
    let Json(lvd_res_1) = solar_reading_handler(
        State(lvd_state.clone()),
        OptionalPeerIp(None),
        h2.clone(),
        Json(req_lvd.clone()),
    )
    .await
    .map_err(|e| e.0)
    .expect("first low solar reading debounces to conserve");
    assert_eq!(lvd_res_1["watchdog"]["state"], "conserve");

    let Json(lvd_res) = solar_reading_handler(
        State(lvd_state.clone()),
        OptionalPeerIp(None),
        h2.clone(),
        Json(req_lvd.clone()),
    )
    .await
    .map_err(|e| e.0)
    .expect("second consecutive low solar reading enters pre-lvd shutdown");
    assert_eq!(lvd_res["watchdog"]["state"], "pre_lvd_shutdown");
    assert_eq!(lvd_res["local_emergency"]["algedonic_halt"], true);
    assert_eq!(
        lvd_res["local_emergency"]["care_vital_floor_breached"],
        false
    );

    // DEC-144: Caller trying to suppress PreLvdShutdown via large req.tts must still halt
    let mut req_suppress = req_lvd.clone();
    req_suppress.tts = Some(999_999);
    req_suppress.ttr_eff = Some(10);
    let Json(sup_res) = solar_reading_handler(
        State(lvd_state.clone()),
        OptionalPeerIp(None),
        h2.clone(),
        Json(req_suppress),
    )
    .await
    .map_err(|e| e.0)
    .expect("suppress attempt in pre-lvd");
    assert_eq!(sup_res["watchdog"]["state"], "pre_lvd_shutdown");
    assert_eq!(sup_res["local_emergency"]["algedonic_halt"], true);

    // DEC-131 & DEC-147: EmergencyLease refused during PreLvdShutdown/halt, span > 30d rejected, reopen-log works
    use ed25519_dalek::SigningKey;
    let now_ep = unix_now_secs();
    let cust_sk = SigningKey::from_bytes(&[71_u8; 32]);
    let forum_sk = SigningKey::from_bytes(&[72_u8; 32]);
    let lease_ok = EmergencyLease::new(
        [0x11_u8; 32],
        now_ep,
        now_ep + 300,
        1,
        cust_sk.verifying_key().to_bytes(),
        forum_sk.verifying_key().to_bytes(),
    )
    .expect("lease");
    let signed_ok = SignedEmergencyLease::sign(lease_ok, &cust_sk, &forum_sk).expect("sig");
    let err_halt = emergency_lease_handler(
        State(lvd_state.clone()),
        OptionalPeerIp(None),
        h2.clone(),
        Json(EmergencyLeaseApiReq {
            action: Some(String::from("issue")),
            signed_lease: Some(signed_ok),
            now_epoch: Some(now_ep),
            lease_id_hex: None,
            new_sunset_epoch: None,
            external_counter_sig_hex: None,
        }),
    )
    .await
    .expect_err("lease during PreLvdShutdown/halt must fail");
    assert!(matches!(err_halt.0, StoreError::Conflict(_)));

    let (reopen_state, reopen_tmp) = make_test_state("reopen_dec131");
    let rh = HeaderMap::new();
    let _ = reopen_state
        .federation
        .lock()
        .expect("lock")
        .custody_ledger
        .append_control(10, 10, b"ctrl-1")
        .expect("append control");
    let (st_app, Json(res_app)) = reopen_log_handler(
        State(reopen_state.clone()),
        OptionalPeerIp(None),
        rh.clone(),
        Json(ReopenLogApiReq {
            action: Some(String::from("append")),
            valid_ts: Some(100),
            tx_ts: Some(100),
            escrow_deposit: Some(500),
            prior_control_seq: Some(1),
            rationale: Some(String::from("DEC-131 audit test")),
        }),
    )
    .await
    .map_err(|e| e.0)
    .expect("reopen append");
    assert_eq!(st_app, StatusCode::CREATED);
    assert_eq!(res_app["reopen_total"], 1);
    let (st_lst, Json(res_lst)) = reopen_log_handler(
        State(reopen_state.clone()),
        OptionalPeerIp(None),
        rh,
        Json(ReopenLogApiReq {
            action: Some(String::from("list")),
            valid_ts: None,
            tx_ts: None,
            escrow_deposit: None,
            prior_control_seq: None,
            rationale: None,
        }),
    )
    .await
    .map_err(|e| e.0)
    .expect("reopen list");
    assert_eq!(st_lst, StatusCode::OK);
    assert_eq!(res_lst["reopen_total"], 1);
    assert_eq!(res_lst["entries"].as_array().unwrap().len(), 1);

    // DEC-147: > 30d lease span rejected; cooldown violation rejected on second lease
    let mut non_halt_state = reopen_state;
    non_halt_state.mtls.mtls_required = false;
    let lease_31d = EmergencyLease::new(
        [0x22_u8; 32],
        now_ep,
        now_ep + 31 * 86_400,
        1,
        cust_sk.verifying_key().to_bytes(),
        forum_sk.verifying_key().to_bytes(),
    )
    .expect("31d lease");
    let signed_31d = SignedEmergencyLease::sign(lease_31d, &cust_sk, &forum_sk).expect("sig");
    let err_span = emergency_lease_handler(
        State(non_halt_state.clone()),
        OptionalPeerIp(None),
        HeaderMap::new(),
        Json(EmergencyLeaseApiReq {
            action: Some(String::from("issue")),
            signed_lease: Some(signed_31d),
            now_epoch: Some(now_ep),
            lease_id_hex: None,
            new_sunset_epoch: None,
            external_counter_sig_hex: None,
        }),
    )
    .await
    .expect_err("31d span must fail");
    assert!(matches!(err_span.0, StoreError::BadRequest(_)));

    let lease_1 = EmergencyLease::new(
        [0x23_u8; 32],
        now_ep,
        now_ep + 600,
        1,
        cust_sk.verifying_key().to_bytes(),
        forum_sk.verifying_key().to_bytes(),
    )
    .expect("l1");
    let signed_1 = SignedEmergencyLease::sign(lease_1, &cust_sk, &forum_sk).expect("s1");
    let (st1, _) = emergency_lease_handler(
        State(non_halt_state.clone()),
        OptionalPeerIp(None),
        HeaderMap::new(),
        Json(EmergencyLeaseApiReq {
            action: Some(String::from("issue")),
            signed_lease: Some(signed_1),
            now_epoch: Some(now_ep),
            lease_id_hex: None,
            new_sunset_epoch: None,
            external_counter_sig_hex: None,
        }),
    )
    .await
    .map_err(|e| e.0)
    .expect("l1 ok");
    assert_eq!(st1, StatusCode::CREATED);

    let lease_2 = EmergencyLease::new(
        [0x24_u8; 32],
        now_ep + 700,
        now_ep + 1_200,
        1,
        cust_sk.verifying_key().to_bytes(),
        forum_sk.verifying_key().to_bytes(),
    )
    .expect("l2");
    let signed_2 = SignedEmergencyLease::sign(lease_2, &cust_sk, &forum_sk).expect("s2");
    let err_cd = emergency_lease_handler(
        State(non_halt_state),
        OptionalPeerIp(None),
        HeaderMap::new(),
        Json(EmergencyLeaseApiReq {
            action: Some(String::from("issue")),
            signed_lease: Some(signed_2),
            now_epoch: Some(now_ep + 750),
            lease_id_hex: None,
            new_sunset_epoch: None,
            external_counter_sig_hex: None,
        }),
    )
    .await
    .expect_err("cooldown breach must fail");
    assert!(matches!(err_cd.0, StoreError::Conflict(_)));

    let _ = std::fs::remove_dir_all(&reopen_tmp);
    let _ = std::fs::remove_dir_all(&lvd_tmp);
}

#[tokio::test]
async fn wave7b_multikey_care_monotonic_or_halt_docket_future_lease_and_reopen_locks() {
    use ed25519_dalek::SigningKey;
    let (mut state, tmp) = make_test_state("wave7b_routes");
    state.mtls.mtls_required = false;
    let h = HeaderMap::new();

    // 1. Multi-key AllostaticCareLedger + Monotonic OR in solar_reading_handler + 409 lock on EmergencyLease + 3-phase recovery
    let Json(wear_res) = care_ledger_handler(
        State(state.clone()),
        OptionalPeerIp(None),
        h.clone(),
        Json(CareLedgerApiReq {
            ledger_key: Some(String::from("team-ops")),
            r0_care: Some(1_000_000),
            psi_t: 850_000,
            recovery_units: None,
            floor_threshold: Some(200_000),
            wake_threshold: None,
        }),
    )
    .await
    .map_err(|e| e.0)
    .expect("wear team-ops");
    assert_eq!(wear_res["ledger_key"], "team-ops");
    assert_eq!(wear_res["evaluation"]["vital_floor_breached"], true);

    let Json(drill) = federation_audit_drilldown_handler(State(state.clone()))
        .await
        .map_err(|e| e.0)
        .expect("drilldown");
    assert_eq!(drill["allostatic_care_ledger"]["vital_floor_breached"], true);
    assert!(drill["allostatic_care_ledger"]["active_ledger_keys"].as_u64().unwrap() >= 2);
    assert_eq!(drill["allostatic_care_ledger"]["breached_ledger_keys_count"], 1);

    let masked_solar = SolarReadingApiReq {
        voltage_scaled: 950_000,
        soc_scaled: 950_000,
        bus_powered: true,
        valid_ts: None,
        tx_ts: None,
        fleet_brownout_ratio_millionths: Some(0),
        tts: Some(100),
        ttr_eff: Some(10),
        vital_floor_breached: Some(false),
        gov_corrupt: None,
    };
    let Json(s_masked) = solar_reading_handler(
        State(state.clone()),
        OptionalPeerIp(None),
        h.clone(),
        Json(masked_solar.clone()),
    )
    .await
    .map_err(|e| e.0)
    .expect("solar with Some(false) override attempt");
    assert_eq!(
        s_masked["local_emergency"]["care_vital_floor_breached"], true,
        "monotonic OR must keep breached floor across non-default key"
    );

    let now_ep = unix_now_secs();
    let cust_sk = SigningKey::from_bytes(&[81_u8; 32]);
    let forum_sk = SigningKey::from_bytes(&[82_u8; 32]);
    let blocked_lease = EmergencyLease::new(
        [0x31_u8; 32],
        now_ep,
        now_ep + 300,
        1,
        cust_sk.verifying_key().to_bytes(),
        forum_sk.verifying_key().to_bytes(),
    )
    .expect("lease");
    let signed_blocked = SignedEmergencyLease::sign(blocked_lease, &cust_sk, &forum_sk).expect("sig");
    let err_care_lease = emergency_lease_handler(
        State(state.clone()),
        OptionalPeerIp(None),
        h.clone(),
        Json(EmergencyLeaseApiReq {
            action: Some(String::from("issue")),
            signed_lease: Some(signed_blocked),
            now_epoch: Some(now_ep),
            lease_id_hex: None,
            new_sunset_epoch: None,
            external_counter_sig_hex: None,
        }),
    )
    .await
    .expect_err("lease blocked while care breached");
    assert!(matches!(err_care_lease.0, StoreError::Conflict(_)));

    // Recovery past wake_threshold (300_000) disarms breach for Phase 3
    let Json(rec_res) = care_ledger_handler(
        State(state.clone()),
        OptionalPeerIp(None),
        h.clone(),
        Json(CareLedgerApiReq {
            ledger_key: Some(String::from("team-ops")),
            r0_care: None,
            psi_t: 0,
            recovery_units: Some(300_000),
            floor_threshold: Some(200_000),
            wake_threshold: Some(300_000),
        }),
    )
    .await
    .map_err(|e| e.0)
    .expect("recover team-ops");
    assert_eq!(rec_res["evaluation"]["vital_floor_breached"], false);

    let Json(s_cleared) = solar_reading_handler(
        State(state.clone()),
        OptionalPeerIp(None),
        h.clone(),
        Json(masked_solar),
    )
    .await
    .map_err(|e| e.0)
    .expect("solar after recovery");
    assert_eq!(s_cleared["local_emergency"]["care_vital_floor_breached"], false);

    // 2. Pure runtime future pre-issuance rejected with BadRequest
    let future_lease = EmergencyLease::new(
        [0x32_u8; 32],
        now_ep + 600,
        now_ep + 900,
        1,
        cust_sk.verifying_key().to_bytes(),
        forum_sk.verifying_key().to_bytes(),
    )
    .expect("future lease");
    let signed_future = SignedEmergencyLease::sign(future_lease, &cust_sk, &forum_sk).expect("sig");
    let err_future = emergency_lease_handler(
        State(state.clone()),
        OptionalPeerIp(None),
        h.clone(),
        Json(EmergencyLeaseApiReq {
            action: Some(String::from("issue")),
            signed_lease: Some(signed_future),
            now_epoch: Some(now_ep + 650),
            lease_id_hex: None,
            new_sunset_epoch: None,
            external_counter_sig_hex: None,
        }),
    )
    .await
    .expect_err("future issued_epoch rejected");
    assert!(matches!(err_future.0, StoreError::BadRequest(_)));

    // 3. Reopen log guards: empty rationale, escalating escrow, Conflict during local_halt_active (list still OK)
    {
        let rt = state.federation.lock().expect("lock");
        rt.custody_ledger
            .append_control(now_ep, now_ep, b"seal-before-reopen")
            .expect("append control");
    }
    let err_empty = reopen_log_handler(
        State(state.clone()),
        OptionalPeerIp(None),
        h.clone(),
        Json(ReopenLogApiReq {
            action: Some(String::from("append")),
            valid_ts: Some(now_ep + 10),
            tx_ts: Some(now_ep + 10),
            escrow_deposit: Some(1),
            prior_control_seq: Some(1),
            rationale: Some(String::from("   ")),
        }),
    )
    .await
    .expect_err("empty rationale rejected");
    assert!(matches!(err_empty.0, StoreError::BadRequest(_)));

    let (st_r1, Json(r1)) = reopen_log_handler(
        State(state.clone()),
        OptionalPeerIp(None),
        h.clone(),
        Json(ReopenLogApiReq {
            action: Some(String::from("append")),
            valid_ts: Some(now_ep + 10),
            tx_ts: Some(now_ep + 10),
            escrow_deposit: Some(1),
            prior_control_seq: Some(1),
            rationale: Some(String::from("First legitimate reopen")),
        }),
    )
    .await
    .map_err(|e| e.0)
    .expect("r1");
    assert_eq!(st_r1, StatusCode::CREATED);
    assert_eq!(r1["next_min_escrow"], 2);

    let err_under = reopen_log_handler(
        State(state.clone()),
        OptionalPeerIp(None),
        h.clone(),
        Json(ReopenLogApiReq {
            action: Some(String::from("append")),
            valid_ts: Some(now_ep + 20),
            tx_ts: Some(now_ep + 20),
            escrow_deposit: Some(1),
            prior_control_seq: Some(1),
            rationale: Some(String::from("Underpaid 2nd reopen")),
        }),
    )
    .await
    .expect_err("underpaid 2nd reopen rejected");
    assert!(matches!(err_under.0, StoreError::BadRequest(_)));

    // 4. Rising-edge T7 halt docket writes once to CONTROL_TAPE without corrupting CONTINGENCY_TAPE
    let heads_before = state.federation.lock().expect("lock").custody_ledger.heads().expect("heads");
    let halt_req = SolarReadingApiReq {
        voltage_scaled: 950_000,
        soc_scaled: 950_000,
        bus_powered: true,
        valid_ts: Some(now_ep + 30),
        tx_ts: Some(now_ep + 30),
        fleet_brownout_ratio_millionths: Some(0),
        tts: Some(5),
        ttr_eff: Some(20),
        vital_floor_breached: Some(false),
        gov_corrupt: Some(true),
    };
    let Json(halt_1) = solar_reading_handler(
        State(state.clone()),
        OptionalPeerIp(None),
        h.clone(),
        Json(halt_req.clone()),
    )
    .await
    .map_err(|e| e.0)
    .expect("first halt docket");
    assert_eq!(halt_1["local_emergency"]["algedonic_halt"], true);
    assert_eq!(halt_1["local_emergency"]["halt_cause"], "survival_and_governance");
    assert_eq!(halt_1["local_emergency"]["gov_corrupt"], true);
    let docket_seq = halt_1["local_emergency"]["halt_docket_control_seq"].as_u64().expect("seq");

    let Json(halt_2) = solar_reading_handler(
        State(state.clone()),
        OptionalPeerIp(None),
        h.clone(),
        Json(halt_req),
    )
    .await
    .map_err(|e| e.0)
    .expect("second identical halt");
    assert!(halt_2["local_emergency"]["halt_docket_control_seq"].is_null(), "steady state must not spam dockets");

    {
        let rt = state.federation.lock().expect("lock");
        let heads_after = rt.custody_ledger.heads().expect("heads after");
        assert_eq!(heads_after.control_active_seq, heads_before.control_active_seq + 1);
        assert_eq!(heads_after.contingency_active_seq, heads_before.contingency_active_seq);
        let ctrl = rt.custody_ledger.read_control(docket_seq).expect("read docket");
        assert!(String::from_utf8_lossy(&ctrl.payload).starts_with("capiba:halt-docket:v1|cause=survival_and_governance|"));
    }

    // During halt, reopen-log append returns 409 Conflict while list remains 200 OK
    let err_reopen_halt = reopen_log_handler(
        State(state.clone()),
        OptionalPeerIp(None),
        h.clone(),
        Json(ReopenLogApiReq {
            action: Some(String::from("append")),
            valid_ts: Some(now_ep + 40),
            tx_ts: Some(now_ep + 40),
            escrow_deposit: Some(4),
            prior_control_seq: Some(1),
            rationale: Some(String::from("Blocked during halt")),
        }),
    )
    .await
    .expect_err("reopen append blocked during halt");
    assert!(matches!(err_reopen_halt.0, StoreError::Conflict(_)));

    let (st_list_halt, _) = reopen_log_handler(
        State(state),
        OptionalPeerIp(None),
        h,
        Json(ReopenLogApiReq {
            action: Some(String::from("list")),
            valid_ts: None,
            tx_ts: None,
            escrow_deposit: None,
            prior_control_seq: Some(1),
            rationale: None,
        }),
    )
    .await
    .map_err(|e| e.0)
    .expect("list stays available during halt");
    assert_eq!(st_list_halt, StatusCode::OK);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn federation_push_verifies_fork_manifest_and_contestation_record_signatures() {
    use capiba_store::federation_sync_repo::{
        FederationPeerRow, NewOutboxEvent, enqueue_outbox_event, upsert_federation_peer,
    };
    use ed25519_dalek::{Signer, SigningKey};

    let (mut state, tmp) = make_test_state("push_fork_contestation");
    state.mtls.mtls_required = false;

    let peer_sk = SigningKey::from_bytes(&[61u8; 32]);
    let peer_pk_hex = hex::encode(peer_sk.verifying_key().to_bytes());
    let conn = capiba_store::db::open_connection(&state.db_path).expect("open db");
    upsert_federation_peer(
        &conn,
        &FederationPeerRow {
            node_id: String::from("peer-a"),
            base_url: String::from("https://peer-a.example"),
            role: String::from("witness"),
            ed25519_pubkey_hex: peer_pk_hex,
            mtls_fingerprint: None,
            status: String::from("active"),
            last_seen_at: utc_now_iso(),
        },
    )
    .expect("register peer");

    let fork_sk = SigningKey::from_bytes(&[62u8; 32]);
    let target_id = sha256(b"fork-receiver-test");
    let mut manifest = ForkManifest::sign(
        "fork-rx-1",
        target_id,
        hex::encode([0x22u8; 32]),
        1,
        [0x33u8; 32],
        50,
        "Divergência verificável",
        &fork_sk,
        Some(&[63u8; 32]),
    )
    .expect("sign manifest");

    let valid_fork_ev = enqueue_outbox_event(
        &conn,
        &NewOutboxEvent {
            origin_node_id: String::from("peer-a"),
            event_id: Some(String::from("rx-fork-1")),
            event_type: String::from("fork_manifest"),
            entity_id: String::from("fork-rx-1"),
            natural_key: String::from("fork-rx-1"),
            payload_json: manifest.to_json().expect("json"),
            actor_proof_json: None,
            urgent: false,
            created_at: None,
        },
        Some(&peer_sk),
    )
    .expect("enq valid fork");

    let Json(push_ok) = federation_events_push_handler(
        State(state.clone()),
        OptionalPeerIp(None),
        HeaderMap::new(),
        Json(FederationEventsPushReq {
            events: vec![valid_fork_ev],
        }),
    )
    .await
    .map_err(|e| e.0)
    .expect("valid fork push succeeds");
    assert_eq!(push_ok["applied_count"], 1);

    // Tamper ML-DSA-65 field -> receiver MUST reject before applying
    manifest.ml_dsa_65_signature_hex = None;
    let bad_fork_ev = enqueue_outbox_event(
        &conn,
        &NewOutboxEvent {
            origin_node_id: String::from("peer-a"),
            event_id: Some(String::from("rx-fork-bad")),
            event_type: String::from("fork_manifest"),
            entity_id: String::from("fork-rx-bad"),
            natural_key: String::from("fork-rx-bad"),
            payload_json: serde_json::to_string(&manifest).expect("json"),
            actor_proof_json: None,
            urgent: false,
            created_at: None,
        },
        Some(&peer_sk),
    )
    .expect("enq bad fork");
    let err_bad_fork = federation_events_push_handler(
        State(state.clone()),
        OptionalPeerIp(None),
        HeaderMap::new(),
        Json(FederationEventsPushReq {
            events: vec![bad_fork_ev],
        }),
    )
    .await
    .map_err(|e| e.0)
    .expect_err("partial ML-DSA-65 ForkManifest must be rejected");
    assert!(!err_bad_fork.to_string().is_empty());

    // ContestationRecord receiver verification
    let cont_sk = SigningKey::from_bytes(&[64u8; 32]);
    let target_seal = [0x88u8; 32];
    let stmt = "Omissão material no fechamento de campo";
    let payload = ContestationRecord::signing_payload(77, &target_seal, stmt.as_bytes());
    let sig = cont_sk.sign(&payload).to_bytes();
    let valid_cont_ev = enqueue_outbox_event(
        &conn,
        &NewOutboxEvent {
            origin_node_id: String::from("peer-a"),
            event_id: Some(String::from("rx-cont-1")),
            event_type: String::from("contestation_record"),
            entity_id: String::from("cont-rx-1"),
            natural_key: String::from("cont-rx-1"),
            payload_json: serde_json::json!({
                "issuer_pk_hex": hex::encode(cont_sk.verifying_key().to_bytes()),
                "epoch": 77,
                "target_seal_hash_hex": hex::encode(target_seal),
                "delta_status_zero": true,
                "statement": stmt,
                "signature_hex": hex::encode(sig),
            })
            .to_string(),
            actor_proof_json: None,
            urgent: false,
            created_at: None,
        },
        Some(&peer_sk),
    )
    .expect("enq cont");
    let Json(cont_ok) = federation_events_push_handler(
        State(state.clone()),
        OptionalPeerIp(None),
        HeaderMap::new(),
        Json(FederationEventsPushReq {
            events: vec![valid_cont_ev],
        }),
    )
    .await
    .map_err(|e| e.0)
    .expect("valid contestation push succeeds");
    assert_eq!(cont_ok["applied_count"], 1);

    drop(conn);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn mtls_rejects_spoofed_headers_from_untrusted_peer_ip_and_accepts_trusted_proxy() {
    let (mut state, tmp) = make_test_state("mtls_trusted_proxy_connect_info");
    let allowed_fp = "aa".repeat(32);
    state.security.trust_proxy = true;
    state.mtls.mtls_required = true;
    state.mtls.allowed_fingerprints = vec![allowed_fp.clone()];
    let app = create_router(state);

    let send_with_ip = |peer: SocketAddr| {
        let mut req = Request::builder()
            .method(Method::POST)
            .uri("/api/federation/solar/reading")
            .header("content-type", "application/json")
            .header(HEADER_MTLS_FINGERPRINT, allowed_fp.as_str())
            .header(HEADER_MTLS_SUBJECT, "CN=capiba-coordinator")
            .body(Body::from(
                r#"{"voltage_scaled":900000,"soc_scaled":900000,"bus_powered":true}"#,
            ))
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(peer));
        app.clone().oneshot(req)
    };

    let untrusted = SocketAddr::from(([203, 0, 113, 9], 50000));
    let resp_untrusted = send_with_ip(untrusted).await.expect("oneshot untrusted");
    assert_eq!(resp_untrusted.status(), StatusCode::UNAUTHORIZED);

    let trusted_v4 = SocketAddr::from(([127, 0, 0, 1], 40000));
    let resp_v4 = send_with_ip(trusted_v4).await.expect("oneshot v4");
    assert_eq!(resp_v4.status(), StatusCode::OK);

    let mapped_v6: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
    let trusted_v6_mapped = SocketAddr::new(mapped_v6, 40001);
    let resp_v6_mapped = send_with_ip(trusted_v6_mapped)
        .await
        .expect("oneshot mapped v6");
    assert_eq!(resp_v6_mapped.status(), StatusCode::OK);

    let _ = std::fs::remove_dir_all(&tmp);
}
