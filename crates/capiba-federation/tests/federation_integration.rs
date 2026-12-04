//! Integration tests for `capiba-federation`:
//! - FROST RFC 9591 3-of-4 & 3-of-5 DKG + single-use nonces + 512-bitflip checks + replay rejection
//! - HyParView 2PC peer membership overlay + peaceful `ForkLocalLineage`
//! - `SolarWatchdogEngine` + `LockFreeMetrics` + `Level1Cue` + `Level2AuditDrilldown`
//! - `EmergencyLease` + `ContestationRecord` + `AllostaticCareLedger` + `LocalEmergencyController`
//! - `protocol.rs` wire DTOs, `FederatedCheckpointEnvelope`, `PeerAnnouncement`, `ForkManifest`

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use capiba_core::sha256::sha256_hex;
use capiba_federation::custody::{CustodyError, CustodyLedger, GUARDIAN_EPOCH_KEYS};
use capiba_federation::emergency::LocalEmergencyController;
use capiba_federation::frost::{
    CeremonyKey, GuardianEpochState, SignedFraudProof, SigningOutcome, SingleUseNonceStore,
    aggregate_with_independent_verification, run_dkg_3_rounds, verify_group_signature,
};
use capiba_federation::governance::{
    AllostaticCareLedger, ContestationRecord, EmergencyLease, ForkLocalLineage,
    SignedEmergencyLease,
};
use capiba_federation::hyparview::HyParViewOverlay;
use capiba_federation::metrics::LockFreeMetrics;
use capiba_federation::protocol::{
    FederatedCheckpointEnvelope, ForkManifest, FrostCeremonyRequest, FrostRound1Request,
    FrostRound2Request, GuardianNodeInfo, PeerAnnouncement, SuperCheckpointEnvelope,
    aggregate_and_verify_super_checkpoint, build_frost_signing_package, guardian_frost_round1,
    guardian_frost_round2, run_distributed_dkg_epoch, run_local_quorum_ceremony,
    verify_federated_checkpoint, verify_super_checkpoint,
};
use capiba_federation::solar::{
    SolarReading, SolarState, SolarWatchdogConfig, SolarWatchdogEngine,
};
use capiba_federation::{FederationError, HostError, RetrospectiveAudit};
use capiba_stoch::core::{
    Bounds, Capacity, ControlTape, Guards, HaltCause, Instrument, MAX_ABS, Params, Regime, SCALE,
    Score, SevenReadings, State, StepReading, Thresholds, Trajectory, diagnose,
};
use capiba_stoch::disclosure::{
    BindingAxisTag, CoddStatusTag, Level1Cue, Level2AuditDrilldown, RegimeTag,
};
use capiba_stoch::math::{CoddValue, UNIT};
use ed25519_dalek::{Signer, SigningKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes};
use frost_ed25519::round2::SignatureShare;
use frost_ed25519::{Identifier, SigningPackage};
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;
use redb::{Database, Durability, ReadableTable};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDb {
    dir: PathBuf,
    path: PathBuf,
}

impl TempDb {
    fn new(tag: &str) -> Self {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "capiba-fed-{tag}-{}-{id}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create test dir");
        let path = dir.join("custody.redb");
        Self { dir, path }
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn id_from(u: u16) -> Identifier {
    Identifier::try_from(u).expect("valid non-zero id")
}

#[test]
fn frost_3_of_4_dkg_sign_cheater_timeout_rollback_and_512_bitflips() {
    let tmp = TempDb::new("frost");
    let ledger = CustodyLedger::open_with_key(&tmp.path, [0x5A_u8; 32]).expect("open ledger");
    let _seed = ledger.append_control(10, 10, b"dkg-epoch-0").expect("seed");
    ledger.create_r0_snapshot(1).expect("snap 1");

    let mut rng = ChaCha20Rng::seed_from_u64(0x570C_4F95_9101_0001);
    let dkg = run_dkg_3_rounds(3, 4, &mut rng).expect("3-of-4 DKG succeeds");
    assert_eq!(dkg.key_packages.len(), 4);

    let mut nonces_1 = SingleUseNonceStore::new();
    let mut nonces_2 = SingleUseNonceStore::new();
    let mut nonces_3 = SingleUseNonceStore::new();
    let mut nonces_4 = SingleUseNonceStore::new();

    let ceremony_1 = CeremonyKey {
        assembly_id: [0x11; 32],
        ucan_cid: [0x22; 32],
        attempt: 1,
    };
    let msg = b"r2-governance-commit-state";

    // Round 1 commitments from {1, 2, 3}.
    let c1 = nonces_1
        .commit_round1(ceremony_1, &dkg.key_packages[&id_from(1)], &ledger, &mut rng)
        .expect("c1");
    let c2 = nonces_2
        .commit_round1(ceremony_1, &dkg.key_packages[&id_from(2)], &ledger, &mut rng)
        .expect("c2");
    let c3 = nonces_3
        .commit_round1(ceremony_1, &dkg.key_packages[&id_from(3)], &ledger, &mut rng)
        .expect("c3");
    let commitments = BTreeMap::from([(id_from(1), c1), (id_from(2), c2), (id_from(3), c3)]);
    let pkg1 = SigningPackage::new(commitments, msg);

    // Silent timeout when signer 3 drops before round-2 emission: NEVER emits fraud proof.
    let s1 = nonces_1
        .consume_and_sign_round2(ceremony_1, &pkg1, &dkg.key_packages[&id_from(1)], &ledger)
        .expect("s1");
    let s2 = nonces_2
        .consume_and_sign_round2(ceremony_1, &pkg1, &dkg.key_packages[&id_from(2)], &ledger)
        .expect("s2");
    let partial_shares = BTreeMap::from([(id_from(1), s1), (id_from(2), s2)]);
    let timeout_res = aggregate_with_independent_verification(
        ceremony_1,
        &pkg1,
        &partial_shares,
        &dkg.public_key_package,
    )
    .expect("timeout classification");
    assert_eq!(
        timeout_res,
        SigningOutcome::PeerTimeout {
            timed_out: vec![id_from(3)]
        }
    );

    // Anti-replay invariant: consuming the same ceremony nonce after rollback_r0 fails cleanly.
    let _ = ledger.rollback_r0(1).expect("rollback r0");
    assert!(matches!(
        nonces_1.commit_round1(ceremony_1, &dkg.key_packages[&id_from(1)], &ledger, &mut rng),
        Err(HostError::NonceReplayRejected(_))
    ));
    assert!(matches!(
        nonces_1.consume_and_sign_round2(
            ceremony_1,
            &pkg1,
            &dkg.key_packages[&id_from(1)],
            &ledger
        ),
        Err(HostError::NonceReplayRejected(_))
    ));

    // Attempt 2: signer 3 submits a tampered round-2 share -> self-verifying FrostRound2Cheater!
    let ceremony_2 = CeremonyKey {
        attempt: 2,
        ..ceremony_1
    };
    let c1_a2 = nonces_1
        .commit_round1(ceremony_2, &dkg.key_packages[&id_from(1)], &ledger, &mut rng)
        .expect("c1_a2");
    let c2_a2 = nonces_2
        .commit_round1(ceremony_2, &dkg.key_packages[&id_from(2)], &ledger, &mut rng)
        .expect("c2_a2");
    let c3_a2 = nonces_3
        .commit_round1(ceremony_2, &dkg.key_packages[&id_from(3)], &ledger, &mut rng)
        .expect("c3_a2");
    let pkg2 = SigningPackage::new(
        BTreeMap::from([(id_from(1), c1_a2), (id_from(2), c2_a2), (id_from(3), c3_a2)]),
        msg,
    );
    let s1_a2 = nonces_1
        .consume_and_sign_round2(ceremony_2, &pkg2, &dkg.key_packages[&id_from(1)], &ledger)
        .expect("s1_a2");
    let s2_a2 = nonces_2
        .consume_and_sign_round2(ceremony_2, &pkg2, &dkg.key_packages[&id_from(2)], &ledger)
        .expect("s2_a2");
    let s3_real = nonces_3
        .consume_and_sign_round2(ceremony_2, &pkg2, &dkg.key_packages[&id_from(3)], &ledger)
        .expect("s3_real");
    let mut bad_bytes = s3_real.serialize();
    bad_bytes[0] ^= 0x01;
    let s3_bad = SignatureShare::deserialize(&bad_bytes).expect("deserializable tampered scalar");

    let cheater_res = aggregate_with_independent_verification(
        ceremony_2,
        &pkg2,
        &BTreeMap::from([
            (id_from(1), s1_a2),
            (id_from(2), s2_a2),
            (id_from(3), s3_bad),
        ]),
        &dkg.public_key_package,
    )
    .expect("cheater outcome");
    assert!(matches!(
        cheater_res,
        SigningOutcome::CheaterDetected(SignedFraudProof::FrostRound2Cheater { culprit, .. })
            if culprit == id_from(3)
    ));

    // Attempt 3: replace culprit 3 with honest signer 4 -> valid aggregated Ed25519 signature.
    let ceremony_3 = CeremonyKey {
        attempt: 3,
        ..ceremony_1
    };
    let c1_a3 = nonces_1
        .commit_round1(ceremony_3, &dkg.key_packages[&id_from(1)], &ledger, &mut rng)
        .expect("c1_a3");
    let c2_a3 = nonces_2
        .commit_round1(ceremony_3, &dkg.key_packages[&id_from(2)], &ledger, &mut rng)
        .expect("c2_a3");
    let c4_a3 = nonces_4
        .commit_round1(ceremony_3, &dkg.key_packages[&id_from(4)], &ledger, &mut rng)
        .expect("c4_a3");
    let pkg3 = SigningPackage::new(
        BTreeMap::from([(id_from(1), c1_a3), (id_from(2), c2_a3), (id_from(4), c4_a3)]),
        msg,
    );
    let s1_a3 = nonces_1
        .consume_and_sign_round2(ceremony_3, &pkg3, &dkg.key_packages[&id_from(1)], &ledger)
        .expect("s1_a3");
    let s2_a3 = nonces_2
        .consume_and_sign_round2(ceremony_3, &pkg3, &dkg.key_packages[&id_from(2)], &ledger)
        .expect("s2_a3");
    let s4_a3 = nonces_4
        .consume_and_sign_round2(ceremony_3, &pkg3, &dkg.key_packages[&id_from(4)], &ledger)
        .expect("s4_a3");

    let sig = match aggregate_with_independent_verification(
        ceremony_3,
        &pkg3,
        &BTreeMap::from([
            (id_from(1), s1_a3),
            (id_from(2), s2_a3),
            (id_from(4), s4_a3),
        ]),
        &dkg.public_key_package,
    )
    .expect("aggregate")
    {
        SigningOutcome::Aggregated(sig) => sig,
        other => panic!("expected aggregated signature, got {other:?}"),
    };

    let sig_bytes = sig.serialize().expect("serialize sig");
    assert_eq!(sig_bytes.len(), 64);
    verify_group_signature(&dkg.public_key_package, msg, &sig_bytes).expect("valid group sig");

    // Exhaustive single-bit flip check across all 512 bits + truncation + trailing bytes.
    for bit_idx in 0..512usize {
        let mut flipped = sig_bytes.clone();
        flipped[bit_idx / 8] ^= 1_u8 << (bit_idx % 8);
        assert!(
            matches!(
                verify_group_signature(&dkg.public_key_package, msg, &flipped),
                Err(HostError::MalformedSignature)
            ),
            "bit {bit_idx} mutation unexpectedly accepted"
        );
    }
    assert!(matches!(
        verify_group_signature(&dkg.public_key_package, msg, &sig_bytes[..63]),
        Err(HostError::MalformedSignature)
    ));
    let mut extended = sig_bytes;
    extended.push(0x00);
    assert!(matches!(
        verify_group_signature(&dkg.public_key_package, msg, &extended),
        Err(HostError::MalformedSignature)
    ));
}

#[test]
fn hyparview_2pc_and_peaceful_lineage_preserve_invariants() {
    let tmp = TempDb::new("hyparview_lineage");
    let ledger = CustodyLedger::open_with_key(&tmp.path, [0x5A_u8; 32]).expect("open");

    let mut overlay = HyParViewOverlay::new(2, 4).expect("overlay");
    let p1 = [1; 32];
    let p2 = [2; 32];
    let p3 = [3; 32];
    assert!(overlay.seed_peer(p1));
    assert!(overlay.seed_peer(p2));

    overlay.propose_phase_a(1, p3, Some(p2)).expect("phase a");
    overlay.acquire_phase_b1_locks(1).expect("locks");
    overlay.vote_phase_b1(1, p1, true).expect("vote 1");
    overlay.vote_phase_b1(1, p2, true).expect("vote 2");
    assert!(overlay.commit_phase_b2(1, 2).expect("commit"));
    assert_eq!(overlay.pending_stubs_count(), 0);
    assert_eq!(overlay.active_locks_count(), 0);
    assert!(overlay.is_active(&p3));
    assert!(!overlay.is_active(&p2));
    assert!(overlay.is_passive(&p2));

    // Aborted/timed-out rewiring leaves zero stubs and zero locks.
    overlay
        .propose_phase_a(2, p2, Some(p1))
        .expect("phase a 2");
    overlay.acquire_phase_b1_locks(2).expect("locks 2");
    overlay.abort_or_timeout(2).expect("abort");
    assert_eq!(overlay.pending_stubs_count(), 0);
    assert_eq!(overlay.active_locks_count(), 0);
    assert!(overlay.is_active(&p1));

    // Peaceful lineage fork does not spend any UCAN and can be hot-revoked.
    let target = [0xCD; 32];
    let ucan = [0xEF; 32];
    ForkLocalLineage::r2_refuse(&ledger, &target).expect("r2_refuse");
    assert!(ledger.is_r2_refused(&target).expect("refused"));
    assert!(!ledger.is_ucan_spent(&ucan).expect("ucan untouched"));
    assert!(ForkLocalLineage::remaining_quorum_viable(4, 1, 3));
    assert!(ForkLocalLineage::r2_unrefuse(&ledger, &target).expect("r2_unrefuse"));
    assert!(!ledger.is_r2_refused(&target).expect("unrefused"));
}

#[test]
fn solar_watchdog_maps_lvd_blackout_to_codd_and_checkpoints_without_fraud() {
    let tmp = TempDb::new("solar");
    let ledger = CustodyLedger::open_with_key(&tmp.path, [0x5A_u8; 32]).expect("open");
    let metrics = LockFreeMetrics::new();
    let mut engine =
        SolarWatchdogEngine::new(SolarWatchdogConfig::default_calibrated()).expect("cfg");

    // Nominal step sets EMA cleanly inside Nominal.
    let s1 = engine
        .step_reading(
            SolarReading {
                voltage_scaled: 900_000,
                soc_scaled: 850_000,
                bus_powered: true,
            },
            10,
            10,
            &ledger,
            &metrics,
        )
        .expect("nominal");
    assert_eq!(s1.state, SolarState::Nominal);
    assert_eq!(s1.voltage_codd, CoddValue::Known(900_000));
    assert_eq!(s1.energy_kappa_scale_millionths, UNIT);

    // Low-voltage disconnect / unpowered bus: MUST report ApplicableUnknown, never Known(0).
    let mut pre_lvd_triggered = false;
    for ts in 11..=30 {
        let out = engine
            .step_reading(
                SolarReading {
                    voltage_scaled: 0,
                    soc_scaled: 800_000,
                    bus_powered: false,
                },
                ts,
                ts,
                &ledger,
                &metrics,
            )
            .expect("blackout step");
        assert_eq!(out.voltage_codd, CoddValue::ApplicableUnknown);
        if out.checkpoint_written {
            pre_lvd_triggered = true;
            assert_eq!(out.state, SolarState::PreLvdShutdown);
            assert_eq!(out.energy_kappa_scale_millionths, 0);
        }
    }
    assert!(pre_lvd_triggered);
    assert_eq!(metrics.redb_checkpoints_total.load(Ordering::Relaxed), 1);
    assert_eq!(ledger.heads().expect("heads").contingency_total_sealed, 1);

    // Level-1 cue packs into 8 bits (<= 10 bits/s) and Level-2 audit drilldown captures state.
    let cue = Level1Cue {
        regime: RegimeTag::AlgedonicHalt,
        binding_axis: BindingAxisTag::Vital,
        algedonic: true,
        codd_status: CoddStatusTag::from_codd(CoddValue::ApplicableUnknown),
    };
    let packed = cue.pack();
    assert_eq!(Level1Cue::unpack(packed).expect("unpack"), cue);
    assert!(Level1Cue::within_throughput_ceiling(0));
    assert!(Level1Cue::within_throughput_ceiling(1));
    assert!(!Level1Cue::within_throughput_ceiling(2));

    let step_reading = StepReading::new(
        Score::Present(SCALE),
        Score::Present(200_000),
        Score::Present(SCALE),
        Score::Present(SCALE),
        false,
        50,
    );
    let steps = [step_reading];
    let diag = diagnose(&Trajectory::seal(&steps));
    let _drilldown = Level2AuditDrilldown {
        custody_heads: ledger.heads().expect("heads").into(),
        retrospective_audit: RetrospectiveAudit::from_diagnosis(&diag),
        metrics: metrics.snapshot().into(),
    };
    let om = metrics.render_openmetrics();
    assert!(om.contains("stoch_redb_checkpoints_total 1"));
    assert!(om.ends_with("# EOF\n"));
}

#[test]
fn leases_contestation_allostatic_care_and_correlated_brownout_regime_iiib() {
    let custodian_sk = SigningKey::from_bytes(&[0x66; 32]);
    let forum_sk = SigningKey::from_bytes(&[0x77; 32]);
    let mut lease = EmergencyLease::new(
        [0x01; 32],
        10,
        50,
        1,
        custodian_sk.verifying_key().to_bytes(),
        forum_sk.verifying_key().to_bytes(),
    )
    .expect("lease");
    assert!(lease.is_active(49));
    assert!(!lease.is_active(50));

    // Self-countersigning by custodian must fail.
    let msg = lease.renewal_message(90);
    let self_sig = custodian_sk.sign(&msg).to_bytes();
    assert!(matches!(
        lease.renew(90, &self_sig),
        Err(HostError::LeaseViolation(_))
    ));
    // External accountability forum counter-signature succeeds once (`max_renewals = 1`).
    let forum_sig = forum_sk.sign(&msg).to_bytes();
    lease.renew(90, &forum_sig).expect("external renew");
    assert!(lease.is_active(80));
    let msg2 = lease.renewal_message(120);
    let forum_sig2 = forum_sk.sign(&msg2).to_bytes();
    assert!(matches!(
        lease.renew(120, &forum_sig2),
        Err(HostError::LeaseViolation(_))
    ));

    // Frontline ContestationRecord (*Philoctetes*) requires delta_status_zero=true.
    let c_payload = ContestationRecord::signing_payload(42, &[0x99; 32], b"telemetry-undercount");
    let c_sig = custodian_sk.sign(&c_payload).to_bytes();
    let rec = ContestationRecord {
        issuer_pk: custodian_sk.verifying_key().to_bytes(),
        epoch: 42,
        target_seal_hash: [0x99; 32],
        delta_status_zero: true,
        statement: b"telemetry-undercount".to_vec(),
        signature: c_sig,
    };
    rec.verify().expect("valid contestation");

    // Allostatic caregiver wear drives Params.vital_floor_breached -> LocalEmergencyController.
    let mut care = AllostaticCareLedger::new(100);
    care.record_shift_wear(40);
    assert!(!care.vital_floor_breached(30));
    care.record_shift_wear(35);
    assert!(care.vital_floor_breached(30));

    // Even under >1/3 (750_000 = 75%) correlated brownout freezing 2/3 FROST quorums,
    // LocalEmergencyController fires Regime III-B AlgedonicHalt immediately.
    let metrics = LockFreeMetrics::new();
    let sealed = State::seal(
        ControlTape::Attested,
        Bounds::new(100, 300, 1000, 0),
        Capacity::new(200, 0, MAX_ABS),
        Guards::new(Instrument::Sealed(SevenReadings::new([SCALE; 7]))),
        Params::new(
            10, // tts < ttr_eff triggers SurvivalLatency Regime III-B halt
            50,
            true,
            care.vital_floor_breached(30),
            false,
            false,
            Thresholds::new(1, 1),
        ),
    )
    .expect("sealed state");

    let regime = LocalEmergencyController::evaluate_local_survival(&sealed, 750_000, &metrics)
        .expect("local emergency controller never stalls");
    assert_eq!(
        regime,
        Regime::AlgedonicHalt {
            cause: HaltCause::SurvivalLatency
        }
    );
    assert_eq!(metrics.local_halt_triggers_total.load(Ordering::Relaxed), 1);
    assert_eq!(
        metrics
            .fleet_brownout_ratio_millionths
            .load(Ordering::Relaxed),
        750_000
    );
}

#[test]
fn protocol_3_of_5_quorum_ceremony_replay_rejection_and_json_roundtrip() {
    let tmp = TempDb::new("proto_3_of_5");
    let ledger = CustodyLedger::open_with_key(&tmp.path, [0x4B_u8; 32]).expect("open ledger");

    let req = FrostCeremonyRequest {
        assembly_id_hex: hex::encode([0x10_u8; 32]),
        ucan_cid_hex: hex::encode([0x20_u8; 32]),
        attempt: 1,
        threshold: 3,
        total_signers: 5,
        message_hex: hex::encode(b"capiba:federated-ledger-checkpoint:epoch-7"),
        signer_identifiers: vec![1, 2, 3],
    };
    let req_json = serde_json::to_string(&req).expect("serialize request");
    let req_decoded: FrostCeremonyRequest =
        serde_json::from_str(&req_json).expect("deserialize request");
    assert_eq!(req_decoded, req);

    let ceremony_key = req_decoded.to_ceremony_key().expect("ceremony key");
    let msg = req_decoded.decode_message().expect("message");

    let result =
        run_local_quorum_ceremony(req.threshold, req.total_signers, &msg, &ledger, ceremony_key)
            .expect("3-of-5 ceremony succeeds");
    assert_eq!(result.status, "aggregated");
    assert_eq!(result.threshold, 3);
    assert_eq!(result.total_signers, 5);
    assert_eq!(result.participating_signers, vec![1, 2, 3]);
    assert!(result.group_signature_hex.is_some());
    assert_eq!(result.custody_control_seq, Some(1));

    // JSON wire roundtrip of FrostCeremonyResult.
    let res_json = serde_json::to_string(&result).expect("serialize result");
    let res_decoded: capiba_federation::FrostCeremonyResult =
        serde_json::from_str(&res_json).expect("deserialize result");
    assert_eq!(res_decoded, result);

    // Replaying the exact same CeremonyKey against the same CustodyLedger MUST fail!
    let replay_err = run_local_quorum_ceremony(3, 5, &msg, &ledger, ceremony_key)
        .expect_err("replay must be rejected");
    assert!(matches!(replay_err, FederationError::NonceReplayRejected(_)));

    // Verify full custody chain remains intact.
    let heads = ledger.verify_full_chain().expect("custody chain valid");
    assert_eq!(heads.control_total_sealed, 1);
}

#[test]
fn protocol_federated_checkpoint_envelope_and_tamper_rejection() {
    let tmp = TempDb::new("proto_checkpoint");
    let ledger = CustodyLedger::open_with_key(&tmp.path, [0x7C_u8; 32]).expect("open ledger");
    let merkle_root_hex = sha256_hex(b"merkle-leaf-1:merkle-leaf-2");
    let ceremony_key = CeremonyKey {
        assembly_id: [0x31; 32],
        ucan_cid: [0x41; 32],
        attempt: 1,
    };

    let env = FederatedCheckpointEnvelope::seal_and_sign_local(
        "chk-br-2026-001",
        "BR",
        merkle_root_hex,
        42,
        1_700_000_000,
        1_700_000_010,
        3,
        5,
        &ledger,
        ceremony_key,
        &[0x91; 32],
    )
    .expect("seal and sign federated checkpoint");

    verify_federated_checkpoint(&env).expect("valid federated checkpoint");

    // Wire JSON roundtrip preserves verification.
    let wire = serde_json::to_string(&env).expect("serialize envelope");
    let decoded: FederatedCheckpointEnvelope =
        serde_json::from_str(&wire).expect("deserialize envelope");
    verify_federated_checkpoint(&decoded).expect("decoded envelope verifies");

    // Tamper with ledger_seq -> FROST & ML-DSA-65 verification reject.
    let mut tampered_seq = decoded.clone();
    tampered_seq.ledger_seq += 1;
    assert!(matches!(
        verify_federated_checkpoint(&tampered_seq),
        Err(FederationError::MalformedSignature)
    ));

    // Tamper with ML-DSA-65 signature -> PQC verification rejects.
    let mut tampered_pqc = decoded.clone();
    let mut pqc_bytes =
        hex::decode(&tampered_pqc.ml_dsa_65_signature_hex).expect("decode pqc sig");
    pqc_bytes[0] ^= 0xFF;
    tampered_pqc.ml_dsa_65_signature_hex = hex::encode(pqc_bytes);
    assert!(matches!(
        verify_federated_checkpoint(&tampered_pqc),
        Err(FederationError::PqcVerification(_))
    ));

    // Tamper with bitemporal order -> rejected.
    let mut bad_time = decoded;
    bad_time.valid_ts = bad_time.tx_ts + 1;
    assert!(matches!(
        verify_federated_checkpoint(&bad_time),
        Err(FederationError::ProtocolInvariant(_))
    ));
}

#[test]
fn protocol_peer_announcement_hyparview_2pc_and_fork_manifest() {
    let tmp = TempDb::new("proto_fork");
    let ledger = CustodyLedger::open_with_key(&tmp.path, [0x88_u8; 32]).expect("open ledger");
    let c1 = ledger
        .append_control(100, 105, b"parent-epoch-1")
        .expect("c1");

    // GuardianNodeInfo + PeerAnnouncement strict Ed25519 verification + HyParView 2PC swap.
    let sk1 = SigningKey::from_bytes(&[0x12; 32]);
    let sk2 = SigningKey::from_bytes(&[0x23; 32]);
    let sk3 = SigningKey::from_bytes(&[0x34; 32]);
    let p1 = [0x01; 32];
    let p2 = [0x02; 32];
    let p3 = [0x03; 32];

    let g3 = GuardianNodeInfo {
        node_id: String::from("guardian-pe-03"),
        frost_identifier: 3,
        endpoint_url: String::from("https://pe03.capiba.example"),
        ed25519_public_key_hex: hex::encode(sk3.verifying_key().to_bytes()),
        ml_dsa_65_public_key_hex: None,
        region_uf: Some(String::from("PE")),
        active: true,
    };
    let ann1 = PeerAnnouncement::sign(p1, "https://pe01.capiba.example", 1, None, &sk1);
    let ann2 = PeerAnnouncement::sign(p2, "https://pe02.capiba.example", 1, None, &sk2);
    let ann3 = PeerAnnouncement::sign(p3, "https://pe03.capiba.example", 1, Some(g3), &sk3);

    let verified_p1 = ann1.verify_strict().expect("ann1 strict");
    let verified_p2 = ann2.verify_strict().expect("ann2 strict");
    let verified_p3 = ann3.verify_strict().expect("ann3 strict");

    // Bitflip in PeerAnnouncement signature is rejected strictly.
    let mut bad_ann = ann3.clone();
    let mut sig_bytes = hex::decode(&bad_ann.signature_hex).expect("hex");
    sig_bytes[10] ^= 0x01;
    bad_ann.signature_hex = hex::encode(sig_bytes);
    assert!(matches!(
        bad_ann.verify_strict(),
        Err(FederationError::MalformedSignature)
    ));

    let mut overlay = HyParViewOverlay::new(2, 4).expect("overlay");
    assert!(overlay.seed_peer(verified_p1));
    assert!(overlay.seed_peer(verified_p2));
    overlay
        .propose_phase_a(7, verified_p3, Some(verified_p2))
        .expect("phase a");
    overlay.acquire_phase_b1_locks(7).expect("locks");
    overlay.vote_phase_b1(7, verified_p1, true).expect("v1");
    overlay.vote_phase_b1(7, verified_p2, true).expect("v2");
    assert!(overlay.commit_phase_b2(7, 2).expect("commit"));
    assert_eq!(overlay.active_peers(), vec![verified_p1, verified_p3]);

    // ForkManifest peaceful zero-lock-in lineage fork.
    let target_id = [0xFE; 32];
    let parent_merkle_root = sha256_hex(b"parent-merkle-root");
    let manifest = ForkManifest::sign(
        "fork-olinda-commons-01",
        target_id,
        parent_merkle_root,
        c1.seq,
        c1.seal_hash,
        42,
        "Peaceful local fork preserving full archival continuity",
        &sk1,
        Some(&[0x55; 32]),
    )
    .expect("sign fork manifest");

    let manifest_json = serde_json::to_string(&manifest).expect("serialize manifest");
    let manifest_decoded: ForkManifest =
        serde_json::from_str(&manifest_json).expect("deserialize manifest");

    let ucan = [0xAB; 32];
    let refused_target = manifest_decoded
        .apply_peaceful_refusal(&ledger)
        .expect("apply peaceful refusal");
    assert_eq!(refused_target, target_id);
    assert!(ledger.is_r2_refused(&target_id).expect("r2 refused"));
    assert!(!ledger.is_ucan_spent(&ucan).expect("no UCAN spent on peaceful fork"));

    // Tampered ForkManifest delta_status_zero=false must fail.
    let mut tampered_manifest = manifest_decoded;
    tampered_manifest.delta_status_zero = false;
    assert!(matches!(
        tampered_manifest.verify(),
        Err(FederationError::LeaseViolation(_))
    ));
}

fn make_guardian_committee(count: u16) -> (Vec<GuardianNodeInfo>, Vec<[u8; 32]>) {
    let mut guardians = Vec::with_capacity(usize::from(count));
    let mut pqc_seeds = Vec::with_capacity(usize::from(count));
    for idx in 1..=count {
        let idx_u8 = u8::try_from(idx).expect("small guardian index");
        let ed_sk = SigningKey::from_bytes(&[0x20_u8.wrapping_add(idx_u8); 32]);
        let pqc_seed = [0x60_u8.wrapping_add(idx_u8); 32];
        let (pqc_pk, _) = ml_dsa_65::KG::keygen_from_seed(&pqc_seed);
        guardians.push(GuardianNodeInfo {
            node_id: format!("guardian-{idx}"),
            frost_identifier: idx,
            endpoint_url: format!("https://guardian-{idx}.capiba.local:8443"),
            ed25519_public_key_hex: hex::encode(ed_sk.verifying_key().to_bytes()),
            ml_dsa_65_public_key_hex: Some(hex::encode(pqc_pk.into_bytes())),
            region_uf: Some(String::from("PE")),
            active: true,
        });
        pqc_seeds.push(pqc_seed);
    }
    (guardians, pqc_seeds)
}

#[test]
fn persistent_dkg_epoch_keys_sealed_and_tamper_detected() {
    let tmp = TempDb::new("dkg_epoch_keys");
    let mac_key = [0x4D_u8; 32];
    let (guardians, _) = make_guardian_committee(5);
    let seed = [0x77_u8; 32];

    let dkg_res = run_distributed_dkg_epoch(7, 3, &guardians, None, None, Some(seed))
        .expect("3-of-5 distributed DKG");
    assert_eq!(dkg_res.per_guardian_states.len(), 5);

    let expected_state = dkg_res.per_guardian_states[&2].clone();
    {
        let ledger = CustodyLedger::open_with_key(&tmp.path, mac_key).expect("open");
        dkg_res
            .persist_guardian_epoch(&ledger, 2)
            .expect("persist epoch 7 for guardian 2");
        assert_eq!(ledger.list_guardian_epochs().expect("epochs"), vec![7]);
        let _ = ledger.verify_full_chain().expect("chain ok");
    }

    // Confirm stored blob in GUARDIAN_EPOCH_KEYS is encrypted (no plaintext key_package_hex).
    {
        let raw_db = Database::open(&tmp.path).expect("raw redb");
        let rtx = raw_db.begin_read().expect("rtx");
        let tbl = rtx.open_table(GUARDIAN_EPOCH_KEYS).expect("tbl");
        let raw_blob = tbl.get(7).expect("get").expect("present").value().to_vec();
        assert!(
            !raw_blob
                .windows(expected_state.key_package_hex.len())
                .any(|w| w == expected_state.key_package_hex.as_bytes()),
            "key_package_hex must be encrypted on disk"
        );
    }

    // Reopen and verify GuardianEpochState roundtrips cleanly.
    {
        let reopened = CustodyLedger::open_with_key(&tmp.path, mac_key).expect("reopen");
        let loaded = GuardianEpochState::load_from_custody(&reopened, 7)
            .expect("unseal")
            .expect("epoch 7 present");
        assert_eq!(loaded, expected_state);
        assert!(
            GuardianEpochState::load_from_custody(&reopened, 8)
                .expect("missing epoch")
                .is_none()
        );
        let _ = loaded.decode_key_package().expect("decode key package");
        let _ = loaded
            .decode_public_key_package()
            .expect("decode pub key package");
    }

    // Wrong MAC key cannot open or unseal.
    assert!(matches!(
        CustodyLedger::open_with_key(&tmp.path, [0x99_u8; 32]),
        Err(CustodyError::IntegrityCorruption(_))
    ));

    // Bitflip in ciphertext is caught by HMAC tag on load and verify_full_chain.
    {
        let raw_db = Database::open(&tmp.path).expect("raw redb");
        let mut wtx = raw_db.begin_write().expect("wtx");
        wtx.set_durability(Durability::Immediate);
        {
            let mut tbl = wtx.open_table(GUARDIAN_EPOCH_KEYS).expect("tbl");
            let mut raw = tbl.get(7).expect("get").expect("exists").value().to_vec();
            let last_idx = raw.len() - 1;
            raw[last_idx] ^= 0x01;
            tbl.insert(7, raw.as_slice()).expect("corrupt");
        }
        wtx.commit().expect("commit");
    }

    let corrupted = CustodyLedger::open_with_key(&tmp.path, mac_key).expect("reopen");
    assert!(matches!(
        GuardianEpochState::load_from_custody(&corrupted, 7),
        Err(FederationError::Custody(CustodyError::IntegrityCorruption(_)))
    ));
    assert!(matches!(
        corrupted.verify_full_chain(),
        Err(CustodyError::IntegrityCorruption(_))
    ));
}

#[test]
fn distributed_3_of_5_frost_plus_mldsa65_super_checkpoint_and_failures() {
    let coordinator_tmp = TempDb::new("coord_super");
    let coordinator_ledger =
        CustodyLedger::open_with_key(&coordinator_tmp.path, [0x33_u8; 32]).expect("coord ledger");

    let (guardians, pqc_seeds) = make_guardian_committee(5);
    let epoch = 11_u64;
    let dkg = run_distributed_dkg_epoch(epoch, 3, &guardians, None, None, Some([0x51_u8; 32]))
        .expect("3-of-5 DKG");

    let mut node_dbs = Vec::new();
    let mut node_ledgers = Vec::new();
    let mut node_nonces = Vec::new();
    for g in &guardians {
        let db = TempDb::new(&format!("guardian_{}", g.frost_identifier));
        let mac = [0x40_u8.wrapping_add(u8::try_from(g.frost_identifier).expect("u8")); 32];
        let ledger = CustodyLedger::open_with_key(&db.path, mac).expect("node ledger");
        dkg.persist_guardian_epoch(&ledger, g.frost_identifier)
            .expect("persist node epoch");
        node_dbs.push(db);
        node_ledgers.push(ledger);
        node_nonces.push(SingleUseNonceStore::new());
    }

    let ceremony_id = [0xA1_u8; 32];
    let assembly_id = [0xB2_u8; 32];
    let ucan_cid = [0xC3_u8; 32];
    let ceremony_key = CeremonyKey {
        assembly_id,
        ucan_cid,
        attempt: 1,
    };
    let coord_epoch_state = &dkg.per_guardian_states[&1];
    let draft = SuperCheckpointEnvelope::prepare_draft(
        "super-cp-pe-01",
        coord_epoch_state,
        "PE-2611606",
        sha256_hex(b"merkle-root-epoch-11"),
        42,
        1_700_000_000,
        1_700_000_010,
        ceremony_id,
        ceremony_key,
        &coordinator_ledger,
    )
    .expect("prepare draft");
    let canonical_msg = draft.canonical_message();
    let canonical_hex = hex::encode(&canonical_msg);

    // Quorum subset {1, 3, 5} (3-of-5).
    let quorum = [1_u16, 3, 5];
    let mut r1_responses = Vec::new();
    for &gid in &quorum {
        let idx = usize::from(gid - 1);
        let req1 = FrostRound1Request {
            epoch,
            ceremony_id_hex: hex::encode(ceremony_id),
            assembly_id_hex: hex::encode(assembly_id),
            ucan_cid_hex: hex::encode(ucan_cid),
            attempt: 1,
            guardian_id: gid,
        };
        let resp1 = guardian_frost_round1(&req1, &node_ledgers[idx], &mut node_nonces[idx])
            .expect("round 1");
        r1_responses.push(resp1);
    }

    let (signing_package, signing_package_hex) =
        build_frost_signing_package(&r1_responses, &canonical_msg).expect("build signing package");

    let mut r2_responses = Vec::new();
    for &gid in &quorum {
        let idx = usize::from(gid - 1);
        let req2 = FrostRound2Request {
            epoch,
            ceremony_id_hex: hex::encode(ceremony_id),
            assembly_id_hex: hex::encode(assembly_id),
            ucan_cid_hex: hex::encode(ucan_cid),
            attempt: 1,
            guardian_id: gid,
            message_hex: canonical_hex.clone(),
            signing_package_hex: signing_package_hex.clone(),
        };
        let resp2 = guardian_frost_round2(
            &req2,
            &node_ledgers[idx],
            &mut node_nonces[idx],
            &pqc_seeds[idx],
        )
        .expect("round 2");
        let signer_id = Identifier::try_from(gid).expect("id");
        assert!(
            node_ledgers[idx]
                .is_ucan_spent(&ceremony_key.nonce_consumption_id(signer_id))
                .expect("spent check"),
            "guardian must burn single-use nonce in SPENT_UCANS before returning share"
        );
        r2_responses.push(resp2);
    }

    let envelope = aggregate_and_verify_super_checkpoint(
        &draft,
        coord_epoch_state,
        &signing_package,
        &r2_responses,
        Some(&coordinator_ledger),
    )
    .expect("aggregate and verify 3-of-5 super-checkpoint");
    assert_eq!(envelope.guardian_cosignatures.len(), 3);
    assert!(coordinator_ledger.is_ucan_spent(&ucan_cid).expect("ucan burned"));

    let json = envelope.to_json().expect("to json");
    let verified = SuperCheckpointEnvelope::from_json_verified(&json, coord_epoch_state)
        .expect("from_json_verified");
    assert_eq!(verified, envelope);

    // 1. Insufficient ML-DSA-65 co-signatures (< threshold = 3) must fail.
    let mut insufficient = envelope.clone();
    insufficient.guardian_cosignatures.pop();
    assert!(matches!(
        verify_super_checkpoint(&insufficient, coord_epoch_state),
        Err(FederationError::PqcVerification(_))
    ));

    // 2. Duplicate guardian co-signature cannot inflate count to threshold.
    let mut duplicate_cosig = envelope.clone();
    duplicate_cosig.guardian_cosignatures[2] = duplicate_cosig.guardian_cosignatures[0].clone();
    assert!(matches!(
        verify_super_checkpoint(&duplicate_cosig, coord_epoch_state),
        Err(FederationError::PqcVerification(_))
    ));

    // 3. Tampered ML-DSA-65 co-signature must fail.
    let mut tampered_pqc = envelope.clone();
    let mut sig_raw = hex::decode(&tampered_pqc.guardian_cosignatures[0].signature_hex).expect("hex");
    sig_raw[17] ^= 0x01;
    tampered_pqc.guardian_cosignatures[0].signature_hex = hex::encode(sig_raw);
    assert!(matches!(
        verify_super_checkpoint(&tampered_pqc, coord_epoch_state),
        Err(FederationError::PqcVerification(_))
    ));

    // 4. Unauthorized ML-DSA-65 key (swapped guardian 2's key under guardian 1's slot) must fail.
    let mut swapped_pk = envelope.clone();
    swapped_pk.guardian_cosignatures[0].ml_dsa_65_public_key_hex =
        guardians[1].ml_dsa_65_public_key_hex.clone().expect("pk");
    assert!(matches!(
        verify_super_checkpoint(&swapped_pk, coord_epoch_state),
        Err(FederationError::PqcVerification(_))
    ));

    // 5. Tampered payload or FROST Ed25519 signature must fail.
    let mut tampered_msg = envelope.clone();
    tampered_msg.ledger_seq = 999;
    assert!(matches!(
        verify_super_checkpoint(&tampered_msg, coord_epoch_state),
        Err(FederationError::MalformedSignature)
    ));

    // 6. UCAN double-spend rejection:
    // (a) Replaying Round 2 on guardian 1 immediately fails.
    let replay_req2 = FrostRound2Request {
        epoch,
        ceremony_id_hex: hex::encode(ceremony_id),
        assembly_id_hex: hex::encode(assembly_id),
        ucan_cid_hex: hex::encode(ucan_cid),
        attempt: 1,
        guardian_id: 1,
        message_hex: canonical_hex,
        signing_package_hex,
    };
    assert!(matches!(
        guardian_frost_round2(
            &replay_req2,
            &node_ledgers[0],
            &mut node_nonces[0],
            &pqc_seeds[0],
        ),
        Err(FederationError::NonceReplayRejected(_))
    ));

    // (b) Reopening guardian 1's CustodyLedger (fresh RAM NonceStore) still rejects attempt 1.
    drop(node_ledgers);
    let reopened_g1 = CustodyLedger::open_with_key(&node_dbs[0].path, [0x41_u8; 32]).expect("reopen g1");
    let mut fresh_nonces_g1 = SingleUseNonceStore::new();
    let replay_req1 = FrostRound1Request {
        epoch,
        ceremony_id_hex: hex::encode([0xDD_u8; 32]),
        assembly_id_hex: hex::encode(assembly_id),
        ucan_cid_hex: hex::encode(ucan_cid),
        attempt: 1,
        guardian_id: 1,
    };
    assert!(matches!(
        guardian_frost_round1(&replay_req1, &reopened_g1, &mut fresh_nonces_g1),
        Err(FederationError::NonceReplayRejected(_))
    ));

    // (c) Finalized UCAN double-spend on coordinator ledger is rejected even with new attempt.
    assert!(matches!(
        aggregate_and_verify_super_checkpoint(
            &draft,
            coord_epoch_state,
            &signing_package,
            &r2_responses,
            Some(&coordinator_ledger),
        ),
        Err(FederationError::Custody(CustodyError::ReplayRejected(_)))
    ));
}

#[test]
fn emergency_lease_separation_of_powers_signed_persistence_and_allostatic_care_ledger() {
    let tmp = TempDb::new("governance_persist");
    let mac_key = [0x2A_u8; 32];
    let custodian_sk = SigningKey::from_bytes(&[0x11_u8; 32]);
    let forum_sk = SigningKey::from_bytes(&[0x22_u8; 32]);
    let custodian_pk = custodian_sk.verifying_key().to_bytes();
    let forum_pk = forum_sk.verifying_key().to_bytes();
    let lease_id = [0x90_u8; 32];

    // Separation of powers: external_forum_pk == custodian_pk rejected.
    assert!(matches!(
        EmergencyLease::new(lease_id, 100, 200, 1, custodian_pk, custodian_pk),
        Err(FederationError::LeaseViolation(_))
    ));
    // Inverted sunset <= issued rejected.
    assert!(matches!(
        EmergencyLease::new(lease_id, 200, 200, 1, custodian_pk, forum_pk),
        Err(FederationError::LeaseViolation(_))
    ));

    let lease = EmergencyLease::new(lease_id, 100, 200, 1, custodian_pk, forum_pk)
        .expect("valid emergency lease");
    lease.ensure_active(150).expect("active at 150");
    assert!(matches!(
        lease.ensure_active(99),
        Err(FederationError::LeaseViolation(_))
    ));
    assert!(matches!(
        lease.ensure_active(200),
        Err(FederationError::LeaseViolation(_))
    ));

    // Dual-signed lease verification + tamper checks + JSON validation.
    let signed = SignedEmergencyLease::sign(lease, &custodian_sk, &forum_sk).expect("sign");
    signed.verify(Some(150)).expect("verified active");
    assert!(matches!(
        signed.verify(Some(250)),
        Err(FederationError::LeaseViolation(_))
    ));
    let signed_json = signed.to_json().expect("json");
    let parsed = SignedEmergencyLease::from_json_verified(&signed_json, Some(150))
        .expect("from_json_verified");
    assert_eq!(parsed, signed);

    // Self-signed impersonation rejected even via raw JSON deserialization.
    let mut forged_lease = lease;
    forged_lease.external_forum_pk = custodian_pk;
    let forged_json = serde_json::to_string(&forged_lease).expect("raw json");
    assert!(matches!(
        EmergencyLease::from_json_validated(&forged_json, Some(150)),
        Err(FederationError::LeaseViolation(_))
    ));

    // Persistence + renewal in CustodyLedger across restart.
    {
        let ledger = CustodyLedger::open_with_key(&tmp.path, mac_key).expect("open");
        let mut persisted = lease;
        persisted.save_to_custody(&ledger).expect("save lease");

        // Custodian cannot self-renew.
        let bad_msg = persisted.renewal_message(300);
        let bad_sig = custodian_sk.sign(&bad_msg).to_bytes();
        assert!(matches!(
            persisted.renew_and_persist(300, &bad_sig, &ledger),
            Err(FederationError::LeaseViolation(_))
        ));

        // External forum counter-signature renews and persists cleanly.
        let good_sig = forum_sk.sign(&bad_msg).to_bytes();
        persisted
            .renew_and_persist(300, &good_sig, &ledger)
            .expect("external renewal");
        assert_eq!(persisted.sunset_epoch, 300);
        assert_eq!(persisted.renewals_used, 1);

        // Second renewal exceeds max_renewals = 1.
        let msg2 = persisted.renewal_message(400);
        let sig2 = forum_sk.sign(&msg2).to_bytes();
        assert!(matches!(
            persisted.renew_and_persist(400, &sig2, &ledger),
            Err(FederationError::LeaseViolation(_))
        ));

        // AllostaticCareLedger persistence and evaluation.
        let mut care = AllostaticCareLedger::load_or_init_from_custody(&ledger, "shift-pe-1", 100)
            .expect("init care");
        let eval1 = care
            .record_shift_wear_and_persist(&ledger, "shift-pe-1", 70, 25)
            .expect("wear 1");
        assert_eq!(eval1.s_vital_care, 30);
        assert!(!eval1.vital_floor_breached);
    }

    let reopened = CustodyLedger::open_with_key(&tmp.path, mac_key).expect("reopen");
    let _ = reopened.verify_full_chain().expect("full chain valid");

    let loaded_lease = EmergencyLease::load_from_custody(&reopened, &lease_id)
        .expect("load lease")
        .expect("lease exists");
    assert_eq!(loaded_lease.sunset_epoch, 300);
    assert_eq!(loaded_lease.renewals_used, 1);
    loaded_lease.ensure_active(250).expect("active after renewal");
    assert_eq!(
        EmergencyLease::list_from_custody(&reopened).expect("list").len(),
        1
    );

    let mut loaded_care = AllostaticCareLedger::load_from_custody(&reopened, "shift-pe-1")
        .expect("load care")
        .expect("care exists");
    assert_eq!(loaded_care.r0_care(), 100);
    assert_eq!(loaded_care.w_allostatic(), 70);
    let eval2 = loaded_care
        .record_shift_wear_and_persist(&reopened, "shift-pe-1", 10, 25)
        .expect("wear 2");
    assert_eq!(eval2.s_vital_care, 20);
    assert!(eval2.vital_floor_breached);
}
