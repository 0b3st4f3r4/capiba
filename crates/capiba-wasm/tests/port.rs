//! The host-side conformance tests of the port against `capiba_stoch::core` and `capiba_core`.

use std::process::Command;

use capiba_core::ledger::compute_merkle_root;
use capiba_core::sha256::{hex_encode, sha256};
use capiba_wasm::{
    accept_at, capiba_sha256_at, capiba_verify_merkle_root_at, diagnose_at, step_at,
    vectors_hash_at, DiagnosisOut, RegimeOut, StateRec, StepTriple, VerdictOut, ARENA_STEP_BYTES,
    E_CALLER_CONTRACT, MAX_STEPS,
};

fn buffered_record() -> StateRec {
    StateRec {
        instrument: 0,
        missing_slot: 0,
        l: 200,
        u: 400,
        c: 120,
        b: 0,
        r: 1000,
        tts: 100,
        ttr_eff: 100,
        n_eff: 1000,
        defect: 0,
        reversible: 1,
        gov_corrupt: 0,
        vital_floor: 0,
        gov_floor: 0,
        tape: 1,
        site: 0,
        accept_threshold: 100_000,
        band_width: 50_000,
        guard: [900_000; 7],
        budget: 1000,
        elapsed: 10,
        proposition: 0,
        step_index: -1,
        lethal_omission: 0,
        reopen_sealed: 0,
        clocks_missing: 0,
        reserved1: [0u8; 44],
    }
}

fn regime_out() -> RegimeOut {
    RegimeOut {
        payload_0: -7,
        payload_1: -7,
        payload_2: -7,
        reserved: [0x7F; 48],
    }
}

fn verdict_out() -> VerdictOut {
    VerdictOut {
        proposition: -7,
        site: -7,
        margin: -7,
        at_step: -7,
        reason: -7,
        reserved: [0x7F; 36],
    }
}

fn diagnosis_out() -> DiagnosisOut {
    DiagnosisOut {
        binding_axis: -7,
        absorbed: -7,
        s_epi: -7,
        s_vital: -7,
        s_gov: -7,
        ruin_step: -7,
        terminal_reserve: -7,
        theta_basin: -7,
    }
}

fn triple(
    s_epi: i64,
    s_vital: i64,
    s_gov: i64,
    theta_basin: i64,
    absorbed: i32,
    reserve: i32,
) -> StepTriple {
    StepTriple {
        s_epi,
        s_vital,
        s_gov,
        theta_basin,
        absorbed,
        reserve,
    }
}

fn run_step(rec: &StateRec) -> (i32, RegimeOut) {
    let mut out = regime_out();
    // SAFETY: both pointers are to live, 8-aligned locals owned by this frame.
    let tag = unsafe { step_at(rec, &mut out) };
    (tag, out)
}

fn run_accept(rec: &StateRec) -> (i32, VerdictOut) {
    let mut out = verdict_out();
    // SAFETY: both pointers are to live, 8-aligned locals owned by this frame.
    let tag = unsafe { accept_at(rec, &mut out) };
    (tag, out)
}

fn run_diagnose(steps: &[StepTriple]) -> (i32, DiagnosisOut) {
    let mut out = diagnosis_out();
    // SAFETY: the slice is live and 8-aligned, and `len` is its length.
    let status = unsafe { diagnose_at(steps.as_ptr(), steps.len() as i32, &mut out) };
    (status, out)
}

#[test]
fn a_buffered_state_writes_the_zero_tag_and_no_payload() {
    let (tag, out) = run_step(&buffered_record());
    assert_eq!(tag, 0, "l > c is the buffered branch");
    assert_eq!(out.payload_0, 0);
    assert_eq!(out.payload_1, 0);
}

#[test]
fn a_straddle_writes_the_probe_fraction_in_the_first_slot() {
    let mut rec = buffered_record();
    rec.l = 120;
    rec.c = 200;
    rec.reversible = 1;
    let (tag, out) = run_step(&rec);
    assert_eq!(tag, 1);
    assert_eq!(out.payload_0, 714_285, "(u - c) / (u - l) truncated");

    rec.reversible = 0;
    let (tag, out) = run_step(&rec);
    assert_eq!(tag, 4, "an irreversible straddle halts");
    assert_eq!(out.payload_1, 2, "cause 2 is the refused probe");

    rec.lethal_omission = 1;
    let (tag, out) = run_step(&rec);
    assert_eq!(tag, 4, "a binary lethal-omission straddle also halts");
    assert_eq!(out.payload_1, 4, "cause 4 is lethal-omission impasse");
}

#[test]
fn the_floors_and_the_latency_reach_their_own_tags() {
    let mut rec = buffered_record();
    rec.vital_floor = 1;
    let (tag, out) = run_step(&rec);
    assert_eq!(tag, 2);
    assert_eq!(out.payload_1, 0, "constraint 0 is the vital floor");

    let mut rec = buffered_record();
    rec.gov_floor = 1;
    let (tag, out) = run_step(&rec);
    assert_eq!(tag, 2);
    assert_eq!(out.payload_1, 1, "constraint 1 is the governance floor");

    let mut rec = buffered_record();
    rec.tts = 5;
    rec.ttr_eff = 10;
    let (tag, out) = run_step(&rec);
    assert_eq!(tag, 4, "Q1 survival latency halts before Q3 can buffer");
    assert_eq!(out.payload_1, 0, "cause 0 is the survival latency");

    rec.gov_corrupt = 1;
    let (tag, out) = run_step(&rec);
    assert_eq!(tag, 4);
    assert_eq!(out.payload_1, 3, "cause 3 reports concurrent survival and corrupt channel");

    rec.instrument = 1;
    rec.missing_slot = 3;
    let (tag, out) = run_step(&rec);
    assert_eq!(tag, 4, "survival latency pre-empts missing-slot quarantine");
    assert_eq!(out.payload_1, 3);

    let mut rec = buffered_record();
    rec.gov_corrupt = 1;
    let (tag, out) = run_step(&rec);
    assert_eq!(tag, 4);
    assert_eq!(out.payload_1, 1, "cause 1 is the governance channel");
}

#[test]
fn a_missing_reading_quarantines_with_its_slot() {
    let mut rec = buffered_record();
    rec.instrument = 1;
    rec.missing_slot = 3;
    let (tag, out) = run_step(&rec);
    assert_eq!(tag, 3);
    assert_eq!(out.payload_1, 3);
}

#[test]
fn an_impossible_capacity_takes_no_action() {
    let mut rec = buffered_record();
    rec.l = 50;
    rec.u = 100;
    rec.c = 120;
    let (tag, out) = run_step(&rec);
    assert_eq!(tag, 5, "u < c is the no-action branch");
    assert_eq!(out.payload_0, 0);
    assert_eq!(out.payload_1, 0);
}

#[test]
fn the_port_and_the_core_agree_on_every_record_of_a_cross_product() {
    use capiba_stoch::core::{
        step as core_step, Bounds, Capacity, ControlTape, Guards, Instrument, MissingSlot, Params,
        Regime, SevenReadings, State, Thresholds,
    };

    let geometries = [
        (200i64, 400i64, 120i64),
        (120, 400, 200),
        (100, 150, 200),
        (200, 400, 200),
        (400, 200, 100),
        (400, 800, 200),
    ];
    for (l, u, c) in geometries {
        for (tts, ttr_eff) in [(100i64, 200i64), (200i64, 100i64)] {
            for bits in 0u8..16 {
                for instrument in 0u8..2 {
                    for reopen_sealed in 0u8..2 {
                        let mut rec = buffered_record();
                        rec.l = l;
                        rec.u = u;
                        rec.c = c;
                        rec.reversible = i32::from(bits & 1 != 0);
                        rec.vital_floor = i32::from(bits & 2 != 0);
                        rec.gov_floor = i32::from(bits & 4 != 0);
                        rec.gov_corrupt = i32::from(bits & 8 != 0);
                        rec.tts = tts;
                        rec.ttr_eff = ttr_eff;
                        rec.instrument = i32::from(instrument);
                        rec.missing_slot = if instrument == 0 { 0 } else { 4 };
                        rec.reopen_sealed = i32::from(reopen_sealed);

                        let (tag, out) = run_step(&rec);

                        let core_instrument = if instrument == 0 {
                            Instrument::Sealed(SevenReadings::new(rec.guard))
                        } else {
                            Instrument::Incomplete(MissingSlot::new(4).unwrap())
                        };
                        let params = Params::new(
                            tts,
                            ttr_eff,
                            bits & 1 != 0,
                            bits & 2 != 0,
                            bits & 4 != 0,
                            bits & 8 != 0,
                            Thresholds::new(100_000, 50_000),
                        )
                        .with_reopen_sealed(reopen_sealed != 0);

                        let (expected_tag, expected_payload_1) = State::seal(
                            ControlTape::Attested,
                            Bounds::new(l, u, 1000, 0),
                            Capacity::new(c, 0, 1000),
                            Guards::new(core_instrument),
                            params,
                        )
                        .and_then(|state| core_step(&state))
                        .map(|regime| {
                            let p1 = match regime {
                                Regime::ReversibleFractionalProbe { .. }
                                | Regime::BufferedAction
                                | Regime::NoAction => 0,
                                Regime::InwardAction { breached } => i32::from(breached.code()),
                                Regime::Quarantine { missing } => i32::from(missing.get()),
                                Regime::AlgedonicHalt { cause } => i32::from(cause.code()),
                            };
                            (i32::from(regime.tag()), Some(p1))
                        })
                        .unwrap_or_else(|error| (error.code(), None));

                        assert_eq!(
                            tag, expected_tag,
                            "l={l} u={u} c={c} tts={tts} ttr={ttr_eff} bits={bits} inst={instrument} reopen={reopen_sealed}"
                        );
                        if let Some(ep1) = expected_payload_1 {
                            assert_eq!(
                                out.payload_1, ep1,
                                "payload_1 mismatch: l={l} u={u} c={c} tts={tts} ttr={ttr_eff} bits={bits} inst={instrument} reopen={reopen_sealed}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn an_interior_record_writes_the_zero_verdict() {
    let (tag, out) = run_accept(&buffered_record());
    assert_eq!(tag, 0);
    assert_eq!(out.site, 0);
    assert_eq!(out.margin, 0);
    assert_eq!(out.at_step, -1);
}

#[test]
fn a_band_record_names_its_site_and_its_margin() {
    let mut rec = buffered_record();
    rec.guard = [101_000, 900_000, 900_000, 900_000, 900_000, 900_000, 900_000];
    rec.site = 1;
    let (tag, out) = run_accept(&rec);
    assert_eq!(tag, 1);
    assert_eq!(out.site, 1);
    assert_eq!(out.margin, 101_000);

    rec.site = 4;
    let (tag, out) = run_accept(&rec);
    assert_eq!(tag, 3, "an incoherent site is unparsable, not a boundary");
    assert_eq!(out.reason, 1);

    let mut reopened = buffered_record();
    reopened.reopen_sealed = 1;
    let (tag, out) = run_accept(&reopened);
    assert_eq!(tag, 3, "counter-inductive frame reopening is quarantined with reason 5");
    assert_eq!(out.reason, 5);

    let (step_tag, step_out) = run_step(&reopened);
    assert_eq!(step_tag, 3, "step quarantines reopen_sealed at T1");
    assert_eq!(step_out.payload_1, 1);

    let mut missing_clocks = buffered_record();
    missing_clocks.clocks_missing = 1;
    let (step_tag, step_out) = run_step(&missing_clocks);
    assert_eq!(step_tag, 3, "step quarantines clocks_missing at T5");
    assert_eq!(step_out.payload_1, 5);

    let mut zero_band = buffered_record();
    zero_band.band_width = 0;
    let (tag, out) = run_accept(&zero_band);
    assert_eq!(tag, 3, "non-positive band_width is Skeleton Unparsable");
    assert_eq!(out.reason, 1);
}

#[test]
fn a_collapse_names_its_proposition_and_its_step() {
    let mut rec = buffered_record();
    rec.guard = [50_000, 900_000, 900_000, 900_000, 900_000, 900_000, 900_000];
    rec.site = 1;
    rec.proposition = 1;
    rec.step_index = 7;
    let (tag, out) = run_accept(&rec);
    assert_eq!(tag, 2);
    assert_eq!(out.proposition, 1);
    assert_eq!(out.site, 1);
    assert_eq!(out.at_step, 7);
}

#[test]
fn a_refused_transcript_returns_the_core_code_and_leaves_the_output_untouched() {
    let mut rec = buffered_record();
    rec.l = -1;
    let (status, out) = run_accept(&rec);
    assert_eq!(status, -6, "E_EXTENT_MISSING");
    assert_eq!(out.proposition, -7, "the output was not written");
    assert_eq!(out.margin, -7);
    assert_eq!(out.reserved, [0x7F; 36]);

    let mut rec = buffered_record();
    rec.guard[2] = 9_000_000_000_000;
    let (status, _) = run_accept(&rec);
    assert_eq!(status, -5, "E_SCALE_OVERFLOW");
}

#[test]
fn an_incomplete_instrument_that_carries_the_absent_reading_is_refused() {
    let mut rec = buffered_record();
    rec.instrument = 1;
    rec.missing_slot = 3;
    let (status, out) = run_accept(&rec);
    assert_eq!(status, E_CALLER_CONTRACT);
    assert_eq!(out.site, -7);

    rec.guard[2] = -1;
    let (status, _) = run_accept(&rec);
    assert_eq!(status, 0, "an absent slot with no reading is a skeleton-covered record");
}

#[test]
fn an_absorbed_trajectory_reports_the_ruin_step_and_no_vital_value() {
    use capiba_stoch::core::{diagnose as core_diagnose, Score, StepReading, Trajectory};

    let steps = [
        triple(500_000, 700_000, 600_000, 250_000, 0, 40),
        triple(400_000, 700_000, 600_000, 180_000, 0, 30),
        triple(400_000, -1, 300_000, 90_000, 1, 0),
    ];
    let (status, out) = run_diagnose(&steps);
    assert_eq!(status, 0);
    assert_eq!(out.absorbed, 1);
    assert_eq!(out.ruin_step, 2);
    assert_eq!(out.s_vital, 700_000, "the absorbed step contributes no vital value");
    assert_eq!(out.s_epi, 400_000);
    assert_eq!(out.s_gov, 300_000);
    assert_eq!(out.binding_axis, 3, "the governance coordinate is the minimum");
    assert_eq!(out.terminal_reserve, 0);
    assert_eq!(out.theta_basin, 90_000);

    let readings = [
        StepReading::new(
            Score::Present(500_000),
            Score::Present(700_000),
            Score::Present(600_000),
            Score::Present(250_000),
            false,
            40,
        ),
        StepReading::new(
            Score::Present(400_000),
            Score::Present(700_000),
            Score::Present(600_000),
            Score::Present(180_000),
            false,
            30,
        ),
        StepReading::new(
            Score::Present(400_000),
            Score::Missing,
            Score::Present(300_000),
            Score::Present(90_000),
            true,
            0,
        ),
    ];
    let view = core_diagnose(&Trajectory::seal(&readings)).observe();
    assert_eq!(out.s_epi, view.s_epi.value().unwrap());
    assert_eq!(out.s_vital, view.s_vital.value().unwrap());
    assert_eq!(out.s_gov, view.s_gov.value().unwrap());
    assert_eq!(out.theta_basin, view.theta_basin.value().unwrap());
    assert_eq!(out.ruin_step, i64::from(view.ruin_step.unwrap()));
}

#[test]
fn an_absorbed_step_that_carries_a_vital_reading_is_refused() {
    let steps = [triple(400_000, 700_000, 300_000, 500_000, 1, 0)];
    let (status, out) = run_diagnose(&steps);
    assert_eq!(status, E_CALLER_CONTRACT);
    assert_eq!(out.absorbed, -7, "the output was not written");
}

#[test]
fn a_reading_off_the_scale_is_refused_by_the_sealed_reading_gate() {
    let steps = [triple(400_000, 9_000_000_000_000, 300_000, 500_000, 0, 0)];
    let (status, _) = run_diagnose(&steps);
    assert_eq!(status, -5, "E_SCALE_OVERFLOW");
}

#[test]
fn an_empty_trajectory_is_a_record_and_a_long_one_is_refused() {
    let (status, out) = run_diagnose(&[]);
    assert_eq!(status, 0);
    assert_eq!(out.absorbed, 0);
    assert_eq!(out.binding_axis, 0);
    assert_eq!(out.terminal_reserve, -1);
    assert_eq!(out.theta_basin, -1);

    let mut one = [triple(1, 1, 1, 1, 0, 0)];
    // SAFETY: pointer is live and aligned; length is under test and refused before reading.
    let status = unsafe { diagnose_at(one.as_mut_ptr(), (MAX_STEPS + 1) as i32, &mut diagnosis_out()) };
    assert_eq!(status, E_CALLER_CONTRACT);

    // SAFETY: negative length is refused before reading.
    let status = unsafe { diagnose_at(one.as_mut_ptr(), -1, &mut diagnosis_out()) };
    assert_eq!(status, E_CALLER_CONTRACT);
}

#[test]
fn the_diagnosis_output_carries_nothing_a_step_can_read() {
    assert!(std::mem::size_of::<DiagnosisOut>() != std::mem::size_of::<StateRec>());
    assert_eq!(ARENA_STEP_BYTES, std::mem::size_of::<StateRec>() + 64);
}

#[test]
fn a_partial_state_is_refused_with_the_core_code_and_nothing_written() {
    let mut rec = buffered_record();
    rec.tape = 0;
    let (status, out) = run_step(&rec);
    assert_eq!(status, -7, "E_TAPE_UNSEALED");
    assert_eq!(out.payload_0, -7);
    assert_eq!(out.payload_1, -7);

    let mut rec = buffered_record();
    rec.instrument = 1;
    rec.missing_slot = 0;
    let (status, _) = run_step(&rec);
    assert_eq!(status, E_CALLER_CONTRACT);

    let mut rec = buffered_record();
    rec.reversible = 2;
    let (status, _) = run_step(&rec);
    assert_eq!(status, E_CALLER_CONTRACT);

    let mut rec = buffered_record();
    rec.guard[0] = -1;
    let (status, _) = run_step(&rec);
    assert_eq!(status, -5, "E_SCALE_OVERFLOW");

    let mut rec = buffered_record();
    rec.c = 0;
    let (status, _) = run_step(&rec);
    assert_eq!(status, -3, "E_CAPACITY_NON_POSITIVE");

    let mut rec = buffered_record();
    rec.r = -1;
    let (status, _) = run_step(&rec);
    assert_eq!(status, -4, "E_RESERVE_NEGATIVE");
}

#[test]
#[cfg_attr(miri, ignore)]
fn vectors_hash_is_the_digest_of_the_fixture_on_disk() {
    let mut digest = [0u8; 32];
    // SAFETY: `digest` is live and 32 bytes long.
    let status = unsafe { vectors_hash_at(&mut digest) };
    assert_eq!(status, 0);
    assert_eq!(digest, capiba_stoch::core::vectors_hash());

    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../capiba-stoch/vectors.kv");
    let output = Command::new("sha256sum")
        .arg(path)
        .output()
        .expect("sha256sum must be available to check the derivation");
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).expect("hex is ASCII");
    let hex = &text[..16];
    let expected: Vec<u8> = (0..8)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
        .collect();
    assert_eq!(&digest[..8], &expected[..], "the first eight bytes match vectors.kv");
}

#[test]
fn sha256_and_merkle_ports_agree_with_capiba_core() {
    let input = b"capiba-audit-ledger-v1";
    let mut out = [0u8; 32];
    // SAFETY: valid input slice and output buffer.
    let rc = unsafe { capiba_sha256_at(input.as_ptr(), input.len() as i32, &mut out) };
    assert_eq!(rc, 0);
    assert_eq!(out, sha256(input));

    for count in [1usize, 2, 3, 7, 8, 13] {
        let leaves: Vec<[u8; 32]> = (0..count)
            .map(|i| sha256(format!("entry:{i}").as_bytes()))
            .collect();
        let hex_leaves: Vec<String> = leaves.iter().map(|l| hex_encode(l)).collect();
        let expected_hex = compute_merkle_root(&hex_leaves).unwrap();
        let mut expected = [0u8; 32];
        for i in 0..32 {
            expected[i] = u8::from_str_radix(&expected_hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        // SAFETY: valid contiguous leaves and expected root.
        let ok = unsafe {
            capiba_verify_merkle_root_at(leaves.as_ptr(), count as i32, &expected)
        };
        assert_eq!(ok, 1, "merkle verification failed for count={count}");
    }
}
