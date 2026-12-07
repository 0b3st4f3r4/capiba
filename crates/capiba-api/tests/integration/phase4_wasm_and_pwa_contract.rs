#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::Command;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use capiba_api::{AppState, create_router};
use capiba_etl::run_offline_fixture;
use capiba_store::ledger_repo::append_event;
use capiba_stoch::core::{
    Assessment, AxialReadings, AxisReading, Bounds, Budget, Capacity, ContingencyTape, ControlTape,
    Declared, Guards, Instrument, Params, Proposition, Score, Sentence, SevenReadings, Site,
    State as StochState, StepReading, Thresholds, Trajectory, Transcript, Verdict, accept,
    diagnose, step,
};
use serde_json::{Value, json};
use tower::ServiceExt;

async fn send_json(
    app: &Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = bearer {
        builder = builder.header("authorization", format!("Bearer {tok}"));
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

#[allow(clippy::too_many_arguments)]
fn build_rust_accept_case(
    name: &str,
    guard: [i64; 7],
    accept_threshold: i64,
    band_width: i64,
    proposition: i32,
    site: i32,
    step_index: i32,
    tape: i32,
) -> Value {
    let min3 = |a: i64, b: i64, c: i64| -> AxisReading {
        let vals = [a, b, c];
        let present: Vec<i64> = vals.into_iter().filter(|v| *v != -1).collect();
        let weakest = present.iter().copied().min().map_or(Score::Missing, Score::Present);
        AxisReading::new(present.len(), weakest)
    };
    let min2 = |a: i64, b: i64| -> AxisReading {
        let vals = [a, b];
        let present: Vec<i64> = vals.into_iter().filter(|v| *v != -1).collect();
        let weakest = present.iter().copied().min().map_or(Score::Missing, Score::Present);
        AxisReading::new(present.len(), weakest)
    };

    let sentence = Sentence::new(
        if tape == 1 {
            ControlTape::Attested
        } else {
            ControlTape::Unattested
        },
        ContingencyTape::new(0),
        Bounds::new(100, 400, 1000, 0),
        Capacity::new(200, 10, 1000),
        Budget::new(1000, 10),
        AxialReadings::new(
            min3(guard[0], guard[1], guard[2]),
            min2(guard[3], guard[4]),
            min2(guard[5], guard[6]),
        ),
        Declared::new(
            if proposition == 0 {
                None
            } else {
                Proposition::from_code(i64::from(proposition))
            },
            if site == 0 {
                None
            } else {
                Site::from_code(site as u8)
            },
            if step_index < 0 {
                None
            } else {
                Some(step_index as u32)
            },
        ),
        Assessment::new(accept_threshold, band_width),
    );
    let transcript = Transcript::seal(sentence).expect("seal");
    let verdict = accept(&transcript).expect("accept");
    let (exp_prop, exp_site, exp_margin, exp_at_step, exp_reason) = match verdict {
        Verdict::Interior => (0, 0, 0, -1, 0),
        Verdict::Boundary { site, margin } => (0, i32::from(site.code()), margin, -1, 0),
        Verdict::Collapse {
            proposition,
            site,
            step,
        } => (
            proposition.code() as i32,
            i32::from(site.code()),
            0,
            i64::from(step),
            0,
        ),
        Verdict::Unparsable { reason } => (0, 0, 0, -1, i32::from(reason.code())),
    };

    json!({
        "name": name,
        "stateRec": {
            "instrument": 0,
            "missingSlot": 0,
            "l": 100,
            "u": 400,
            "c": 200,
            "b": 10,
            "r": 1000,
            "tts": 100,
            "ttrEff": 50,
            "nEff": 1000,
            "defect": 0,
            "reversible": 1,
            "govCorrupt": 0,
            "vitalFloor": 0,
            "govFloor": 0,
            "tape": tape,
            "site": site,
            "acceptThreshold": accept_threshold,
            "bandWidth": band_width,
            "guard": guard,
            "budget": 1000,
            "elapsed": 10,
            "proposition": proposition,
            "stepIndex": step_index,
            "lethalOmission": 0,
            "reopenSealed": 0,
            "clocksMissing": 0,
        },
        "expected": {
            "tag": verdict.tag(),
            "proposition": exp_prop,
            "site": exp_site,
            "margin": exp_margin,
            "atStep": exp_at_step,
            "reason": exp_reason,
        }
    })
}

#[tokio::test]
async fn phase4_wasm_parity_kingman_and_pwa_contract() {
    let tmp = std::env::temp_dir().join(format!("capiba_phase4_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let db_path = tmp.join("phase4.db");
    let static_dir = tmp.join("static");
    let web_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");

    run_offline_fixture(&db_path, &static_dir).expect("offline fixture");
    {
        let conn = capiba_store::db::open_connection(&db_path).expect("db");
        append_event(
            &conn,
            "phase4_audit_probe",
            "br-pe-recife",
            &json!({"phase": 4, "zero_pii": true}),
            None,
        )
        .expect("append event");
    }

    let state = AppState::new(
        db_path.clone(),
        static_dir,
        web_dir.clone(),
        String::from("phase4-salt"),
        "phase4-pqc-seed",
    )
    .expect("state");
    let app = create_router(state);

    // 1. Register citizen and create signed Merkle checkpoint via real API
    let (st, reg) = send_json(
        &app,
        Method::POST,
        "/api/auth/register",
        None,
        Some(json!({
            "cpf": "11144477735",
            "password": "senha-phase4-123",
            "display_name": "Auditora Fase 4",
            "housing_status": "unhoused_nomadic_choice",
            "territory_id": "br-pe-recife"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "register failed: {reg}");
    let token = reg["access_token"].as_str().expect("token").to_owned();

    let (st, cp) = send_json(
        &app,
        Method::POST,
        "/api/ledger/checkpoints",
        Some(&token),
        Some(json!({ "external_anchor_ref": "phase4-audit" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "checkpoint failed: {cp}");
    let cp_id = cp["id"].as_i64().expect("cp id");

    // 2. Verify /api/ledger/verify and /api/ledger/proof/{checkpoint_id}
    let (st, ver_out) = send_json(&app, Method::GET, "/api/ledger/verify", None, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ver_out["valid"], true);
    let expected_proof_url = format!("/api/ledger/proof/{cp_id}");
    assert_eq!(ver_out["latest_checkpoint_proof_url"], expected_proof_url);

    let (st, proof) = send_json(&app, Method::GET, &expected_proof_url, None, None).await;
    assert_eq!(st, StatusCode::OK, "proof failed: {proof}");
    assert_eq!(proof["merkle_root_matches"], true);
    assert_eq!(proof["chain_valid"], true);
    assert!(!proof["entries"].as_array().expect("entries").is_empty());

    // 3. Verify Federation, Lakehouse, and RehabLattice routes
    let (st, fed_status) = send_json(&app, Method::GET, "/api/federation/status", None, None).await;
    assert_eq!(st, StatusCode::OK, "federation status failed: {fed_status}");

    let (st, fed_cue) = send_json(&app, Method::GET, "/api/federation/cue", None, None).await;
    assert_eq!(st, StatusCode::OK, "federation cue failed: {fed_cue}");
    assert!(fed_cue["cue"]["packed_byte"].as_u64().is_some());

    let (st, fed_drill) =
        send_json(&app, Method::GET, "/api/federation/audit-drilldown", None, None).await;
    assert_eq!(st, StatusCode::OK, "federation drilldown failed: {fed_drill}");

    let (st, manifest) = send_json(&app, Method::GET, "/api/lakehouse/manifest", None, None).await;
    assert_eq!(st, StatusCode::OK, "lakehouse manifest failed: {manifest}");
    assert_eq!(manifest["zero_float_policy"], true);
    assert_eq!(manifest["codd_4state_policy"], true);

    let (st, orgs) = send_json(&app, Method::GET, "/api/community-orgs", None, None).await;
    assert_eq!(st, StatusCode::OK, "community orgs failed: {orgs}");
    let first_org_id = orgs.as_array().expect("orgs arr")[0]["id"]
        .as_str()
        .expect("first org id");
    let (st, rehab) = send_json(
        &app,
        Method::GET,
        &format!("/api/community-orgs/{first_org_id}/rehab"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "rehab failed: {rehab}");
    assert_eq!(rehab["org_id"], first_org_id);

    // 4. Build Rust -> WASM ABI v1 -> JS Fallback parity vectors
    let step_state = StochState::seal(
        ControlTape::Attested,
        Bounds::new(100, 400, 1000, 0),
        Capacity::new(200, 10, 1000),
        Guards::new(Instrument::Sealed(SevenReadings::new([800_000; 7]))),
        Params::new(
            100,
            50,
            true,
            false,
            false,
            false,
            Thresholds::new(100_000, 50_000),
        ),
    )
    .expect("seal step");
    let rust_step_regime = step(&step_state).expect("step");

    let accept_cases = vec![
        build_rust_accept_case(
            "interior",
            [700_000, 800_000, 900_000, 650_000, 720_000, 600_000, 750_000],
            100_000,
            50_000,
            0,
            0,
            -1,
            1,
        ),
        build_rust_accept_case(
            "boundary",
            [110_000, 800_000, 900_000, 650_000, 720_000, 600_000, 750_000],
            100_000,
            50_000,
            0,
            1, // T1 (epistemic)
            -1,
            1,
        ),
        build_rust_accept_case(
            "collapse",
            [700_000, 800_000, 900_000, 40_000, 720_000, 600_000, 750_000],
            100_000,
            50_000,
            2, // P2Vital
            4, // T4 (vital)
            3,
            1,
        ),
        build_rust_accept_case(
            "unparsable_skeleton",
            [700_000, 800_000, 900_000, 650_000, 720_000, 600_000, 750_000],
            100_000,
            50_000,
            0,
            0,
            -1,
            0, // ControlTape::Unattested
        ),
    ];

    let diag_normal_steps = [StepReading::new(
        Score::Present(500_000),
        Score::Present(350_000),
        Score::Present(600_000),
        Score::Present(420_000),
        false,
        800,
    )];
    let diag_normal = diagnose(&Trajectory::seal(&diag_normal_steps)).observe();

    let diag_missing_steps = [StepReading::new(
        Score::Present(500_000),
        Score::Missing,
        Score::Present(600_000),
        Score::Missing,
        false,
        750,
    )];
    let diag_missing = diagnose(&Trajectory::seal(&diag_missing_steps)).observe();

    let diag_absorbed_steps = [
        StepReading::new(
            Score::Present(400_000),
            Score::Present(300_000),
            Score::Present(600_000),
            Score::Present(500_000),
            false,
            900,
        ),
        StepReading::new(
            Score::Present(400_000),
            Score::Missing,
            Score::Present(600_000),
            Score::Present(200_000),
            true,
            0,
        ),
    ];
    let diag_absorbed = diagnose(&Trajectory::seal(&diag_absorbed_steps)).observe();

    let payload_path = tmp.join("parity_payload.json");
    let parity_payload = json!({
        "wasmPath": web_dir.join("wasm/capiba_wasm.wasm").to_string_lossy(),
        "verifierPath": web_dir.join("js/wasm-verifier.js").to_string_lossy(),
        "queuePath": web_dir.join("offline-queue.js").to_string_lossy(),
        "proof": proof,
        "cue": fed_cue["cue"],
        "stepCase": {
            "stateRec": {
                "instrument": 0,
                "missingSlot": 0,
                "l": 100,
                "u": 400,
                "c": 200,
                "b": 10,
                "r": 1000,
                "tts": 100,
                "ttrEff": 50,
                "nEff": 1000,
                "defect": 0,
                "reversible": 1,
                "govCorrupt": 0,
                "vitalFloor": 0,
                "govFloor": 0,
                "tape": 1,
                "site": 0,
                "acceptThreshold": 100_000,
                "bandWidth": 50_000,
                "guard": [800_000, 800_000, 800_000, 800_000, 800_000, 800_000, 800_000],
                "budget": 1000,
                "elapsed": 10,
                "proposition": 0,
                "stepIndex": -1,
                "lethalOmission": 0,
                "reopenSealed": 0,
                "clocksMissing": 0,
            },
            "expectedTag": rust_step_regime.tag(),
        },
        "stepPrecedenceCases": [
            {
                "name": "gov_corrupt_preempts_incomplete",
                "stateRec": {
                    "instrument": 1,
                    "missingSlot": 4,
                    "l": 100,
                    "u": 400,
                    "c": 200,
                    "b": 10,
                    "r": 1000,
                    "tts": 100,
                    "ttrEff": 50,
                    "nEff": 1000,
                    "defect": 0,
                    "reversible": 1,
                    "govCorrupt": 1,
                    "vitalFloor": 0,
                    "govFloor": 0,
                    "tape": 1,
                    "site": 0,
                    "acceptThreshold": 100_000,
                    "bandWidth": 50_000,
                    "guard": [800_000, 800_000, 800_000, -1, 800_000, 800_000, 800_000],
                    "budget": 1000,
                    "elapsed": 10,
                    "proposition": 0,
                    "stepIndex": -1,
                    "lethalOmission": 0,
                    "reopenSealed": 0,
                    "clocksMissing": 0,
                },
                "expectedTag": 4,
                "expectedCause": 1,
            },
            {
                "name": "gov_corrupt_preempts_reopen_sealed",
                "stateRec": {
                    "instrument": 0,
                    "missingSlot": 0,
                    "l": 100,
                    "u": 400,
                    "c": 200,
                    "b": 10,
                    "r": 1000,
                    "tts": 100,
                    "ttrEff": 50,
                    "nEff": 1000,
                    "defect": 0,
                    "reversible": 1,
                    "govCorrupt": 1,
                    "vitalFloor": 0,
                    "govFloor": 0,
                    "tape": 1,
                    "site": 0,
                    "acceptThreshold": 100_000,
                    "bandWidth": 50_000,
                    "guard": [800_000, 800_000, 800_000, 800_000, 800_000, 800_000, 800_000],
                    "budget": 1000,
                    "elapsed": 10,
                    "proposition": 0,
                    "stepIndex": -1,
                    "lethalOmission": 0,
                    "reopenSealed": 1,
                    "clocksMissing": 0,
                },
                "expectedTag": 4,
                "expectedCause": 1,
            },
        ],
        "acceptCases": accept_cases,
        "diagnoseCases": [
            {
                "name": "normal",
                "steps": [{ "s_epi": 500_000, "s_vital": 350_000, "s_gov": 600_000, "theta_basin": 420_000, "absorbed": false, "reserve": 800 }],
                "expected": {
                    "bindingAxis": diag_normal.binding_axis.map_or(0, |a| a.code()),
                    "absorbed": diag_normal.absorbed,
                    "ruinStep": diag_normal.ruin_step,
                    "terminalReserve": diag_normal.terminal_reserve.value(),
                }
            },
            {
                "name": "missing_poisoned",
                "steps": [{ "s_epi": 500_000, "s_vital": null, "s_gov": 600_000, "theta_basin": null, "absorbed": false, "reserve": 750 }],
                "expected": {
                    "bindingAxis": diag_missing.binding_axis.map_or(0, |a| a.code()),
                    "absorbed": diag_missing.absorbed,
                    "ruinStep": diag_missing.ruin_step,
                    "terminalReserve": diag_missing.terminal_reserve.value(),
                }
            },
            {
                "name": "absorbed",
                "steps": [
                    { "s_epi": 400_000, "s_vital": 300_000, "s_gov": 600_000, "theta_basin": 500_000, "absorbed": false, "reserve": 900 },
                    { "s_epi": 400_000, "s_vital": null, "s_gov": 600_000, "theta_basin": 200_000, "absorbed": true, "reserve": 0 }
                ],
                "expected": {
                    "bindingAxis": diag_absorbed.binding_axis.map_or(0, |a| a.code()),
                    "absorbed": diag_absorbed.absorbed,
                    "ruinStep": diag_absorbed.ruin_step,
                    "terminalReserve": diag_absorbed.terminal_reserve.value(),
                }
            }
        ]
    });
    std::fs::write(&payload_path, parity_payload.to_string()).expect("write parity payload");

    // 5. Run real verification in Node.js: WASM ABI v1 + JS fallback + Kingman queue
    let node_script = r#"
import fs from "node:fs";
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";

const input = JSON.parse(fs.readFileSync(process.env.CAPIBA_PARITY_JSON, "utf8"));
const wasmMod = await import(pathToFileURL(input.wasmPath.replace("wasm/capiba_wasm.wasm", "js/wasm-verifier.js")).href);
const queueMod = await import(pathToFileURL(input.queuePath).href);
const capitalMod = await import(pathToFileURL(input.wasmPath.replace("wasm/capiba_wasm.wasm", "js/capital.js")).href);
const formatMod = await import(pathToFileURL(input.wasmPath.replace("wasm/capiba_wasm.wasm", "js/format.js")).href);

const {
  EXPECTED_VECTORS_HASH_HEX,
  decodeLevel1PackedByte,
  loadCapibaWasm,
  wasmAcceptVerdict,
  wasmDiagnoseTrajectory,
  wasmStepRegime,
  wasmVerifyCheckpointProof,
  jsAcceptFallback,
  jsDiagnoseFallback
} = wasmMod;

const loadRes = await loadCapibaWasm(pathToFileURL(input.wasmPath));
assert.equal(loadRes.loaded, true);
assert.equal(loadRes.verified_by, "wasm");
assert.equal(loadRes.abi_version, 1);
assert.equal(loadRes.vectors_hash_hex, EXPECTED_VECTORS_HASH_HEX);

// Checkpoint Proof (server -> WASM) + tamper detection
const proofOk = await wasmVerifyCheckpointProof(input.proof);
assert.equal(proofOk.valid, true, proofOk.error || "proofOk failed");
assert.equal(proofOk.verified_by, "wasm");

const tamperedPayload = structuredClone(input.proof);
tamperedPayload.entries[0].payload_json += " ";
const proofBadPayload = await wasmVerifyCheckpointProof(tamperedPayload);
assert.equal(proofBadPayload.valid, false);

const tamperedLeaf = structuredClone(input.proof);
tamperedLeaf.leaf_hashes[0] = "0".repeat(64);
const proofBadLeaf = await wasmVerifyCheckpointProof(tamperedLeaf);
assert.equal(proofBadLeaf.valid, false);

// Level1Cue 8 bits/cue bit-by-bit
const decodedCue = decodeLevel1PackedByte(input.cue.packed_byte);
assert.equal(decodedCue.bits, 8);
assert.equal(decodedCue.within_10bps_ceiling, true);
assert.equal(decodedCue.regime, input.cue.regime);
assert.equal(decodedCue.binding_axis, input.cue.binding_axis);
assert.equal(decodedCue.algedonic, input.cue.algedonic);
assert.equal(decodedCue.codd_status, input.cue.codd_status);

const normBigIntState = (s) => ({
  ...s,
  l: BigInt(s.l),
  u: BigInt(s.u),
  c: BigInt(s.c),
  b: BigInt(s.b),
  r: BigInt(s.r),
  tts: BigInt(s.tts),
  ttrEff: BigInt(s.ttrEff),
  nEff: BigInt(s.nEff),
  defect: BigInt(s.defect),
  acceptThreshold: BigInt(s.acceptThreshold),
  bandWidth: BigInt(s.bandWidth),
  guard: s.guard.map((g) => BigInt(g)),
  budget: BigInt(s.budget),
  elapsed: BigInt(s.elapsed)
});

// step + accept + diagnose WASM vs Rust vs JS Fallback
const stepWasm = await wasmStepRegime(normBigIntState(input.stepCase.stateRec));
assert.equal(stepWasm.ok, true, stepWasm.error);
assert.equal(stepWasm.verified_by, "wasm");
assert.equal(stepWasm.tag, input.stepCase.expectedTag);

for (const sc of input.stepPrecedenceCases) {
  const res = await wasmStepRegime(normBigIntState(sc.stateRec));
  assert.equal(res.ok, true, `${sc.name}: ${res.error}`);
  assert.equal(res.verified_by, "wasm", `${sc.name} verified_by`);
  assert.equal(res.tag, sc.expectedTag, `${sc.name} tag`);
  assert.equal(res.cause, sc.expectedCause, `${sc.name} cause`);
}

for (const tc of input.acceptCases) {
  const s = normBigIntState(tc.stateRec);
  const w = await wasmAcceptVerdict(s);
  const fb = jsAcceptFallback(s);
  assert.equal(w.ok, true, `${tc.name}: ${w.error}`);
  assert.equal(w.verified_by, "wasm");
  assert.equal(w.tag, tc.expected.tag, `${tc.name} tag`);
  assert.equal(w.proposition, tc.expected.proposition, `${tc.name} prop`);
  assert.equal(w.site, tc.expected.site, `${tc.name} site`);
  assert.equal(w.margin, tc.expected.margin, `${tc.name} margin`);
  assert.equal(w.atStep, tc.expected.atStep, `${tc.name} atStep`);
  assert.equal(w.reason, tc.expected.reason, `${tc.name} reason`);
  assert.equal(fb.tag, w.tag);
  assert.equal(fb.reason, w.reason);
}

for (const dc of input.diagnoseCases) {
  const w = await wasmDiagnoseTrajectory(dc.steps);
  assert.equal(w.ok, true, `${dc.name}: ${w.error}`);
  assert.equal(w.verified_by, "wasm");
  assert.equal(w.bindingAxis, dc.expected.bindingAxis, `${dc.name} bindingAxis`);
  assert.equal(w.absorbed, dc.expected.absorbed, `${dc.name} absorbed`);
  assert.equal(w.ruinStep, dc.expected.ruinStep, `${dc.name} ruinStep`);
  assert.equal(w.terminalReserve, dc.expected.terminalReserve, `${dc.name} reserve`);

  const fb = jsDiagnoseFallback(
    dc.steps.map((st) => ({
      sEpi: st.s_epi === null ? -1n : BigInt(st.s_epi),
      sVital: st.s_vital === null ? -1n : BigInt(st.s_vital),
      sGov: st.s_gov === null ? -1n : BigInt(st.s_gov),
      thetaBasin: st.theta_basin === null ? -1n : BigInt(st.theta_basin),
      absorbed: st.absorbed ? 1 : 0,
      reserve: st.reserve
    }))
  );
  assert.equal(fb.bindingAxis, w.bindingAxis);
}

// Absorbing barrier & i32 reserve clamping parity (WASM)
const clampedDiagWasm = await wasmDiagnoseTrajectory([
  { s_epi: 400_000, s_vital: 500_000, s_gov: 600_000, theta_basin: 500_000, absorbed: false, reserve: 3_000_000_000 },
  { s_epi: 400_000, s_vital: 300_000, s_gov: 600_000, theta_basin: 500_000, absorbed: false, reserve: 3_000_000_000 }
]);
assert.equal(clampedDiagWasm.ok, true);
assert.equal(clampedDiagWasm.terminalReserve, 2_147_483_647);

const absorbedValidWasm = await wasmDiagnoseTrajectory([
  { s_epi: 400_000, s_vital: 300_000, s_gov: 600_000, theta_basin: 500_000, absorbed: false, reserve: 900 },
  { s_epi: 400_000, s_vital: null, s_gov: 600_000, theta_basin: 200_000, absorbed: true, reserve: 0 }
]);
assert.equal(absorbedValidWasm.ok, true);
assert.equal(absorbedValidWasm.absorbed, true);
assert.equal(absorbedValidWasm.ruinStep, 1);

const absorbedBadWasm = await wasmDiagnoseTrajectory([
  { s_epi: 400_000, s_vital: 300_000, s_gov: 600_000, theta_basin: 500_000, absorbed: false, reserve: 900 },
  { s_epi: 400_000, s_vital: 400_000, s_gov: 600_000, theta_basin: 200_000, absorbed: true, reserve: 0 }
]);
assert.equal(absorbedBadWasm.ok, false);

// Explicit fallback mode (loading nonexistent URL zeroes wasmState.core)
const fallbackLoad = await loadCapibaWasm("file:///nonexistent-capiba.wasm");
assert.equal(fallbackLoad.loaded, false);
assert.equal(fallbackLoad.verified_by, "js-fallback");
const clampedDiagFb = await wasmDiagnoseTrajectory([
  { s_epi: 400_000, s_vital: 500_000, s_gov: 600_000, theta_basin: 500_000, absorbed: false, reserve: 3_000_000_000 },
  { s_epi: 400_000, s_vital: 300_000, s_gov: 600_000, theta_basin: 500_000, absorbed: false, reserve: 3_000_000_000 }
]);
assert.equal(clampedDiagFb.ok, true);
assert.equal(clampedDiagFb.verified_by, "js-fallback");
assert.equal(clampedDiagFb.terminalReserve, 2_147_483_647);

const stepNoNeff = { ...normBigIntState(input.stepCase.stateRec), nEff: undefined };
const stepMissingNeffRes = await wasmStepRegime(stepNoNeff);
assert.equal(stepMissingNeffRes.ok, false);
const stepFb = await wasmStepRegime(normBigIntState(input.stepCase.stateRec));
assert.equal(stepFb.ok, true);
assert.equal(stepFb.verified_by, "js-fallback");
assert.equal(stepFb.tag, input.stepCase.expectedTag);

for (const sc of input.stepPrecedenceCases) {
  const res = await wasmStepRegime(normBigIntState(sc.stateRec));
  assert.equal(res.ok, true, `${sc.name} fb: ${res.error}`);
  assert.equal(res.verified_by, "js-fallback", `${sc.name} fb verified_by`);
  assert.equal(res.tag, sc.expectedTag, `${sc.name} fb tag`);
  assert.equal(res.cause, sc.expectedCause, `${sc.name} fb cause`);
}

// computeConcentrationShares (C1/C3 & malformed BRL omission accounting)
const concValid = capitalMod.computeConcentrationShares([
  { total_value_cents: 500_000 },
  { total_value_brl: "2500.00" },
  { total_value_brl: "R$ 1.500,00" },
  { total_value_brl: 500 },
  { total_value_cents: 50_000 }
]);
assert.equal(concValid.sufficient, true);
assert.equal(concValid.n_contracts, 5);
assert.equal(concValid.n_total, 5);
assert.equal(concValid.omitted_count, 0);
assert.equal(concValid.c1_ppm, 500_000);
assert.equal(concValid.c3_ppm, 900_000);

const concSmall = capitalMod.computeConcentrationShares([
  { total_value_cents: 100_000 },
  { total_value_cents: 100_000 },
  { total_value_cents: 100_000 },
  { total_value_cents: 100_000 }
]);
assert.equal(concSmall.sufficient, false);
assert.equal(concSmall.n_contracts, 4);
assert.equal(concSmall.omitted_count, 0);

const concMalformed = capitalMod.computeConcentrationShares([
  { total_value_brl: "abc" },
  { total_value_brl: Number.NaN },
  { total_value_cents: 100_000 },
  { total_value_cents: 100_000 },
  { total_value_cents: 100_000 },
  { total_value_cents: 100_000 },
  { total_value_cents: 100_000 }
]);
assert.equal(concMalformed.sufficient, true);
assert.equal(concMalformed.n_contracts, 5);
assert.equal(concMalformed.n_total, 7);
assert.equal(concMalformed.omitted_count, 2);
assert.equal(concMalformed.c1_ppm, 200_000);
assert.equal(concMalformed.c3_ppm, 600_000);

// XSS escapeHtml check
const xssEscaped = formatMod.escapeHtml('<script>alert("x")</script>');
assert.equal(xssEscaped.includes("<script>"), false);
assert.equal(xssEscaped, "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;");

// Kingman queue telemetry & eviction
await queueMod.clearPendingSignals();
for (let i = 0; i < 64; i += 1) {
  await queueMod.enqueueSignal({
    territory_id: "br-pe-recife",
    policy_domain_code: "cultura",
    severity: i === 0 ? 1 : 2,
    summary: `Sinal não-vital ${i}`
  });
}
const vitalRes = await queueMod.enqueueSignal({
  territory_id: "br-pe-recife",
  policy_domain_code: "saude",
  severity: 5,
  summary: "Falta crítica de insulina na UBS"
});
assert.equal(vitalRes.enqueued, true);
assert.equal(vitalRes.shed_count, 1);

const stats = await queueMod.getQueueStats();
assert.equal(stats.total, 64);
assert.equal(stats.vital, 1);
assert.equal(stats.occupancy_label, `${stats.total}/${stats.max_items}`);
assert.equal(stats.queue_pressure_level, "critical");
assert.equal(stats.kingman_pressure_level, "critical");
assert.equal(stats.shed_risk, true);
console.log("PHASE4_NODE_OK");
"#;

    let out = Command::new("node")
        .arg("--input-type=module")
        .arg("--eval")
        .arg(node_script)
        .env("CAPIBA_PARITY_JSON", &payload_path)
        .output()
        .expect("run node");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "Node parity script failed:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(stdout.contains("PHASE4_NODE_OK"), "stdout: {stdout}");

    // 6. Static PWA & Mobile-First CSS contract audit
    let sw_js = std::fs::read_to_string(web_dir.join("sw.js")).expect("read sw.js");
    assert!(sw_js.contains("./js/federation.js"));
    assert!(sw_js.contains("./wasm/capiba_wasm.wasm"));

    let mut all_css = String::new();
    for entry in std::fs::read_dir(web_dir.join("css")).expect("read web/css") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|e| e.to_str()) == Some("css") {
            all_css.push_str(&std::fs::read_to_string(&path).expect("read css"));
        }
    }
    assert!(all_css.contains("@container"), "CSS missing @container queries");
    assert!(
        all_css.contains("--touch-min") || all_css.contains("44px"),
        "CSS missing >= 44px touch targets"
    );

    let mut all_js = std::fs::read_to_string(web_dir.join("app.js")).expect("read app.js");
    for entry in std::fs::read_dir(web_dir.join("js")).expect("read web/js") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|e| e.to_str()) == Some("js") {
            all_js.push_str(&std::fs::read_to_string(&path).expect("read js"));
        }
    }
    for required_endpoint in [
        "/api/ledger/proof/",
        "/api/federation/status",
        "/api/federation/cue",
        "/api/federation/audit-drilldown",
        "/api/lakehouse/manifest",
        "/api/lakehouse/graph/",
        "/api/lakehouse/trajectories/",
        "/api/lakehouse/diagnostics",
        "/api/tiles/br.pmtiles",
        "/rehab",
    ] {
        assert!(
            all_js.contains(required_endpoint),
            "PWA JS should reference {required_endpoint}"
        );
    }

    // Wave 1D epistemic honesty contracts and zero false Chao2 labels
    for js_file in [
        "js/reputation.js",
        "js/map-br.js",
        "js/territory.js",
        "js/territory-map.js",
        "js/territory-dossier.js",
    ] {
        let src = std::fs::read_to_string(web_dir.join(js_file)).expect("read js file");
        assert!(
            !src.contains("Chao2"),
            "DEC-029: {js_file} must not display false 'Chao2' label"
        );
    }
    let map_js = std::fs::read_to_string(web_dir.join("js/map-br.js")).expect("read map-br.js");
    for marker in [
        "ideb_early_years_summary",
        "population_weighted_mean",
        "Não ingerido",
        "pncp_contracts",
        "ideb_inep",
        "ibge_registro_civil_vital",
        "sinisa_saneamento_2023",
        "siconfi_mun",
    ] {
        assert!(map_js.contains(marker), "map-br.js should contain {marker}");
    }
    let sig_js = std::fs::read_to_string(web_dir.join("js/signals.js")).expect("read signals.js");
    assert!(
        !sig_js.contains("Kingman"),
        "DEC-021: signals.js must not display 'Kingman' label in UI"
    );
    let cap_js = std::fs::read_to_string(web_dir.join("js/capital.js")).expect("read capital.js");
    for marker in [
        "computeConcentrationShares",
        "/api/lakehouse/diagnostics",
        "Bunching S3* (global):",
        "Murphy Brier S3* (global):",
        "omitted_count",
        "is_truncated",
    ] {
        assert!(cap_js.contains(marker), "capital.js should contain {marker}");
    }
    let mut terr_js =
        std::fs::read_to_string(web_dir.join("js/territory.js")).expect("read territory.js");
    terr_js.push_str(
        &std::fs::read_to_string(web_dir.join("js/territory-map.js"))
            .expect("read territory-map.js"),
    );
    terr_js.push_str(
        &std::fs::read_to_string(web_dir.join("js/territory-dossier.js"))
            .expect("read territory-dossier.js"),
    );
    for marker in [
        "data_resolution_note",
        "flagged_anomaly_count",
        "fiscal_solvency",
        "ideb_anchor_basis",
        "dca_committed",
        "/api/lakehouse/trajectories/",
    ] {
        assert!(
            terr_js.contains(marker),
            "territory modules should contain {marker}"
        );
    }

    // DEC-003 Anti-Goodhart: listing in reputation.js does not display competitive Floor %
    let rep_js = std::fs::read_to_string(web_dir.join("js/reputation.js")).expect("read reputation.js");
    assert!(
        rep_js.contains("Number(subDisp.worst_floor_pct) < 45"),
        "DEC-017: subunit collapse threshold must be < 45% (450_000 ppm)"
    );
    assert!(
        !rep_js.contains("Piso ${rep.leontief_floor_pct}%"),
        "DEC-003: listing must not display competitive Floor %"
    );
    for marker in [
        "structural_load",
        "framing",
        "critical_vital_alert",
        "opacity_alert",
        "epistemic_blind_spot",
        "A-mark",
        "rep-territory-scope",
        "worst_subunit",
        "mandate_status",
        "responsibility_window",
        "binding_axis_inconclusive",
        "DEC-033",
    ] {
        assert!(
            rep_js.contains(marker),
            "DEC-003: reputation.js should display diagnostic marker {marker}"
        );
    }

    let index_html = std::fs::read_to_string(web_dir.join("index.html")).expect("read index.html");
    assert!(
        index_html.contains("Diagnóstico Territorial &amp; de Entidades"),
        "DEC-003: index.html should use 'Diagnóstico Territorial & de Entidades' heading"
    );
    assert!(
        index_html.contains("id=\"rep-territory-scope\""),
        "DEC-003: index.html should include #rep-territory-scope territorial filter"
    );
    assert!(
        !index_html.contains("Ranking &amp; Perfis"),
        "DEC-003: index.html must not keep competitive 'Ranking & Perfis' heading"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}
