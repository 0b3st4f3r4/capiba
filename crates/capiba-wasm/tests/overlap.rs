//! The caller's arena must not overlap the module's own static stores.

use capiba_wasm::{
    accept_at, capiba_sha256_at, capiba_verify_merkle_root_at, diagnose_at, merkle_store_span,
    step_at, store_overlaps, store_span, vectors_hash_at, DiagnosisOut, RegimeOut, StateRec,
    StepTriple, VerdictOut, E_CALLER_CONTRACT, MAX_MERKLE_LEAVES, MAX_STEPS,
};

/// The bytes the trajectory store occupies (`MAX_STEPS` slots of 80 bytes).
const STORE_BYTES: usize = 81_920;

/// The bytes the merkle scratch arena occupies (`(MAX_MERKLE_LEAVES + 1)` slots of 32 bytes).
const MERKLE_STORE_BYTES: usize = (MAX_MERKLE_LEAVES + 1) * 32;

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

fn triple() -> StepTriple {
    StepTriple {
        s_epi: 900_000,
        s_vital: 700_000,
        s_gov: 800_000,
        theta_basin: 850_000,
        absorbed: 0,
        reserve: 1000,
    }
}

struct Arena {
    words: Vec<u64>,
}

impl Arena {
    fn new() -> Self {
        let words = vec![0u64; 48];
        Self { words }
    }

    fn start(&self) -> usize {
        self.words.as_ptr() as usize
    }
}

#[test]
fn the_store_span_is_the_fold_buffer_and_merkle_span_is_bounded() {
    let (start, end) = store_span();
    assert!(start != 0, "a static has an address");
    assert!(end > start, "the span is not empty");
    assert_eq!(end - start, STORE_BYTES, "MAX_STEPS slots of 80 bytes");
    assert_eq!(STORE_BYTES, MAX_STEPS * 80);

    let (m_start, m_end) = merkle_store_span();
    assert!(m_start != 0);
    assert_eq!(m_end - m_start, MERKLE_STORE_BYTES);
}

#[test]
fn the_overlap_predicate_holds_the_boundary_exactly() {
    let (start, end) = store_span();

    assert!(store_overlaps(start, 1), "the first byte is the store's");
    assert!(store_overlaps(start, 320), "the caller's arena at the floor");
    assert!(store_overlaps(start - 8, 16), "a range that straddles the floor");
    assert!(store_overlaps(end - 1, 1), "the last byte is the store's");
    assert!(store_overlaps(end - 8, 8), "the tail reaches the last byte");

    assert!(!store_overlaps(start + 4096, 0), "an empty interval claims no byte");

    let (m_start, m_end) = merkle_store_span();
    assert!(store_overlaps(m_start, 1));
    assert!(store_overlaps(m_end - 1, 1));
}

fn store_lock() -> std::sync::MutexGuard<'static, ()> {
    static STORE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    STORE_LOCK.lock().unwrap_or_else(|poison| poison.into_inner())
}

fn at_the_floor<R>(place: impl FnOnce(usize), call: impl FnOnce(usize) -> R) -> R {
    let _guard = store_lock();
    let (start, _) = store_span();
    let mut snapshot = vec![0u8; STORE_BYTES];
    // SAFETY: `start` is the first byte of a live static of `STORE_BYTES` bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(start as *const u8, snapshot.as_mut_ptr(), STORE_BYTES);
    }
    place(start);
    let answer = call(start);
    // SAFETY: the same live range, restored from the bytes just copied out of it.
    unsafe {
        core::ptr::copy_nonoverlapping(snapshot.as_ptr(), start as *mut u8, STORE_BYTES);
    }
    answer
}

#[test]
fn step_refuses_a_record_that_overlaps_the_store() {
    let answer = at_the_floor(
        |start| {
            // SAFETY: `start` is 8-aligned and has space for a `StateRec`.
            unsafe { core::ptr::write(start as *mut StateRec, buffered_record()) };
        },
        |start| {
            let mut out = regime_out();
            // SAFETY: `start` is 8-aligned; `out` is a live local.
            unsafe { step_at(start as *const StateRec, &mut out) }
        },
    );
    assert_eq!(answer, E_CALLER_CONTRACT);
}

#[test]
fn step_refuses_an_output_record_that_overlaps_the_store() {
    let answer = at_the_floor(
        |_| {},
        |start| {
            let rec = buffered_record();
            // SAFETY: input is a live local; output overlaps the static store.
            unsafe { step_at(&rec, start as *mut RegimeOut) }
        },
    );
    assert_eq!(answer, E_CALLER_CONTRACT);
}

#[test]
fn accept_refuses_a_record_that_overlaps_the_store() {
    let answer = at_the_floor(
        |start| {
            // SAFETY: `start` is 8-aligned and has space for a `StateRec`.
            unsafe { core::ptr::write(start as *mut StateRec, buffered_record()) };
        },
        |start| {
            let mut out = verdict_out();
            // SAFETY: `start` is 8-aligned; `out` is a live local.
            unsafe { accept_at(start as *const StateRec, &mut out) }
        },
    );
    assert_eq!(answer, E_CALLER_CONTRACT);
}

#[test]
fn diagnose_refuses_a_trajectory_that_overlaps_the_store() {
    let answer = at_the_floor(
        |start| {
            // SAFETY: `start` is 8-aligned and fits one `StepTriple`.
            unsafe { core::ptr::write(start as *mut StepTriple, triple()) };
        },
        |start| {
            let mut out = diagnosis_out();
            // SAFETY: `start` holds one triple; `out` is a live local.
            unsafe { diagnose_at(start as *const StepTriple, 1, &mut out) }
        },
    );
    assert_eq!(answer, E_CALLER_CONTRACT);
}

#[test]
fn diagnose_refuses_an_output_record_that_overlaps_the_store() {
    let answer = at_the_floor(
        |_| {},
        |start| {
            let steps = [triple()];
            // SAFETY: input slice is local; output overlaps the static store.
            unsafe { diagnose_at(steps.as_ptr(), 1, start as *mut DiagnosisOut) }
        },
    );
    assert_eq!(answer, E_CALLER_CONTRACT);
}

#[test]
fn vectors_hash_refuses_a_destination_that_overlaps_the_store() {
    let answer = at_the_floor(
        |_| {},
        |start| {
            // SAFETY: destination overlaps the static store.
            unsafe { vectors_hash_at(start as *mut [u8; 32]) }
        },
    );
    assert_eq!(answer, E_CALLER_CONTRACT);
}

#[test]
fn sha256_and_merkle_refuse_pointers_that_overlap_static_stores() {
    let _guard = store_lock();
    let (m_start, _) = merkle_store_span();
    let mut out = [0u8; 32];
    // SAFETY: testing static-store overlap refusal.
    let rc1 = unsafe { capiba_sha256_at(m_start as *const u8, 16, &mut out) };
    assert_eq!(rc1, E_CALLER_CONTRACT);

    // SAFETY: testing static-store overlap refusal on output.
    let rc2 = unsafe { capiba_sha256_at(b"abc".as_ptr(), 3, m_start as *mut [u8; 32]) };
    assert_eq!(rc2, E_CALLER_CONTRACT);

    let leaf = [0x11u8; 32];
    // SAFETY: testing static-store overlap refusal on Merkle inputs.
    let rc3 = unsafe { capiba_verify_merkle_root_at(m_start as *const [u8; 32], 1, &leaf) };
    assert_eq!(rc3, E_CALLER_CONTRACT);

    // SAFETY: testing static-store overlap refusal on expected root pointer.
    let rc4 = unsafe { capiba_verify_merkle_root_at(&leaf, 1, m_start as *const [u8; 32]) };
    assert_eq!(rc4, E_CALLER_CONTRACT);
}

#[test]
fn the_same_calls_answer_normally_on_a_clear_heap_arena() {
    let _guard = store_lock();
    let arena = Arena::new();
    let at = arena.start();
    assert!(!store_overlaps(at, 320), "the heap arena is clear of static stores");

    // SAFETY: `arena` is 8-aligned, 384 bytes long, and clear of static stores.
    unsafe { core::ptr::write(at as *mut StateRec, buffered_record()) };
    let mut out = regime_out();
    // SAFETY: both pointers are aligned, live, and outside the static stores.
    let tag = unsafe { step_at(at as *const StateRec, &mut out) };
    assert_eq!(tag, 0, "the buffered branch");
    assert_eq!(out.payload_0, 0);
    assert_eq!(out.payload_1, 0);

    let mut verdict = verdict_out();
    // SAFETY: as above.
    let status = unsafe { accept_at(at as *const StateRec, &mut verdict) };
    assert_eq!(status, 0, "interior");
    assert_eq!(verdict.margin, 0);

    // SAFETY: 40 bytes of the arena, 8-aligned.
    unsafe { core::ptr::write(at as *mut StepTriple, triple()) };
    let mut diagnosis = diagnosis_out();
    // SAFETY: one triple at `at`, output is a live local.
    let status = unsafe { diagnose_at(at as *const StepTriple, 1, &mut diagnosis) };
    assert_eq!(status, 0);
    assert_eq!(diagnosis.binding_axis, 2);
    assert_eq!(diagnosis.absorbed, 0);
    assert_eq!(diagnosis.ruin_step, -1);

    // SAFETY: 32 bytes of an aligned, clear arena.
    let status = unsafe { vectors_hash_at(at as *mut [u8; 32]) };
    assert_eq!(status, 0);
    // SAFETY: 32 bytes were written at `at`.
    let digest = unsafe { core::slice::from_raw_parts(at as *const u8, 4) };
    assert_eq!(digest, &[0xec, 0x0e, 0xbb, 0x3b]);

    // SHA-256 into the arena.
    // SAFETY: `at` is clear of static stores.
    let sha_status = unsafe { capiba_sha256_at(b"abc".as_ptr(), 3, at as *mut [u8; 32]) };
    assert_eq!(sha_status, 0);
    // SAFETY: 32 bytes were written at `at`.
    let sha_prefix = unsafe { core::slice::from_raw_parts(at as *const u8, 4) };
    assert_eq!(sha_prefix, &[0xba, 0x78, 0x16, 0xbf]);
}
