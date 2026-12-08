//! The one module that touches a caller's memory.
//!
//! Everything in this file is the linear boundary of the Stochology ABI plus the
//! Capiba SHA-256 and Merkle verification exports: the `#[repr(C)]` records, the
//! pointer gates, the seven exports and their pointer forms. Nothing outside this
//! file may reach a raw pointer, which is what the crate-level `deny` and the single
//! `allow` below make checkable rather than conventional.

#![allow(unsafe_code)]

use core::cell::UnsafeCell;
use core::mem::{align_of, size_of};

use capiba_core::sha256::{ct_eq, sha256};
use capiba_stoch::core::{
    accept as accept_core, diagnose as diagnose_core, step as step_core, Assessment, AxisReading,
    AxialReadings, Bounds, Budget, Capacity, ContingencyTape, ControlTape, Declared, Guards,
    Instrument, MissingSlot, Params, Proposition, Regime, Score, Sentence, SevenReadings, Site,
    State, StepReading, Thresholds, Trajectory, Transcript, Verdict, SCALE,
};

/// The handshake version of this boundary.
pub const ABI_VERSION: i64 = 1;

/// The caller-contract code: `-14`, `E_CALLER_CONTRACT`.
pub const E_CALLER_CONTRACT: i32 = -14;

/// The arena stride of the caller: 320 bytes per step (`StateRec` + `RegimeOut`).
pub const ARENA_STEP_BYTES: usize = 320;

/// The greatest trajectory length the port can fold, in steps.
pub const MAX_STEPS: usize = 1024;

/// The greatest number of 32-byte leaves [`capiba_verify_merkle_root`] folds without an allocator.
pub const MAX_MERKLE_LEAVES: usize = 1024;

/// One sealed state on the wire: 256 bytes, alignment 8.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct StateRec {
    /// `0`: instrument of observation: `0` sealed, `1` incomplete.
    pub instrument: i32,
    /// `1`: the absent slot, `1 ..= 7` when incomplete and `0` otherwise.
    pub missing_slot: i32,
    /// `2`: lower edge `l`.
    pub l: i64,
    /// `3`: upper edge `u`.
    pub u: i64,
    /// `4`: capacity `c`.
    pub c: i64,
    /// `5`: buffered amount `b`.
    pub b: i64,
    /// `6`: reserve `r`.
    pub r: i64,
    /// `7`: time to serve.
    pub tts: i64,
    /// `8`: effective time to restore.
    pub ttr_eff: i64,
    /// `9`: effective sample size.
    pub n_eff: i64,
    /// `10`: design effect, in integer millionths.
    pub defect: i64,
    /// `11`: `1` when the proposed action can be undone, `0` otherwise.
    pub reversible: i32,
    /// `12`: `1` when the governance channel is corrupt, `0` otherwise.
    pub gov_corrupt: i32,
    /// `13`: `1` when the vital floor is breached, `0` otherwise.
    pub vital_floor: i32,
    /// `14`: `1` when the governance floor is breached, `0` otherwise.
    pub gov_floor: i32,
    /// `15`: `0` when the control tape is not attested, `1` when it is.
    pub tape: i32,
    /// `16`: declared site, `0` for none, `1 ..= 7` for `T1 ..= T7`.
    pub site: i32,
    /// `17`: the acceptance threshold of stage 4.
    pub accept_threshold: i64,
    /// `18`: the width of the frontier band of stage 5.
    pub band_width: i64,
    /// `19`: the seven guard readings in site order, `-1` for absent.
    pub guard: [i64; 7],
    /// `20`: the derivation allowance.
    pub budget: i64,
    /// `21`: what the derivation consumed.
    pub elapsed: i64,
    /// `22`: declared collapse proposition, `0` for none, `1 ..= 3` otherwise.
    pub proposition: i32,
    /// `23`: declared step index, `-1` for none.
    pub step_index: i32,
    /// `24`: `1` when an irreversible binary act incurs ruin under omission (`Q3`), `0` otherwise.
    pub lethal_omission: i32,
    /// `25`: `1` when an attested transcript declares counter-inductive frame reopening, `0` otherwise.
    pub reopen_sealed: i32,
    /// `26`: `1` when physical/causal rate clocks (`T5`) are missing or uncalibrated, `0` otherwise.
    pub clocks_missing: i32,
    /// `27`: reserved, zero.
    pub reserved1: [u8; 44],
}

/// One regime on the wire: 64 bytes, alignment 8.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RegimeOut {
    /// `0`: the probe fraction in millionths; `0` for every other regime.
    pub payload_0: i64,
    /// `1`: the breached floor, the absent slot or the halt cause, by tag.
    pub payload_1: i32,
    /// `2`: reserved, zero.
    pub payload_2: i32,
    /// `3`: reserved, zero.
    pub reserved: [u8; 48],
}

/// One verdict on the wire: 64 bytes, alignment 8.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VerdictOut {
    /// `0`: the collapse proposition, `0` when the verdict names none.
    pub proposition: i32,
    /// `4`: the guard site, `0` when the verdict names none.
    pub site: i32,
    /// `8`: the margin the band names, `0` for every other verdict.
    pub margin: i64,
    /// `16`: the declared step index, `-1` when none was declared.
    pub at_step: i64,
    /// `24`: the quarantine reason code `1 ..= 5` when `Unparsable`, `0` otherwise.
    pub reason: i32,
    /// `28`: reserved, zero.
    pub reserved: [u8; 36],
}

/// One step of a finished trajectory on the wire: 40 bytes, alignment 8.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct StepTriple {
    /// `0`: the epistemic reading, `-1` for absent.
    pub s_epi: i64,
    /// `8`: the vital reading, `-1` for absent.
    pub s_vital: i64,
    /// `16`: the governance reading, `-1` for absent.
    pub s_gov: i64,
    /// `24`: the reception-side basin reading, `-1` for absent.
    pub theta_basin: i64,
    /// `32`: `1` when the absorbing barrier was crossed at this step.
    pub absorbed: i32,
    /// `36`: the reserve at the end of this step.
    pub reserve: i32,
}

/// The diagnostic fold on the wire: 56 bytes, alignment 8.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DiagnosisOut {
    /// `0`: the binding axis, `0` for none, `1 ..= 3` by axis tag.
    pub binding_axis: i32,
    /// `4`: `1` when the trajectory was absorbed.
    pub absorbed: i32,
    /// `8`: the epistemic coordinate of the fold, `-1` for absent.
    pub s_epi: i64,
    /// `16`: the vital coordinate, `-1` when absent or not read.
    pub s_vital: i64,
    /// `24`: the governance coordinate of the fold, `-1` for absent.
    pub s_gov: i64,
    /// `32`: the step at which the barrier was crossed, `-1` when it was not.
    pub ruin_step: i64,
    /// `40`: the reserve at the end of the trajectory, `-1` for an empty one.
    pub terminal_reserve: i64,
    /// `48`: the co-diagnostic reception-basin fold, `-1` for absent.
    pub theta_basin: i64,
}

// ---------------------------------------------------------------------------
// The layout contract, asserted at compile time.
// ---------------------------------------------------------------------------

const _: () = {
    assert!(size_of::<StateRec>() == 256);
    assert!(align_of::<StateRec>() == 8);
    assert!(core::mem::offset_of!(StateRec, instrument) == 0);
    assert!(core::mem::offset_of!(StateRec, missing_slot) == 4);
    assert!(core::mem::offset_of!(StateRec, l) == 8);
    assert!(core::mem::offset_of!(StateRec, u) == 16);
    assert!(core::mem::offset_of!(StateRec, c) == 24);
    assert!(core::mem::offset_of!(StateRec, b) == 32);
    assert!(core::mem::offset_of!(StateRec, r) == 40);
    assert!(core::mem::offset_of!(StateRec, tts) == 48);
    assert!(core::mem::offset_of!(StateRec, ttr_eff) == 56);
    assert!(core::mem::offset_of!(StateRec, n_eff) == 64);
    assert!(core::mem::offset_of!(StateRec, defect) == 72);
    assert!(core::mem::offset_of!(StateRec, reversible) == 80);
    assert!(core::mem::offset_of!(StateRec, gov_corrupt) == 84);
    assert!(core::mem::offset_of!(StateRec, vital_floor) == 88);
    assert!(core::mem::offset_of!(StateRec, gov_floor) == 92);
    assert!(core::mem::offset_of!(StateRec, tape) == 96);
    assert!(core::mem::offset_of!(StateRec, site) == 100);
    assert!(core::mem::offset_of!(StateRec, accept_threshold) == 104);
    assert!(core::mem::offset_of!(StateRec, band_width) == 112);
    assert!(core::mem::offset_of!(StateRec, guard) == 120);
    assert!(core::mem::offset_of!(StateRec, budget) == 176);
    assert!(core::mem::offset_of!(StateRec, elapsed) == 184);
    assert!(core::mem::offset_of!(StateRec, proposition) == 192);
    assert!(core::mem::offset_of!(StateRec, step_index) == 196);
    assert!(core::mem::offset_of!(StateRec, lethal_omission) == 200);
    assert!(core::mem::offset_of!(StateRec, reopen_sealed) == 204);
    assert!(core::mem::offset_of!(StateRec, clocks_missing) == 208);
    assert!(core::mem::offset_of!(StateRec, reserved1) == 212);
};

const _: () = {
    assert!(size_of::<RegimeOut>() == 64);
    assert!(align_of::<RegimeOut>() == 8);
    assert!(core::mem::offset_of!(RegimeOut, payload_0) == 0);
    assert!(core::mem::offset_of!(RegimeOut, payload_1) == 8);
    assert!(core::mem::offset_of!(RegimeOut, payload_2) == 12);
    assert!(core::mem::offset_of!(RegimeOut, reserved) == 16);

    assert!(size_of::<VerdictOut>() == 64);
    assert!(align_of::<VerdictOut>() == 8);
    assert!(core::mem::offset_of!(VerdictOut, proposition) == 0);
    assert!(core::mem::offset_of!(VerdictOut, site) == 4);
    assert!(core::mem::offset_of!(VerdictOut, margin) == 8);
    assert!(core::mem::offset_of!(VerdictOut, at_step) == 16);
    assert!(core::mem::offset_of!(VerdictOut, reason) == 24);
    assert!(core::mem::offset_of!(VerdictOut, reserved) == 28);

    assert!(size_of::<StepTriple>() == 40);
    assert!(align_of::<StepTriple>() == 8);
    assert!(core::mem::offset_of!(StepTriple, s_epi) == 0);
    assert!(core::mem::offset_of!(StepTriple, s_vital) == 8);
    assert!(core::mem::offset_of!(StepTriple, s_gov) == 16);
    assert!(core::mem::offset_of!(StepTriple, theta_basin) == 24);
    assert!(core::mem::offset_of!(StepTriple, absorbed) == 32);
    assert!(core::mem::offset_of!(StepTriple, reserve) == 36);

    assert!(size_of::<DiagnosisOut>() == 56);
    assert!(align_of::<DiagnosisOut>() == 8);
    assert!(core::mem::offset_of!(DiagnosisOut, binding_axis) == 0);
    assert!(core::mem::offset_of!(DiagnosisOut, absorbed) == 4);
    assert!(core::mem::offset_of!(DiagnosisOut, s_epi) == 8);
    assert!(core::mem::offset_of!(DiagnosisOut, s_vital) == 16);
    assert!(core::mem::offset_of!(DiagnosisOut, s_gov) == 24);
    assert!(core::mem::offset_of!(DiagnosisOut, ruin_step) == 32);
    assert!(core::mem::offset_of!(DiagnosisOut, terminal_reserve) == 40);
    assert!(core::mem::offset_of!(DiagnosisOut, theta_basin) == 48);
};

const _: () = {
    assert!(ARENA_STEP_BYTES >= size_of::<StateRec>() + size_of::<RegimeOut>());
    assert!(size_of::<StateRec>() + size_of::<RegimeOut>() == ARENA_STEP_BYTES);
};

// ---------------------------------------------------------------------------
// Pointers: refused before they are read.
// ---------------------------------------------------------------------------

/// Whether `len` bytes at `ptr` lie wholly inside this module's memory.
#[inline]
fn in_memory(ptr: usize, len: usize) -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        let bytes = core::arch::wasm32::memory_size(0).saturating_mul(65536);
        match ptr.checked_add(len) {
            Some(end) => end <= bytes,
            None => false,
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (ptr, len);
        true
    }
}

/// The byte range `[start, end)` the trajectory static store occupies.
#[inline]
pub fn store_span() -> (usize, usize) {
    let start = core::ptr::addr_of!(TRAJECTORY.0) as usize;
    (start, start + size_of::<[StepReading; MAX_STEPS]>())
}

/// The byte range `[start, end)` the bounded Merkle scratch arena occupies.
#[inline]
pub fn merkle_store_span() -> (usize, usize) {
    let start = core::ptr::addr_of!(MERKLE_ARENA.0) as usize;
    (start, start + size_of::<[[u8; 32]; MAX_MERKLE_LEAVES + 1]>())
}

#[inline]
fn span_overlaps(ptr: usize, len: usize, span: (usize, usize)) -> bool {
    let (start, end) = span;
    match ptr.checked_add(len) {
        Some(tail) => ptr < end && start < tail,
        None => true,
    }
}

/// Whether `[ptr, ptr + len)` intersects any of this module's static scratch stores.
#[inline]
pub fn store_overlaps(ptr: usize, len: usize) -> bool {
    if len == 0 {
        return false;
    }
    span_overlaps(ptr, len, store_span()) || span_overlaps(ptr, len, merkle_store_span())
}

/// Whether a record pointer may be read or written: non-null, aligned, in memory,
/// and not inside the module's own static stores.
#[inline]
fn admissible(ptr: usize, len: usize, align: usize) -> bool {
    ptr != 0 && ptr.is_multiple_of(align) && in_memory(ptr, len) && !store_overlaps(ptr, len)
}

// ---------------------------------------------------------------------------
// The field gate.
// ---------------------------------------------------------------------------

/// Read a `0 | 1` flag, refusing anything else.
#[inline]
fn flag(value: i32) -> Result<bool, i32> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(E_CALLER_CONTRACT),
    }
}

/// Read one guard reading: `-1` is absent, otherwise a margin on the declared scale.
#[inline]
fn margin(value: i64) -> Result<Score, i32> {
    if value == -1 {
        Ok(Score::Missing)
    } else if (0..=SCALE).contains(&value) {
        Ok(Score::Present(value))
    } else {
        Err(capiba_stoch::core::Error::ScaleOverflow.code())
    }
}

/// Read a wire tag for a site: `0` is none, `1 ..= 7` is `T1 ..= T7`.
#[inline]
fn site(value: i32) -> Result<Option<Site>, i32> {
    match value {
        0 => Ok(None),
        1..=7 => Ok(Site::from_code(value as u8)),
        _ => Err(E_CALLER_CONTRACT),
    }
}

/// Read a wire tag for a collapse proposition: `0` is none, `1 ..= 3` otherwise.
#[inline]
fn proposition(value: i32) -> Result<Option<Proposition>, i32> {
    match value {
        0 => Ok(None),
        1..=3 => Ok(Proposition::from_code(i64::from(value))),
        _ => Err(E_CALLER_CONTRACT),
    }
}

/// Read a declared step index: `-1` is none, `0 ..= i32::MAX` is a step.
#[inline]
fn step_index(value: i32) -> Result<Option<u32>, i32> {
    if value == -1 {
        Ok(None)
    } else if value >= 0 {
        Ok(Some(value as u32))
    } else {
        Err(E_CALLER_CONTRACT)
    }
}

/// Rebuild a sealed [`State`] from the record, or name why the record is not one.
fn state_from(rec: &StateRec) -> Result<State, i32> {
    let tape = match rec.tape {
        0 => ControlTape::Unattested,
        1 => ControlTape::Attested,
        _ => return Err(E_CALLER_CONTRACT),
    };

    let instrument = match rec.instrument {
        0 => {
            if rec.missing_slot != 0 {
                return Err(E_CALLER_CONTRACT);
            }
            Instrument::Sealed(SevenReadings::new(rec.guard))
        }
        1 => {
            if !(1..=7).contains(&rec.missing_slot) {
                return Err(E_CALLER_CONTRACT);
            }
            match MissingSlot::new(rec.missing_slot as u8) {
                Some(slot) => Instrument::Incomplete(slot),
                None => return Err(E_CALLER_CONTRACT),
            }
        }
        _ => return Err(E_CALLER_CONTRACT),
    };

    let params = Params::new(
        rec.tts,
        rec.ttr_eff,
        flag(rec.reversible)?,
        flag(rec.vital_floor)?,
        flag(rec.gov_floor)?,
        flag(rec.gov_corrupt)?,
        Thresholds::new(rec.accept_threshold, rec.band_width),
    )
    .with_lethal_omission(flag(rec.lethal_omission)?)
    .with_reopen_sealed(flag(rec.reopen_sealed)?)
    .with_clocks_missing(flag(rec.clocks_missing)?);

    State::seal(
        tape,
        Bounds::new(rec.l, rec.u, rec.n_eff, rec.defect),
        Capacity::new(rec.c, rec.b, rec.r),
        Guards::new(instrument),
        params,
    )
    .map_err(|error| error.code())
}

/// The weakest reading and the count of readings over a run of sites.
fn axis_reading(margins: &[i64; 7], first: usize, last: usize) -> Result<AxisReading, i32> {
    let mut count = 0usize;
    let mut weakest: Option<i64> = None;
    let mut index = first;
    while index <= last {
        match margin(margins[index])? {
            Score::Present(value) => {
                count += 1;
                weakest = Some(match weakest {
                    Some(current) => {
                        if value < current {
                            value
                        } else {
                            current
                        }
                    }
                    None => value,
                });
            }
            Score::Missing => {}
        }
        index += 1;
    }
    let weakest = match weakest {
        Some(value) => Score::Present(value),
        None => Score::Missing,
    };
    Ok(AxisReading::new(count, weakest))
}

// ---------------------------------------------------------------------------
// The seven exports.
// ---------------------------------------------------------------------------

/// The handshake version.
#[unsafe(no_mangle)]
pub extern "C" fn abi_version() -> i64 {
    ABI_VERSION
}

/// Write the 32-byte digest of the normative `vectors.kv` fixture at `out`.
///
/// Returns `0` on success, [`E_CALLER_CONTRACT`] for a null or out-of-memory pointer.
///
/// # Safety
///
/// `out` must be a valid aligned pointer in linear memory to a writable `[u8; 32]`
/// outside the module's static scratch stores.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vectors_hash(out: i32) -> i32 {
    // SAFETY: the pointer is validated by `vectors_hash_at`.
    unsafe { vectors_hash_at(out as usize as *mut [u8; 32]) }
}

/// Take one step and write its regime.
///
/// Returns the regime tag `0 ..= 5` on success, or a negative error code.
/// On any negative return `out` is untouched.
///
/// # Safety
///
/// `rec` must point to a valid readable [`StateRec`] and `out` to a writable [`RegimeOut`]
/// in linear memory outside the module's static scratch stores.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn step(rec: i32, out: i32) -> i32 {
    // SAFETY: both pointers are validated inside `step_at`.
    unsafe {
        step_at(
            rec as usize as *const StateRec,
            out as usize as *mut RegimeOut,
        )
    }
}

/// Judge one transcript and write its verdict.
///
/// Returns the verdict tag `0 ..= 3`, or a negative error code.
/// On any negative return `out` is untouched.
///
/// # Safety
///
/// `rec` must point to a valid readable [`StateRec`] and `out` to a writable [`VerdictOut`]
/// in linear memory outside the module's static scratch stores.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn accept(rec: i32, out: i32) -> i32 {
    // SAFETY: both pointers are validated inside `accept_at`.
    unsafe {
        accept_at(
            rec as usize as *const StateRec,
            out as usize as *mut VerdictOut,
        )
    }
}

/// Fold a finished trajectory and write its diagnosis.
///
/// Returns `0` on success or a negative error code. On any negative return `out` is untouched.
///
/// # Safety
///
/// `triples` must point to `len` readable [`StepTriple`] records and `out` to a writable
/// [`DiagnosisOut`] in linear memory outside the module's static scratch stores.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn diagnose(triples: i32, len: i32, out: i32) -> i32 {
    // SAFETY: all three arguments are validated inside `diagnose_at`.
    unsafe {
        diagnose_at(
            triples as usize as *const StepTriple,
            len,
            out as usize as *mut DiagnosisOut,
        )
    }
}

/// Compute SHA-256 of `in_len` bytes at `in_ptr` via [`capiba_core::sha256::sha256`] and write
/// the 32-byte digest at `out_ptr`.
///
/// Returns `0` on success or [`E_CALLER_CONTRACT`] on negative length / invalid pointers.
///
/// # Safety
///
/// When `in_len > 0`, `in_ptr` must point to `in_len` readable bytes and `out_ptr` must point
/// to 32 writable bytes in linear memory outside the module's static scratch stores.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn capiba_sha256(in_ptr: i32, in_len: i32, out_ptr: i32) -> i32 {
    // SAFETY: pointer and length validation happens inside `capiba_sha256_at`.
    unsafe {
        capiba_sha256_at(
            in_ptr as usize as *const u8,
            in_len,
            out_ptr as usize as *mut [u8; 32],
        )
    }
}

/// Verify a binary SHA-256 Merkle root matching `capiba_core::ledger::compute_merkle_root`
/// over `leaf_count` contiguous 32-byte leaves in linear memory, comparing constant-time
/// against the 32-byte digest at `expected_root_ptr`.
///
/// Returns `1` if valid, `0` if mismatch, or [`E_CALLER_CONTRACT`] (negative) on bounds error.
///
/// # Safety
///
/// `leaves_ptr` must point to `leaf_count` contiguous 32-byte digests and
/// `expected_root_ptr` must point to 32 readable bytes in linear memory outside the module's
/// static scratch stores.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn capiba_verify_merkle_root(
    leaves_ptr: i32,
    leaf_count: i32,
    expected_root_ptr: i32,
) -> i32 {
    // SAFETY: pointer and count validation happens inside `capiba_verify_merkle_root_at`.
    unsafe {
        capiba_verify_merkle_root_at(
            leaves_ptr as usize as *const [u8; 32],
            leaf_count,
            expected_root_ptr as usize as *const [u8; 32],
        )
    }
}

// ---------------------------------------------------------------------------
// Pointer forms exercised by host tests and called by the wasm shims.
// ---------------------------------------------------------------------------

/// The pointer form of [`vectors_hash`].
///
/// # Safety
///
/// `out` must be null or point to 32 writable bytes inside this module's memory.
pub unsafe fn vectors_hash_at(out: *mut [u8; 32]) -> i32 {
    let address = out as usize;
    if !admissible(address, size_of::<[u8; 32]>(), align_of::<[u8; 32]>()) {
        return E_CALLER_CONTRACT;
    }
    let digest = capiba_stoch::core::vectors_hash();
    // SAFETY: `out` was checked non-null, aligned, in range, and clear of static stores.
    unsafe { core::ptr::write(out, digest) };
    0
}

/// The pointer form of [`step`].
///
/// # Safety
///
/// `rec` must point to a readable [`StateRec`] and `out` to a writable [`RegimeOut`].
pub unsafe fn step_at(rec: *const StateRec, out: *mut RegimeOut) -> i32 {
    if !admissible(
        rec as usize,
        size_of::<StateRec>(),
        align_of::<StateRec>(),
    ) || !admissible(out as usize, size_of::<RegimeOut>(), align_of::<RegimeOut>())
    {
        return E_CALLER_CONTRACT;
    }

    // SAFETY: `rec` is aligned, in range, and `StateRec` is `Copy`.
    let record = unsafe { core::ptr::read(rec) };

    let regime = match state_from(&record) {
        Ok(state) => match step_core(&state) {
            Ok(regime) => regime,
            Err(error) => return error.code(),
        },
        Err(code) => return code,
    };

    let (payload_0, payload_1) = match regime {
        Regime::ReversibleFractionalProbe { fraction } => (fraction, 0),
        Regime::InwardAction { breached } => (0, i32::from(breached.code())),
        Regime::Quarantine { missing } => (0, i32::from(missing.get())),
        Regime::AlgedonicHalt { cause } => (0, i32::from(cause.code())),
        Regime::BufferedAction | Regime::NoAction => (0, 0),
    };

    let written = RegimeOut {
        payload_0,
        payload_1,
        payload_2: 0,
        reserved: [0u8; 48],
    };
    // SAFETY: `out` was checked aligned, in range, and clear of static stores.
    unsafe { core::ptr::write(out, written) };

    i32::from(regime.tag())
}

/// The pointer form of [`accept`].
///
/// # Safety
///
/// `rec` must point to a readable [`StateRec`] and `out` to a writable [`VerdictOut`].
pub unsafe fn accept_at(rec: *const StateRec, out: *mut VerdictOut) -> i32 {
    if !admissible(
        rec as usize,
        size_of::<StateRec>(),
        align_of::<StateRec>(),
    ) || !admissible(out as usize, size_of::<VerdictOut>(), align_of::<VerdictOut>())
    {
        return E_CALLER_CONTRACT;
    }

    // SAFETY: `rec` is aligned, in range, and `StateRec` is `Copy`.
    let record = unsafe { core::ptr::read(rec) };

    let verdict = match verdict_from(&record) {
        Ok(verdict) => verdict,
        Err(code) => return code,
    };

    let (proposition_tag, site_tag, margin_val, at_step, reason_tag) = match verdict {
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

    let written = VerdictOut {
        proposition: proposition_tag,
        site: site_tag,
        margin: margin_val,
        at_step,
        reason: reason_tag,
        reserved: [0u8; 36],
    };
    // SAFETY: `out` was checked aligned, in range, and clear of static stores.
    unsafe { core::ptr::write(out, written) };

    i32::from(verdict.tag())
}

/// Rebuild the transcript from the record and judge it.
fn verdict_from(rec: &StateRec) -> Result<Verdict, i32> {
    let tape = match rec.tape {
        0 => ControlTape::Unattested,
        1 => ControlTape::Attested,
        _ => return Err(E_CALLER_CONTRACT),
    };

    if rec.instrument == 1 {
        if !(1..=7).contains(&rec.missing_slot) {
            return Err(E_CALLER_CONTRACT);
        }
        if rec.guard[(rec.missing_slot - 1) as usize] != -1 {
            return Err(E_CALLER_CONTRACT);
        }
    } else if rec.instrument != 0 || rec.missing_slot != 0 {
        return Err(E_CALLER_CONTRACT);
    }

    let axes = AxialReadings::new(
        axis_reading(&rec.guard, 0, 2)?,
        axis_reading(&rec.guard, 3, 4)?,
        axis_reading(&rec.guard, 5, 6)?,
    );

    let assessment = Assessment::new(rec.accept_threshold, rec.band_width);
    let _ = flag(rec.clocks_missing)?;

    let sentence = Sentence {
        tape,
        contingency: ContingencyTape::new(0),
        bounds: Bounds::new(rec.l, rec.u, rec.n_eff, rec.defect),
        capacity: Capacity::new(rec.c, rec.b, rec.r),
        budget: Budget::new(rec.budget, rec.elapsed),
        axes,
        declared: Declared::new(
            proposition(rec.proposition)?,
            site(rec.site)?,
            step_index(rec.step_index)?,
        )
        .with_reopen_sealed(flag(rec.reopen_sealed)?),
        assessment,
    };

    let transcript = Transcript::seal(sentence).map_err(|error| error.code())?;
    accept_core(&transcript).map_err(|error| error.code())
}

#[cfg(all(target_arch = "wasm32", target_feature = "atomics"))]
compile_error!("capiba-wasm static scratch stores require single-threaded wasm32 without atomics");

/// Serializes access to the static scratch stores (`TRAJECTORY` and `MERKLE_ARENA`)
/// on multi-threaded non-`wasm32` host targets.
#[cfg(not(target_arch = "wasm32"))]
pub fn host_store_lock() -> std::sync::MutexGuard<'static, ()> {
    static HOST_STORE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    HOST_STORE_LOCK.lock().unwrap_or_else(|poison| poison.into_inner())
}

/// Static trajectory buffer (no allocator).
struct TrajectoryBuffer(UnsafeCell<[StepReading; MAX_STEPS]>);

// SAFETY: Single-threaded on `wasm32` (non-atomics enforced above); on non-`wasm32` host
// targets all accesses to `TRAJECTORY` are serialized by `host_store_lock()`.
unsafe impl Sync for TrajectoryBuffer {}

const EMPTY_READING: StepReading = StepReading::new(
    Score::Present(0),
    Score::Present(0),
    Score::Present(0),
    Score::Present(0),
    false,
    0,
);

static TRAJECTORY: TrajectoryBuffer = TrajectoryBuffer(UnsafeCell::new([EMPTY_READING; MAX_STEPS]));

/// Static Merkle scratch buffer (no allocator).
struct MerkleBuffer(UnsafeCell<[[u8; 32]; MAX_MERKLE_LEAVES + 1]>);

// SAFETY: Single-threaded on `wasm32` (non-atomics enforced above); on non-`wasm32` host
// targets all accesses to `MERKLE_ARENA` are serialized by `host_store_lock()`.
unsafe impl Sync for MerkleBuffer {}

static MERKLE_ARENA: MerkleBuffer =
    MerkleBuffer(UnsafeCell::new([[0u8; 32]; MAX_MERKLE_LEAVES + 1]));

/// Fail-closed allocator satisfying `alloc` linkage when `capiba-stoch`/`capiba-core` are linked
/// into a `no_std` `cdylib`; `capiba-wasm` itself performs zero heap allocations.
#[cfg(all(target_arch = "wasm32", not(test)))]
mod null_alloc {
    use core::alloc::{GlobalAlloc, Layout};

    struct NullAllocator;

    // SAFETY: `capiba-wasm` never allocates; `alloc` fails closed with null.
    unsafe impl GlobalAlloc for NullAllocator {
        unsafe fn alloc(&self, _layout: Layout) -> *mut u8 {
            core::ptr::null_mut()
        }

        unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
    }

    #[global_allocator]
    static ALLOC: NullAllocator = NullAllocator;
}

/// The pointer form of [`diagnose`].
///
/// # Safety
///
/// `triples` must point to `len` readable [`StepTriple`] records and `out` to a
/// writable [`DiagnosisOut`]; `len` must be non-negative.
/// Execution is single-threaded on `wasm32` and serialized via [`host_store_lock`] on
/// non-`wasm32` targets; callers must not re-enter or externally mutate `TRAJECTORY` concurrently.
pub unsafe fn diagnose_at(triples: *const StepTriple, len: i32, out: *mut DiagnosisOut) -> i32 {
    if !admissible(out as usize, size_of::<DiagnosisOut>(), align_of::<DiagnosisOut>()) {
        return E_CALLER_CONTRACT;
    }
    if len < 0 {
        return E_CALLER_CONTRACT;
    }
    let len = len as usize;
    if len > MAX_STEPS {
        return E_CALLER_CONTRACT;
    }
    if len > 0
        && !admissible(
            triples as usize,
            len * size_of::<StepTriple>(),
            align_of::<StepTriple>(),
        )
    {
        return E_CALLER_CONTRACT;
    }

    #[cfg(not(target_arch = "wasm32"))]
    let _store_guard = host_store_lock();

    // SAFETY: `len <= MAX_STEPS` and this is the only borrow of `TRAJECTORY` during the call
    // (single-threaded on `wasm32`, serialized by `_store_guard` on host targets).
    let buffer: &mut [StepReading] = unsafe {
        let base = TRAJECTORY.0.get() as *mut StepReading;
        core::slice::from_raw_parts_mut(base, len)
    };

    let mut index = 0usize;
    while index < len {
        // SAFETY: `triples` was checked for `len` aligned, in-range records.
        let triple = unsafe { core::ptr::read(triples.add(index)) };
        let absorbed = match triple.absorbed {
            0 => false,
            1 => true,
            _ => return E_CALLER_CONTRACT,
        };
        let s_epi = match margin(triple.s_epi) {
            Ok(score) => score,
            Err(code) => return code,
        };
        let s_vital = match margin(triple.s_vital) {
            Ok(score) => score,
            Err(code) => return code,
        };
        let s_gov = match margin(triple.s_gov) {
            Ok(score) => score,
            Err(code) => return code,
        };
        let theta_basin = match margin(triple.theta_basin) {
            Ok(score) => score,
            Err(code) => return code,
        };
        if absorbed && s_vital.is_present() {
            return E_CALLER_CONTRACT;
        }
        buffer[index] = StepReading::new(
            s_epi,
            s_vital,
            s_gov,
            theta_basin,
            absorbed,
            i64::from(triple.reserve),
        );
        index += 1;
    }

    let trajectory = Trajectory::seal(buffer);
    let view = diagnose_core(&trajectory).observe();

    let written = DiagnosisOut {
        binding_axis: match view.binding_axis {
            Some(axis) => i32::from(axis.code()),
            None => 0,
        },
        absorbed: if view.absorbed { 1 } else { 0 },
        s_epi: score_to_wire(view.s_epi),
        s_vital: score_to_wire(view.s_vital),
        s_gov: score_to_wire(view.s_gov),
        ruin_step: match view.ruin_step {
            Some(step) => i64::from(step),
            None => -1,
        },
        terminal_reserve: score_to_wire(view.terminal_reserve),
        theta_basin: score_to_wire(view.theta_basin),
    };
    // SAFETY: `out` was checked aligned, in range, and clear of static stores.
    unsafe { core::ptr::write(out, written) };

    0
}

/// The pointer form of [`capiba_sha256`].
///
/// # Safety
///
/// When `in_len > 0`, `in_ptr` must point to `in_len` readable bytes inside this
/// module's memory; `out_ptr` must point to 32 writable bytes inside this module's memory.
pub unsafe fn capiba_sha256_at(
    in_ptr: *const u8,
    in_len: i32,
    out_ptr: *mut [u8; 32],
) -> i32 {
    if in_len < 0 {
        return E_CALLER_CONTRACT;
    }
    if !admissible(out_ptr as usize, 32, 1) {
        return E_CALLER_CONTRACT;
    }
    let len = in_len as usize;
    if len > 0 && !admissible(in_ptr as usize, len, 1) {
        return E_CALLER_CONTRACT;
    }

    let digest = if len == 0 {
        sha256(&[])
    } else {
        // SAFETY: `in_ptr` was checked non-null, in range for `len` bytes, and clear of
        // static stores; the slice borrow ends before `out_ptr` is written.
        let slice = unsafe { core::slice::from_raw_parts(in_ptr, len) };
        sha256(slice)
    };

    // SAFETY: `out_ptr` was checked non-null, in range for 32 bytes, and clear of static stores.
    unsafe { core::ptr::write(out_ptr, digest) };
    0
}

/// The pointer form of [`capiba_verify_merkle_root`].
///
/// Computes the binary SHA-256 Merkle root matching `capiba_core::ledger::compute_merkle_root`
/// (where each internal node hashes the 129-byte ASCII `"{left_hex}:{right_hex}"` preimage)
/// inside the bounded [`MERKLE_ARENA`] and compares against `expected_root_ptr` in constant time.
///
/// # Safety
///
/// `leaves_ptr` must point to `leaf_count` contiguous 32-byte digests and
/// `expected_root_ptr` must point to 32 readable bytes inside this module's memory.
/// Execution is single-threaded on `wasm32` and serialized via [`host_store_lock`] on
/// non-`wasm32` targets; callers must not re-enter or externally mutate `MERKLE_ARENA` concurrently.
pub unsafe fn capiba_verify_merkle_root_at(
    leaves_ptr: *const [u8; 32],
    leaf_count: i32,
    expected_root_ptr: *const [u8; 32],
) -> i32 {
    if leaf_count <= 0 {
        return E_CALLER_CONTRACT;
    }
    let count = leaf_count as usize;
    if count > MAX_MERKLE_LEAVES {
        return E_CALLER_CONTRACT;
    }
    let Some(leaves_bytes) = count.checked_mul(32) else {
        return E_CALLER_CONTRACT;
    };
    if !admissible(leaves_ptr as usize, leaves_bytes, 1)
        || !admissible(expected_root_ptr as usize, 32, 1)
    {
        return E_CALLER_CONTRACT;
    }

    #[cfg(not(target_arch = "wasm32"))]
    let _store_guard = host_store_lock();

    // SAFETY: `expected_root_ptr` was checked non-null and in range for 32 bytes.
    let expected = unsafe { core::ptr::read(expected_root_ptr) };

    // SAFETY: `count <= MAX_MERKLE_LEAVES` (and buffer has `MAX_MERKLE_LEAVES + 1` slots for
    // odd-leaf duplication). Only one call accesses `MERKLE_ARENA` at a time
    // (single-threaded on `wasm32`, serialized by `_store_guard` on host targets).
    let arena: &mut [[u8; 32]] = unsafe {
        let base = MERKLE_ARENA.0.get() as *mut [u8; 32];
        core::slice::from_raw_parts_mut(base, MAX_MERKLE_LEAVES + 1)
    };

    // SAFETY: `leaves_ptr` was checked for `count * 32` readable bytes and does not overlap
    // `MERKLE_ARENA` (`admissible` guarantees `!store_overlaps`).
    let leaves_slice = unsafe { core::slice::from_raw_parts(leaves_ptr, count) };
    arena[..count].copy_from_slice(leaves_slice);

    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut n = count;
    while n > 1 {
        if n % 2 == 1 {
            arena[n] = arena[n - 1];
            n += 1;
        }
        let pairs = n / 2;
        let mut i = 0usize;
        while i < pairs {
            let left = arena[2 * i];
            let right = arena[2 * i + 1];
            let mut combined = [0u8; 129];
            let mut j = 0usize;
            while j < 32 {
                let lb = left[j];
                combined[j * 2] = HEX[(lb >> 4) as usize];
                combined[j * 2 + 1] = HEX[(lb & 0x0f) as usize];
                let rb = right[j];
                combined[65 + j * 2] = HEX[(rb >> 4) as usize];
                combined[65 + j * 2 + 1] = HEX[(rb & 0x0f) as usize];
                j += 1;
            }
            combined[64] = b':';
            arena[i] = sha256(&combined);
            i += 1;
        }
        n = pairs;
    }

    if ct_eq(&arena[0], &expected) {
        1
    } else {
        0
    }
}

/// `Score` on the wire: a present value, or `-1` for an absent one.
#[inline]
fn score_to_wire(score: Score) -> i64 {
    match score {
        Score::Present(value) => value,
        Score::Missing => -1,
    }
}

// ---------------------------------------------------------------------------
// Unit tests for the gates that can be exercised without a caller's arena.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod port_tests {
    use super::*;
    use capiba_core::ledger::compute_merkle_root;
    use capiba_core::sha256::hex_encode;

    #[test]
    fn the_version_is_one_and_never_zero() {
        assert_eq!(abi_version(), 1);
        assert_eq!(ABI_VERSION, 1);
    }

    #[test]
    fn a_null_or_misaligned_pointer_is_a_caller_contract_fault() {
        // SAFETY: null pointers are exactly what this test asserts are refused.
        unsafe {
            assert_eq!(vectors_hash_at(core::ptr::null_mut()), E_CALLER_CONTRACT);
            assert_eq!(step_at(core::ptr::null(), core::ptr::null_mut()), E_CALLER_CONTRACT);
            assert_eq!(accept_at(core::ptr::null(), core::ptr::null_mut()), E_CALLER_CONTRACT);
            assert_eq!(diagnose_at(core::ptr::null(), 0, core::ptr::null_mut()), E_CALLER_CONTRACT);
            assert_eq!(capiba_sha256_at(core::ptr::null(), 0, core::ptr::null_mut()), E_CALLER_CONTRACT);
            assert_eq!(
                capiba_sha256_at(core::ptr::null(), 3, &mut [0u8; 32]),
                E_CALLER_CONTRACT
            );
            assert_eq!(
                capiba_sha256_at(b"abc".as_ptr(), -1, &mut [0u8; 32]),
                E_CALLER_CONTRACT
            );
            assert_eq!(
                capiba_verify_merkle_root_at(core::ptr::null(), 1, [0u8; 32].as_ptr() as *const [u8; 32]),
                E_CALLER_CONTRACT
            );
            assert_eq!(
                capiba_verify_merkle_root_at([0u8; 32].as_ptr() as *const [u8; 32], 0, [0u8; 32].as_ptr() as *const [u8; 32]),
                E_CALLER_CONTRACT
            );
            assert_eq!(
                capiba_verify_merkle_root_at([0u8; 32].as_ptr() as *const [u8; 32], -1, [0u8; 32].as_ptr() as *const [u8; 32]),
                E_CALLER_CONTRACT
            );
            assert_eq!(
                capiba_verify_merkle_root_at(
                    [0u8; 32].as_ptr() as *const [u8; 32],
                    (MAX_MERKLE_LEAVES + 1) as i32,
                    [0u8; 32].as_ptr() as *const [u8; 32]
                ),
                E_CALLER_CONTRACT
            );
        }
    }

    #[test]
    fn a_margin_off_the_scale_is_the_core_code_and_not_a_caller_fault() {
        assert_eq!(margin(SCALE + 1), Err(capiba_stoch::core::Error::ScaleOverflow.code()));
        assert_eq!(margin(-2), Err(capiba_stoch::core::Error::ScaleOverflow.code()));
        assert_eq!(margin(-1), Ok(Score::Missing));
        assert_eq!(margin(0), Ok(Score::Present(0)));
        assert_eq!(margin(SCALE), Ok(Score::Present(SCALE)));
    }

    #[test]
    fn the_field_gate_refuses_tags_it_does_not_define() {
        assert_eq!(flag(2), Err(E_CALLER_CONTRACT));
        assert_eq!(flag(-1), Err(E_CALLER_CONTRACT));
        assert_eq!(site(8), Err(E_CALLER_CONTRACT));
        assert_eq!(proposition(4), Err(E_CALLER_CONTRACT));
        assert_eq!(step_index(-2), Err(E_CALLER_CONTRACT));
        assert_eq!(site(0), Ok(None));
        assert_eq!(step_index(-1), Ok(None));
    }

    #[test]
    fn capiba_sha256_matches_nist_vectors() {
        let mut out = [0u8; 32];
        // SAFETY: valid input/output pointers.
        let rc = unsafe { capiba_sha256_at(core::ptr::null(), 0, &mut out) };
        assert_eq!(rc, 0);
        assert_eq!(
            hex_encode(&out),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        let msg = b"abc";
        // SAFETY: valid input/output pointers.
        let rc = unsafe { capiba_sha256_at(msg.as_ptr(), msg.len() as i32, &mut out) };
        assert_eq!(rc, 0);
        assert_eq!(
            hex_encode(&out),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn capiba_verify_merkle_root_matches_capiba_core_ledger() {
        for count in 1..=5usize {
            let leaves: Vec<[u8; 32]> = (0..count)
                .map(|i| sha256(format!("leaf-{i}").as_bytes()))
                .collect();
            let leaf_hexes: Vec<String> = leaves.iter().map(|l| hex_encode(l)).collect();
            let expected_hex = compute_merkle_root(&leaf_hexes).expect("non-empty root");
            let mut expected = [0u8; 32];
            for i in 0..32 {
                expected[i] = u8::from_str_radix(&expected_hex[i * 2..i * 2 + 2], 16).unwrap();
            }

            // SAFETY: valid slices and 32-byte expected root.
            let valid = unsafe {
                capiba_verify_merkle_root_at(leaves.as_ptr(), count as i32, &expected)
            };
            assert_eq!(valid, 1, "merkle root must verify for count={count}");

            let mut wrong = expected;
            wrong[0] ^= 0x01;
            // SAFETY: valid slices and 32-byte tampered root.
            let mismatch = unsafe {
                capiba_verify_merkle_root_at(leaves.as_ptr(), count as i32, &wrong)
            };
            assert_eq!(mismatch, 0, "tampered root must return 0 for count={count}");
        }
    }
}
