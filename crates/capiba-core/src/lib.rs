//! Deterministic Pure-TCB kernel of Capiba (`#![no_std]` + `alloc`, zero external dependencies).
//!
//! Compile-time enforced guarantees:
//! - `#![forbid(unsafe_code)]` and `#![deny(clippy::float_arithmetic)]` across the entire crate.
//! - [`cpf::RawCpf`] and [`geo::RawDeviceCoords`] are opaque types that do **not** implement
//!   `Debug`, `Display`, or `Clone`: logging or serializing a plaintext CPF or citizen GPS
//!   coordinates is a compile-time error.
//! - [`privacy::SanitizedSummary`] has no public constructor and can only be created via
//!   [`privacy::sanitize_signal_text`], forcing every report through the ECA/LGPD guardrail.
//! - Compiles natively for Linux/ARM and for `wasm32-unknown-unknown`.
//!
//! ```compile_fail
//! use capiba_core::cpf::RawCpf;
//! let cpf = RawCpf::parse("529.982.247-25").unwrap();
//! let _ = format!("{:?}", cpf);
//! ```
//!
//! ```compile_fail
//! use capiba_core::geo::RawDeviceCoords;
//! let coords = RawDeviceCoords::from_microdegrees(-8_050_000, -34_900_000, Some(25)).unwrap();
//! let _ = format!("{:?}", coords);
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

extern crate alloc;

pub mod algedonia;
pub mod capital;
pub mod civic_stoch;
pub mod cpf;
pub mod geo;
pub mod ledger;
pub mod privacy;
pub mod regional;
pub mod reputation;
pub mod sha256;

/// Thin compatibility shim re-exporting [`civic_stoch`] / [`capiba_stoch::core`] /
/// [`capiba_stoch::math::paraconsistent`] for downstream callers (`capiba-api`).
pub mod harness {
    pub use crate::civic_stoch::{
        AxialReadings, Axis, AxisReading, Bounds, Budget, ControlTape, Diagnosis, DiagnosisView,
        FdeState, Filter1Claim, GuardSite, HARNESS_SCALE, HaltCause, HarnessError, Instrument,
        LocalConsistency, Regime, Score, SealedState, SealedTranscript, Thresholds,
        UnparsableReason, Verdict, accept, axial_readings_from_sites, compute_harness_receipt_hash,
        observe_turn, probe_fraction, step,
    };
}
