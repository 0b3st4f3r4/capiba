//! Núcleo determinístico Pure-TCB do Capiba (`#![no_std]` + `alloc`, zero dependências externas).
//!
//! Garantias impostas em tempo de compilação:
//! - `#![forbid(unsafe_code)]` e `#![deny(clippy::float_arithmetic)]` em todo o crate.
//! - [`cpf::RawCpf`] e [`geo::RawDeviceCoords`] são tipos opacos que **não** implementam
//!   `Debug`, `Display` nem `Clone`: é erro de compilação logar ou serializar CPF em claro
//!   ou coordenadas GPS do cidadão.
//! - [`privacy::SanitizedSummary`] não possui construtor público e só nasce via
//!   [`privacy::sanitize_signal_text`], obrigando todo relato a passar pelo guardrail ECA/LGPD.
//! - Compila nativamente para Linux/ARM e para `wasm32-unknown-unknown`.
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
