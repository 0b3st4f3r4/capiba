//! Pure-TCB `#![no_std]` + `alloc` Stochology kernel internalized for Capiba.
//!
//! Modules ported directly from `stochology` (`stoch-core`, `stoch-math`, `stoch-crdt`,
//! and `stoch-host::disclosure`) with zero external dependencies, zero floating-point
//! arithmetic, and `#![forbid(unsafe_code)]`.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(clippy::float_arithmetic)]
#![forbid(clippy::cast_possible_truncation)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod core;
pub mod crdt;
pub mod disclosure;
pub mod math;
