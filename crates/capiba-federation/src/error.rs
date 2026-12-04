//! Unified error types for Capiba federation, FROST ceremonies, HyParView 2PC,
//! constitutional leases, solar watchdog, and durable `redb` custody.

use crate::custody::CustodyError;
use crate::frost::CeremonyKey;

/// Errors returned by federation protocols, host governance, cryptographic verification,
/// or durable custody layers.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum FederationError {
    /// Durable custody error propagated from [`crate::custody::CustodyLedger`].
    Custody(CustodyError),
    /// FROST ceremony nonce already consumed or superseded across attempts/rollbacks.
    NonceReplayRejected(CeremonyKey),
    /// FROST DKG or signing protocol error.
    FrostProtocol(String),
    /// Encoded signature failed length (64 B), canonical scalar, or `verify_strict` checks.
    MalformedSignature,
    /// Post-quantum ML-DSA-65 signature or public key validation failure.
    PqcVerification(&'static str),
    /// HyParView two-phase rewiring conflict or invalid proposal identifier.
    HyParViewConflict(&'static str),
    /// Object-capability firewall rejected a sandbox intent, TTL, PoP, or sequence number.
    OcapDenied(&'static str),
    /// Isolated C-ABI HSM boundary error.
    HsmFfi(&'static str),
    /// Post-signature `verify_strict` detected corrupted output across the HSM seam.
    HsmFaultInjectionDetected,
    /// Invalid host or federation configuration bounds.
    InvalidConfiguration(&'static str),
    /// Malformed packed Level-1 cue bits.
    InvalidCueEncoding(&'static str),
    /// Emergency lease sunset, external counter-signature, or contestation failure.
    LeaseViolation(&'static str),
    /// Hex decoding or fixed-width byte decoding error on wire DTOs.
    InvalidEncoding(String),
    /// JSON or canonical wire serialization failure.
    Serialization(String),
    /// Invalid wire protocol invariant (e.g., inverted bitemporal timestamps or missing fields).
    ProtocolInvariant(&'static str),
}

/// Compatibility alias matching upstream `stoch-host::HostError`.
pub type HostError = FederationError;

impl From<CustodyError> for FederationError {
    fn from(err: CustodyError) -> Self {
        Self::Custody(err)
    }
}

impl From<capiba_stoch::core::Error> for FederationError {
    fn from(err: capiba_stoch::core::Error) -> Self {
        Self::FrostProtocol(format!("stoch-core error: {err:?}"))
    }
}

impl core::fmt::Display for FederationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Custody(err) => write!(f, "custody error: {err}"),
            Self::NonceReplayRejected(key) => {
                write!(f, "FROST nonce replay rejected at attempt {}", key.attempt)
            }
            Self::FrostProtocol(msg) => write!(f, "FROST protocol error: {msg}"),
            Self::MalformedSignature => write!(f, "malformed or non-strict signature rejected"),
            Self::PqcVerification(msg) => write!(f, "PQC ML-DSA-65 verification failed: {msg}"),
            Self::HyParViewConflict(msg) => write!(f, "HyParView conflict: {msg}"),
            Self::OcapDenied(msg) => write!(f, "OCap firewall denied: {msg}"),
            Self::HsmFfi(msg) => write!(f, "HSM FFI error: {msg}"),
            Self::HsmFaultInjectionDetected => {
                write!(f, "HSM post-sign verify_strict caught fault glitch")
            }
            Self::InvalidConfiguration(msg) => write!(f, "invalid federation config: {msg}"),
            Self::InvalidCueEncoding(msg) => write!(f, "invalid Level-1 cue byte: {msg}"),
            Self::LeaseViolation(msg) => write!(f, "lease or contestation failure: {msg}"),
            Self::InvalidEncoding(msg) => write!(f, "invalid wire encoding: {msg}"),
            Self::Serialization(msg) => write!(f, "serialization error: {msg}"),
            Self::ProtocolInvariant(msg) => write!(f, "protocol invariant violated: {msg}"),
        }
    }
}

impl std::error::Error for FederationError {}
