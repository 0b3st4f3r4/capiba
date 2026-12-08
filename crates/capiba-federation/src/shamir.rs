//! Pure, auditable Shamir secret sharing recovery (`2-of-3` and `3-of-4`) over `GF(256)`
//! with strict physical custody separation verification and zero dependency on `server_pepper`.

use std::collections::BTreeSet;
use std::fmt;

use capiba_core::sha256::{Sha256, ct_eq, hex_encode};
use frost_ed25519::rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::error::FederationError;
use crate::quotas::MacroRegion;

const DOMAIN_SHAMIR_SECRET_COMMIT: &[u8] = b"capiba:shamir-secret-commit:v1";
const DOMAIN_SHAMIR_SHARE_DIGEST: &[u8] = b"capiba:shamir-share-digest:v1";
const DOMAIN_SHAMIR_RECOVERY_AUDIT: &[u8] = b"capiba:shamir-recovery-audit:v1";

/// Supported Shamir threshold recovery schemes (`2-of-3` or `3-of-4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShamirThresholdScheme {
    /// `2-of-3` secret sharing (`threshold = 2`, `total_shares = 3`).
    TwoOfThree,
    /// `3-of-4` secret sharing (`threshold = 3`, `total_shares = 4`).
    ThreeOfFour,
}

impl ShamirThresholdScheme {
    /// Minimum number of shares required to reconstruct the secret (`2` or `3`).
    #[must_use]
    pub const fn threshold(self) -> usize {
        match self {
            Self::TwoOfThree => 2,
            Self::ThreeOfFour => 3,
        }
    }

    /// Total number of shares generated (`3` or `4`).
    #[must_use]
    pub const fn total_shares(self) -> usize {
        match self {
            Self::TwoOfThree => 3,
            Self::ThreeOfFour => 4,
        }
    }

    /// Canonical scheme label (`"2-of-3"` or `"3-of-4"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TwoOfThree => "2-of-3",
            Self::ThreeOfFour => "3-of-4",
        }
    }
}

/// Physical custody site metadata proving distinct geographic, institutional, and hardware
/// separation for each Shamir recovery share (without any `server_pepper`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PhysicalCustodyLocation {
    /// Distinct custodian organization or guardian identifier.
    pub custodian_id: String,
    /// Distinct physical facility, vault, or custody site identifier.
    pub site_id: String,
    /// Municipality code (e.g., IBGE-7) of the physical custody site.
    pub municipality_code: String,
    /// SHA-256 fingerprint of the normalized physical street address.
    pub address_fingerprint_sha256: String,
    /// Distinct hardware medium or air-gapped custody device identifier.
    pub host_device_id: String,
    /// Optional Brazilian macroregion for geographic diversity auditing.
    pub macro_region: Option<MacroRegion>,
}

impl PhysicalCustodyLocation {
    fn validate_non_empty(&self) -> Result<(), FederationError> {
        if self.custodian_id.trim().is_empty()
            || self.site_id.trim().is_empty()
            || self.municipality_code.trim().is_empty()
            || self.address_fingerprint_sha256.trim().is_empty()
            || self.host_device_id.trim().is_empty()
        {
            return Err(FederationError::InvalidConfiguration(
                "physical custody location requires non-empty custodian, site, municipality, address fingerprint, and host device",
            ));
        }
        Ok(())
    }

    fn feed_hash(&self, hasher: &mut Sha256) {
        hasher.update(self.custodian_id.trim().to_ascii_lowercase().as_bytes());
        hasher.update(b"|");
        hasher.update(self.site_id.trim().to_ascii_lowercase().as_bytes());
        hasher.update(b"|");
        hasher.update(self.municipality_code.trim().to_ascii_lowercase().as_bytes());
        hasher.update(b"|");
        hasher.update(
            self.address_fingerprint_sha256
                .trim()
                .to_ascii_lowercase()
                .as_bytes(),
        );
        hasher.update(b"|");
        hasher.update(self.host_device_id.trim().to_ascii_lowercase().as_bytes());
        if let Some(region) = self.macro_region {
            hasher.update(b"|");
            hasher.update(region.as_str().as_bytes());
        }
    }
}

/// Verifies that every custody location is well-formed and physically distinct across all shares
/// (`custodian_id`, `site_id`, `address_fingerprint_sha256`, and `host_device_id`).
pub fn verify_distinct_physical_locations(
    locations: &[PhysicalCustodyLocation],
) -> Result<(), FederationError> {
    if locations.is_empty() {
        return Err(FederationError::InvalidConfiguration(
            "physical custody locations list cannot be empty",
        ));
    }

    let mut custodians = BTreeSet::new();
    let mut sites = BTreeSet::new();
    let mut addresses = BTreeSet::new();
    let mut hosts = BTreeSet::new();

    for loc in locations {
        loc.validate_non_empty()?;
        if !custodians.insert(loc.custodian_id.trim().to_ascii_lowercase()) {
            return Err(FederationError::ProtocolInvariant(
                "Shamir shares must belong to distinct custodians (physical separation violated)",
            ));
        }
        if !sites.insert(loc.site_id.trim().to_ascii_lowercase()) {
            return Err(FederationError::ProtocolInvariant(
                "Shamir shares must reside in distinct physical sites (physical separation violated)",
            ));
        }
        if !addresses.insert(loc.address_fingerprint_sha256.trim().to_ascii_lowercase()) {
            return Err(FederationError::ProtocolInvariant(
                "Shamir shares must reside at distinct physical addresses (physical separation violated)",
            ));
        }
        if !hosts.insert(loc.host_device_id.trim().to_ascii_lowercase()) {
            return Err(FederationError::ProtocolInvariant(
                "Shamir shares must reside on distinct hardware devices (physical separation violated)",
            ));
        }
    }
    Ok(())
}

/// Self-verifying Shamir recovery share bound to a distinct [`PhysicalCustodyLocation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShamirShare {
    /// Threshold scheme (`2-of-3` or `3-of-4`).
    pub scheme: ShamirThresholdScheme,
    /// Hex-encoded 16-byte random split identifier (zero `server_pepper`).
    pub split_id_hex: String,
    /// 1-based non-zero `GF(256)` evaluation coordinate (`1..=total_shares`).
    pub share_index: u8,
    /// Distinct physical custody site holding this share.
    pub location: PhysicalCustodyLocation,
    /// Hex-encoded `GF(256)` share bytes (`payload.len() == secret.len()`).
    pub share_payload_hex: String,
    /// SHA-256 integrity digest binding `(split_id, share_index, location, payload)`.
    pub share_digest_sha256: String,
    /// SHA-256 commitment `sha256(DOMAIN || split_id || secret)` (zero `server_pepper`).
    pub secret_commitment_sha256: String,
}

/// Auditable result of reconstructing a secret via Shamir `2-of-3` or `3-of-4` recovery.
/// Zeroizes its internal secret buffer on [`Drop`].
#[derive(Clone, PartialEq, Eq)]
pub struct ShamirRecoveryOutcome {
    secret: Vec<u8>,
    /// Threshold scheme used during recovery (`2-of-3` or `3-of-4`).
    pub scheme: ShamirThresholdScheme,
    /// Hex-encoded 16-byte split identifier.
    pub split_id_hex: String,
    /// Sorted 1-based share coordinates consumed in Lagrange interpolation.
    pub used_share_indices: Vec<u8>,
    /// Physically separated custody locations verified prior to reconstruction.
    pub verified_locations: Vec<PhysicalCustodyLocation>,
    /// Deterministic SHA-256 audit digest of the recovery operation (zero `server_pepper`).
    pub audit_digest_sha256: String,
}

impl fmt::Debug for ShamirRecoveryOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShamirRecoveryOutcome")
            .field("secret", &"[REDACTED]")
            .field("scheme", &self.scheme)
            .field("split_id_hex", &self.split_id_hex)
            .field("used_share_indices", &self.used_share_indices)
            .field("verified_locations", &self.verified_locations)
            .field("audit_digest_sha256", &self.audit_digest_sha256)
            .finish()
    }
}

impl ShamirRecoveryOutcome {
    /// Borrows the recovered secret bytes.
    #[must_use]
    pub fn secret_bytes(&self) -> &[u8] {
        &self.secret
    }

    /// Consumes the outcome and transfers ownership of the recovered secret bytes.
    #[must_use]
    pub fn into_secret_bytes(mut self) -> Vec<u8> {
        std::mem::take(&mut self.secret)
    }
}

impl Drop for ShamirRecoveryOutcome {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

/// Splits `secret` under `scheme` (`2-of-3` or `3-of-4`) across `locations`, verifying distinct
/// physical custody separation before generating shares and using zero `server_pepper`.
pub fn split_secret_shamir<R: RngCore + CryptoRng>(
    secret: &[u8],
    scheme: ShamirThresholdScheme,
    locations: &[PhysicalCustodyLocation],
    rng: &mut R,
) -> Result<Vec<ShamirShare>, FederationError> {
    if secret.is_empty() {
        return Err(FederationError::InvalidConfiguration(
            "Shamir recovery secret cannot be empty",
        ));
    }
    if locations.len() != scheme.total_shares() {
        return Err(FederationError::InvalidConfiguration(
            "locations length must equal scheme total_shares",
        ));
    }
    verify_distinct_physical_locations(locations)?;

    let mut split_id = [0_u8; 16];
    rng.fill_bytes(&mut split_id);
    let split_id_hex = hex_encode(&split_id);
    let secret_commitment_sha256 = compute_secret_commitment(&split_id, secret);

    let threshold = scheme.threshold();
    let total = scheme.total_shares();
    let mut payloads: Vec<Vec<u8>> = (0..total)
        .map(|_| Vec::with_capacity(secret.len()))
        .collect();
    let mut coeffs = vec![0_u8; threshold - 1];

    for &secret_byte in secret {
        rng.fill_bytes(&mut coeffs);
        for (idx, payload) in payloads.iter_mut().enumerate() {
            let x = u8::try_from(idx + 1)
                .map_err(|_| FederationError::InvalidConfiguration("share index overflow"))?;
            // Evaluate f(x) = secret_byte + c_1*x + ... + c_{t-1}*x^{t-1} via Horner's rule.
            let mut y = 0_u8;
            for &c in coeffs.iter().rev() {
                y = gf256_mul(y, x) ^ c;
            }
            y = gf256_mul(y, x) ^ secret_byte;
            payload.push(y);
        }
    }
    coeffs.zeroize();

    let mut shares = Vec::with_capacity(total);
    for (idx, (mut payload, location)) in payloads.into_iter().zip(locations.iter()).enumerate() {
        let share_index = u8::try_from(idx + 1)
            .map_err(|_| FederationError::InvalidConfiguration("share index overflow"))?;
        let share_digest_sha256 =
            compute_share_digest(&split_id, share_index, location, &payload);
        let share_payload_hex = hex::encode(&payload);
        payload.zeroize();
        shares.push(ShamirShare {
            scheme,
            split_id_hex: split_id_hex.clone(),
            share_index,
            location: location.clone(),
            share_payload_hex,
            share_digest_sha256,
            secret_commitment_sha256: secret_commitment_sha256.clone(),
        });
    }

    Ok(shares)
}

/// Reconstructs the secret from `shares` (`>= threshold` shares for `2-of-3` or `3-of-4`),
/// verifying share integrity, distinct physical custody separation, commitment parity, and
/// producing an auditable [`ShamirRecoveryOutcome`] without any `server_pepper`.
pub fn reconstruct_secret_shamir(
    shares: &[ShamirShare],
) -> Result<ShamirRecoveryOutcome, FederationError> {
    let first = shares.first().ok_or(FederationError::InvalidConfiguration(
        "Shamir reconstruction requires at least threshold shares",
    ))?;
    let scheme = first.scheme;
    if shares.len() < scheme.threshold() {
        return Err(FederationError::ProtocolInvariant(
            "insufficient Shamir shares for recovery threshold",
        ));
    }

    let split_id = decode_hex_16_local(&first.split_id_hex, "split_id_hex")?;
    let expected_commit = decode_hex_32_local(
        &first.secret_commitment_sha256,
        "secret_commitment_sha256",
    )?;
    let max_index = u8::try_from(scheme.total_shares())
        .map_err(|_| FederationError::InvalidConfiguration("share index overflow"))?;

    let mut seen_indices = BTreeSet::new();
    let mut locations = Vec::with_capacity(shares.len());
    let mut decoded_points: Vec<(u8, Vec<u8>)> = Vec::with_capacity(shares.len());
    let mut expected_len: Option<usize> = None;

    for share in shares {
        if share.scheme != scheme {
            return Err(FederationError::ProtocolInvariant(
                "mismatched ShamirThresholdScheme across submitted shares",
            ));
        }
        let sid = decode_hex_16_local(&share.split_id_hex, "split_id_hex")?;
        if sid != split_id {
            return Err(FederationError::ProtocolInvariant(
                "mismatched split_id_hex across submitted shares",
            ));
        }
        let commit = decode_hex_32_local(
            &share.secret_commitment_sha256,
            "secret_commitment_sha256",
        )?;
        if !ct_eq(&commit, &expected_commit) {
            return Err(FederationError::ProtocolInvariant(
                "mismatched secret_commitment_sha256 across submitted shares",
            ));
        }
        if share.share_index == 0 || share.share_index > max_index {
            return Err(FederationError::ProtocolInvariant(
                "Shamir share_index out of valid range 1..=total_shares",
            ));
        }
        if !seen_indices.insert(share.share_index) {
            return Err(FederationError::ProtocolInvariant(
                "duplicate Shamir share_index rejected",
            ));
        }

        let payload = hex::decode(share.share_payload_hex.trim())
            .map_err(|e| FederationError::InvalidEncoding(format!("share_payload_hex: {e}")))?;
        if payload.is_empty() {
            return Err(FederationError::ProtocolInvariant(
                "Shamir share payload cannot be empty",
            ));
        }
        if let Some(len) = expected_len {
            if payload.len() != len {
                return Err(FederationError::ProtocolInvariant(
                    "mismatched Shamir share payload lengths",
                ));
            }
        } else {
            expected_len = Some(payload.len());
        }

        let expected_digest =
            compute_share_digest(&split_id, share.share_index, &share.location, &payload);
        let presented_digest =
            decode_hex_32_local(&share.share_digest_sha256, "share_digest_sha256")?;
        let computed_digest =
            decode_hex_32_local(&expected_digest, "computed_share_digest_sha256")?;
        if !ct_eq(&presented_digest, &computed_digest) {
            return Err(FederationError::ProtocolInvariant(
                "Shamir share integrity digest mismatch",
            ));
        }

        locations.push(share.location.clone());
        decoded_points.push((share.share_index, payload));
    }

    // Re-verify physical separation across the submitted recovery shares before interpolation.
    verify_distinct_physical_locations(&locations)?;

    let secret_len = expected_len.ok_or(FederationError::InvalidConfiguration(
        "empty Shamir share payload",
    ))?;
    let active_points = &decoded_points[..scheme.threshold()];
    let lagrange = lagrange_coefficients_at_zero(active_points)?;

    let mut recovered = vec![0_u8; secret_len];
    for byte_idx in 0..secret_len {
        let mut acc = 0_u8;
        for (point_idx, (_, y_bytes)) in active_points.iter().enumerate() {
            acc ^= gf256_mul(y_bytes[byte_idx], lagrange[point_idx]);
        }
        recovered[byte_idx] = acc;
    }

    let recomputed_commit_hex = compute_secret_commitment(&split_id, &recovered);
    let recomputed_commit =
        decode_hex_32_local(&recomputed_commit_hex, "recomputed_secret_commitment")?;
    if !ct_eq(&recomputed_commit, &expected_commit) {
        recovered.zeroize();
        for (_, mut buf) in decoded_points {
            buf.zeroize();
        }
        return Err(FederationError::ProtocolInvariant(
            "reconstructed Shamir secret failed commitment verification",
        ));
    }

    // Also verify any extra submitted shares beyond `threshold` against the full set if `shares.len() > t`
    // by checking pairwise subsets or evaluating consistency when `shares.len() > t`.
    if decoded_points.len() > scheme.threshold() {
        for extra_start in 1..=(decoded_points.len() - scheme.threshold()) {
            let window = &decoded_points[extra_start..extra_start + scheme.threshold()];
            let win_lagrange = lagrange_coefficients_at_zero(window)?;
            let mut alt = vec![0_u8; secret_len];
            for byte_idx in 0..secret_len {
                let mut acc = 0_u8;
                for (p_idx, (_, y_bytes)) in window.iter().enumerate() {
                    acc ^= gf256_mul(y_bytes[byte_idx], win_lagrange[p_idx]);
                }
                alt[byte_idx] = acc;
            }
            let alt_eq = ct_eq(&alt, &recovered);
            alt.zeroize();
            if !alt_eq {
                recovered.zeroize();
                for (_, mut buf) in decoded_points {
                    buf.zeroize();
                }
                return Err(FederationError::ProtocolInvariant(
                    "inconsistent Shamir share detected among extra recovery shares",
                ));
            }
        }
    }

    for (_, mut buf) in decoded_points {
        buf.zeroize();
    }

    let used_share_indices: Vec<u8> = seen_indices.into_iter().collect();
    let audit_digest_sha256 = compute_recovery_audit_digest(
        scheme,
        &split_id,
        &used_share_indices,
        &locations,
        &first.secret_commitment_sha256,
    );

    Ok(ShamirRecoveryOutcome {
        secret: recovered,
        scheme,
        split_id_hex: hex_encode(&split_id),
        used_share_indices,
        verified_locations: locations,
        audit_digest_sha256,
    })
}

fn lagrange_coefficients_at_zero(points: &[(u8, Vec<u8>)]) -> Result<Vec<u8>, FederationError> {
    let mut coeffs = Vec::with_capacity(points.len());
    for (i, (x_i, _)) in points.iter().enumerate() {
        let mut num = 1_u8;
        let mut den = 1_u8;
        for (j, (x_j, _)) in points.iter().enumerate() {
            if i == j {
                continue;
            }
            num = gf256_mul(num, *x_j);
            den = gf256_mul(den, *x_i ^ *x_j);
        }
        let inv_den = gf256_inv(den)?;
        coeffs.push(gf256_mul(num, inv_den));
    }
    Ok(coeffs)
}

const fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut acc = 0_u8;
    let mut i = 0;
    while i < 8 {
        if (b & 1) != 0 {
            acc ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
        i += 1;
    }
    acc
}

fn gf256_inv(a: u8) -> Result<u8, FederationError> {
    if a == 0 {
        return Err(FederationError::ProtocolInvariant(
            "cannot invert zero in GF(256)",
        ));
    }
    // By Fermat's Little Theorem in GF(2^8), a^254 == a^{-1}.
    let mut result = 1_u8;
    let mut base = a;
    let mut exp = 254_u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            result = gf256_mul(result, base);
        }
        base = gf256_mul(base, base);
        exp >>= 1;
    }
    Ok(result)
}

fn compute_secret_commitment(split_id: &[u8; 16], secret: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_SHAMIR_SECRET_COMMIT);
    hasher.update(b"|");
    hasher.update(split_id);
    hasher.update(b"|");
    hasher.update(secret);
    hex_encode(&hasher.finalize())
}

fn compute_share_digest(
    split_id: &[u8; 16],
    share_index: u8,
    location: &PhysicalCustodyLocation,
    payload: &[u8],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_SHAMIR_SHARE_DIGEST);
    hasher.update(b"|");
    hasher.update(split_id);
    hasher.update(&[share_index]);
    hasher.update(b"|");
    location.feed_hash(&mut hasher);
    hasher.update(b"|");
    hasher.update(payload);
    hex_encode(&hasher.finalize())
}

fn compute_recovery_audit_digest(
    scheme: ShamirThresholdScheme,
    split_id: &[u8; 16],
    used_indices: &[u8],
    locations: &[PhysicalCustodyLocation],
    secret_commitment_sha256: &str,
) -> String {
    let mut sorted_locs: Vec<&PhysicalCustodyLocation> = locations.iter().collect();
    sorted_locs.sort();

    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_SHAMIR_RECOVERY_AUDIT);
    hasher.update(b"|");
    hasher.update(scheme.as_str().as_bytes());
    hasher.update(b"|");
    hasher.update(split_id);
    hasher.update(b"|");
    hasher.update(used_indices);
    for loc in sorted_locs {
        hasher.update(b"|");
        loc.feed_hash(&mut hasher);
    }
    hasher.update(b"|");
    hasher.update(secret_commitment_sha256.trim().as_bytes());
    hex_encode(&hasher.finalize())
}

fn decode_hex_16_local(hex_str: &str, field: &str) -> Result<[u8; 16], FederationError> {
    let raw = hex::decode(hex_str.trim())
        .map_err(|e| FederationError::InvalidEncoding(format!("{field}: {e}")))?;
    raw.try_into()
        .map_err(|_| FederationError::InvalidEncoding(format!("{field} must be 16 bytes")))
}

fn decode_hex_32_local(hex_str: &str, field: &str) -> Result<[u8; 32], FederationError> {
    let raw = hex::decode(hex_str.trim())
        .map_err(|e| FederationError::InvalidEncoding(format!("{field}: {e}")))?;
    raw.try_into()
        .map_err(|_| FederationError::InvalidEncoding(format!("{field} must be 32 bytes")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf256_multiplicative_inverse_exhaustive() {
        for a in 1..=255_u8 {
            let inv = gf256_inv(a).expect("non-zero element invertible");
            assert_eq!(gf256_mul(a, inv), 1, "failed inverse for {a}");
        }
        assert!(gf256_inv(0).is_err());
    }
}
