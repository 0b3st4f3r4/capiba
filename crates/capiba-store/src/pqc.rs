//! Crypto-agile edge cryptography: Argon2id + Post-Quantum Hybrid Signature (`ed25519+ml-dsa-65`).
//!
//! The hybrid signature combines:
//! - Classical: **Ed25519** (`ed25519-dalek`)
//! - Post-quantum NIST **FIPS 204 ML-DSA-65** (`fips204`)
//!
//! Verification requires **both** signatures to be valid, protecting against both
//! quantum computers (Shor's algorithm) and any potential future lattice break.

use argon2::password_hash::rand_core::{OsRng as ArgonOsRng, RngCore};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
#[cfg(feature = "sqlite")]
use capiba_core::civic_stoch::SpentCapabilities;
use capiba_core::cpf::RawCpf;
use capiba_core::sha256::{ct_eq, hmac_sha256, sha256};
#[cfg(feature = "sqlite")]
use chrono::{DateTime, Utc};
use ed25519_dalek::{
    Signature as EdSig, Signer as EdSigner, SigningKey as EdSigningKey,
    VerifyingKey as EdVerifyingKey,
};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as PqcSigner, Verifier as PqcVerifier};
#[cfg(feature = "sqlite")]
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::error::{StoreError, StoreResult};

pub const HYBRID_SIGNATURE_SCHEME: &str = "ed25519+ml-dsa-65";
pub const PQC_KEY_EPOCH_EVENT_TYPE: &str = "pqc_signing_key_epoch";
const HYBRID_CONTEXT: &[u8] = b"capiba-pqc-v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridPublicKeyInfo {
    pub signature_scheme: String,
    pub ed25519_public_key_hex: String,
    pub ml_dsa_65_public_key_hex: String,
    pub key_fingerprint_sha256: String,
}

/// Registered epoch of an active or historical hybrid PQC signing key stored in `audit_ledger` (`EVO-B13`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqcKeyEpoch {
    pub epoch_id: String,
    pub valid_from_seq: i64,
    pub valid_until_seq: Option<i64>,
    pub public_key: HybridPublicKeyInfo,
    pub rotated_from_fingerprint: Option<String>,
    pub reason: Option<String>,
    pub registered_at: String,
}

/// Coalesces append-only `PqcKeyEpoch` entries by `key_fingerprint_sha256`, keeping the latest
/// metadata (such as updated `valid_until_seq` when an epoch is closed upon rotation).
#[must_use]
pub fn coalesce_pqc_key_epochs(epochs: &[PqcKeyEpoch]) -> Vec<&PqcKeyEpoch> {
    let mut latest_by_fp: Vec<&PqcKeyEpoch> = Vec::with_capacity(epochs.len());
    for epoch in epochs {
        if let Some(slot) = latest_by_fp
            .iter_mut()
            .find(|existing| existing.public_key.key_fingerprint_sha256 == epoch.public_key.key_fingerprint_sha256)
        {
            *slot = epoch;
        } else {
            latest_by_fp.push(epoch);
        }
    }
    latest_by_fp
}

/// Resolves the most recently registered key epoch whose sequence interval covers `seq`.
#[must_use]
pub fn resolve_pqc_key_for_seq(epochs: &[PqcKeyEpoch], seq: i64) -> Option<&HybridPublicKeyInfo> {
    coalesce_pqc_key_epochs(epochs)
        .into_iter()
        .rev()
        .find(|e| e.valid_from_seq <= seq && e.valid_until_seq.is_none_or(|until| seq <= until))
        .map(|e| &e.public_key)
}

/// Verifies a hybrid PQC signature against the active keypair first, falling back to any
/// registered historical key epoch covering `seq`. Unregistered keys remain rejected.
#[must_use]
pub fn verify_with_key_epochs(
    active_kp: &HybridKeypair,
    epochs: &[PqcKeyEpoch],
    seq: i64,
    message: &[u8],
    envelope: &HybridSignatureEnvelope,
) -> bool {
    if active_kp.verify(message, envelope) {
        return true;
    }
    coalesce_pqc_key_epochs(epochs)
        .into_iter()
        .rev()
        .filter(|e| e.valid_from_seq <= seq && e.valid_until_seq.is_none_or(|until| seq <= until))
        .any(|e| verify_with_public_key(&e.public_key, message, envelope))
}

/// Derives the 32-byte `CustodyLedger` HMAC-SHA256 key strictly decoupled from `CAPIBA_SIGNING_SEED`
/// whenever `independent_secret` (`CAPIBA_CUSTODY_MAC_KEY`) is configured. In dev/test without an
/// independent secret, uses an explicit dev-only domain so PQC key rotation never shares domains.
#[must_use]
pub fn derive_custody_mac_key(
    independent_secret: Option<&[u8]>,
    dev_fallback_seed: &str,
) -> [u8; 32] {
    if let Some(secret) = independent_secret.filter(|s| !s.is_empty()) {
        hmac_sha256(secret, b"capiba:custody-mac-key:v2")
    } else {
        hmac_sha256(dev_fallback_seed.as_bytes(), b"capiba:custody-hmac:v1")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridSignatureEnvelope {
    pub signature_scheme: String,
    pub ed25519_signature_hex: String,
    pub ml_dsa_65_signature_hex: String,
    pub combined_signature_hex: String,
}

/// Hybrid keypair (`Ed25519` + `ML-DSA-65` FIPS 204) held exclusively in server memory.
pub struct HybridKeypair {
    ed_sk: EdSigningKey,
    pqc_pk: ml_dsa_65::PublicKey,
    pqc_sk: ml_dsa_65::PrivateKey,
}

impl HybridKeypair {
    /// Deterministically derives the hybrid keypair from a secret seed (e.g., `CAPIBA_SIGNING_SEED`),
    /// ensuring stable keys across restarts when configured.
    pub fn from_seed_material(seed_material: &str) -> StoreResult<Self> {
        let mut ed_seed = hmac_sha256(seed_material.as_bytes(), b"capiba:ed25519:v1");
        let mut pqc_xi = hmac_sha256(seed_material.as_bytes(), b"capiba:ml-dsa-65:v1");

        let ed_sk = EdSigningKey::from_bytes(&ed_seed);
        let (pqc_pk, pqc_sk) = ml_dsa_65::KG::keygen_from_seed(&pqc_xi);
        ed_seed.zeroize();
        pqc_xi.zeroize();
        Ok(Self {
            ed_sk,
            pqc_pk,
            pqc_sk,
        })
    }

    pub fn public_key_info(&self) -> HybridPublicKeyInfo {
        let ed_pk_bytes = self.ed_sk.verifying_key().to_bytes();
        let pqc_pk_bytes = self.pqc_pk.clone().into_bytes();
        let mut fp_input = Vec::with_capacity(ed_pk_bytes.len() + pqc_pk_bytes.len());
        fp_input.extend_from_slice(&ed_pk_bytes);
        fp_input.extend_from_slice(&pqc_pk_bytes);
        HybridPublicKeyInfo {
            signature_scheme: String::from(HYBRID_SIGNATURE_SCHEME),
            ed25519_public_key_hex: hex::encode(ed_pk_bytes),
            ml_dsa_65_public_key_hex: hex::encode(pqc_pk_bytes),
            key_fingerprint_sha256: hex::encode(sha256(&fp_input)),
        }
    }

    /// Signs `message` with Ed25519 **and** ML-DSA-65 (FIPS 204).
    pub fn sign(&self, message: &[u8]) -> StoreResult<HybridSignatureEnvelope> {
        let ed_sig = self.ed_sk.sign(message);
        let ed_bytes = ed_sig.to_bytes();
        let pqc_sig = self
            .pqc_sk
            .try_sign(message, HYBRID_CONTEXT)
            .map_err(|e| StoreError::Crypto(format!("Falha ao assinar ML-DSA-65: {e}")))?;

        let mut combined = Vec::with_capacity(ed_bytes.len() + pqc_sig.len());
        combined.extend_from_slice(&ed_bytes);
        combined.extend_from_slice(&pqc_sig);

        Ok(HybridSignatureEnvelope {
            signature_scheme: String::from(HYBRID_SIGNATURE_SCHEME),
            ed25519_signature_hex: hex::encode(ed_bytes),
            ml_dsa_65_signature_hex: hex::encode(pqc_sig),
            combined_signature_hex: hex::encode(combined),
        })
    }

    /// Verifies both signatures (Ed25519 + ML-DSA-65) of a hybrid envelope.
    pub fn verify(&self, message: &[u8], envelope: &HybridSignatureEnvelope) -> bool {
        verify_with_public_key(&self.public_key_info(), message, envelope)
    }

    /// Derives a deterministic, zero-PII cryptographic nullifier scoped to `(account_id, action_scope)`,
    /// preventing multiple votes/corroborations/S3* attestations by the same CPF via distinct ephemeral passes.
    pub fn derive_action_nullifier(&self, account_id: &str, action_scope: &str) -> String {
        self.derive_action_nullifier_with_pepper(None, account_id, action_scope)
    }

    pub fn derive_action_nullifier_with_pepper(
        &self,
        pepper: Option<&[u8]>,
        account_id: &str,
        action_scope: &str,
    ) -> String {
        if let Some(p) = pepper.filter(|p| !p.is_empty()) {
            return derive_action_nullifier_with_secret(p, account_id, action_scope);
        }
        let mut ed_bytes = self.ed_sk.to_bytes();
        let mut dev_secret = hmac_sha256(&ed_bytes, b"capiba:dev-only:nullifier-ed-fallback:v1");
        let out = derive_action_nullifier_with_secret(&dev_secret, account_id, action_scope);
        ed_bytes.zeroize();
        dev_secret.zeroize();
        out
    }

    pub fn seal_account_handle_with_pepper(
        &self,
        pepper: Option<&[u8]>,
        account_id: &str,
        territory_id: &str,
        ephemeral_pubkey_hex: &str,
    ) -> String {
        if let Some(p) = pepper.filter(|p| !p.is_empty()) {
            return seal_account_handle_with_secret(
                p,
                account_id,
                territory_id,
                ephemeral_pubkey_hex,
            );
        }
        let mut ed_bytes = self.ed_sk.to_bytes();
        let mut dev_secret = hmac_sha256(&ed_bytes, b"capiba:dev-only:nullifier-ed-fallback:v1");
        let out = seal_account_handle_with_secret(
            &dev_secret,
            account_id,
            territory_id,
            ephemeral_pubkey_hex,
        );
        ed_bytes.zeroize();
        dev_secret.zeroize();
        out
    }

    pub fn unseal_account_handle_with_pepper(
        &self,
        pepper: Option<&[u8]>,
        sealed: &str,
        territory_id: &str,
        ephemeral_pubkey_hex: &str,
    ) -> Option<String> {
        if let Some(p) = pepper.filter(|p| !p.is_empty()) {
            return unseal_account_handle_with_secret(
                p,
                sealed,
                territory_id,
                ephemeral_pubkey_hex,
            );
        }
        let mut ed_bytes = self.ed_sk.to_bytes();
        let mut dev_secret = hmac_sha256(&ed_bytes, b"capiba:dev-only:nullifier-ed-fallback:v1");
        let out = unseal_account_handle_with_secret(
            &dev_secret,
            sealed,
            territory_id,
            ephemeral_pubkey_hex,
        );
        ed_bytes.zeroize();
        dev_secret.zeroize();
        out
    }
}

pub fn derive_action_nullifier_with_secret(
    secret: &[u8],
    account_id: &str,
    action_scope: &str,
) -> String {
    let key = hmac_sha256(secret, b"capiba:action-nullifier-key:v1");
    hex::encode(hmac_sha256(
        &key,
        format!("capiba:nullifier:v1|{account_id}|{action_scope}").as_bytes(),
    ))
}

fn account_handle_keystream(enc_key: &[u8; 32], nonce: &[u8; 16], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut counter: u32 = 0;
    while out.len() < len {
        let mut block_in = Vec::with_capacity(32 + 16 + 4);
        block_in.extend_from_slice(enc_key);
        block_in.extend_from_slice(nonce);
        block_in.extend_from_slice(&counter.to_be_bytes());
        let block = sha256(&block_in);
        let take = (len - out.len()).min(block.len());
        out.extend_from_slice(&block[..take]);
        counter = counter.wrapping_add(1);
    }
    out
}

pub fn seal_account_handle_with_secret(
    secret: &[u8],
    account_id: &str,
    territory_id: &str,
    ephemeral_pubkey_hex: &str,
) -> String {
    let mut nonce = [0u8; 16];
    ArgonOsRng.fill_bytes(&mut nonce);
    let enc_key = hmac_sha256(secret, b"capiba:author-handle-enc:v1");
    let mac_key = hmac_sha256(secret, b"capiba:author-handle-mac:v1");
    let pt = account_id.as_bytes();
    let ks = account_handle_keystream(&enc_key, &nonce, pt.len());
    let ct: Vec<u8> = pt.iter().zip(ks.iter()).map(|(a, b)| a ^ b).collect();

    let clean_ephem = ephemeral_pubkey_hex.trim().to_ascii_lowercase();
    let mut mac_in =
        Vec::with_capacity(4 + territory_id.len() + 1 + clean_ephem.len() + 1 + 16 + ct.len());
    mac_in.extend_from_slice(b"v1|");
    mac_in.extend_from_slice(territory_id.as_bytes());
    mac_in.push(b'|');
    mac_in.extend_from_slice(clean_ephem.as_bytes());
    mac_in.push(b'|');
    mac_in.extend_from_slice(&nonce);
    mac_in.extend_from_slice(&ct);
    let tag = hmac_sha256(&mac_key, &mac_in);

    format!("v1:{}:{}:{}", hex::encode(nonce), hex::encode(ct), hex::encode(tag))
}

pub fn unseal_account_handle_with_secret(
    secret: &[u8],
    sealed: &str,
    territory_id: &str,
    ephemeral_pubkey_hex: &str,
) -> Option<String> {
    let mut parts = sealed.trim().split(':');
    let ver = parts.next()?;
    let nonce_hex = parts.next()?;
    let ct_hex = parts.next()?;
    let tag_hex = parts.next()?;
    if ver != "v1" || parts.next().is_some() {
        return None;
    }
    let nonce: [u8; 16] = hex::decode(nonce_hex).ok()?.try_into().ok()?;
    let ct = hex::decode(ct_hex).ok()?;
    if ct.is_empty() || ct.len() > 256 {
        return None;
    }
    let actual_tag: [u8; 32] = hex::decode(tag_hex).ok()?.try_into().ok()?;

    let mac_key = hmac_sha256(secret, b"capiba:author-handle-mac:v1");
    let clean_ephem = ephemeral_pubkey_hex.trim().to_ascii_lowercase();
    let mut mac_in =
        Vec::with_capacity(4 + territory_id.len() + 1 + clean_ephem.len() + 1 + 16 + ct.len());
    mac_in.extend_from_slice(b"v1|");
    mac_in.extend_from_slice(territory_id.as_bytes());
    mac_in.push(b'|');
    mac_in.extend_from_slice(clean_ephem.as_bytes());
    mac_in.push(b'|');
    mac_in.extend_from_slice(&nonce);
    mac_in.extend_from_slice(&ct);
    let expected_tag = hmac_sha256(&mac_key, &mac_in);

    if !ct_eq(&expected_tag, &actual_tag) {
        return None;
    }

    let enc_key = hmac_sha256(secret, b"capiba:author-handle-enc:v1");
    let ks = account_handle_keystream(&enc_key, &nonce, ct.len());
    let pt: Vec<u8> = ct.iter().zip(ks.iter()).map(|(a, b)| a ^ b).collect();
    String::from_utf8(pt).ok()
}

/// Independent public verification (usable by any external auditor with the public key).
pub fn verify_with_public_key(
    pub_info: &HybridPublicKeyInfo,
    message: &[u8],
    envelope: &HybridSignatureEnvelope,
) -> bool {
    if pub_info.signature_scheme != HYBRID_SIGNATURE_SCHEME
        || envelope.signature_scheme != HYBRID_SIGNATURE_SCHEME
    {
        return false;
    }

    let Ok(ed_pk_vec) = hex::decode(&pub_info.ed25519_public_key_hex) else {
        return false;
    };
    let Ok(ed_pk_arr): Result<[u8; 32], _> = ed_pk_vec.try_into() else {
        return false;
    };
    let Ok(ed_vk) = EdVerifyingKey::from_bytes(&ed_pk_arr) else {
        return false;
    };

    let Ok(ed_sig_vec) = hex::decode(&envelope.ed25519_signature_hex) else {
        return false;
    };
    let Ok(ed_sig_arr): Result<[u8; 64], _> = ed_sig_vec.try_into() else {
        return false;
    };
    let ed_sig = EdSig::from_bytes(&ed_sig_arr);
    if ed_vk.verify_strict(message, &ed_sig).is_err() {
        return false;
    }

    let Ok(pqc_pk_vec) = hex::decode(&pub_info.ml_dsa_65_public_key_hex) else {
        return false;
    };
    let Ok(pqc_pk_arr): Result<[u8; ml_dsa_65::PK_LEN], _> = pqc_pk_vec.try_into() else {
        return false;
    };
    let Ok(pqc_pk) = ml_dsa_65::PublicKey::try_from_bytes(pqc_pk_arr) else {
        return false;
    };

    let Ok(pqc_sig_vec) = hex::decode(&envelope.ml_dsa_65_signature_hex) else {
        return false;
    };
    let Ok(pqc_sig_arr): Result<[u8; ml_dsa_65::SIG_LEN], _> = pqc_sig_vec.try_into() else {
        return false;
    };

    pqc_pk.verify(message, &pqc_sig_arr, HYBRID_CONTEXT)
}

/// Strictly verifies a hex-encoded Ed25519 signature (rejects malleable signatures).
pub fn verify_ed25519_strict_hex(pubkey_hex: &str, message: &[u8], sig_hex: &str) -> bool {
    let Ok(pk_vec) = hex::decode(pubkey_hex.trim()) else {
        return false;
    };
    let Ok(pk_arr): Result<[u8; 32], _> = pk_vec.try_into() else {
        return false;
    };
    let Ok(vk) = EdVerifyingKey::from_bytes(&pk_arr) else {
        return false;
    };

    let Ok(sig_vec) = hex::decode(sig_hex.trim()) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_vec.try_into() else {
        return false;
    };
    let sig = EdSig::from_bytes(&sig_arr);
    vk.verify_strict(message, &sig).is_ok()
}

/// Verifies that `pubkey_hex` encodes a valid 32-byte Ed25519 public key point and `sig_hex`
/// encodes a 64-byte non-malleable Ed25519 signature (`S < L`).
#[must_use]
pub fn is_valid_ed25519_pubkey_and_sig_format(pubkey_hex: &str, sig_hex: &str) -> bool {
    let Ok(pk_vec) = hex::decode(pubkey_hex.trim()) else {
        return false;
    };
    let Ok(pk_arr): Result<[u8; 32], _> = pk_vec.try_into() else {
        return false;
    };
    if EdVerifyingKey::from_bytes(&pk_arr).is_err() {
        return false;
    }

    let Ok(sig_vec) = hex::decode(sig_hex.trim()) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_vec.try_into() else {
        return false;
    };
    // Ed25519 group order L in little-endian bytes
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
        0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
    ];
    let s = &sig_arr[32..64];
    for i in (0..32).rev() {
        if s[i] < L[i] {
            return true;
        }
        if s[i] > L[i] {
            return false;
        }
    }
    false
}

/// Derives a deterministic CPF lookup hash with Argon2id (OWASP m=19456, t=2, p=1)
/// keyed with `pepper`.
pub fn derive_cpf_lookup_argon2id(raw_cpf: &RawCpf, pepper: &str) -> StoreResult<String> {
    let pre_hmac = raw_cpf.to_hmac_hash(pepper);
    let salt_bytes = hmac_sha256(pepper.as_bytes(), b"capiba:cpf-argon2id-salt:v1");
    let params = Params::new(19_456, 2, 1, Some(32))
        .map_err(|e| StoreError::Crypto(format!("Parâmetros Argon2id inválidos: {e}")))?;
    let argon2 = Argon2::new_with_secret(
        pepper.as_bytes(),
        Algorithm::Argon2id,
        Version::V0x13,
        params,
    )
    .map_err(|e| StoreError::Crypto(format!("Falha ao inicializar Argon2id keyed: {e}")))?;

    let mut out = [0u8; 32];
    argon2
        .hash_password_into(pre_hmac.as_str().as_bytes(), &salt_bytes[..16], &mut out)
        .map_err(|e| StoreError::Crypto(format!("Falha Argon2id CPF lookup: {e}")))?;
    Ok(hex::encode(out))
}

/// Consumes a single-use linear capability (`G-Set CRDT`) persisted in `consumed_capabilities`.
///
/// Returns `Ok(true)` when consumed for the first time and `Ok(false)` on replay.
/// Rejects invalid `capability_id_hex` (non-32 bytes) or invalid/expired `expires_at`.
#[cfg(feature = "sqlite")]
pub fn consume_capability(
    conn: &Connection,
    capability_id_hex: &str,
    expires_at: &str,
) -> StoreResult<bool> {
    let decoded = hex::decode(capability_id_hex.trim())
        .map_err(|_| StoreError::BadRequest(String::from("capability_id_hex inválido.")))?;
    let cap_bytes: [u8; 32] = decoded.try_into().map_err(|_| {
        StoreError::BadRequest(String::from(
            "capability_id_hex deve representar exatamente 32 bytes.",
        ))
    })?;
    let canonical_id = hex::encode(cap_bytes);

    let exp_dt = DateTime::parse_from_rfc3339(expires_at.trim()).map_err(|_| {
        StoreError::BadRequest(String::from("expires_at inválido (esperado RFC3339)."))
    })?;
    if exp_dt.with_timezone(&Utc) <= Utc::now() {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Capacidade expirada."),
        });
    }

    let mut set = SpentCapabilities::new();
    let _ = set.consume(cap_bytes);
    let rows = conn.execute(
        "INSERT OR IGNORE INTO consumed_capabilities (capability_id, expires_at) VALUES (?1, ?2)",
        params![canonical_id, expires_at.trim()],
    )?;
    Ok(rows > 0)
}

/// Dummy Argon2id hash (OWASP m=19456, t=2, p=1) for login timing-oracle mitigation.
pub const DUMMY_ARGON2ID_HASH: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$Y2FwaWJhZHVtbXlzYWx0$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// Derives a password hash using **Argon2id** (OWASP memory-hard standard, GPU/quantum-resistant).
pub fn hash_password_argon2id(password: &str) -> StoreResult<String> {
    if password.len() < 6 {
        return Err(StoreError::Auth {
            status: 422,
            message: String::from("A senha deve ter pelo menos 6 caracteres."),
        });
    }
    let salt = SaltString::generate(&mut ArgonOsRng);
    let argon2 = Argon2::default();
    argon2
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| StoreError::Crypto(format!("Falha Argon2id: {e}")))
}

pub fn verify_password_argon2id(password: &str, stored_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(stored_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_ed25519_mldsa65_sign_and_verify() {
        let kp = HybridKeypair::from_seed_material("capiba-test-pqc-seed").expect("keygen");
        let msg = b"checkpoint:merkle:abc123";
        let env = kp.sign(msg).expect("sign");
        assert_eq!(env.signature_scheme, HYBRID_SIGNATURE_SCHEME);
        assert!(kp.verify(msg, &env));
        assert!(!kp.verify(b"checkpoint:merkle:tampered", &env));
    }

    #[test]
    fn argon2id_password_roundtrip() {
        let h = hash_password_argon2id("senha-super-segura").expect("hash");
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password_argon2id("senha-super-segura", &h));
        assert!(!verify_password_argon2id("senha-errada", &h));
        // Dummy hash must parse cleanly as Argon2id PHC
        assert!(PasswordHash::new(DUMMY_ARGON2ID_HASH).is_ok());
        assert!(!verify_password_argon2id("any-password", DUMMY_ARGON2ID_HASH));
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn ed25519_strict_hex_and_argon2id_cpf_lookup_and_capability_replay() {
        use crate::db::{init_schema, open_connection};
        let sk = EdSigningKey::from_bytes(&[7u8; 32]);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        let msg = b"capiba:test:strict";
        let sig_hex = hex::encode(sk.sign(msg).to_bytes());
        assert!(verify_ed25519_strict_hex(&pk_hex, msg, &sig_hex));
        assert!(!verify_ed25519_strict_hex(&pk_hex, b"tampered", &sig_hex));
        assert!(!verify_ed25519_strict_hex("badhex", msg, &sig_hex));

        // Malleable signature (high-order bit flipped on S -> S >= L) must fail verify_strict
        let mut bad_sig = sk.sign(msg).to_bytes();
        bad_sig[63] |= 0x80;
        assert!(!verify_ed25519_strict_hex(&pk_hex, msg, &hex::encode(bad_sig)));

        let cpf1 = RawCpf::parse("529.982.247-25").expect("cpf1");
        let cpf2 = RawCpf::parse("52998224725").expect("cpf2");
        let h1 = derive_cpf_lookup_argon2id(&cpf1, "pepper-a").expect("h1");
        let h2 = derive_cpf_lookup_argon2id(&cpf2, "pepper-a").expect("h2");
        let h3 = derive_cpf_lookup_argon2id(&cpf1, "pepper-b").expect("h3");
        assert_eq!(h1, h2);
        assert_ne!(h1, h3);
        assert_ne!(h1, cpf1.to_hmac_hash("pepper-a").as_str());
        assert!(!h1.contains("52998224725"));

        let conn = open_connection(std::path::Path::new(":memory:")).expect("mem");
        init_schema(&conn).expect("schema");
        let cap_hex = hex::encode([0x42u8; 32]);
        assert!(consume_capability(&conn, &cap_hex, "2099-01-01T00:00:00+00:00").expect("first"));
        assert!(!consume_capability(&conn, &cap_hex, "2099-01-01T00:00:00+00:00").expect("replay"));
        let exp_err = consume_capability(&conn, &hex::encode([0x43u8; 32]), "2020-01-01T00:00:00+00:00")
            .unwrap_err();
        assert!(matches!(exp_err, StoreError::Auth { status: 401, .. }));
    }

    #[test]
    fn sealed_account_handle_roundtrip_unlinkability_and_mac_binding() {
        let kp = HybridKeypair::from_seed_material("seed-handle-test").expect("kp");
        let ephem_a = "11".repeat(32);
        let ephem_b = "22".repeat(32);
        let s1 = kp.seal_account_handle_with_pepper(Some(b"shared-pepper"), "acct-42", "2611606", &ephem_a);
        let s2 = kp.seal_account_handle_with_pepper(Some(b"shared-pepper"), "acct-42", "2611606", &ephem_a);
        assert_ne!(s1, s2, "nonces aleatórios garantem desenlaçabilidade");
        assert_eq!(
            kp.unseal_account_handle_with_pepper(Some(b"shared-pepper"), &s1, "2611606", &ephem_a)
                .as_deref(),
            Some("acct-42")
        );
        assert!(kp.unseal_account_handle_with_pepper(Some(b"shared-pepper"), &s1, "3550308", &ephem_a).is_none());
        assert!(kp.unseal_account_handle_with_pepper(Some(b"shared-pepper"), &s1, "2611606", &ephem_b).is_none());
        assert!(kp.unseal_account_handle_with_pepper(Some(b"wrong-pepper"), &s1, "2611606", &ephem_a).is_none());
    }

    #[test]
    fn verify_with_key_epochs_accepts_registered_epoch_and_rejects_unregistered_keys() {
        let kp1 = HybridKeypair::from_seed_material("epoch-seed-1").expect("kp1");
        let kp2 = HybridKeypair::from_seed_material("epoch-seed-2").expect("kp2");
        let rogue = HybridKeypair::from_seed_material("rogue-unregistered-seed").expect("rogue");

        let msg = b"checkpoint|1|10|root|hash|ts";
        let sig_kp1 = kp1.sign(msg).expect("sig kp1");
        let sig_rogue = rogue.sign(msg).expect("sig rogue");

        let epochs = vec![
            PqcKeyEpoch {
                epoch_id: String::from("epoch-1"),
                valid_from_seq: 1,
                valid_until_seq: Some(15),
                public_key: kp1.public_key_info(),
                rotated_from_fingerprint: None,
                reason: Some(String::from("genesis")),
                registered_at: String::from("2026-01-01T00:00:00Z"),
            },
            PqcKeyEpoch {
                epoch_id: String::from("epoch-2"),
                valid_from_seq: 16,
                valid_until_seq: None,
                public_key: kp2.public_key_info(),
                rotated_from_fingerprint: Some(kp1.public_key_info().key_fingerprint_sha256),
                reason: Some(String::from("planned rotation")),
                registered_at: String::from("2026-06-01T00:00:00Z"),
            },
        ];

        assert!(resolve_pqc_key_for_seq(&epochs, 10) == Some(&kp1.public_key_info()));
        assert!(verify_with_key_epochs(&kp2, &epochs, 10, msg, &sig_kp1));
        assert!(!verify_with_key_epochs(&kp2, &epochs, 20, msg, &sig_kp1));
        assert!(!verify_with_key_epochs(&kp2, &epochs, 10, msg, &sig_rogue));
    }

    #[test]
    fn custody_mac_key_is_decoupled_from_signing_seed_and_coalesces_closed_epochs() {
        let mac_a = derive_custody_mac_key(Some(b"independent-custody-mac-secret"), "seed-v1");
        let mac_b = derive_custody_mac_key(Some(b"independent-custody-mac-secret"), "seed-v2");
        assert_eq!(mac_a, mac_b, "custody MAC must survive PQC signing seed rotation");
        assert_ne!(
            mac_a,
            derive_custody_mac_key(None, "independent-custody-mac-secret"),
            "independent custody MAC domain must differ from dev fallback domain"
        );

        let kp1 = HybridKeypair::from_seed_material("coalesce-seed-1").expect("kp1");
        let kp2 = HybridKeypair::from_seed_material("coalesce-seed-2").expect("kp2");
        let msg = b"checkpoint|1|10|root|hash|ts";
        let sig1 = kp1.sign(msg).expect("sig1");

        // Simulate append-only ledger: epoch 1 opened without valid_until_seq, then closed at 15.
        let epochs = vec![
            PqcKeyEpoch {
                epoch_id: String::from("epoch-1"),
                valid_from_seq: 1,
                valid_until_seq: None,
                public_key: kp1.public_key_info(),
                rotated_from_fingerprint: None,
                reason: Some(String::from("initial")),
                registered_at: String::from("2026-01-01T00:00:00Z"),
            },
            PqcKeyEpoch {
                epoch_id: String::from("epoch-1"),
                valid_from_seq: 1,
                valid_until_seq: Some(15),
                public_key: kp1.public_key_info(),
                rotated_from_fingerprint: None,
                reason: Some(String::from("closed_on_rotation")),
                registered_at: String::from("2026-06-01T00:00:00Z"),
            },
            PqcKeyEpoch {
                epoch_id: String::from("epoch-2"),
                valid_from_seq: 16,
                valid_until_seq: None,
                public_key: kp2.public_key_info(),
                rotated_from_fingerprint: Some(kp1.public_key_info().key_fingerprint_sha256),
                reason: Some(String::from("rotated")),
                registered_at: String::from("2026-06-01T00:00:00Z"),
            },
        ];
        assert!(verify_with_key_epochs(&kp2, &epochs, 10, msg, &sig1));
        assert!(
            !verify_with_key_epochs(&kp2, &epochs, 20, msg, &sig1),
            "closed epoch must not verify signatures at seq > valid_until_seq"
        );
    }
}
