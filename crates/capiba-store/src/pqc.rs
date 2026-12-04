//! Criptografia de borda cripto-ágil: Argon2id + Assinatura Híbrida Pós-Quântica (`ed25519+ml-dsa-65`).
//!
//! A assinatura híbrida combina:
//! - Clássico: **Ed25519** (`ed25519-dalek`)
//! - Pós-quântico NIST **FIPS 204 ML-DSA-65** (`fips204`)
//!
//! A verificação exige que **ambas** as assinaturas sejam válidas, protegendo tanto contra
//! computadores quânticos (algoritmo de Shor) quanto contra eventual quebra futura de reticulados.

use argon2::password_hash::rand_core::OsRng as ArgonOsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use capiba_core::sha256::{hmac_sha256, sha256};
use ed25519_dalek::{Signature as EdSig, Signer as EdSigner, SigningKey as EdSigningKey, Verifier as EdVerifier, VerifyingKey as EdVerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as PqcSigner, Verifier as PqcVerifier};
use serde::{Deserialize, Serialize};

use crate::error::{StoreError, StoreResult};

pub const HYBRID_SIGNATURE_SCHEME: &str = "ed25519+ml-dsa-65";
const HYBRID_CONTEXT: &[u8] = b"capiba-pqc-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridPublicKeyInfo {
    pub signature_scheme: String,
    pub ed25519_public_key_hex: String,
    pub ml_dsa_65_public_key_hex: String,
    pub key_fingerprint_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridSignatureEnvelope {
    pub signature_scheme: String,
    pub ed25519_signature_hex: String,
    pub ml_dsa_65_signature_hex: String,
    pub combined_signature_hex: String,
}

/// Par de chaves híbrido (`Ed25519` + `ML-DSA-65` FIPS 204) mantido apenas em memória no servidor.
pub struct HybridKeypair {
    ed_sk: EdSigningKey,
    pqc_pk: ml_dsa_65::PublicKey,
    pqc_sk: ml_dsa_65::PrivateKey,
}

impl HybridKeypair {
    /// Deriva deterministicamente o par híbrido a partir de uma seed secreta (ex.: `CAPIBA_SIGNING_SEED`),
    /// garantindo chaves estáveis entre reinicializações quando configurada.
    pub fn from_seed_material(seed_material: &str) -> StoreResult<Self> {
        let ed_seed = hmac_sha256(seed_material.as_bytes(), b"capiba:ed25519:v1");
        let pqc_xi = hmac_sha256(seed_material.as_bytes(), b"capiba:ml-dsa-65:v1");

        let ed_sk = EdSigningKey::from_bytes(&ed_seed);
        let (pqc_pk, pqc_sk) = ml_dsa_65::KG::keygen_from_seed(&pqc_xi);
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

    /// Assina `message` com Ed25519 **e** ML-DSA-65 (FIPS 204).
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

    /// Verifica ambas as assinaturas (Ed25519 + ML-DSA-65) de um envelope híbrido.
    pub fn verify(&self, message: &[u8], envelope: &HybridSignatureEnvelope) -> bool {
        verify_with_public_key(&self.public_key_info(), message, envelope)
    }
}

/// Verificação pública independente (pode ser usada por qualquer auditor externo com a chave pública).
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
    if ed_vk.verify(message, &ed_sig).is_err() {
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

/// Deriva hash de senha usando **Argon2id** (padrão OWASP memória-duro, resistente a GPU/quânticos).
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
    }
}
