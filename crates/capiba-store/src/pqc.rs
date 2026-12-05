//! Criptografia de borda cripto-ágil: Argon2id + Assinatura Híbrida Pós-Quântica (`ed25519+ml-dsa-65`).
//!
//! A assinatura híbrida combina:
//! - Clássico: **Ed25519** (`ed25519-dalek`)
//! - Pós-quântico NIST **FIPS 204 ML-DSA-65** (`fips204`)
//!
//! A verificação exige que **ambas** as assinaturas sejam válidas, protegendo tanto contra
//! computadores quânticos (algoritmo de Shor) quanto contra eventual quebra futura de reticulados.

use argon2::password_hash::rand_core::{OsRng as ArgonOsRng, RngCore};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use capiba_core::civic_stoch::SpentCapabilities;
use capiba_core::cpf::RawCpf;
use capiba_core::sha256::{hmac_sha256, sha256};
use chrono::{DateTime, Utc};
use ed25519_dalek::{
    Signature as EdSig, Signer as EdSigner, SigningKey as EdSigningKey,
    VerifyingKey as EdVerifyingKey,
};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as PqcSigner, Verifier as PqcVerifier};
use rusqlite::{Connection, params};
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

    /// Deriva um nulificador criptográfico determinístico e sem PII escopado a `(account_id, action_scope)`,
    /// impedindo múltiplos votos/corroborações/atestações S3* por um mesmo CPF via passes efêmeros distintos.
    pub fn derive_action_nullifier(&self, account_id: &str, action_scope: &str) -> String {
        derive_action_nullifier_with_secret(&self.ed_sk.to_bytes(), account_id, action_scope)
    }

    pub fn derive_action_nullifier_with_pepper(
        &self,
        pepper: Option<&[u8]>,
        account_id: &str,
        action_scope: &str,
    ) -> String {
        let ed_bytes = self.ed_sk.to_bytes();
        let secret = pepper.filter(|p| !p.is_empty()).unwrap_or(&ed_bytes);
        derive_action_nullifier_with_secret(secret, account_id, action_scope)
    }

    pub fn seal_account_handle_with_pepper(
        &self,
        pepper: Option<&[u8]>,
        account_id: &str,
        territory_id: &str,
        ephemeral_pubkey_hex: &str,
    ) -> String {
        let ed_bytes = self.ed_sk.to_bytes();
        let secret = pepper.filter(|p| !p.is_empty()).unwrap_or(&ed_bytes);
        seal_account_handle_with_secret(secret, account_id, territory_id, ephemeral_pubkey_hex)
    }

    pub fn unseal_account_handle_with_pepper(
        &self,
        pepper: Option<&[u8]>,
        sealed: &str,
        territory_id: &str,
        ephemeral_pubkey_hex: &str,
    ) -> Option<String> {
        let ed_bytes = self.ed_sk.to_bytes();
        let secret = pepper.filter(|p| !p.is_empty()).unwrap_or(&ed_bytes);
        unseal_account_handle_with_secret(secret, sealed, territory_id, ephemeral_pubkey_hex)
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

    let diff = expected_tag
        .iter()
        .zip(actual_tag.iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b));
    if diff != 0 {
        return None;
    }

    let enc_key = hmac_sha256(secret, b"capiba:author-handle-enc:v1");
    let ks = account_handle_keystream(&enc_key, &nonce, ct.len());
    let pt: Vec<u8> = ct.iter().zip(ks.iter()).map(|(a, b)| a ^ b).collect();
    String::from_utf8(pt).ok()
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

/// Verifica estritamente uma assinatura Ed25519 codificada em hex (rejeita assinaturas maleáveis).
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

/// Deriva hash de busca determinístico do CPF com Argon2id (OWASP m=19456, t=2, p=1)
/// chaveado com `pepper`.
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

/// Consome uma capacidade linear de uso único (`G-Set CRDT`) persistida em `consumed_capabilities`.
///
/// Retorna `Ok(true)` quando consumida pela primeira vez e `Ok(false)` em replay.
/// Rejeita `capability_id_hex` inválido (não-32 bytes) ou `expires_at` inválido/expirado.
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

/// Hash Argon2id fictício (OWASP m=19456, t=2, p=1) para mitigação de timing oracle no login.
pub const DUMMY_ARGON2ID_HASH: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$Y2FwaWJhZHVtbXlzYWx0$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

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
        // Dummy hash must parse cleanly as Argon2id PHC
        assert!(PasswordHash::new(DUMMY_ARGON2ID_HASH).is_ok());
        assert!(!verify_password_argon2id("any-password", DUMMY_ARGON2ID_HASH));
    }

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
}
