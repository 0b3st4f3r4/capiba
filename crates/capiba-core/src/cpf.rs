//! Opaque citizen-identity types (unique CPF, CEP, hashed address, and pseudonym).
//!
//! `RawCpf` does not implement `Debug`, `Display`, or `Clone`, preventing accidental leaks
//! into logs, JSON, or the database.

use alloc::format;
use alloc::string::String;

use crate::sha256::hmac_sha256_hex;

/// CPF or CEP validation error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityError {
    InvalidCpfLength,
    RepeatedCpfDigits,
    InvalidCpfCheckDigit,
    InvalidCep,
    InvalidEmail,
}

impl IdentityError {
    pub const fn message(&self) -> &'static str {
        match self {
            Self::InvalidCpfLength => "CPF inválido: informe exatamente 11 dígitos.",
            Self::RepeatedCpfDigits => "CPF inválido: sequência repetida não é permitida.",
            Self::InvalidCpfCheckDigit => "CPF inválido: dígito verificador incorreto.",
            Self::InvalidCep => "CEP inválido: informe exatamente 8 dígitos.",
            Self::InvalidEmail => "E-mail inválido: informe um endereço no formato nome@dominio.com.",
        }
    }
}

/// CPF validated by the two official modulo-11 check digits.
///
/// Opaque type: does not implement `Debug`, `Display`, or `Clone`.
pub struct RawCpf {
    digits: [u8; 11],
}

impl RawCpf {
    /// Validates and constructs a `RawCpf` from formatted or unformatted input text.
    pub fn parse(raw: &str) -> Result<Self, IdentityError> {
        let mut digits = [0u8; 11];
        let mut count = 0usize;
        for b in raw.bytes() {
            if b.is_ascii_digit() {
                if count >= 11 {
                    return Err(IdentityError::InvalidCpfLength);
                }
                digits[count] = b - b'0';
                count += 1;
            }
        }
        if count != 11 {
            return Err(IdentityError::InvalidCpfLength);
        }
        if digits.iter().all(|&d| d == digits[0]) {
            return Err(IdentityError::RepeatedCpfDigits);
        }

        // 1st check digit (modulo 11)
        let mut sum1: u32 = 0;
        for (i, &d) in digits[..9].iter().enumerate() {
            sum1 += u32::from(d) * (10 - i as u32);
        }
        let rem1 = (sum1 * 10) % 11;
        let dv1 = if rem1 == 10 { 0 } else { rem1 as u8 };
        if dv1 != digits[9] {
            return Err(IdentityError::InvalidCpfCheckDigit);
        }

        // 2nd check digit (modulo 11)
        let mut sum2: u32 = 0;
        for (i, &d) in digits[..10].iter().enumerate() {
            sum2 += u32::from(d) * (11 - i as u32);
        }
        let rem2 = (sum2 * 10) % 11;
        let dv2 = if rem2 == 10 { 0 } else { rem2 as u8 };
        if dv2 != digits[10] {
            return Err(IdentityError::InvalidCpfCheckDigit);
        }

        Ok(Self { digits })
    }

    /// Derives the unique `CpfHash` via HMAC-SHA256 — the only identifier persisted in the database.
    pub fn to_hmac_hash(&self, secret_salt: &str) -> CpfHash {
        let mut msg = [0u8; 15];
        msg[..4].copy_from_slice(b"cpf:");
        for (i, &d) in self.digits.iter().enumerate() {
            msg[4 + i] = b'0' + d;
        }
        CpfHash(hmac_sha256_hex(secret_salt.as_bytes(), &msg))
    }

    /// Returns only the two trailing check digits masked (`***.***.***-XX`).
    pub fn to_masked(&self) -> MaskedCpf {
        MaskedCpf(format!("***.***.***-{}{}", self.digits[9], self.digits[10]))
    }
}

/// HMAC-SHA256 digest of a CPF (safe for persistence and `UNIQUE` indexing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpfHash(String);

impl CpfHash {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Safe masked representation for the holder to recognize their account (`***.***.***-XX`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskedCpf(String);

impl MaskedCpf {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Normalizes Portuguese text to lowercase ASCII without diacritics and with collapsed spaces.
pub fn normalize_pt_ascii(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_space = true;
    for ch in input.chars() {
        let mapped = match ch {
            'a'..='z' | '0'..='9' => Some(ch),
            'A'..='Z' => Some(ch.to_ascii_lowercase()),
            'á' | 'à' | 'â' | 'ã' | 'ä' | 'Á' | 'À' | 'Â' | 'Ã' | 'Ä' => Some('a'),
            'é' | 'è' | 'ê' | 'ë' | 'É' | 'È' | 'Ê' | 'Ë' => Some('e'),
            'í' | 'ì' | 'î' | 'ï' | 'Í' | 'Ì' | 'Î' | 'Ï' => Some('i'),
            'ó' | 'ò' | 'ô' | 'õ' | 'ö' | 'Ó' | 'Ò' | 'Ô' | 'Õ' | 'Ö' => Some('o'),
            'ú' | 'ù' | 'û' | 'ü' | 'Ú' | 'Ù' | 'Û' | 'Ü' => Some('u'),
            'ç' | 'Ç' => Some('c'),
            'ñ' | 'Ñ' => Some('n'),
            '-' => Some('-'),
            c if c.is_whitespace() => Some(' '),
            _ => None,
        };
        if let Some(c) = mapped {
            if c == ' ' {
                if !prev_space {
                    out.push(' ');
                    prev_space = true;
                }
            } else {
                out.push(c);
                prev_space = false;
            }
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Normalizes a Brazilian CEP postal code to `XXXXX-XXX`.
pub fn normalize_cep(raw: &str) -> Result<String, IdentityError> {
    let mut digits = String::with_capacity(8);
    for ch in raw.chars() {
        if ch.is_ascii_digit() {
            digits.push(ch);
        }
    }
    if digits.len() != 8 {
        return Err(IdentityError::InvalidCep);
    }
    Ok(format!("{}-{}", &digits[..5], &digits[5..]))
}

/// Computes HMAC-SHA256 of street/CEP so full plaintext addresses are never stored (LGPD).
pub fn hash_address(cep: &str, street: &str, neighborhood: &str, secret_salt: &str) -> String {
    let canonical = format!(
        "addr:{}|{}|{}",
        cep,
        normalize_pt_ascii(street),
        normalize_pt_ascii(neighborhood)
    );
    hmac_sha256_hex(secret_salt.as_bytes(), canonical.as_bytes())
}

/// Territory-scoped HMAC-SHA256 pseudonymization (used in `audit_ledger` and corroborations).
pub fn pseudonymize_actor(raw_actor_id: &str, territory_id: &str, secret_salt: &str) -> String {
    let msg = format!("{territory_id}:{raw_actor_id}");
    hmac_sha256_hex(secret_salt.as_bytes(), msg.as_bytes())
}

/// Normalizes (trim + lowercase ASCII) and validates an e-mail address (`#![no_std]`).
pub fn normalize_and_validate_email(raw: &str) -> Result<String, IdentityError> {
    let trimmed = raw.trim();
    if !(5..=254).contains(&trimmed.len()) {
        return Err(IdentityError::InvalidEmail);
    }
    if trimmed.bytes().any(|b| b.is_ascii_whitespace() || !(0x21..=0x7E).contains(&b)) {
        return Err(IdentityError::InvalidEmail);
    }

    let normalized = trimmed.to_ascii_lowercase();
    let (local, domain) = normalized
        .split_once('@')
        .ok_or(IdentityError::InvalidEmail)?;
    if domain.contains('@') {
        return Err(IdentityError::InvalidEmail);
    }

    if !(1..=64).contains(&local.len())
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-'))
    {
        return Err(IdentityError::InvalidEmail);
    }

    if !(3..=253).contains(&domain.len()) || !domain.contains('.') {
        return Err(IdentityError::InvalidEmail);
    }

    let mut labels = domain.split('.');
    let mut last_label = "";
    for label in &mut labels {
        if !(1..=63).contains(&label.len())
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(IdentityError::InvalidEmail);
        }
        last_label = label;
    }

    if last_label.len() < 2 || !last_label.bytes().all(|b| b.is_ascii_lowercase()) {
        return Err(IdentityError::InvalidEmail);
    }

    Ok(normalized)
}

/// Computes HMAC-SHA256 of the normalized e-mail for indexed lookup and uniqueness without plaintext exposure.
pub fn hash_email(normalized_email: &str, secret_salt: &str) -> String {
    let msg = format!("email:{normalized_email}");
    hmac_sha256_hex(secret_salt.as_bytes(), msg.as_bytes())
}

/// Masks an e-mail address for safe display (e.g., `maria@capiba.org` -> `ma***@capiba.org`).
pub fn mask_email(normalized_email: &str) -> String {
    let Some((local, domain)) = normalized_email.split_once('@') else {
        return String::from("***");
    };
    let prefix_len = if local.len() <= 2 { 1 } else { 2 };
    let prefix = &local[..prefix_len];
    format!("{prefix}***@{domain}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_and_invalid_cpfs() {
        let cpf = RawCpf::parse("529.982.247-25").expect("valid official CPF");
        assert_eq!(cpf.to_masked().as_str(), "***.***.***-25");
        let h1 = cpf.to_hmac_hash("salt-a");
        let h2 = RawCpf::parse("52998224725")
            .expect("same CPF without punctuation")
            .to_hmac_hash("salt-a");
        assert_eq!(h1, h2);
        assert!(!h1.as_str().contains("52998224725"));

        assert_eq!(RawCpf::parse("111.111.111-11").err(), Some(IdentityError::RepeatedCpfDigits));
        assert_eq!(RawCpf::parse("529.982.247-26").err(), Some(IdentityError::InvalidCpfCheckDigit));
        assert_eq!(RawCpf::parse("12345").err(), Some(IdentityError::InvalidCpfLength));
    }

    #[test]
    fn pt_ascii_normalization_and_cep() {
        assert_eq!(normalize_pt_ascii("  Várzea  —  São José  "), "varzea sao jose");
        assert_eq!(normalize_cep("50740000").expect("valid CEP"), "50740-000");
        assert_eq!(normalize_cep("123").err(), Some(IdentityError::InvalidCep));
    }

    #[test]
    fn email_validation_hashing_and_masking() {
        let norm = normalize_and_validate_email("  Maria.Silva+01@Capiba.ORG  ").expect("valid email");
        assert_eq!(norm, "maria.silva+01@capiba.org");
        assert_eq!(mask_email(&norm), "ma***@capiba.org");
        assert_eq!(mask_email("ab@x.br"), "a***@x.br");

        let h1 = hash_email(&norm, "salt-x");
        let h2 = hash_email("maria.silva+01@capiba.org", "salt-x");
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);

        for bad in [
            "",
            "missing-at.com",
            "a@b",
            "@capiba.org",
            "user@.capiba.org",
            "user@capiba..org",
            "user@-capiba.org",
            "user@capiba.1",
            "user name@capiba.org",
            "a..b@capiba.org",
            "a@b@capiba.org",
        ] {
            assert_eq!(normalize_and_validate_email(bad).err(), Some(IdentityError::InvalidEmail), "should fail: {bad}");
        }
    }
}
