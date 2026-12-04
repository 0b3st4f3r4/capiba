//! Tipos opacos de identidade cidadã (CPF único, CEP, endereço em hash e pseudônimo).
//!
//! `RawCpf` não implementa `Debug`, `Display` nem `Clone`, impedindo vazamento acidental
//! em logs, JSON ou banco de dados.

use alloc::format;
use alloc::string::String;

use crate::sha256::hmac_sha256_hex;

/// Erro de validação de CPF ou CEP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityError {
    InvalidCpfLength,
    RepeatedCpfDigits,
    InvalidCpfCheckDigit,
    InvalidCep,
}

impl IdentityError {
    pub const fn message(&self) -> &'static str {
        match self {
            Self::InvalidCpfLength => "CPF inválido: informe exatamente 11 dígitos.",
            Self::RepeatedCpfDigits => "CPF inválido: sequência repetida não é permitida.",
            Self::InvalidCpfCheckDigit => "CPF inválido: dígito verificador incorreto.",
            Self::InvalidCep => "CEP inválido: informe exatamente 8 dígitos.",
        }
    }
}

/// CPF validado pelos dois dígitos verificadores oficiais (módulo 11).
///
/// Tipo opaco: não implementa `Debug`, `Display` nem `Clone`.
pub struct RawCpf {
    digits: [u8; 11],
}

impl RawCpf {
    /// Valida e constrói um `RawCpf` a partir de texto com ou sem pontuação.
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

        // 1º dígito verificador (módulo 11)
        let mut sum1: u32 = 0;
        for (i, &d) in digits[..9].iter().enumerate() {
            sum1 += u32::from(d) * (10 - i as u32);
        }
        let rem1 = (sum1 * 10) % 11;
        let dv1 = if rem1 == 10 { 0 } else { rem1 as u8 };
        if dv1 != digits[9] {
            return Err(IdentityError::InvalidCpfCheckDigit);
        }

        // 2º dígito verificador (módulo 11)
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

    /// Deriva o `CpfHash` único via HMAC-SHA256 — único identificador persistido no banco.
    pub fn to_hmac_hash(&self, secret_salt: &str) -> CpfHash {
        let mut msg = [0u8; 15];
        msg[..4].copy_from_slice(b"cpf:");
        for (i, &d) in self.digits.iter().enumerate() {
            msg[4 + i] = b'0' + d;
        }
        CpfHash(hmac_sha256_hex(secret_salt.as_bytes(), &msg))
    }

    /// Retorna apenas os dois dígitos verificadores mascarados (`***.***.***-XX`).
    pub fn to_masked(&self) -> MaskedCpf {
        MaskedCpf(format!("***.***.***-{}{}", self.digits[9], self.digits[10]))
    }
}

/// Digest HMAC-SHA256 do CPF (seguro para persistência e índice `UNIQUE`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpfHash(String);

impl CpfHash {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Representação mascarada segura para o titular reconhecer sua conta (`***.***.***-XX`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskedCpf(String);

impl MaskedCpf {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Normaliza texto português para ASCII minúsculo sem acentos e espaços colapsados.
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

/// Normaliza CEP brasileiro para `XXXXX-XXX`.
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

/// Calcula HMAC-SHA256 do logradouro/CEP para nunca guardar endereço completo em claro (LGPD).
pub fn hash_address(cep: &str, street: &str, neighborhood: &str, secret_salt: &str) -> String {
    let canonical = format!(
        "addr:{}|{}|{}",
        cep,
        normalize_pt_ascii(street),
        normalize_pt_ascii(neighborhood)
    );
    hmac_sha256_hex(secret_salt.as_bytes(), canonical.as_bytes())
}

/// Pseudonimização HMAC-SHA256 escopada ao território (usada no `audit_ledger` e corroborações).
pub fn pseudonymize_actor(raw_actor_id: &str, territory_id: &str, secret_salt: &str) -> String {
    let msg = format!("{territory_id}:{raw_actor_id}");
    hmac_sha256_hex(secret_salt.as_bytes(), msg.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_and_invalid_cpfs() {
        let cpf = RawCpf::parse("529.982.247-25").expect("CPF oficial válido");
        assert_eq!(cpf.to_masked().as_str(), "***.***.***-25");
        let h1 = cpf.to_hmac_hash("salt-a");
        let h2 = RawCpf::parse("52998224725")
            .expect("mesmo CPF sem pontuação")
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
        assert_eq!(normalize_cep("50740000").expect("CEP válido"), "50740-000");
        assert_eq!(normalize_cep("123").err(), Some(IdentityError::InvalidCep));
    }
}
