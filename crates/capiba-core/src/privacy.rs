//! Guardrail determinístico de privacidade (ECA e LGPD) sem dependências externas.
//!
//! [`SanitizedSummary`] não tem construtor público: qualquer relato só pode ser gravado
//! após aprovação explícita em [`sanitize_signal_text`].

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::cpf::normalize_pt_ascii;

pub const OFFICIAL_REDIRECT_MESSAGE: &str = "O Capiba não armazena denúncias individuais envolvendo crianças ou adolescentes para garantir sigilo absoluto (ECA/LGPD). Em caso de violação ou risco imediato, acione o Disque 100 (Direitos Humanos), a Polícia Militar (190) ou o atendimento sigiloso do Conselho Tutelar do seu município.";

/// Política explícita de retenção mínima / expiração de capacidades anti-replay e rate-limit (`DEC-048`).
pub const CAPABILITY_RETENTION_HOURS: u64 = 24;
pub const MEDIATED_RATE_LIMIT_WINDOW_HOURS: u64 = 1;
pub const AUDIT_RETENTION_POLICY_LABEL: &str = "zero_pii_immutable_custody_v1";

const INDIVIDUAL_VIOLATION_TERMS: &[&str] = &[
    "abuso sexual",
    "abuso infantil",
    "estupro",
    "espancamento",
    "espancando crianca",
    "espancando menor",
    "agredindo crianca",
    "agredindo menor",
    "maus-tratos",
    "maus tratos",
    "agressao fisica",
    "violencia domestica",
    "violencia sexual",
    "crianca abandonada",
    "abandono de menor",
    "abandono de incapaz",
    "menor agredido",
    "filho apanhando",
    "filha apanhando",
    "exploracao sexual",
    "trabalho infantil",
    "pornografia infantil",
    "pedofilia",
    "ato infracional",
    "carcere privado",
];

/// Texto coletivo/estrutural comprovadamente livre de PII e indícios de caso individual infantil.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedSummary {
    text: String,
}

impl SanitizedSummary {
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

/// Motivos detalhados do bloqueio ECA/LGPD.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacyViolation {
    pub reasons: Vec<String>,
    pub requires_official_redirect: bool,
    pub guidance: Option<&'static str>,
}

impl PrivacyViolation {
    pub fn detail(&self) -> String {
        if self.reasons.is_empty() {
            String::from("Conteúdo bloqueado pelo guardrail de privacidade.")
        } else {
            self.reasons.join("; ")
        }
    }
}

fn contains_cpf_pattern(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            let mut digit_cnt = 0;
            let mut j = i;
            while j < bytes.len() {
                let b = bytes[j];
                if b.is_ascii_digit() {
                    digit_cnt += 1;
                    j += 1;
                } else if (b == b'.' || b == b'-') && digit_cnt > 0 && digit_cnt < 11 {
                    j += 1;
                } else {
                    break;
                }
            }
            let prev_ok = start == 0 || !bytes[start - 1].is_ascii_digit();
            let next_ok = j == bytes.len() || !bytes[j].is_ascii_digit();
            if digit_cnt == 11 && prev_ok && next_ok {
                return true;
            }
            i = j;
        } else {
            i += 1;
        }
    }
    false
}

fn contains_email_pattern(text: &str) -> bool {
    for token in text.split_whitespace() {
        let trimmed = token.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '@' && c != '.');
        if let Some((local, domain)) = trimmed.split_once('@')
            && !local.is_empty()
            && domain.contains('.')
            && !domain.starts_with('.')
            && !domain.ends_with('.')
        {
            let parts: Vec<&str> = domain.split('.').collect();
            if parts.last().is_some_and(|tld| tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic())) {
                return true;
            }
        }
    }
    false
}

fn contains_phone_pattern(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() || bytes[i] == b'(' || bytes[i] == b'+' {
            let mut digit_cnt = 0;
            let mut has_sep = false;
            let mut j = i;
            while j < bytes.len() {
                let b = bytes[j];
                if b.is_ascii_digit() {
                    digit_cnt += 1;
                    j += 1;
                } else if matches!(b, b'(' | b')' | b'-' | b' ' | b'+') && j > i {
                    if matches!(b, b'(' | b')' | b'-' | b'+') {
                        has_sep = true;
                    }
                    j += 1;
                } else {
                    break;
                }
            }
            // Telefone brasileiro: 8-9 dígitos com separador ou 10-13 dígitos com DDD/+55
            if (digit_cnt == 8 || digit_cnt == 9) && has_sep {
                return true;
            }
            if (10..=13).contains(&digit_cnt) && (has_sep || digit_cnt != 11) {
                return true;
            }
            i = j.max(i + 1);
        } else {
            i += 1;
        }
    }
    false
}

fn is_doc_label(label: &str) -> bool {
    matches!(
        label,
        "rg" | "nis"
            | "cns"
            | "cpf"
            | "pis"
            | "pasep"
            | "cnh"
            | "certidao"
            | "prontuario"
            | "boletim"
    )
}

fn contains_labeled_doc(raw_lower: &str, normalized: &str) -> bool {
    for word in raw_lower.split_whitespace() {
        for sep in [':', '=', '#'] {
            if let Some((raw_lbl, val)) = word.split_once(sep) {
                let lbl = raw_lbl.trim_matches(|c: char| !c.is_ascii_alphanumeric());
                if is_doc_label(lbl) && val.bytes().filter(|b| b.is_ascii_digit()).count() >= 5 {
                    return true;
                }
            }
        }
    }
    let words: Vec<&str> = normalized.split_whitespace().collect();
    for win in words.windows(2) {
        let label = win[0].trim_end_matches([':', '#', '-', '=']);
        if is_doc_label(label) {
            let digits = win[1].bytes().filter(|b| b.is_ascii_digit()).count();
            if digits >= 5 {
                return true;
            }
        }
    }
    for win in words.windows(4) {
        if win[0] == "titulo"
            && win[1] == "de"
            && win[2] == "eleitor"
            && win[3].bytes().filter(|b| b.is_ascii_digit()).count() >= 5
        {
            return true;
        }
        if win[0] == "certidao"
            && win[1] == "de"
            && win[2] == "nascimento"
            && win[3].bytes().filter(|b| b.is_ascii_digit()).count() >= 5
        {
            return true;
        }
    }
    false
}

fn contains_birth_date_context(raw_lower: &str, normalized: &str) -> bool {
    let has_birth_kw = normalized.contains("data de nascimento")
        || normalized.contains("nascido em")
        || normalized.contains("nascida em");
    if !has_birth_kw {
        return false;
    }
    for token in raw_lower.split_whitespace() {
        let clean = token.trim_matches(|c: char| !c.is_ascii_digit() && c != '/' && c != '-');
        let sep = if clean.contains('/') {
            '/'
        } else if clean.contains('-') {
            '-'
        } else {
            continue;
        };
        let parts: Vec<&str> = clean.split(sep).collect();
        if parts.len() == 3
            && (1..=2).contains(&parts[0].len())
            && (1..=2).contains(&parts[1].len())
            && parts[2].len() == 4
            && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        {
            return true;
        }
    }
    false
}

fn contains_pix_or_bank_pattern(raw_lower: &str, normalized: &str) -> bool {
    if normalized.contains("chave pix") || raw_lower.contains("pix:") {
        let after_pix = raw_lower.split("pix").nth(1).unwrap_or("");
        if after_pix.contains('@') || after_pix.bytes().filter(|b| b.is_ascii_digit()).count() >= 8 {
            return true;
        }
    }
    if normalized.contains("agencia") && normalized.contains("conta") {
        let digit_groups = normalized
            .split_whitespace()
            .filter(|w| w.bytes().filter(|b| b.is_ascii_digit()).count() >= 4)
            .count();
        if digit_groups >= 2 {
            return true;
        }
    }
    false
}

/// Valida um prompt de IA sem exigir tamanho mínimo de relato coletivo, bloqueando PII e casos
/// individuais contra crianças/adolescentes antes de qualquer envio a provedor externo.
pub fn sanitize_prompt_text(raw: &str) -> Result<(), PrivacyViolation> {
    let cleaned = raw.trim();
    let mut reasons = Vec::new();
    let mut requires_redirect = false;

    if cleaned.is_empty() {
        reasons.push(String::from("Digite uma pergunta para consultar a IA."));
    }
    if contains_cpf_pattern(cleaned) {
        reasons.push(String::from(
            "Detectado padrão de CPF: remova documentos pessoais antes de consultar a IA.",
        ));
    }
    if contains_email_pattern(cleaned) {
        reasons.push(String::from(
            "Detectado endereço de e-mail pessoal: remova dados de contato.",
        ));
    }
    if contains_phone_pattern(cleaned) {
        reasons.push(String::from(
            "Detectado número de telefone: remova dados pessoais de contato.",
        ));
    }

    let raw_lower = cleaned.to_ascii_lowercase();
    let normalized = normalize_pt_ascii(cleaned);
    if contains_labeled_doc(&raw_lower, &normalized) {
        reasons.push(String::from(
            "Detectada referência a documento pessoal (RG/NIS/CNS/CPF/PIS/CNH).",
        ));
    }
    if contains_birth_date_context(&raw_lower, &normalized) {
        reasons.push(String::from(
            "Detectada data de nascimento pessoal: remova dados identificáveis antes de consultar a IA.",
        ));
    }
    if contains_pix_or_bank_pattern(&raw_lower, &normalized) {
        reasons.push(String::from(
            "Detectado dado bancário ou chave PIX pessoal: remova dados financeiros individuais.",
        ));
    }

    for &term in INDIVIDUAL_VIOLATION_TERMS {
        if normalized.contains(term) {
            requires_redirect = true;
            reasons.push(format!(
                "Detectado indício de violação individual ('{term}'): acione os canais sigilosos oficiais."
            ));
            break;
        }
    }

    if !reasons.is_empty() {
        return Err(PrivacyViolation {
            reasons,
            requires_official_redirect: requires_redirect,
            guidance: if requires_redirect {
                Some(OFFICIAL_REDIRECT_MESSAGE)
            } else {
                None
            },
        });
    }

    Ok(())
}

/// Valida um relato coletivo de forma determinística antes de qualquer persistência.
pub fn sanitize_signal_text(raw: &str) -> Result<SanitizedSummary, PrivacyViolation> {
    let cleaned = raw.trim();
    let mut reasons = Vec::new();
    let mut requires_redirect = false;

    if cleaned.chars().count() < 10 {
        reasons.push(String::from(
            "Relato muito curto: descreva o problema coletivo ou de serviço.",
        ));
    }
    if contains_cpf_pattern(cleaned) {
        reasons.push(String::from(
            "Detectado padrão de CPF: remova documentos pessoais.",
        ));
    }
    if contains_email_pattern(cleaned) {
        reasons.push(String::from(
            "Detectado endereço de e-mail pessoal: remova dados de contato.",
        ));
    }
    if contains_phone_pattern(cleaned) {
        reasons.push(String::from(
            "Detectado número de telefone: remova dados pessoais de contato.",
        ));
    }

    let raw_lower = cleaned.to_ascii_lowercase();
    let normalized = normalize_pt_ascii(cleaned);
    if contains_labeled_doc(&raw_lower, &normalized) {
        reasons.push(String::from(
            "Detectada referência a documento pessoal (RG/NIS/CNS/CPF/PIS/CNH).",
        ));
    }
    if contains_birth_date_context(&raw_lower, &normalized) {
        reasons.push(String::from(
            "Detectada data de nascimento pessoal: remova dados identificáveis.",
        ));
    }
    if contains_pix_or_bank_pattern(&raw_lower, &normalized) {
        reasons.push(String::from(
            "Detectado dado bancário ou chave PIX pessoal: remova dados financeiros individuais.",
        ));
    }

    for &term in INDIVIDUAL_VIOLATION_TERMS {
        if normalized.contains(term) {
            requires_redirect = true;
            reasons.push(format!(
                "Detectado indício de violação individual ('{term}'): use os canais sigilosos oficiais."
            ));
            break;
        }
    }

    if !reasons.is_empty() {
        return Err(PrivacyViolation {
            reasons,
            requires_official_redirect: requires_redirect,
            guidance: if requires_redirect {
                Some(OFFICIAL_REDIRECT_MESSAGE)
            } else {
                None
            },
        });
    }

    Ok(SanitizedSummary {
        text: String::from(cleaned),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_pii_and_redirects_eca_individual_cases() {
        let cpf_err = sanitize_signal_text("Falta vaga na creche, meu CPF é 123.456.789-00.")
            .expect_err("deve bloquear CPF");
        assert!(!cpf_err.requires_official_redirect);

        assert!(sanitize_signal_text("Contato em maria@exemplo.com.br sobre fila.").is_err());
        assert!(sanitize_signal_text("Ligar no (81) 99999-8888 sobre o posto.").is_err());

        let eca_err = sanitize_signal_text("Suspeita de maus-tratos contra criança na rua.")
            .expect_err("deve bloquear caso individual infantil");
        assert!(eca_err.requires_official_redirect);
        assert!(eca_err.guidance.expect("guidance").contains("Disque 100"));

        let ok = sanitize_signal_text("Falta água e merenda na creche municipal da Várzea há 5 dias.")
            .expect("relato coletivo válido");
        assert!(ok.as_str().contains("creche municipal"));
    }

    #[test]
    fn prompt_filter_allows_short_queries_and_blocks_pii_or_eca() {
        assert!(sanitize_prompt_text("IDEB?").is_ok());
        let cpf_err = sanitize_prompt_text("Qual o CPF 123.456.789-00?").unwrap_err();
        assert!(!cpf_err.requires_official_redirect);
        let eca_err =
            sanitize_prompt_text("Suspeita de maus-tratos contra criança na rua").unwrap_err();
        assert!(eca_err.requires_official_redirect);
        assert!(eca_err.guidance.expect("guidance").contains("Disque 100"));
    }

    #[test]
    fn dec048_extra_privacy_patterns_block_pii_and_eca_without_blocking_collective_reports() {
        assert!(sanitize_signal_text("Meu documento cpf:12345678900 está no cadastro.").is_err());
        assert!(sanitize_signal_text("Enviei nis=12345678901 para a secretaria.").is_err());
        assert!(sanitize_signal_text("Usuário com data de nascimento 14/05/2014 sem vaga.").is_err());
        assert!(sanitize_signal_text("Transferir para chave pix 12345678901 urgente.").is_err());
        let eca2 = sanitize_signal_text("Denúncia de trabalho infantil e abuso infantil na feira.")
            .expect_err("ECA terms must redirect");
        assert!(eca2.requires_official_redirect);

        assert!(
            sanitize_signal_text(
                "Conselho Tutelar e CRAS do Ibura operam sem veículo e sem equipe suficiente."
            )
            .is_ok()
        );
    }
}
