//! Deterministic privacy guardrail (ECA and LGPD) with zero external dependencies.
//!
//! [`SanitizedSummary`] has no public constructor: any report can only be stored
//! after explicit approval by [`sanitize_signal_text`].

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::cpf::normalize_pt_ascii;

pub const OFFICIAL_REDIRECT_MESSAGE: &str = "O Capiba não armazena denúncias individuais envolvendo crianças ou adolescentes para garantir sigilo absoluto (ECA/LGPD). Em caso de violação ou risco imediato, acione o Disque 100 (Direitos Humanos), a Polícia Militar (190) ou o atendimento sigiloso do Conselho Tutelar do seu município.";

/// Explicit minimum retention / expiration policy for anti-replay capabilities and rate limits (`DEC-048`).
pub const CAPABILITY_RETENTION_HOURS: u64 = 24;
pub const MEDIATED_RATE_LIMIT_WINDOW_HOURS: u64 = 1;
pub const AUDIT_RETENTION_POLICY_LABEL: &str = "zero_pii_immutable_custody_v1";
pub const MIN_SMALL_CELL_POP: i64 = 5_000;
pub const MIN_SIGNAL_DISCLOSURE_K: i64 = 5;

#[must_use]
pub const fn requires_small_cell_suppression(population_total: Option<i64>, cell_count: i64) -> bool {
    let small_pop = match population_total {
        Some(p) => p < MIN_SMALL_CELL_POP,
        None => false,
    };
    small_pop || cell_count < MIN_SIGNAL_DISCLOSURE_K
}

/// Fail-closed small-cell disclosure guard aware of territorial granularity.
///
/// Always suppresses (`true`) when:
/// - `territory_level` is sub-municipal (`census_tract`, `neighborhood`, `rpa_or_district`, `custom_zone`),
/// - `population_total` is `None` for any level other than `country`, `state`, or `macroregion`,
/// - `population_total` is `< MIN_SMALL_CELL_POP` (`5_000`), or
/// - `eligible_cell_count` is `< MIN_SIGNAL_DISCLOSURE_K` (`5`).
#[must_use]
pub fn requires_small_cell_suppression_for_level(
    population_total: Option<i64>,
    eligible_cell_count: i64,
    territory_level: Option<&str>,
) -> bool {
    let level_norm = territory_level.map(|lvl| lvl.trim().to_ascii_lowercase());
    let is_sub_municipal = matches!(
        level_norm.as_deref(),
        Some("census_tract" | "neighborhood" | "rpa_or_district" | "custom_zone")
    );
    if is_sub_municipal {
        return true;
    }
    let is_macro_or_higher = matches!(
        level_norm.as_deref(),
        Some("country" | "state" | "macroregion")
    );
    let small_or_unknown_pop = match population_total {
        Some(p) => p < MIN_SMALL_CELL_POP,
        None => !is_macro_or_higher,
    };
    small_or_unknown_pop || eligible_cell_count < MIN_SIGNAL_DISCLOSURE_K
}

const ABSOLUTE_BLOCK_TERMS: &[&str] = &[
    "abuso sexual",
    "abuso infantil",
    "estupro",
    "espancamento",
    "espancando crianca",
    "espancando menor",
    "agredindo crianca",
    "agredindo menor",
    "agressao fisica",
    "violencia sexual",
    "crianca abandonada",
    "menor agredido",
    "filho apanhando",
    "filha apanhando",
    "exploracao sexual",
    "pornografia infantil",
    "pedofilia",
    "carcere privado",
];

const CONTEXTUAL_POLICY_TERMS: &[&str] = &[
    "maus-tratos",
    "maus tratos",
    "violencia domestica",
    "abandono de menor",
    "abandono de incapaz",
    "trabalho infantil",
    "ato infracional",
];

const STRUCTURAL_COLLECTIVE_MARKERS: &[&str] = &[
    "falta de",
    "ausencia de",
    "deficit de",
    "sem equipe",
    "sem psicologo",
    "sem assistente social",
    "sem conselheiro",
    "rede de protecao",
    "politica publica",
    "estrutura do cras",
    "estrutura do creas",
    "conselho tutelar sem",
    "capacitacao",
    "vagas insuficientes",
    "orcamento para",
    "prevencao",
    "combate ao",
    "enfrentamento",
];

const INDIVIDUAL_CASE_MARKERS: &[&str] = &[
    "meu filho",
    "minha filha",
    "meu sobrinho",
    "minha sobrinha",
    "vizinho",
    "vizinha",
    "crianca chamada",
    "menino chamado",
    "menina chamada",
    "na casa",
    "no apartamento",
    "anos de idade",
    "menor de ",
    "pai bate",
    "mae bate",
];

fn detect_blocked_eca_term(normalized: &str, single_rural_facility: bool) -> Option<&'static str> {
    if let Some(term) = ABSOLUTE_BLOCK_TERMS
        .iter()
        .copied()
        .find(|term| normalized.contains(term))
    {
        return Some(term);
    }
    let has_individual = INDIVIDUAL_CASE_MARKERS.iter().any(|m| normalized.contains(m));
    let has_structural = STRUCTURAL_COLLECTIVE_MARKERS
        .iter()
        .any(|m| normalized.contains(m));
    CONTEXTUAL_POLICY_TERMS
        .iter()
        .copied()
        .find(|term| normalized.contains(term) && (has_individual || single_rural_facility || !has_structural))
}

/// Collective/structural text verified free of PII and individual child-case indicators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedSummary {
    text: String,
}

impl SanitizedSummary {
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

/// Detailed reasons for an ECA/LGPD privacy block.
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

fn collect_digit_groups_with_seps(
    bytes: &[u8],
    start: usize,
    allow_spaces: bool,
    allow_dots_slashes: bool,
) -> Option<(usize, Vec<usize>, bool)> {
    let mut j = start;
    let mut groups: Vec<usize> = Vec::new();
    let mut cur_digits = 0usize;
    let mut has_non_space_sep = false;

    while j < bytes.len() {
        let b = bytes[j];
        if b.is_ascii_digit() {
            cur_digits += 1;
            j += 1;
        } else {
            let is_dot_slash = allow_dots_slashes && matches!(b, b'.' | b'-' | b'/');
            let is_dash = !allow_dots_slashes && b == b'-';
            let is_space = allow_spaces && b == b' ';
            if (is_dot_slash || is_dash || is_space)
                && cur_digits > 0
                && j + 1 < bytes.len()
                && bytes[j + 1].is_ascii_digit()
            {
                if !is_space {
                    has_non_space_sep = true;
                }
                groups.push(cur_digits);
                cur_digits = 0;
                j += 1;
            } else {
                break;
            }
        }
    }
    if cur_digits > 0 {
        groups.push(cur_digits);
    }
    if groups.is_empty() {
        None
    } else {
        Some((j, groups, has_non_space_sep))
    }
}

fn contains_cpf_pattern(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_digit();
            if prev_ok && let Some((end_idx, groups, _)) = collect_digit_groups_with_seps(bytes, i, true, true) {
                let total_digits: usize = groups.iter().sum();
                let next_ok = end_idx == bytes.len() || !bytes[end_idx].is_ascii_digit();
                if total_digits == 11
                    && next_ok
                    && (groups.as_slice() == [11]
                        || groups.as_slice() == [3, 3, 3, 2]
                        || groups.as_slice() == [9, 2])
                {
                    return true;
                }
                // Handle space-separated CPF followed by another number (e.g. "123 456 789 00 100")
                if groups.len() >= 4 && groups[..4] == [3, 3, 3, 2] {
                    return true;
                }
            }
            // Also check dot/dash-only span (without spaces) for legacy CPF formats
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
            let next_ok = j == bytes.len() || !bytes[j].is_ascii_digit();
            if digit_cnt == 11 && prev_ok && next_ok {
                return true;
            }
            i = j.max(i + 1);
        } else {
            i += 1;
        }
    }
    false
}

fn contains_email_pattern(text: &str) -> bool {
    for token in text.split_whitespace() {
        let trimmed = token.trim_matches(|c: char| !c.is_ascii_alphanumeric());
        if let Some((local, domain)) = trimmed.split_once('@')
            && !local.is_empty()
            && domain.contains('.')
            && !domain.starts_with('.')
            && !domain.ends_with('.')
        {
            let parts: Vec<&str> = domain.split('.').collect();
            if !parts.iter().any(|p| p.is_empty())
                && parts
                    .last()
                    .is_some_and(|tld| tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic()))
            {
                return true;
            }
        }
    }
    false
}

fn is_valid_phone_group_shape(groups: &[usize], has_sep: bool, has_paren_or_plus: bool) -> bool {
    let total_digits: usize = groups.iter().sum();
    match total_digits {
        // 8-9 digits without DDD: only match canonical phone groupings 4-4 or 5-4 with separator
        // (excludes ISO dates [4, 2, 2] and Brazilian CEPs [5, 3]).
        8 => has_sep && groups == [4, 4],
        9 => has_sep && groups == [5, 4],
        // 10 digits with DDD: e.g. (81) 3333-4444 -> [2, 4, 4], 81 33334444 -> [2, 8], 8133334444 -> [10]
        10 => matches!(groups, [10] | [2, 8] | [2, 4, 4]),
        // 11 digits with DDD: e.g. (81) 99999-8888 -> [2, 5, 4], 081 3333-4444 -> [3, 4, 4], 81 999998888 -> [2, 9]
        // Excludes raw 11 digits [11] (CPF) and CPF [3, 3, 3, 2].
        11 => (has_sep || has_paren_or_plus) && matches!(groups, [2, 9] | [2, 5, 4] | [3, 4, 4]),
        // 12-13 digits (+55 / 0+DDD): e.g. +55 81 99999-8888 -> [2, 2, 5, 4], 081 99999-8888 -> [3, 5, 4]
        12 => matches!(
            groups,
            [12] | [2, 10] | [2, 2, 8] | [2, 2, 4, 4] | [3, 5, 4] | [3, 9]
        ),
        13 => matches!(groups, [13] | [2, 11] | [2, 2, 9] | [2, 2, 5, 4]),
        _ => false,
    }
}

fn contains_phone_pattern(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() || bytes[i] == b'(' || bytes[i] == b'+' {
            let prev_ok = i == 0 || !bytes[i - 1].is_ascii_digit();
            if !prev_ok {
                i += 1;
                continue;
            }
            let mut groups: Vec<usize> = Vec::new();
            let mut cur_digits = 0usize;
            let mut has_sep = false;
            let mut has_paren_or_plus = bytes[i] == b'(' || bytes[i] == b'+';
            let mut j = i;
            while j < bytes.len() {
                let b = bytes[j];
                if b.is_ascii_digit() {
                    cur_digits += 1;
                    j += 1;
                } else if matches!(b, b'(' | b')' | b'-' | b' ' | b'+') {
                    if matches!(b, b'(' | b')' | b'-' | b'+') {
                        has_sep = true;
                    }
                    if matches!(b, b'(' | b')' | b'+') {
                        has_paren_or_plus = true;
                    }
                    if b == b' ' {
                        has_sep = true;
                    }
                    if cur_digits > 0 {
                        groups.push(cur_digits);
                        cur_digits = 0;
                    }
                    j += 1;
                } else {
                    break;
                }
            }
            if cur_digits > 0 {
                groups.push(cur_digits);
            }
            if is_valid_phone_group_shape(&groups, has_sep, has_paren_or_plus) {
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

/// Validates an AI prompt without enforcing a minimum collective-report length, blocking PII
/// and individual child/adolescent violation cases before sending to any external provider.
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

    if let Some(term) = detect_blocked_eca_term(&normalized, false) {
        requires_redirect = true;
        reasons.push(format!(
            "Detectado indício de violação individual ('{term}'): acione os canais sigilosos oficiais."
        ));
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

/// Deterministically validates a collective report before any persistence.
pub fn sanitize_signal_text(raw: &str) -> Result<SanitizedSummary, PrivacyViolation> {
    sanitize_signal_text_with_context(raw, false)
}

/// Validates a collective report with explicit context for single-facility rural / small-cell ECA protection.
pub fn sanitize_signal_text_with_context(
    raw: &str,
    single_rural_facility: bool,
) -> Result<SanitizedSummary, PrivacyViolation> {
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

    if let Some(term) = detect_blocked_eca_term(&normalized, single_rural_facility) {
        requires_redirect = true;
        reasons.push(format!(
            "Detectado indício de violação individual ('{term}'): use os canais sigilosos oficiais."
        ));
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
            .expect_err("must block CPF");
        assert!(!cpf_err.requires_official_redirect);

        assert!(sanitize_signal_text("Contato em maria@exemplo.com.br sobre fila.").is_err());
        assert!(sanitize_signal_text("Ligar no (81) 99999-8888 sobre o posto.").is_err());

        let eca_err = sanitize_signal_text("Suspeita de maus-tratos contra criança na rua.")
            .expect_err("must block individual child case");
        assert!(eca_err.requires_official_redirect);
        assert!(eca_err.guidance.expect("guidance").contains("Disque 100"));

        let ok = sanitize_signal_text("Falta água e merenda na creche municipal da Várzea há 5 dias.")
            .expect("valid collective report");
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

    #[test]
    fn contextual_eca_allows_structural_collective_policy_demands_without_pii() {
        // Collective/structural staffing demand about trabalho infantil or violencia domestica -> OK
        assert!(
            sanitize_signal_text(
                "CRAS e Conselho Tutelar sem equipe suficiente e sem psicologo para enfrentamento ao trabalho infantil."
            )
            .is_ok()
        );
        assert!(
            sanitize_signal_text(
                "Rede de protecao e CREAS operam com falta de assistente social para politica publica de combate ao violencia domestica."
            )
            .is_ok()
        );

        // Even with structural wording, individual markers or PII are strictly blocked
        let ind_err = sanitize_signal_text(
            "Falta de equipe no CREAS para atender meu filho que sofre maus-tratos na casa."
        )
        .expect_err("individual case marker must still block");
        assert!(ind_err.requires_official_redirect);

        let pii_err = sanitize_signal_text(
            "Falta de equipe para enfrentamento ao trabalho infantil, contato 123.456.789-00."
        )
        .expect_err("PII must always block");
        assert!(!pii_err.requires_official_redirect);

        // Absolute severe terms are NEVER relaxed regardless of structural wording
        let abs_err = sanitize_signal_text(
            "Rede de protecao sem equipe para enfrentamento a abuso sexual e estupro."
        )
        .expect_err("absolute term must never be relaxed");
        assert!(abs_err.requires_official_redirect);

        // Single-rural-facility guard blocks contextual ECA terms even with structural markers
        let rural_err = sanitize_signal_text_with_context(
            "CRAS sem equipe para enfrentamento ao trabalho infantil na estrada rural.",
            true,
        )
        .expect_err("single rural facility must block contextual ECA terms");
        assert!(rural_err.requires_official_redirect);

        assert!(requires_small_cell_suppression(Some(4_999), 10));
        assert!(requires_small_cell_suppression(Some(50_000), 4));
        assert!(!requires_small_cell_suppression(Some(5_000), 5));
        assert!(!requires_small_cell_suppression(None, 5));
    }

    #[test]
    fn small_cell_suppression_for_level_fails_closed_on_sub_municipal_and_unknown_population() {
        // Sub-municipal levels always suppress regardless of population or signal count.
        for level in ["census_tract", "neighborhood", "rpa_or_district", "custom_zone"] {
            assert!(
                requires_small_cell_suppression_for_level(Some(500_000), 100, Some(level)),
                "sub-municipal level '{level}' must fail closed"
            );
        }
        assert!(requires_small_cell_suppression_for_level(
            Some(500_000),
            100,
            Some("  Neighborhood ")
        ));

        // Missing population fails closed for municipality, regional, or unspecified levels.
        assert!(requires_small_cell_suppression_for_level(None, 50, Some("municipality")));
        assert!(requires_small_cell_suppression_for_level(None, 50, Some("immediate_region")));
        assert!(requires_small_cell_suppression_for_level(None, 50, None));

        // Country/state/macroregion may omit population_total, still enforcing k >= 5.
        for macro_level in ["country", "state", "macroregion"] {
            assert!(!requires_small_cell_suppression_for_level(None, 5, Some(macro_level)));
            assert!(requires_small_cell_suppression_for_level(None, 4, Some(macro_level)));
        }

        // Municipality with known population enforces < 5_000 and k < 5.
        assert!(requires_small_cell_suppression_for_level(Some(4_999), 10, Some("municipality")));
        assert!(requires_small_cell_suppression_for_level(Some(5_000), 4, Some("municipality")));
        assert!(!requires_small_cell_suppression_for_level(Some(5_000), 5, Some("municipality")));
    }

    #[test]
    fn email_trailing_punctuation_and_spaced_cpf_block_while_iso_dates_and_ceps_pass() {
        assert!(
            sanitize_signal_text("Enviar resposta para maria@gov.br. Sobre posto de saúde.")
                .is_err(),
            "trailing period after email must still block"
        );
        assert!(
            sanitize_signal_text("Contato em (maria@gov.br), urgente.").is_err(),
            "punctuation-wrapped email must block"
        );
        assert!(
            sanitize_signal_text("Meu documento é 123 456 789 00 no cadastro local.")
                .is_err(),
            "space-separated CPF must block"
        );
        assert!(
            sanitize_signal_text("CPF 123 456 789 00 e 20 unidades sem médico.")
                .is_err(),
            "space-separated CPF followed by another number must block"
        );
        assert!(
            sanitize_signal_text(
                "Desde 2025-04-12 falta água na unidade próxima ao CEP 50740-000."
            )
            .is_ok(),
            "ISO dates and CEPs must not trigger phone false positives"
        );
        assert!(
            sanitize_signal_text(
                "Em 2025-04-12 10 escolas da rede ficaram sem merenda no CEP 50740-000 20 dias."
            )
            .is_ok(),
            "ISO dates and CEPs adjacent to counts must not trigger false positives"
        );
        assert!(
            sanitize_signal_text("Ligar para +55 81 99999-8888 ou 3333-4444 na escola.")
                .is_err(),
            "real Brazilian phone patterns must remain blocked"
        );
    }
}
