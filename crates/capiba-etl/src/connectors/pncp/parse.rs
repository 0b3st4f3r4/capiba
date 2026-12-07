//! JSON contract payload parser and token-based LOA policy domain classifier for PNCP.

use capiba_core::cpf::normalize_pt_ascii;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::csv::digits_only;

use super::PNCP_CONTRACTS_BASE;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RealPncpContract {
    pub pncp_id: String,
    pub contract_number: String,
    pub orgao_cnpj: String,
    pub orgao_name: String,
    pub unidade_name: Option<String>,
    pub unidade_ibge: Option<String>,
    pub supplier_cnpj: String,
    pub supplier_name: String,
    pub supplier_kind: String,
    pub object_summary: String,
    pub policy_domain_code: String,
    pub initial_value_cents: i64,
    pub global_value_cents: i64,
    pub amendments_value_cents: i64,
    pub start_date: String,
    pub end_date: Option<String>,
    pub fiscal_year: i64,
    pub modalidade: Option<String>,
    #[serde(default)]
    pub amparo_legal_codigo: Option<i64>,
    #[serde(default)]
    pub amparo_legal_nome: Option<String>,
    #[serde(default)]
    pub art_75_viii_emergencial: bool,
    pub valor_estimado_cents: Option<i64>,
    pub valor_homologado_cents: Option<i64>,
    pub source_url: String,
}

pub(super) fn is_pncp_art_75_viii_emergencial(
    amparo_codigo: Option<i64>,
    amparo_nome: Option<&str>,
) -> bool {
    if let Some(nome) = amparo_nome {
        let norm = normalize_pt_ascii(nome);
        if norm.contains("75")
            && (norm.contains("viii")
                || norm.contains("emergenc")
                || norm.contains("calamidad"))
        {
            return true;
        }
        return false;
    }
    amparo_codigo == Some(38)
}

fn has_token(tokens: &[&str], needle: &str) -> bool {
    tokens.contains(&needle)
}

fn has_token_prefix(tokens: &[&str], prefix: &str) -> bool {
    tokens.iter().any(|t| t.starts_with(prefix))
}

fn has_phrase(tokens: &[&str], phrase: &[&str]) -> bool {
    if phrase.is_empty() || tokens.len() < phrase.len() {
        return false;
    }
    tokens.windows(phrase.len()).any(|w| w == phrase)
}

fn classify_policy_domain_text(text: &str) -> Option<&'static str> {
    let norm = normalize_pt_ascii(text);
    if norm.is_empty() {
        return None;
    }
    // Neutralize "mao de obra" before tokenizing so it does not trigger the standalone "obra" token.
    let scrubbed = norm.replace("mao de obra", " ");
    let tokens: Vec<&str> = scrubbed
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.is_empty() {
        return None;
    }

    // Evaluate health before childhood/youth so "Hospital da Criança" maps to "saude".
    if has_token(&tokens, "saude")
        || has_token(&tokens, "ubs")
        || has_token(&tokens, "upa")
        || has_token(&tokens, "sus")
        || has_token_prefix(&tokens, "medicament")
        || has_token_prefix(&tokens, "hospital")
        || has_token_prefix(&tokens, "clinic")
        || has_token_prefix(&tokens, "odonto")
        || has_token_prefix(&tokens, "ambulanc")
        || has_token_prefix(&tokens, "enferm")
        || has_token_prefix(&tokens, "vacin")
        || has_token_prefix(&tokens, "laboratori")
    {
        Some("saude")
    } else if has_phrase(&tokens, &["conselho", "tutelar"])
        || has_token_prefix(&tokens, "crianca")
        || has_token_prefix(&tokens, "adolescent")
        || has_token_prefix(&tokens, "infancia")
        || has_token_prefix(&tokens, "juventud")
    {
        Some("infancia_juventude")
    } else if has_token(&tokens, "fnde")
        || has_token(&tokens, "escola")
        || has_token(&tokens, "escolas")
        || has_token(&tokens, "creche")
        || has_token(&tokens, "creches")
        || has_token(&tokens, "ensino")
        || has_token(&tokens, "merenda")
        || has_token_prefix(&tokens, "escolar")
        || has_token_prefix(&tokens, "educac")
        || has_token_prefix(&tokens, "didatic")
    {
        Some("educacao")
    } else if has_phrase(&tokens, &["assistencia", "social"])
        || has_phrase(&tokens, &["desenvolvimento", "social"])
        || has_phrase(&tokens, &["cesta", "basica"])
        || has_token(&tokens, "cras")
        || has_token(&tokens, "creas")
        || has_token(&tokens, "cadsuas")
        || has_phrase(&tokens, &["censo", "suas"])
        || has_phrase(&tokens, &["sistema", "unico", "de", "assistencia", "social"])
        || has_token_prefix(&tokens, "acolhimento")
    {
        Some("assistencia_social")
    } else if has_phrase(&tokens, &["patrimonio", "historico"])
        || has_token_prefix(&tokens, "cultur")
        || has_token_prefix(&tokens, "esport")
        || has_token_prefix(&tokens, "lazer")
        || has_token_prefix(&tokens, "teatro")
        || has_token_prefix(&tokens, "biblioteca")
        || has_token_prefix(&tokens, "turism")
    {
        Some("cultura_esporte_lazer")
    } else if has_phrase(&tokens, &["iluminacao", "publica"])
        || has_token(&tokens, "obra")
        || has_token(&tokens, "obras")
        || has_token_prefix(&tokens, "paviment")
        || has_token_prefix(&tokens, "asfalto")
        || has_token_prefix(&tokens, "saneament")
        || has_token_prefix(&tokens, "drenag")
        || has_token_prefix(&tokens, "habitac")
        || has_token_prefix(&tokens, "infraestrutur")
        || has_token_prefix(&tokens, "engenharia")
        || has_token_prefix(&tokens, "esgot")
    {
        Some("infraestrutura_saneamento_habitacao")
    } else if has_token(&tokens, "cttu")
        || has_token(&tokens, "onibus")
        || has_token(&tokens, "transito")
        || has_token(&tokens, "viario")
        || has_token_prefix(&tokens, "transporte")
        || has_token_prefix(&tokens, "mobilid")
        || has_token_prefix(&tokens, "semafor")
    {
        Some("mobilidade_transporte")
    } else if has_phrase(&tokens, &["guarda", "municipal"])
        || has_phrase(&tokens, &["guarda", "civil"])
        || has_token(&tokens, "gcm")
        || has_token_prefix(&tokens, "seguranca")
        || has_token_prefix(&tokens, "vigilanc")
        || has_token_prefix(&tokens, "policia")
        || has_token_prefix(&tokens, "videomonitor")
    {
        Some("seguranca_ordem_publica")
    } else if has_phrase(&tokens, &["meio", "ambiente"])
        || has_phrase(&tokens, &["limpeza", "urbana"])
        || has_phrase(&tokens, &["defesa", "civil"])
        || has_token(&tokens, "lixo")
        || has_token_prefix(&tokens, "ambiental")
        || has_token_prefix(&tokens, "residuo")
        || has_token_prefix(&tokens, "arboriz")
    {
        Some("meio_ambiente_defesa_civil")
    } else {
        None
    }
}

/// Classifies a PNCP contract into one of the 10 official LOA policy domains (`policy_domains.code`),
/// prioritizing word/token matching on the contract object summary before falling back to the
/// contracting administrative unit name.
pub fn classify_policy_domain(object_summary: &str, unit_name: Option<&str>) -> &'static str {
    if let Some(domain) = classify_policy_domain_text(object_summary) {
        return domain;
    }
    if let Some(u) = unit_name
        && let Some(domain) = classify_policy_domain_text(u)
    {
        return domain;
    }
    "orcamento_integridade_administracao"
}

fn infer_supplier_entity_kind(supplier_name: &str) -> &'static str {
    let norm = normalize_pt_ascii(supplier_name);
    if norm.contains("consorcio") {
        "consorcio"
    } else if norm.contains("cooperativa") || norm.starts_with("coop ") {
        "cooperativa"
    } else if norm.contains("concessionaria") {
        "concessionaria"
    } else if norm.contains("associacao")
        || norm.contains("instituto")
        || norm.contains("fundacao")
        || norm.contains("organizacao social")
        || norm.contains("oscip")
    {
        "os_oscip"
    } else {
        "empresa_privada"
    }
}

fn build_pncp_public_contract_url(
    orgao_cnpj: &str,
    ano: i64,
    sequencial: Option<i64>,
    fallback_url: &str,
) -> String {
    if orgao_cnpj.len() == 14
        && let Some(seq) = sequencial.filter(|&s| s > 0)
    {
        return format!("https://pncp.gov.br/app/contratos/{orgao_cnpj}/{ano}/{seq}");
    }
    fallback_url.to_owned()
}

/// Deterministically parses a real JSON payload returned by
/// `https://pncp.gov.br/api/consulta/v1/contratos`.
pub fn parse_pncp_contracts_payload(
    raw_bytes: &[u8],
    expected_ibge: Option<&str>,
) -> Result<Vec<RealPncpContract>, String> {
    if raw_bytes.is_empty() {
        return Ok(Vec::new());
    }
    let val: Value = serde_json::from_slice(raw_bytes)
        .map_err(|e| format!("JSON inválido retornado pelo PNCP: {e}"))?;
    let Some(items) = val.get("data").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };

    let mut out = Vec::with_capacity(items.len());
    for it in items {
        let Some(pncp_id) = it
            .get("numeroControlePNCP")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };

        let unidade_ibge = it
            .pointer("/unidadeOrgao/codigoIbge")
            .and_then(|v| match v {
                Value::String(s) => Some(s.trim().to_owned()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .filter(|s| !s.is_empty());

        // If PNCP reports the unit IBGE and it differs from the target municipality, discard to prevent leakage.
        if let (Some(exp), Some(got)) = (expected_ibge, unidade_ibge.as_deref())
            && got.len() == 7
            && got != exp
        {
            continue;
        }

        let supplier_cnpj = digits_only(
            it.get("niFornecedor")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        if supplier_cnpj.len() != 14 && supplier_cnpj.len() != 11 {
            continue;
        }

        let supplier_name = it
            .get("nomeRazaoSocialFornecedor")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Fornecedor PNCP")
            .to_owned();

        let orgao_cnpj = digits_only(
            it.pointer("/orgaoEntidade/cnpj")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        let orgao_name = it
            .pointer("/orgaoEntidade/razaoSocial")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Órgão Público Municipal")
            .to_owned();
        let unidade_name = it
            .pointer("/unidadeOrgao/nomeUnidade")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let object_summary = it
            .get("objetoContrato")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Contrato público registrado no PNCP")
            .to_owned();

        let init_brl = it
            .get("valorInicial")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && *v >= 0.0)
            .unwrap_or(0.0);
        let glob_brl = it
            .get("valorGlobal")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && *v >= 0.0)
            .unwrap_or(init_brl);
        let accum_brl = it
            .get("valorAcumulado")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && *v >= 0.0)
            .unwrap_or(glob_brl);

        let initial_value_cents = (init_brl * 100.0).round() as i64;
        let global_value_cents = (accum_brl * 100.0).round() as i64;
        let amendments_value_cents = (global_value_cents - initial_value_cents).max(0);

        let contract_number = it
            .get("numeroContratoEmpenho")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(pncp_id)
            .to_owned();

        let start_date: String = it
            .get("dataVigenciaInicio")
            .or_else(|| it.get("dataAssinatura"))
            .or_else(|| it.get("dataPublicacaoPncp"))
            .and_then(Value::as_str)
            .map(|s| s.trim().chars().take(10).collect::<String>())
            .filter(|s| s.len() == 10)
            .unwrap_or_else(|| String::from("2025-01-01"));

        let end_date = it
            .get("dataVigenciaFim")
            .and_then(Value::as_str)
            .map(|s| s.trim().chars().take(10).collect::<String>())
            .filter(|s| s.len() == 10);

        let fiscal_year = it
            .get("anoContrato")
            .and_then(Value::as_i64)
            .or_else(|| start_date.get(0..4).and_then(|y| y.parse::<i64>().ok()))
            .unwrap_or(2025);

        let sequencial = it.get("sequencialContrato").and_then(Value::as_i64);
        let modalidade = it
            .get("modalidadeNome")
            .or_else(|| it.get("modalidadeCompra"))
            .or_else(|| it.pointer("/tipoContrato/nome"))
            .or_else(|| it.pointer("/categoriaProcesso/nome"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let amparo_legal_codigo = it
            .pointer("/amparoLegal/codigo")
            .or_else(|| it.get("codigoAmparoLegal"))
            .and_then(Value::as_i64);
        let amparo_legal_nome = it
            .pointer("/amparoLegal/nome")
            .or_else(|| it.get("amparoLegalNome"))
            .or_else(|| it.pointer("/amparoLegal/descricao"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let art_75_viii_emergencial =
            is_pncp_art_75_viii_emergencial(amparo_legal_codigo, amparo_legal_nome.as_deref());
        let valor_estimado_cents = it
            .get("valorTotalEstimado")
            .or_else(|| it.get("valorEstimado"))
            .or_else(|| it.get("valorInicial"))
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && *v >= 0.0)
            .map(|v| (v * 100.0).round() as i64);
        let valor_homologado_cents = it
            .get("valorTotalHomologado")
            .or_else(|| it.get("valorHomologado"))
            .or_else(|| it.get("valorGlobal"))
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && *v >= 0.0)
            .map(|v| (v * 100.0).round() as i64);
        let domain = classify_policy_domain(&object_summary, unidade_name.as_deref());
        let supplier_kind = infer_supplier_entity_kind(&supplier_name);
        let source_url =
            build_pncp_public_contract_url(&orgao_cnpj, fiscal_year, sequencial, PNCP_CONTRACTS_BASE);

        out.push(RealPncpContract {
            pncp_id: pncp_id.to_owned(),
            contract_number,
            orgao_cnpj,
            orgao_name,
            unidade_name,
            unidade_ibge,
            supplier_cnpj,
            supplier_name,
            supplier_kind: String::from(supplier_kind),
            object_summary,
            policy_domain_code: String::from(domain),
            initial_value_cents,
            global_value_cents,
            amendments_value_cents,
            start_date,
            end_date,
            fiscal_year,
            modalidade,
            amparo_legal_codigo,
            amparo_legal_nome,
            art_75_viii_emergencial,
            valor_estimado_cents,
            valor_homologado_cents,
            source_url,
        });
    }

    Ok(out)
}
