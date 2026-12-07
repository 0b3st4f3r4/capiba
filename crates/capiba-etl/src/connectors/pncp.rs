//! Conector Oficial PNCP (Contratos Públicos — Lei 14.133/2021) com janelas `<= 365` dias
//! e integração com QSA da Receita Federal (Eixo A — Política Zero Dado Sintético).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::time::Duration;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::db::Connection;
use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam, SqliteConnRef};
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_db};
use chrono::{Datelike, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::neighborhood_match::slugify;
use crate::common::csv::digits_only;
use crate::common::hash::sha256_hex;
use crate::common::http::{build_http_client, percent_encode_query};
use crate::common::provenance::{
    OfficialFetchOutcome, record_outcome_provenance_with_meta_db,
};
use crate::connectors::qsa::{
    QsaCompanyResult, fetch_rfb_qsa_for_cnpj, is_qsa_structurally_inapplicable,
    persist_qsa_company_result_db,
};
use crate::connectors::siconfi::{SICONFI_ENTES_URL, get_siconfi_municipal_cnpj};

pub const PNCP_CONTRACTS_BASE: &str = "https://pncp.gov.br/api/consulta/v1/contratos";
pub const PNCP_ORGAOS_BASE: &str = "https://pncp.gov.br/api/pncp/v1/orgaos";

/// Limite máximo inclusivo (em dias corridos) aceito por `/api/consulta/v1/contratos`.
pub const PNCP_MAX_INCLUSIVE_DAYS: i64 = 365;
/// Janela padrão conservadora (`<= 360` dias) para evitar rejeição HTTP 422 por borda de fuso/bissexto.
pub const PNCP_DEFAULT_WINDOW_DAYS: i64 = 360;
/// Subjanela de fallback automático (`<= 180` dias) acionada quando o PNCP responde HTTP 422.
pub const PNCP_HALF_WINDOW_DAYS: i64 = 180;
/// Tamanho de página dentro dos limites OpenAPI do PNCP (`10..=500`).
const PNCP_PAGE_SIZE: usize = 50;
/// Tamanho de página reduzido usado no fallback automático após HTTP 422.
pub const PNCP_FALLBACK_PAGE_SIZE: usize = 20;
/// Teto de segurança operacional de páginas por janela (sem truncamento silencioso: quando atingido,
/// `territory_data_provenance.is_truncated` e `source_total_records` registram o recorte).
pub const PNCP_SAFETY_MAX_PAGES: usize = 200;
/// Número máximo de tentativas extras em respostas `HTTP 429 Too Many Requests`.
pub const PNCP_MAX_429_RETRIES: usize = 3;
/// Base do backoff exponencial em milissegundos para `HTTP 429`.
const PNCP_BACKOFF_BASE_MS: u64 = 500;
/// Teto máximo de espera por tentativa (respeitando `Retry-After` sem travar o ETL).
const PNCP_MAX_RETRY_DELAY_MS: u64 = 30_000;
/// Timeout adequado à latência real observada no Serpro/PNCP (falha rápida se API travar).
const PNCP_HTTP_TIMEOUT_SECS: u64 = 30;
/// Pausa cortês entre consultas externas de QSA (BrasilAPI / Minha Receita).
const QSA_POLITE_DELAY_MS: u64 = 350;


#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PncpDateWindow {
    pub fiscal_year: i64,
    pub start_yyyymmdd: String,
    pub end_yyyymmdd: String,
}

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

fn is_pncp_art_75_viii_emergencial(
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PncpQsaSyncReport {
    pub municipalities_checked: usize,
    pub municipalities_ingested: usize,
    pub municipalities_measured_zero: usize,
    pub municipalities_inapplicable: usize,
    pub municipalities_omission_verified: usize,
    pub municipalities_unavailable: usize,
    pub contractors_upserted: usize,
    pub contracts_upserted: usize,
    pub qsa_contractors_checked: usize,
    pub qsa_contractors_enriched: usize,
    pub qsa_partners_inserted: usize,
    pub qsa_municipalities_enriched: usize,
}

/// Normaliza um CNPJ (`cnpjOrgao`) para exatamente 14 dígitos ASCII (preenchendo zeros à esquerda
/// quando necessário), rejeitando entradas vazias ou com mais de 14 dígitos.
pub fn normalize_cnpj_14(raw: &str) -> Option<String> {
    let digits: String = raw.bytes().filter(u8::is_ascii_digit).map(char::from).collect();
    if digits.is_empty() || digits.len() > 14 {
        return None;
    }
    Some(format!("{digits:0>14}"))
}

/// Valida uma janela `(dataInicial, dataFinal)` no formato `yyyyMMdd` contra a regra oficial do PNCP
/// (`1..=365` dias inclusivos, sem intervalo invertido).
pub fn validate_pncp_window(start_yyyymmdd: &str, end_yyyymmdd: &str) -> Result<i64, String> {
    let start = NaiveDate::parse_from_str(start_yyyymmdd, "%Y%m%d")
        .map_err(|_| format!("dataInicial inválida (esperado yyyyMMdd): '{start_yyyymmdd}'"))?;
    let end = NaiveDate::parse_from_str(end_yyyymmdd, "%Y%m%d")
        .map_err(|_| format!("dataFinal inválida (esperado yyyyMMdd): '{end_yyyymmdd}'"))?;
    if end < start {
        return Err(format!(
            "Janela PNCP invertida: dataFinal ({end_yyyymmdd}) anterior a dataInicial ({start_yyyymmdd})."
        ));
    }
    let inclusive_days = (end - start).num_days() + 1;
    if inclusive_days > PNCP_MAX_INCLUSIVE_DAYS {
        return Err(format!(
            "Janela PNCP excede o limite de {PNCP_MAX_INCLUSIVE_DAYS} dias ({inclusive_days} dias entre {start_yyyymmdd} e {end_yyyymmdd})."
        ));
    }
    Ok(inclusive_days)
}

/// Garante `dataFinal <= today` e janela válida (`<= PNCP_MAX_INCLUSIVE_DAYS`).
pub fn clamp_pncp_window(
    win: &PncpDateWindow,
    today: NaiveDate,
) -> Result<PncpDateWindow, String> {
    let start = NaiveDate::parse_from_str(&win.start_yyyymmdd, "%Y%m%d")
        .map_err(|_| format!("dataInicial inválida: '{}'", win.start_yyyymmdd))?;
    let parsed_end = NaiveDate::parse_from_str(&win.end_yyyymmdd, "%Y%m%d")
        .map_err(|_| format!("dataFinal inválida: '{}'", win.end_yyyymmdd))?;
    let end = parsed_end.min(today);
    if end < start {
        return Err(format!(
            "Janela PNCP fora do intervalo após clamp dataFinal <= {today}: {}..{}",
            start.format("%Y%m%d"),
            end.format("%Y%m%d")
        ));
    }
    let start_s = start.format("%Y%m%d").to_string();
    let end_s = end.format("%Y%m%d").to_string();
    validate_pncp_window(&start_s, &end_s)?;
    Ok(PncpDateWindow {
        fiscal_year: win.fiscal_year,
        start_yyyymmdd: start_s,
        end_yyyymmdd: end_s,
    })
}

/// Divide um intervalo `[start, end]` em subjanelas de no máximo `PNCP_HALF_WINDOW_DAYS` (180 dias inclusivos).
fn split_pncp_window_in_half(
    fiscal_year: i64,
    start: NaiveDate,
    end: NaiveDate,
) -> Vec<PncpDateWindow> {
    let mut parts = Vec::new();
    let mut cur = start;
    while cur <= end {
        let part_end = (cur + chrono::Duration::days(PNCP_HALF_WINDOW_DAYS - 1)).min(end);
        parts.push(PncpDateWindow {
            fiscal_year,
            start_yyyymmdd: cur.format("%Y%m%d").to_string(),
            end_yyyymmdd: part_end.format("%Y%m%d").to_string(),
        });
        cur = part_end + chrono::Duration::days(1);
    }
    parts
}

/// Divide uma janela PNCP em subjanelas de no máximo `PNCP_HALF_WINDOW_DAYS` (180 dias inclusivos),
/// garantindo `dataFinal <= today` (usada como fallback automático em respostas `HTTP 422`).
pub fn split_pncp_window_half(
    win: &PncpDateWindow,
    today: NaiveDate,
) -> Result<Vec<PncpDateWindow>, String> {
    let clamped = clamp_pncp_window(win, today)?;
    let start = NaiveDate::parse_from_str(&clamped.start_yyyymmdd, "%Y%m%d")
        .map_err(|_| String::from("dataInicial inválida"))?;
    let end = NaiveDate::parse_from_str(&clamped.end_yyyymmdd, "%Y%m%d")
        .map_err(|_| String::from("dataFinal inválida"))?;
    Ok(split_pncp_window_in_half(clamped.fiscal_year, start, end))
}

/// Constrói janelas anuais válidas (`<= 360` dias inclusivos, `dataFinal <= today`) para o ano atual
/// e os dois anos anteriores (ex.: 2026, 2025, 2024). Anos fechados (`offset >= 1`) são divididos em
/// dois semestres exatos (`01/jan..30/jun` e `01/jul..31/dez`) para nunca amputar 1º–6/jan.
pub fn build_valid_pncp_windows(today: NaiveDate) -> Vec<PncpDateWindow> {
    let current_year = today.year();
    let mut windows = Vec::with_capacity(6);

    for offset in 0..3_i32 {
        let year = current_year - offset;
        let fy = i64::from(year);
        if offset == 0 {
            let Some(jan1) = NaiveDate::from_ymd_opt(year, 1, 1) else {
                continue;
            };
            let inclusive_days = (today - jan1).num_days() + 1;
            if inclusive_days <= PNCP_DEFAULT_WINDOW_DAYS {
                let start_s = jan1.format("%Y%m%d").to_string();
                let end_s = today.format("%Y%m%d").to_string();
                if validate_pncp_window(&start_s, &end_s).is_ok() {
                    windows.push(PncpDateWindow {
                        fiscal_year: fy,
                        start_yyyymmdd: start_s,
                        end_yyyymmdd: end_s,
                    });
                }
            } else {
                windows.extend(split_pncp_window_in_half(fy, jan1, today));
            }
            continue;
        }

        // Anos históricos fechados: dois semestres exatos (<= 184 dias) cobrindo 1º/jan..31/dez.
        let semesters = [
            (NaiveDate::from_ymd_opt(year, 1, 1), NaiveDate::from_ymd_opt(year, 6, 30)),
            (NaiveDate::from_ymd_opt(year, 7, 1), NaiveDate::from_ymd_opt(year, 12, 31)),
        ];
        for (s_opt, e_opt) in semesters {
            if let (Some(s), Some(e)) = (s_opt, e_opt) {
                let end = e.min(today);
                if end >= s {
                    let start_s = s.format("%Y%m%d").to_string();
                    let end_s = end.format("%Y%m%d").to_string();
                    if validate_pncp_window(&start_s, &end_s).is_ok() {
                        windows.push(PncpDateWindow {
                            fiscal_year: fy,
                            start_yyyymmdd: start_s,
                            end_yyyymmdd: end_s,
                        });
                    }
                }
            }
        }
    }

    windows
}

/// Faz o parsing do cabeçalho `Retry-After` (segundos inteiros ou HTTP-date RFC 2822) em milissegundos,
/// limitado a `PNCP_MAX_RETRY_DELAY_MS`.
pub fn parse_retry_after_ms(header_val: Option<&str>) -> Option<u64> {
    let raw = header_val?.trim();
    if raw.is_empty() {
        return None;
    }
    if let Ok(secs) = raw.parse::<u64>() {
        return Some(secs.saturating_mul(1000).min(PNCP_MAX_RETRY_DELAY_MS));
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc2822(raw) {
        let delta_ms = (dt.with_timezone(&Utc) - Utc::now()).num_milliseconds();
        return Some(delta_ms.clamp(0, PNCP_MAX_RETRY_DELAY_MS as i64) as u64);
    }
    None
}

/// Calcula o atraso (em ms) para retry de `HTTP 429`: combina backoff exponencial
/// (`base_ms * 2^attempt`) com `Retry-After` quando presente.
pub fn compute_429_backoff_ms(attempt: usize, retry_after_header: Option<&str>, base_ms: u64) -> u64 {
    let exp = base_ms
        .saturating_mul(1_u64 << attempt.min(6))
        .min(PNCP_MAX_RETRY_DELAY_MS);
    parse_retry_after_ms(retry_after_header)
        .map(|ra| ra.max(exp).min(PNCP_MAX_RETRY_DELAY_MS))
        .unwrap_or(exp)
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
    // Neutraliza "mao de obra" antes da tokenização para não disparar o token isolado "obra".
    let scrubbed = norm.replace("mao de obra", " ");
    let tokens: Vec<&str> = scrubbed
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.is_empty() {
        return None;
    }

    // Saúde é avaliada antes de infância/juventude para classificar corretamente "Hospital da Criança".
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

/// Classifica um contrato PNCP em um dos 10 macrocampos LOA oficiais (`policy_domains.code`),
/// avaliando prioritariamente o texto do objeto contratual por tokens/fronteiras de palavra
/// antes de recorrer ao nome da unidade administrativa contratante.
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

/// Faz o parsing determinístico de um payload JSON real retornado por
/// `https://pncp.gov.br/api/consulta/v1/contratos`.
pub fn parse_pncp_contracts_payload(
    raw_bytes: &[u8],
    expected_ibge: Option<&str>,
) -> Result<Vec<RealPncpContract>, String> {
    if raw_bytes.is_empty() {
        return Ok(Vec::new());
    }
    let val: Value =
        serde_json::from_slice(raw_bytes).map_err(|e| format!("JSON inválido retornado pelo PNCP: {e}"))?;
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

        // Se o PNCP informou o IBGE da unidade e difere do município alvo, descarta para evitar vazamento.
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


/// Fallback oficial via API de Órgãos do PNCP (`/api/pncp/v1/orgaos?razaoSocial=...`),
/// confirmando `municipio.codigoIBGE == ibge_code` em `/api/pncp/v1/orgaos/{cnpj}/unidades`
/// para impedir falsos positivos entre municípios homônimos.
async fn resolve_municipal_cnpj_via_pncp_orgaos(
    ibge_code: &str,
    mun_name: &str,
    uf: &str,
) -> Option<String> {
    let client = build_http_client(12).ok()?;
    let city_upper = normalize_pt_ascii(mun_name).to_uppercase();
    if city_upper.is_empty() {
        return None;
    }
    let uf_upper = uf.trim().to_uppercase();
    let queries = [
        format!("MUNICIPIO DE {city_upper}"),
        format!("MUNICIPIO DO {city_upper}"),
        format!("MUNICIPIO DA {city_upper}"),
        format!("PREFEITURA MUNICIPAL DE {city_upper}"),
    ];

    let mut seen_cnpjs = HashSet::new();
    for q in queries {
        let url = format!(
            "{PNCP_ORGAOS_BASE}/?razaoSocial={}&pagina=1",
            percent_encode_query(&q)
        );
        let Ok(resp) = client.get(&url).send().await else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(Value::Array(orgaos)) = resp.json::<Value>().await else {
            continue;
        };

        for org in orgaos {
            if org.get("esferaId").and_then(Value::as_str) != Some("M") {
                continue;
            }
            let cnpj = digits_only(org.get("cnpj").and_then(Value::as_str).unwrap_or(""));
            if cnpj.len() != 14 || !seen_cnpjs.insert(cnpj.clone()) {
                continue;
            }
            let razao = normalize_pt_ascii(
                org.get("razaoSocial").and_then(Value::as_str).unwrap_or(""),
            )
            .to_uppercase();
            if !razao.contains(&city_upper) {
                continue;
            }

            // Confirma o código IBGE exato do município nas unidades administrativas do órgão.
            let units_url = format!("{PNCP_ORGAOS_BASE}/{cnpj}/unidades");
            if let Ok(uresp) = client.get(&units_url).send().await
                && uresp.status().is_success()
                && let Ok(Value::Array(units)) = uresp.json::<Value>().await
            {
                let matches_ibge = units.iter().any(|u| {
                    let u_ibge = u.pointer("/municipio/codigoIBGE").and_then(|v| match v {
                        Value::String(s) => Some(s.trim().to_owned()),
                        Value::Number(n) => Some(n.to_string()),
                        _ => None,
                    });
                    let u_uf = u
                        .pointer("/municipio/uf/siglaUF")
                        .and_then(Value::as_str)
                        .map(|s| s.trim().to_uppercase());
                    u_ibge.as_deref() == Some(ibge_code)
                        && (uf_upper.is_empty() || u_uf.as_deref() == Some(uf_upper.as_str()))
                });
                if matches_ibge {
                    return Some(cnpj);
                }
            }
        }
    }

    None
}

async fn resolve_municipal_cnpj(ibge_code: &str, mun_name: &str, uf: &str) -> Option<String> {
    if let Some(cnpj) = get_siconfi_municipal_cnpj(ibge_code).await {
        return Some(cnpj);
    }
    resolve_municipal_cnpj_via_pncp_orgaos(ibge_code, mun_name, uf).await
}

/// Classifica resultado vazio no PNCP segundo os 4 estados epistêmicos (Codd):
/// - Erro HTTP / timeout em qualquer janela ou ausência de confirmação JSON (HTTP 204/vazio) -> `SourceUnavailable` (Codd A-mark);
/// - Município <= 20 mil hab (Lei 14.133/2021 art. 176) -> `Inapplicable` (Codd I-mark);
/// - Todas as janelas com HTTP 200 JSON explícito (`totalRegistros = 0`) em ente > 20k hab -> `EntityOmissionVerified`.
pub(crate) fn classify_pncp_empty_windows(
    cnpj_orgao: &str,
    population: Option<f64>,
    total_windows: usize,
    verified_empty_windows: &[(i64, String, String, bool)],
    had_unavailable_window: bool,
    last_error_url: &str,
    last_error_detail: &str,
) -> OfficialFetchOutcome<Vec<RealPncpContract>> {
    if had_unavailable_window
        || verified_empty_windows.is_empty()
        || verified_empty_windows.len() < total_windows
    {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: last_error_url.to_owned(),
            detail: last_error_detail.to_owned(),
        };
    }

    let (yr, url, hash, _) = verified_empty_windows[0].clone();
    let years_list: Vec<String> = verified_empty_windows
        .iter()
        .map(|(y, _, _, _)| y.to_string())
        .collect();

    if population.is_some_and(|p| p <= 20_000.0) {
        return OfficialFetchOutcome::Inapplicable {
            reference_year: Some(yr),
            source_url: url,
            payload_sha256: hash,
            detail: format!(
                "Codd I-mark (inapplicable): município <= 20 mil habitantes (Lei 14.133/2021 art. 176) com 0 contratos no PNCP (CNPJ {cnpj_orgao}, janelas {}).",
                years_list.join("/")
            ),
        };
    }

    if population.is_none() {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: url,
            detail: format!(
                "Codd A-mark (applicable_unknown): população municipal ausente para verificar isenção do art. 176 (Lei 14.133/2021) para CNPJ {cnpj_orgao} nas janelas {}.",
                years_list.join("/")
            ),
        };
    }

    if !verified_empty_windows
        .iter()
        .all(|(_, _, _, explicit_json)| *explicit_json)
    {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: url,
            detail: format!(
                "Codd A-mark (applicable_unknown): consulta PNCP para CNPJ {cnpj_orgao} retornou HTTP 204/corpo vazio nas janelas {} sem confirmação JSON integral — não é possível afirmar zero medido.",
                years_list.join("/")
            ),
        };
    }

    OfficialFetchOutcome::EntityOmissionVerified {
        reference_year: Some(yr),
        source_url: url,
        payload_sha256: hash,
        detail: format!(
            "Omissão legal verificada (Lei 14.133/2021 art. 94/174): consulta PNCP para CNPJ {cnpj_orgao} retornou HTTP 200 JSON com totalRegistros=0 em todas as janelas {}.",
            years_list.join("/")
        ),
    }
}

/// Busca contratos públicos reais de um município no PNCP (`https://pncp.gov.br/api/consulta/v1/contratos`)
/// usando janelas válidas `<= 365` dias (2026, 2025, 2024) e `cnpjOrgao` oficial da Prefeitura.
///
/// Nunca fabrica contratos sintéticos e distingue explicitamente:
/// - `Ingested`: contratos reais obtidos com `SHA-256` verificável;
/// - `MeasuredZero`: consulta concluída com 0 contratos sem configurar omissão legal verificável (ex.: <= 20k hab art. 176 ou HTTP 204);
/// - `EntityOmissionVerified`: todas as janelas retornaram HTTP 200 JSON (`totalRegistros=0`) em ente obrigado;
/// - `SourceUnavailable`: erro de rede, timeout, HTTP 422/429 ou CNPJ do ente não resolvido (não penaliza o ente).
pub async fn fetch_city_pncp_contracts(
    ibge_code: &str,
    mun_name: &str,
    uf: &str,
    online: bool,
) -> OfficialFetchOutcome<Vec<RealPncpContract>> {
    fetch_city_pncp_contracts_with_pop(ibge_code, mun_name, uf, None, online).await
}

#[derive(Debug, Clone)]
pub(crate) struct PncpHttpResponse {
    pub status: u16,
    pub retry_after: Option<String>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct PncpRetryPolicy {
    pub max_429_retries: usize,
    pub base_backoff_ms: u64,
}

impl Default for PncpRetryPolicy {
    fn default() -> Self {
        Self {
            max_429_retries: PNCP_MAX_429_RETRIES,
            base_backoff_ms: PNCP_BACKOFF_BASE_MS,
        }
    }
}

async fn send_reqwest_pncp(client: &reqwest::Client, url: &str) -> Result<PncpHttpResponse, String> {
    let resp = client
        .get(url)
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let retry_after = resp
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = resp
        .bytes()
        .await
        .map_err(|e| format!("Erro ao ler corpo PNCP: {e}"))?
        .to_vec();
    Ok(PncpHttpResponse {
        status,
        retry_after,
        body,
    })
}

pub(crate) async fn execute_pncp_get_with_retry<Req, FutReq, Sleep, FutSleep>(
    url: &str,
    mut do_req: Req,
    mut sleep_fn: Sleep,
    policy: PncpRetryPolicy,
) -> Result<PncpHttpResponse, String>
where
    Req: FnMut(String) -> FutReq,
    FutReq: std::future::Future<Output = Result<PncpHttpResponse, String>>,
    Sleep: FnMut(Duration) -> FutSleep,
    FutSleep: std::future::Future<Output = ()>,
{
    for attempt in 0..=policy.max_429_retries {
        match do_req(url.to_owned()).await {
            Ok(resp) => {
                if !matches!(resp.status, 429 | 502 | 503 | 504)
                    || attempt == policy.max_429_retries
                {
                    return Ok(resp);
                }
                let delay_ms = compute_429_backoff_ms(
                    attempt,
                    resp.retry_after.as_deref(),
                    policy.base_backoff_ms,
                );
                sleep_fn(Duration::from_millis(delay_ms)).await;
            }
            Err(err) => {
                if attempt >= 1 || attempt == policy.max_429_retries {
                    return Err(err);
                }
                let delay_ms = compute_429_backoff_ms(attempt, None, policy.base_backoff_ms);
                sleep_fn(Duration::from_millis(delay_ms)).await;
            }
        }
    }
    unreachable!("loop always returns on attempt == max_429_retries")
}

enum WindowPageOutcome {
    Contracts {
        contracts: Vec<RealPncpContract>,
        raw_bytes: Vec<u8>,
        total_reported: i64,
        first_url: String,
    },
    Empty {
        url: String,
        hash: String,
        explicit_json: bool,
    },
    Http422 {
        url: String,
        detail: String,
    },
    Unavailable {
        url: String,
        detail: String,
    },
}

#[allow(clippy::too_many_arguments)]
async fn fetch_pncp_window_paginated<Req, FutReq, Sleep, FutSleep>(
    cnpj_orgao: &str,
    ibge_code: &str,
    win: &PncpDateWindow,
    page_size: usize,
    today: NaiveDate,
    do_req: &mut Req,
    sleep_fn: &mut Sleep,
    policy: PncpRetryPolicy,
) -> WindowPageOutcome
where
    Req: FnMut(String) -> FutReq,
    FutReq: std::future::Future<Output = Result<PncpHttpResponse, String>>,
    Sleep: FnMut(Duration) -> FutSleep,
    FutSleep: std::future::Future<Output = ()>,
{
    let clamped = match clamp_pncp_window(win, today) {
        Ok(w) => w,
        Err(err) => {
            return WindowPageOutcome::Unavailable {
                url: format!("{PNCP_CONTRACTS_BASE}?cnpjOrgao={cnpj_orgao}"),
                detail: err,
            };
        }
    };

    let mut page_contracts: Vec<RealPncpContract> = Vec::new();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let mut combined_bytes: Vec<u8> = Vec::new();
    let mut total_reported: i64 = 0;
    let mut first_url: Option<String> = None;
    let mut max_pages: usize = 1;
    let mut pagina: usize = 1;

    while pagina <= max_pages {
        let url = format!(
            "{PNCP_CONTRACTS_BASE}?dataInicial={}&dataFinal={}&cnpjOrgao={cnpj_orgao}&pagina={pagina}&tamanhoPagina={page_size}",
            clamped.start_yyyymmdd, clamped.end_yyyymmdd
        );
        if first_url.is_none() {
            first_url = Some(url.clone());
        }

        let resp = match execute_pncp_get_with_retry(&url, &mut *do_req, &mut *sleep_fn, policy).await {
            Ok(r) => r,
            Err(e) => {
                return WindowPageOutcome::Unavailable {
                    url,
                    detail: format!(
                        "Timeout ou erro de rede na API PNCP ({}–{}): {e} — não penaliza o ente.",
                        clamped.start_yyyymmdd, clamped.end_yyyymmdd
                    ),
                };
            }
        };

        if resp.status == 422 {
            let body_snippet: String = String::from_utf8_lossy(&resp.body)
                .chars()
                .take(180)
                .collect();
            return WindowPageOutcome::Http422 {
                url,
                detail: format!(
                    "API PNCP respondeu HTTP 422 ({body_snippet}) — não penaliza o ente."
                ),
            };
        }

        if resp.status == 204 {
            if pagina == 1 {
                let marker = format!("PNCP_HTTP_204|{url}");
                return WindowPageOutcome::Empty {
                    url,
                    hash: sha256_hex(marker.as_bytes()),
                    explicit_json: false,
                };
            }
            break;
        }

        if !(200..300).contains(&resp.status) {
            let body_snippet: String = String::from_utf8_lossy(&resp.body)
                .chars()
                .take(180)
                .collect();
            return WindowPageOutcome::Unavailable {
                url,
                detail: format!(
                    "API PNCP respondeu HTTP {} ({body_snippet}) — não penaliza o ente.",
                    resp.status
                ),
            };
        }

        if resp.body.is_empty() {
            if pagina == 1 {
                let marker = format!("PNCP_EMPTY_200|{url}");
                return WindowPageOutcome::Empty {
                    url,
                    hash: sha256_hex(marker.as_bytes()),
                    explicit_json: false,
                };
            }
            break;
        }

        let parsed = match parse_pncp_contracts_payload(&resp.body, Some(ibge_code)) {
            Ok(items) => items,
            Err(e) => {
                return WindowPageOutcome::Unavailable { url, detail: e };
            }
        };

        let meta = serde_json::from_slice::<Value>(&resp.body).ok();
        let json_total_registros = meta
            .as_ref()
            .and_then(|v| v.get("totalRegistros").and_then(Value::as_i64));
        let json_total_paginas = meta
            .as_ref()
            .and_then(|v| v.get("totalPaginas").and_then(Value::as_u64))
            .map(|p| (p as usize).clamp(1, PNCP_SAFETY_MAX_PAGES));
        let raw_items_empty = meta
            .as_ref()
            .and_then(|v| v.get("data").and_then(Value::as_array))
            .is_none_or(Vec::is_empty);

        if pagina == 1 {
            if let Some(tp) = json_total_paginas {
                max_pages = tp;
            }
            if let Some(tr) = json_total_registros {
                total_reported = tr;
            }
            if parsed.is_empty() && raw_items_empty && max_pages <= 1 {
                return WindowPageOutcome::Empty {
                    url,
                    hash: sha256_hex(&resp.body),
                    explicit_json: json_total_registros.is_none_or(|t| t == 0),
                };
            }
        }

        if raw_items_empty {
            break;
        }

        combined_bytes.extend_from_slice(&resp.body);
        for ct in parsed {
            if seen_ids.insert(ct.pncp_id.clone()) {
                page_contracts.push(ct);
            }
        }
        pagina += 1;
    }

    if page_contracts.is_empty() {
        return WindowPageOutcome::Empty {
            url: first_url.unwrap_or_else(|| format!("{PNCP_CONTRACTS_BASE}?cnpjOrgao={cnpj_orgao}")),
            hash: sha256_hex(&combined_bytes),
            explicit_json: true,
        };
    }

    WindowPageOutcome::Contracts {
        contracts: page_contracts,
        raw_bytes: combined_bytes,
        total_reported,
        first_url: first_url.unwrap_or_else(|| format!("{PNCP_CONTRACTS_BASE}?cnpjOrgao={cnpj_orgao}")),
    }
}

#[allow(clippy::too_many_arguments)]
async fn fetch_pncp_window_with_422_fallback<Req, FutReq, Sleep, FutSleep>(
    cnpj_orgao: &str,
    ibge_code: &str,
    win: &PncpDateWindow,
    today: NaiveDate,
    do_req: &mut Req,
    sleep_fn: &mut Sleep,
    policy: PncpRetryPolicy,
) -> WindowPageOutcome
where
    Req: FnMut(String) -> FutReq,
    FutReq: std::future::Future<Output = Result<PncpHttpResponse, String>>,
    Sleep: FnMut(Duration) -> FutSleep,
    FutSleep: std::future::Future<Output = ()>,
{
    let first = fetch_pncp_window_paginated(
        cnpj_orgao,
        ibge_code,
        win,
        PNCP_PAGE_SIZE,
        today,
        do_req,
        sleep_fn,
        policy,
    )
    .await;

    let WindowPageOutcome::Http422 { url, detail } = first else {
        return first;
    };

    let Ok(halves) = split_pncp_window_half(win, today) else {
        return WindowPageOutcome::Unavailable { url, detail };
    };
    if halves.is_empty() {
        return WindowPageOutcome::Unavailable { url, detail };
    }

    let mut merged_contracts: Vec<RealPncpContract> = Vec::new();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let mut merged_bytes: Vec<u8> = Vec::new();
    let mut total_reported: i64 = 0;
    let mut first_ok_url: Option<String> = None;
    let mut last_empty: Option<(String, String, bool)> = None;
    let mut all_explicit_json = true;
    let mut any_unavailable: Option<(String, String)> = None;

    for half in &halves {
        match fetch_pncp_window_paginated(
            cnpj_orgao,
            ibge_code,
            half,
            PNCP_FALLBACK_PAGE_SIZE,
            today,
            do_req,
            sleep_fn,
            policy,
        )
        .await
        {
            WindowPageOutcome::Contracts {
                contracts,
                raw_bytes,
                total_reported: tr,
                first_url,
            } => {
                if first_ok_url.is_none() {
                    first_ok_url = Some(first_url);
                }
                total_reported += tr;
                merged_bytes.extend_from_slice(&raw_bytes);
                for ct in contracts {
                    if seen_ids.insert(ct.pncp_id.clone()) {
                        merged_contracts.push(ct);
                    }
                }
            }
            WindowPageOutcome::Empty {
                url: eu,
                hash,
                explicit_json,
            } => {
                all_explicit_json &= explicit_json;
                if last_empty.is_none() {
                    last_empty = Some((eu, hash, explicit_json));
                }
            }
            WindowPageOutcome::Http422 { url: u, detail: d }
            | WindowPageOutcome::Unavailable { url: u, detail: d } => {
                any_unavailable = Some((u, d));
            }
        }
    }

    if !merged_contracts.is_empty() {
        return WindowPageOutcome::Contracts {
            contracts: merged_contracts,
            raw_bytes: merged_bytes,
            total_reported,
            first_url: first_ok_url.unwrap_or(url),
        };
    }

    if let Some((u, d)) = any_unavailable {
        return WindowPageOutcome::Unavailable { url: u, detail: d };
    }

    if let Some((eu, hash, _)) = last_empty {
        return WindowPageOutcome::Empty {
            url: eu,
            hash,
            explicit_json: all_explicit_json,
        };
    }

    WindowPageOutcome::Unavailable { url, detail }
}

pub(crate) async fn collect_pncp_windows_with_transport<Req, FutReq, Sleep, FutSleep>(
    ibge_code: &str,
    cnpj_orgao: &str,
    population: Option<f64>,
    today: NaiveDate,
    mut do_req: Req,
    mut sleep_fn: Sleep,
    policy: PncpRetryPolicy,
) -> OfficialFetchOutcome<Vec<RealPncpContract>>
where
    Req: FnMut(String) -> FutReq,
    FutReq: std::future::Future<Output = Result<PncpHttpResponse, String>>,
    Sleep: FnMut(Duration) -> FutSleep,
    FutSleep: std::future::Future<Output = ()>,
{
    let Some(cnpj_norm) = normalize_cnpj_14(cnpj_orgao) else {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: format!("{PNCP_CONTRACTS_BASE}?codigoMunicipioIbge={ibge_code}"),
            detail: format!("CNPJ do órgão inválido para consulta PNCP: '{cnpj_orgao}'."),
        };
    };

    let windows = build_valid_pncp_windows(today);
    let mut collected: Vec<RealPncpContract> = Vec::new();
    let mut seen_pncp_ids: BTreeSet<String> = BTreeSet::new();
    let mut combined_bytes: Vec<u8> = Vec::new();
    let mut best_year: Option<i64> = None;
    let mut best_url: Option<String> = None;
    let mut total_reported: i64 = 0;
    let mut verified_empty_windows: Vec<(i64, String, String, bool)> = Vec::new();
    let mut had_unavailable_window = false;
    let mut last_error_url = format!("{PNCP_CONTRACTS_BASE}?cnpjOrgao={cnpj_norm}");
    let mut last_error_detail = String::from("API PNCP temporariamente indisponível.");

    for win in &windows {
        match fetch_pncp_window_with_422_fallback(
            &cnpj_norm,
            ibge_code,
            win,
            today,
            &mut do_req,
            &mut sleep_fn,
            policy,
        )
        .await
        {
            WindowPageOutcome::Contracts {
                contracts,
                raw_bytes,
                total_reported: tr,
                first_url,
            } => {
                total_reported += tr;
                combined_bytes.extend_from_slice(&raw_bytes);
                if best_year.is_none() {
                    best_year = Some(win.fiscal_year);
                    best_url = Some(first_url);
                }
                for ct in contracts {
                    if seen_pncp_ids.insert(ct.pncp_id.clone()) {
                        collected.push(ct);
                    }
                }
            }
            WindowPageOutcome::Empty {
                url,
                hash,
                explicit_json,
            } => {
                verified_empty_windows.push((win.fiscal_year, url, hash, explicit_json));
            }
            WindowPageOutcome::Http422 { url, detail }
            | WindowPageOutcome::Unavailable { url, detail } => {
                had_unavailable_window = true;
                last_error_url = url;
                last_error_detail = detail;
            }
        }
    }

    if !collected.is_empty() {
        let hash = sha256_hex(&combined_bytes);
        let cnt = collected.len();
        let src_url = best_url.unwrap_or(last_error_url);
        let detail = if total_reported > cnt as i64 {
            format!(
                "{cnt} contratos públicos reais ingeridos do PNCP (CNPJ {cnpj_norm}; {total_reported} registros totais nas janelas consultadas)."
            )
        } else {
            format!(
                "{cnt} contratos públicos reais ingeridos do PNCP (CNPJ {cnpj_norm})."
            )
        };
        return OfficialFetchOutcome::Ingested {
            items: collected,
            reference_year: best_year,
            source_url: src_url,
            payload_sha256: hash,
            detail,
        };
    }

    classify_pncp_empty_windows(
        &cnpj_norm,
        population,
        windows.len(),
        &verified_empty_windows,
        had_unavailable_window,
        &last_error_url,
        &last_error_detail,
    )
}

pub async fn fetch_city_pncp_contracts_with_pop(
    ibge_code: &str,
    mun_name: &str,
    uf: &str,
    population: Option<f64>,
    online: bool,
) -> OfficialFetchOutcome<Vec<RealPncpContract>> {
    let default_url = format!("{PNCP_CONTRACTS_BASE}?codigoMunicipioIbge={ibge_code}");
    if !online || ibge_code.len() != 7 {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: default_url,
            detail: String::from("Modo offline ou código IBGE inválido."),
        };
    }

    let Some(cnpj_orgao) = resolve_municipal_cnpj(ibge_code, mun_name, uf).await else {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: SICONFI_ENTES_URL.to_owned(),
            detail: format!(
                "CNPJ oficial da Prefeitura de {mun_name}/{uf} (IBGE {ibge_code}) não resolvido via SICONFI/PNCP — não penaliza o ente."
            ),
        };
    };

    let Ok(client) = build_http_client(PNCP_HTTP_TIMEOUT_SECS) else {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: format!("{PNCP_CONTRACTS_BASE}?cnpjOrgao={cnpj_orgao}"),
            detail: String::from("Falha ao inicializar cliente HTTP PNCP."),
        };
    };

    let today = Utc::now().date_naive();
    collect_pncp_windows_with_transport(
        ibge_code,
        &cnpj_orgao,
        population,
        today,
        |url| {
            let c = client.clone();
            async move { send_reqwest_pncp(&c, &url).await }
        },
        tokio::time::sleep,
        PncpRetryPolicy::default(),
    )
    .await
}

/// Resolve uma `authority_unit_id` existente no banco para o município e macrocampo LOA,
/// compatível tanto com os municípios padronizados (`prefeitura-{uf}-{slug}`, `sec-*-{uf}-{slug}`)
/// quanto com o piloto Recife (`prefeitura-recife`, `sec-educ-recife`, `sesau-recife`, etc.).
fn resolve_contract_authority_unit_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    policy_domain_code: &str,
) -> StoreResult<Option<String>> {
    // 1. Procura unidade municipal vinculada ao território cuja `policy_domain_code` contenha o domínio.
    let rows = tx.query_rows(
        "SELECT u.id, u.policy_domain_code, u.unit_kind
         FROM authority_units u
         JOIN authority_territories at ON at.authority_unit_id = u.id
         WHERE at.territory_id = ?1
           AND u.active = 1
           AND u.scope_level = 'municipal'
           AND u.branch = 'executive'
         ORDER BY CASE u.unit_kind
             WHEN 'secretariat_or_ministry' THEN 1
             WHEN 'autarchy_or_agency' THEN 2
             WHEN 'executive_head' THEN 3
             ELSE 4
         END, u.id ASC",
        &[SqlParam::from(mun_tid)],
    )?;
    let units: Vec<(String, Option<String>, String)> = rows
        .into_iter()
        .map(|r| Ok((r.get_string(0)?, r.get_opt_string(1)?, r.get_string(2)?)))
        .collect::<StoreResult<Vec<_>>>()?;

    for (uid, dom_opt, _) in &units {
        if let Some(dom) = dom_opt
            && dom.split(',').any(|part| part.trim() == policy_domain_code)
        {
            return Ok(Some(uid.clone()));
        }
    }

    // 2. Compatibilidade com IDs históricos do piloto Recife (onde `policy_domain_code` pode ser NULL).
    if mun_tid == "br-pe-recife" {
        let recife_target = match policy_domain_code {
            "educacao" => "sec-educ-recife",
            "saude" => "sesau-recife",
            "assistencia_social" | "infancia_juventude" => "sdsdh-recife",
            "cultura_esporte_lazer" => "secult-recife",
            "infraestrutura_saneamento_habitacao" => "emlurb-recife",
            "mobilidade_transporte" => "cttu-recife",
            "seguranca_ordem_publica" => "segov-guarda-recife",
            "meio_ambiente_defesa_civil" => "defesa-civil-recife",
            "orcamento_integridade_administracao" => "seplag-recife",
            _ => "prefeitura-recife",
        };
        if units.iter().any(|(uid, _, _)| uid == recife_target) {
            return Ok(Some(String::from(recife_target)));
        }
    }

    // 3. Fallback seguro: chefia do Executivo municipal (`executive_head`), ou primeira unidade executiva.
    if let Some((uid, _, _)) = units.iter().find(|(_, _, kind)| kind == "executive_head") {
        return Ok(Some(uid.clone()));
    }
    if let Some((uid, _, _)) = units.first() {
        return Ok(Some(uid.clone()));
    }

    // 4. Último fallback: qualquer unidade ativa vinculada diretamente ao município.
    let any_unit = tx
        .query_opt(
            "SELECT u.id
             FROM authority_units u
             JOIN authority_territories at ON at.authority_unit_id = u.id
             WHERE at.territory_id = ?1 AND u.active = 1
             LIMIT 1",
            &[SqlParam::from(mun_tid)],
        )?
        .and_then(|r| r.get_string(0).ok());
    Ok(any_unit)
}

/// Persiste fornecedores e contratos reais do PNCP em `contractors` e `public_contracts`
/// (valores em centavos `i64`, `ON CONFLICT(id) DO UPDATE` preservando todas as FKs).
///
/// Retorna `(contractors_upserted, contracts_upserted)`.
pub fn persist_city_pncp_contracts(
    tx: &Connection,
    mun_tid: &str,
    items: &[RealPncpContract],
    fallback_source_url: &str,
    now: &str,
) -> StoreResult<(usize, usize)> {
    persist_city_pncp_contracts_db(&SqliteConnRef(tx), mun_tid, items, fallback_source_url, now)
}

/// Versão dual-SQL de [`persist_city_pncp_contracts`] operando sobre [`SqlExec`].
pub fn persist_city_pncp_contracts_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    items: &[RealPncpContract],
    fallback_source_url: &str,
    now: &str,
) -> StoreResult<(usize, usize)> {
    if items.is_empty() {
        return Ok((0, 0));
    }

    let mut auth_cache: HashMap<String, Option<String>> = HashMap::new();
    let mut seen_contractors: HashSet<String> = HashSet::new();
    let mut contracts_upserted = 0_usize;

    for c in items {
        let auth_id = if let Some(cached) = auth_cache.get(&c.policy_domain_code) {
            cached.clone()
        } else {
            let resolved = resolve_contract_authority_unit_db(tx, mun_tid, &c.policy_domain_code)?;
            auth_cache.insert(c.policy_domain_code.clone(), resolved.clone());
            resolved
        };
        let Some(authority_unit_id) = auth_id else {
            continue;
        };

        // Reutiliza contratada existente pelo CNPJ (com ou sem máscara) para respeitar UNIQUE(cnpj) e FKs.
        let existing_cid = tx
            .query_opt(
                "SELECT id FROM contractors
                 WHERE replace(replace(replace(cnpj, '.', ''), '/', ''), '-', '') = ?1
                 LIMIT 1",
                &[SqlParam::from(&c.supplier_cnpj)],
            )?
            .and_then(|r| r.get_string(0).ok());

        let final_cid = if let Some(eid) = existing_cid {
            eid
        } else {
            let cid = format!("pncp-forn-{}", slugify(&c.supplier_cnpj));
            tx.execute(
                "INSERT INTO contractors (
                    id, cnpj, legal_name, trade_name, entity_kind, source_name, created_at
                 ) VALUES (?1, ?2, ?3, ?3, ?4, 'PNCP (API Oficial)', ?5)
                 ON CONFLICT(id) DO UPDATE SET
                    legal_name = excluded.legal_name,
                    entity_kind = excluded.entity_kind",
                &[
                    SqlParam::from(&cid),
                    SqlParam::from(&c.supplier_cnpj),
                    SqlParam::from(&c.supplier_name),
                    SqlParam::from(&c.supplier_kind),
                    SqlParam::from(now),
                ],
            )?;
            cid
        };
        seen_contractors.insert(final_cid.clone());

        let ct_id = format!("pncp-ct-{}", slugify(&c.pncp_id));
        let contract_url = if c.source_url.trim().is_empty() {
            fallback_source_url
        } else {
            c.source_url.as_str()
        };
        let net_amendments_cents = c.global_value_cents - c.initial_value_cents;
        let suppression_cents = (c.initial_value_cents - c.global_value_cents).max(0);
        let meta_json = serde_json::json!({
            "modalidade": c.modalidade,
            "amparo_legal_codigo": c.amparo_legal_codigo,
            "amparo_legal_nome": c.amparo_legal_nome,
            "art_75_viii_emergencial": c.art_75_viii_emergencial,
            "valor_estimado_cents": c.valor_estimado_cents,
            "valor_homologado_cents": c.valor_homologado_cents,
            "valor_global_cents": c.global_value_cents,
            "net_amendments_cents": net_amendments_cents,
            "suppression_cents": suppression_cents,
            "orgao_cnpj": c.orgao_cnpj,
            "orgao_name": c.orgao_name,
            "unidade_name": c.unidade_name,
        })
        .to_string();

        tx.execute(
            "INSERT INTO public_contracts (
                id, contract_number, contractor_id, authority_unit_id, territory_id,
                policy_domain_code, object_summary, initial_value_cents,
                amendments_value_cents, paid_value_cents, start_date, end_date,
                status, source_name, source_url, metadata_json, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, ?10, ?11, 'active',
                       'PNCP — Portal Nacional de Contratações Públicas (Oficial)', ?12, ?13, ?14)
             ON CONFLICT(id) DO UPDATE SET
                contract_number = excluded.contract_number,
                contractor_id = excluded.contractor_id,
                authority_unit_id = excluded.authority_unit_id,
                policy_domain_code = excluded.policy_domain_code,
                object_summary = excluded.object_summary,
                initial_value_cents = excluded.initial_value_cents,
                amendments_value_cents = excluded.amendments_value_cents,
                start_date = excluded.start_date,
                end_date = excluded.end_date,
                source_url = excluded.source_url,
                metadata_json = excluded.metadata_json,
                updated_at = excluded.updated_at",
            &[
                SqlParam::from(&ct_id),
                SqlParam::from(&c.contract_number),
                SqlParam::from(&final_cid),
                SqlParam::from(&authority_unit_id),
                SqlParam::from(mun_tid),
                SqlParam::from(&c.policy_domain_code),
                SqlParam::from(&c.object_summary),
                SqlParam::from(c.initial_value_cents.max(0)),
                SqlParam::from(c.amendments_value_cents.max(0)),
                SqlParam::from(&c.start_date),
                SqlParam::from(c.end_date.as_deref()),
                SqlParam::from(contract_url),
                SqlParam::from(&meta_json),
                SqlParam::from(now),
            ],
        )?;
        contracts_upserted += 1;
    }

    Ok((seen_contractors.len(), contracts_upserted))
}

fn extract_pncp_source_total(detail: &str, persisted_count: usize) -> Option<i64> {
    if let Some(prefix) = detail.split(" registros totais").next()
        && let Some(num_str) = prefix.rsplit("; ").next()
        && let Ok(n) = num_str.trim().parse::<i64>()
    {
        return Some(n.max(persisted_count as i64));
    }
    Some(persisted_count as i64)
}

fn record_pncp_provenance_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    outcome: &OfficialFetchOutcome<Vec<RealPncpContract>>,
    persisted_count: usize,
    checked_at: &str,
) -> StoreResult<()> {
    let meta = match outcome {
        OfficialFetchOutcome::Ingested { detail, .. } => {
            let src_tot = extract_pncp_source_total(detail, persisted_count);
            let truncated = src_tot.is_some_and(|t| t > persisted_count as i64);
            ProvenanceMeta {
                source_total_records: src_tot,
                is_truncated: truncated,
                reference_period: None,
                is_provisional: false,
                budget_basis: None,
            }
        }
        OfficialFetchOutcome::EntityOmissionVerified { .. }
        | OfficialFetchOutcome::Inapplicable { .. }
        | OfficialFetchOutcome::MeasuredZero { .. } => ProvenanceMeta {
            source_total_records: Some(0),
            is_truncated: false,
            reference_period: None,
            is_provisional: false,
            budget_basis: None,
        },
        OfficialFetchOutcome::SourceUnavailable { .. } => ProvenanceMeta::default(),
    };
    record_outcome_provenance_with_meta_db(
        tx,
        mun_tid,
        "A",
        "pncp_contracts",
        "PNCP — Contratos Públicos Oficiais (Lei 14.133/2021)",
        outcome,
        |_| persisted_count as i64,
        checked_at,
        &meta,
    )
}


#[derive(Debug, Clone)]
struct ActiveCityTarget {
    territory_id: String,
    name: String,
    ibge_code: String,
    uf: String,
    population: Option<f64>,
}

fn load_active_municipalities_db(
    db: &impl SqlExec,
    uf_filter: Option<&str>,
) -> StoreResult<Vec<ActiveCityTarget>> {
    let uf_parent = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| format!("br-{}", u.to_lowercase()));

    let q_rows = if let Some(ref parent_id) = uf_parent {
        db.query_rows(
            "SELECT m.id, m.name, m.ibge_code, m.parent_id, MAX(ti.metric_value_x10000) AS pop
             FROM authority_territories at
             JOIN territories m ON m.id = at.territory_id
             LEFT JOIN territory_indicators ti
               ON ti.territory_id = m.id AND ti.metric_key = 'populacao_total'
             WHERE m.level = 'municipality'
               AND m.ibge_code IS NOT NULL
               AND length(m.ibge_code) = 7
               AND m.parent_id = ?1
             GROUP BY m.id, m.name, m.ibge_code, m.parent_id
             ORDER BY m.id ASC",
            &[SqlParam::from(parent_id)],
        )?
    } else {
        db.query_rows(
            "SELECT m.id, m.name, m.ibge_code, m.parent_id, MAX(ti.metric_value_x10000) AS pop
             FROM authority_territories at
             JOIN territories m ON m.id = at.territory_id
             LEFT JOIN territory_indicators ti
               ON ti.territory_id = m.id AND ti.metric_key = 'populacao_total'
             WHERE m.level = 'municipality'
               AND m.ibge_code IS NOT NULL
               AND length(m.ibge_code) = 7
             GROUP BY m.id, m.name, m.ibge_code, m.parent_id
             ORDER BY m.id ASC",
            &[],
        )?
    };

    let mut rows = Vec::with_capacity(q_rows.len());
    for r in q_rows {
        let pid = r.get_string(3)?;
        let uf = pid
            .strip_prefix("br-")
            .unwrap_or("BR")
            .to_uppercase();
        let pop_x10000 = r.get_opt_i64(4)?;
        rows.push(ActiveCityTarget {
            territory_id: r.get_string(0)?,
            name: r.get_string(1)?,
            ibge_code: r.get_string(2)?,
            uf,
            population: pop_x10000.map(crate::common::unscale_metric_x10000),
        });
    }
    Ok(rows)
}

/// Sincroniza contratos reais do PNCP para todos os municípios ativos (ou filtrados por `uf_filter`),
/// grava `territory_data_provenance` (`pncp_contracts`) com `payload_sha256` e dispara
/// automaticamente a consulta QSA da Receita Federal (com rate-limit cortês) para os
/// `top_qsa_per_city` CNPJs contratados de maior valor de cada cidade, gravando
/// `contractor_partners_qsa` e proveniência `rfb_qsa`.
pub async fn sync_pncp_and_qsa(
    db_path: &Path,
    online: bool,
    uf_filter: Option<&str>,
    top_qsa_per_city: usize,
) -> StoreResult<PncpQsaSyncReport> {
    let db = CivicSqlDb::open_sqlite(db_path)?;
    sync_pncp_and_qsa_db(&db, online, uf_filter, top_qsa_per_city).await
}

/// Versão dual-SQL de [`sync_pncp_and_qsa`] operando sobre [`CivicSqlDb`].
pub async fn sync_pncp_and_qsa_db(
    db: &CivicSqlDb,
    online: bool,
    uf_filter: Option<&str>,
    top_qsa_per_city: usize,
) -> StoreResult<PncpQsaSyncReport> {
    sync_pncp_and_qsa_with_limit_db(db, online, uf_filter, top_qsa_per_city, None).await
}

/// Versão com `--limit` e circuit breaker contra timeouts consecutivos no Serpro/PNCP.
pub async fn sync_pncp_and_qsa_with_limit_db(
    db: &CivicSqlDb,
    online: bool,
    uf_filter: Option<&str>,
    top_qsa_per_city: usize,
    limit: Option<usize>,
) -> StoreResult<PncpQsaSyncReport> {
    db.init_schema()?;
    let mut targets = load_active_municipalities_db(db, uf_filter)?;
    if let Some(n) = limit
        && n > 0
    {
        targets.truncate(n);
    }

    let mut report = PncpQsaSyncReport::default();
    if targets.is_empty() {
        return Ok(report);
    }

    // Pré-aquece o catálogo oficial SICONFI (1 requisição para todos os 5.570 municípios) antes dos lotes.
    if online {
        let _ = get_siconfi_municipal_cnpj(&targets[0].ibge_code).await;
    }

    // Etapa 1: Ingestão PNCP em pequenos pares concorrentes (evita sobrecarga no Serpro/PNCP).
    let mut consecutive_unavailable = 0_usize;
    let mut circuit_tripped = false;
    for (pair_idx, pair) in targets.chunks(2).enumerate() {
        if online && pair_idx > 0 && !circuit_tripped {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let outcomes: Vec<(&ActiveCityTarget, OfficialFetchOutcome<Vec<RealPncpContract>>)> =
            if circuit_tripped {
                pair.iter()
                    .map(|c| {
                        (
                            c,
                            OfficialFetchOutcome::SourceUnavailable {
                                source_url: format!("{PNCP_CONTRACTS_BASE}?codigoMunicipioIbge={}", c.ibge_code),
                                detail: String::from(
                                    "Circuit breaker PNCP acionado após 5 indisponibilidades consecutivas da API Serpro/PNCP.",
                                ),
                            },
                        )
                    })
                    .collect()
            } else if pair.len() == 2 {
                let (o0, o1) = tokio::join!(
                    fetch_city_pncp_contracts_with_pop(
                        &pair[0].ibge_code,
                        &pair[0].name,
                        &pair[0].uf,
                        pair[0].population,
                        online
                    ),
                    fetch_city_pncp_contracts_with_pop(
                        &pair[1].ibge_code,
                        &pair[1].name,
                        &pair[1].uf,
                        pair[1].population,
                        online
                    ),
                );
                vec![(&pair[0], o0), (&pair[1], o1)]
            } else {
                let o0 = fetch_city_pncp_contracts_with_pop(
                    &pair[0].ibge_code,
                    &pair[0].name,
                    &pair[0].uf,
                    pair[0].population,
                    online,
                )
                .await;
                vec![(&pair[0], o0)]
            };

        let now = utc_now_iso();
        db.in_transaction(|tx| {
            for (city, outcome) in &outcomes {
                report.municipalities_checked += 1;
                let mut persisted_contracts = 0_usize;
                match outcome {
                    OfficialFetchOutcome::Ingested {
                        items, source_url, ..
                    } => {
                        consecutive_unavailable = 0;
                        let (c_up, ct_up) = persist_city_pncp_contracts_db(
                            tx,
                            &city.territory_id,
                            items,
                            source_url,
                            &now,
                        )?;
                        persisted_contracts = ct_up;
                        report.contractors_upserted += c_up;
                        report.contracts_upserted += ct_up;
                        report.municipalities_ingested += 1;
                    }
                    OfficialFetchOutcome::MeasuredZero { .. } => {
                        consecutive_unavailable = 0;
                        report.municipalities_measured_zero += 1;
                    }
                    OfficialFetchOutcome::Inapplicable { .. } => {
                        consecutive_unavailable = 0;
                        report.municipalities_inapplicable += 1;
                    }
                    OfficialFetchOutcome::EntityOmissionVerified { .. } => {
                        consecutive_unavailable = 0;
                        report.municipalities_omission_verified += 1;
                    }
                    OfficialFetchOutcome::SourceUnavailable { .. } => {
                        if online && !circuit_tripped {
                            consecutive_unavailable += 1;
                            if consecutive_unavailable >= 5 {
                                circuit_tripped = true;
                            }
                        }
                        report.municipalities_unavailable += 1;
                    }
                }
                record_pncp_provenance_db(
                    tx,
                    &city.territory_id,
                    outcome,
                    persisted_contracts,
                    &now,
                )?;
            }
            Ok(())
        })?;
    }

    // Etapa 2: QSA automático (Receita Federal via BrasilAPI / Minha Receita) para os Top-N CNPJs por cidade.
    if top_qsa_per_city == 0 {
        return Ok(report);
    }

    let mut fetched_qsa_cache: HashMap<String, Option<QsaCompanyResult>> = HashMap::new();
    let mut made_qsa_http_call = false;

    for city in &targets {
        // Seleciona os Top-N fornecedores PJ (CNPJ 14 dígitos) de maior valor contratado na cidade.
        let top_contractors: Vec<(String, String, bool)> = db
            .query_rows(
                "SELECT c.id,
                        c.cnpj,
                        EXISTS(SELECT 1 FROM contractor_partners_qsa q WHERE q.contractor_id = c.id) AS has_qsa
                 FROM public_contracts pc
                 JOIN contractors c ON c.id = pc.contractor_id
                 WHERE pc.territory_id = ?1
                   AND length(replace(replace(replace(c.cnpj, '.', ''), '/', ''), '-', '')) = 14
                 GROUP BY c.id, c.cnpj
                 ORDER BY SUM(pc.initial_value_cents + pc.amendments_value_cents) DESC
                 LIMIT ?2",
                &[
                    SqlParam::from(&city.territory_id),
                    SqlParam::from(top_qsa_per_city as i64),
                ],
            )?
            .into_iter()
            .map(|r| Ok((r.get_string(0)?, r.get_string(1)?, r.get_bool(2)?)))
            .collect::<StoreResult<Vec<_>>>()?;

        if top_contractors.is_empty() {
            continue;
        }

        let mut city_qsa_hashes: Vec<String> = Vec::new();
        let mut city_last_source_url: Option<String> = None;
        let mut city_had_success = false;
        let mut city_had_existing_qsa = false;
        let mut city_all_inapplicable = true;

        for (cid, cnpj, already_has_qsa) in &top_contractors {
            if *already_has_qsa {
                city_had_existing_qsa = true;
                continue;
            }
            let cnpj_digits = digits_only(cnpj);
            if cnpj_digits.len() != 14 {
                continue;
            }

            report.qsa_contractors_checked += 1;

            let qsa_opt = if let Some(cached) = fetched_qsa_cache.get(&cnpj_digits) {
                cached.clone()
            } else {
                if online && made_qsa_http_call {
                    tokio::time::sleep(Duration::from_millis(QSA_POLITE_DELAY_MS)).await;
                }
                if online {
                    made_qsa_http_call = true;
                }
                let res = fetch_rfb_qsa_for_cnpj(&cnpj_digits, online).await;
                fetched_qsa_cache.insert(cnpj_digits.clone(), res.clone());
                res
            };

            if let Some(qsa) = qsa_opt {
                if !is_qsa_structurally_inapplicable(&qsa) {
                    city_all_inapplicable = false;
                }
                let inserted =
                    db.in_transaction(|tx| persist_qsa_company_result_db(tx, cid, &qsa))?;

                report.qsa_contractors_enriched += 1;
                report.qsa_partners_inserted += inserted;
                city_qsa_hashes.push(qsa.payload_sha256);
                city_last_source_url = Some(qsa.source_url);
                city_had_success = true;
            }
        }

        // Atualiza proveniência `rfb_qsa` para a cidade com base na contagem real de sócios gravados.
        let now = utc_now_iso();
        let city_partners_total: i64 = db
            .query_opt(
                "SELECT COUNT(DISTINCT q.id)
                 FROM contractor_partners_qsa q
                 JOIN public_contracts pc ON pc.contractor_id = q.contractor_id
                 WHERE pc.territory_id = ?1",
                &[SqlParam::from(&city.territory_id)],
            )?
            .map(|r| r.get_i64(0))
            .transpose()?
            .unwrap_or(0);
        let ref_year = i64::from(Utc::now().year());

        if city_partners_total > 0 {
            let combined_hash = if city_qsa_hashes.is_empty() {
                None
            } else {
                Some(sha256_hex(city_qsa_hashes.join("|").as_bytes()))
            };
            upsert_data_provenance_db(
                db,
                &city.territory_id,
                "A",
                "rfb_qsa",
                "Receita Federal — QSA (Quadro de Sócios de Contratadas/OSCs)",
                "ingested",
                Some(ref_year),
                city_partners_total,
                city_last_source_url
                    .as_deref()
                    .or(Some("https://brasilapi.com.br/api/cnpj/v1/")),
                combined_hash.as_deref(),
                &format!(
                    "{city_partners_total} sócios reais ingeridos via Receita Federal (QSA) para os Top-{top_qsa_per_city} CNPJs contratados da cidade."
                ),
                &now,
            )?;
            report.qsa_municipalities_enriched += 1;
        } else if city_had_success {
            let combined_hash = sha256_hex(city_qsa_hashes.join("|").as_bytes());
            let (qsa_status, qsa_detail) = if city_all_inapplicable {
                (
                    "inapplicable",
                    "CNPJs consultados na Receita Federal retornaram HTTP 200 sem QSA por natureza jurídica (S.A./Empresário Individual/órgão público — estruturalmente inaplicável).",
                )
            } else {
                (
                    "measured_zero",
                    "CNPJs consultados na Receita Federal retornaram HTTP 200 com 0 sócios listados no QSA (zero medido).",
                )
            };
            upsert_data_provenance_db(
                db,
                &city.territory_id,
                "A",
                "rfb_qsa",
                "Receita Federal — QSA (Quadro de Sócios de Contratadas/OSCs)",
                qsa_status,
                Some(ref_year),
                0,
                city_last_source_url
                    .as_deref()
                    .or(Some("https://brasilapi.com.br/api/cnpj/v1/")),
                Some(&combined_hash),
                qsa_detail,
                &now,
            )?;
        } else if !city_had_existing_qsa {
            upsert_data_provenance_db(
                db,
                &city.territory_id,
                "A",
                "rfb_qsa",
                "Receita Federal — QSA (Quadro de Sócios de Contratadas/OSCs)",
                "source_unavailable",
                None,
                0,
                Some("https://brasilapi.com.br/api/cnpj/v1/"),
                None,
                "API QSA (BrasilAPI / Minha Receita) indisponível ou modo offline — não penaliza o ente.",
                &now,
            )?;
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use capiba_store::db::open_connection;
    use crate::connectors::qsa::persist_qsa_company_result;

    #[test]
    fn validates_pncp_365_day_window_limits() {
        // Causa raiz histórica do HTTP 422 (731 dias entre 2024-01-01 e 2025-12-31)
        let err = validate_pncp_window("20240101", "20251231").unwrap_err();
        assert!(err.contains("365"));

        // Ano bissexto completo (366 dias inclusivos) deve ser rejeitado por segurança
        assert!(validate_pncp_window("20240101", "20241231").is_err());

        // Janela válida de 365 dias inclusivos (ano não bissexto e ajuste bissexto)
        assert_eq!(validate_pncp_window("20250101", "20251231"), Ok(365));
        assert_eq!(validate_pncp_window("20240102", "20241231"), Ok(365));
        assert_eq!(validate_pncp_window("20260101", "20261203"), Ok(337));

        // Janela invertida deve falhar
        assert!(validate_pncp_window("20251231", "20250101").is_err());
    }

    #[test]
    fn builds_leap_safe_windows_for_three_years() {
        let today = NaiveDate::from_ymd_opt(2026, 12, 3).expect("valid date");
        let wins = build_valid_pncp_windows(today);
        assert_eq!(wins.len(), 5);
        assert_eq!(wins[0].fiscal_year, 2026);
        assert_eq!(wins[0].start_yyyymmdd, "20260101");
        assert_eq!(wins[0].end_yyyymmdd, "20261203");
        // Anos históricos fechados em 2 semestres exatos sem amputar 1º–6/jan
        assert_eq!(wins[1].fiscal_year, 2025);
        assert_eq!(wins[1].start_yyyymmdd, "20250101");
        assert_eq!(wins[1].end_yyyymmdd, "20250630");
        assert_eq!(wins[2].fiscal_year, 2025);
        assert_eq!(wins[2].start_yyyymmdd, "20250701");
        assert_eq!(wins[2].end_yyyymmdd, "20251231");
        assert_eq!(wins[3].fiscal_year, 2024);
        assert_eq!(wins[3].start_yyyymmdd, "20240101");
        assert_eq!(wins[3].end_yyyymmdd, "20240630");
        assert_eq!(wins[4].fiscal_year, 2024);
        assert_eq!(wins[4].start_yyyymmdd, "20240701");
        assert_eq!(wins[4].end_yyyymmdd, "20241231");

        for w in &wins {
            let days = validate_pncp_window(&w.start_yyyymmdd, &w.end_yyyymmdd).expect("valid");
            assert!(days <= PNCP_DEFAULT_WINDOW_DAYS);
            assert!(days <= PNCP_MAX_INCLUSIVE_DAYS);
        }

        // Ano corrente acima de 360 dias (ex.: 31/dez de ano bissexto) particiona via split_pncp_window_in_half
        let leap_end = NaiveDate::from_ymd_opt(2024, 12, 31).expect("leap end");
        let leap_wins = build_valid_pncp_windows(leap_end);
        assert_eq!(leap_wins[0].start_yyyymmdd, "20240101");
        assert_eq!(leap_wins.iter().filter(|w| w.fiscal_year == 2024).count(), 3);
        for w in &leap_wins {
            let days = validate_pncp_window(&w.start_yyyymmdd, &w.end_yyyymmdd).expect("valid");
            assert!(days <= PNCP_DEFAULT_WINDOW_DAYS);
        }
    }

    #[test]
    fn parses_real_pncp_contract_payload_and_cents() {
        let sample_payload = br#"{
            "data": [
                {
                    "anoContrato": 2026,
                    "sequencialContrato": 254,
                    "numeroControlePNCP": "10565000000192-2-000254/2026",
                    "numeroContratoEmpenho": "1501.0016",
                    "niFornecedor": "00000000000191",
                    "nomeRazaoSocialFornecedor": "BANCO DO BRASIL S.A",
                    "objetoContrato": "CONTRATACAO DE SERVICOS TECNICOS ESPECIALIZADOS EM TECNOLOGIA BANCARIA PARA ARRECADACAO MUNICIPAL",
                    "valorInicial": 1385280.00,
                    "valorGlobal": 1500000.55,
                    "valorAcumulado": null,
                    "dataAssinatura": "2026-11-03",
                    "dataVigenciaInicio": "2026-11-03",
                    "dataVigenciaFim": "2031-11-02",
                    "orgaoEntidade": {
                        "cnpj": "10565000000192",
                        "razaoSocial": "MUNICIPIO DO RECIFE",
                        "esferaId": "M"
                    },
                    "unidadeOrgao": {
                        "codigoIbge": "2611606",
                        "nomeUnidade": "SECRETARIA DE FINANCAS"
                    }
                },
                {
                    "anoContrato": 2026,
                    "sequencialContrato": 99,
                    "numeroControlePNCP": "99999999000199-2-000099/2026",
                    "numeroContratoEmpenho": "99/2026",
                    "niFornecedor": "12345678000195",
                    "nomeRazaoSocialFornecedor": "OUTRA CIDADE LTDA",
                    "objetoContrato": "FORNECIMENTO DE MERENDA ESCOLAR",
                    "valorInicial": 1000.0,
                    "valorGlobal": 1000.0,
                    "dataVigenciaInicio": "2026-02-01",
                    "orgaoEntidade": {
                        "cnpj": "99999999000199",
                        "razaoSocial": "MUNICIPIO DE OUTRO LOCAL"
                    },
                    "unidadeOrgao": {
                        "codigoIbge": "2927408",
                        "nomeUnidade": "SECRETARIA DE EDUCACAO"
                    }
                }
            ],
            "totalRegistros": 2
        }"#;

        let parsed = parse_pncp_contracts_payload(sample_payload, Some("2611606")).expect("parse");
        // Contrato de outro IBGE (Salvador 2927408) deve ser filtrado fora de Recife (2611606).
        assert_eq!(parsed.len(), 1);
        let c = &parsed[0];
        assert_eq!(c.pncp_id, "10565000000192-2-000254/2026");
        assert_eq!(c.supplier_cnpj, "00000000000191");
        assert_eq!(c.initial_value_cents, 138_528_000);
        assert_eq!(c.global_value_cents, 150_000_055);
        assert_eq!(c.amendments_value_cents, 11_472_055);
        assert_eq!(c.policy_domain_code, "orcamento_integridade_administracao");
        assert_eq!(
            c.source_url,
            "https://pncp.gov.br/app/contratos/10565000000192/2026/254"
        );
    }

    #[test]
    fn classifies_loa_policy_domains_from_object_and_unit() {
        assert_eq!(
            classify_policy_domain("Aquisicao de merenda escolar para creches", None),
            "educacao"
        );
        assert_eq!(
            classify_policy_domain("Fornecimento de insumos basicos", Some("FUNDO MUNICIPAL DE SAUDE")),
            "saude"
        );
        assert_eq!(
            classify_policy_domain("Reforma de sede do Conselho Tutelar RPA 3", None),
            "infancia_juventude"
        );
        assert_eq!(
            classify_policy_domain("Pavimentacao asfaltica e drenagem de vias", None),
            "infraestrutura_saneamento_habitacao"
        );
        assert_eq!(
            classify_policy_domain("Coleta de residuos solidos e limpeza urbana", None),
            "meio_ambiente_defesa_civil"
        );
        assert_eq!(
            classify_policy_domain("Locacao de sistema contabil", Some("SECRETARIA DE FINANCAS")),
            "orcamento_integridade_administracao"
        );
        // Regressões Cap. 86 Guard T1 (colisões de substring / fronteira de palavra e prioridade objeto > unidade)
        for admin_trap in [
            "Substituicao de divisórias administrativas",
            "Manutencao de subestacao eletrica predial",
            "Subsidio para tarifa administrativa",
            "Impermeabilizacao de subsolo do anexo",
            "Ocupacao de espaco de protocolo",
            "Desocupacao de sala administrativa",
            "Lavagem de roupas e uniformes de portaria",
            "Plano de gestao sustentavel de papel",
            "Suspensao temporaria de contrato de locacao",
            "Atendimento a suas necessidades administrativas",
            "Cobranca administrativa de taxas diversas",
            "Compra de dobradica e fechadura para almoxarifado",
            "Manobra financeira de prestacao de contas",
            "Terceirizacao de mao de obra de apoio administrativo",
            "Servico de guarda de documentos em arquivo central",
            "Salvaguarda de acervo digital contabil",
        ] {
            assert_eq!(
                classify_policy_domain(admin_trap, Some("SECRETARIA DE FINANCAS")),
                "orcamento_integridade_administracao",
                "falso positivo em domínio vital para: {admin_trap}"
            );
        }
        assert_eq!(
            classify_policy_domain("Reforma do Hospital da Criança", None),
            "saude"
        );
        assert_eq!(
            classify_policy_domain("Aquisicao de merenda escolar", Some("FUNDO MUNICIPAL DE SAUDE")),
            "educacao"
        );
        assert_eq!(
            classify_policy_domain("Obra de pavimentacao de via urbana", None),
            "infraestrutura_saneamento_habitacao"
        );
        assert_eq!(
            classify_policy_domain("Uniformes da Guarda Municipal", None),
            "seguranca_ordem_publica"
        );
    }

    #[test]
    fn persists_contracts_and_qsa_idempotently_without_breaking_fks() {
        let tmp = std::env::temp_dir().join(format!("capiba-pncp-qsa-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let db = tmp.join("test.db");
        let stat = tmp.join("static");
        crate::run_offline_fixture(&db, &stat).expect("seed fixture");

        let sample = vec![RealPncpContract {
            pncp_id: String::from("10565000000192-2-000254/2026"),
            contract_number: String::from("1501.0016"),
            orgao_cnpj: String::from("10565000000192"),
            orgao_name: String::from("MUNICIPIO DO RECIFE"),
            unidade_name: Some(String::from("SECRETARIA DE SAUDE")),
            unidade_ibge: Some(String::from("2611606")),
            supplier_cnpj: String::from("57423612000104"),
            supplier_name: String::from("RLIMP SERVICOS LTDA"),
            supplier_kind: String::from("empresa_privada"),
            object_summary: String::from("Servico de limpeza hospitalar em UBS e UPA"),
            policy_domain_code: String::from("saude"),
            initial_value_cents: 50_000_000,
            global_value_cents: 55_000_000,
            amendments_value_cents: 5_000_000,
            start_date: String::from("2026-01-10"),
            end_date: Some(String::from("2027-01-09")),
            fiscal_year: 2026,
            modalidade: Some(String::from("Pregão Eletrônico")),
            amparo_legal_codigo: None,
            amparo_legal_nome: None,
            art_75_viii_emergencial: false,
            valor_estimado_cents: Some(52_000_000),
            valor_homologado_cents: Some(50_000_000),
            source_url: String::from("https://pncp.gov.br/app/contratos/10565000000192/2026/254"),
        }];

        let mut conn = open_connection(&db).expect("open");
        let now = utc_now_iso();
        {
            let tx = conn.transaction().expect("tx1");
            let (c1, ct1) =
                persist_city_pncp_contracts(&tx, "br-pe-recife", &sample, PNCP_CONTRACTS_BASE, &now)
                    .expect("persist 1");
            assert_eq!(c1, 1);
            assert_eq!(ct1, 1);
            tx.commit().expect("commit 1");
        }
        // Segunda execução deve fazer ON CONFLICT DO UPDATE sem duplicar nem quebrar FKs
        {
            let tx = conn.transaction().expect("tx2");
            let (c2, ct2) =
                persist_city_pncp_contracts(&tx, "br-pe-recife", &sample, PNCP_CONTRACTS_BASE, &now)
                    .expect("persist 2");
            assert_eq!(c2, 1);
            assert_eq!(ct2, 1);
            tx.commit().expect("commit 2");
        }

        let expected_ct_id = format!("pncp-ct-{}", slugify(&sample[0].pncp_id));
        let (auth_id, init_c, amend_c): (String, i64, i64) = conn
            .query_row(
                "SELECT authority_unit_id, initial_value_cents, amendments_value_cents
                 FROM public_contracts
                 WHERE id = ?1",
                [&expected_ct_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("query contract");
        assert_eq!(auth_id, "sesau-recife");
        assert_eq!(init_c, 50_000_000);
        assert_eq!(amend_c, 5_000_000);

        // Testa persistência idempotente de QSA (sem duplicar sócio em re-execução)
        let qsa = QsaCompanyResult {
            cnpj_digits: String::from("57423612000104"),
            razao_social: Some(String::from("RLIMP SERVICOS LTDA")),
            natureza_juridica: Some(String::from("206-2 - Sociedade Empresária Limitada")),
            codigo_natureza_juridica: Some(2062),
            data_inicio_atividade: Some(String::from("2024-09-25")),
            partners: vec![crate::fase2::QsaPartner {
                nome_socio: String::from("RAFAEL FERRAZ CUNHA FERREIRA"),
                doc_masked: Some(String::from("***987048**")),
                qualificacao: Some(String::from("Sócio-Administrador")),
                data_entrada: Some(String::from("2024-09-25")),
            }],
            source_url: String::from("https://brasilapi.com.br/api/cnpj/v1/57423612000104"),
            payload_sha256: String::from("abc123"),
        };
        let cid = "pncp-forn-57423612000104";
        let ins1 = persist_qsa_company_result(&conn, cid, &qsa).expect("qsa 1");
        let ins2 = persist_qsa_company_result(&conn, cid, &qsa).expect("qsa 2");
        assert_eq!(ins1, 1);
        assert_eq!(ins2, 0);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn offline_sync_records_source_unavailable_without_synthetic_data() {
        let tmp = std::env::temp_dir().join(format!(
            "capiba-pncp-qsa-offline-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let db = tmp.join("test.db");
        let stat = tmp.join("static");
        crate::run_offline_fixture(&db, &stat).expect("seed fixture");

        let report = sync_pncp_and_qsa(&db, false, Some("PE"), 3)
            .await
            .expect("offline sync");
        assert_eq!(report.municipalities_checked, 1);
        assert_eq!(report.municipalities_ingested, 0);
        assert_eq!(report.municipalities_unavailable, 1);
        assert_eq!(report.contracts_upserted, 0);
        assert_eq!(report.qsa_partners_inserted, 0);

        let conn = open_connection(&db).expect("open");
        let pncp_status: String = conn
            .query_row(
                "SELECT status FROM territory_data_provenance
                 WHERE territory_id = 'br-pe-recife' AND source_code = 'pncp_contracts'",
                [],
                |r| r.get(0),
            )
            .expect("pncp provenance");
        assert_eq!(pncp_status, "source_unavailable");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn pncp_empty_windows_distinguish_unavailable_measured_zero_and_legal_omission() {
        let empty_3 = vec![
            (2026, String::from("https://pncp.gov.br/2026"), String::from("h1"), true),
            (2025, String::from("https://pncp.gov.br/2025"), String::from("h2"), true),
            (2024, String::from("https://pncp.gov.br/2024"), String::from("h3"), true),
        ];

        // 1. Erro HTTP 422/429/timeout em qualquer janela -> SourceUnavailable (nunca omissão!)
        let err_out = classify_pncp_empty_windows(
            "10565000000192",
            Some(500_000.0),
            3,
            &empty_3[..2],
            true,
            "https://pncp.gov.br/2024",
            "API PNCP respondeu HTTP 429",
        );
        assert!(matches!(
            err_out,
            OfficialFetchOutcome::SourceUnavailable { .. }
        ));

        // 2. Município <= 20k hab (Lei 14.133/2021 art. 176) -> Inapplicable (Codd I-mark)
        let small_mun = classify_pncp_empty_windows(
            "10565000000192",
            Some(12_000.0),
            3,
            &empty_3,
            false,
            "https://pncp.gov.br/2026",
            "ok",
        );
        assert!(matches!(small_mun, OfficialFetchOutcome::Inapplicable { .. }));

        // 3. HTTP 204 sem confirmação JSON totalRegistros=0 -> SourceUnavailable (Codd A-mark)
        let http_204 = vec![
            (2026, String::from("https://pncp.gov.br/2026"), String::from("h1"), false),
            (2025, String::from("https://pncp.gov.br/2025"), String::from("h2"), true),
            (2024, String::from("https://pncp.gov.br/2024"), String::from("h3"), true),
        ];
        let no_json = classify_pncp_empty_windows(
            "10565000000192",
            Some(150_000.0),
            3,
            &http_204,
            false,
            "https://pncp.gov.br/2026",
            "ok",
        );
        assert!(matches!(no_json, OfficialFetchOutcome::SourceUnavailable { .. }));

        // 4. Todas as 3 janelas HTTP 200 JSON explícito com 0 contratos em ente > 20k hab -> EntityOmissionVerified
        let omission = classify_pncp_empty_windows(
            "10565000000192",
            Some(150_000.0),
            3,
            &empty_3,
            false,
            "https://pncp.gov.br/2026",
            "ok",
        );
        assert!(matches!(
            omission,
            OfficialFetchOutcome::EntityOmissionVerified { .. }
        ));
    }

    #[test]
    fn parses_and_persists_suppression_amendments_without_negative_db_column() {
        let payload = br#"{
            "data": [
                {
                    "anoContrato": 2026,
                    "sequencialContrato": 300,
                    "numeroControlePNCP": "10565000000192-2-000300/2026",
                    "numeroContratoEmpenho": "300/2026",
                    "niFornecedor": "57423612000104",
                    "nomeRazaoSocialFornecedor": "RLIMP SERVICOS LTDA",
                    "objetoContrato": "Limpeza hospitalar com supressao",
                    "valorInicial": 100000.00,
                    "valorGlobal": 80000.00,
                    "valorAcumulado": null,
                    "dataVigenciaInicio": "2026-01-03",
                    "orgaoEntidade": {"cnpj": "10565000000192", "razaoSocial": "MUNICIPIO DO RECIFE"},
                    "unidadeOrgao": {"codigoIbge": "2611606", "nomeUnidade": "SECRETARIA DE SAUDE"}
                }
            ],
            "totalRegistros": 1
        }"#;
        let parsed = parse_pncp_contracts_payload(payload, Some("2611606")).expect("parse");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].initial_value_cents, 10_000_000);
        assert_eq!(parsed[0].global_value_cents, 8_000_000);
        assert_eq!(parsed[0].amendments_value_cents, 0);

        let tmp = std::env::temp_dir().join(format!("capiba-pncp-supp-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let db = tmp.join("test.db");
        let stat = tmp.join("static");
        crate::run_offline_fixture(&db, &stat).expect("seed fixture");

        let mut conn = open_connection(&db).expect("open");
        let now = utc_now_iso();
        {
            let tx = conn.transaction().expect("tx");
            persist_city_pncp_contracts(&tx, "br-pe-recife", &parsed, PNCP_CONTRACTS_BASE, &now)
                .expect("persist");
            tx.commit().expect("commit");
        }
        let expected_ct_id = format!("pncp-ct-{}", slugify(&parsed[0].pncp_id));
        let (amend_col, meta_raw): (i64, String) = conn
            .query_row(
                "SELECT amendments_value_cents, metadata_json FROM public_contracts WHERE id = ?1",
                [&expected_ct_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("query");
        assert_eq!(amend_col, 0);
        let meta: Value = serde_json::from_str(&meta_raw).unwrap();
        assert_eq!(meta["valor_global_cents"].as_i64(), Some(8_000_000));
        assert_eq!(meta["net_amendments_cents"].as_i64(), Some(-2_000_000));
        assert_eq!(meta["suppression_cents"].as_i64(), Some(2_000_000));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn normalizes_cnpj_orgao_and_clamps_and_splits_windows() {
        assert_eq!(
            normalize_cnpj_14("10.565.000/0001-92").as_deref(),
            Some("10565000000192")
        );
        assert_eq!(
            normalize_cnpj_14("565000000192").as_deref(),
            Some("00565000000192")
        );
        assert_eq!(normalize_cnpj_14(""), None);
        assert_eq!(normalize_cnpj_14("123456789012345"), None);

        let today = NaiveDate::from_ymd_opt(2026, 6, 15).expect("date");
        let future_win = PncpDateWindow {
            fiscal_year: 2026,
            start_yyyymmdd: String::from("20260101"),
            end_yyyymmdd: String::from("20261231"),
        };
        let clamped = clamp_pncp_window(&future_win, today).expect("clamp");
        assert_eq!(clamped.end_yyyymmdd, "20260615");

        let full_win = PncpDateWindow {
            fiscal_year: 2025,
            start_yyyymmdd: String::from("20250106"),
            end_yyyymmdd: String::from("20251231"),
        };
        let halves = split_pncp_window_half(&full_win, today).expect("split");
        assert_eq!(halves.len(), 2);
        for h in &halves {
            let days = validate_pncp_window(&h.start_yyyymmdd, &h.end_yyyymmdd).expect("valid half");
            assert!(days <= PNCP_HALF_WINDOW_DAYS);
        }
    }

    #[test]
    fn parses_retry_after_and_computes_exponential_backoff() {
        assert_eq!(parse_retry_after_ms(Some("4")), Some(4_000));
        assert_eq!(parse_retry_after_ms(Some("999")), Some(PNCP_MAX_RETRY_DELAY_MS));
        assert_eq!(parse_retry_after_ms(None), None);

        // Exponential backoff sem Retry-After: 500 -> 1000 -> 2000
        assert_eq!(compute_429_backoff_ms(0, None, 500), 500);
        assert_eq!(compute_429_backoff_ms(1, None, 500), 1_000);
        assert_eq!(compute_429_backoff_ms(2, None, 500), 2_000);
        // Com Retry-After maior que o backoff exponencial, respeita Retry-After
        assert_eq!(compute_429_backoff_ms(0, Some("3"), 500), 3_000);
    }

    #[tokio::test]
    async fn retries_429_splits_422_half_windows_and_paginates_all_pages() {
        let today = NaiveDate::from_ymd_opt(2026, 6, 15).expect("date");
        let mut seen_urls: Vec<String> = Vec::new();
        let mut recorded_sleeps: Vec<Duration> = Vec::new();
        let mut first_call = true;

        let make_page_json = |page: usize, total_pages: usize| -> Vec<u8> {
            serde_json::json!({
                "data": [{
                    "anoContrato": 2026,
                    "sequencialContrato": page,
                    "numeroControlePNCP": format!("10565000000192-2-{page:06}/2026"),
                    "numeroContratoEmpenho": format!("{page}/2026"),
                    "niFornecedor": "57423612000104",
                    "nomeRazaoSocialFornecedor": "EMPRESA TESTE LTDA",
                    "objetoContrato": "Fornecimento de merenda escolar",
                    "valorInicial": 1000.0,
                    "valorGlobal": 1000.0,
                    "dataVigenciaInicio": "2026-02-01",
                    "orgaoEntidade": {"cnpj": "10565000000192", "razaoSocial": "MUNICIPIO TESTE"},
                    "unidadeOrgao": {"codigoIbge": "2611606", "nomeUnidade": "SECRETARIA DE EDUCACAO"}
                }],
                "totalRegistros": 140,
                "totalPaginas": total_pages
            })
            .to_string()
            .into_bytes()
        };

        let outcome = collect_pncp_windows_with_transport(
            "2611606",
            "10.565.000/0001-92",
            Some(500_000.0),
            today,
            |url| {
                seen_urls.push(url.clone());
                let is_first = first_call;
                first_call = false;
                async move {
                    // 1ª tentativa da janela principal: HTTP 429 com Retry-After: 2
                    if is_first {
                        return Ok(PncpHttpResponse {
                            status: 429,
                            retry_after: Some(String::from("2")),
                            body: Vec::new(),
                        });
                    }
                    // 2ª tentativa na janela grande (tamanhoPagina=50): HTTP 422 -> dispara split <= 180d + tamanhoPagina=20
                    if url.contains("tamanhoPagina=50") {
                        return Ok(PncpHttpResponse {
                            status: 422,
                            retry_after: None,
                            body: b"janela invalida".to_vec(),
                        });
                    }
                    // Subjanelas com tamanhoPagina=20: primeira subjanela tem totalPaginas=8 (deve limitar em 5!)
                    if url.contains("dataInicial=20260101") {
                        let pagina = url
                            .split("pagina=")
                            .nth(1)
                            .and_then(|s| s.split('&').next())
                            .and_then(|s| s.parse::<usize>().ok())
                            .unwrap_or(1);
                        return Ok(PncpHttpResponse {
                            status: 200,
                            retry_after: None,
                            body: make_page_json(pagina, 8),
                        });
                    }
                    // Segunda subjanela retorna 0 registros
                    Ok(PncpHttpResponse {
                        status: 200,
                        retry_after: None,
                        body: br#"{"data":[],"totalRegistros":0,"totalPaginas":1}"#.to_vec(),
                    })
                }
            },
            |d| {
                recorded_sleeps.push(d);
                async {}
            },
            PncpRetryPolicy {
                max_429_retries: 2,
                base_backoff_ms: 500,
            },
        )
        .await;

        assert_eq!(recorded_sleeps, vec![Duration::from_millis(2_000)]);
        assert!(seen_urls.iter().all(|u| u.contains("cnpjOrgao=10565000000192")));
        assert!(seen_urls.iter().any(|u| u.contains("tamanhoPagina=20")));
        // Paginação completa sem truncamento silencioso em 5 páginas (todas as 8 páginas ingeridas)
        assert!(seen_urls.iter().any(|u| u.contains("pagina=8&tamanhoPagina=20")));
        assert!(!seen_urls.iter().any(|u| u.contains("pagina=9")));

        match outcome {
            OfficialFetchOutcome::Ingested { items, .. } => {
                assert_eq!(items.len(), 8);
            }
            other => panic!("expected Ingested with 8 paginated items, got {other:?}"),
        }
    }

    #[test]
    fn pncp_extracts_amparo_legal_and_flags_art_75_viii_emergencial() {
        let payload = r#"{
            "data": [{
                "numeroControlePNCP": "10565000000192-2-000900/2025",
                "numeroContratoEmpenho": "900/2025",
                "anoContrato": 2025,
                "sequencialContrato": 900,
                "objetoContrato": "Fornecimento emergencial de insumos de defesa civil",
                "niFornecedor": "57423612000104",
                "nomeRazaoSocialFornecedor": "EMPRESA EMERGENCIAL LTDA",
                "valorInicial": 250000.0,
                "valorGlobal": 250000.0,
                "dataVigenciaInicio": "2025-05-01",
                "orgaoEntidade": {"cnpj": "10565000000192", "razaoSocial": "MUNICIPIO DO RECIFE"},
                "unidadeOrgao": {"nomeUnidade": "DEFESA CIVIL", "codigoIbge": "2611606"},
                "modalidadeNome": "Dispensa",
                "amparoLegal": {"codigo": 38, "nome": "Lei 14.133/2021, Art. 75, VIII - Emergência ou Calamidade Pública"}
            }]
        }"#
        .as_bytes();
        let parsed = parse_pncp_contracts_payload(payload, None).expect("parse");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].amparo_legal_codigo, Some(38));
        assert!(parsed[0].art_75_viii_emergencial);
        assert!(!is_pncp_art_75_viii_emergencial(Some(19), Some("Lei 14.133/2021, Art. 75, II")));
    }
}

