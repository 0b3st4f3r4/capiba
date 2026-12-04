//! Conector Oficial PNCP (Contratos Públicos — Lei 14.133/2021) com janelas `<= 365` dias
//! e integração com QSA da Receita Federal (Eixo A — Política Zero Dado Sintético).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::time::Duration;

use capiba_core::cpf::normalize_pt_ascii;
use capiba_store::db::{Connection, init_schema, open_connection};
use capiba_store::error::StoreResult;
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::territory_repo::upsert_data_provenance;
use chrono::{Datelike, NaiveDate, Utc};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::bairro_match::slugify;
use crate::common::csv::digits_only;
use crate::common::hash::sha256_hex;
use crate::common::http::{build_http_client, percent_encode_query};
use crate::common::provenance::{OfficialFetchOutcome, record_outcome_provenance};
use crate::connectors::qsa::{
    QsaCompanyResult, fetch_rfb_qsa_for_cnpj, is_qsa_structurally_inapplicable,
    persist_qsa_company_result,
};
use crate::connectors::siconfi::{SICONFI_ENTES_URL, get_siconfi_municipal_cnpj};

pub const PNCP_CONTRACTS_BASE: &str = "https://pncp.gov.br/api/consulta/v1/contratos";
pub const PNCP_ORGAOS_BASE: &str = "https://pncp.gov.br/api/pncp/v1/orgaos";

/// Limite máximo inclusivo (em dias corridos) aceito por `/api/consulta/v1/contratos`.
pub const PNCP_MAX_INCLUSIVE_DAYS: i64 = 365;
/// Tamanho de página dentro dos limites OpenAPI do PNCP (`10..=500`).
const PNCP_PAGE_SIZE: usize = 50;
/// Timeout adequado à latência real observada no Serpro/PNCP (20–50s por consulta).
const PNCP_HTTP_TIMEOUT_SECS: u64 = 60;
/// Pausa cortês entre consultas externas de QSA (BrasilAPI / Minha Receita).
const QSA_POLITE_DELAY_MS: u64 = 350;
/// Limite mínimo de contratos recentes para encerrar busca em janelas anteriores sem chamadas extras.
const PNCP_ENOUGH_RECENT_CONTRACTS: usize = 5;

#[derive(Debug, Clone)]
pub struct PncpContract {
    pub pncp_id: String,
    pub contract_number: String,
    pub supplier_cnpj: String,
    pub supplier_name: String,
    pub object_summary: String,
    pub policy_domain_code: &'static str,
    pub initial_value_cents: i64,
    pub global_value_cents: i64,
    pub start_date: String,
    pub end_date: Option<String>,
}

/// Conector oficial PNCP (`pncp.gov.br/api/consulta/v1/contratos`) — zero contratos sintéticos.
pub async fn fetch_pncp_contracts(
    ibge_code: &str,
    online: bool,
) -> OfficialFetchOutcome<Vec<PncpContract>> {
    let url = format!(
        "{PNCP_CONTRACTS_BASE}?dataInicial=20240101&dataFinal=20251231&codigoMunicipioIbge={ibge_code}&pagina=1&tamanhoPagina=25"
    );
    if !online || ibge_code.len() != 7 {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: url,
            detail: String::from("Modo offline ou código IBGE inválido."),
        };
    }
    let Ok(client) = build_http_client(4) else {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: url,
            detail: String::from("Falha ao inicializar cliente HTTP PNCP."),
        };
    };
    let Ok(resp) = client.get(&url).send().await else {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: url,
            detail: String::from(
                "API PNCP (pncp.gov.br) excedeu o tempo limite ou está indisponível — não penaliza o ente.",
            ),
        };
    };
    if !resp.status().is_success() {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: url,
            detail: format!("API PNCP respondeu HTTP {} — não penaliza o ente.", resp.status()),
        };
    }
    let Ok(raw_bytes) = resp.bytes().await else {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: url,
            detail: String::from("Erro ao ler resposta da API PNCP."),
        };
    };
    let hash = sha256_hex(&raw_bytes);
    let Ok(val) = serde_json::from_slice::<Value>(&raw_bytes) else {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: url,
            detail: String::from("JSON inválido retornado pelo PNCP."),
        };
    };
    let items = val
        .get("data")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if items.is_empty() {
        return OfficialFetchOutcome::MeasuredZero {
            reference_year: Some(2025),
            source_url: url,
            payload_sha256: hash,
            detail: String::from(
                "Consulta PNCP por codigoMunicipioIbge retornou HTTP 200 com 0 contratos indexados em 2024–2025 (zero medido).",
            ),
        };
    }

    let mut out = Vec::new();
    for it in items {
        let Some(pncp_id) = it
            .get("numeroControlePNCP")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        else {
            continue;
        };
        let supplier_cnpj = it
            .get("niFornecedor")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        if supplier_cnpj.len() < 11 {
            continue;
        }
        let supplier_name = it
            .get("nomeRazaoSocialFornecedor")
            .and_then(Value::as_str)
            .unwrap_or("Fornecedor PNCP")
            .trim()
            .to_owned();
        let object_summary = it
            .get("objetoContrato")
            .and_then(Value::as_str)
            .unwrap_or("Contrato público registrado no PNCP")
            .trim()
            .to_owned();
        let init_brl = it.get("valorInicial").and_then(Value::as_f64).unwrap_or(0.0);
        let glob_brl = it
            .get("valorGlobal")
            .and_then(Value::as_f64)
            .unwrap_or(init_brl);
        let init_c = (init_brl.max(0.0) * 100.0).round() as i64;
        let glob_c = (glob_brl.max(init_brl.max(0.0)) * 100.0).round() as i64;
        let contract_number = it
            .get("numeroContratoEmpenho")
            .and_then(Value::as_str)
            .unwrap_or(pncp_id)
            .to_owned();
        let start_date = it
            .get("dataVigenciaInicio")
            .or_else(|| it.get("dataAssinatura"))
            .and_then(Value::as_str)
            .unwrap_or("2024-01-01")
            .chars()
            .take(10)
            .collect();
        let end_date = it
            .get("dataVigenciaFim")
            .and_then(Value::as_str)
            .map(|s| s.chars().take(10).collect());

        out.push(PncpContract {
            pncp_id: pncp_id.to_owned(),
            contract_number,
            supplier_cnpj,
            supplier_name,
            policy_domain_code: infer_domain_from_contract_object(&object_summary),
            object_summary,
            initial_value_cents: init_c,
            global_value_cents: glob_c,
            start_date,
            end_date,
        });
    }

    let cnt = out.len();
    OfficialFetchOutcome::Ingested {
        items: out,
        reference_year: Some(2025),
        source_url: url,
        payload_sha256: hash,
        detail: format!("{cnt} contratos públicos reais ingeridos do PNCP."),
    }
}

fn infer_domain_from_contract_object(obj: &str) -> &'static str {
    let norm = normalize_pt_ascii(obj);
    if norm.contains("escolar") || norm.contains("merenda") || norm.contains("creche") || norm.contains("educac") {
        "educacao"
    } else if norm.contains("saude") || norm.contains("medicament") || norm.contains("hospital") || norm.contains("ubs") || norm.contains("clinic") {
        "saude"
    } else if norm.contains("crianca") || norm.contains("adolescent") || norm.contains("conselho tutelar") {
        "infancia_juventude"
    } else if norm.contains("assistencia social") || norm.contains("cras") || norm.contains("creas") || norm.contains("suas") {
        "assistencia_social"
    } else if norm.contains("cultur") || norm.contains("esport") || norm.contains("lazer") {
        "cultura_esporte_lazer"
    } else if norm.contains("paviment") || norm.contains("asfalto") || norm.contains("saneament") || norm.contains("drenag") || norm.contains("obra") {
        "infraestrutura_saneamento_habitacao"
    } else if norm.contains("transporte") || norm.contains("onibus") || norm.contains("transito") || norm.contains("mobilid") {
        "mobilidade_transporte"
    } else if norm.contains("seguranca") || norm.contains("guarda") || norm.contains("vigilanc") {
        "seguranca_ordem_publica"
    } else if norm.contains("meio ambiente") || norm.contains("residuo") || norm.contains("lixo") || norm.contains("defesa civil") {
        "meio_ambiente_defesa_civil"
    } else {
        "orcamento_integridade_administracao"
    }
}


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
    pub source_url: String,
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

/// Constrói janelas anuais válidas (`<= 365` dias inclusivos) para o ano atual e os dois anos
/// anteriores (ex.: 2026, 2025, 2024), tratando anos bissextos com segurança (`Jan 02..Dez 31`).
pub fn build_valid_pncp_windows(today: NaiveDate) -> Vec<PncpDateWindow> {
    let current_year = today.year();
    let mut windows = Vec::with_capacity(3);

    for offset in 0..3_i32 {
        let year = current_year - offset;
        let Some(end) = (if offset == 0 {
            Some(today)
        } else {
            NaiveDate::from_ymd_opt(year, 12, 31)
        }) else {
            continue;
        };
        let Some(jan1) = NaiveDate::from_ymd_opt(year, 1, 1) else {
            continue;
        };
        // Em anos bissextos completos (366 dias), ajusta o início para garantir <= 365 dias inclusivos.
        let min_start = end - chrono::Duration::days(PNCP_MAX_INCLUSIVE_DAYS - 1);
        let start = if jan1 < min_start { min_start } else { jan1 };

        let start_s = start.format("%Y%m%d").to_string();
        let end_s = end.format("%Y%m%d").to_string();
        if validate_pncp_window(&start_s, &end_s).is_ok() {
            windows.push(PncpDateWindow {
                fiscal_year: i64::from(year),
                start_yyyymmdd: start_s,
                end_yyyymmdd: end_s,
            });
        }
    }

    windows
}

/// Classifica um contrato PNCP em um dos 10 macrocampos LOA oficiais (`policy_domains.code`),
/// combinando o texto do objeto contratual com o nome da unidade administrativa contratante.
pub fn classify_policy_domain(object_summary: &str, unit_name: Option<&str>) -> &'static str {
    let combined = match unit_name {
        Some(u) if !u.trim().is_empty() => format!("{u} {object_summary}"),
        _ => object_summary.to_owned(),
    };
    let norm = normalize_pt_ascii(&combined);

    if norm.contains("conselho tutelar")
        || norm.contains("crianca")
        || norm.contains("adolescent")
        || norm.contains("infancia")
        || norm.contains("juventud")
    {
        "infancia_juventude"
    } else if norm.contains("escolar")
        || norm.contains("merenda")
        || norm.contains("creche")
        || norm.contains("educac")
        || norm.contains("ensino")
        || norm.contains("escola")
        || norm.contains("fnde")
        || norm.contains("didatic")
    {
        "educacao"
    } else if norm.contains("saude")
        || norm.contains("medicament")
        || norm.contains("hospital")
        || norm.contains("ubs")
        || norm.contains("upa")
        || norm.contains("clinic")
        || norm.contains("odonto")
        || norm.contains("ambulanc")
        || norm.contains("enferm")
        || norm.contains("vacin")
        || norm.contains("sus")
        || norm.contains("laboratori")
    {
        "saude"
    } else if norm.contains("assistencia social")
        || norm.contains("cras")
        || norm.contains("creas")
        || norm.contains("suas")
        || norm.contains("desenvolvimento social")
        || norm.contains("cesta basica")
        || norm.contains("acolhimento")
    {
        "assistencia_social"
    } else if norm.contains("cultur")
        || norm.contains("esport")
        || norm.contains("lazer")
        || norm.contains("teatro")
        || norm.contains("biblioteca")
        || norm.contains("patrimonio historico")
        || norm.contains("turism")
    {
        "cultura_esporte_lazer"
    } else if norm.contains("paviment")
        || norm.contains("asfalto")
        || norm.contains("saneament")
        || norm.contains("drenag")
        || norm.contains("habitac")
        || norm.contains("iluminacao publica")
        || norm.contains("infraestrutur")
        || norm.contains("engenharia")
        || norm.contains("obra")
        || norm.contains("esgot")
    {
        "infraestrutura_saneamento_habitacao"
    } else if norm.contains("transporte")
        || norm.contains("onibus")
        || norm.contains("transito")
        || norm.contains("mobilid")
        || norm.contains("semafor")
        || norm.contains("viario")
        || norm.contains("cttu")
    {
        "mobilidade_transporte"
    } else if norm.contains("seguranca")
        || norm.contains("guarda")
        || norm.contains("vigilanc")
        || norm.contains("policia")
        || norm.contains("videomonitor")
    {
        "seguranca_ordem_publica"
    } else if norm.contains("meio ambiente")
        || norm.contains("ambiental")
        || norm.contains("residuo")
        || norm.contains("lixo")
        || norm.contains("limpeza urbana")
        || norm.contains("defesa civil")
        || norm.contains("arboriz")
    {
        "meio_ambiente_defesa_civil"
    } else {
        "orcamento_integridade_administracao"
    }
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
            .unwrap_or(0.0)
            .max(0.0);
        let glob_brl = it
            .get("valorGlobal")
            .and_then(Value::as_f64)
            .unwrap_or(init_brl)
            .max(init_brl);
        let accum_brl = it
            .get("valorAcumulado")
            .and_then(Value::as_f64)
            .unwrap_or(glob_brl)
            .max(glob_brl);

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

/// Classifica o resultado de janelas PNCP sem contratos coletados:
/// - Qualquer erro HTTP (422, 429, 5xx) ou timeout mantém `SourceUnavailable` (nunca penaliza);
/// - Município <= 20 mil hab (Lei 14.133/2021 art. 176) ou HTTP 204/sem confirmação JSON completa -> `MeasuredZero`;
/// - Todas as janelas com HTTP 200 JSON explícito (`totalRegistros = 0`) em ente sujeito à obrigação -> `EntityOmissionVerified`.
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
        return OfficialFetchOutcome::MeasuredZero {
            reference_year: Some(yr),
            source_url: url,
            payload_sha256: hash,
            detail: format!(
                "Município <= 20 mil habitantes (Lei 14.133/2021 art. 176): consulta PNCP para CNPJ {cnpj_orgao} retornou 0 contratos nas janelas {} (zero medido, sem omissão legal).",
                years_list.join("/")
            ),
        };
    }

    if !verified_empty_windows
        .iter()
        .all(|(_, _, _, explicit_json)| *explicit_json)
    {
        return OfficialFetchOutcome::MeasuredZero {
            reference_year: Some(yr),
            source_url: url,
            payload_sha256: hash,
            detail: format!(
                "Consulta PNCP para CNPJ {cnpj_orgao} retornou HTTP 204/corpo vazio nas janelas {} sem confirmação JSON integral de omissão (zero medido).",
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
    let windows = build_valid_pncp_windows(today);
    let mut collected: Vec<RealPncpContract> = Vec::new();
    let mut seen_pncp_ids: BTreeSet<String> = BTreeSet::new();
    let mut combined_bytes: Vec<u8> = Vec::new();
    let mut best_year: Option<i64> = None;
    let mut best_url: Option<String> = None;
    let mut total_reported: i64 = 0;
    let mut verified_empty_windows: Vec<(i64, String, String, bool)> = Vec::new();
    let mut had_unavailable_window = false;
    let mut last_error_url = format!("{PNCP_CONTRACTS_BASE}?cnpjOrgao={cnpj_orgao}");
    let mut last_error_detail = String::from("API PNCP temporariamente indisponível.");

    for win in &windows {
        if let Err(err) = validate_pncp_window(&win.start_yyyymmdd, &win.end_yyyymmdd) {
            had_unavailable_window = true;
            last_error_detail = err;
            continue;
        }
        let url = format!(
            "{PNCP_CONTRACTS_BASE}?dataInicial={}&dataFinal={}&cnpjOrgao={cnpj_orgao}&pagina=1&tamanhoPagina={PNCP_PAGE_SIZE}",
            win.start_yyyymmdd, win.end_yyyymmdd
        );
        last_error_url = url.clone();

        let resp = match client
            .get(&url)
            .header("Accept", "application/json")
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                had_unavailable_window = true;
                last_error_detail = format!(
                    "Timeout ou erro de rede na API PNCP ({}–{}): {e} — não penaliza o ente.",
                    win.start_yyyymmdd, win.end_yyyymmdd
                );
                continue;
            }
        };

        let status = resp.status();
        if status.as_u16() == 204 {
            let marker = format!("PNCP_HTTP_204|{url}");
            let h = sha256_hex(marker.as_bytes());
            verified_empty_windows.push((win.fiscal_year, url, h, false));
            continue;
        }

        if !status.is_success() {
            had_unavailable_window = true;
            let body_snippet = resp
                .text()
                .await
                .unwrap_or_default()
                .chars()
                .take(180)
                .collect::<String>();
            last_error_detail = format!(
                "API PNCP respondeu HTTP {status} ({body_snippet}) — não penaliza o ente."
            );
            continue;
        }

        let Ok(raw_bytes) = resp.bytes().await else {
            had_unavailable_window = true;
            last_error_detail = String::from("Erro ao ler resposta da API PNCP.");
            continue;
        };

        if raw_bytes.is_empty() {
            let marker = format!("PNCP_EMPTY_200|{url}");
            let h = sha256_hex(marker.as_bytes());
            verified_empty_windows.push((win.fiscal_year, url, h, false));
            continue;
        }

        let parsed = match parse_pncp_contracts_payload(&raw_bytes, Some(ibge_code)) {
            Ok(items) => items,
            Err(e) => {
                had_unavailable_window = true;
                last_error_detail = e;
                continue;
            }
        };

        let json_total_registros = serde_json::from_slice::<Value>(&raw_bytes)
            .ok()
            .and_then(|v| v.get("totalRegistros").and_then(Value::as_i64));

        if parsed.is_empty() {
            let h = sha256_hex(&raw_bytes);
            let explicit_zero = json_total_registros.is_none_or(|t| t == 0);
            verified_empty_windows.push((win.fiscal_year, url, h, explicit_zero));
            continue;
        }

        if let Some(tr) = json_total_registros {
            total_reported += tr;
        }

        combined_bytes.extend_from_slice(&raw_bytes);
        if best_year.is_none() {
            best_year = Some(win.fiscal_year);
            best_url = Some(url);
        }

        for ct in parsed {
            if seen_pncp_ids.insert(ct.pncp_id.clone()) {
                collected.push(ct);
            }
        }

        if collected.len() >= PNCP_ENOUGH_RECENT_CONTRACTS {
            break;
        }
    }

    if !collected.is_empty() {
        let hash = sha256_hex(&combined_bytes);
        let cnt = collected.len();
        let src_url = best_url.unwrap_or(last_error_url);
        let detail = if total_reported > cnt as i64 {
            format!(
                "{cnt} contratos públicos reais ingeridos do PNCP (CNPJ {cnpj_orgao}; {total_reported} registros totais nas janelas consultadas)."
            )
        } else {
            format!(
                "{cnt} contratos públicos reais ingeridos do PNCP (CNPJ {cnpj_orgao})."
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
        &cnpj_orgao,
        population,
        windows.len(),
        &verified_empty_windows,
        had_unavailable_window,
        &last_error_url,
        &last_error_detail,
    )
}

/// Resolve uma `authority_unit_id` existente no banco para o município e macrocampo LOA,
/// compatível tanto com os municípios padronizados (`prefeitura-{uf}-{slug}`, `sec-*-{uf}-{slug}`)
/// quanto com o piloto Recife (`prefeitura-recife`, `sec-educ-recife`, `sesau-recife`, etc.).
fn resolve_contract_authority_unit(
    tx: &Connection,
    mun_tid: &str,
    policy_domain_code: &str,
) -> StoreResult<Option<String>> {
    // 1. Procura unidade municipal vinculada ao território cuja `policy_domain_code` contenha o domínio.
    let mut stmt = tx.prepare(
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
    )?;
    let units: Vec<(String, Option<String>, String)> = stmt
        .query_map([mun_tid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<Vec<_>, _>>()?;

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
    let any_unit: Option<String> = tx
        .query_row(
            "SELECT u.id
             FROM authority_units u
             JOIN authority_territories at ON at.authority_unit_id = u.id
             WHERE at.territory_id = ?1 AND u.active = 1
             LIMIT 1",
            [mun_tid],
            |r| r.get(0),
        )
        .optional()?;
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
    if items.is_empty() {
        return Ok((0, 0));
    }

    let mut cstmt = tx.prepare(
        "INSERT INTO contractors (
            id, cnpj, legal_name, trade_name, entity_kind, source_name, created_at
         ) VALUES (?1, ?2, ?3, ?3, ?4, 'PNCP (API Oficial)', ?5)
         ON CONFLICT(id) DO UPDATE SET
            legal_name = excluded.legal_name,
            entity_kind = excluded.entity_kind",
    )?;
    let mut pstmt = tx.prepare(
        "INSERT INTO public_contracts (
            id, contract_number, contractor_id, authority_unit_id, territory_id,
            policy_domain_code, object_summary, initial_value_cents,
            amendments_value_cents, paid_value_cents, start_date, end_date,
            status, source_name, source_url, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, ?10, ?11, 'active',
                   'PNCP — Portal Nacional de Contratações Públicas (Oficial)', ?12, ?13)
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
            updated_at = excluded.updated_at",
    )?;

    let mut auth_cache: HashMap<String, Option<String>> = HashMap::new();
    let mut seen_contractors: HashSet<String> = HashSet::new();
    let mut contracts_upserted = 0_usize;

    for c in items {
        let auth_id = if let Some(cached) = auth_cache.get(&c.policy_domain_code) {
            cached.clone()
        } else {
            let resolved = resolve_contract_authority_unit(tx, mun_tid, &c.policy_domain_code)?;
            auth_cache.insert(c.policy_domain_code.clone(), resolved.clone());
            resolved
        };
        let Some(authority_unit_id) = auth_id else {
            continue;
        };

        // Reutiliza contratada existente pelo CNPJ (com ou sem máscara) para respeitar UNIQUE(cnpj) e FKs.
        let existing_cid: Option<String> = tx
            .query_row(
                "SELECT id FROM contractors
                 WHERE replace(replace(replace(cnpj, '.', ''), '/', ''), '-', '') = ?1
                 LIMIT 1",
                [&c.supplier_cnpj],
                |r| r.get(0),
            )
            .optional()?;

        let final_cid = if let Some(eid) = existing_cid {
            eid
        } else {
            let cid = format!("pncp-forn-{}", slugify(&c.supplier_cnpj));
            cstmt.execute(params![
                cid,
                c.supplier_cnpj,
                c.supplier_name,
                c.supplier_kind,
                now
            ])?;
            cid
        };
        seen_contractors.insert(final_cid.clone());

        let ct_id = format!("pncp-ct-{}", slugify(&c.pncp_id));
        let contract_url = if c.source_url.trim().is_empty() {
            fallback_source_url
        } else {
            c.source_url.as_str()
        };

        pstmt.execute(params![
            ct_id,
            c.contract_number,
            final_cid,
            authority_unit_id,
            mun_tid,
            c.policy_domain_code,
            c.object_summary,
            c.initial_value_cents.max(0),
            c.amendments_value_cents.max(0),
            c.start_date,
            c.end_date,
            contract_url,
            now
        ])?;
        contracts_upserted += 1;
    }

    Ok((seen_contractors.len(), contracts_upserted))
}

fn record_pncp_provenance(
    tx: &Connection,
    mun_tid: &str,
    outcome: &OfficialFetchOutcome<Vec<RealPncpContract>>,
    persisted_count: usize,
    checked_at: &str,
) -> StoreResult<()> {
    record_outcome_provenance(
        tx,
        mun_tid,
        "A",
        "pncp_contracts",
        "PNCP — Contratos Públicos Oficiais (Lei 14.133/2021)",
        outcome,
        |_| persisted_count as i64,
        checked_at,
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

fn load_active_municipalities(
    conn: &Connection,
    uf_filter: Option<&str>,
) -> StoreResult<Vec<ActiveCityTarget>> {
    let uf_parent = uf_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| format!("br-{}", u.to_lowercase()));

    let mut rows = Vec::new();
    if let Some(ref parent_id) = uf_parent {
        let mut stmt = conn.prepare(
            "SELECT m.id, m.name, m.ibge_code, m.parent_id, MAX(ti.metric_value) AS pop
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
        )?;
        let iter = stmt.query_map([parent_id], |r| {
            let pid: String = r.get(3)?;
            let uf = pid
                .strip_prefix("br-")
                .unwrap_or("BR")
                .to_uppercase();
            Ok(ActiveCityTarget {
                territory_id: r.get(0)?,
                name: r.get(1)?,
                ibge_code: r.get(2)?,
                uf,
                population: r.get(4)?,
            })
        })?;
        for item in iter {
            rows.push(item?);
        }
    } else {
        let mut stmt = conn.prepare(
            "SELECT m.id, m.name, m.ibge_code, m.parent_id, MAX(ti.metric_value) AS pop
             FROM authority_territories at
             JOIN territories m ON m.id = at.territory_id
             LEFT JOIN territory_indicators ti
               ON ti.territory_id = m.id AND ti.metric_key = 'populacao_total'
             WHERE m.level = 'municipality'
               AND m.ibge_code IS NOT NULL
               AND length(m.ibge_code) = 7
             GROUP BY m.id, m.name, m.ibge_code, m.parent_id
             ORDER BY m.id ASC",
        )?;
        let iter = stmt.query_map([], |r| {
            let pid: String = r.get(3)?;
            let uf = pid
                .strip_prefix("br-")
                .unwrap_or("BR")
                .to_uppercase();
            Ok(ActiveCityTarget {
                territory_id: r.get(0)?,
                name: r.get(1)?,
                ibge_code: r.get(2)?,
                uf,
                population: r.get(4)?,
            })
        })?;
        for item in iter {
            rows.push(item?);
        }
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
    let targets = {
        let conn = open_connection(db_path)?;
        init_schema(&conn)?;
        load_active_municipalities(&conn, uf_filter)?
    };

    let mut report = PncpQsaSyncReport::default();
    if targets.is_empty() {
        return Ok(report);
    }

    // Pré-aquece o catálogo oficial SICONFI (1 requisição para todos os 5.570 municípios) antes dos lotes.
    if online {
        let _ = get_siconfi_municipal_cnpj(&targets[0].ibge_code).await;
    }

    // Etapa 1: Ingestão PNCP em pequenos pares concorrentes (evita sobrecarga no Serpro/PNCP).
    for pair in targets.chunks(2) {
        let outcomes: Vec<(&ActiveCityTarget, OfficialFetchOutcome<Vec<RealPncpContract>>)> =
            if pair.len() == 2 {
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
        let mut conn = open_connection(db_path)?;
        let tx = conn.transaction()?;

        for (city, outcome) in outcomes {
            report.municipalities_checked += 1;
            let mut persisted_contracts = 0_usize;
            match &outcome {
                OfficialFetchOutcome::Ingested {
                    items, source_url, ..
                } => {
                    let (c_up, ct_up) = persist_city_pncp_contracts(
                        &tx,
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
                    report.municipalities_measured_zero += 1;
                }
                OfficialFetchOutcome::Inapplicable { .. } => {
                    report.municipalities_inapplicable += 1;
                }
                OfficialFetchOutcome::EntityOmissionVerified { .. } => {
                    report.municipalities_omission_verified += 1;
                }
                OfficialFetchOutcome::SourceUnavailable { .. } => {
                    report.municipalities_unavailable += 1;
                }
            }
            record_pncp_provenance(&tx, &city.territory_id, &outcome, persisted_contracts, &now)?;
        }
        tx.commit()?;
    }

    // Etapa 2: QSA automático (Receita Federal via BrasilAPI / Minha Receita) para os Top-N CNPJs por cidade.
    if top_qsa_per_city == 0 {
        return Ok(report);
    }

    let mut fetched_qsa_cache: HashMap<String, Option<QsaCompanyResult>> = HashMap::new();
    let mut made_qsa_http_call = false;

    for city in &targets {
        // Seleciona os Top-N fornecedores PJ (CNPJ 14 dígitos) de maior valor contratado na cidade.
        let top_contractors: Vec<(String, String, bool)> = {
            let conn = open_connection(db_path)?;
            let mut stmt = conn.prepare(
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
            )?;
            let rows: Vec<(String, String, bool)> = stmt
                .query_map(
                    params![city.territory_id, top_qsa_per_city as i64],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0)),
                )?
                .collect::<Result<Vec<_>, _>>()?;
            rows
        };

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
                let mut conn = open_connection(db_path)?;
                let tx = conn.transaction()?;
                let inserted = persist_qsa_company_result(&tx, cid, &qsa)?;
                tx.commit()?;

                report.qsa_contractors_enriched += 1;
                report.qsa_partners_inserted += inserted;
                city_qsa_hashes.push(qsa.payload_sha256);
                city_last_source_url = Some(qsa.source_url);
                city_had_success = true;
            }
        }

        // Atualiza proveniência `rfb_qsa` para a cidade com base na contagem real de sócios gravados.
        let now = utc_now_iso();
        let conn = open_connection(db_path)?;
        let city_partners_total: i64 = conn.query_row(
            "SELECT COUNT(DISTINCT q.id)
             FROM contractor_partners_qsa q
             JOIN public_contracts pc ON pc.contractor_id = q.contractor_id
             WHERE pc.territory_id = ?1",
            [&city.territory_id],
            |r| r.get(0),
        )?;
        let ref_year = i64::from(Utc::now().year());

        if city_partners_total > 0 {
            let combined_hash = if city_qsa_hashes.is_empty() {
                None
            } else {
                Some(sha256_hex(city_qsa_hashes.join("|").as_bytes()))
            };
            upsert_data_provenance(
                &conn,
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
            upsert_data_provenance(
                &conn,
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
            upsert_data_provenance(
                &conn,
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
        assert_eq!(wins.len(), 3);
        assert_eq!(wins[0].fiscal_year, 2026);
        assert_eq!(wins[0].start_yyyymmdd, "20260101");
        assert_eq!(wins[0].end_yyyymmdd, "20261203");
        assert_eq!(wins[1].fiscal_year, 2025);
        assert_eq!(wins[1].start_yyyymmdd, "20250101");
        assert_eq!(wins[1].end_yyyymmdd, "20251231");
        assert_eq!(wins[2].fiscal_year, 2024);
        assert_eq!(wins[2].start_yyyymmdd, "20240102");
        assert_eq!(wins[2].end_yyyymmdd, "20241231");

        for w in &wins {
            let days = validate_pncp_window(&w.start_yyyymmdd, &w.end_yyyymmdd).expect("valid");
            assert!(days <= PNCP_MAX_INCLUSIVE_DAYS);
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

        // 2. Município <= 20k hab (Lei 14.133/2021 art. 176) -> MeasuredZero
        let small_mun = classify_pncp_empty_windows(
            "10565000000192",
            Some(12_000.0),
            3,
            &empty_3,
            false,
            "https://pncp.gov.br/2026",
            "ok",
        );
        assert!(matches!(small_mun, OfficialFetchOutcome::MeasuredZero { .. }));

        // 3. HTTP 204 sem confirmação JSON totalRegistros=0 -> MeasuredZero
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
        assert!(matches!(no_json, OfficialFetchOutcome::MeasuredZero { .. }));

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
}

