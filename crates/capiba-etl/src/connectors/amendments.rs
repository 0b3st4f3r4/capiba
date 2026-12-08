//! Conector Oficial TransfereGov / MGI — Emendas Parlamentares Reais
//! ("Transferências Especiais / Emendas Pix" 2023–2026, Eixo A) em paginação em lote
//! cruzada localmente via CNPJs oficiais SICONFI `/tt/entes`.

use std::collections::HashMap;

use capiba_core::cpf::normalize_pt_ascii;
#[cfg(feature = "sqlite")]
use capiba_store::db::Connection;
use capiba_store::error::{StoreError, StoreResult};
use capiba_store::ledger_repo::utc_now_iso;
use capiba_store::sql_db::{CivicSqlDb, SqlExec, SqlParam};
#[cfg(feature = "sqlite")]
use capiba_store::sql_db::SqliteConnRef;
use capiba_store::territory_repo::{ProvenanceMeta, upsert_data_provenance_with_meta_db};
use chrono::{Datelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::neighborhood_match::{
    TargetMunicipalities, resolve_target_municipalities_db, slugify,
};
use crate::common::csv::digits_only;
use crate::common::hash::sha256_hex;
use crate::common::http::{build_http_client, get_bytes_with_retry};
use crate::common::parse_decimal_to_cents;
use crate::common::provenance::{OfficialFetchOutcome, record_outcome_provenance_with_meta_db};
use crate::connectors::siconfi::get_siconfi_municipal_cnpj_map;

const TRANSFEREGOV_EMENDAS_URL: &str =
    "https://api.transferegov.gestao.gov.br/transferenciasespeciais/plano_acao_especial";
const TRANSFEREGOV_ORDEM_BANCARIA_URL: &str =
    "https://api.transferegov.gestao.gov.br/transferenciasespeciais/ordem_pagamento_ordem_bancaria_especial";
const TRANSFEREGOV_BULK_PAGE_SIZE: usize = 1000;
const TRANSFEREGOV_MAX_PAGES: usize = 80;

#[derive(Debug, Clone)]
struct BulkTransfereGovRow {
    uf: String,
    benef_norm: String,
    cnpj_14: String,
    emenda: TransfereGovEmenda,
}

#[derive(Debug, Clone)]
struct BulkTransfereGovData {
    rows: Vec<BulkTransfereGovRow>,
    hash: String,
    is_complete: bool,
    max_year: i64,
}

type BulkTransfereGovCache = Option<BulkTransfereGovData>;

#[derive(Debug, Clone)]
pub struct TransfereGovEmenda {
    pub id_plano_acao: String,
    pub codigo_emenda: String,
    pub ano: i64,
    pub parlamentar_codigo: String,
    pub parlamentar_nome: String,
    pub beneficiary_cnpj: String,
    pub policy_domain_code: &'static str,
    pub allocated_cents: i64,
    pub paid_cents: i64,
    pub purpose: String,
}

fn map_transferegov_area_to_domain(area: &str) -> &'static str {
    let norm = normalize_pt_ascii(area);
    if norm.contains("12-educacao") || norm.contains("educacao") {
        "educacao"
    } else if norm.contains("10-saude") || norm.contains("saude") {
        "saude"
    } else if norm.contains("08-assistencia") || norm.contains("8-assistencia") || norm.contains("assistencia") {
        "assistencia_social"
    } else if norm.contains("14-direitos") || norm.contains("cidadania") {
        "infancia_juventude"
    } else if norm.contains("13-cultura") || norm.contains("27-desporto") || norm.contains("cultura") || norm.contains("desporto") {
        "cultura_esporte_lazer"
    } else if norm.contains("15-urbanismo") || norm.contains("16-habitacao") || norm.contains("17-saneamento") {
        "infraestrutura_saneamento_habitacao"
    } else if norm.contains("26-transporte") || norm.contains("transporte") {
        "mobilidade_transporte"
    } else if norm.contains("06-seguranca") || norm.contains("6-seguranca") || norm.contains("seguranca") {
        "seguranca_ordem_publica"
    } else if norm.contains("18-gestao ambiental") || norm.contains("ambiental") {
        "meio_ambiente_defesa_civil"
    } else {
        "orcamento_integridade_administracao"
    }
}

fn parse_transferegov_item(it: &Value) -> Option<BulkTransfereGovRow> {
    let benef_raw = it
        .get("nome_beneficiario_plano_acao")
        .and_then(Value::as_str)
        .unwrap_or("");
    let benef_norm = normalize_pt_ascii(benef_raw).to_uppercase();
    let uf = it
        .get("uf_beneficiario_plano_acao")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_uppercase();
    let id_plano = match it.get("id_plano_acao") {
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::String(s)) => s.clone(),
        _ => return None,
    };
    let parl_nome = it
        .get("nome_parlamentar_emenda_plano_acao")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned();
    if parl_nome.is_empty() {
        return None;
    }
    let parl_cod = it
        .get("codigo_parlamentar_emenda_plano_acao")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| slugify(&parl_nome));
    let ano = it
        .get("ano_plano_acao")
        .and_then(Value::as_i64)
        .unwrap_or(2024);
    let custeio = it
        .get("valor_custeio_plano_acao")
        .and_then(Value::as_f64)
        .unwrap_or(0.0)
        .max(0.0);
    let invest = it
        .get("valor_investimento_plano_acao")
        .and_then(Value::as_f64)
        .unwrap_or(0.0)
        .max(0.0);
    let total_cents = ((custeio + invest) * 100.0).round() as i64;
    if total_cents <= 0 {
        return None;
    }
    let area = it
        .get("codigo_descricao_areas_politicas_publicas_plano_acao")
        .and_then(Value::as_str)
        .unwrap_or("Transferência Especial (Emenda Parlamentar)");
    let cod_emenda = it
        .get("codigo_emenda_parlamentar_formatado_plano_acao")
        .or_else(|| it.get("codigo_plano_acao"))
        .and_then(Value::as_str)
        .unwrap_or(&id_plano)
        .to_owned();
    let situacao = it
        .get("situacao_plano_acao")
        .and_then(Value::as_str)
        .unwrap_or("REGISTRADA");
    let cnpj_raw = it
        .get("cnpj_beneficiario_plano_acao")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let cnpj_14 = digits_only(&cnpj_raw);

    Some(BulkTransfereGovRow {
        uf,
        benef_norm,
        cnpj_14,
        emenda: TransfereGovEmenda {
            id_plano_acao: id_plano,
            codigo_emenda: cod_emenda.clone(),
            ano,
            parlamentar_codigo: parl_cod,
            parlamentar_nome: parl_nome,
            beneficiary_cnpj: cnpj_raw,
            policy_domain_code: map_transferegov_area_to_domain(area),
            allocated_cents: total_cents,
            paid_cents: 0,
            purpose: format!("Emenda {cod_emenda} ({situacao}) — {area}"),
        },
    })
}

fn beneficiary_matches_city(benef_norm: &str, city_ascii: &str) -> bool {
    let target_a = format!("MUNICIPIO DE {city_ascii}");
    let target_b = format!("MUNICIPIO DA {city_ascii}");
    let target_c = format!("MUNICIPIO DO {city_ascii}");
    let target_d = format!("MUNICIPIO {city_ascii}");
    benef_norm == target_a
        || benef_norm == target_b
        || benef_norm == target_c
        || benef_norm == target_d
}

fn parse_ordem_bancaria_cents(val: Option<&Value>) -> Option<i64> {
    let cents_128 = match val? {
        Value::Number(n) => parse_decimal_to_cents(&n.to_string())?,
        Value::String(s) => parse_decimal_to_cents(s)?,
        _ => return None,
    };
    if cents_128 <= 0 {
        return None;
    }
    Some(i64::try_from(cents_128).unwrap_or(i64::MAX))
}

pub(crate) fn parse_ordem_bancaria_page(
    raw_bytes: &[u8],
    acc: &mut HashMap<String, i64>,
) -> Result<usize, ()> {
    let Ok(Value::Array(items)) = serde_json::from_slice::<Value>(raw_bytes) else {
        return Err(());
    };
    let n = items.len();
    for it in &items {
        let id_plano = match it.get("id_plano_acao") {
            Some(Value::Number(num)) => num.to_string(),
            Some(Value::String(s)) => s.trim().to_owned(),
            _ => continue,
        };
        if id_plano.is_empty() {
            continue;
        }
        if let Some(cents) = parse_ordem_bancaria_cents(it.get("valor_ordem_bancaria")) {
            let entry = acc.entry(id_plano).or_insert(0);
            *entry = entry.saturating_add(cents);
        }
    }
    Ok(n)
}

struct BulkPageAccumulator {
    rows: Vec<BulkTransfereGovRow>,
    raw_acc: Vec<u8>,
    is_complete: bool,
    max_pages: usize,
    page_size: usize,
}

impl BulkPageAccumulator {
    fn new(max_pages: usize, page_size: usize) -> Self {
        Self {
            rows: Vec::new(),
            raw_acc: Vec::new(),
            is_complete: true,
            max_pages,
            page_size,
        }
    }

    /// Incorpora uma página da API `plano_acao_especial`.
    /// Retorna `Err(())` se a página 0 falhar; `Ok(false)` quando deve encerrar a paginação; `Ok(true)` para continuar.
    fn push_page(&mut self, page: usize, maybe_bytes: Option<&[u8]>) -> Result<bool, ()> {
        let Some(bytes) = maybe_bytes else {
            if page == 0 {
                return Err(());
            }
            self.is_complete = false;
            return Ok(false);
        };
        let Ok(Value::Array(items)) = serde_json::from_slice::<Value>(bytes) else {
            if page == 0 {
                return Err(());
            }
            self.is_complete = false;
            return Ok(false);
        };
        self.raw_acc.extend_from_slice(bytes);
        let n = items.len();
        for it in &items {
            if let Some(parsed) = parse_transferegov_item(it) {
                self.rows.push(parsed);
            }
        }
        if n < self.page_size {
            return Ok(false);
        }
        if page + 1 >= self.max_pages {
            self.is_complete = false;
            return Ok(false);
        }
        Ok(true)
    }

    fn finish(mut self, paid_by_plano: &HashMap<String, i64>) -> BulkTransfereGovData {
        for r in &mut self.rows {
            if let Some(&paid) = paid_by_plano.get(&r.emenda.id_plano_acao) {
                r.emenda.paid_cents = paid;
            }
        }
        let hash = sha256_hex(&self.raw_acc);
        let max_year = self
            .rows
            .iter()
            .map(|r| r.emenda.ano)
            .max()
            .unwrap_or_else(|| i64::from(Utc::now().year()));
        BulkTransfereGovData {
            rows: self.rows,
            hash,
            is_complete: self.is_complete,
            max_year,
        }
    }
}

async fn fetch_ordem_bancaria_totals(client: &reqwest::Client) -> (HashMap<String, i64>, bool) {
    let mut paid_by_plano: HashMap<String, i64> = HashMap::new();
    let mut is_complete = true;
    let max_ob_pages = TRANSFEREGOV_MAX_PAGES * 4;
    for page in 0..max_ob_pages {
        let offset = page * TRANSFEREGOV_BULK_PAGE_SIZE;
        let url = format!(
            "{TRANSFEREGOV_ORDEM_BANCARIA_URL}?select=id_plano_acao,valor_ordem_bancaria&limit={TRANSFEREGOV_BULK_PAGE_SIZE}&offset={offset}"
        );
        let Ok((status, bytes)) = get_bytes_with_retry(client, &url, &[], 2).await else {
            is_complete = false;
            break;
        };
        if !(200..300).contains(&status) {
            is_complete = false;
            break;
        }
        let Ok(n) = parse_ordem_bancaria_page(&bytes, &mut paid_by_plano) else {
            is_complete = false;
            break;
        };
        if n < TRANSFEREGOV_BULK_PAGE_SIZE {
            break;
        }
        if page + 1 >= max_ob_pages {
            is_complete = false;
            break;
        }
    }
    (paid_by_plano, is_complete)
}

async fn fetch_ordem_bancaria_for_planos(
    client: &reqwest::Client,
    plano_ids: &[String],
) -> (HashMap<String, i64>, bool) {
    let mut paid_by_plano: HashMap<String, i64> = HashMap::new();
    if plano_ids.is_empty() {
        return (paid_by_plano, true);
    }
    let mut is_complete = true;
    let max_chunk_pages = TRANSFEREGOV_MAX_PAGES * 4;
    for chunk in plano_ids.chunks(50) {
        let in_list = chunk.join(",");
        for page in 0..max_chunk_pages {
            let offset = page * TRANSFEREGOV_BULK_PAGE_SIZE;
            let url = format!(
                "{TRANSFEREGOV_ORDEM_BANCARIA_URL}?select=id_plano_acao,valor_ordem_bancaria&id_plano_acao=in.({in_list})&limit={TRANSFEREGOV_BULK_PAGE_SIZE}&offset={offset}"
            );
            let Ok((status, bytes)) = get_bytes_with_retry(client, &url, &[], 2).await else {
                is_complete = false;
                break;
            };
            if !(200..300).contains(&status) {
                is_complete = false;
                break;
            }
            let Ok(n) = parse_ordem_bancaria_page(&bytes, &mut paid_by_plano) else {
                is_complete = false;
                break;
            };
            if n < TRANSFEREGOV_BULK_PAGE_SIZE {
                break;
            }
            if page + 1 >= max_chunk_pages {
                is_complete = false;
                break;
            }
        }
    }
    (paid_by_plano, is_complete)
}

async fn get_or_fetch_transferegov_bulk(
    cache: &mut BulkTransfereGovCache,
) -> Option<BulkTransfereGovData> {
    if let Some(ref cached) = *cache {
        return Some(cached.clone());
    }
    let client = build_http_client(30).ok()?;
    let mut acc = BulkPageAccumulator::new(TRANSFEREGOV_MAX_PAGES, TRANSFEREGOV_BULK_PAGE_SIZE);
    for page in 0..TRANSFEREGOV_MAX_PAGES {
        let offset = page * TRANSFEREGOV_BULK_PAGE_SIZE;
        let url = format!(
            "{TRANSFEREGOV_EMENDAS_URL}?ano_plano_acao=gte.2023&limit={TRANSFEREGOV_BULK_PAGE_SIZE}&offset={offset}"
        );
        let page_bytes = match get_bytes_with_retry(&client, &url, &[], 2).await {
            Ok((status, bytes)) if (200..300).contains(&status) => Some(bytes),
            _ => None,
        };
        match acc.push_page(page, page_bytes.as_deref()) {
            Ok(true) => continue,
            Ok(false) => break,
            Err(()) => return None,
        }
    }
    let (paid_by_plano, ob_complete) = fetch_ordem_bancaria_totals(&client).await;
    acc.is_complete &= ob_complete;
    let data = acc.finish(&paid_by_plano);
    *cache = Some(data.clone());
    Some(data)
}

fn classify_bulk_city_outcome(
    bulk: &BulkTransfereGovData,
    items: Vec<TransfereGovEmenda>,
    bulk_url: String,
) -> OfficialFetchOutcome<Vec<TransfereGovEmenda>> {
    if items.is_empty() {
        if !bulk.is_complete {
            return OfficialFetchOutcome::SourceUnavailable {
                source_url: bulk_url,
                detail: String::from(
                    "Paginação em lote TransfereGov/MGI incompleta após erro intermediário ou truncamento em TRANSFEREGOV_MAX_PAGES; zero não pode ser afirmado como medido.",
                ),
            };
        }
        return OfficialFetchOutcome::MeasuredZero {
            reference_year: Some(bulk.max_year),
            source_url: bulk_url,
            payload_sha256: bulk.hash.clone(),
            detail: format!(
                "Consulta em lote TransfereGov/MGI concluída (HTTP 200): nenhuma Transferência Especial registrada para o município em 2023–{} (zero medido, não omissão).",
                bulk.max_year
            ),
        };
    }
    let cnt = items.len();
    OfficialFetchOutcome::Ingested {
        items,
        reference_year: Some(bulk.max_year),
        source_url: bulk_url,
        payload_sha256: bulk.hash.clone(),
        detail: format!(
            "{cnt} emendas parlamentares reais (Transferências Especiais) ingeridas via TransfereGov/MGI (lote nacional)."
        ),
    }
}

/// Busca Emendas Parlamentares reais (Transferências Especiais / Emendas Pix 2023–2026) para o município.
pub async fn fetch_transferegov_emendas_for_city(
    city_name: &str,
    uf: &str,
    online: bool,
) -> OfficialFetchOutcome<Vec<TransfereGovEmenda>> {
    let city_ascii = normalize_pt_ascii(city_name).to_uppercase();
    let uf_upper = uf.trim().to_uppercase();
    let encoded_pattern = format!("*MUNICIPIO*{city_ascii}*").replace(' ', "%20");
    let url = format!(
        "{TRANSFEREGOV_EMENDAS_URL}?uf_beneficiario_plano_acao=eq.{uf_upper}&nome_beneficiario_plano_acao=ilike.{encoded_pattern}&ano_plano_acao=gte.2023&limit=50"
    );
    if !online || city_ascii.is_empty() {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: url,
            detail: String::from("Modo offline ou nome do município ausente."),
        };
    }

    let mut bulk_cache = None;
    if let Some(bulk) = get_or_fetch_transferegov_bulk(&mut bulk_cache).await {
        let items: Vec<TransfereGovEmenda> = bulk
            .rows
            .iter()
            .filter(|r| r.uf == uf_upper && beneficiary_matches_city(&r.benef_norm, &city_ascii))
            .map(|r| r.emenda.clone())
            .collect();
        let bulk_url = format!("{TRANSFEREGOV_EMENDAS_URL}?ano_plano_acao=gte.2023");
        return classify_bulk_city_outcome(&bulk, items, bulk_url);
    }

    let Ok(client) = build_http_client(15) else {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: url,
            detail: String::from("Falha ao inicializar cliente HTTP TransfereGov."),
        };
    };
    let Ok((status, raw_bytes)) = get_bytes_with_retry(&client, &url, &[], 2).await else {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: url,
            detail: String::from("Timeout ou erro de rede na API TransfereGov/MGI."),
        };
    };
    if !(200..300).contains(&status) {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: url,
            detail: format!("API TransfereGov respondeu HTTP {status}."),
        };
    }
    let mut outcome = parse_transferegov_emendas_payload(&raw_bytes, &city_ascii, &url);
    if let OfficialFetchOutcome::Ingested { ref mut items, .. } = outcome {
        let ids: Vec<String> = items.iter().map(|e| e.id_plano_acao.clone()).collect();
        let (paid_map, _ob_complete) = fetch_ordem_bancaria_for_planos(&client, &ids).await;
        for em in items.iter_mut() {
            if let Some(&paid) = paid_map.get(&em.id_plano_acao) {
                em.paid_cents = paid;
            }
        }
    }
    outcome
}

/// Interpreta o payload JSON HTTP 200 da API TransfereGov/MGI para o município.
/// Retorna `MeasuredZero` (nunca `EntityOmissionVerified`) quando há 0 emendas no payload.
pub(crate) fn parse_transferegov_emendas_payload(
    raw_bytes: &[u8],
    city_ascii: &str,
    url: &str,
) -> OfficialFetchOutcome<Vec<TransfereGovEmenda>> {
    let hash = sha256_hex(raw_bytes);
    let Ok(Value::Array(items)) = serde_json::from_slice::<Value>(raw_bytes) else {
        return OfficialFetchOutcome::SourceUnavailable {
            source_url: url.to_owned(),
            detail: String::from("JSON inválido retornado pelo TransfereGov."),
        };
    };

    let mut out = Vec::new();
    let mut max_year: Option<i64> = None;
    for it in items {
        let Some(parsed) = parse_transferegov_item(&it) else {
            continue;
        };
        max_year = Some(max_year.map_or(parsed.emenda.ano, |m| m.max(parsed.emenda.ano)));
        if !beneficiary_matches_city(&parsed.benef_norm, city_ascii) {
            continue;
        }
        out.push(parsed.emenda);
    }
    let ref_year = max_year.unwrap_or_else(|| i64::from(Utc::now().year()));

    if out.is_empty() {
        return OfficialFetchOutcome::MeasuredZero {
            reference_year: Some(ref_year),
            source_url: url.to_owned(),
            payload_sha256: hash,
            detail: String::from(
                "Consulta TransfereGov/MGI concluída (HTTP 200): nenhuma Transferência Especial registrada para o município em 2023–2026 (zero medido, não omissão).",
            ),
        };
    }

    let cnt = out.len();
    OfficialFetchOutcome::Ingested {
        items: out,
        reference_year: Some(ref_year),
        source_url: url.to_owned(),
        payload_sha256: hash,
        detail: format!(
            "{cnt} emendas parlamentares reais (Transferências Especiais) ingeridas via TransfereGov/MGI."
        ),
    }
}

fn federal_legislature_for_year(ano: i64, ref_date_ymd: &str) -> (i64, String, String, &'static str, &'static str) {
    let start_yr = ano - (ano - 2015).rem_euclid(4);
    let term_start = format!("{start_yr:04}-02-01");
    let term_end = format!("{:04}-01-31", start_yr + 4);
    let (status, term_status) = if ref_date_ymd > term_end.as_str() {
        ("ended", "ended")
    } else if ref_date_ymd < term_start.as_str() {
        ("suspended", "elected_transition_2027")
    } else {
        ("active", "in_office")
    };
    (start_yr, term_start, term_end, status, term_status)
}

#[cfg(feature = "sqlite")]
pub fn persist_transferegov_emendas(
    tx: &Connection,
    mun_tid: &str,
    uf: &str,
    items: &[TransfereGovEmenda],
    now: &str,
) -> StoreResult<usize> {
    persist_transferegov_emendas_db(&SqliteConnRef(tx), mun_tid, uf, items, now)
}

pub fn persist_transferegov_emendas_db(
    tx: &impl SqlExec,
    mun_tid: &str,
    uf: &str,
    items: &[TransfereGovEmenda],
    now: &str,
) -> StoreResult<usize> {
    if items.is_empty() {
        return Ok(0);
    }
    // Garante casa legislativa federal de referência para mandatos de deputados/senadores autores de emendas
    tx.execute(
        "INSERT INTO authority_units (
            id, parent_unit_id, name, branch, unit_kind, scope_level,
            can_receive_direct_dispatch, sla_days, official_channels_json, active, created_at
         ) VALUES ('congresso-br', NULL, 'Congresso Nacional (Câmara e Senado)', 'legislative',
                   'legislative_house', 'federal', 1, 20,
                   '{\"portal\":\"https://www.congressonacional.leg.br\"}', 1, ?1)
         ON CONFLICT DO NOTHING",
        &[SqlParam::from(now)],
    )?;

    let state_tid = format!("br-{}", uf.to_lowercase());
    let ref_date_ymd = Utc::now().format("%Y-%m-%d").to_string();
    let mut inserted = 0_usize;

    let fed_rows = tx.query_rows(
        "SELECT m.id, m.holder_name
         FROM mandates m
         JOIN authority_units au ON au.id = m.authority_unit_id
         WHERE m.status = 'active' AND au.scope_level = 'federal'
         ORDER BY CASE
             WHEN m.id LIKE 'mand-sen-%' OR m.id LIKE 'mand-cam-%' THEN 0
             WHEN m.id LIKE 'mand-tse-%' THEN 1
             ELSE 2
         END, m.id ASC",
        &[],
    )?;
    let mut fed_mandates: HashMap<String, String> = HashMap::with_capacity(fed_rows.len());
    for r in fed_rows {
        if let (Ok(id), Ok(name)) = (r.get_string(0), r.get_string(1)) {
            fed_mandates.entry(normalize_pt_ascii(&name)).or_insert(id);
        }
    }
    let mut fallback_mandates: HashMap<(String, i64), String> = HashMap::new();

    for em in items {
        // Casa pelo nome normalizado com qualquer mandato federal ativo (513 Deputados + 81 Senadores)
        let norm_author = normalize_pt_ascii(&em.parlamentar_nome);
        let (leg_start_yr, term_start, term_end, leg_status, leg_term_status) =
            federal_legislature_for_year(em.ano, &ref_date_ymd);

        let mandate_id = if let Some(mid) = fed_mandates.get(&norm_author) {
            mid.clone()
        } else if let Some(mid) = fallback_mandates.get(&(norm_author.clone(), leg_start_yr)) {
            mid.clone()
        } else {
            let slug = slugify(&em.parlamentar_codigo);
            let gab_id = format!("gab-fed-tg-{slug}");
            let mid = format!("mand-fed-tg-{slug}-{leg_start_yr}");
            tx.execute(
                "INSERT INTO authority_units (
                    id, parent_unit_id, name, branch, unit_kind, scope_level,
                    can_receive_direct_dispatch, escalation_target_id, sla_days,
                    official_channels_json, active, created_at
                 ) VALUES (?1, 'congresso-br', ?2, 'legislative', 'parliamentary_office', 'federal',
                           1, 'congresso-br', 20, '{}', 1, ?3)
                 ON CONFLICT DO NOTHING",
                &[
                    SqlParam::from(&gab_id),
                    SqlParam::from(format!(
                        "Gabinete Parlamentar — {} (TransfereGov)",
                        em.parlamentar_nome
                    )),
                    SqlParam::from(now),
                ],
            )?;
            tx.execute(
                "INSERT INTO authority_territories (authority_unit_id, territory_id, coverage_role)
                 VALUES (?1, ?2, 'secondary')
                 ON CONFLICT DO NOTHING",
                &[SqlParam::from(&gab_id), SqlParam::from(&state_tid)],
            )?;
            tx.execute(
                "INSERT INTO mandates (
                    id, authority_unit_id, legislative_house_id, holder_name,
                    role_title, tse_candidate_sq, party_acronym, term_start,
                    term_end, status, term_status, public_source_url, created_at
                 ) VALUES (?1, ?2, 'congresso-br', ?3, 'Parlamentar Federal (Autor de Emenda — TransfereGov)',
                           ?4, NULL, ?5, ?6, ?7, ?8,
                           'https://www.gov.br/transferegov', ?9)
                 ON CONFLICT DO NOTHING",
                &[
                    SqlParam::from(&mid),
                    SqlParam::from(&gab_id),
                    SqlParam::from(&em.parlamentar_nome),
                    SqlParam::from(format!("TG-{}", em.parlamentar_codigo)),
                    SqlParam::from(&term_start),
                    SqlParam::from(&term_end),
                    SqlParam::from(leg_status),
                    SqlParam::from(leg_term_status),
                    SqlParam::from(now),
                ],
            )?;
            if leg_status == "active" {
                fed_mandates.insert(norm_author.clone(), mid.clone());
            }
            fallback_mandates.insert((norm_author, leg_start_yr), mid.clone());
            mid
        };

        let em_id = format!("emenda-tg-{}", em.id_plano_acao);
        let paid_cents = em.paid_cents.max(0);
        tx.execute(
            "INSERT INTO parliamentary_amendments (
                id, mandate_id, territory_id, policy_domain_code, facility_id,
                fiscal_year, allocated_cents, paid_cents, purpose, source_name, updated_at
             ) VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?6, ?7, ?8,
                       'TransfereGov / MGI — Transferências Especiais (API Oficial)', ?9)
             ON CONFLICT(id) DO UPDATE SET
                allocated_cents = excluded.allocated_cents,
                paid_cents = excluded.paid_cents,
                purpose = excluded.purpose,
                updated_at = excluded.updated_at",
            &[
                SqlParam::from(&em_id),
                SqlParam::from(&mandate_id),
                SqlParam::from(mun_tid),
                SqlParam::from(em.policy_domain_code),
                SqlParam::from(em.ano),
                SqlParam::from(em.allocated_cents),
                SqlParam::from(paid_cents),
                SqlParam::from(&em.purpose),
                SqlParam::from(now),
            ],
        )?;
        inserted += 1;
    }

    Ok(inserted)
}

fn match_bulk_rows_to_targets(
    bulk_rows: &[BulkTransfereGovRow],
    targets: &TargetMunicipalities,
    cnpj_to_ibge: &HashMap<String, String>,
) -> HashMap<String, Vec<TransfereGovEmenda>> {
    let mut targets_by_uf: HashMap<&str, Vec<(&str, String)>> = HashMap::new();
    for t in &targets.list {
        targets_by_uf
            .entry(t.uf.as_str())
            .or_default()
            .push((t.ibge7.as_str(), normalize_pt_ascii(&t.name).to_uppercase()));
    }

    let mut by_ibge: HashMap<String, Vec<TransfereGovEmenda>> = HashMap::new();
    for row in bulk_rows {
        if let Some(ibge7) = cnpj_to_ibge.get(&row.cnpj_14) {
            if targets.by_ibge7.contains_key(ibge7) {
                by_ibge
                    .entry(ibge7.clone())
                    .or_default()
                    .push(row.emenda.clone());
            }
            continue;
        }
        // Fallback estrito por UF + prefixo municipal exato (`MUNICIPIO [DE|DA|DO] {city_ascii}`)
        if let Some(uf_targets) = targets_by_uf.get(row.uf.as_str())
            && let Some(&(ibge7, _)) = uf_targets
                .iter()
                .find(|(_, city_upper)| beneficiary_matches_city(&row.benef_norm, city_upper))
        {
            by_ibge
                .entry(ibge7.to_owned())
                .or_default()
                .push(row.emenda.clone());
        }
    }
    by_ibge
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AmendmentsBatchReport {
    pub total_records_fetched: usize,
    pub payload_sha256: Option<String>,
    pub municipalities_checked: usize,
    pub municipalities_ingested: usize,
    pub municipalities_measured_zero: usize,
    pub amendments_upserted: usize,
}

/// Sincroniza em lote nacional paginado todas as Transferências Especiais / Emendas Pix (2023–2026)
/// do TransfereGov, cruzando por CNPJ municipal oficial (`SICONFI /tt/entes`) com fallback por nome+UF.
pub async fn sync_transferegov_emendas_batch_db(
    db: &CivicSqlDb,
    online: bool,
    uf_filter: Option<&str>,
) -> StoreResult<AmendmentsBatchReport> {
    db.init_schema()?;
    let targets = resolve_target_municipalities_db(db, uf_filter)?;
    if !online || targets.list.is_empty() {
        return Ok(AmendmentsBatchReport {
            total_records_fetched: 0,
            payload_sha256: None,
            municipalities_checked: targets.list.len(),
            municipalities_ingested: 0,
            municipalities_measured_zero: 0,
            amendments_upserted: 0,
        });
    }

    let mut bulk_cache = None;
    let Some(bulk) = get_or_fetch_transferegov_bulk(&mut bulk_cache).await else {
        return Err(StoreError::BadRequest(String::from(
            "Falha ao obter paginação em lote da API TransfereGov/MGI.",
        )));
    };
    let cnpj_to_ibge: HashMap<String, String> = get_siconfi_municipal_cnpj_map()
        .await
        .map(|m| m.into_iter().map(|(ibge, cnpj)| (cnpj, ibge)).collect())
        .unwrap_or_default();

    let by_ibge = match_bulk_rows_to_targets(&bulk.rows, &targets, &cnpj_to_ibge);

    let now = utc_now_iso();
    let bulk_url = format!("{TRANSFEREGOV_EMENDAS_URL}?ano_plano_acao=gte.2023");
    let mut ingested = 0_usize;
    let mut measured_zero = 0_usize;
    let mut upserted = 0_usize;
    let meta = ProvenanceMeta {
        source_total_records: Some(bulk.rows.len() as i64),
        is_truncated: !bulk.is_complete,
        reference_period: Some(&format!("2023..{}", bulk.max_year)),
        is_provisional: false,
        budget_basis: None,
    };

    db.in_transaction(|tx| {
        for m in &targets.list {
            let items = by_ibge.get(&m.ibge7).map(Vec::as_slice).unwrap_or(&[]);
            if items.is_empty() {
                if !bulk.is_complete {
                    let outcome: OfficialFetchOutcome<Vec<TransfereGovEmenda>> =
                        OfficialFetchOutcome::SourceUnavailable {
                            source_url: bulk_url.clone(),
                            detail: String::from(
                                "Paginação em lote TransfereGov/MGI incompleta; zero não pode ser afirmado como medido.",
                            ),
                        };
                    record_outcome_provenance_with_meta_db(
                        tx,
                        &m.id,
                        "A",
                        "parliamentary_amendments",
                        "Emendas Parlamentares Reais (TransfereGov/MGI — Transferências Especiais)",
                        &outcome,
                        |v| v.len() as i64,
                        &now,
                        &meta,
                    )?;
                } else {
                    measured_zero += 1;
                    upsert_data_provenance_with_meta_db(
                        tx,
                        &m.id,
                        "A",
                        "parliamentary_amendments",
                        "Emendas Parlamentares Reais (TransfereGov/MGI — Transferências Especiais)",
                        "measured_zero",
                        Some(bulk.max_year),
                        0,
                        Some(&bulk_url),
                        Some(&bulk.hash),
                        &format!(
                            "TransfereGov/MGI em lote (HTTP 200): 0 Transferências Especiais registradas em 2023–{}.",
                            bulk.max_year
                        ),
                        &now,
                        &meta,
                    )?;
                }
            } else {
                let n = persist_transferegov_emendas_db(tx, &m.id, &m.uf, items, &now)?;
                upserted += n;
                ingested += 1;
                upsert_data_provenance_with_meta_db(
                    tx,
                    &m.id,
                    "A",
                    "parliamentary_amendments",
                    "Emendas Parlamentares Reais (TransfereGov/MGI — Transferências Especiais)",
                    "ingested",
                    Some(bulk.max_year),
                    n as i64,
                    Some(&bulk_url),
                    Some(&bulk.hash),
                    &format!("{n} emendas parlamentares reais ingeridas em lote TransfereGov/MGI."),
                    &now,
                    &meta,
                )?;
            }
        }
        Ok(())
    })?;

    Ok(AmendmentsBatchReport {
        total_records_fetched: bulk.rows.len(),
        payload_sha256: Some(bulk.hash),
        municipalities_checked: targets.list.len(),
        municipalities_ingested: ingested,
        municipalities_measured_zero: measured_zero,
        amendments_upserted: upserted,
    })
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;
    use crate::common::neighborhood_match::TargetMunicipality;

    #[test]
    fn empty_transferegov_http_200_returns_measured_zero_never_omission() {
        let out = parse_transferegov_emendas_payload(
            b"[]",
            "RECIFE",
            "https://api.transferegov.gestao.gov.br/transferenciasespeciais/plano_acao_especial",
        );
        assert!(matches!(out, OfficialFetchOutcome::MeasuredZero { .. }));
    }

    #[test]
    fn incomplete_bulk_cache_marks_is_complete_false_and_returns_source_unavailable_on_empty() {
        // 1) Page 1 failure after page 0 succeeds -> is_complete = false
        let page0 = br#"[{"id_plano_acao":101,"ano_plano_acao":2026,"nome_parlamentar_emenda_plano_acao":"DEP TESTE","nome_beneficiario_plano_acao":"MUNICIPIO DE RECIFE","uf_beneficiario_plano_acao":"PE","valor_custeio_plano_acao":1000.0}]"#;
        let mut acc = BulkPageAccumulator::new(80, 1);
        assert!(acc.push_page(0, Some(page0)).expect("page 0 ok"));
        assert!(!acc.push_page(1, None).expect("page 1 broken ends cleanly"));
        let bulk = acc.finish(&HashMap::new());
        assert!(!bulk.is_complete);
        assert_eq!(bulk.max_year, 2026);
        assert_eq!(bulk.rows.len(), 1);

        let empty_out = classify_bulk_city_outcome(&bulk, Vec::new(), String::from(TRANSFEREGOV_EMENDAS_URL));
        assert!(matches!(empty_out, OfficialFetchOutcome::SourceUnavailable { .. }));

        // 2) Hitting max_pages with a full page -> is_complete = false
        let mut acc_max = BulkPageAccumulator::new(1, 1);
        assert!(!acc_max.push_page(0, Some(page0)).expect("max page reached"));
        let bulk_max = acc_max.finish(&HashMap::new());
        assert!(!bulk_max.is_complete);

        // 3) Complete pagination with empty items for city -> MeasuredZero with dynamic max_year
        let mut acc_ok = BulkPageAccumulator::new(80, 10);
        assert!(!acc_ok.push_page(0, Some(page0)).expect("short page completes"));
        let bulk_ok = acc_ok.finish(&HashMap::new());
        assert!(bulk_ok.is_complete);
        let zero_out = classify_bulk_city_outcome(&bulk_ok, Vec::new(), String::from(TRANSFEREGOV_EMENDAS_URL));
        match zero_out {
            OfficialFetchOutcome::MeasuredZero { reference_year, .. } => {
                assert_eq!(reference_year, Some(2026));
            }
            other => panic!("expected MeasuredZero, got {other:?}"),
        }
    }

    #[test]
    fn beneficiary_match_prefers_cnpj_14_and_never_mixes_goias_with_valparaiso_de_goias() {
        assert!(!beneficiary_matches_city("MUNICIPIO DE VALPARAISO DE GOIAS", "GOIAS"));
        assert!(beneficiary_matches_city("MUNICIPIO DE GOIAS", "GOIAS"));
        assert!(beneficiary_matches_city("MUNICIPIO DA SERRA", "SERRA"));
        assert!(beneficiary_matches_city("MUNICIPIO DO RIO DE JANEIRO", "RIO DE JANEIRO"));

        let goias = TargetMunicipality {
            id: String::from("br-go-goias"),
            name: String::from("Goiás"),
            uf: String::from("GO"),
            ibge7: String::from("5208905"),
            ibge6: String::from("520890"),
            is_active: true,
        };
        let valparaiso = TargetMunicipality {
            id: String::from("br-go-valparaiso-de-goias"),
            name: String::from("Valparaíso de Goiás"),
            uf: String::from("GO"),
            ibge7: String::from("5221858"),
            ibge6: String::from("522185"),
            is_active: true,
        };
        let mut by_ibge7 = HashMap::new();
        by_ibge7.insert(goias.ibge7.clone(), 0);
        by_ibge7.insert(valparaiso.ibge7.clone(), 1);
        let mut by_ibge6 = HashMap::new();
        by_ibge6.insert(goias.ibge6.clone(), 0);
        by_ibge6.insert(valparaiso.ibge6.clone(), 1);
        let mut by_uf_norm_name = HashMap::new();
        by_uf_norm_name.insert((String::from("GO"), normalize_pt_ascii(&goias.name)), 0);
        by_uf_norm_name.insert((String::from("GO"), normalize_pt_ascii(&valparaiso.name)), 1);
        let targets = TargetMunicipalities {
            list: vec![goias, valparaiso],
            by_ibge7,
            by_ibge6,
            by_uf_norm_name,
        };

        let mut cnpj_to_ibge = HashMap::new();
        cnpj_to_ibge.insert(String::from("01616319000109"), String::from("5221858"));

        let row_valparaiso_by_cnpj = BulkTransfereGovRow {
            uf: String::from("GO"),
            benef_norm: String::from("PREFEITURA DE VALPARAISO DE GOIAS"),
            cnpj_14: String::from("01616319000109"),
            emenda: TransfereGovEmenda {
                id_plano_acao: String::from("777"),
                codigo_emenda: String::from("20250001"),
                ano: 2025,
                parlamentar_codigo: String::from("9001"),
                parlamentar_nome: String::from("DEP TESTE"),
                beneficiary_cnpj: String::from("01.616.319/0001-09"),
                policy_domain_code: "saude",
                allocated_cents: 100_000,
                paid_cents: 0,
                purpose: String::from("Teste"),
            },
        };
        let row_valparaiso_by_name = BulkTransfereGovRow {
            uf: String::from("GO"),
            benef_norm: String::from("MUNICIPIO DE VALPARAISO DE GOIAS"),
            cnpj_14: String::new(),
            emenda: TransfereGovEmenda {
                id_plano_acao: String::from("778"),
                codigo_emenda: String::from("20250002"),
                ano: 2025,
                parlamentar_codigo: String::from("9001"),
                parlamentar_nome: String::from("DEP TESTE"),
                beneficiary_cnpj: String::new(),
                policy_domain_code: "saude",
                allocated_cents: 50_000,
                paid_cents: 0,
                purpose: String::from("Teste 2"),
            },
        };

        let matched = match_bulk_rows_to_targets(
            &[row_valparaiso_by_cnpj, row_valparaiso_by_name],
            &targets,
            &cnpj_to_ibge,
        );
        assert!(!matched.contains_key("5208905"));
        assert_eq!(matched.get("5221858").map(Vec::len), Some(2));
    }

    #[test]
    fn matches_camara_and_senado_mandates_persists_paid_cents_and_real_legislature_dates() {
        let ordens_json = br#"[
            {"id_plano_acao": 555, "valor_ordem_bancaria": 12500.50},
            {"id_plano_acao": "555", "valor_ordem_bancaria": "2500,25"}
        ]"#;
        let mut paid_map = HashMap::new();
        assert_eq!(parse_ordem_bancaria_page(ordens_json, &mut paid_map), Ok(2));
        assert_eq!(paid_map.get("555"), Some(&1_500_075));

        let db = CivicSqlDb::open_sqlite(std::path::Path::new(":memory:")).expect("mem db");
        db.init_schema().expect("schema");
        db.in_transaction(|tx| {
            tx.execute(
                "INSERT INTO territories (id, parent_id, level, name, ibge_code, created_at) VALUES
                 ('br', NULL, 'country', 'Brasil', NULL, '2026-01-01T00:00:00Z'),
                 ('br-pe', 'br', 'state', 'Pernambuco', '26', '2026-01-01T00:00:00Z'),
                 ('br-pe-recife', 'br-pe', 'municipality', 'Recife', '2611606', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            tx.execute(
                "INSERT INTO policy_domains (code, popular_label, loa_function_code)
                 VALUES ('saude', 'Saúde', '10') ON CONFLICT DO NOTHING",
                &[],
            )?;
            tx.execute(
                "INSERT INTO authority_units (id, name, branch, unit_kind, scope_level, created_at) VALUES
                 ('camara-deputados-br', 'Câmara dos Deputados', 'legislative', 'legislative_house', 'federal', '2026-01-01T00:00:00Z'),
                 ('gab-cam-123', 'Gabinete Dep. João', 'legislative', 'parliamentary_office', 'federal', '2026-01-01T00:00:00Z'),
                 ('pref-recife', 'Prefeitura do Recife', 'executive', 'executive_head', 'municipal', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            // Real Camara federal mandate + municipal homonym that must NOT steal federal fallback
            tx.execute(
                "INSERT INTO mandates (id, authority_unit_id, legislative_house_id, holder_name, role_title, term_start, term_end, status, created_at) VALUES
                 ('mand-cam-123', 'gab-cam-123', 'camara-deputados-br', 'PEDRO CAMPOS', 'Deputado(a) Federal', '2023-02-01', '2027-01-31', 'active', '2026-01-01T00:00:00Z'),
                 ('mand-mun-999', 'pref-recife', NULL, 'AUTOR EXTERNO 2022', 'Prefeito(a)', '2021-01-01', '2024-12-31', 'active', '2026-01-01T00:00:00Z')",
                &[],
            )?;
            Ok(())
        })
        .expect("seed");

        let items = vec![
            TransfereGovEmenda {
                id_plano_acao: String::from("555"),
                codigo_emenda: String::from("20250010"),
                ano: 2025,
                parlamentar_codigo: String::from("123"),
                parlamentar_nome: String::from("Pedro Campos"),
                beneficiary_cnpj: String::from("10565000000192"),
                policy_domain_code: "saude",
                allocated_cents: 2_000_000,
                paid_cents: paid_map["555"],
                purpose: String::from("Custeio Saúde"),
            },
            TransfereGovEmenda {
                id_plano_acao: String::from("556"),
                codigo_emenda: String::from("20220010"),
                ano: 2022,
                parlamentar_codigo: String::from("999"),
                parlamentar_nome: String::from("Autor Externo 2022"),
                beneficiary_cnpj: String::from("10565000000192"),
                policy_domain_code: "saude",
                allocated_cents: 500_000,
                paid_cents: 100_000,
                purpose: String::from("Emenda 2022"),
            },
        ];

        db.in_transaction(|tx| {
            let n = persist_transferegov_emendas_db(tx, "br-pe-recife", "PE", &items, "2026-12-06T00:00:00Z")?;
            assert_eq!(n, 2);
            Ok(())
        })
        .expect("persist 1");

        // Verify Camara mandate was matched (no synthetic mand-fed-tg-123 created) and paid_cents persisted
        let r555 = db
            .query_rows(
                "SELECT mandate_id, paid_cents FROM parliamentary_amendments WHERE id = 'emenda-tg-555'",
                &[],
            )
            .expect("q555");
        assert_eq!(r555[0].get_string(0).unwrap(), "mand-cam-123");
        assert_eq!(r555[0].get_i64(1).unwrap(), 1_500_075);

        // Verify 2022 fallback mandate did NOT collide with municipal homonym and got 2019..2023 dates
        let r556 = db
            .query_rows(
                "SELECT m.id, m.term_start, m.term_end FROM parliamentary_amendments pa
                 JOIN mandates m ON m.id = pa.mandate_id
                 WHERE pa.id = 'emenda-tg-556'",
                &[],
            )
            .expect("q556");
        assert_ne!(r556[0].get_string(0).unwrap(), "mand-mun-999");
        assert_eq!(r556[0].get_string(1).unwrap(), "2019-02-01");
        assert_eq!(r556[0].get_string(2).unwrap(), "2023-01-31");

        // Verify ON CONFLICT DO UPDATE updates paid_cents
        let updated_items = vec![TransfereGovEmenda {
            paid_cents: 1_900_000,
            ..items[0].clone()
        }];
        db.in_transaction(|tx| {
            persist_transferegov_emendas_db(tx, "br-pe-recife", "PE", &updated_items, "2026-12-06T01:00:00Z")?;
            Ok(())
        })
        .expect("persist 2");
        let r555_upd = db
            .query_rows(
                "SELECT paid_cents FROM parliamentary_amendments WHERE id = 'emenda-tg-555'",
                &[],
            )
            .expect("q555 upd");
        assert_eq!(r555_upd[0].get_i64(0).unwrap(), 1_900_000);
    }

    #[test]
    fn bulk_accumulator_propagates_incomplete_flag_from_ordem_bancaria() {
        let mut acc = BulkPageAccumulator::new(5, 2);
        let page0 = br#"[{"id_plano_acao":555,"ano_plano_acao":2025,"codigo_parlamentar_emenda_plano_acao":"123","numero_emenda_parlamentar":"1","nome_parlamentar_emenda_plano_acao":"Teste","valor_custeio_plano_acao":100.0,"valor_investimento_plano_acao":0.0,"municipio_beneficiario":"RECIFE","uf_beneficiario":"PE","funcao":"Saude","modalidade_plano_acao":"Especial"}]"#;
        assert!(!acc.push_page(0, Some(page0)).expect("page0"));
        assert!(acc.is_complete);
        let ob_complete = false;
        acc.is_complete &= ob_complete;
        let mut paid = HashMap::new();
        paid.insert(String::from("555"), 5000_i64);
        let data = acc.finish(&paid);
        assert!(!data.is_complete);
        assert_eq!(data.rows[0].emenda.paid_cents, 5000);
    }
}


