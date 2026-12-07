//! HTTP transport, retry/backoff policy, pagination, HTTP 422 fallback, and municipal CNPJ
//! resolution for PNCP contract lookups.

use std::collections::{BTreeSet, HashSet};
use std::time::Duration;

use capiba_core::cpf::normalize_pt_ascii;
use chrono::{NaiveDate, Utc};
use serde_json::Value;

use crate::common::csv::digits_only;
use crate::common::hash::sha256_hex;
use crate::common::http::{build_http_client, percent_encode_query};
use crate::common::provenance::OfficialFetchOutcome;
use crate::connectors::siconfi::{SICONFI_ENTES_URL, get_siconfi_municipal_cnpj};

use super::parse::{RealPncpContract, parse_pncp_contracts_payload};
use super::windows::{
    PncpDateWindow, build_valid_pncp_windows, clamp_pncp_window, normalize_cnpj_14,
    split_pncp_window_half,
};
use super::{
    PNCP_BACKOFF_BASE_MS, PNCP_CONTRACTS_BASE, PNCP_FALLBACK_PAGE_SIZE, PNCP_HTTP_TIMEOUT_SECS,
    PNCP_MAX_429_RETRIES, PNCP_MAX_RETRY_DELAY_MS, PNCP_ORGAOS_BASE, PNCP_PAGE_SIZE,
    PNCP_SAFETY_MAX_PAGES,
};

/// Parses a `Retry-After` header (integer seconds or RFC 2822 HTTP-date) into milliseconds,
/// capped at `PNCP_MAX_RETRY_DELAY_MS`.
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

/// Computes the retry delay (in ms) for `HTTP 429`: combines exponential backoff
/// (`base_ms * 2^attempt`) with `Retry-After` when present.
pub fn compute_429_backoff_ms(
    attempt: usize,
    retry_after_header: Option<&str>,
    base_ms: u64,
) -> u64 {
    let exp = base_ms
        .saturating_mul(1_u64 << attempt.min(6))
        .min(PNCP_MAX_RETRY_DELAY_MS);
    parse_retry_after_ms(retry_after_header)
        .map(|ra| ra.max(exp).min(PNCP_MAX_RETRY_DELAY_MS))
        .unwrap_or(exp)
}

/// Official fallback via the PNCP Orgaos API (`/api/pncp/v1/orgaos?razaoSocial=...`), confirming
/// `municipio.codigoIBGE == ibge_code` in `/api/pncp/v1/orgaos/{cnpj}/unidades` to prevent false
/// positives across homonymous municipalities.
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

            // Confirm the exact municipal IBGE code in the organ's administrative units.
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

/// Classifies an empty PNCP result across Codd epistemic states:
/// - HTTP error / timeout on any window or missing JSON confirmation (HTTP 204/empty) -> `SourceUnavailable` (Codd A-mark);
/// - Municipality <= 20k population (Law 14.133/2021 art. 176) -> `Inapplicable` (Codd I-mark);
/// - All windows with explicit HTTP 200 JSON (`totalRegistros = 0`) on > 20k entity -> `EntityOmissionVerified`.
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

/// Fetches real public contracts for a municipality from PNCP (`https://pncp.gov.br/api/consulta/v1/contratos`)
/// using valid `<= 365`-day windows (2026, 2025, 2024) and the official municipal `cnpjOrgao`.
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

async fn send_reqwest_pncp(
    client: &reqwest::Client,
    url: &str,
) -> Result<PncpHttpResponse, String> {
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

        let resp =
            match execute_pncp_get_with_retry(&url, &mut *do_req, &mut *sleep_fn, policy).await {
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
            url: first_url
                .unwrap_or_else(|| format!("{PNCP_CONTRACTS_BASE}?cnpjOrgao={cnpj_orgao}")),
            hash: sha256_hex(&combined_bytes),
            explicit_json: true,
        };
    }

    WindowPageOutcome::Contracts {
        contracts: page_contracts,
        raw_bytes: combined_bytes,
        total_reported,
        first_url: first_url
            .unwrap_or_else(|| format!("{PNCP_CONTRACTS_BASE}?cnpjOrgao={cnpj_orgao}")),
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
            format!("{cnt} contratos públicos reais ingeridos do PNCP (CNPJ {cnpj_norm}).")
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
