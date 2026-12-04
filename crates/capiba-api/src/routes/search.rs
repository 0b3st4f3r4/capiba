#![forbid(unsafe_code)]

//! Proxy seguro para busca web (DuckDuckGo Instant Answer) e assistente IA (DeepSeek API),
//! mantendo `connect-src 'self'` na CSP e protegendo chaves de API no backend.

use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use capiba_core::privacy::sanitize_prompt_text;
use capiba_etl::common::http::{build_http_client, percent_encode_query};
use capiba_store::error::StoreError;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::{ApiError, ApiResult};
use crate::harness::{
    HarnessReport, build_algedonic_redirect_report, build_stochological_system_prompt,
    build_territory_evidence_bundle, verify_llm_output,
};
use crate::security::{header_str, validate_llm_base_url};
use crate::state::{
    AppState, extract_session_token, require_citizen_sync, run_db, run_identity_db,
};

const MAX_WEB_QUERY_CHARS: usize = 300;
const MAX_AI_PROMPT_CHARS: usize = 2000;
const MAX_RELATED_TOPICS: usize = 6;

#[derive(Deserialize)]
pub struct WebSearchQuery {
    pub q: String,
}

#[derive(Serialize)]
pub struct WebRelatedTopic {
    pub text: String,
    pub url: String,
}

#[derive(Serialize)]
pub struct WebSearchResp {
    pub query: String,
    pub search_url: String,
    pub instant_available: bool,
    pub heading: String,
    pub abstract_text: String,
    pub abstract_source: String,
    pub abstract_url: String,
    pub answer: String,
    pub definition: String,
    pub definition_source: String,
    pub definition_url: String,
    pub related_topics: Vec<WebRelatedTopic>,
    pub note: Option<String>,
}

#[derive(Serialize)]
pub struct AssistantConfigResp {
    pub provider: &'static str,
    pub model: String,
    pub server_key_configured: bool,
    pub supports_session_key: bool,
    pub base_url_host: String,
    pub harness: &'static str,
    pub guard_sites: [&'static str; 7],
}

#[derive(Deserialize)]
pub struct AssistantAskReq {
    pub prompt: String,
    pub city_name: Option<String>,
    pub uf: Option<String>,
    pub territory_name: Option<String>,
    pub signal_term: Option<String>,
    #[serde(default)]
    pub territory_id: Option<String>,
    #[serde(default)]
    pub municipality_id: Option<String>,
}

#[derive(Serialize)]
pub struct AssistantAskResp {
    pub provider: &'static str,
    pub model: String,
    pub answer: String,
    pub prompt_tokens: Option<u64>,
    pub completion_tokens: Option<u64>,
    pub total_tokens: Option<u64>,
    pub harness: HarnessReport,
}

fn json_str_field(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_owned()
}

fn collect_related_topics(items: &[Value], out: &mut Vec<WebRelatedTopic>) {
    for item in items {
        if out.len() >= MAX_RELATED_TOPICS {
            break;
        }
        if let Some(nested) = item.get("Topics").and_then(Value::as_array) {
            collect_related_topics(nested, out);
            continue;
        }
        let text = json_str_field(item, "Text");
        let url = json_str_field(item, "FirstURL");
        if !text.is_empty() && !url.is_empty() {
            out.push(WebRelatedTopic { text, url });
        }
    }
}

fn extract_host(raw_url: &str) -> String {
    raw_url
        .trim()
        .strip_prefix("https://")
        .or_else(|| raw_url.trim().strip_prefix("http://"))
        .unwrap_or(raw_url.trim())
        .split('/')
        .next()
        .unwrap_or("")
        .to_owned()
}

fn is_loopback_url(raw_url: &str) -> bool {
    let host_port = extract_host(raw_url);
    let host = host_port.split(':').next().unwrap_or("");
    matches!(host, "127.0.0.1" | "localhost" | "[::1]" | "::1")
}

fn build_search_http_client(timeout_secs: u64, target_url: &str) -> Result<reqwest::Client, reqwest::Error> {
    if is_loopback_url(target_url) {
        reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(timeout_secs))
            .user_agent("CapibaCivicTech/0.2 (https://github.com/capiba)")
            .build()
    } else {
        build_http_client(timeout_secs)
    }
}

fn build_llm_http_client(timeout_secs: u64, target_url: &str) -> Result<reqwest::Client, reqwest::Error> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent("CapibaCivicTech/0.2 (https://github.com/capiba)");
    if is_loopback_url(target_url) {
        builder = builder.no_proxy();
    }
    builder.build()
}

pub async fn web_search_handler(
    State(state): State<AppState>,
    Query(query): Query<WebSearchQuery>,
) -> ApiResult<Json<WebSearchResp>> {
    let q = query.q.trim().to_owned();
    if q.is_empty() {
        return Err(ApiError(StoreError::BadRequest(String::from(
            "Informe um termo para buscar na web.",
        ))));
    }
    if q.chars().count() > MAX_WEB_QUERY_CHARS {
        return Err(ApiError(StoreError::BadRequest(format!(
            "A consulta web deve ter no máximo {MAX_WEB_QUERY_CHARS} caracteres."
        ))));
    }

    let encoded = percent_encode_query(&q);
    let search_url = format!("https://duckduckgo.com/?q={encoded}");
    let upstream_url = format!(
        "{}/?q={encoded}&format=json&no_html=1&skip_disambig=1&kl=br-pt",
        state.search.ddg_api_url.trim_end_matches('/')
    );

    let fallback = |note: String| WebSearchResp {
        query: q.clone(),
        search_url: search_url.clone(),
        instant_available: false,
        heading: String::new(),
        abstract_text: String::new(),
        abstract_source: String::new(),
        abstract_url: String::new(),
        answer: String::new(),
        definition: String::new(),
        definition_source: String::new(),
        definition_url: String::new(),
        related_topics: Vec::new(),
        note: Some(note),
    };

    let client = match build_search_http_client(8, &upstream_url) {
        Ok(c) => c,
        Err(_) => {
            return Ok(Json(fallback(String::from(
                "Não foi possível inicializar a prévia instantânea. Abra os resultados completos no DuckDuckGo.",
            ))));
        }
    };

    let resp = match client.get(&upstream_url).send().await {
        Ok(r) => r,
        Err(_) => {
            return Ok(Json(fallback(String::from(
                "Prévia instantânea indisponível no momento. Use o botão abaixo para abrir a busca completa no DuckDuckGo.",
            ))));
        }
    };

    let status = resp.status().as_u16();
    if status != 200 && status != 202 {
        return Ok(Json(fallback(format!(
            "Prévia instantânea retornou HTTP {status}. Use o botão abaixo para abrir a busca completa no DuckDuckGo."
        ))));
    }

    let body: Value = match resp.json().await {
        Ok(v) => v,
        Err(_) => {
            return Ok(Json(fallback(String::from(
                "Resposta instantânea sem resumo estruturado. Abra a busca completa no DuckDuckGo.",
            ))));
        }
    };

    let heading = json_str_field(&body, "Heading");
    let abstract_text = json_str_field(&body, "AbstractText");
    let abstract_source = json_str_field(&body, "AbstractSource");
    let abstract_url = json_str_field(&body, "AbstractURL");
    let answer = json_str_field(&body, "Answer");
    let definition = json_str_field(&body, "Definition");
    let definition_source = json_str_field(&body, "DefinitionSource");
    let definition_url = json_str_field(&body, "DefinitionURL");

    let mut related_topics = Vec::new();
    if let Some(items) = body.get("RelatedTopics").and_then(Value::as_array) {
        collect_related_topics(items, &mut related_topics);
    }

    let instant_available = !abstract_text.is_empty()
        || !answer.is_empty()
        || !definition.is_empty()
        || !related_topics.is_empty();

    let note = if instant_available {
        None
    } else {
        Some(String::from(
            "Nenhum resumo instantâneo encontrado para esta consulta. Abra os resultados completos no DuckDuckGo.",
        ))
    };

    Ok(Json(WebSearchResp {
        query: q,
        search_url,
        instant_available,
        heading,
        abstract_text,
        abstract_source,
        abstract_url,
        answer,
        definition,
        definition_source,
        definition_url,
        related_topics,
        note,
    }))
}

pub async fn assistant_config_handler(State(state): State<AppState>) -> Json<AssistantConfigResp> {
    Json(AssistantConfigResp {
        provider: "deepseek",
        model: state.search.deepseek_model.clone(),
        server_key_configured: state.search.deepseek_api_key.is_some(),
        supports_session_key: true,
        base_url_host: extract_host(&state.search.deepseek_base_url),
        harness: "stochology-v1",
        guard_sites: ["T1", "T2", "T3", "T4", "T5", "T6", "T7"],
    })
}

pub async fn assistant_ask_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<AssistantAskReq>,
) -> ApiResult<Json<AssistantAskResp>> {
    let prompt = body.prompt.trim().to_owned();
    if prompt.is_empty() {
        return Err(ApiError(StoreError::BadRequest(String::from(
            "Digite uma pergunta para consultar a IA (DeepSeek).",
        ))));
    }
    if prompt.chars().count() > MAX_AI_PROMPT_CHARS {
        return Err(ApiError(StoreError::BadRequest(format!(
            "A pergunta deve ter no máximo {MAX_AI_PROMPT_CHARS} caracteres."
        ))));
    }

    let session_key = header_str(&headers, "x-deepseek-api-key");
    let custom_base_url_hdr = header_str(&headers, "x-llm-base-url");
    let custom_model_hdr = header_str(&headers, "x-llm-model");

    // Precedência BYOK: chave do usuário tem prioridade; fallback para chave do servidor exige sessão cidadã!
    let api_key = if let Some(sk) = session_key {
        sk
    } else if let Some(srv) = state.search.deepseek_api_key.clone() {
        let token = extract_session_token(&headers);
        run_identity_db(&state, move |id_conn| {
            require_citizen_sync(id_conn, token.as_deref())
        })
        .await?;
        srv
    } else {
        return Err(ApiError(StoreError::BadRequest(String::from(
            "Chave da API DeepSeek não configurada. Informe x-deepseek-api-key (BYOK) ou configure DEEPSEEK_API_KEY no servidor.",
        ))));
    };

    let base_url = if let Some(raw_custom) = custom_base_url_hdr {
        validate_llm_base_url(&raw_custom, state.search.allow_local_llm).await?
    } else {
        state.search.deepseek_base_url.trim_end_matches('/').to_owned()
    };

    let selected_model = if let Some(m) = custom_model_hdr {
        if m.chars().count() > 128 || m.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(ApiError(StoreError::BadRequest(String::from(
                "x-llm-model inválido.",
            ))));
        }
        m
    } else {
        state.search.deepseek_model.clone()
    };

    // 1. Portão T1 (ECA / LGPD): bloqueia PII e redireciona violação individual infantil antes do LLM
    if let Err(violation) = sanitize_prompt_text(&prompt) {
        if violation.requires_official_redirect {
            let (answer, harness) = build_algedonic_redirect_report(&prompt, violation.reasons);
            return Ok(Json(AssistantAskResp {
                provider: "capiba-algedonic-guard",
                model: String::from("stochology-t1-preempt"),
                answer,
                prompt_tokens: None,
                completion_tokens: None,
                total_tokens: None,
                harness,
            }));
        }
        return Err(ApiError(StoreError::Privacy(violation)));
    }

    // 2. Grounding somente-leitura no SQLite (Filter I FDE + operador `step` -> Regime)
    let terr_id = body.territory_id.clone();
    let mun_id = body.municipality_id.clone();
    let city_name = body.city_name.clone();
    let uf = body.uf.clone();
    let bundle = run_db(&state, move |conn| {
        build_territory_evidence_bundle(
            conn,
            terr_id.as_deref(),
            mun_id.as_deref(),
            city_name.as_deref(),
            uf.as_deref(),
        )
    })
    .await?;

    let endpoint = format!("{base_url}/chat/completions");
    let system_prompt = build_stochological_system_prompt(
        &bundle,
        body.city_name.as_deref(),
        body.uf.as_deref(),
        body.territory_name.as_deref(),
        body.signal_term.as_deref(),
    );
    let payload = json!({
        "model": selected_model,
        "messages": [
            { "role": "system", "content": system_prompt },
            { "role": "user", "content": prompt }
        ],
        "temperature": 0.3,
        "max_tokens": 900,
        "stream": false
    });

    let client = build_llm_http_client(30, &endpoint).map_err(|e| {
        ApiError(StoreError::BadRequest(format!(
            "Falha ao inicializar cliente HTTP para LLM: {e}"
        )))
    })?;

    let started = Instant::now();
    let resp = client
        .post(&endpoint)
        .bearer_auth(&api_key)
        .json(&payload)
        .send()
        .await
        .map_err(|_| {
            ApiError(StoreError::BadRequest(String::from(
                "Não foi possível conectar à API DeepSeek no momento.",
            )))
        })?;

    let status = resp.status().as_u16();
    if status == 401 || status == 403 {
        return Err(ApiError(StoreError::Auth {
            status: 401,
            message: String::from(
                "Chave da API DeepSeek inválida ou sem permissão (401/403).",
            ),
        }));
    }
    if status == 429 {
        return Err(ApiError(StoreError::Auth {
            status: 429,
            message: String::from(
                "Limite de requisições da API DeepSeek atingido (429). Tente novamente em instantes.",
            ),
        }));
    }
    if !(200..300).contains(&status) {
        return Err(ApiError(StoreError::BadRequest(format!(
            "API DeepSeek retornou status HTTP {status}."
        ))));
    }

    let raw_json: Value = resp.json().await.map_err(|_| {
        ApiError(StoreError::BadRequest(String::from(
            "Resposta inválida recebida da API DeepSeek.",
        )))
    })?;
    let elapsed_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);

    let raw_answer = raw_json
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError(StoreError::BadRequest(String::from(
                "A API DeepSeek não retornou conteúdo de resposta.",
            )))
        })?;

    // 3. Verificação pós-geração + predicado de aceitação (`accept`) + recibo SHA-256
    let (answer, harness) = verify_llm_output(&prompt, raw_answer, elapsed_ms, &bundle);

    let model = raw_json
        .get("model")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or(selected_model);

    let usage = raw_json.get("usage");
    let prompt_tokens = usage
        .and_then(|u| u.get("prompt_tokens"))
        .and_then(Value::as_u64);
    let completion_tokens = usage
        .and_then(|u| u.get("completion_tokens"))
        .and_then(Value::as_u64);
    let total_tokens = usage
        .and_then(|u| u.get("total_tokens"))
        .and_then(Value::as_u64);

    Ok(Json(AssistantAskResp {
        provider: "deepseek",
        model,
        answer,
        prompt_tokens,
        completion_tokens,
        total_tokens,
        harness,
    }))
}
