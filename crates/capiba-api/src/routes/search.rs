#![forbid(unsafe_code)]

//! Secure proxy for web search (DuckDuckGo Instant Answer) and multi-provider AI assistant
//! (DeepSeek, OpenAI, Anthropic Claude, Google Gemini, OpenRouter, Groq, Mistral, xAI, Ollama/LM Studio),
//! preserving `connect-src 'self'` in CSP and protecting API keys on the backend.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use capiba_core::privacy::sanitize_prompt_text;
use capiba_etl::common::http::{build_http_client, percent_encode_query};
use capiba_lakehouse::diagnostics::load_gold_diagnostics_report;
use capiba_lakehouse::iceberg::IcebergLakehousePort;
use capiba_store::error::StoreError;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{ApiError, ApiResult};
use crate::harness::{
    HarnessReport, build_algedonic_redirect_report, build_deterministic_fallback_report,
    build_stochological_system_prompt, build_territory_evidence_bundle_with_params,
    enrich_bundle_with_gold_diagnostics, enrich_bundle_with_perimeter_theta,
    enrich_bundle_with_vector_lakehouse, resolve_provisional_rollup_provenance_db,
    resolve_regional_harness_scope_db, stamp_provisional_rollup_provenance, verify_llm_output,
};
use crate::llm::{
    LlmCallRequest, LlmProvider, ProviderDescriptor, extract_host, invoke_llm, is_loopback_url,
    validate_llm_model,
};
use crate::security::{header_str, validate_llm_base_url, verify_operator_headers_async};
use crate::state::{AppState, extract_session_token, require_citizen_async};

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
    pub provider: String,
    pub provider_label: String,
    pub model: String,
    pub server_key_configured: bool,
    pub ai_enabled: bool,
    pub online_server: bool,
    pub allow_local_llm: bool,
    pub supports_session_key: bool,
    pub supported_providers: Vec<ProviderDescriptor>,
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
    #[serde(default)]
    pub mesh_id: Option<String>,
    #[serde(default)]
    pub region_id: Option<String>,
}

#[derive(Serialize)]
pub struct AssistantAskResp {
    pub provider: String,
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

fn is_loopback_host_header(raw: &str) -> bool {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return true;
    }
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else if trimmed.matches(':').count() == 1 {
        trimmed.split(':').next().unwrap_or("")
    } else {
        trimmed.as_str()
    };
    matches!(host, "127.0.0.1" | "localhost" | "::1" | "0.0.0.0")
        || host.ends_with(".localhost")
}

pub fn resolve_online_server(state: &AppState, headers: &HeaderMap) -> bool {
    if let Some(overridden) = state.search.online_server_override {
        return overridden;
    }
    if state.search.bind_is_non_loopback
        || state.security.hsts_enabled
        || state.security.trust_proxy
    {
        return true;
    }
    let host_hdr = header_str(headers, "host");
    host_hdr
        .as_deref()
        .is_some_and(|h| !is_loopback_host_header(h))
}

fn build_search_http_client(
    timeout_secs: u64,
    target_url: &str,
) -> Result<reqwest::Client, reqwest::Error> {
    static SEARCH_CLIENTS: OnceLock<Mutex<HashMap<(u64, bool), reqwest::Client>>> =
        OnceLock::new();
    let is_loopback = is_loopback_url(target_url);
    let cache = SEARCH_CLIENTS.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(client) = guard.get(&(timeout_secs, is_loopback))
    {
        return Ok(client.clone());
    }
    let client = if is_loopback {
        reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(timeout_secs))
            .user_agent("CapibaCivicTech/0.2 (https://github.com/0b3st4f3r4/capiba)")
            .build()?
    } else {
        build_http_client(timeout_secs)?
    };
    if let Ok(mut guard) = cache.lock() {
        guard.insert((timeout_secs, is_loopback), client.clone());
    }
    Ok(client)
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

    let body: Value = match crate::llm::read_json_response_capped(resp, 512 * 1024).await {
        Ok(v) => v,
        Err(_) => {
            return Ok(Json(fallback(String::from(
                "Resposta instantânea inválida ou excedida. Abra a busca completa no DuckDuckGo.",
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

pub async fn assistant_config_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Json<AssistantConfigResp> {
    let online_server = resolve_online_server(&state, &headers);
    let server_key_configured = state.search.is_server_ai_configured();
    let ai_enabled = !online_server || server_key_configured;

    Json(AssistantConfigResp {
        provider: state.search.llm_provider.as_str().to_owned(),
        provider_label: state.search.llm_provider.label().to_owned(),
        model: state.search.deepseek_model.clone(),
        server_key_configured,
        ai_enabled,
        online_server,
        allow_local_llm: state.search.allow_local_llm,
        supports_session_key: ai_enabled,
        supported_providers: LlmProvider::all_descriptors(),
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
    let online_server = resolve_online_server(&state, &headers);
    let server_key_configured = state.search.is_server_ai_configured();
    if online_server && !server_key_configured {
        return Err(ApiError(StoreError::Auth {
            status: 503,
            message: String::from(
                "Assistente de IA desativado neste servidor online porque nenhuma API de IA está configurada. Para usar a IA, execute a instalação local no macOS ou Linux.",
            ),
        }));
    }

    let prompt = body.prompt.trim().to_owned();
    if prompt.is_empty() {
        return Err(ApiError(StoreError::BadRequest(String::from(
            "Digite uma pergunta para consultar o assistente de IA.",
        ))));
    }
    if prompt.chars().count() > MAX_AI_PROMPT_CHARS {
        return Err(ApiError(StoreError::BadRequest(format!(
            "A pergunta deve ter no máximo {MAX_AI_PROMPT_CHARS} caracteres."
        ))));
    }

    let provider_hdr = header_str(&headers, "x-llm-provider");
    let session_key = header_str(&headers, "x-llm-api-key")
        .or_else(|| header_str(&headers, "x-deepseek-api-key"));
    let custom_base_url_hdr = header_str(&headers, "x-llm-base-url");
    let custom_model_hdr = header_str(&headers, "x-llm-model");

    let provider = if let Some(ref raw_p) = provider_hdr {
        LlmProvider::parse(raw_p).ok_or_else(|| {
            ApiError(StoreError::BadRequest(format!(
                "Provedor de IA desconhecido em x-llm-provider: '{raw_p}'."
            )))
        })?
    } else if let Some(ref raw_url) = custom_base_url_hdr {
        LlmProvider::infer_from_base_url(raw_url).unwrap_or(state.search.llm_provider)
    } else {
        state.search.llm_provider
    };

    let mut allow_local_for_request = state.search.allow_local_llm;
    if online_server
        && allow_local_for_request
        && (custom_base_url_hdr.is_some() || provider != state.search.llm_provider)
    {
        let nonce = header_str(&headers, "x-capiba-nonce");
        let base_for_sig = custom_base_url_hdr
            .as_deref()
            .unwrap_or_else(|| provider.default_base_url());
        let op_msg = format!(
            "capiba:assistant-local-llm:v1|{base_for_sig}|{}",
            nonce.as_deref().unwrap_or("")
        );
        let is_valid_operator = verify_operator_headers_async(
            &state,
            &headers,
            nonce.as_deref(),
            None,
            "assistant-local-llm",
            op_msg.as_bytes(),
        )
        .await?
        .is_some();
        if !is_valid_operator {
            allow_local_for_request = false;
        }
    }

    let validated_endpoint = if let Some(raw_custom) = custom_base_url_hdr {
        Some(validate_llm_base_url(&raw_custom, allow_local_for_request).await?)
    } else if provider != state.search.llm_provider {
        Some(validate_llm_base_url(provider.default_base_url(), allow_local_for_request).await?)
    } else {
        None
    };
    let base_url = validated_endpoint
        .as_ref()
        .map(|v| v.url.clone())
        .unwrap_or_else(|| state.search.deepseek_base_url.trim_end_matches('/').to_owned());

    let selected_model = if let Some(m) = custom_model_hdr {
        validate_llm_model(&m, provider.protocol())?
    } else if provider != state.search.llm_provider {
        provider.default_model().to_owned()
    } else {
        state.search.deepseek_model.clone()
    };

    // BYOK precedence: user key takes priority; fallback to server key requires citizen session!
    let api_key: Option<String> = if let Some(sk) = session_key {
        Some(sk)
    } else if provider.local_only() && allow_local_for_request && is_loopback_url(&base_url) {
        None
    } else if provider == state.search.llm_provider
        && let Some(srv) = state.search.deepseek_api_key.clone()
    {
        let token = extract_session_token(&headers);
        let _acc = require_citizen_async(&state, token.as_deref()).await?;
        Some(srv)
    } else {
        let label = provider.label();
        let hint = provider.env_var_hint();
        return Err(ApiError(StoreError::BadRequest(format!(
            "Chave da API {label} não configurada. Informe x-llm-api-key / x-deepseek-api-key (BYOK) ou configure {hint} no servidor."
        ))));
    };

    // 1. T1 Gate (ECA / LGPD): blocks PII and redirects individual child violation before calling LLM
    if let Err(violation) = sanitize_prompt_text(&prompt) {
        if violation.requires_official_redirect {
            let (answer, harness) = build_algedonic_redirect_report(&prompt, violation.reasons);
            return Ok(Json(AssistantAskResp {
                provider: String::from("capiba-algedonic-guard"),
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

    // 2. Plano B uni-mesh regional scope resolution (rejecting cross-mesh intersections!)
    let regional_scope = {
        let db = state.civic_sql_db()?;
        let req_mesh = body.mesh_id.clone();
        let req_region = body.region_id.clone();
        let req_tid = body.territory_id.clone();
        let req_mun = body.municipality_id.clone();
        tokio::task::spawn_blocking(move || {
            resolve_regional_harness_scope_db(
                &db,
                req_mesh.as_deref(),
                req_region.as_deref(),
                req_tid.as_deref(),
                req_mun.as_deref(),
            )
        })
        .await
        .map_err(|e| ApiError(StoreError::BadRequest(format!("Erro interno de tarefa: {e}"))))??
    };

    let effective_tid = regional_scope
        .as_ref()
        .map(|s| s.region_id.as_str())
        .or(body.territory_id.as_deref());
    let effective_mun_id = if regional_scope.is_some() {
        None
    } else {
        body.municipality_id.as_deref()
    };
    let effective_city = if regional_scope.is_some() {
        None
    } else {
        body.city_name.as_deref()
    };
    let effective_uf = if regional_scope.is_some() {
        None
    } else {
        body.uf.as_deref()
    };

    // 3. Grounding somente-leitura via porta OLTP (Filter I FDE + operador `step` -> Regime)
    let mut bundle = build_territory_evidence_bundle_with_params(
        state.oltp.as_ref(),
        effective_tid,
        effective_mun_id,
        effective_city,
        effective_uf,
        &state.policy_params.params.capital,
    )
    .await?;
    bundle.regional_scope = regional_scope.clone();

    if let Some(ref tid) = bundle.territory_id {
        let tid_owned = tid.clone();
        let prompt_owned = prompt.clone();
        let req_tid = regional_scope
            .as_ref()
            .map(|s| s.region_id.clone())
            .or_else(|| body.territory_id.clone());
        let req_tname = body.territory_name.clone();
        if let Ok(db) = state.civic_sql_db()
            && let Ok(Some((local_m, frost_m))) = tokio::task::spawn_blocking(move || {
                resolve_provisional_rollup_provenance_db(
                    &db,
                    &tid_owned,
                    &prompt_owned,
                    req_tid.as_deref(),
                    req_tname.as_deref(),
                )
            })
            .await
        {
            stamp_provisional_rollup_provenance(&mut bundle, &local_m, frost_m.as_deref());
        }
    }

    enrich_bundle_with_vector_lakehouse(
        &mut bundle,
        &prompt,
        &state.lakehouse.vector,
        state.embedder.as_ref(),
    )
    .await;

    let lk_root = state.lakehouse.root_dir().to_path_buf();
    if let Ok(Ok(Some(gold_diag))) =
        tokio::task::spawn_blocking(move || load_gold_diagnostics_report(&lk_root)).await
    {
        enrich_bundle_with_gold_diagnostics(&mut bundle, &gold_diag);
    }
    if let Some(ref tid) = bundle.territory_id.clone()
        && let Ok(traj) = state
            .lakehouse
            .iceberg
            .load_territory_trajectory(tid, 2000, 2100)
            .await
        && let Some(last) = traj.points.last()
    {
        enrich_bundle_with_perimeter_theta(
            &mut bundle,
            last.theta_basin_ppm,
            last.theta_basin_source.as_deref(),
        );
    }

    let system_prompt = build_stochological_system_prompt(
        &bundle,
        body.city_name.as_deref(),
        body.uf.as_deref(),
        body.territory_name.as_deref(),
        body.signal_term.as_deref(),
    );

    match invoke_llm(&LlmCallRequest {
        provider,
        base_url,
        model: selected_model,
        api_key,
        system_prompt,
        user_prompt: prompt.clone(),
        validated_endpoint,
    })
    .await
    {
        Ok(llm_resp) => {
            // 3. Post-generation verification + acceptance predicate (`accept`) + SHA-256 receipt
            let (answer, harness) =
                verify_llm_output(&prompt, &llm_resp.content, llm_resp.elapsed_ms, &bundle);

            Ok(Json(AssistantAskResp {
                provider: provider.as_str().to_owned(),
                model: llm_resp.model,
                answer,
                prompt_tokens: llm_resp.prompt_tokens,
                completion_tokens: llm_resp.completion_tokens,
                total_tokens: llm_resp.total_tokens,
                harness,
            }))
        }
        Err(_err) => {
            tracing::warn!(
                provider = %provider.as_str(),
                "invoke_llm indisponível; degradando para fallback determinístico"
            );
            // DEC-067: external failure degrades deterministically to verified bundle without silencing or leaking raw error
            let (answer, harness) = build_deterministic_fallback_report(
                &prompt,
                &bundle,
                "Provedor LLM externo indisponível; resposta gerada deterministicamente a partir do arquivo oficial verificado.",
            );
            Ok(Json(AssistantAskResp {
                provider: String::from("capiba-deterministic-fallback"),
                model: String::from("stochology-bundle-only"),
                answer,
                prompt_tokens: None,
                completion_tokens: None,
                total_tokens: None,
                harness,
            }))
        }
    }
}
