#![forbid(unsafe_code)]

//! Adaptadores unificados para APIs de IA compatíveis com o Capiba:
//! - Protocolo OpenAI Chat Completions (`deepseek`, `openai`, `openrouter`, `groq`, `mistral`, `xai`, `ollama`, `lmstudio`, `openai_compatible`)
//! - Protocolo Anthropic Messages (`anthropic` / Claude)
//! - Protocolo Google Gemini REST (`gemini` / `generateContent`)

use std::time::{Duration, Instant};

use capiba_store::error::{StoreError, StoreResult};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::security::ValidatedLlmEndpoint;

/// Lê resposta HTTP JSON em streaming com teto estrito de bytes (`max_bytes`) antes de desserializar.
pub(crate) async fn read_json_response_capped(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Value, String> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(format!("payload exceeded {max_bytes} bytes limit ({len} bytes)"));
    }
    let cap_hint = resp
        .content_length()
        .and_then(|l| usize::try_from(l).ok())
        .unwrap_or(0)
        .min(max_bytes);
    let mut buf = Vec::with_capacity(cap_hint);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("chunk read error: {e}"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!("payload exceeded {max_bytes} bytes limit"));
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&buf).map_err(|e| format!("json parse error: {e}"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmProtocol {
    OpenAiChat,
    AnthropicMessages,
    GeminiGenerateContent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmProvider {
    DeepSeek,
    OpenAi,
    Anthropic,
    Gemini,
    OpenRouter,
    Groq,
    Mistral,
    Xai,
    Ollama,
    LmStudio,
    OpenAiCompatible,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProviderDescriptor {
    pub id: &'static str,
    pub label: &'static str,
    pub protocol: LlmProtocol,
    pub default_base_url: &'static str,
    pub default_model: &'static str,
    pub requires_api_key: bool,
    pub local_only: bool,
    pub env_var_hint: &'static str,
}

impl LlmProvider {
    pub const ALL: [Self; 11] = [
        Self::DeepSeek,
        Self::OpenAi,
        Self::Anthropic,
        Self::Gemini,
        Self::OpenRouter,
        Self::Groq,
        Self::Mistral,
        Self::Xai,
        Self::Ollama,
        Self::LmStudio,
        Self::OpenAiCompatible,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeepSeek => "deepseek",
            Self::OpenAi => "openai",
            Self::Anthropic => "anthropic",
            Self::Gemini => "gemini",
            Self::OpenRouter => "openrouter",
            Self::Groq => "groq",
            Self::Mistral => "mistral",
            Self::Xai => "xai",
            Self::Ollama => "ollama",
            Self::LmStudio => "lmstudio",
            Self::OpenAiCompatible => "openai_compatible",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::DeepSeek => "DeepSeek",
            Self::OpenAi => "OpenAI",
            Self::Anthropic => "Anthropic Claude",
            Self::Gemini => "Google Gemini",
            Self::OpenRouter => "OpenRouter",
            Self::Groq => "Groq",
            Self::Mistral => "Mistral",
            Self::Xai => "xAI (Grok)",
            Self::Ollama => "Ollama (Local)",
            Self::LmStudio => "LM Studio (Local)",
            Self::OpenAiCompatible => "OpenAI-Compatível",
        }
    }

    pub const fn protocol(self) -> LlmProtocol {
        match self {
            Self::Anthropic => LlmProtocol::AnthropicMessages,
            Self::Gemini => LlmProtocol::GeminiGenerateContent,
            Self::DeepSeek
            | Self::OpenAi
            | Self::OpenRouter
            | Self::Groq
            | Self::Mistral
            | Self::Xai
            | Self::Ollama
            | Self::LmStudio
            | Self::OpenAiCompatible => LlmProtocol::OpenAiChat,
        }
    }

    pub const fn default_base_url(self) -> &'static str {
        match self {
            Self::DeepSeek => "https://api.deepseek.com",
            Self::OpenAi => "https://api.openai.com/v1",
            Self::Anthropic => "https://api.anthropic.com/v1",
            Self::Gemini => "https://generativelanguage.googleapis.com/v1beta",
            Self::OpenRouter => "https://openrouter.ai/api/v1",
            Self::Groq => "https://api.groq.com/openai/v1",
            Self::Mistral => "https://api.mistral.ai/v1",
            Self::Xai => "https://api.x.ai/v1",
            Self::Ollama => "http://127.0.0.1:11434/v1",
            Self::LmStudio => "http://127.0.0.1:1234/v1",
            Self::OpenAiCompatible => "https://api.openai.com/v1",
        }
    }

    pub const fn default_model(self) -> &'static str {
        match self {
            Self::DeepSeek => "deepseek-chat",
            Self::OpenAi => "gpt-4o-mini",
            Self::Anthropic => "claude-sonnet-4-5",
            Self::Gemini => "gemini-2.5-flash",
            Self::OpenRouter => "openai/gpt-4o-mini",
            Self::Groq => "llama-3.3-70b-versatile",
            Self::Mistral => "mistral-small-latest",
            Self::Xai => "grok-2-latest",
            Self::Ollama => "llama3.2",
            Self::LmStudio => "local-model",
            Self::OpenAiCompatible => "gpt-4o-mini",
        }
    }

    pub const fn local_only(self) -> bool {
        matches!(self, Self::Ollama | Self::LmStudio)
    }

    pub const fn requires_api_key(self) -> bool {
        !self.local_only()
    }

    pub const fn env_var_hint(self) -> &'static str {
        match self {
            Self::DeepSeek => "DEEPSEEK_API_KEY",
            Self::OpenAi => "OPENAI_API_KEY",
            Self::Anthropic => "ANTHROPIC_API_KEY",
            Self::Gemini => "GEMINI_API_KEY",
            Self::OpenRouter => "OPENROUTER_API_KEY",
            Self::Groq => "GROQ_API_KEY",
            Self::Mistral => "MISTRAL_API_KEY",
            Self::Xai => "XAI_API_KEY",
            Self::Ollama | Self::LmStudio => "CAPIBA_ALLOW_LOCAL_LLM=true",
            Self::OpenAiCompatible => "CAPIBA_LLM_API_KEY",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "deepseek" => Some(Self::DeepSeek),
            "openai" => Some(Self::OpenAi),
            "anthropic" | "claude" => Some(Self::Anthropic),
            "gemini" | "google" | "google_gemini" | "google-gemini" => Some(Self::Gemini),
            "openrouter" | "open_router" => Some(Self::OpenRouter),
            "groq" => Some(Self::Groq),
            "mistral" => Some(Self::Mistral),
            "xai" | "grok" => Some(Self::Xai),
            "ollama" => Some(Self::Ollama),
            "lmstudio" | "lm-studio" | "lm_studio" => Some(Self::LmStudio),
            "openai_compatible" | "openai-compatible" | "custom" => Some(Self::OpenAiCompatible),
            _ => None,
        }
    }

    pub fn infer_from_base_url(base_url: &str) -> Option<Self> {
        let host_port = extract_host(base_url).to_ascii_lowercase();
        let host = host_port.split(':').next().unwrap_or("");
        if host.contains("anthropic.com") {
            Some(Self::Anthropic)
        } else if host.contains("generativelanguage.googleapis.com")
            || host.contains("aiplatform.googleapis.com")
        {
            Some(Self::Gemini)
        } else if host.contains("deepseek.com") {
            Some(Self::DeepSeek)
        } else if host.contains("openai.com") {
            Some(Self::OpenAi)
        } else if host.contains("openrouter.ai") {
            Some(Self::OpenRouter)
        } else if host.contains("groq.com") {
            Some(Self::Groq)
        } else if host.contains("mistral.ai") {
            Some(Self::Mistral)
        } else if host.contains("x.ai") {
            Some(Self::Xai)
        } else if is_loopback_url(base_url) && host_port.ends_with(":11434") {
            Some(Self::Ollama)
        } else if is_loopback_url(base_url) && host_port.ends_with(":1234") {
            Some(Self::LmStudio)
        } else {
            None
        }
    }

    pub const fn descriptor(self) -> ProviderDescriptor {
        ProviderDescriptor {
            id: self.as_str(),
            label: self.label(),
            protocol: self.protocol(),
            default_base_url: self.default_base_url(),
            default_model: self.default_model(),
            requires_api_key: self.requires_api_key(),
            local_only: self.local_only(),
            env_var_hint: self.env_var_hint(),
        }
    }

    pub fn all_descriptors() -> Vec<ProviderDescriptor> {
        Self::ALL.iter().map(|p| p.descriptor()).collect()
    }
}

pub fn extract_host(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed)
        .split('/')
        .next()
        .unwrap_or("")
        .to_owned()
}

pub fn is_loopback_url(raw_url: &str) -> bool {
    let host_port = extract_host(raw_url).to_ascii_lowercase();
    let host = if host_port.starts_with('[') {
        host_port
            .split(']')
            .next()
            .unwrap_or("")
            .trim_start_matches('[')
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    matches!(host, "127.0.0.1" | "localhost" | "::1") || host.ends_with(".localhost")
}

pub fn validate_llm_model(raw: &str, protocol: LlmProtocol) -> StoreResult<String> {
    let m = raw.trim();
    if m.is_empty()
        || m.chars().count() > 128
        || m.chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '\\' | '?' | '#'))
        || m.contains("..")
        || (protocol == LlmProtocol::GeminiGenerateContent && m.contains('/'))
    {
        return Err(StoreError::BadRequest(String::from("x-llm-model inválido.")));
    }
    Ok(m.to_owned())
}

pub struct LlmCallRequest {
    pub provider: LlmProvider,
    pub base_url: String,
    pub model: String,
    pub api_key: Option<String>,
    pub system_prompt: String,
    pub user_prompt: String,
    pub validated_endpoint: Option<ValidatedLlmEndpoint>,
}

pub struct LlmCallResponse {
    pub model: String,
    pub content: String,
    pub prompt_tokens: Option<u64>,
    pub completion_tokens: Option<u64>,
    pub total_tokens: Option<u64>,
    pub elapsed_ms: i64,
}

fn build_llm_http_client(
    timeout_secs: u64,
    target_url: &str,
    validated_endpoint: Option<&ValidatedLlmEndpoint>,
) -> StoreResult<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent("CapibaCivicTech/0.2 (https://github.com/0b3st4f3r4/capiba)");
    let points_to_loopback = is_loopback_url(target_url)
        || validated_endpoint
            .is_some_and(|ep| ep.resolved_addrs.iter().any(|sa| sa.ip().is_loopback()));
    if points_to_loopback {
        builder = builder.no_proxy();
    }
    if let Some(ep) = validated_endpoint
        && !ep.host.is_empty()
        && !ep.resolved_addrs.is_empty()
    {
        builder = builder.resolve_to_addrs(&ep.host, &ep.resolved_addrs);
    }
    builder.build().map_err(|e| {
        StoreError::BadRequest(format!("Falha ao inicializar cliente HTTP para LLM: {e}"))
    })
}

fn is_openai_reasoning_model(provider: LlmProvider, model: &str) -> bool {
    if provider != LlmProvider::OpenAi {
        return false;
    }
    let m = model.trim().to_ascii_lowercase();
    m == "o1"
        || m.starts_with("o1-")
        || m == "o3"
        || m.starts_with("o3-")
        || m == "o4"
        || m.starts_with("o4-")
        || m == "gpt-5"
        || m.starts_with("gpt-5-")
}

fn build_openai_endpoint(base_url: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    if trimmed.ends_with("/chat/completions") {
        trimmed.to_owned()
    } else {
        format!("{trimmed}/chat/completions")
    }
}

fn build_anthropic_endpoint(base_url: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    if trimmed.ends_with("/messages") {
        trimmed.to_owned()
    } else if trimmed.ends_with("/v1") {
        format!("{trimmed}/messages")
    } else {
        format!("{trimmed}/v1/messages")
    }
}

fn build_gemini_endpoint(base_url: &str, model: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    if trimmed.ends_with(":generateContent") {
        trimmed.to_owned()
    } else {
        format!("{trimmed}/models/{model}:generateContent")
    }
}

fn extract_openai_text(raw_json: &Value) -> Option<String> {
    let msg = raw_json
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|c| c.get("message"))?;

    let content = msg.get("content")?;
    if let Some(s) = content.as_str() {
        let trimmed = s.trim();
        return (!trimmed.is_empty()).then(|| trimmed.to_owned());
    }
    if let Some(parts) = content.as_array() {
        let joined: Vec<&str> = parts
            .iter()
            .filter_map(|part| {
                let is_text = part
                    .get("type")
                    .and_then(Value::as_str)
                    .is_none_or(|t| t == "text");
                if is_text {
                    part.get("text")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                } else {
                    None
                }
            })
            .collect();
        if !joined.is_empty() {
            return Some(joined.join("\n"));
        }
    }
    None
}

fn extract_anthropic_text(raw_json: &Value) -> Option<String> {
    let blocks = raw_json.get("content").and_then(Value::as_array)?;
    let texts: Vec<&str> = blocks
        .iter()
        .filter_map(|b| {
            let kind = b.get("type").and_then(Value::as_str).unwrap_or("");
            if kind == "text" {
                b.get("text")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            } else {
                None
            }
        })
        .collect();
    if texts.is_empty() {
        None
    } else {
        Some(texts.join("\n"))
    }
}

fn extract_gemini_text(raw_json: &Value) -> Option<String> {
    let parts = raw_json
        .get("candidates")
        .and_then(Value::as_array)
        .and_then(|c| c.first())
        .and_then(|c| c.get("content"))
        .and_then(|c| c.get("parts"))
        .and_then(Value::as_array)?;

    let regular: Vec<&str> = parts
        .iter()
        .filter_map(|p| {
            let is_thought = p.get("thought").and_then(Value::as_bool).unwrap_or(false);
            if is_thought {
                None
            } else {
                p.get("text")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            }
        })
        .collect();
    if !regular.is_empty() {
        return Some(regular.join("\n"));
    }

    let fallback: Vec<&str> = parts
        .iter()
        .filter_map(|p| {
            p.get("text")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .collect();
    if fallback.is_empty() {
        None
    } else {
        Some(fallback.join("\n"))
    }
}

fn map_upstream_status(provider: LlmProvider, status: u16) -> StoreError {
    let label = provider.label();
    if status == 401 || status == 403 {
        StoreError::Auth {
            status: 401,
            message: format!("Chave da API {label} inválida ou sem permissão (401/403)."),
        }
    } else if status == 429 {
        StoreError::Auth {
            status: 429,
            message: format!(
                "Limite de requisições da API {label} atingido (429). Tente novamente em instantes."
            ),
        }
    } else {
        StoreError::BadRequest(format!("API {label} retornou status HTTP {status}."))
    }
}

pub async fn invoke_llm(req: &LlmCallRequest) -> StoreResult<LlmCallResponse> {
    let protocol = req.provider.protocol();
    let endpoint = match protocol {
        LlmProtocol::OpenAiChat => build_openai_endpoint(&req.base_url),
        LlmProtocol::AnthropicMessages => build_anthropic_endpoint(&req.base_url),
        LlmProtocol::GeminiGenerateContent => build_gemini_endpoint(&req.base_url, &req.model),
    };

    let client = build_llm_http_client(30, &endpoint, req.validated_endpoint.as_ref())?;
    let key_opt = req
        .api_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let request_builder = match protocol {
        LlmProtocol::OpenAiChat => {
            let mut payload = json!({
                "model": req.model,
                "messages": [
                    { "role": "system", "content": req.system_prompt },
                    { "role": "user", "content": req.user_prompt }
                ],
                "stream": false
            });
            if is_openai_reasoning_model(req.provider, &req.model) {
                payload["max_completion_tokens"] = json!(900);
            } else {
                payload["temperature"] = json!(0.3);
                payload["max_tokens"] = json!(900);
            }
            let mut rb = client.post(&endpoint).json(&payload);
            if let Some(k) = key_opt {
                rb = rb.bearer_auth(k);
            }
            if req.provider == LlmProvider::OpenRouter {
                rb = rb
                    .header("HTTP-Referer", "https://github.com/0b3st4f3r4/capiba")
                    .header("X-Title", "Capiba");
            }
            rb
        }
        LlmProtocol::AnthropicMessages => {
            let key = key_opt.ok_or_else(|| {
                StoreError::BadRequest(String::from(
                    "Chave da API Anthropic Claude não informada.",
                ))
            })?;
            let payload = json!({
                "model": req.model,
                "max_tokens": 900,
                "temperature": 0.3,
                "system": req.system_prompt,
                "messages": [
                    { "role": "user", "content": req.user_prompt }
                ]
            });
            client
                .post(&endpoint)
                .header("x-api-key", key)
                .header("anthropic-version", "2023-06-01")
                .json(&payload)
        }
        LlmProtocol::GeminiGenerateContent => {
            let key = key_opt.ok_or_else(|| {
                StoreError::BadRequest(String::from("Chave da API Google Gemini não informada."))
            })?;
            let payload = json!({
                "system_instruction": {
                    "parts": [{ "text": req.system_prompt }]
                },
                "contents": [
                    {
                        "role": "user",
                        "parts": [{ "text": req.user_prompt }]
                    }
                ],
                "generationConfig": {
                    "temperature": 0.3,
                    "maxOutputTokens": 900
                }
            });
            client
                .post(&endpoint)
                .header("x-goog-api-key", key)
                .json(&payload)
        }
    };

    let label = req.provider.label();
    let started = Instant::now();
    let resp = request_builder.send().await.map_err(|_| {
        StoreError::BadRequest(format!(
            "Não foi possível conectar à API {label} no momento."
        ))
    })?;

    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(map_upstream_status(req.provider, status));
    }

    let raw_json: Value = read_json_response_capped(resp, 512 * 1024)
        .await
        .map_err(|_| {
            StoreError::BadRequest(format!("Resposta inválida ou excedida da API {label}."))
        })?;
    let elapsed_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);

    let content = match protocol {
        LlmProtocol::OpenAiChat => extract_openai_text(&raw_json),
        LlmProtocol::AnthropicMessages => extract_anthropic_text(&raw_json),
        LlmProtocol::GeminiGenerateContent => extract_gemini_text(&raw_json),
    }
    .ok_or_else(|| {
        StoreError::BadRequest(format!("A API {label} não retornou conteúdo de resposta."))
    })?;

    let model = raw_json
        .get("model")
        .or_else(|| raw_json.get("modelVersion"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| req.model.clone());

    let (prompt_tokens, completion_tokens, total_tokens) = match protocol {
        LlmProtocol::OpenAiChat => {
            let usage = raw_json.get("usage");
            (
                usage.and_then(|u| u.get("prompt_tokens")).and_then(Value::as_u64),
                usage
                    .and_then(|u| u.get("completion_tokens"))
                    .and_then(Value::as_u64),
                usage.and_then(|u| u.get("total_tokens")).and_then(Value::as_u64),
            )
        }
        LlmProtocol::AnthropicMessages => {
            let usage = raw_json.get("usage");
            let inp = usage.and_then(|u| u.get("input_tokens")).and_then(Value::as_u64);
            let out = usage.and_then(|u| u.get("output_tokens")).and_then(Value::as_u64);
            let tot = match (inp, out) {
                (Some(i), Some(o)) => Some(i.saturating_add(o)),
                _ => None,
            };
            (inp, out, tot)
        }
        LlmProtocol::GeminiGenerateContent => {
            let usage = raw_json.get("usageMetadata");
            let inp = usage
                .and_then(|u| u.get("promptTokenCount"))
                .and_then(Value::as_u64);
            let out = usage
                .and_then(|u| u.get("candidatesTokenCount"))
                .and_then(Value::as_u64);
            let tot = usage
                .and_then(|u| u.get("totalTokenCount"))
                .and_then(Value::as_u64)
                .or_else(|| match (inp, out) {
                    (Some(i), Some(o)) => Some(i.saturating_add(o)),
                    _ => None,
                });
            (inp, out, tot)
        }
    };

    Ok(LlmCallResponse {
        model,
        content,
        prompt_tokens,
        completion_tokens,
        total_tokens,
        elapsed_ms,
    })
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use axum::extract::State;
    use axum::routing::post;
    use axum::{Json, Router};
    use serde_json::{Value, json};

    use super::{LlmCallRequest, LlmProvider, invoke_llm};
    use crate::security::ValidatedLlmEndpoint;

    #[tokio::test]
    async fn invoke_llm_pins_validated_dns_addrs_via_resolve_to_addrs() {
        let router = Router::new()
            .route(
                "/v1/chat/completions",
                post(|State(expected): State<String>, Json(body): Json<Value>| async move {
                    let model = body["model"].as_str().unwrap_or("m").to_owned();
                    Json(json!({
                        "model": model,
                        "choices": [{ "message": { "role": "assistant", "content": format!("pinned:{expected}") } }]
                    }))
                }),
            )
            .with_state(String::from("ok"));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr: SocketAddr = listener.local_addr().expect("addr");
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let fake_host = "pinned-ssrf-test.invalid";
        let base_url = format!("http://{fake_host}:{}/v1", addr.port());
        let resp = invoke_llm(&LlmCallRequest {
            provider: LlmProvider::OpenAiCompatible,
            base_url: base_url.clone(),
            model: String::from("test-model"),
            api_key: Some(String::from("sk-test")),
            system_prompt: String::from("sys"),
            user_prompt: String::from("ping"),
            validated_endpoint: Some(ValidatedLlmEndpoint {
                url: base_url,
                host: String::from(fake_host),
                resolved_addrs: vec![addr],
            }),
        })
        .await
        .expect("pinned invoke_llm should connect directly to resolved_addrs without DNS");

        assert_eq!(resp.content, "pinned:ok");
        handle.abort();
    }
}
