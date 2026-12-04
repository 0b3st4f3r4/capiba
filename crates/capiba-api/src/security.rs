#![forbid(unsafe_code)]

//! Hardening HTTP da API Capiba: cabeçalhos de segurança (CSP, HSTS, Permissions-Policy)
//! e rate-limiting leve em memória por IP + categoria (`read` vs `write`).

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::header::{HeaderName, HeaderValue};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use capiba_store::env_file::EnvSource;
use serde_json::json;

pub const CSP_POLICY: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'";
pub const PERMISSIONS_POLICY: &str = "camera=(), microphone=(), payment=(), geolocation=(self)";
pub const HSTS_VALUE: &str = "max-age=31536000; includeSubDomains";

const WINDOW_SECS: u64 = 60;
const MAX_TRACKED_KEYS: usize = 2048;

#[derive(Clone, Debug)]
pub struct SecurityConfig {
    pub hsts_enabled: bool,
    pub trust_proxy: bool,
    pub rate_limit_write_per_min: u32,
    pub rate_limit_read_per_min: u32,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            hsts_enabled: false,
            trust_proxy: false,
            rate_limit_write_per_min: 60,
            rate_limit_read_per_min: 600,
        }
    }
}

impl SecurityConfig {
    pub fn from_env_source(env: &EnvSource) -> Self {
        Self {
            hsts_enabled: env.get_bool("CAPIBA_HSTS_ENABLED", false),
            trust_proxy: env.get_bool("CAPIBA_TRUST_PROXY", false),
            rate_limit_write_per_min: env.get_u32("CAPIBA_RATE_LIMIT_WRITE_PER_MIN", 60),
            rate_limit_read_per_min: env.get_u32("CAPIBA_RATE_LIMIT_READ_PER_MIN", 600),
        }
    }

    pub fn from_env() -> Self {
        Self::from_env_source(&EnvSource::load_default())
    }
}

type RateBuckets = HashMap<(String, &'static str), VecDeque<Instant>>;

#[derive(Clone)]
pub struct RateLimiter {
    config: SecurityConfig,
    buckets: Arc<Mutex<RateBuckets>>,
}

impl RateLimiter {
    pub fn new(config: SecurityConfig) -> Self {
        Self {
            config,
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn limit_for(&self, category: &str) -> u32 {
        if category == "read" {
            self.config.rate_limit_read_per_min
        } else {
            self.config.rate_limit_write_per_min
        }
    }

    /// Registra uma requisição e retorna `Ok(())` se permitida ou `Err(retry_after_secs)`.
    pub fn check_and_record(&self, client_key: &str, category: &'static str) -> Result<(), u64> {
        let limit = self.limit_for(category);
        if limit == 0 {
            return Ok(());
        }

        let now = Instant::now();
        let window = Duration::from_secs(WINDOW_SECS);
        let Ok(mut map) = self.buckets.lock() else {
            return Ok(());
        };

        if map.len() > MAX_TRACKED_KEYS {
            map.retain(|_, q| {
                while let Some(&front) = q.front() {
                    if now.duration_since(front) >= window {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });
        }

        let entry = map
            .entry((client_key.to_owned(), category))
            .or_default();

        while let Some(&front) = entry.front() {
            if now.duration_since(front) >= window {
                entry.pop_front();
            } else {
                break;
            }
        }

        if entry.len() >= limit as usize {
            let retry_after = entry
                .front()
                .map(|oldest| {
                    let elapsed = now.duration_since(*oldest);
                    window.saturating_sub(elapsed).as_secs().max(1)
                })
                .unwrap_or(1);
            return Err(retry_after);
        }

        entry.push_back(now);
        Ok(())
    }

    fn extract_client_ip(&self, req: &Request) -> String {
        if self.config.trust_proxy
            && let Some(xff) = req
                .headers()
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
            && let Some(first) = xff.split(',').next().map(str::trim)
            && !first.is_empty()
        {
            return first.to_owned();
        }
        if let Some(ConnectInfo(addr)) = req.extensions().get::<ConnectInfo<SocketAddr>>() {
            return addr.ip().to_string();
        }
        String::from("local")
    }
}

pub async fn rate_limit_middleware(
    State(limiter): State<RateLimiter>,
    req: Request,
    next: Next,
) -> Response {
    let category: &'static str = match *req.method() {
        Method::GET | Method::HEAD | Method::OPTIONS => "read",
        _ => "write",
    };
    let client_ip = limiter.extract_client_ip(&req);

    if let Err(retry_after) = limiter.check_and_record(&client_ip, category) {
        let mut resp = (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "detail": "Limite de requisições excedido. Tente novamente em instantes.",
                "category": category,
                "retry_after_seconds": retry_after,
            })),
        )
            .into_response();
        if let Ok(hv) = HeaderValue::from_str(&retry_after.to_string()) {
            resp.headers_mut().insert(HeaderName::from_static("retry-after"), hv);
        }
        return resp;
    }

    next.run(req).await
}

fn is_app_shell_path(path: &str) -> bool {
    if path.starts_with("/api/") || path.starts_with("/static-data/") {
        return false;
    }
    matches!(path, "/" | "/sw.js" | "/index.html" | "/manifest.webmanifest")
        || path.ends_with(".html")
        || path.ends_with(".css")
        || path.ends_with(".js")
        || path.ends_with(".svg")
        || path.ends_with(".png")
        || path.ends_with(".webp")
}

pub async fn security_headers_middleware(
    State(cfg): State<SecurityConfig>,
    req: Request,
    next: Next,
) -> Response {
    let revalidate_app_shell = is_app_shell_path(req.uri().path());
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();

    if revalidate_app_shell && !headers.contains_key(axum::http::header::CACHE_CONTROL) {
        headers.insert(
            axum::http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-cache"),
        );
    }

    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(CSP_POLICY),
    );
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static(PERMISSIONS_POLICY),
    );

    if cfg.hsts_enabled {
        headers.insert(
            HeaderName::from_static("strict-transport-security"),
            HeaderValue::from_static(HSTS_VALUE),
        );
    }

    resp
}
