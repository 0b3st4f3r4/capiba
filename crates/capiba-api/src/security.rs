#![forbid(unsafe_code)]

//! Capiba API HTTP hardening: security headers (CSP, HSTS, Permissions-Policy)
//! and lightweight in-memory rate-limiting per IP + category (`read` vs `write`).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::HeaderMap;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, HeaderName, HeaderValue};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use capiba_core::sha256::sha256_hex;
use capiba_store::auth_repo::{
    TerritorialEligibilityPass, current_epoch_day,
    verify_territorial_eligibility_pass_against_trusted,
};
#[cfg(feature = "sqlite")]
use capiba_store::db::Connection;
use capiba_store::env_file::EnvSource;
use capiba_store::error::{StoreError, StoreResult};
#[cfg(feature = "sqlite")]
use capiba_store::pqc::consume_capability;
#[cfg(feature = "sqlite")]
use capiba_store::pqc::{HybridKeypair, HybridPublicKeyInfo};
use capiba_store::pqc::verify_ed25519_strict_hex;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use reqwest::Url;
use serde_json::json;
use tower_http::cors::{AllowOrigin, CorsLayer};

#[cfg(feature = "sqlite")]
use crate::state::require_citizen_sync;
use crate::state::{
    AppState, DEFAULT_DEV_IDENTITY_PEPPER, DEFAULT_DEV_SALT, DEFAULT_DEV_SIGNING_SEED, NodeRole,
    extract_session_token, require_citizen_async,
};

pub const CSP_POLICY: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'";
pub const PERMISSIONS_POLICY: &str = "camera=(), microphone=(), payment=(), geolocation=(self)";
pub const HSTS_VALUE: &str = "max-age=31536000; includeSubDomains";

pub const DEFAULT_ALLOWED_ORIGINS: [&str; 4] = [
    "http://127.0.0.1:8080",
    "http://localhost:8080",
    "https://capiba.org",
    "https://www.capiba.org",
];

pub const DEFAULT_TRUSTED_PROXIES: [&str; 2] = ["127.0.0.0/8", "::1/128"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpCidr {
    pub addr: IpAddr,
    pub prefix_len: u8,
}

impl IpCidr {
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some((ip_s, pfx_s)) = trimmed.split_once('/') {
            let addr = ip_s.trim().parse::<IpAddr>().ok()?;
            let prefix_len = pfx_s.trim().parse::<u8>().ok()?;
            let max_bits = match addr {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            (prefix_len <= max_bits).then_some(Self { addr, prefix_len })
        } else {
            let addr = trimmed.parse::<IpAddr>().ok()?;
            let prefix_len = match addr {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            Some(Self { addr, prefix_len })
        }
    }

    fn v4_contains(net: Ipv4Addr, prefix_len: u8, ip: Ipv4Addr) -> bool {
        let shift = 32_u8.saturating_sub(prefix_len);
        let mask = if shift >= 32 { 0u32 } else { u32::MAX << shift };
        (u32::from(net) & mask) == (u32::from(ip) & mask)
    }

    fn v6_contains(net: Ipv6Addr, prefix_len: u8, ip: Ipv6Addr) -> bool {
        let shift = 128_u8.saturating_sub(prefix_len);
        let mask = if shift >= 128 { 0u128 } else { u128::MAX << shift };
        (u128::from(net) & mask) == (u128::from(ip) & mask)
    }

    pub fn contains(&self, candidate: IpAddr) -> bool {
        match (self.addr, candidate) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => Self::v4_contains(net, self.prefix_len, ip),
            (IpAddr::V4(net), IpAddr::V6(ip)) => ip
                .to_ipv4_mapped()
                .is_some_and(|v4| Self::v4_contains(net, self.prefix_len, v4)),
            (IpAddr::V6(net), IpAddr::V6(ip)) => Self::v6_contains(net, self.prefix_len, ip),
            (IpAddr::V6(net), IpAddr::V4(ip)) => {
                net.to_ipv4_mapped().is_some()
                    && Self::v6_contains(net, self.prefix_len, ip.to_ipv6_mapped())
            }
        }
    }
}

/// Optional peer IP extracted from Axum [`ConnectInfo<SocketAddr>`] when present.
///
/// Yields `None` for in-process `oneshot` test requests that do not attach `ConnectInfo`.
#[derive(Debug, Clone, Copy)]
pub struct OptionalPeerIp(pub Option<IpAddr>);

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for OptionalPeerIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        let ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| addr.ip());
        Ok(Self(ip))
    }
}

const WINDOW_SECS: u64 = 60;
const MAX_TRACKED_KEYS: usize = 2048;

#[derive(Clone, Debug)]
pub struct SecurityConfig {
    pub hsts_enabled: bool,
    pub trust_proxy: bool,
    pub trusted_proxies: Vec<IpCidr>,
    pub rate_limit_write_per_min: u32,
    pub rate_limit_read_per_min: u32,
    pub rate_limit_static_per_min: u32,
    pub rate_limit_federation_per_min: u32,
    pub rate_limit_assistant_per_min: u32,
    pub rate_limit_web_search_per_min: u32,
    pub request_timeout_secs: u64,
    pub allowed_origins: Vec<String>,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            hsts_enabled: false,
            trust_proxy: false,
            trusted_proxies: DEFAULT_TRUSTED_PROXIES
                .iter()
                .filter_map(|s| IpCidr::parse(s))
                .collect(),
            rate_limit_write_per_min: 60,
            rate_limit_read_per_min: 600,
            rate_limit_static_per_min: 2400,
            rate_limit_federation_per_min: 600,
            rate_limit_assistant_per_min: 12,
            rate_limit_web_search_per_min: 30,
            request_timeout_secs: 60,
            allowed_origins: DEFAULT_ALLOWED_ORIGINS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        }
    }
}

impl SecurityConfig {
    pub fn is_trusted_proxy(&self, ip: IpAddr) -> bool {
        self.trusted_proxies.iter().any(|cidr| cidr.contains(ip))
    }

    pub fn from_env_source(env: &EnvSource) -> Self {
        let allowed_origins: Vec<String> = env
            .get("CAPIBA_ALLOWED_ORIGINS")
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| {
                DEFAULT_ALLOWED_ORIGINS
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect()
            });
        let trusted_proxies: Vec<IpCidr> = env
            .get("CAPIBA_TRUSTED_PROXIES")
            .map(|raw| {
                raw.split(',')
                    .filter_map(IpCidr::parse)
                    .collect::<Vec<_>>()
            })
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| {
                DEFAULT_TRUSTED_PROXIES
                    .iter()
                    .filter_map(|s| IpCidr::parse(s))
                    .collect()
            });
        Self {
            hsts_enabled: env.get_bool("CAPIBA_HSTS_ENABLED", false),
            trust_proxy: env.get_bool("CAPIBA_TRUST_PROXY", false),
            trusted_proxies,
            rate_limit_write_per_min: env.get_u32("CAPIBA_RATE_LIMIT_WRITE_PER_MIN", 60),
            rate_limit_read_per_min: env.get_u32("CAPIBA_RATE_LIMIT_READ_PER_MIN", 600),
            rate_limit_static_per_min: env.get_u32("CAPIBA_RATE_LIMIT_STATIC_PER_MIN", 2400),
            rate_limit_federation_per_min: env.get_u32("CAPIBA_RATE_LIMIT_FEDERATION_PER_MIN", 600),
            rate_limit_assistant_per_min: env.get_u32("CAPIBA_RATE_LIMIT_ASSISTANT_PER_MIN", 12),
            rate_limit_web_search_per_min: env.get_u32("CAPIBA_RATE_LIMIT_WEB_SEARCH_PER_MIN", 30),
            request_timeout_secs: env.get_u64("CAPIBA_REQUEST_TIMEOUT_SECS", 60).clamp(5, 300),
            allowed_origins,
        }
    }

    pub fn from_env() -> Self {
        Self::from_env_source(&EnvSource::load_default())
    }
}

/// Builds `CorsLayer` with an explicit list of allowed origins, credentials, and headers.
pub fn build_cors_layer(cfg: &SecurityConfig) -> CorsLayer {
    let origins: Vec<HeaderValue> = cfg
        .allowed_origins
        .iter()
        .filter_map(|origin| HeaderValue::from_str(origin.trim()).ok())
        .collect();
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_credentials(true)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PATCH,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            AUTHORIZATION,
            CONTENT_TYPE,
            HeaderName::from_static("x-deepseek-api-key"),
            HeaderName::from_static("x-llm-api-key"),
            HeaderName::from_static("x-llm-provider"),
            HeaderName::from_static("x-llm-base-url"),
            HeaderName::from_static("x-llm-model"),
            HeaderName::from_static("x-capiba-pubkey"),
            HeaderName::from_static("x-capiba-signature"),
            HeaderName::from_static("x-capiba-nonce"),
            HeaderName::from_static("x-capiba-operator-pubkey"),
            HeaderName::from_static("x-capiba-operator-sig"),
            HeaderName::from_static("x-capiba-govbr-pending"),
        ])
        .expose_headers([
            HeaderName::from_static("x-capiba-total-count"),
            HeaderName::from_static("x-capiba-limit"),
            HeaderName::from_static("x-capiba-offset"),
            HeaderName::from_static("x-capiba-next-cursor"),
        ])
}

#[derive(Clone, Debug)]
struct BucketEntry {
    window_start: Instant,
    prev_count: u32,
    curr_count: u32,
    last_seen: Instant,
}

impl BucketEntry {
    fn new(now: Instant) -> Self {
        Self {
            window_start: now,
            prev_count: 0,
            curr_count: 0,
            last_seen: now,
        }
    }

    fn advance(&mut self, now: Instant, window: Duration) {
        let elapsed = now.duration_since(self.window_start);
        if elapsed >= window.saturating_mul(2) {
            self.prev_count = 0;
            self.curr_count = 0;
            self.window_start = now;
        } else if elapsed >= window {
            self.prev_count = self.curr_count;
            self.curr_count = 0;
            self.window_start += window;
        }
    }

    fn effective_count(&self, now: Instant) -> u64 {
        let window_ms = WINDOW_SECS * 1000;
        let elapsed_ms = (now.duration_since(self.window_start).as_millis() as u64).min(window_ms);
        let prev_weight = window_ms.saturating_sub(elapsed_ms);
        let weighted_prev = (u64::from(self.prev_count) * prev_weight) / window_ms;
        u64::from(self.curr_count) + weighted_prev
    }
}

type RateBuckets = HashMap<(String, &'static str), BucketEntry>;

fn shard_index(client_key: &str, category: &str, shard_count: usize) -> usize {
    if shard_count <= 1 {
        return 0;
    }
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in client_key.as_bytes().iter().chain(&[0xff]).chain(category.as_bytes()) {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    (hash as usize) % shard_count
}

/// Classifies the request into an isolated rate-limit bucket so `ServeDir` (PMTiles/PWA tiles)
/// or mTLS federated traffic never shares quota with citizens.
#[must_use]
pub fn classify_rate_limit_category(method: &Method, path: &str) -> &'static str {
    if path == "/api/assistant/ask" {
        "assistant"
    } else if path == "/api/search/web" || path == "/api/web-search" {
        "web_search"
    } else if path.starts_with("/api/federation/") {
        "federation"
    } else if !path.starts_with("/api/")
        && matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
    {
        "static"
    } else if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        "read"
    } else {
        "write"
    }
}

#[derive(Clone)]
pub struct RateLimiter {
    config: SecurityConfig,
    max_keys_per_shard: usize,
    shards: Arc<Vec<Mutex<RateBuckets>>>,
}

impl RateLimiter {
    pub fn new(config: SecurityConfig) -> Self {
        Self::with_max_keys(config, MAX_TRACKED_KEYS)
    }

    pub fn with_max_keys(config: SecurityConfig, max_tracked_keys: usize) -> Self {
        let total = max_tracked_keys.max(1);
        let shard_count = (total / 16).clamp(1, 16);
        let max_keys_per_shard = total.div_ceil(shard_count).max(1);
        let shards = (0..shard_count)
            .map(|_| Mutex::new(HashMap::new()))
            .collect();
        Self {
            config,
            max_keys_per_shard,
            shards: Arc::new(shards),
        }
    }

    fn limit_for(&self, category: &str) -> u32 {
        match category {
            "read" => self.config.rate_limit_read_per_min,
            "static" => self.config.rate_limit_static_per_min,
            "federation" => self.config.rate_limit_federation_per_min,
            "assistant" => self.config.rate_limit_assistant_per_min,
            "web_search" => self.config.rate_limit_web_search_per_min,
            _ => self.config.rate_limit_write_per_min,
        }
    }

    /// Records a request and returns `Ok(())` if allowed or `Err(retry_after_secs)`.
    pub fn check_and_record(&self, client_key: &str, category: &'static str) -> Result<(), u64> {
        let limit = self.limit_for(category);
        if limit == 0 {
            return Ok(());
        }

        let now = Instant::now();
        let window = Duration::from_secs(WINDOW_SECS);
        let s_idx = shard_index(client_key, category, self.shards.len());
        let mut map = self.shards[s_idx]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let key = (client_key.to_owned(), category);
        if !map.contains_key(&key) && map.len() >= self.max_keys_per_shard {
            map.retain(|_, entry| {
                entry.advance(now, window);
                entry.prev_count > 0 || entry.curr_count > 0
            });

            if map.len() >= self.max_keys_per_shard {
                let evict_count = (self.max_keys_per_shard / 8)
                    .max(map.len() - self.max_keys_per_shard + 1)
                    .min(map.len());
                let mut candidates: Vec<((String, &'static str), u64, Instant)> = map
                    .iter()
                    .map(|(k, entry)| (k.clone(), entry.effective_count(now), entry.last_seen))
                    .collect();
                candidates.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.2.cmp(&b.2)));
                for (victim, _, _) in candidates.into_iter().take(evict_count) {
                    map.remove(&victim);
                }
            }
        }

        let entry = map.entry(key).or_insert_with(|| BucketEntry::new(now));
        entry.last_seen = now;
        entry.advance(now, window);

        if entry.effective_count(now) >= u64::from(limit) {
            let window_ms = WINDOW_SECS * 1000;
            let elapsed_ms =
                (now.duration_since(entry.window_start).as_millis() as u64).min(window_ms);
            let retry_after = ((window_ms - elapsed_ms) / 1000).max(1);
            return Err(retry_after);
        }

        entry.curr_count = entry.curr_count.saturating_add(1);
        Ok(())
    }

    fn extract_client_ip(&self, req: &Request) -> String {
        let peer_ip = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| addr.ip());
        if self.config.trust_proxy
            && peer_ip.is_none_or(|ip| self.config.is_trusted_proxy(ip))
            && let Some(xff) = req
                .headers()
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
        {
            let hops: Vec<IpAddr> = xff
                .split(',')
                .rev()
                .filter_map(|raw| raw.trim().parse::<IpAddr>().ok())
                .collect();
            for hop in &hops {
                if !self.config.is_trusted_proxy(*hop) {
                    return hop.to_string();
                }
            }
            if let Some(first_hop) = hops.last() {
                return first_hop.to_string();
            }
        }
        if let Some(ip) = peer_ip {
            return ip.to_string();
        }
        String::from("local")
    }
}

/// Returns `true` if the bind address (`host:port` or IP) points exclusively to loopback.
pub fn is_loopback_bind(bind_addr: &str) -> bool {
    let trimmed = bind_addr.trim();
    if trimmed.is_empty() {
        return true;
    }
    if let Ok(sa) = trimmed.parse::<SocketAddr>() {
        return sa.ip().is_loopback();
    }
    if let Ok(ip) = trimmed.trim_matches(['[', ']']).parse::<IpAddr>() {
        return ip.is_loopback();
    }
    let host = trimmed
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(trimmed)
        .trim_matches(['[', ']']);
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
}

fn is_insecure_secret_value(val: &str, dev_default: &str) -> bool {
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed.len() < 16 || trimmed == dev_default {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.contains("change-me") || lower.contains("replace-with")
}

/// Validates that development secrets are not used on non-loopback binds or on
/// loopback exposed via reverse proxy (`CAPIBA_TRUST_PROXY=true`) or HSTS
/// (`CAPIBA_HSTS_ENABLED=true`), unless `CAPIBA_ALLOW_INSECURE_DEV_SECRETS=true` is explicit.
pub fn validate_startup_secrets(bind_addr: &str, env: &EnvSource) -> Result<(), String> {
    if env.get_bool("CAPIBA_ALLOW_INSECURE_DEV_SECRETS", false) {
        return Ok(());
    }

    let trimmed = bind_addr.trim();
    let is_loopback = is_loopback_bind(trimmed);

    let trust_proxy = env.get_bool("CAPIBA_TRUST_PROXY", false);
    let hsts_enabled = env.get_bool("CAPIBA_HSTS_ENABLED", false);

    if is_loopback && !trust_proxy && !hsts_enabled {
        return Ok(());
    }

    let role = env
        .get("CAPIBA_NODE_ROLE")
        .map(|r| NodeRole::parse(&r))
        .transpose()
        .map_err(|e| e.to_string())?
        .unwrap_or(NodeRole::Primary);

    let mut problems: Vec<&'static str> = Vec::new();
    match env.get("CAPIBA_SALT") {
        Some(v) if !is_insecure_secret_value(&v, DEFAULT_DEV_SALT) => {}
        _ => problems.push("CAPIBA_SALT"),
    }
    if role.has_identity_db() {
        match env.get("CAPIBA_IDENTITY_PEPPER") {
            Some(v)
                if !is_insecure_secret_value(&v, DEFAULT_DEV_IDENTITY_PEPPER)
                    && v.trim() != DEFAULT_DEV_SALT => {}
            _ => problems.push("CAPIBA_IDENTITY_PEPPER"),
        }
    }
    match env.get("CAPIBA_SIGNING_SEED") {
        Some(v) if !is_insecure_secret_value(&v, DEFAULT_DEV_SIGNING_SEED) => {}
        _ => problems.push("CAPIBA_SIGNING_SEED"),
    }

    if problems.is_empty() {
        let federation_active = env.get_u64("CAPIBA_S2_SYNC_INTERVAL_SECS", 0) > 0
            || env.get_u64("CAPIBA_FEDERATION_CEREMONY_INTERVAL_SECS", 0) > 0
            || env.get_u64("CAPIBA_SOLAR_POLL_INTERVAL_SECS", 0) > 0
            || env
                .get("CAPIBA_FEDERATION_PEERS")
                .is_some_and(|s| !s.trim().is_empty())
            || env
                .get("CAPIBA_FEDERATION_COORDINATOR_URL")
                .is_some_and(|s| !s.trim().is_empty())
            || env.get_bool("CAPIBA_MTLS_REQUIRED", false);
        if federation_active {
            let mtls_cfg = crate::mtls::MtlsConfig::from_env_source(env);
            let mut fed_problems: Vec<&'static str> = Vec::new();
            if !mtls_cfg.mtls_required {
                fed_problems.push("CAPIBA_MTLS_REQUIRED=true");
            }
            if !trust_proxy {
                fed_problems.push("CAPIBA_TRUST_PROXY=true");
            }
            if mtls_cfg.allowed_fingerprints.is_empty() {
                fed_problems.push("CAPIBA_MTLS_ALLOWED_FINGERPRINTS");
            }
            if !fed_problems.is_empty() {
                return Err(format!(
                    "Federação ativa em nó exposto ({trimmed}) exige mTLS estrito e proxy confiável (fail-closed): {}.",
                    fed_problems.join(", ")
                ));
            }
        }
        Ok(())
    } else {
        let exposure = if is_loopback {
            "loopback com proxy/HSTS habilitado (CAPIBA_TRUST_PROXY ou CAPIBA_HSTS_ENABLED)"
        } else {
            "endereço não-loopback"
        };
        Err(format!(
            "Recusando iniciar em {exposure} ({trimmed}) com segredos ausentes ou padrão de desenvolvimento: {}. Configure valores fortes ou defina CAPIBA_ALLOW_INSECURE_DEV_SECRETS=true apenas em ambiente local.",
            problems.join(", ")
        ))
    }
}

pub fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

pub fn has_operator_headers(headers: &HeaderMap) -> bool {
    header_str(headers, "x-capiba-operator-pubkey").is_some()
        || header_str(headers, "x-capiba-operator-sig").is_some()
}

/// Verifies PQC ephemeral territorial pass (local key or trusted IdPs), `epoch_day` (+/-1) window,
/// target territory, strict Ed25519 signature, and consumes nonce in `consumed_capabilities` (anti-replay).
#[cfg(feature = "sqlite")]
#[allow(clippy::too_many_arguments)]
pub fn verify_and_consume_ephemeral_pass(
    pub_conn: &Connection,
    kp: &HybridKeypair,
    trusted_idp_pubkeys: &[HybridPublicKeyInfo],
    pass: &TerritorialEligibilityPass,
    expected_territory_id: &str,
    nonce: Option<&str>,
    signature_hex: Option<&str>,
    scope: &str,
    canonical_message: &[u8],
) -> StoreResult<String> {
    let local_pk = kp.public_key_info();
    if !verify_territorial_eligibility_pass_against_trusted(&local_pk, trusted_idp_pubkeys, pass) {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Passe territorial efêmero com assinatura PQC inválida."),
        });
    }
    let now_epoch = current_epoch_day();
    if (pass.epoch_day - now_epoch).abs() > 1 {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Passe territorial efêmero expirado."),
        });
    }
    if pass.territory_id != expected_territory_id {
        return Err(StoreError::TerritoryNotEligible {
            detail: format!(
                "Passe territorial emitido para '{}' não autoriza '{}'.",
                pass.territory_id, expected_territory_id
            ),
            home_territory_id: pass.territory_id.clone(),
            home_rpa_id: None,
            target_territory_id: expected_territory_id.to_owned(),
        });
    }

    let nonce_val = nonce
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| StoreError::Auth {
            status: 401,
            message: String::from("Nonce obrigatório para operação assinada."),
        })?;
    let sig_val = signature_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| StoreError::Auth {
            status: 401,
            message: String::from("Assinatura Ed25519 obrigatória para passe efêmero."),
        })?;

    let ephem_pk = pass.ephemeral_pubkey_hex.trim().to_ascii_lowercase();
    if !verify_ed25519_strict_hex(&ephem_pk, canonical_message, sig_val) {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Assinatura Ed25519 da chave efêmera inválida."),
        });
    }

    let cap_id_hex = sha256_hex(format!("{scope}|{ephem_pk}|{nonce_val}").as_bytes());
    let exp_ts = (pass.epoch_day.saturating_add(2)).saturating_mul(86_400);
    let expires_at = DateTime::from_timestamp(exp_ts, 0)
        .unwrap_or_else(|| Utc::now() + ChronoDuration::hours(48))
        .to_rfc3339();
    let fresh = consume_capability(pub_conn, &cap_id_hex, &expires_at)?;
    if !fresh {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Nonce/capacidade já utilizado (replay bloqueado)."),
        });
    }

    Ok(ephem_pk)
}

/// Async version via `CivicOltpStore` of [`verify_and_consume_ephemeral_pass`].
#[allow(clippy::too_many_arguments)]
pub async fn verify_and_consume_ephemeral_pass_async(
    state: &AppState,
    pass: &TerritorialEligibilityPass,
    expected_territory_id: &str,
    nonce: Option<&str>,
    signature_hex: Option<&str>,
    scope: &str,
    canonical_message: &[u8],
) -> StoreResult<String> {
    let local_pk = state.keypair.public_key_info();
    if !verify_territorial_eligibility_pass_against_trusted(
        &local_pk,
        &state.trusted_idp_pubkeys,
        pass,
    ) {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Passe territorial efêmero com assinatura PQC inválida."),
        });
    }
    let now_epoch = current_epoch_day();
    if (pass.epoch_day - now_epoch).abs() > 1 {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Passe territorial efêmero expirado."),
        });
    }
    if pass.territory_id != expected_territory_id {
        return Err(StoreError::TerritoryNotEligible {
            detail: format!(
                "Passe territorial emitido para '{}' não autoriza '{}'.",
                pass.territory_id, expected_territory_id
            ),
            home_territory_id: pass.territory_id.clone(),
            home_rpa_id: None,
            target_territory_id: expected_territory_id.to_owned(),
        });
    }

    let nonce_val = nonce
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| StoreError::Auth {
            status: 401,
            message: String::from("Nonce obrigatório para operação assinada."),
        })?;
    let sig_val = signature_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| StoreError::Auth {
            status: 401,
            message: String::from("Assinatura Ed25519 obrigatória para passe efêmero."),
        })?;

    let ephem_pk = pass.ephemeral_pubkey_hex.trim().to_ascii_lowercase();
    if !verify_ed25519_strict_hex(&ephem_pk, canonical_message, sig_val) {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Assinatura Ed25519 da chave efêmera inválida."),
        });
    }

    let cap_id_hex = sha256_hex(format!("{scope}|{ephem_pk}|{nonce_val}").as_bytes());
    let exp_ts = (pass.epoch_day.saturating_add(2)).saturating_mul(86_400);
    let expires_at = DateTime::from_timestamp(exp_ts, 0)
        .unwrap_or_else(|| Utc::now() + ChronoDuration::hours(48))
        .to_rfc3339();
    let outbox_ctx = state.outbox_ctx();
    let fresh = state
        .oltp
        .consume_capability(&cap_id_hex, &expires_at, Some(&outbox_ctx))
        .await?;
    if !fresh {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Nonce/capacidade já utilizado (replay bloqueado)."),
        });
    }

    Ok(ephem_pk)
}

/// Verifies operator Ed25519 signature (`x-capiba-operator-pubkey` + `x-capiba-operator-sig`)
/// against `operator_pubkeys_hex` and consumes anti-replay nonce.
#[cfg(feature = "sqlite")]
pub fn verify_operator_headers(
    pub_conn: &Connection,
    headers: &HeaderMap,
    operator_pubkeys_hex: &[String],
    body_nonce: Option<&str>,
    body_sig: Option<&str>,
    scope: &str,
    canonical_message: &[u8],
) -> StoreResult<Option<String>> {
    let op_pk_opt = header_str(headers, "x-capiba-operator-pubkey");
    let op_sig_opt = header_str(headers, "x-capiba-operator-sig")
        .or_else(|| body_sig.map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned));

    if op_pk_opt.is_none() && header_str(headers, "x-capiba-operator-sig").is_none() {
        return Ok(None);
    }

    let op_pk = op_pk_opt
        .ok_or_else(|| StoreError::Auth {
            status: 401,
            message: String::from("Cabeçalho x-capiba-operator-pubkey ausente."),
        })?
        .to_ascii_lowercase();
    let op_sig = op_sig_opt.ok_or_else(|| StoreError::Auth {
        status: 401,
        message: String::from("Assinatura x-capiba-operator-sig ausente."),
    })?;

    if !operator_pubkeys_hex.iter().any(|k| k == &op_pk) {
        return Err(StoreError::Auth {
            status: 403,
            message: String::from("Chave pública não autorizada na lista de operadores."),
        });
    }

    let nonce_val = body_nonce
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| header_str(headers, "x-capiba-nonce"))
        .ok_or_else(|| StoreError::Auth {
            status: 401,
            message: String::from("Nonce obrigatório (x-capiba-nonce) para assinatura de operador."),
        })?;

    if !verify_ed25519_strict_hex(&op_pk, canonical_message, &op_sig) {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Assinatura Ed25519 de operador inválida."),
        });
    }

    let cap_id_hex = sha256_hex(format!("op:{scope}|{op_pk}|{nonce_val}").as_bytes());
    let expires_at = (Utc::now() + ChronoDuration::hours(24)).to_rfc3339();
    if !consume_capability(pub_conn, &cap_id_hex, &expires_at)? {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Nonce de operador já utilizado (replay bloqueado)."),
        });
    }

    Ok(Some(op_pk))
}

/// Authorizes an admin/curation call requiring a signed operator or authenticated citizen session.
#[cfg(feature = "sqlite")]
#[allow(clippy::too_many_arguments)]
pub fn authorize_operator_or_citizen(
    id_conn: &Connection,
    pub_conn: &Connection,
    headers: &HeaderMap,
    operator_pubkeys_hex: &[String],
    require_operator_when_configured: bool,
    body_nonce: Option<&str>,
    body_sig: Option<&str>,
    scope: &str,
    canonical_message: &[u8],
) -> StoreResult<()> {
    if verify_operator_headers(
        pub_conn,
        headers,
        operator_pubkeys_hex,
        body_nonce,
        body_sig,
        scope,
        canonical_message,
    )?
    .is_some()
    {
        return Ok(());
    }

    let token = extract_session_token(headers);
    let _acc = require_citizen_sync(id_conn, token.as_deref())?;
    if require_operator_when_configured && !operator_pubkeys_hex.is_empty() {
        return Err(StoreError::Auth {
            status: 403,
            message: String::from(
                "Operação restrita a operador autorizado (assinatura x-capiba-operator-sig obrigatória).",
            ),
        });
    }
    Ok(())
}

/// Async version via `CivicOltpStore` of [`verify_operator_headers`].
pub async fn verify_operator_headers_async(
    state: &AppState,
    headers: &HeaderMap,
    body_nonce: Option<&str>,
    body_sig: Option<&str>,
    scope: &str,
    canonical_message: &[u8],
) -> StoreResult<Option<String>> {
    let op_pk_opt = header_str(headers, "x-capiba-operator-pubkey");
    let op_sig_opt = header_str(headers, "x-capiba-operator-sig")
        .or_else(|| body_sig.map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned));

    if op_pk_opt.is_none() && header_str(headers, "x-capiba-operator-sig").is_none() {
        return Ok(None);
    }

    let op_pk = op_pk_opt
        .ok_or_else(|| StoreError::Auth {
            status: 401,
            message: String::from("Cabeçalho x-capiba-operator-pubkey ausente."),
        })?
        .to_ascii_lowercase();
    let op_sig = op_sig_opt.ok_or_else(|| StoreError::Auth {
        status: 401,
        message: String::from("Assinatura x-capiba-operator-sig ausente."),
    })?;

    if !state.operator_public_keys_hex.iter().any(|k| k == &op_pk) {
        return Err(StoreError::Auth {
            status: 403,
            message: String::from("Chave pública não autorizada na lista de operadores."),
        });
    }

    let nonce_val = body_nonce
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| header_str(headers, "x-capiba-nonce"))
        .ok_or_else(|| StoreError::Auth {
            status: 401,
            message: String::from("Nonce obrigatório (x-capiba-nonce) para assinatura de operador."),
        })?;

    if !verify_ed25519_strict_hex(&op_pk, canonical_message, &op_sig) {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Assinatura Ed25519 de operador inválida."),
        });
    }

    let cap_id_hex = sha256_hex(format!("op:{scope}|{op_pk}|{nonce_val}").as_bytes());
    let expires_at = (Utc::now() + ChronoDuration::hours(24)).to_rfc3339();
    let outbox_ctx = state.outbox_ctx();
    if !state
        .oltp
        .consume_capability(&cap_id_hex, &expires_at, Some(&outbox_ctx))
        .await?
    {
        return Err(StoreError::Auth {
            status: 401,
            message: String::from("Nonce de operador já utilizado (replay bloqueado)."),
        });
    }

    Ok(Some(op_pk))
}

/// Async version via `CivicOltpStore` + `IdentityVaultStore` of [`authorize_operator_or_citizen`].
pub async fn authorize_operator_or_citizen_async(
    state: &AppState,
    headers: &HeaderMap,
    require_operator_when_configured: bool,
    body_nonce: Option<&str>,
    body_sig: Option<&str>,
    scope: &str,
    canonical_message: &[u8],
) -> StoreResult<()> {
    if verify_operator_headers_async(
        state,
        headers,
        body_nonce,
        body_sig,
        scope,
        canonical_message,
    )
    .await?
    .is_some()
    {
        return Ok(());
    }

    let token = extract_session_token(headers);
    let _acc = require_citizen_async(state, token.as_deref()).await?;
    if require_operator_when_configured && !state.operator_public_keys_hex.is_empty() {
        return Err(StoreError::Auth {
            status: 403,
            message: String::from(
                "Operação restrita a operador autorizado (assinatura x-capiba-operator-sig obrigatória).",
            ),
        });
    }
    Ok(())
}

/// Requires a `TerritorialEligibilityPass` used in quorum/attestation actions to be bound
/// to `expected_scope` and carry a non-empty `action_nullifier` issued by the IdP (`DEC-035`).
pub fn require_scoped_pass_nullifier(
    pass: &TerritorialEligibilityPass,
    expected_scope: &str,
) -> StoreResult<String> {
    let scope_ok = pass.action_scope.as_deref().map(str::trim) == Some(expected_scope);
    let nullifier = pass
        .action_nullifier
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match (scope_ok, nullifier) {
        (true, Some(n)) => Ok(String::from(n)),
        _ => Err(StoreError::Auth {
            status: 401,
            message: format!(
                "Passe territorial deve incluir action_scope '{expected_scope}' e nulificador válido (anti-Sybil)."
            ),
        }),
    }
}

pub fn is_forbidden_llm_ip(ip: IpAddr, allow_local_llm: bool) -> bool {
    if ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    if ip.is_loopback() {
        return !allow_local_llm;
    }
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
            v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || is_cgnat
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_llm_ip(IpAddr::V4(mapped), allow_local_llm);
            }
            let seg0 = v6.segments()[0];
            let is_unique_local = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            is_unique_local || is_link_local
        }
    }
}

/// Validated result of [`validate_llm_base_url`] containing the normalized URL,
/// hostname, and resolved socket addresses for anti-TOCTOU pinning in the HTTP client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedLlmEndpoint {
    pub url: String,
    pub host: String,
    pub resolved_addrs: Vec<SocketAddr>,
}

/// Validates `x-llm-base-url` against SSRF (HTTPS required, blocking private/link-local/loopback IPs
/// except explicit loopback when `allow_local_llm == true`), with fail-closed DNS resolution and
/// returning resolved IPs for pinning in `reqwest::Client`.
pub async fn validate_llm_base_url(
    raw_url: &str,
    allow_local_llm: bool,
) -> StoreResult<ValidatedLlmEndpoint> {
    let trimmed = raw_url.trim().trim_end_matches('/');
    let parsed = Url::parse(trimmed).map_err(|_| {
        StoreError::BadRequest(String::from("x-llm-base-url inválida."))
    })?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(StoreError::BadRequest(String::from(
            "x-llm-base-url não pode conter credenciais na URL.",
        )));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(StoreError::BadRequest(String::from(
            "x-llm-base-url não deve conter query string ou fragmento.",
        )));
    }

    let scheme = parsed.scheme();
    let host_raw = parsed.host_str().ok_or_else(|| {
        StoreError::BadRequest(String::from("x-llm-base-url sem host válido."))
    })?;
    let host_lower = host_raw.trim_matches(['[', ']']).to_ascii_lowercase();
    let is_local_name = host_lower == "localhost" || host_lower.ends_with(".localhost");
    let parsed_ip: Option<IpAddr> = host_lower.parse().ok();

    match scheme {
        "https" => {}
        "http" => {
            let is_loopback_host =
                is_local_name || parsed_ip.is_some_and(|ip| ip.is_loopback());
            if !(allow_local_llm && is_loopback_host) {
                return Err(StoreError::BadRequest(String::from(
                    "x-llm-base-url deve usar HTTPS (HTTP local permitido apenas com CAPIBA_ALLOW_LOCAL_LLM=true).",
                )));
            }
        }
        _ => {
            return Err(StoreError::BadRequest(String::from(
                "Esquema inválido em x-llm-base-url (apenas HTTPS permitido).",
            )));
        }
    }

    if is_local_name && !allow_local_llm {
        return Err(StoreError::BadRequest(String::from(
            "Host loopback rejeitado em x-llm-base-url.",
        )));
    }
    if host_lower.ends_with(".local") || host_lower.ends_with(".internal") {
        return Err(StoreError::BadRequest(String::from(
            "Host interno/mDNS rejeitado em x-llm-base-url.",
        )));
    }

    let port = parsed.port_or_known_default().unwrap_or(443);
    let resolved_addrs = if let Some(ip) = parsed_ip {
        if is_forbidden_llm_ip(ip, allow_local_llm) {
            return Err(StoreError::BadRequest(String::from(
                "Endereço IP privado, link-local ou loopback rejeitado em x-llm-base-url.",
            )));
        }
        vec![SocketAddr::new(ip, port)]
    } else {
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host_raw, port))
            .await
            .map_err(|_| {
                StoreError::BadRequest(String::from(
                    "Não foi possível resolver DNS para x-llm-base-url (fail-closed).",
                ))
            })?
            .collect();
        if addrs.is_empty() {
            return Err(StoreError::BadRequest(String::from(
                "Resolução DNS de x-llm-base-url não retornou endereços válidos.",
            )));
        }
        for sa in &addrs {
            if is_forbidden_llm_ip(sa.ip(), allow_local_llm) {
                return Err(StoreError::BadRequest(String::from(
                    "x-llm-base-url resolve para IP privado, link-local ou loopback (SSRF bloqueado).",
                )));
            }
        }
        addrs
    };

    Ok(ValidatedLlmEndpoint {
        url: trimmed.to_owned(),
        host: host_lower,
        resolved_addrs,
    })
}

pub async fn rate_limit_middleware(
    State(limiter): State<RateLimiter>,
    req: Request,
    next: Next,
) -> Response {
    let category = classify_rate_limit_category(req.method(), req.uri().path());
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

pub async fn read_replica_guard_middleware(
    State(role): State<NodeRole>,
    req: Request,
    next: Next,
) -> Response {
    if role.is_read_replica()
        && matches!(
            *req.method(),
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        )
        && !matches!(
            req.uri().path(),
            "/api/location/resolve" | "/api/federation/fork-manifest"
        )
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "detail": "Nó em modo ReadReplica (somente leitura): mutações de escrita são rejeitadas.",
                "code": "read_replica_readonly",
            })),
        )
            .into_response();
    }
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strong_secrets_prefix() -> &'static str {
        "CAPIBA_SALT=prod-salt-987654321\nCAPIBA_IDENTITY_PEPPER=prod-pepper-987654321\nCAPIBA_SIGNING_SEED=prod-seed-987654321\n"
    }

    #[test]
    fn loopback_rejects_dev_secrets_when_trust_proxy_enabled() {
        let dev_proxy = EnvSource::parse(&format!(
            "CAPIBA_TRUST_PROXY=true\nCAPIBA_SALT={DEFAULT_DEV_SALT}\nCAPIBA_IDENTITY_PEPPER={DEFAULT_DEV_IDENTITY_PEPPER}\nCAPIBA_SIGNING_SEED={DEFAULT_DEV_SIGNING_SEED}\n"
        ));
        for addr in ["127.0.0.1:8080", "[::1]:8080", "::1", "localhost:8080"] {
            assert!(
                validate_startup_secrets(addr, &dev_proxy).is_err(),
                "expected loopback+proxy rejection for {addr}"
            );
        }

        let strong_proxy = EnvSource::parse(&format!(
            "CAPIBA_TRUST_PROXY=true\n{}",
            strong_secrets_prefix()
        ));
        assert!(validate_startup_secrets("127.0.0.1:8080", &strong_proxy).is_ok());

        let explicit_allow =
            EnvSource::parse("CAPIBA_TRUST_PROXY=true\nCAPIBA_ALLOW_INSECURE_DEV_SECRETS=true\n");
        assert!(validate_startup_secrets("127.0.0.1:8080", &explicit_allow).is_ok());
    }

    #[test]
    fn loopback_rejects_dev_secrets_when_hsts_enabled() {
        let dev_hsts = EnvSource::parse(&format!(
            "CAPIBA_HSTS_ENABLED=true\nCAPIBA_SALT={DEFAULT_DEV_SALT}\nCAPIBA_IDENTITY_PEPPER={DEFAULT_DEV_IDENTITY_PEPPER}\nCAPIBA_SIGNING_SEED={DEFAULT_DEV_SIGNING_SEED}\n"
        ));
        for addr in ["127.0.0.1:8080", "[::1]:8080", "::1", "localhost:8080"] {
            assert!(
                validate_startup_secrets(addr, &dev_hsts).is_err(),
                "expected loopback+hsts rejection for {addr}"
            );
        }

        let strong_hsts = EnvSource::parse(&format!(
            "CAPIBA_HSTS_ENABLED=true\n{}",
            strong_secrets_prefix()
        ));
        assert!(validate_startup_secrets("localhost:8080", &strong_hsts).is_ok());

        let explicit_allow =
            EnvSource::parse("CAPIBA_HSTS_ENABLED=true\nCAPIBA_ALLOW_INSECURE_DEV_SECRETS=true\n");
        assert!(validate_startup_secrets("[::1]:8080", &explicit_allow).is_ok());
    }

    #[test]
    fn rate_limiter_recovers_poisoned_mutex_bounds_keys_and_isolates_categories() {
        let cfg = SecurityConfig {
            rate_limit_write_per_min: 2,
            rate_limit_read_per_min: 2,
            rate_limit_static_per_min: 3,
            rate_limit_federation_per_min: 4,
            ..SecurityConfig::default()
        };
        let limiter = RateLimiter::with_max_keys(cfg, 16);

        // Repeat offender crosses 1-entry threshold so it is retained across flood eviction.
        assert!(limiter.check_and_record("attacker-ip", "write").is_ok());
        assert!(limiter.check_and_record("attacker-ip", "write").is_ok());
        assert!(limiter.check_and_record("attacker-ip", "write").is_err());

        // Poison the underlying mutex intentionally; limiter MUST recover active enforcement
        // rather than panic or bypass quotas, including for brand-new keys arriving post-poison.
        let shards_ref = Arc::clone(&limiter.shards);
        let _ = std::thread::spawn(move || {
            let _guard = shards_ref[0].lock().expect("lock before panic");
            panic!("simulated mutex poison");
        })
        .join();
        assert!(
            limiter.check_and_record("attacker-ip", "write").is_err(),
            "poisoned mutex must preserve already-saturated blocks"
        );
        assert!(limiter.check_and_record("fresh-post-poison", "write").is_ok());
        assert!(limiter.check_and_record("fresh-post-poison", "write").is_ok());
        assert!(
            limiter.check_and_record("fresh-post-poison", "write").is_err(),
            "fresh key arriving after mutex poison must still hit rate-limit"
        );

        // Flood 3 * max_tracked_keys distinct spoofed IPs inside < 60s; map must stay bounded
        // and the active repeat offender must remain tracked and throttled.
        for i in 0..48 {
            let spoofed = format!("203.0.113.{i}");
            assert!(limiter.check_and_record(&spoofed, "read").is_ok());
        }
        {
            let map = limiter.shards[0]
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            assert!(
                map.len() <= 16,
                "RateLimiter must enforce max_tracked_keys=16, got {}",
                map.len()
            );
        }
        assert!(
            limiter.check_and_record("attacker-ip", "write").is_err(),
            "repeat offender must remain rate-limited despite single-shot IP flood"
        );

        // Category isolation: static & federation traffic do not burn citizen read/write quotas.
        assert_eq!(
            classify_rate_limit_category(&Method::GET, "/static-data/br.pmtiles"),
            "static"
        );
        assert_eq!(
            classify_rate_limit_category(&Method::GET, "/index.html"),
            "static"
        );
        assert_eq!(
            classify_rate_limit_category(&Method::POST, "/api/federation/solar/reading"),
            "federation"
        );
        assert_eq!(
            classify_rate_limit_category(&Method::GET, "/api/signals"),
            "read"
        );
        assert_eq!(
            classify_rate_limit_category(&Method::POST, "/api/signals"),
            "write"
        );

        for _ in 0..3 {
            assert!(limiter.check_and_record("198.51.100.7", "static").is_ok());
        }
        assert!(limiter.check_and_record("198.51.100.7", "static").is_err());
        assert!(limiter.check_and_record("198.51.100.7", "read").is_ok());
        assert!(limiter.check_and_record("198.51.100.7", "federation").is_ok());

        // Boundary check: max_tracked_keys = 1 must evict cleanly without underflow or panic.
        let tiny_cfg = SecurityConfig {
            rate_limit_write_per_min: 2,
            ..SecurityConfig::default()
        };
        let tiny = RateLimiter::with_max_keys(tiny_cfg, 1);
        assert!(tiny.check_and_record("only-a", "write").is_ok());
        assert!(tiny.check_and_record("only-b", "write").is_ok());
        let tiny_map = tiny.shards[0]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert_eq!(tiny_map.len(), 1);
    }

    #[test]
    fn ip_cidr_xff_right_to_left_buckets_and_federation_posture() {
        let cfg = SecurityConfig {
            trust_proxy: true,
            ..SecurityConfig::default()
        };
        let limiter = RateLimiter::new(cfg);

        // XFF spoofing protection: right-to-left skips trusted proxy hops (`127.0.0.1`)
        // and picks the first untrusted hop (`198.51.100.42`), ignoring forged left-most IP.
        let mut req_xff = Request::builder().uri("/api/signals").body(axum::body::Body::empty()).unwrap();
        req_xff.headers_mut().insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.2.3.4, 198.51.100.42, 127.0.0.1"),
        );
        req_xff.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))));
        assert_eq!(limiter.extract_client_ip(&req_xff), "198.51.100.42");

        // Direct untrusted peer cannot spoof XFF
        let mut req_untrusted = Request::builder().uri("/api/signals").body(axum::body::Body::empty()).unwrap();
        req_untrusted.headers_mut().insert(
            "x-forwarded-for",
            HeaderValue::from_static("127.0.0.1"),
        );
        req_untrusted.extensions_mut().insert(ConnectInfo(SocketAddr::from(([203, 0, 113, 9], 50000))));
        assert_eq!(limiter.extract_client_ip(&req_untrusted), "203.0.113.9");

        assert_eq!(
            classify_rate_limit_category(&Method::POST, "/api/assistant/ask"),
            "assistant"
        );
        assert_eq!(
            classify_rate_limit_category(&Method::GET, "/api/search/web"),
            "web_search"
        );
        assert_eq!(
            classify_rate_limit_category(&Method::GET, "/api/web-search"),
            "web_search"
        );

        let missing_mtls = EnvSource::parse(&format!(
            "CAPIBA_TRUST_PROXY=true\nCAPIBA_S2_SYNC_INTERVAL_SECS=30\n{}",
            strong_secrets_prefix()
        ));
        assert!(validate_startup_secrets("0.0.0.0:8080", &missing_mtls).is_err());

        let valid_fed = EnvSource::parse(&format!(
            "CAPIBA_TRUST_PROXY=true\nCAPIBA_S2_SYNC_INTERVAL_SECS=30\nCAPIBA_MTLS_REQUIRED=true\nCAPIBA_MTLS_ALLOWED_FINGERPRINTS={}\n{}",
            "aa".repeat(32),
            strong_secrets_prefix()
        ));
        assert!(validate_startup_secrets("0.0.0.0:8080", &valid_fed).is_ok());

        let placeholder_pepper = EnvSource::parse(
            "CAPIBA_SALT=1234567890abcdef1234\nCAPIBA_IDENTITY_PEPPER=change-me-in-production-replace-with-64-hex-chars-pepper\nCAPIBA_SIGNING_SEED=fedcba0987654321fedcba0987654321",
        );
        assert!(validate_startup_secrets("0.0.0.0:8080", &placeholder_pepper).is_err());

        let short_seed = EnvSource::parse(
            "CAPIBA_SALT=1234567890abcdef1234\nCAPIBA_IDENTITY_PEPPER=abcdef0123456789abcdef0123456789\nCAPIBA_SIGNING_SEED=too-short",
        );
        assert!(validate_startup_secrets("0.0.0.0:8080", &short_seed).is_err());

        let loopback_v4_cidr = IpCidr::parse("127.0.0.0/8").unwrap();
        let mapped_loopback: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert!(loopback_v4_cidr.contains(mapped_loopback));

        let lan_v4_cidr = IpCidr::parse("10.0.0.0/8").unwrap();
        assert!(lan_v4_cidr.contains("::ffff:10.1.2.3".parse().unwrap()));
        assert!(!lan_v4_cidr.contains("::ffff:203.0.113.5".parse().unwrap()));

        let mapped_v6_cidr = IpCidr::parse("::ffff:10.0.0.0/104").unwrap();
        assert!(mapped_v6_cidr.contains("10.1.2.3".parse().unwrap()));
        assert!(!mapped_v6_cidr.contains("203.0.113.5".parse().unwrap()));
    }
}
